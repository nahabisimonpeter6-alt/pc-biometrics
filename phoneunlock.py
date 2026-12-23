#!/usr/bin/env python3
"""phoneunlock: PC service. 'daemon' runs the service, 'pair' adds a phone."""
import asyncio, base64, datetime, hashlib, json, os, secrets, socket, ssl, struct, subprocess, sys, time

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

STATE = os.environ.get("PHONEUNLOCK_STATE", "/var/lib/phoneunlock")
SOCK = os.environ.get("PHONEUNLOCK_SOCK", "/run/phoneunlock/sock")
PORT = int(os.environ.get("PHONEUNLOCK_PORT", "8765"))
TIMEOUT = 20

phones = {}    # device id -> writer of the live connection
waiting = {}   # nonce -> (device id, user, future)
tokens = {}    # pairing token -> (user, expiry)


def devices_path():
    return os.path.join(STATE, "devices.json")


def load_devices():
    try:
        with open(devices_path()) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save_devices(d):
    tmp = devices_path() + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f, indent=2)
    os.replace(tmp, devices_path())


def make_cert():
    crt, key = os.path.join(STATE, "cert.pem"), os.path.join(STATE, "key.pem")
    if not os.path.exists(crt):
        k = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "phoneunlock")])
        now = datetime.datetime.now(datetime.timezone.utc)
        c = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
             .public_key(k.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now - datetime.timedelta(days=1))
             .not_valid_after(now + datetime.timedelta(days=3650))
             .sign(k, hashes.SHA256()))
        with open(key, "wb") as f:
            f.write(k.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        with open(crt, "wb") as f:
            f.write(c.public_bytes(serialization.Encoding.PEM))
    return crt, key


def fingerprint(crt):
    with open(crt) as f:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest()


def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # sends nothing, only picks the interface
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


async def send(writer, obj):
    writer.write((json.dumps(obj) + "\n").encode())
    await writer.drain()


def output(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def addresses():
    """Every way the phone can reach this PC: USB, Wi-Fi, Tailscale, Bluetooth."""
    hosts = ["127.0.0.1", lan_ip()] + output("tailscale", "ip", "-4").split()
    bt = output("bluetoothctl", "list").split()
    return list(dict.fromkeys(hosts)), bt[1] if len(bt) > 1 else ""


class Discovery(asyncio.DatagramProtocol):
    """Lets a paired phone find the PC after its IP address changes."""
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if data == b"phoneunlock?":
            self.transport.sendto(b"phoneunlock!", addr)


async def keepalive(writer):
    try:
        while True:
            await asyncio.sleep(5)
            await send(writer, {"type": "ping"})
    except OSError:
        writer.close()


async def bluetooth(channel=22):
    try:
        s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
        s.setsockopt(274, 4, struct.pack("BB", 2, 0))  # require an encrypted, paired link
        s.bind(("00:00:00:00:00:00", channel))
        s.listen()
        s.setblocking(False)
    except (OSError, AttributeError) as e:
        return print(f"bluetooth unavailable: {e}", flush=True)
    loop = asyncio.get_running_loop()
    while True:
        conn, _ = await loop.sock_accept(s)
        reader = asyncio.StreamReader()
        transport, protocol = await loop.connect_accepted_socket(
            lambda: asyncio.StreamReaderProtocol(reader), conn)
        writer = asyncio.StreamWriter(transport, protocol, reader, loop)
        asyncio.create_task(handle_phone(reader, writer, pairing=False))


async def handle_phone(reader, writer, pairing=True):
    device = ping = None
    try:
        msg = json.loads(await asyncio.wait_for(reader.readline(), 10))
        if msg["type"] == "pair" and pairing:
            user, expiry = tokens.pop(msg["token"], (None, 0))
            if time.time() > expiry:
                return await send(writer, {"type": "error", "error": "bad or expired token"})
            pub = serialization.load_der_public_key(base64.b64decode(msg["public_key"]))
            if not isinstance(pub, ec.EllipticCurvePublicKey):
                return
            d = load_devices()
            d[msg["device"]] = {"user": user, "public_key": msg["public_key"],
                                "name": str(msg.get("name", "phone"))[:64]}
            save_devices(d)
            return await send(writer, {"type": "paired"})

        if msg["type"] != "hello" or msg["device"] not in load_devices():
            return
        device = msg["device"]
        phones[device] = writer
        ping = asyncio.create_task(keepalive(writer))
        while line := await reader.readline():
            reply = json.loads(line)
            entry = waiting.get(reply.get("nonce"))
            if entry and entry[0] == device and not entry[2].done():
                entry[2].set_result(reply)
    except (ValueError, KeyError, TypeError, OSError, asyncio.TimeoutError):
        pass
    finally:
        if ping:
            ping.cancel()
        if device and phones.get(device) is writer:
            del phones[device]
        writer.close()


async def authenticate(user):
    if any(u == user for _, u, _ in waiting.values()):
        return False  # one prompt at a time
    devices = load_devices()
    for device, info in devices.items():
        if info["user"] != user or device not in phones:
            continue
        nonce = secrets.token_hex(32)
        message = f"phoneunlock-v1\n{socket.gethostname()}\n{user}\n{nonce}"
        fut = asyncio.get_running_loop().create_future()
        waiting[nonce] = (device, user, fut)
        try:
            await send(phones[device], {"type": "challenge", "nonce": nonce, "message": message})
            reply = await asyncio.wait_for(fut, TIMEOUT)
            pub = serialization.load_der_public_key(base64.b64decode(info["public_key"]))
            pub.verify(base64.b64decode(reply["signature"]), message.encode(),
                       ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, KeyError, ValueError, OSError, asyncio.TimeoutError):
            return False
        finally:
            del waiting[nonce]
    return False  # no paired phone connected: fail fast so the password works


async def handle_local(reader, writer):
    sock = writer.get_extra_info("socket")
    _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    try:
        msg = json.loads(await reader.readline())
        admin = uid in (0, os.getuid())
        if msg["cmd"] == "auth":
            import pwd
            # the lock screen runs as the user, sudo and login run as root
            allowed = admin or pwd.getpwuid(uid).pw_name == msg["user"]
            await send(writer, {"ok": allowed and await authenticate(msg["user"])})
        elif msg["cmd"] == "pair" and admin:
            token = secrets.token_urlsafe(24)
            tokens[token] = (msg["user"], time.time() + 300)
            crt, _ = make_cert()
            await send(writer, {"ok": True, "payload": {
                "hosts": addresses()[0], "bt": addresses()[1], "port": PORT, "cert": fingerprint(crt), "token": token}})
        else:
            await send(writer, {"ok": False})
    except (ValueError, KeyError, OSError):
        pass
    finally:
        writer.close()


async def daemon():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    os.makedirs(os.path.dirname(SOCK), mode=0o755, exist_ok=True)
    os.umask(0o077)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*make_cert())
    await asyncio.start_server(handle_phone, "0.0.0.0", PORT, ssl=ctx)
    await asyncio.get_running_loop().create_datagram_endpoint(Discovery, local_addr=("0.0.0.0", PORT))
    bt_task = asyncio.create_task(bluetooth())
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    local = await asyncio.start_unix_server(handle_local, SOCK)
    os.chmod(SOCK, 0o666)  # access is checked per request with SO_PEERCRED
    print(f"listening on port {PORT}", flush=True)
    await local.serve_forever()


def pair(user):
    s = socket.socket(socket.AF_UNIX)
    s.connect(SOCK)
    s.sendall((json.dumps({"cmd": "pair", "user": user}) + "\n").encode())
    reply = json.loads(s.makefile().readline())
    if not reply["ok"]:
        sys.exit("pairing refused (run with sudo)")
    text = json.dumps(reply["payload"])
    try:
        import qrcode
        q = qrcode.QRCode()
        q.add_data(text)
        q.print_ascii(invert=True)
    except ImportError:
        print("(install python3-qrcode to see a QR code)")
    print(f"Pairing code for {user}, valid for 5 minutes:\n{text}")


if __name__ == "__main__":
    if sys.argv[1:] == ["daemon"]:
        asyncio.run(daemon())
    elif len(sys.argv) == 3 and sys.argv[1] == "pair":
        pair(sys.argv[2])
    else:
        sys.exit("usage: phoneunlock.py daemon | pair USERNAME")
