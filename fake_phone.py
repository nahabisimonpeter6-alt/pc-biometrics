#!/usr/bin/env python3
"""Stands in for the Android app. First run: fake_phone.py 'PAIRING_CODE'"""
import base64, hashlib, json, os, secrets, socket, ssl, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

FILE = "fake_phone.json"


def connect(c):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # the certificate is pinned below instead
    s = ctx.wrap_socket(socket.create_connection((c["hosts"][0], c["port"]), 10))
    if hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest() != c["cert"]:
        sys.exit("certificate mismatch: this is not your PC")
    s.settimeout(None)
    return s, s.makefile("rb")


def send(s, obj):
    s.sendall((json.dumps(obj) + "\n").encode())


if len(sys.argv) > 1:
    c = json.loads(sys.argv[1])
    key = ec.generate_private_key(ec.SECP256R1())
    c["device"] = secrets.token_hex(16)
    c["key"] = key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    pub = key.public_key().public_bytes(serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    s, f = connect(c)
    send(s, {"type": "pair", "token": c.pop("token"), "device": c["device"],
             "name": "fake phone", "public_key": base64.b64encode(pub).decode()})
    if json.loads(f.readline())["type"] != "paired":
        sys.exit("pairing failed")
    with open(os.open(FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as out:
        json.dump(c, out)
    print("paired")

with open(FILE) as fh:
    c = json.load(fh)
key = serialization.load_pem_private_key(c["key"].encode(), None)
s, f = connect(c)
send(s, {"type": "hello", "device": c["device"]})
print("waiting for unlock requests (Ctrl+C to stop)", flush=True)
while line := f.readline():
    m = json.loads(line)
    if m["type"] != "challenge":
        continue
    print(m["message"])
    if input("Approve? [y/N] ").strip().lower() == "y":
        sig = key.sign(m["message"].encode(), ec.ECDSA(hashes.SHA256()))
        send(s, {"nonce": m["nonce"], "signature": base64.b64encode(sig).decode()})
    else:
        send(s, {"nonce": m["nonce"]})
