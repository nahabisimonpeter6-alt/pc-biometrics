# phoneunlock, version 0.1 (Kubuntu)

PC service, pairing, a test PAM login and a simulated phone.

## Try it
    sudo sh install.sh
    sudo python3 /usr/local/lib/phoneunlock/phoneunlock.py pair $USER

In a second terminal, paste the JSON line that was printed, in single quotes:

    python3 fake_phone.py 'PASTE_HERE'

In a third terminal:

    pamtester phoneunlock-test $USER authenticate

Type `y` in the fake phone terminal. pamtester should report success.
Type `n` and it should fail.

## Notes
- The fake phone has no biometrics and keeps its key in a file. Use it for testing only.
- After testing, remove it: delete /var/lib/phoneunlock/devices.json and fake_phone.json.
- To use a real phone later, TCP port 8765 must be reachable on your Wi-Fi
  (if ufw is on: `sudo ufw allow 8765/tcp`).

## Uninstall
    sudo systemctl disable --now phoneunlock
    sudo rm -r /etc/pam.d/phoneunlock-test /etc/systemd/system/phoneunlock.service /usr/local/lib/phoneunlock /var/lib/phoneunlock

## Real unlocking with your phone
1. Open the `android` folder in Android Studio and run it on your phone (Android 11 or later).
2. On the PC: `sudo python3 /usr/local/lib/phoneunlock/phoneunlock.py pair $USER`
3. In the app, tap "Scan pairing QR". Wait for "Connected".
4. `sudo sh enable_login.sh`
5. Lock the screen, press Enter with the password empty, and touch the sensor.

After power-on: wait for the login screen, open the app, press Enter, touch the sensor.

- Phone and PC must be on the same Wi-Fi. Reserve the PC's IP address in your router,
  because the app remembers the address from pairing.
- To undo: `sudo sh disable_login.sh`

## USB, Bluetooth and internet (version 0.3)
Set these up BEFORE scanning, then run install.sh again and scan one new QR code.

- USB: turn on USB debugging, plug in, and tap "Always allow" on the phone.
  If no prompt appears: sudo systemctl restart phoneunlock-usb
- Bluetooth: pair phone and PC in the normal Bluetooth settings first.
- Internet: install Tailscale on both (tailscale.com), same account, and leave it on.
  Do not forward port 8765 on your router.

One scan lasts until you unpair, reinstall the app, or change the fingerprints on the phone.
