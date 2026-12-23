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
