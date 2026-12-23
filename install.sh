#!/bin/sh
# Installs the service and a TEST login only. Your real login is not changed.
set -eu
cd "$(dirname "$0")"
apt-get install -y python3-cryptography python3-qrcode pamtester adb
install -d -m 755 /usr/local/lib/phoneunlock
install -m 755 phoneunlock.py pam_check.py /usr/local/lib/phoneunlock/

cat > /etc/systemd/system/phoneunlock.service <<UNIT
[Unit]
Description=Phone unlock service
After=network.target

[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/phoneunlock/phoneunlock.py daemon
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/pam.d/phoneunlock-test <<PAM
auth    sufficient pam_exec.so quiet /usr/local/lib/phoneunlock/pam_check.py
auth    required   pam_deny.so
account required   pam_permit.so
PAM

cat > /etc/systemd/system/phoneunlock-usb.service <<UNIT
[Unit]
Description=Phone unlock over USB

[Service]
Environment=HOME=/root
ExecStart=/bin/sh -c 'while true; do adb wait-for-usb-device; adb -d reverse tcp:8765 tcp:8765; sleep 5; done'
Restart=always

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable phoneunlock-usb
systemctl restart phoneunlock-usb
systemctl enable phoneunlock
systemctl restart phoneunlock
echo "Installed."
