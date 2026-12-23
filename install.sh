#!/bin/sh
# Installs the service and a TEST login only. Your real login is not changed.
set -eu
cd "$(dirname "$0")"
apt-get install -y python3-cryptography python3-qrcode pamtester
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

systemctl daemon-reload
systemctl enable phoneunlock
systemctl restart phoneunlock
echo "Installed."
