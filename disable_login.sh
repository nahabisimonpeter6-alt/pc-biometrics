#!/bin/sh
sed -i '/phoneunlock\/pam_check.py/d' "${PAMDIR:-/etc/pam.d}/sddm" "${PAMDIR:-/etc/pam.d}/kde"
echo "Phone unlock removed from login and lock screen."
