#!/bin/sh
# Adds phone unlock to the login screen (SDDM) and the KDE lock screen.
set -eu
D=${PAMDIR:-/etc/pam.d}
LINE='auth sufficient pam_exec.so quiet /usr/local/lib/phoneunlock/pam_check.py'
[ -x /usr/local/lib/phoneunlock/pam_check.py ] || [ -n "${PAMDIR:-}" ] || { echo "run install.sh first"; exit 1; }
[ -f "$D/sddm" ] || { echo "$D/sddm not found"; exit 1; }
if [ ! -f "$D/kde" ]; then
  printf '@include common-auth\n@include common-account\n@include common-password\n@include common-session\n' > "$D/kde"
fi
for f in sddm kde; do
  grep -q phoneunlock "$D/$f" && continue
  grep -q '^@include common-auth' "$D/$f" || { echo "unexpected layout in $D/$f, not changed"; exit 1; }
  cp "$D/$f" "$D/$f.before-phoneunlock"
  sed -i "s|^@include common-auth|$LINE\n&|" "$D/$f"
  echo "enabled: $f"
done
if [ -z "${PAMDIR:-}" ] && command -v ufw >/dev/null; then ufw allow 8765; fi
