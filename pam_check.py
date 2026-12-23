#!/usr/bin/python3 -I
"""Called by pam_exec. Exit 0 = phone approved, 1 = fall back to password."""
import json, os, socket, sys

try:
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(25)
    s.connect("/run/phoneunlock/sock")
    s.sendall((json.dumps({"cmd": "auth", "user": os.environ["PAM_USER"]}) + "\n").encode())
    sys.exit(0 if json.loads(s.makefile().readline())["ok"] is True else 1)
except (OSError, KeyError, ValueError):
    sys.exit(1)
