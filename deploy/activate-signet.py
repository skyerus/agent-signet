#!/usr/bin/python3 -I
"""Fixed systemd action for the release account. Install root-owned outside both trees."""

import http.client
import json
from pathlib import Path
import pwd
import subprocess
import sys
import time

UNIT = "agent-signet.service"
CURRENT = Path("/srv/signet/current")


def systemctl(*args):
    return subprocess.run(
        ["/usr/bin/systemctl", *args, UNIT], stdin=subprocess.DEVNULL, capture_output=True,
        env={"PATH": "/usr/bin:/bin"}, text=True, check=True, timeout=20,
    ).stdout.strip()


def check_unit():
    fields = dict(line.split("=", 1) for line in systemctl(
        "show", "-p", "User,WorkingDirectory,NoNewPrivileges"
    ).splitlines())
    if (fields.get("User") != "signet-hub" or fields.get("NoNewPrivileges") != "yes"
            or fields.get("WorkingDirectory") != str(CURRENT)):
        raise RuntimeError("Requires an unprivileged signet-hub unit using /srv/signet/current")
    return pwd.getpwnam("signet-hub").pw_uid


def healthy(uid):
    pid = int(systemctl("show", "--value", "-p", "MainPID"))
    proc = Path("/proc") / str(pid)
    if pid <= 1 or not uid or proc.stat().st_uid != uid or not (proc / "cwd").samefile(CURRENT):
        return False
    conn = http.client.HTTPConnection("127.0.0.1", 8787, timeout=1)
    try:
        conn.request("GET", "/healthz")
        response = conn.getresponse()
        info = json.loads(response.read(8192))
        return response.status == 200 and info["status"] == "ok" and info["service"] == "agent-signet"
    finally:
        conn.close()


def main():
    if sys.argv[1:] not in ([], ["--check"]):
        raise SystemExit("Only --check is accepted")
    uid = check_unit()
    if not uid:
        raise RuntimeError("The Hub must not run as root")
    if sys.argv[1:]:
        if not healthy(uid):
            raise RuntimeError("The running Hub does not match the selected release")
        return
    systemctl("restart")
    for _ in range(24):
        try:
            if healthy(uid):
                return
        except (OSError, http.client.HTTPException, ValueError, KeyError):
            pass
        time.sleep(0.25)
    raise RuntimeError("Signet failed its startup check")


if __name__ == "__main__":
    main()
