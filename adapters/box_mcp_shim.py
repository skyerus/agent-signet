#!/usr/bin/env python3
"""
Agent Signet — Zero-secret MCP stdio-to-host-bridge shim for isolated containers (`signet-box`).

Lives inside the isolated container/VM where the agent runs in dangerous mode. Holds ZERO
Signet bearer tokens, ZERO host signing keys, and ZERO Hub URLs — it simply forwards JSON-RPC
stdio lines to the per-session Host MCP Bridge over either a mounted Unix socket or an
authenticated per-container TCP bridge on `host.docker.internal`.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading


def _connect() -> socket.socket:
    unix_path = (os.environ.get("SIGNET_BOX_MCP_UNIX") or "").strip()
    if unix_path:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(unix_path)
        return sock

    host = (os.environ.get("SIGNET_BOX_MCP_HOST") or "host.docker.internal").strip()
    port = int(os.environ.get("SIGNET_BOX_MCP_PORT") or "0")
    pipe_secret = (os.environ.get("SIGNET_BOX_PIPE_SECRET") or "").strip()
    if not port or not pipe_secret:
        raise RuntimeError("SIGNET_BOX_MCP_UNIX or (SIGNET_BOX_MCP_HOST, SIGNET_BOX_MCP_PORT, SIGNET_BOX_PIPE_SECRET) is required.")
    sock = socket.create_connection((host, port), timeout=15)
    sock.settimeout(None)
    hello = json.dumps({"signet_box_hello": pipe_secret}, ensure_ascii=True) + "\n"
    sock.sendall(hello.encode("utf-8"))
    return sock


def main() -> int:
    sock = _connect()
    reader = sock.makefile("rb")
    writer = sock.makefile("wb")

    def _pump_from_host() -> None:
        try:
            for line in reader:
                if not line:
                    break
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
        except OSError:
            pass

    t = threading.Thread(target=_pump_from_host, daemon=True)
    t.start()

    try:
        for line in sys.stdin.buffer:
            if not line:
                break
            writer.write(line)
            writer.flush()
    except (BrokenPipeError, OSError):
        pass
    finally:
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        t.join(timeout=2.0)
        try:
            sock.close()
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
