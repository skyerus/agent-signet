#!/usr/bin/env python3
"""Zero-dependency stdio-to-Streamable-HTTP MCP bridge for Agent Signet."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


def main() -> int:
    for stream in (sys.stdin, sys.stdout):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass
    hub_url = (os.environ.get("SIGNET_URL") or os.environ.get("AGENT_HUB_URL") or "http://127.0.0.1:8787").rstrip("/")
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    try:
        from agent_signet.token_store import resolve_agent_token

        token = resolve_agent_token()
    except Exception:
        token = (os.environ.get("SIGNET_TOKEN") or os.environ.get("AGENT_HUB_TOKEN") or "").strip()
        if not token:
            tok_file = (os.environ.get("SIGNET_TOKEN_FILE") or os.environ.get("AGENT_HUB_TOKEN_FILE") or "").strip()
            if tok_file and Path(tok_file).expanduser().is_file():
                token = Path(tok_file).expanduser().read_text("utf-8").strip()
    if not token:
        print("SIGNET_TOKEN, SIGNET_TOKEN_KEYCHAIN, or SIGNET_TOKEN_FILE is required", file=sys.stderr)
        return 1

    from agent_signet.http_pool import HTTPConnectionPool

    pool = HTTPConnectionPool(max_per_host=4, idle_ttl_seconds=60.0)
    endpoint = f"{hub_url}/mcp"
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": f"Bearer {token}",
    }
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            rpc_id = None
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    rpc_id = parsed.get("id")
                    if "id" not in parsed or rpc_id is None or str(parsed.get("method") or "").startswith("notifications/"):
                        continue
            except Exception:
                pass
            try:
                resp = pool.request(
                    endpoint,
                    method="POST",
                    headers=headers,
                    body=line.encode("utf-8"),
                    timeout=200,
                )
                body = resp.body.decode("utf-8").strip()
                if body:
                    sys.stdout.write(body + "\n")
                    sys.stdout.flush()
            except urllib.error.HTTPError as exc:
                err_body = exc.read().decode("utf-8", errors="replace")
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": f"HTTP {exc.code}: {err_body}"}}) + "\n")
                sys.stdout.flush()
            except Exception as exc:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": str(exc)}}) + "\n")
                sys.stdout.flush()
    finally:
        pool.close_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
