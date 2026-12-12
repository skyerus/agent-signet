"""Authenticate intent from an isolated harness, independently of the MCP bearer.

Only the protected host and Hub have the per-agent key. Never install the key
in the agent's shell, workspace, MCP arguments, or shared login keychain.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time
from pathlib import Path

HEADER = "X-Signet-Host"
MAX_SKEW = 60
_PROOF = re.compile(r"v1:(\d{10}):([a-f0-9]{32}):([a-f0-9]{64})", re.ASCII)


def _mac(key: bytes, path: str, body: bytes, timestamp: int, nonce: str) -> str:
    prefix = f"signet-host-v1\nPOST\n{path}\n{timestamp}\n{nonce}\n".encode("ascii")
    return hmac.new(key, prefix + body, hashlib.sha256).hexdigest()


def execution_key(code: str, ticket: str) -> str:
    """Bind the host's fresh handoff to the exact snippet that the bridge executes."""
    if not re.fullmatch("[0-9a-f]{64}", ticket):
        raise ValueError("Invalid Signet execution ticket")
    return "call:" + hashlib.sha256(bytes.fromhex(ticket) + code.encode("utf-8")).hexdigest()


def host_headers(path: str, body: bytes) -> dict[str, str]:
    """Sign the exact bytes being sent. No fallback to the agent token."""
    filename = os.environ.get("SIGNET_HOST_KEY_FILE")
    if not filename:
        return {}
    key = bytes.fromhex(Path(filename).expanduser().read_text("ascii").strip())
    return {HEADER: sign_proof(key, path, body)}


def sign_proof(key: bytes, path: str, body: bytes) -> str:
    if len(key) != 32:
        raise ValueError("Invalid Signet host key")
    stamp, nonce = int(time.time()), secrets.token_hex(16)
    return f"v1:{stamp}:{nonce}:{_mac(key, path, body, stamp, nonce)}"


def verify_proof(key: bytes, path: str, body: bytes, proof: str) -> tuple[str, int] | None:
    """Return the nonce and expiry for atomic consumption only after authentication."""
    fields = _PROOF.fullmatch(proof)
    if not fields:
        return None
    timestamp, nonce, signature = fields.groups()
    stamp = int(timestamp)
    if abs(int(time.time()) - stamp) > MAX_SKEW:
        return None
    if not hmac.compare_digest(_mac(key, path, body, stamp, nonce), signature):
        return None
    return nonce, stamp + MAX_SKEW
