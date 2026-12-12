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


def _load_host_key() -> bytes | None:
    """Load the 32-byte host signing key from SIGNET_HOST_KEY_FILE or systemd CREDENTIALS_DIRECTORY."""
    filename = (os.environ.get("SIGNET_HOST_KEY_FILE") or "").strip()
    if filename:
        raw = Path(filename).expanduser().read_text("ascii").strip()
    else:
        cred_name = (os.environ.get("SIGNET_HOST_KEY_CREDENTIAL") or "").strip()
        cred_dir = (os.environ.get("CREDENTIALS_DIRECTORY") or "").strip()
        if not cred_name or not cred_dir:
            return None
        if "/" in cred_name or "\\" in cred_name or ".." in cred_name:
            raise ValueError("Invalid Signet host key credential name")
        cred_path = Path(cred_dir) / cred_name
        if not cred_path.is_file():
            return None
        raw = cred_path.read_text("ascii").strip()
    key = bytes.fromhex(raw)
    if len(key) != 32:
        raise ValueError("Invalid Signet host key")
    return key


def has_host_key() -> bool:
    """Return True if a host signing key path or systemd credential is configured."""
    if (os.environ.get("SIGNET_HOST_KEY_FILE") or "").strip():
        return True
    cred_name = (os.environ.get("SIGNET_HOST_KEY_CREDENTIAL") or "").strip()
    cred_dir = (os.environ.get("CREDENTIALS_DIRECTORY") or "").strip()
    return bool(cred_name and cred_dir and (Path(cred_dir) / cred_name).is_file())


def host_headers(path: str, body: bytes) -> dict[str, str]:
    """Sign the exact bytes being sent. No fallback to the agent token."""
    key = _load_host_key()
    if key is None:
        return {}
    stamp, nonce = int(time.time()), secrets.token_hex(16)
    return {HEADER: f"v1:{stamp}:{nonce}:{_mac(key, path, body, stamp, nonce)}"}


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
