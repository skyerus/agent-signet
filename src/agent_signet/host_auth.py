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
import threading
import time
from pathlib import Path
from typing import Mapping

HEADER = "X-Signet-Host"
MAX_SKEW = 60
MAX_BODY_READ_SECONDS = 180
_PROOF = re.compile(r"v1:(\d{10}):([a-f0-9]{32}):([a-f0-9]{64})", re.ASCII)
_TICKET = re.compile(r"[0-9a-f]{64}", re.ASCII)
_KEY_CACHE_LOCK = threading.Lock()
_KEY_CACHE: dict[str, tuple[int, int, bytes]] = {}


def _mac(key: bytes, path: str, body: bytes, timestamp: int, nonce: str) -> str:
    prefix = f"signet-host-v1\nPOST\n{path}\n{timestamp}\n{nonce}\n".encode("ascii")
    mac = hmac.new(key, prefix, hashlib.sha256)
    mac.update(body)
    return mac.hexdigest()


def execution_key(code: str, ticket: str) -> str:
    """Bind the host's fresh handoff to the exact snippet that the bridge executes."""
    if not _TICKET.fullmatch(ticket):
        raise ValueError("Invalid Signet execution ticket")
    return "call:" + hashlib.sha256(bytes.fromhex(ticket) + code.encode("utf-8")).hexdigest()


def _candidate_host_key_cred_names(cred_dir: Path, env: Mapping[str, str] | None = None) -> list[str]:
    """Derive deterministic systemd credential name candidates from token cred or Hermes profile."""
    src = os.environ if env is None else env
    cands: list[str] = []

    def _add(name: str) -> None:
        if name and name not in cands:
            cands.append(name)

    def _add_slug_variants(slug: str) -> None:
        clean = slug.strip()
        if not clean:
            return
        _add(f"signet-host-key-{clean}")
        if not clean.startswith("vps-"):
            _add(f"signet-host-key-vps-{clean}")
        if not clean.startswith(("vps-hermes-", "hermes-")):
            _add(f"signet-host-key-vps-hermes-{clean}")
            _add(f"signet-host-key-hermes-{clean}")

    tok_cred = (src.get("SIGNET_TOKEN_CREDENTIAL") or "").strip()
    if tok_cred and "/" not in tok_cred and "\\" not in tok_cred and ".." not in tok_cred:
        if tok_cred.startswith("signet-host-key-"):
            _add(tok_cred)
        elif tok_cred.startswith("signet-"):
            _add_slug_variants(tok_cred[len("signet-") :])
        else:
            _add_slug_variants(tok_cred)

    hermes_home = (src.get("HERMES_HOME") or "").strip()
    if hermes_home:
        hp = Path(hermes_home).expanduser()
        slug = hp.name if (hp.parent.name == "profiles" and hp.name) else "main"
        _add_slug_variants(slug)

    for cand in cands:
        if (cred_dir / cand).is_file():
            return [cand]

    # Single-agent systemd unit fallback: if exactly one host key credential is mounted, use it unambiguously.
    try:
        mounted = sorted(
            p.name
            for p in cred_dir.iterdir()
            if p.name.startswith("signet-host-key-") and p.is_file()
        )
    except OSError:
        mounted = []
    if len(mounted) == 1:
        return mounted
    return []


def _resolve_host_key_path(env: Mapping[str, str] | None = None) -> Path | None:
    src = os.environ if env is None else env
    filename = (src.get("SIGNET_HOST_KEY_FILE") or "").strip()
    if filename:
        return Path(filename).expanduser()
    cred_dir = (src.get("CREDENTIALS_DIRECTORY") or "").strip()
    if not cred_dir:
        return None
    cdir_path = Path(cred_dir)
    cred_name = (src.get("SIGNET_HOST_KEY_CREDENTIAL") or "").strip()
    if cred_name:
        if "/" in cred_name or "\\" in cred_name or ".." in cred_name:
            raise ValueError("Invalid Signet host key credential name")
        cred_path = cdir_path / cred_name
        if not cred_path.is_file():
            return None
        return cred_path
    for cand in _candidate_host_key_cred_names(cdir_path, env=src):
        cred_path = cdir_path / cand
        if cred_path.is_file():
            return cred_path
    return None


def _load_host_key(env: Mapping[str, str] | None = None) -> bytes | None:
    """Load the 32-byte host signing key from SIGNET_HOST_KEY_FILE or systemd CREDENTIALS_DIRECTORY (mtime-cached)."""
    path = _resolve_host_key_path(env=env)
    if path is None:
        return None
    path_str = str(path)
    st = path.stat()
    with _KEY_CACHE_LOCK:
        cached = _KEY_CACHE.get(path_str)
        if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2]
    raw = path.read_text("ascii").strip()
    key = bytes.fromhex(raw)
    if len(key) != 32:
        raise ValueError("Invalid Signet host key")
    with _KEY_CACHE_LOCK:
        _KEY_CACHE[path_str] = (st.st_mtime_ns, st.st_size, key)
    return key


def has_host_key(env: Mapping[str, str] | None = None) -> bool:
    """Return True if a host signing key path or systemd credential is configured."""
    src = os.environ if env is None else env
    if (src.get("SIGNET_HOST_KEY_FILE") or "").strip():
        return True
    try:
        return _resolve_host_key_path(env=src) is not None
    except ValueError:
        return False


def sign_proof(key: bytes, path: str, body: bytes) -> str:
    """Sign exact request bytes for a scoped path using a 32-byte key."""
    if len(key) != 32:
        raise ValueError("Invalid Signet host key")
    stamp, nonce = int(time.time()), secrets.token_hex(16)
    return f"v1:{stamp}:{nonce}:{_mac(key, path, body, stamp, nonce)}"


def host_headers(path: str, body: bytes, *, env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Sign the exact bytes being sent. No fallback to the agent token."""
    key = _load_host_key(env=env)
    if key is None:
        return {}
    return {HEADER: sign_proof(key, path, body)}


def verify_proof_detailed(
    key: bytes,
    path: str,
    body: bytes,
    proof: str,
    *,
    now: int | None = None,
    received_at: int | None = None,
) -> tuple[tuple[str, int] | None, str]:
    """Verify host proof and return `((nonce, expires_at), '')` or `(None, reason_code)`.

    When `received_at` (captured when request headers arrived, before reading a
    potentially large body) is supplied, timestamp skew is checked against
    `received_at` while bounding total body read duration by `MAX_BODY_READ_SECONDS`,
    and the nonce expiry extends `MAX_SKEW` beyond completion so slow uploads
    cannot false-fail skew or weaken replay protection.
    """
    fields = _PROOF.fullmatch(proof)
    if not fields:
        return None, "malformed_proof"
    timestamp, nonce, signature = fields.groups()
    stamp = int(timestamp)
    finish_ts = int(time.time()) if now is None else int(now)
    check_ts = int(received_at) if received_at is not None else finish_ts
    skew = check_ts - stamp
    if abs(skew) > MAX_SKEW:
        return None, f"expired_or_skew (delta={skew:+d}s, max={MAX_SKEW}s)"
    if received_at is not None:
        read_elapsed = finish_ts - check_ts
        if read_elapsed > MAX_BODY_READ_SECONDS:
            return None, f"body_read_timeout (read={read_elapsed}s, max={MAX_BODY_READ_SECONDS}s)"
    if not hmac.compare_digest(_mac(key, path, body, stamp, nonce), signature):
        return None, "invalid_signature"
    return (nonce, max(stamp + MAX_SKEW, finish_ts + MAX_SKEW)), ""


def verify_proof(key: bytes, path: str, body: bytes, proof: str) -> tuple[str, int] | None:
    """Return the nonce and expiry for atomic consumption only after authentication."""
    parsed, _ = verify_proof_detailed(key, path, body, proof)
    return parsed
