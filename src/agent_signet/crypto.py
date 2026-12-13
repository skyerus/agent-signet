"""Cryptographic utilities: authenticated encryption at rest, token hashing, canonical hashes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Any


def canonical_json(obj: Any) -> str:
    """Deterministic JSON serialization for hashing tool arguments."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def hash_token(token: str) -> str:
    """One-way SHA-256 hash for storing agent bearer tokens safely."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_agent_token(prefix: str = "asig") -> str:
    """Generate a high-entropy revocable bearer token for an agent."""
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def compute_call_fingerprint(agent_id: str, canonical_tool_uri: str, tool_args: dict[str, Any]) -> str:
    """Compute a deterministic fingerprint binding a single-use lease to exact call args."""
    payload = canonical_json({"agent_id": agent_id, "tool_uri": canonical_tool_uri, "tool_args": tool_args})
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def load_or_create_master_key(key_path: Path, env_var: str = "SIGNET_MASTER_KEY") -> bytes:
    """Load 32-byte master key from env or a 0600 keyfile (creating it if absent)."""
    env_val = os.environ.get(env_var, "").strip()
    if env_val:
        try:
            raw = base64.urlsafe_b64decode(env_val.encode("ascii"))
            if len(raw) == 32:
                return raw
        except Exception:
            pass
        return hashlib.sha256(env_val.encode("utf-8")).digest()

    if key_path.exists():
        raw = base64.urlsafe_b64decode(key_path.read_text("ascii").strip().encode("ascii"))
        if len(raw) != 32:
            raise ValueError(f"Invalid master key length in {key_path}")
        return raw

    key_path.parent.mkdir(parents=True, exist_ok=True)
    raw = secrets.token_bytes(32)
    encoded = base64.urlsafe_b64encode(raw).decode("ascii")
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, (encoded + "\n").encode("ascii"))
    finally:
        os.close(fd)
    return raw


class SecretBox:
    """Authenticated encryption at rest (AES-256-GCM if cryptography is installed, else EtM-SHA256)."""

    def __init__(self, master_key: bytes) -> None:
        if len(master_key) != 32:
            raise ValueError("master_key must be exactly 32 bytes")
        self._master_key = master_key
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore

            self._aesgcm = AESGCM(master_key)
        except Exception:
            self._aesgcm = None

    def host_key(self, token_hash: str) -> bytes:
        """Domain-separated key for one bearer generation, never the vault key."""
        return hmac.digest(self._master_key, b"signet-host-key-v1:" + token_hash.encode("ascii"), "sha256")

    def encrypt_json(self, data: dict[str, Any]) -> str:
        plaintext = canonical_json(data).encode("utf-8")
        if self._aesgcm is not None:
            nonce = secrets.token_bytes(12)
            ct = self._aesgcm.encrypt(nonce, plaintext, b"agent-signet-v1")
            return "gcm1:" + base64.urlsafe_b64encode(nonce + ct).decode("ascii")

        nonce = secrets.token_bytes(16)
        enc_key = hmac.digest(self._master_key, b"enc:" + nonce, "sha256")
        mac_key = hmac.digest(self._master_key, b"mac:" + nonce, "sha256")
        keystream = self._sha256_keystream(enc_key, nonce, len(plaintext))
        ct = self._xor_bytes(plaintext, keystream)
        tag = hmac.digest(mac_key, b"etm1:" + nonce + ct, "sha256")
        return "etm1:" + base64.urlsafe_b64encode(nonce + tag + ct).decode("ascii")

    def decrypt_json(self, token: str) -> dict[str, Any]:
        if token.startswith("gcm1:"):
            if self._aesgcm is None:
                raise RuntimeError("Encrypted with AES-GCM but 'cryptography' package is unavailable")
            blob = base64.urlsafe_b64decode(token[5:].encode("ascii"))
            nonce, ct = blob[:12], blob[12:]
            pt = self._aesgcm.decrypt(nonce, ct, b"agent-signet-v1")
            return json.loads(pt.decode("utf-8"))

        if token.startswith("etm1:"):
            blob = base64.urlsafe_b64decode(token[5:].encode("ascii"))
            if len(blob) < 48:
                raise ValueError("Corrupted ciphertext")
            nonce, tag, ct = blob[:16], blob[16:48], blob[48:]
            enc_key = hmac.digest(self._master_key, b"enc:" + nonce, "sha256")
            mac_key = hmac.digest(self._master_key, b"mac:" + nonce, "sha256")
            expected = hmac.digest(mac_key, b"etm1:" + nonce + ct, "sha256")
            if not hmac.compare_digest(tag, expected):
                raise ValueError("MAC verification failed — wrong master key or tampered data")
            keystream = self._sha256_keystream(enc_key, nonce, len(ct))
            pt = self._xor_bytes(ct, keystream)
            return json.loads(pt.decode("utf-8"))

        raise ValueError("Unknown ciphertext envelope format")

    @staticmethod
    def _xor_bytes(a: bytes, b: bytes) -> bytes:
        n = len(a)
        if n == 0:
            return b""
        return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(n, "big")

    @staticmethod
    def _sha256_keystream(key: bytes, nonce: bytes, length: int) -> bytes:
        if length <= 0:
            return b""
        blocks = (length + 31) // 32
        digest = hmac.digest
        out = b"".join(digest(key, nonce + counter.to_bytes(8, "big"), "sha256") for counter in range(blocks))
        return out[:length]
