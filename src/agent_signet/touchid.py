"""Zero-dependency NIST P-256 (secp256r1) ECDSA verification and Touch ID challenge manager.

Verifies Apple Secure Enclave (`kSecAttrKeyTypeECSECPrimeRandom`, 256-bit,
`ecdsaSignatureMessageX962SHA256`) ASN.1 DER signatures in pure Python stdlib so the
Signet Hub remains 100% zero-dependency.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

# NIST P-256 (secp256r1) domain parameters (FIPS 186-4)
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = (_P - 3)
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_G = (_GX, _GY)


def _is_on_curve(pt: tuple[int, int] | None) -> bool:
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < _P and 0 <= y < _P):
        return False
    return (y * y - (x * x * x + _A * x + _B)) % _P == 0


def _point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = ((3 * x1 * x1 + _A) * pow((2 * y1) % _P, -1, _P)) % _P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _P, -1, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _scalar_mult(k: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    k %= _N
    if k == 0:
        return None
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    while k:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def _parse_der_ecdsa_sig(der: bytes) -> tuple[int, int] | None:
    """Strictly parse ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`."""
    if len(der) < 8 or der[0] != 0x30:
        return None
    seq_len = der[1]
    if seq_len & 0x80:
        return None  # P-256 DER signatures are at most ~72 bytes (<128)
    if len(der) != 2 + seq_len:
        return None
    idx = 2
    vals: list[int] = []
    for _ in range(2):
        if idx + 2 > len(der) or der[idx] != 0x02:
            return None
        ilen = der[idx + 1]
        if ilen <= 0 or (ilen & 0x80) or idx + 2 + ilen > len(der):
            return None
        raw = der[idx + 2 : idx + 2 + ilen]
        # Reject negative integers or non-minimal leading zero padding
        if raw[0] & 0x80:
            return None
        if len(raw) > 1 and raw[0] == 0x00 and not (raw[1] & 0x80):
            return None
        vals.append(int.from_bytes(raw, "big"))
        idx += 2 + ilen
    if idx != len(der):
        return None
    return vals[0], vals[1]


def verify_p256_ecdsa_sha256(pubkey_hex: str, message: bytes, signature_der_hex: str) -> bool:
    """Verify a NIST P-256 ECDSA-SHA256 ASN.1 DER signature against an uncompressed 65-byte key (`04 || X || Y`)."""
    try:
        pub = bytes.fromhex(pubkey_hex.strip())
        der = bytes.fromhex(signature_der_hex.strip())
    except ValueError:
        return False
    if len(pub) != 65 or pub[0] != 0x04:
        return False
    qx = int.from_bytes(pub[1:33], "big")
    qy = int.from_bytes(pub[33:65], "big")
    q = (qx, qy)
    if not _is_on_curve(q):
        return False
    parsed = _parse_der_ecdsa_sig(der)
    if parsed is None:
        return False
    r, s = parsed
    if not (1 <= r < _N and 1 <= s < _N):
        return False

    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, _N)
    u1 = (z * w) % _N
    u2 = (r * w) % _N
    pt = _point_add(_scalar_mult(u1, _G), _scalar_mult(u2, q))
    if pt is None:
        return False
    return (pt[0] % _N) == r


def canonical_args_sha256(tool_args: dict[str, Any]) -> str:
    raw = json.dumps(tool_args, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class TouchIdChallenge:
    challenge_id: str
    agent_id: str
    tool_uri: str
    tool_args: dict[str, Any]
    args_sha256: str
    nonce: str
    reason: str
    expires_at: int

    @property
    def payload_to_sign(self) -> bytes:
        return (
            f"signet-touchid-v1\n"
            f"{self.challenge_id}\n"
            f"{self.agent_id}\n"
            f"{self.tool_uri}\n"
            f"{self.args_sha256}\n"
            f"{self.nonce}\n"
            f"{self.expires_at}"
        ).encode("utf-8")

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "agent_id": self.agent_id,
            "tool_uri": self.tool_uri,
            "args_sha256": self.args_sha256,
            "nonce": self.nonce,
            "reason": self.reason,
            "expires_at": self.expires_at,
            "payload_to_sign": self.payload_to_sign.decode("utf-8"),
        }


class TouchIdChallengeManager:
    """Thread-safe ephemeral store of single-use Touch ID approval challenges."""

    def __init__(self, default_ttl_seconds: float = 60.0) -> None:
        self._ttl = default_ttl_seconds
        self._lock = threading.Lock()
        self._challenges: dict[str, TouchIdChallenge] = {}

    def _prune_locked(self, now: int) -> None:
        dead = [cid for cid, c in self._challenges.items() if c.expires_at <= now]
        for cid in dead:
            self._challenges.pop(cid, None)

    def create(
        self,
        agent_id: str,
        tool_uri: str,
        tool_args: dict[str, Any],
        reason: str,
        *,
        ttl_seconds: float | None = None,
    ) -> TouchIdChallenge:
        now = int(time.time())
        ttl = int(ttl_seconds if ttl_seconds is not None else self._ttl)
        ch = TouchIdChallenge(
            challenge_id="tch_" + secrets.token_hex(12),
            agent_id=agent_id,
            tool_uri=tool_uri,
            tool_args=dict(tool_args),
            args_sha256=canonical_args_sha256(tool_args),
            nonce=secrets.token_hex(16),
            reason=reason,
            expires_at=now + max(10, min(ttl, 300)),
        )
        with self._lock:
            self._prune_locked(now)
            self._challenges[ch.challenge_id] = ch
        return ch

    def verify_and_consume(
        self,
        challenge_id: str,
        agent_id: str,
        signature_der_hex: str,
        *,
        candidate_pubkeys: list[str],
    ) -> tuple[bool, str, TouchIdChallenge | None]:
        now = int(time.time())
        with self._lock:
            self._prune_locked(now)
            ch = self._challenges.get(challenge_id)
            if ch is None:
                return False, "Unknown, already consumed, or expired Touch ID challenge.", None
            if ch.agent_id != agent_id:
                return False, "Challenge does not belong to this agent.", None
            if ch.expires_at <= now:
                self._challenges.pop(challenge_id, None)
                return False, "Touch ID challenge expired.", None
            # Verify signature before consuming only if valid — wait: consume atomically on valid match,
            # or on invalid signature reject without minting a lease.
            matched = any(verify_p256_ecdsa_sha256(pk, ch.payload_to_sign, signature_der_hex) for pk in candidate_pubkeys)
            if not matched:
                return False, "Invalid Touch ID Secure Enclave signature.", None
            self._challenges.pop(challenge_id, None)
            return True, "Touch ID Secure Enclave approval verified.", ch
