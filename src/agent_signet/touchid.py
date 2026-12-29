"""Zero-dependency NIST P-256 (secp256r1) ECDSA verification and Touch ID challenge manager.

Verifies Apple Secure Enclave (`kSecAttrKeyTypeECSECPrimeRandom`, 256-bit,
`ecdsaSignatureMessageX962SHA256`) ASN.1 DER signatures in pure Python stdlib so the
Signet Hub remains 100% zero-dependency.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

DEFAULT_TOUCHID_TIMEOUT = 180.0
MIN_TOUCHID_TIMEOUT = 10.0
MAX_TOUCHID_TIMEOUT = 600.0


def resolve_touchid_timeout(default: float = DEFAULT_TOUCHID_TIMEOUT) -> float:
    """Resolve Touch ID prompt/challenge timeout from SIGNET_TOUCHID_TIMEOUT (default 180s, clamped 10..600s)."""
    raw = (os.environ.get("SIGNET_TOUCHID_TIMEOUT") or "").strip()
    if raw:
        try:
            val = float(raw)
        except ValueError:
            val = float(default)
    else:
        val = float(default)
    return max(MIN_TOUCHID_TIMEOUT, min(val, MAX_TOUCHID_TIMEOUT))

# NIST P-256 (secp256r1) domain parameters (FIPS 186-4)
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = (_P - 3)
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_G = (_GX, _GY)

try:
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature  # type: ignore
    from cryptography.hazmat.primitives import hashes as _crypto_hashes  # type: ignore
    from cryptography.hazmat.primitives.asymmetric import ec as _crypto_ec  # type: ignore

    _HAS_CRYPTOGRAPHY_P256 = True
    _CRYPTO_SECP256R1 = _crypto_ec.SECP256R1()
    _CRYPTO_ECDSA_SHA256 = _crypto_ec.ECDSA(_crypto_hashes.SHA256())
except Exception:
    _HAS_CRYPTOGRAPHY_P256 = False
    _CryptoInvalidSignature = Exception  # type: ignore
    _crypto_ec = None  # type: ignore
    _CRYPTO_SECP256R1 = None
    _CRYPTO_ECDSA_SHA256 = None

_PUBKEY_CACHE_LOCK = threading.Lock()
_CRYPTO_PUBKEY_CACHE: dict[str, Any] = {}
_CURVE_POINT_CACHE: dict[str, tuple[int, int] | None] = {}


def _is_on_curve(pt: tuple[int, int] | None) -> bool:
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < _P and 0 <= y < _P):
        return False
    return (y * y - (x * x * x + _A * x + _B)) % _P == 0


def _jac_double(pt: tuple[int, int, int] | None) -> tuple[int, int, int] | None:
    """Jacobian doubling on y^2 = x^3 - 3x + b (zero modular inversions)."""
    if pt is None:
        return None
    x1, y1, z1 = pt
    if y1 == 0 or z1 == 0:
        return None
    p = _P
    z1z1 = (z1 * z1) % p
    y1y1 = (y1 * y1) % p
    s = (4 * x1 * y1y1) % p
    # a = -3 => 3*x1^2 + a*z1^4 = 3*(x1 - z1^2)*(x1 + z1^2)
    m = (3 * (x1 - z1z1) * (x1 + z1z1)) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * y1y1 * y1y1) % p
    z3 = (2 * y1 * z1) % p
    return (x3, y3, z3)


def _jac_add(p1: tuple[int, int, int] | None, p2: tuple[int, int, int] | None) -> tuple[int, int, int] | None:
    """Jacobian point addition (zero modular inversions)."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    p = _P
    z1z1 = (z1 * z1) % p
    z2z2 = (z2 * z2) % p
    u1 = (x1 * z2z2) % p
    u2 = (x2 * z1z1) % p
    s1 = (y1 * z2 * z2z2) % p
    s2 = (y2 * z1 * z1z1) % p
    if u1 == u2:
        if s1 != s2:
            return None
        return _jac_double(p1)
    h = (u2 - u1) % p
    hh = (h * h) % p
    hhh = (h * hh) % p
    r = (s2 - s1) % p
    v = (u1 * hh) % p
    x3 = (r * r - hhh - 2 * v) % p
    y3 = (r * (v - x3) - s1 * hhh) % p
    z3 = (h * z1 * z2) % p
    return (x3, y3, z3)


def _jac_add_affine(p1: tuple[int, int, int] | None, p2: tuple[int, int]) -> tuple[int, int, int] | None:
    """Mixed Jacobian + affine (z2 = 1) point addition (faster than full Jacobian)."""
    if p1 is None:
        return (p2[0], p2[1], 1)
    x1, y1, z1 = p1
    if z1 == 0:
        return (p2[0], p2[1], 1)
    x2, y2 = p2
    p = _P
    z1z1 = (z1 * z1) % p
    u2 = (x2 * z1z1) % p
    s2 = (y2 * z1 * z1z1) % p
    if x1 == u2:
        if y1 != s2:
            return None
        return _jac_double(p1)
    h = (u2 - x1) % p
    hh = (h * h) % p
    hhh = (h * hh) % p
    r = (s2 - y1) % p
    v = (x1 * hh) % p
    x3 = (r * r - hhh - 2 * v) % p
    y3 = (r * (v - x3) - y1 * hhh) % p
    z3 = (h * z1) % p
    return (x3, y3, z3)


def _jac_to_affine(pt: tuple[int, int, int] | None) -> tuple[int, int] | None:
    if pt is None:
        return None
    x, y, z = pt
    if z == 0:
        return None
    if z == 1:
        return (x, y)
    p = _P
    z_inv = pow(z, -1, p)
    z_inv2 = (z_inv * z_inv) % p
    return ((x * z_inv2) % p, (y * z_inv2 * z_inv) % p)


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
    res: tuple[int, int, int] | None = None
    for bit in range(k.bit_length() - 1, -1, -1):
        res = _jac_double(res)
        if (k >> bit) & 1:
            res = _jac_add_affine(res, pt)
    return _jac_to_affine(res)


def _shamir_mult(u1: int, p1: tuple[int, int], u2: int, p2: tuple[int, int]) -> tuple[int, int] | None:
    """Compute u1*p1 + u2*p2 using Shamir's trick in Jacobian coordinates (single inversion)."""
    u1 %= _N
    u2 %= _N
    if u1 == 0 and u2 == 0:
        return None
    if u1 == 0:
        return _scalar_mult(u2, p2)
    if u2 == 0:
        return _scalar_mult(u1, p1)
    p12 = _point_add(p1, p2)
    res: tuple[int, int, int] | None = None
    bits = max(u1.bit_length(), u2.bit_length())
    for bit in range(bits - 1, -1, -1):
        res = _jac_double(res)
        b1 = (u1 >> bit) & 1
        b2 = (u2 >> bit) & 1
        if b1 and b2:
            if p12 is not None:
                res = _jac_add_affine(res, p12)
        elif b1:
            res = _jac_add_affine(res, p1)
        elif b2:
            res = _jac_add_affine(res, p2)
    return _jac_to_affine(res)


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


def _parse_pubkey_point(pubkey_hex: str) -> tuple[int, int] | None:
    clean = pubkey_hex.strip().lower()
    with _PUBKEY_CACHE_LOCK:
        if clean in _CURVE_POINT_CACHE:
            return _CURVE_POINT_CACHE[clean]
    try:
        pub = bytes.fromhex(clean)
    except ValueError:
        return None
    if len(pub) != 65 or pub[0] != 0x04:
        return None
    q = (int.from_bytes(pub[1:33], "big"), int.from_bytes(pub[33:65], "big"))
    res = q if _is_on_curve(q) else None
    with _PUBKEY_CACHE_LOCK:
        if len(_CURVE_POINT_CACHE) > 256:
            _CURVE_POINT_CACHE.clear()
        _CURVE_POINT_CACHE[clean] = res
    return res


def _get_crypto_pubkey(pubkey_hex: str) -> Any | None:
    if not _HAS_CRYPTOGRAPHY_P256 or _crypto_ec is None or _CRYPTO_SECP256R1 is None:
        return None
    clean = pubkey_hex.strip().lower()
    with _PUBKEY_CACHE_LOCK:
        if clean in _CRYPTO_PUBKEY_CACHE:
            return _CRYPTO_PUBKEY_CACHE[clean]
    try:
        pub = bytes.fromhex(clean)
        if len(pub) != 65 or pub[0] != 0x04:
            return None
        key_obj = _crypto_ec.EllipticCurvePublicKey.from_encoded_point(_CRYPTO_SECP256R1, pub)
    except Exception:
        key_obj = None
    with _PUBKEY_CACHE_LOCK:
        if len(_CRYPTO_PUBKEY_CACHE) > 256:
            _CRYPTO_PUBKEY_CACHE.clear()
        _CRYPTO_PUBKEY_CACHE[clean] = key_obj
    return key_obj


def verify_p256_ecdsa_sha256(pubkey_hex: str, message: bytes, signature_der_hex: str) -> bool:
    """Verify a NIST P-256 ECDSA-SHA256 ASN.1 DER signature against an uncompressed 65-byte key (`04 || X || Y`)."""
    try:
        der = bytes.fromhex(signature_der_hex.strip())
    except ValueError:
        return False
    parsed = _parse_der_ecdsa_sig(der)
    if parsed is None:
        return False
    r, s = parsed
    if not (1 <= r < _N and 1 <= s < _N):
        return False

    if _HAS_CRYPTOGRAPHY_P256:
        crypto_key = _get_crypto_pubkey(pubkey_hex)
        if crypto_key is None:
            return False
        try:
            crypto_key.verify(der, message, _CRYPTO_ECDSA_SHA256)
            return True
        except _CryptoInvalidSignature:
            return False
        except Exception:
            return False

    q = _parse_pubkey_point(pubkey_hex)
    if q is None:
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, _N)
    u1 = (z * w) % _N
    u2 = (r * w) % _N
    pt = _shamir_mult(u1, _G, u2, q)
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

    def __init__(self, default_ttl_seconds: float | None = None) -> None:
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
        base_ttl = ttl_seconds if ttl_seconds is not None else (self._ttl if self._ttl is not None else resolve_touchid_timeout())
        ttl = int(base_ttl)
        ch = TouchIdChallenge(
            challenge_id="tch_" + secrets.token_hex(12),
            agent_id=agent_id,
            tool_uri=tool_uri,
            tool_args=dict(tool_args),
            args_sha256=canonical_args_sha256(tool_args),
            nonce=secrets.token_hex(16),
            reason=reason,
            expires_at=now + max(int(MIN_TOUCHID_TIMEOUT), min(ttl, int(MAX_TOUCHID_TIMEOUT))),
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
        payload = ch.payload_to_sign
        matched = any(verify_p256_ecdsa_sha256(pk, payload, signature_der_hex) for pk in candidate_pubkeys)
        if not matched:
            return False, "Invalid Touch ID Secure Enclave signature.", None
        with self._lock:
            cur = self._challenges.get(challenge_id)
            if cur is not ch or cur.expires_at <= int(time.time()):
                self._challenges.pop(challenge_id, None)
                return False, "Unknown, already consumed, or expired Touch ID challenge.", None
            self._challenges.pop(challenge_id, None)
            return True, "Touch ID Secure Enclave approval verified.", ch


def canonical_agent_policy_payload(
    *,
    agent_id: str,
    assurance_tier: str,
    enforce_lease: bool,
    grants: list[dict[str, Any]],
    nonce: str,
) -> bytes:
    """
    Deterministic payload signed by an enrolled Owner Secure Enclave key.
    One signature simultaneously authorizes the live admin mutation (bound by `nonce`)
    and cryptographically seals the agent's persisted policy row against direct DB tampering.
    """
    grants_canon = json.dumps(grants, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    grants_sha = hashlib.sha256(grants_canon.encode("utf-8")).hexdigest()
    return (
        f"signet-policy-v1\n"
        f"agent={agent_id}\n"
        f"tier={assurance_tier}\n"
        f"enforce_lease={1 if enforce_lease else 0}\n"
        f"grants_sha256={grants_sha}\n"
        f"nonce={nonce}"
    ).encode("utf-8")


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_BATCH_POLICY_AGENTS = 500


def agent_policy_leaf_sha256(
    *,
    agent_id: str,
    assurance_tier: str,
    enforce_lease: bool,
    grants: list[dict[str, Any]],
) -> str:
    """Canonical SHA-256 digest binding a single agent's policy fields inside a batch seal."""
    grants_canon = json.dumps(grants, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    grants_sha = hashlib.sha256(grants_canon.encode("utf-8")).hexdigest()
    leaf = (
        f"signet-policy-leaf-v1\n"
        f"agent={agent_id}\n"
        f"tier={assurance_tier}\n"
        f"enforce_lease={1 if enforce_lease else 0}\n"
        f"grants_sha256={grants_sha}"
    ).encode("utf-8")
    return hashlib.sha256(leaf).hexdigest()


def canonical_batch_agent_policy_payload(
    *,
    entries: list[dict[str, Any]],
    nonce: str,
) -> tuple[bytes, str]:
    """
    Build a deterministic multi-agent policy seal payload signed ONCE by an Owner Touch ID / Passkey.
    Returns `(payload_bytes, canonical_manifest)` where every agent row in the batch stays individually
    tamper-evident against direct SQLite modification.
    """
    if not entries:
        raise ValueError("Batch policy payload requires at least one agent entry.")
    if len(entries) > _MAX_BATCH_POLICY_AGENTS:
        raise ValueError(f"Batch policy payload exceeds max size ({_MAX_BATCH_POLICY_AGENTS}).")
    seen: set[str] = set()
    leaves: list[tuple[str, str]] = []
    for entry in entries:
        aid = str(entry.get("agent_id") or "").strip()
        if not aid or "\n" in aid or "\r" in aid:
            raise ValueError(f"Invalid agent_id for batch policy seal: {aid!r}")
        if aid in seen:
            raise ValueError(f"Duplicate agent_id in batch policy seal: {aid!r}")
        seen.add(aid)
        leaf = agent_policy_leaf_sha256(
            agent_id=aid,
            assurance_tier=str(entry.get("assurance_tier") or "isolated"),
            enforce_lease=bool(entry.get("enforce_lease", True)),
            grants=list(entry.get("grants") or []),
        )
        leaves.append((aid, leaf))
    leaves.sort(key=lambda item: item[0])
    manifest = "\n".join(f"{aid}:{leaf}" for aid, leaf in leaves)
    payload = (
        f"signet-policy-batch-v1\n"
        f"count={len(leaves)}\n"
        f"nonce={nonce}\n"
        f"{manifest}"
    ).encode("utf-8")
    return payload, manifest


def encode_batch_policy_seal_nonce(manifest: str, inner_nonce: str) -> str:
    manifest_b64 = _b64url_encode(manifest.encode("utf-8"))
    return f"batch1:{manifest_b64}|{inner_nonce}"


def decode_batch_policy_seal_nonce(raw: str) -> tuple[str, str] | None:
    if not raw.startswith("batch1:"):
        return None
    rest = raw[len("batch1:") :]
    if "|" not in rest:
        return None
    manifest_b64, inner_nonce = rest.split("|", 1)
    if not manifest_b64 or not inner_nonce:
        return None
    try:
        manifest = _b64url_decode(manifest_b64).decode("utf-8")
    except Exception:
        return None
    if not manifest:
        return None
    return manifest, inner_nonce


def canonical_owner_admin_payload(
    *,
    action: str,
    target_id: str,
    body_sha256: str,
    nonce: str,
) -> bytes:
    """Deterministic payload signed by an Owner Secure Enclave key for non-policy admin actions (e.g. key registration)."""
    return (
        f"signet-admin-v1\n"
        f"action={action}\n"
        f"target={target_id}\n"
        f"body_sha256={body_sha256}\n"
        f"nonce={nonce}"
    ).encode("utf-8")


def canonical_cron_mandate_payload(
    *,
    agent_id: str,
    job_id: str,
    instruction: str,
    allowed_tools: list[str],
    max_writes_per_run: int,
    expires_at: int | None,
    enabled: bool,
    nonce: str,
) -> bytes:
    """Deterministic payload signed by an Owner Touch ID / Passkey to seal a standing cron mandate."""
    tools_norm = sorted({str(t).strip() for t in allowed_tools if str(t).strip()})
    tools_canon = json.dumps(tools_norm, separators=(",", ":"), ensure_ascii=True)
    instr_sha = hashlib.sha256(instruction.strip().encode("utf-8")).hexdigest()
    tools_sha = hashlib.sha256(tools_canon.encode("utf-8")).hexdigest()
    exp_int = int(expires_at) if expires_at is not None else 0
    return (
        f"signet-cron-mandate-v1\n"
        f"agent={agent_id}\n"
        f"job_id={job_id}\n"
        f"instruction_sha256={instr_sha}\n"
        f"allowed_tools_sha256={tools_sha}\n"
        f"max_writes_per_run={int(max_writes_per_run)}\n"
        f"expires_at={exp_int}\n"
        f"enabled={1 if enabled else 0}\n"
        f"nonce={nonce}"
    ).encode("utf-8")


def _b64url_decode(raw: str) -> bytes:
    s = (raw or "").strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    return base64.b64decode(s + ("=" * pad))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def encode_webauthn_seal_nonce(nonce: str, authenticator_data_b64: str, client_data_json_b64: str) -> str:
    auth_clean = _b64url_encode(_b64url_decode(authenticator_data_b64))
    client_clean = _b64url_encode(_b64url_decode(client_data_json_b64))
    return f"webauthn:{auth_clean}.{client_clean}.{nonce}"


def decode_webauthn_seal_nonce(raw: str) -> tuple[str, str, str] | None:
    if not raw.startswith("webauthn:"):
        return None
    parts = raw[len("webauthn:") :].split(".")
    if len(parts) != 3:
        return None
    auth_b64, client_b64, nonce = parts
    if not auth_b64 or not client_b64 or not nonce:
        return None
    return auth_b64, client_b64, nonce


def _validate_webauthn_envelope(
    expected_payload: bytes,
    *,
    authenticator_data_b64: str,
    client_data_json_b64: str,
) -> tuple[bytes | None, str]:
    """Validate WebAuthn assertion envelope once and return the signed message bytes."""
    try:
        auth_data = _b64url_decode(authenticator_data_b64)
        client_raw = _b64url_decode(client_data_json_b64)
        client_obj = json.loads(client_raw.decode("utf-8"))
    except Exception as exc:
        return None, f"Malformed WebAuthn assertion encoding: {exc}"

    if not isinstance(client_obj, dict):
        return None, "Malformed clientDataJSON object."
    if client_obj.get("type") != "webauthn.get":
        return None, f"Unexpected WebAuthn type: {client_obj.get('type')!r}"

    expected_ch = _b64url_encode(hashlib.sha256(expected_payload).digest())
    got_ch = str(client_obj.get("challenge") or "")
    if not hmac.compare_digest(got_ch, expected_ch):
        return None, "WebAuthn challenge does not match expected policy payload."

    origin = str(client_obj.get("origin") or "")
    parsed = urllib.parse.urlparse(origin)
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme == "https":
        if not host:
            return None, "Missing hostname in HTTPS WebAuthn origin."
    elif parsed.scheme == "http":
        if host not in ("localhost", "127.0.0.1"):
            return None, f"Insecure non-localhost HTTP WebAuthn origin rejected: {origin}"
    else:
        return None, f"Unsupported WebAuthn origin scheme: {origin}"

    if len(auth_data) < 37:
        return None, "WebAuthn authenticatorData too short."
    rp_id_hash = auth_data[:32]
    expected_rp_hash = hashlib.sha256(host.encode("utf-8")).digest()
    if not hmac.compare_digest(rp_id_hash, expected_rp_hash):
        return None, "WebAuthn rpIdHash does not match origin host."

    flags = auth_data[32]
    if not (flags & 0x01):
        return None, "WebAuthn User Present (UP) flag not set."
    if not (flags & 0x04):
        return None, "WebAuthn User Verified (UV / Touch ID) flag not set."

    return auth_data + hashlib.sha256(client_raw).digest(), ""


def verify_webauthn_p256_assertion(
    pubkey_hex: str,
    expected_payload: bytes,
    *,
    authenticator_data_b64: str,
    client_data_json_b64: str,
    signature_der_hex: str,
) -> tuple[bool, str]:
    """
    Verify a W3C WebAuthn ES256 (NIST P-256) Passkey assertion bound to `expected_payload`.

    Checks:
      1. `clientDataJSON.type == "webauthn.get"`
      2. `clientDataJSON.challenge == base64url(SHA-256(expected_payload))`
      3. `clientDataJSON.origin` is HTTPS or local (`http://localhost` / `http://127.0.0.1`)
      4. `authenticatorData` rpIdHash == SHA-256(origin hostname)
      5. `authenticatorData` flags have both UP (0x01) and UV (0x04 — biometric/PIN) set
      6. ECDSA-SHA256 P-256 signature over `authenticatorData || SHA-256(clientDataJSON)`
    """
    signed_msg, err = _validate_webauthn_envelope(
        expected_payload,
        authenticator_data_b64=authenticator_data_b64,
        client_data_json_b64=client_data_json_b64,
    )
    if signed_msg is None:
        return False, err
    if not verify_p256_ecdsa_sha256(pubkey_hex, signed_msg, signature_der_hex):
        return False, "Invalid WebAuthn Passkey P-256 signature."
    return True, "WebAuthn Passkey Touch ID verified."


def verify_sealed_agent_policy(
    agent: dict[str, Any],
    owner_keys: list[dict[str, Any]],
) -> tuple[bool, str]:
    """Verify an agent row's persisted `policy_sig_hex` against active enrolled Owner Touch ID / Passkey keys."""
    sig_hex = str(agent.get("policy_sig_hex") or "").strip()
    raw_nonce = str(agent.get("policy_sig_nonce") or "").strip()
    if not sig_hex or not raw_nonce:
        return False, "Agent policy row is missing an Owner Touch ID seal."

    batch_parts = decode_batch_policy_seal_nonce(raw_nonce)
    if batch_parts is not None:
        manifest, inner_nonce = batch_parts
        lines = manifest.split("\n")
        if not lines or len(lines) > _MAX_BATCH_POLICY_AGENTS:
            return False, "Persisted batch agent policy manifest is malformed."
        manifest_map: dict[str, str] = {}
        prev_aid = ""
        for line in lines:
            aid, sep, leaf_hex = line.rpartition(":")
            if not sep or not aid or not _HEX64_RE.fullmatch(leaf_hex):
                return False, "Persisted batch agent policy manifest is malformed."
            if prev_aid and aid <= prev_aid:
                return False, "Persisted batch agent policy manifest is not strictly ordered."
            prev_aid = aid
            manifest_map[aid] = leaf_hex
        agent_id_str = str(agent["id"])
        expected_leaf = manifest_map.get(agent_id_str)
        if not expected_leaf:
            return False, "Persisted batch policy seal does not cover this agent."
        actual_leaf = agent_policy_leaf_sha256(
            agent_id=agent_id_str,
            assurance_tier=str(agent.get("assurance_tier") or "isolated"),
            enforce_lease=bool(agent.get("enforce_lease", True)),
            grants=list(agent.get("grants") or []),
        )
        if not hmac.compare_digest(actual_leaf, expected_leaf):
            return False, "Persisted agent policy signature does not match current grants/tier/lease fields (possible DB tampering)."
        webauthn_parts = decode_webauthn_seal_nonce(inner_nonce)
        effective_nonce = webauthn_parts[2] if webauthn_parts is not None else inner_nonce
        payload = (
            f"signet-policy-batch-v1\n"
            f"count={len(lines)}\n"
            f"nonce={effective_nonce}\n"
            f"{manifest}"
        ).encode("utf-8")
    else:
        webauthn_parts = decode_webauthn_seal_nonce(raw_nonce)
        effective_nonce = webauthn_parts[2] if webauthn_parts is not None else raw_nonce
        payload = canonical_agent_policy_payload(
            agent_id=str(agent["id"]),
            assurance_tier=str(agent.get("assurance_tier") or "isolated"),
            enforce_lease=bool(agent.get("enforce_lease", True)),
            grants=list(agent.get("grants") or []),
            nonce=effective_nonce,
        )

    if webauthn_parts is not None:
        auth_b64, client_b64, _ = webauthn_parts
        signed_msg, _ = _validate_webauthn_envelope(
            payload,
            authenticator_data_b64=auth_b64,
            client_data_json_b64=client_b64,
        )
        if signed_msg is None:
            return False, "Persisted agent policy signature does not match current grants/tier/lease fields (possible DB tampering)."
    else:
        signed_msg = payload

    # Try the recorded signer key_id first to avoid linear scan over all enrolled keys
    hint_key_id = str(agent.get("policy_sig_key_id") or "").strip()
    active_keys = [k for k in owner_keys if k.get("active", True) and k.get("pubkey_hex")]
    if hint_key_id:
        active_keys.sort(key=lambda k: 0 if str(k.get("id") or "") == hint_key_id else 1)

    for k in active_keys:
        pk = str(k.get("pubkey_hex") or "")
        if verify_p256_ecdsa_sha256(pk, signed_msg, sig_hex):
            if webauthn_parts is not None:
                return True, f"Verified WebAuthn Passkey seal against owner key {k.get('id', '')}"
            return True, f"Verified against owner key {k.get('id', '')}"
    return False, "Persisted agent policy signature does not match current grants/tier/lease fields (possible DB tampering)."


def verify_sealed_cron_mandate(
    mandate: dict[str, Any],
    owner_keys: list[dict[str, Any]],
) -> tuple[bool, str]:
    """Verify a cron mandate row's persisted Owner Touch ID / Passkey seal."""
    sig_hex = str(mandate.get("seal_sig_hex") or "").strip()
    raw_nonce = str(mandate.get("seal_nonce") or "").strip()
    if not sig_hex or not raw_nonce:
        return False, "Cron mandate is missing an Owner Touch ID / Passkey seal."

    webauthn_parts = decode_webauthn_seal_nonce(raw_nonce)
    effective_nonce = webauthn_parts[2] if webauthn_parts is not None else raw_nonce
    payload = canonical_cron_mandate_payload(
        agent_id=str(mandate["agent_id"]),
        job_id=str(mandate["job_id"]),
        instruction=str(mandate.get("instruction") or ""),
        allowed_tools=list(mandate.get("allowed_tools") or []),
        max_writes_per_run=int(mandate.get("max_writes_per_run") or 25),
        expires_at=mandate.get("expires_at"),
        enabled=bool(mandate.get("enabled", True)),
        nonce=effective_nonce,
    )
    if webauthn_parts is not None:
        auth_b64, client_b64, _ = webauthn_parts
        signed_msg, _ = _validate_webauthn_envelope(
            payload,
            authenticator_data_b64=auth_b64,
            client_data_json_b64=client_b64,
        )
        if signed_msg is None:
            return False, "Persisted cron mandate seal does not match current mandate fields (possible DB tampering)."
    else:
        signed_msg = payload

    hint_key_id = str(mandate.get("seal_key_id") or "").strip()
    active_keys = [k for k in owner_keys if k.get("active", True) and k.get("pubkey_hex")]
    if hint_key_id:
        active_keys.sort(key=lambda k: 0 if str(k.get("id") or "") == hint_key_id else 1)

    for k in active_keys:
        pk = str(k.get("pubkey_hex") or "")
        if verify_p256_ecdsa_sha256(pk, signed_msg, sig_hex):
            if webauthn_parts is not None:
                return True, f"Verified WebAuthn Passkey seal against owner key {k.get('id', '')}"
            return True, f"Verified against owner key {k.get('id', '')}"
    return False, "Persisted cron mandate seal does not match current mandate fields (possible DB tampering)."


@dataclass(frozen=True)
class OwnerPolicyChallenge:
    challenge_id: str
    action: str
    target_id: str
    nonce: str
    payload_to_sign: bytes
    reason: str
    expires_at: int

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "action": self.action,
            "target_id": self.target_id,
            "nonce": self.nonce,
            "reason": self.reason,
            "expires_at": self.expires_at,
            "payload_to_sign": self.payload_to_sign.decode("utf-8"),
        }


class OwnerPolicyChallengeManager:
    """Thread-safe ephemeral store of single-use Owner Touch ID admin/policy challenges."""

    def __init__(self, default_ttl_seconds: float | None = None) -> None:
        self._ttl = default_ttl_seconds
        self._lock = threading.Lock()
        self._challenges: dict[str, OwnerPolicyChallenge] = {}

    def _prune_locked(self, now: int) -> None:
        dead = [cid for cid, c in self._challenges.items() if c.expires_at <= now]
        for cid in dead:
            self._challenges.pop(cid, None)

    def create(
        self,
        *,
        action: str,
        target_id: str,
        payload_fn: Any,
        reason: str,
        ttl_seconds: float | None = None,
    ) -> OwnerPolicyChallenge:
        now = int(time.time())
        base_ttl = ttl_seconds if ttl_seconds is not None else (self._ttl if self._ttl is not None else resolve_touchid_timeout())
        ttl = int(base_ttl)
        nonce = secrets.token_hex(16)
        payload = payload_fn(nonce)
        ch = OwnerPolicyChallenge(
            challenge_id="oadm_" + secrets.token_hex(12),
            action=action,
            target_id=target_id,
            nonce=nonce,
            payload_to_sign=payload,
            reason=reason,
            expires_at=now + max(15, min(ttl, int(MAX_TOUCHID_TIMEOUT))),
        )
        with self._lock:
            self._prune_locked(now)
            self._challenges[ch.challenge_id] = ch
        return ch

    def verify_and_consume(
        self,
        *,
        challenge_id: str,
        action: str,
        target_id: str,
        expected_payload_fn: Any,
        signature_der_hex: str = "",
        webauthn: dict[str, Any] | None = None,
        owner_keys: list[dict[str, Any]],
    ) -> tuple[bool, str, OwnerPolicyChallenge | None, str, str, str]:
        """
        Verify and consume an Owner challenge via either native CLI P-256 signature or browser WebAuthn Passkey assertion.
        Returns `(ok, message, challenge, matched_key_id, verified_sig_hex, seal_nonce)`.
        """
        now = int(time.time())
        with self._lock:
            self._prune_locked(now)
            ch = self._challenges.get(challenge_id)
            if ch is None:
                return False, "Unknown, already consumed, or expired Owner Touch ID challenge.", None, "", "", ""
            if ch.action != action or ch.target_id != target_id:
                return False, "Owner challenge does not match this action or target.", None, "", "", ""
            if ch.expires_at <= now:
                self._challenges.pop(challenge_id, None)
                return False, "Owner Touch ID challenge expired.", None, "", "", ""
            expected = expected_payload_fn(ch.nonce)
            if expected != ch.payload_to_sign:
                return False, "Request payload changed after Owner Touch ID challenge was issued.", None, "", "", ""

        matched_key_id = ""
        verified_sig = ""
        seal_nonce = ch.nonce
        last_err = "Invalid Owner Touch ID Secure Enclave signature."

        if isinstance(webauthn, dict) and webauthn:
            wa_sig = str(webauthn.get("signature_hex") or "").strip().lower()
            wa_auth = str(webauthn.get("authenticator_data_b64") or "").strip()
            wa_client = str(webauthn.get("client_data_json_b64") or "").strip()
            wa_cred = str(webauthn.get("credential_id") or "").strip()
            signed_msg, env_err = _validate_webauthn_envelope(
                ch.payload_to_sign,
                authenticator_data_b64=wa_auth,
                client_data_json_b64=wa_client,
            )
            if signed_msg is None:
                last_err = env_err
            else:
                for k in owner_keys:
                    if not k.get("active", True):
                        continue
                    pk = str(k.get("pubkey_hex") or "")
                    k_cred = str(k.get("credential_id") or "").strip()
                    if wa_cred and k_cred and wa_cred != k_cred:
                        continue
                    if not pk:
                        continue
                    if verify_p256_ecdsa_sha256(pk, signed_msg, wa_sig):
                        matched_key_id = str(k.get("id") or "")
                        verified_sig = wa_sig
                        seal_nonce = encode_webauthn_seal_nonce(ch.nonce, wa_auth, wa_client)
                        break
                    last_err = "Invalid WebAuthn Passkey P-256 signature."
        else:
            for k in owner_keys:
                if not k.get("active", True):
                    continue
                pk = str(k.get("pubkey_hex") or "")
                if pk and verify_p256_ecdsa_sha256(pk, ch.payload_to_sign, signature_der_hex):
                    matched_key_id = str(k.get("id") or "")
                    verified_sig = signature_der_hex.strip().lower()
                    break

        if not matched_key_id:
            return False, last_err, None, "", "", ""
        with self._lock:
            cur = self._challenges.get(challenge_id)
            if cur is not ch or cur.expires_at <= int(time.time()):
                self._challenges.pop(challenge_id, None)
                return False, "Unknown, already consumed, or expired Owner Touch ID challenge.", None, "", "", ""
            self._challenges.pop(challenge_id, None)
            return True, "Owner Touch ID approval verified.", ch, matched_key_id, verified_sig, seal_nonce
