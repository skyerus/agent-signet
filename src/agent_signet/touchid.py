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
import secrets
import threading
import time
import urllib.parse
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
    try:
        auth_data = _b64url_decode(authenticator_data_b64)
        client_raw = _b64url_decode(client_data_json_b64)
        client_obj = json.loads(client_raw.decode("utf-8"))
    except Exception as exc:
        return False, f"Malformed WebAuthn assertion encoding: {exc}"

    if not isinstance(client_obj, dict):
        return False, "Malformed clientDataJSON object."
    if client_obj.get("type") != "webauthn.get":
        return False, f"Unexpected WebAuthn type: {client_obj.get('type')!r}"

    expected_ch = _b64url_encode(hashlib.sha256(expected_payload).digest())
    got_ch = str(client_obj.get("challenge") or "")
    if not hmac.compare_digest(got_ch, expected_ch):
        return False, "WebAuthn challenge does not match expected policy payload."

    origin = str(client_obj.get("origin") or "")
    parsed = urllib.parse.urlparse(origin)
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme == "https":
        if not host:
            return False, "Missing hostname in HTTPS WebAuthn origin."
    elif parsed.scheme == "http":
        if host not in ("localhost", "127.0.0.1"):
            return False, f"Insecure non-localhost HTTP WebAuthn origin rejected: {origin}"
    else:
        return False, f"Unsupported WebAuthn origin scheme: {origin}"

    if len(auth_data) < 37:
        return False, "WebAuthn authenticatorData too short."
    rp_id_hash = auth_data[:32]
    expected_rp_hash = hashlib.sha256(host.encode("utf-8")).digest()
    if not hmac.compare_digest(rp_id_hash, expected_rp_hash):
        return False, "WebAuthn rpIdHash does not match origin host."

    flags = auth_data[32]
    if not (flags & 0x01):
        return False, "WebAuthn User Present (UP) flag not set."
    if not (flags & 0x04):
        return False, "WebAuthn User Verified (UV / Touch ID) flag not set."

    signed_msg = auth_data + hashlib.sha256(client_raw).digest()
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

    webauthn_parts = decode_webauthn_seal_nonce(raw_nonce)
    effective_nonce = webauthn_parts[2] if webauthn_parts is not None else raw_nonce
    payload = canonical_agent_policy_payload(
        agent_id=str(agent["id"]),
        assurance_tier=str(agent.get("assurance_tier") or "isolated"),
        enforce_lease=bool(agent.get("enforce_lease", True)),
        grants=list(agent.get("grants") or []),
        nonce=effective_nonce,
    )
    for k in owner_keys:
        if not k.get("active", True):
            continue
        pk = str(k.get("pubkey_hex") or "")
        if not pk:
            continue
        if webauthn_parts is not None:
            auth_b64, client_b64, _ = webauthn_parts
            ok_wa, _ = verify_webauthn_p256_assertion(
                pk,
                payload,
                authenticator_data_b64=auth_b64,
                client_data_json_b64=client_b64,
                signature_der_hex=sig_hex,
            )
            if ok_wa:
                return True, f"Verified WebAuthn Passkey seal against owner key {k.get('id', '')}"
        elif verify_p256_ecdsa_sha256(pk, payload, sig_hex):
            return True, f"Verified against owner key {k.get('id', '')}"
    return False, "Persisted agent policy signature does not match current grants/tier/lease fields (possible DB tampering)."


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

    def __init__(self, default_ttl_seconds: float = 90.0) -> None:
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
        ttl = int(ttl_seconds if ttl_seconds is not None else self._ttl)
        nonce = secrets.token_hex(16)
        payload = payload_fn(nonce)
        ch = OwnerPolicyChallenge(
            challenge_id="oadm_" + secrets.token_hex(12),
            action=action,
            target_id=target_id,
            nonce=nonce,
            payload_to_sign=payload,
            reason=reason,
            expires_at=now + max(15, min(ttl, 300)),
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
                for k in owner_keys:
                    if not k.get("active", True):
                        continue
                    pk = str(k.get("pubkey_hex") or "")
                    k_cred = str(k.get("credential_id") or "").strip()
                    if wa_cred and k_cred and wa_cred != k_cred:
                        continue
                    if not pk:
                        continue
                    ok_wa, err_wa = verify_webauthn_p256_assertion(
                        pk,
                        ch.payload_to_sign,
                        authenticator_data_b64=wa_auth,
                        client_data_json_b64=wa_client,
                        signature_der_hex=wa_sig,
                    )
                    if ok_wa:
                        matched_key_id = str(k.get("id") or "")
                        verified_sig = wa_sig
                        seal_nonce = encode_webauthn_seal_nonce(ch.nonce, wa_auth, wa_client)
                        break
                    last_err = err_wa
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
            self._challenges.pop(challenge_id, None)
            return True, "Owner Touch ID approval verified.", ch, matched_key_id, verified_sig, seal_nonce
