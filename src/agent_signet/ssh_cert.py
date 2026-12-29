"""Passkey-gated ephemeral OpenSSH user certificates for remote root access.

Flow:
  1. An authorized agent (or admin) generates a disposable ed25519 keypair in memory
     and calls POST /v1/ssh-cert/request with its public key + command summary.
  2. The Hub creates a pending request bound to a single-use view token and WebAuthn
     challenge, returning a direct approval URL (e.g. https://connect.../ssh-approve/<id>?t=<tok>).
  3. The owner opens the link on their iPhone (or Mac), taps "Approve with Face ID",
     and signs the canonical payload with their enrolled W3C WebAuthn Passkey (UV=1).
  4. The Hub verifies the P-256 Passkey assertion, signs the ephemeral pubkey with
     the Hub's root-only OpenSSH CA (default 5 min TTL, hard-capped at 10 min,
     forwarding disabled), and wakes the waiting client to retrieve the cert once.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .brand import FAVICON, lockup
from .touchid import verify_p256_ecdsa_sha256, verify_webauthn_p256_assertion
from .web_style import CSS

DEFAULT_TTL_SECONDS = 300
MIN_TTL_SECONDS = 30
MAX_TTL_SECONDS = 600
REQUEST_WAIT_TTL_SECONDS = 180.0
ENROLL_TOKEN_TTL_SECONDS = 600.0

_PRINCIPAL_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_CERT_ID_SAFE_RE = re.compile(r"[^a-zA-Z0-9._:@/-]+")


def parse_allowed_principals(raw: str | None = None) -> tuple[str, ...]:
    src = raw if raw is not None else os.environ.get("SIGNET_SSH_CA_PRINCIPALS", "root")
    out: list[str] = []
    for item in (src or "root").split(","):
        p = item.strip()
        if p and _PRINCIPAL_RE.fullmatch(p) and p not in out:
            out.append(p)
    return tuple(out) or ("root",)


def validate_ed25519_pubkey(raw: str) -> tuple[str, str]:
    """Validate a single-line ssh-ed25519 public key and return (normalized_line, sha256_fingerprint)."""
    line = (raw or "").strip()
    if not line or "\n" in line or "\r" in line or len(line) > 512:
        raise ValueError("Public key must be a single-line ssh-ed25519 key.")
    parts = line.split()
    if len(parts) < 2 or len(parts) > 3 or parts[0] != "ssh-ed25519":
        raise ValueError("Only ssh-ed25519 ephemeral user public keys are accepted.")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid base64 in ssh-ed25519 public key: {exc}") from exc
    # OpenSSH ed25519 wire format: uint32(11) + b"ssh-ed25519" + uint32(32) + 32-byte key = 51 bytes
    if len(blob) != 51:
        raise ValueError("Malformed ssh-ed25519 key blob length.")
    ktype_len = struct.unpack(">I", blob[:4])[0]
    if ktype_len != 11 or blob[4:15] != b"ssh-ed25519":
        raise ValueError("Key blob header does not match ssh-ed25519.")
    pub_len = struct.unpack(">I", blob[15:19])[0]
    if pub_len != 32:
        raise ValueError("Invalid ed25519 public key length.")
    normalized = f"ssh-ed25519 {parts[1]}"
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return normalized, fp


def canonical_ssh_cert_payload(
    *,
    request_id: str,
    principal: str,
    pubkey_sha256: str,
    command_sha256: str,
    ttl_seconds: int,
    nonce: str,
) -> bytes:
    """Canonical payload signed by the Owner's Face ID / Touch ID Passkey."""
    return (
        "agent-signet-ssh-cert-v1\n"
        f"request_id={request_id}\n"
        f"principal={principal}\n"
        f"pubkey_sha256={pubkey_sha256}\n"
        f"command_sha256={command_sha256}\n"
        f"ttl_seconds={ttl_seconds}\n"
        f"nonce={nonce}\n"
    ).encode("utf-8")


class SSHRootCA:
    """Root-only OpenSSH ed25519 Certificate Authority managed inside Signet's data_dir."""

    def __init__(self, data_dir: Path, *, ssh_keygen: str = "ssh-keygen") -> None:
        self.ca_dir = data_dir / "ssh_ca"
        self.key_path = self.ca_dir / "root_ca_ed25519"
        self.pub_path = self.ca_dir / "root_ca_ed25519.pub"
        self._ssh_keygen = ssh_keygen
        self._lock = threading.Lock()
        self._serial_path = self.ca_dir / "serial"

    def ensure_ca(self) -> str:
        """Return the CA public key, generating a fresh ed25519 CA keypair if absent."""
        with self._lock:
            self.ca_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.ca_dir, 0o700)
            if not self.key_path.exists() or not self.pub_path.exists():
                if self.key_path.exists():
                    self.key_path.unlink()
                if self.pub_path.exists():
                    self.pub_path.unlink()
                res = subprocess.run(
                    [
                        self._ssh_keygen,
                        "-q",
                        "-t",
                        "ed25519",
                        "-N",
                        "",
                        "-C",
                        "agent-signet-ssh-ca",
                        "-f",
                        str(self.key_path),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if res.returncode != 0:
                    raise RuntimeError(f"ssh-keygen CA init failed: {res.stderr.strip()}")
                os.chmod(self.key_path, 0o600)
                os.chmod(self.pub_path, 0o644)
            return self.pub_path.read_text(encoding="utf-8").strip()

    def public_key(self) -> str:
        if not self.pub_path.exists():
            return self.ensure_ca()
        return self.pub_path.read_text(encoding="utf-8").strip()

    def _next_serial(self) -> int:
        current = int(time.time()) * 1000
        try:
            prev = int(self._serial_path.read_text(encoding="utf-8").strip())
            if prev >= current:
                current = prev + 1
        except Exception:
            pass
        self._serial_path.write_text(f"{current}\n", encoding="utf-8")
        os.chmod(self._serial_path, 0o600)
        return current

    def sign_user_pubkey(
        self,
        pubkey_line: str,
        *,
        principal: str,
        cert_id: str,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        permit_pty: bool = False,
    ) -> str:
        """Sign an ephemeral ed25519 user public key into a short-lived OpenSSH user cert."""
        normalized_pub, _ = validate_ed25519_pubkey(pubkey_line)
        if not _PRINCIPAL_RE.fullmatch(principal):
            raise ValueError(f"Invalid SSH principal: {principal!r}")
        ttl = max(MIN_TTL_SECONDS, min(MAX_TTL_SECONDS, int(ttl_seconds)))
        safe_id = _CERT_ID_SAFE_RE.sub("_", cert_id)[:96] or "signet-ssh"

        self.ensure_ca()
        with self._lock:
            serial = self._next_serial()
            tmp_dir = Path(tempfile.mkdtemp(prefix="signet-ssh-sign-"))
            try:
                os.chmod(tmp_dir, 0o700)
                user_pub = tmp_dir / "ephemeral.pub"
                user_pub.write_text(normalized_pub + "\n", encoding="utf-8")
                os.chmod(user_pub, 0o600)
                cmd = [
                    self._ssh_keygen,
                    "-q",
                    "-s",
                    str(self.key_path),
                    "-I",
                    safe_id,
                    "-n",
                    principal,
                    "-V",
                    f"-30s:+{ttl}s",
                    "-z",
                    str(serial),
                    "-O",
                    "clear",
                ]
                if permit_pty:
                    cmd.extend(["-O", "permit-pty"])
                cmd.extend(["--", str(user_pub)])
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                if res.returncode != 0:
                    raise RuntimeError(f"ssh-keygen sign failed: {res.stderr.strip()}")
                cert_path = tmp_dir / "ephemeral-cert.pub"
                if not cert_path.is_file():
                    raise RuntimeError("ssh-keygen succeeded but certificate file was not written.")
                return cert_path.read_text(encoding="utf-8").strip()
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)


@dataclass
class PendingSSHCertRequest:
    request_id: str
    view_token: str
    agent_id: str
    principal: str
    pubkey_line: str
    pubkey_fingerprint: str
    pubkey_sha256: str
    command_summary: str
    command_sha256: str
    reason: str
    ttl_seconds: int
    permit_pty: bool
    nonce: str
    created_at: float
    expires_at: float
    status: str = "pending"  # pending | approved | denied | expired
    certificate: str = ""
    consumed: bool = False
    approved_by_key_id: str = ""
    note: str = ""
    event: threading.Event = field(default_factory=threading.Event)

    def payload_bytes(self) -> bytes:
        return canonical_ssh_cert_payload(
            request_id=self.request_id,
            principal=self.principal,
            pubkey_sha256=self.pubkey_sha256,
            command_sha256=self.command_sha256,
            ttl_seconds=self.ttl_seconds,
            nonce=self.nonce,
        )

    def to_approval_dict(self) -> dict[str, Any]:
        now = time.time()
        return {
            "request_id": self.request_id,
            "status": self.status,
            "agent_id": self.agent_id,
            "principal": self.principal,
            "pubkey_fingerprint": self.pubkey_fingerprint,
            "command_summary": self.command_summary,
            "reason": self.reason,
            "ttl_seconds": self.ttl_seconds,
            "expires_in_seconds": max(0, int(round(self.expires_at - now))),
            "payload_to_sign": self.payload_bytes().decode("utf-8"),
            "approved_by_key_id": self.approved_by_key_id,
            "note": self.note,
        }


@dataclass
class PendingEnrollToken:
    token: str
    label: str
    created_at: float
    expires_at: float
    used: bool = False


class SSHCertManager:
    """In-memory coordinator for Passkey-approved SSH cert requests and one-time Passkey enrollment links."""

    def __init__(
        self,
        ca: SSHRootCA,
        *,
        allowed_principals: tuple[str, ...] | None = None,
        public_base_url: str | None = None,
        request_timeout_seconds: float = REQUEST_WAIT_TTL_SECONDS,
    ) -> None:
        self.ca = ca
        self.allowed_principals = allowed_principals or parse_allowed_principals()
        self._public_base_url = (public_base_url if public_base_url is not None else os.environ.get("SIGNET_PUBLIC_URL", "")).strip().rstrip("/")
        self.request_timeout_seconds = request_timeout_seconds
        self._lock = threading.Lock()
        self._requests: dict[str, PendingSSHCertRequest] = {}
        self._enroll_tokens: dict[str, PendingEnrollToken] = {}

    def public_base_url(self) -> str:
        return self._public_base_url or os.environ.get("SIGNET_PUBLIC_URL", "").strip().rstrip("/")

    def _prune_locked(self) -> None:
        now = time.time()
        for req in list(self._requests.values()):
            if req.status == "pending" and now >= req.expires_at:
                req.status = "expired"
                req.event.set()
            elif now - req.created_at > 900:
                self._requests.pop(req.request_id, None)
        for tok, rec in list(self._enroll_tokens.items()):
            if rec.used or now >= rec.expires_at:
                self._enroll_tokens.pop(tok, None)

    def create_enroll_token(self, *, label: str = "iPhone Face ID Passkey", ttl_seconds: float = ENROLL_TOKEN_TTL_SECONDS) -> dict[str, Any]:
        now = time.time()
        token = secrets.token_urlsafe(24)
        rec = PendingEnrollToken(
            token=token,
            label=(label or "Owner Passkey").strip()[:80],
            created_at=now,
            expires_at=now + max(60.0, min(1800.0, float(ttl_seconds))),
        )
        with self._lock:
            self._prune_locked()
            self._enroll_tokens[token] = rec
        base = self.public_base_url()
        path = f"/ssh-enroll/{token}"
        return {
            "token": token,
            "label": rec.label,
            "enroll_path": path,
            "enroll_url": f"{base}{path}" if base else path,
            "expires_in_seconds": int(round(rec.expires_at - now)),
        }

    def peek_enroll_token(self, token: str) -> PendingEnrollToken | None:
        with self._lock:
            self._prune_locked()
            rec = self._enroll_tokens.get(token)
            if rec is None or rec.used or time.time() >= rec.expires_at:
                return None
            return rec

    def consume_enroll_token(self, token: str) -> PendingEnrollToken | None:
        with self._lock:
            self._prune_locked()
            rec = self._enroll_tokens.get(token)
            if rec is None or rec.used or time.time() >= rec.expires_at:
                return None
            rec.used = True
            self._enroll_tokens.pop(token, None)
            return rec

    def create_request(
        self,
        *,
        agent_id: str,
        pubkey_line: str,
        principal: str = "root",
        command_summary: str = "",
        reason: str = "",
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        permit_pty: bool = False,
        base_url: str = "",
    ) -> dict[str, Any]:
        normalized_pub, fp = validate_ed25519_pubkey(pubkey_line)
        clean_principal = (principal or "root").strip()
        if clean_principal not in self.allowed_principals:
            raise ValueError(f"Principal {clean_principal!r} is not allowed (allowed: {', '.join(self.allowed_principals)}).")
        ttl = max(MIN_TTL_SECONDS, min(MAX_TTL_SECONDS, int(ttl_seconds or DEFAULT_TTL_SECONDS)))
        clean_cmd = (command_summary or "").strip()[:1024]
        clean_reason = (reason or "").strip()[:512]
        now = time.time()
        req_id = "ssh_" + secrets.token_hex(8)
        view_token = secrets.token_urlsafe(18)
        nonce = secrets.token_hex(16)
        req = PendingSSHCertRequest(
            request_id=req_id,
            view_token=view_token,
            agent_id=(agent_id or "admin").strip()[:128],
            principal=clean_principal,
            pubkey_line=normalized_pub,
            pubkey_fingerprint=fp,
            pubkey_sha256=hashlib.sha256(normalized_pub.encode("utf-8")).hexdigest(),
            command_summary=clean_cmd,
            command_sha256=hashlib.sha256(clean_cmd.encode("utf-8")).hexdigest(),
            reason=clean_reason,
            ttl_seconds=ttl,
            permit_pty=bool(permit_pty),
            nonce=nonce,
            created_at=now,
            expires_at=now + self.request_timeout_seconds,
        )
        with self._lock:
            self._prune_locked()
            self._requests[req_id] = req

        resolved_base = (base_url or self.public_base_url()).rstrip("/")
        approve_path = f"/ssh-approve/{req_id}?t={view_token}"
        return {
            "request_id": req_id,
            "status": "pending",
            "principal": clean_principal,
            "ttl_seconds": ttl,
            "pubkey_fingerprint": fp,
            "expires_in_seconds": int(round(self.request_timeout_seconds)),
            "approve_path": approve_path,
            "approve_url": f"{resolved_base}{approve_path}" if resolved_base else approve_path,
        }

    def get_for_approval(self, request_id: str, view_token: str) -> PendingSSHCertRequest | None:
        with self._lock:
            self._prune_locked()
            req = self._requests.get(request_id)
            if req is None or not view_token or not hmac.compare_digest(req.view_token, view_token):
                return None
            return req

    def list_pending_summaries(self) -> list[dict[str, Any]]:
        with self._lock:
            self._prune_locked()
            return [
                {
                    "request_id": r.request_id,
                    "agent_id": r.agent_id,
                    "principal": r.principal,
                    "command_summary": r.command_summary,
                    "reason": r.reason,
                    "ttl_seconds": r.ttl_seconds,
                    "status": r.status,
                    "expires_in_seconds": max(0, int(round(r.expires_at - time.time()))),
                    "approve_path": f"/ssh-approve/{r.request_id}?t={r.view_token}",
                }
                for r in self._requests.values()
                if r.status == "pending"
            ]

    def approve(
        self,
        request_id: str,
        *,
        view_token: str,
        owner_keys: list[dict[str, Any]],
        webauthn: dict[str, Any] | None = None,
        signature_der_hex: str = "",
    ) -> tuple[bool, str, dict[str, Any] | None]:
        active_keys = [k for k in (owner_keys or []) if k.get("active", True)]
        if not active_keys:
            return False, "No Owner Face ID / Touch ID Passkey is enrolled. Root SSH approval is fail-closed.", None

        with self._lock:
            self._prune_locked()
            req = self._requests.get(request_id)
            if req is None or not view_token or not hmac.compare_digest(req.view_token, view_token):
                return False, "Unknown or invalid SSH approval request.", None
            if req.status != "pending":
                return False, f"Request is already {req.status}.", None
            payload = req.payload_bytes()
            pubkey_line = req.pubkey_line
            principal = req.principal
            ttl = req.ttl_seconds
            permit_pty = req.permit_pty
            agent_id = req.agent_id

        matched_key_id = ""
        if webauthn and isinstance(webauthn, dict):
            cred_id = str(webauthn.get("credential_id") or "").strip()
            auth_b64 = str(webauthn.get("authenticator_data_b64") or "").strip()
            client_b64 = str(webauthn.get("client_data_json_b64") or "").strip()
            sig_hex = str(webauthn.get("signature_hex") or "").strip().lower()
            candidates = [k for k in active_keys if cred_id and k.get("credential_id") == cred_id] or active_keys
            last_err = "Passkey verification failed."
            for key in candidates:
                ok_wa, msg_wa = verify_webauthn_p256_assertion(
                    str(key.get("pubkey_hex") or ""),
                    payload,
                    authenticator_data_b64=auth_b64,
                    client_data_json_b64=client_b64,
                    signature_der_hex=sig_hex,
                )
                if ok_wa:
                    matched_key_id = str(key.get("id") or "")
                    break
                last_err = msg_wa
            if not matched_key_id:
                return False, last_err, None
            expected_base = self.public_base_url()
            if expected_base:
                try:
                    pad = "=" * (-len(client_b64) % 4)
                    client_raw = base64.b64decode(client_b64.replace("-", "+").replace("_", "/") + pad)
                    got_origin = str(json.loads(client_raw.decode("utf-8")).get("origin") or "")
                    got_parsed = urllib.parse.urlparse(got_origin)
                    exp_parsed = urllib.parse.urlparse(expected_base)
                    got_norm = f"{got_parsed.scheme.lower()}://{got_parsed.netloc.lower()}"
                    exp_norm = f"{exp_parsed.scheme.lower()}://{exp_parsed.netloc.lower()}"
                    if not exp_parsed.netloc or got_norm != exp_norm:
                        return False, f"WebAuthn origin {got_origin!r} does not match expected origin {expected_base!r}.", None
                except Exception as exc:
                    return False, f"Could not validate WebAuthn origin: {exc}", None
        elif signature_der_hex:
            clean_sig = signature_der_hex.strip().lower()
            for key in active_keys:
                if verify_p256_ecdsa_sha256(str(key.get("pubkey_hex") or ""), payload, clean_sig):
                    matched_key_id = str(key.get("id") or "")
                    break
            if not matched_key_id:
                return False, "Invalid Owner Touch ID signature.", None
        else:
            return False, "Face ID / Touch ID Passkey assertion is required.", None

        try:
            cert = self.ca.sign_user_pubkey(
                pubkey_line,
                principal=principal,
                cert_id=f"signet:{agent_id}:{request_id}:{matched_key_id}",
                ttl_seconds=ttl,
                permit_pty=permit_pty,
            )
        except Exception as exc:
            return False, f"Failed to sign SSH certificate: {exc}", None

        with self._lock:
            req_now = self._requests.get(request_id)
            if req_now is None or req_now.status != "pending":
                return False, "Request expired or was already resolved.", None
            req_now.status = "approved"
            req_now.certificate = cert
            req_now.approved_by_key_id = matched_key_id
            req_now.event.set()
            return True, f"Root SSH access granted for {ttl}s.", req_now.to_approval_dict()

    def deny(self, request_id: str, *, view_token: str, note: str = "") -> tuple[bool, str]:
        with self._lock:
            self._prune_locked()
            req = self._requests.get(request_id)
            if req is None or not view_token or not hmac.compare_digest(req.view_token, view_token):
                return False, "Unknown or invalid SSH approval request."
            if req.status != "pending":
                return False, f"Request is already {req.status}."
            req.status = "denied"
            req.note = (note or "Denied by owner.").strip()[:256]
            req.event.set()
            return True, "Request denied."

    def wait_for_result(self, request_id: str, *, agent_id: str, timeout_seconds: float = 180.0) -> dict[str, Any] | None:
        with self._lock:
            self._prune_locked()
            req = self._requests.get(request_id)
            if req is None:
                return None
            if agent_id != "admin" and req.agent_id != agent_id:
                return None
            evt = req.event
            remaining = max(0.0, min(float(timeout_seconds), req.expires_at - time.time()))
            already_done = req.status != "pending"

        if not already_done and remaining > 0:
            evt.wait(timeout=remaining)

        with self._lock:
            self._prune_locked()
            req = self._requests.get(request_id)
            if req is None:
                return None
            if req.status == "pending" and time.time() >= req.expires_at:
                req.status = "expired"
            out: dict[str, Any] = {
                "request_id": req.request_id,
                "status": req.status,
                "principal": req.principal,
                "ttl_seconds": req.ttl_seconds,
                "approved_by_key_id": req.approved_by_key_id,
                "note": req.note,
            }
            if req.status == "approved":
                if req.consumed or not req.certificate:
                    out["status"] = "consumed"
                else:
                    out["certificate"] = req.certificate
                    req.certificate = ""
                    req.consumed = True
            return out


def render_ssh_approve_page(request_id: str, view_token: str) -> str:
    """Render mobile-first one-tap Face ID approval page matching Agent Signet's brand system."""
    rid_js = html.escape(request_id, quote=True)
    tok_js = html.escape(view_token, quote=True)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<title>Approve Root SSH — Agent Signet</title>
{FAVICON}
<style>
{CSS}
.ssh-card {{
  width: min(440px, 100%);
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 20px;
  padding: 28px 24px;
  box-shadow: var(--shadow);
  display: flex;
  flex-direction: column;
  gap: 18px;
}}
.ssh-card .brand {{ width: 150px; margin: 0 0 6px; }}
.ssh-card h1 {{ font-size: 26px; letter-spacing: -.035em; line-height: 1.15; }}
.meta-grid {{
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
}}
.meta-cell {{
  background: var(--raised);
  border-radius: 12px;
  padding: 10px 12px;
}}
.meta-cell .k {{ font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }}
.meta-cell .v {{ font-size: 14px; font-weight: 550; margin-top: 2px; font-family: var(--mono); }}
.cmd-box {{
  margin: 0;
  padding: 12px 14px;
  border-radius: 12px;
  background: var(--raised);
  border: 1px solid var(--line);
  font: 400 13px/1.45 var(--mono);
  max-height: 180px;
  overflow: auto;
}}
.actions {{
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-top: 4px;
}}
.actions button {{ width: 100%; min-height: 50px; font-size: 16px; }}
.status-ok {{ color: var(--ok); font-weight: 550; }}
.status-err {{ color: var(--red); font-weight: 500; }}
.fp {{ font: 400 11px/1.4 var(--mono); color: var(--muted); word-break: break-all; }}
</style>
</head>
<body>
<main class="gate">
  <div class="ssh-card" id="card" data-rid="{rid_js}" data-tok="{tok_js}">
    <div class="brand">{lockup()}</div>
    <h1 id="heading">Approve root SSH</h1>
    <p id="sub" style="color:var(--muted)">Loading request details…</p>
    <div class="meta-grid hidden" id="meta">
      <div class="meta-cell"><div class="k">Principal</div><div class="v" id="m-principal">root</div></div>
      <div class="meta-cell"><div class="k">Expires in</div><div class="v" id="m-ttl">5 min</div></div>
      <div class="meta-cell"><div class="k">Requester</div><div class="v" id="m-agent">—</div></div>
      <div class="meta-cell"><div class="k">Status</div><div class="v" id="m-status">pending</div></div>
    </div>
    <pre class="cmd-box hidden" id="cmd"></pre>
    <div class="fp hidden" id="fp"></div>
    <div class="actions hidden" id="actions">
      <button type="button" class="primary" id="btn-approve">Approve with Face ID</button>
      <button type="button" class="deny" id="btn-deny">Deny</button>
    </div>
    <p id="msg" role="status"></p>
  </div>
</main>
<script>
const card = document.getElementById('card');
const RID = card.dataset.rid;
const TOK = card.dataset.tok;
let reqData = null;

function b64UrlToBuf(s) {{
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}}
function bufToB64Url(buf) {{
  const bytes = new Uint8Array(buf);
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
}}
function bufToHex(buf) {{
  return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
}}
function formatTtl(sec) {{
  return sec >= 60 && sec % 60 === 0 ? `${{sec / 60}} min` : `${{sec}}s`;
}}
function setMsg(text, cls) {{
  const el = document.getElementById('msg');
  el.textContent = text;
  el.className = cls || '';
}}

async function load() {{
  try {{
    const res = await fetch(`/api/ssh-cert/${{encodeURIComponent(RID)}}?t=${{encodeURIComponent(TOK)}}`, {{ cache: 'no-store' }});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${{res.status}}`);
    reqData = data;
    document.getElementById('meta').classList.remove('hidden');
    document.getElementById('m-principal').textContent = data.principal;
    document.getElementById('m-ttl').textContent = formatTtl(data.ttl_seconds);
    document.getElementById('m-agent').textContent = data.agent_id;
    document.getElementById('m-status').textContent = data.status;
    if (data.command_summary || data.reason) {{
      const cmdEl = document.getElementById('cmd');
      cmdEl.textContent = data.command_summary || data.reason;
      cmdEl.classList.remove('hidden');
    }}
    const fpEl = document.getElementById('fp');
    fpEl.textContent = 'Ephemeral key: ' + data.pubkey_fingerprint;
    fpEl.classList.remove('hidden');
    document.getElementById('sub').textContent = data.reason && data.command_summary ? data.reason : 'Signs a single-use short-lived OpenSSH certificate with forwarding disabled.';
    if (data.status === 'pending') {{
      if (!data.passkey_credential_ids || !data.passkey_credential_ids.length) {{
        setMsg('No Face ID Passkey enrolled yet. Open an enrollment link from your Hub first.', 'status-err');
      }} else {{
        document.getElementById('actions').classList.remove('hidden');
      }}
    }} else {{
      setMsg(`This request is already ${{data.status}}.`, data.status === 'approved' ? 'status-ok' : 'status-err');
    }}
  }} catch (err) {{
    document.getElementById('sub').textContent = '';
    setMsg(err.message || 'Invalid or expired approval link.', 'status-err');
  }}
}}

document.getElementById('btn-approve').addEventListener('click', async () => {{
  if (!reqData) return;
  const btn = document.getElementById('btn-approve');
  const deny = document.getElementById('btn-deny');
  btn.disabled = true;
  deny.disabled = true;
  setMsg('Confirm with Face ID…', '');
  try {{
    if (!window.PublicKeyCredential || !navigator.credentials) {{
      throw new Error('Passkeys are not supported in this browser.');
    }}
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(reqData.payload_to_sign));
    const allowCredentials = (reqData.passkey_credential_ids || []).filter(Boolean).map(id => ({{
      type: 'public-key',
      id: b64UrlToBuf(id),
    }}));
    const assertion = await navigator.credentials.get({{
      publicKey: {{
        challenge: digest,
        rpId: window.location.hostname,
        allowCredentials,
        userVerification: 'required',
        timeout: 60000,
      }},
    }});
    if (!assertion || !assertion.response) throw new Error('Face ID confirmation cancelled.');
    const webauthn = {{
      credential_id: bufToB64Url(assertion.rawId),
      authenticator_data_b64: bufToB64Url(assertion.response.authenticatorData),
      client_data_json_b64: bufToB64Url(assertion.response.clientDataJSON),
      signature_hex: bufToHex(assertion.response.signature),
    }};
    const res = await fetch(`/api/ssh-cert/${{encodeURIComponent(RID)}}/approve`, {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ view_token: TOK, owner_webauthn: webauthn }}),
    }});
    const body = await res.json();
    if (!res.ok || !body.ok) throw new Error(body.error || `HTTP ${{res.status}}`);
    document.getElementById('m-status').textContent = 'approved';
    document.getElementById('actions').classList.add('hidden');
    document.getElementById('heading').textContent = 'Root access granted';
    setMsg(`Signed ${{reqData.principal}} certificate (${{formatTtl(reqData.ttl_seconds)}} TTL). You can close this tab.`, 'status-ok');
  }} catch (err) {{
    btn.disabled = false;
    deny.disabled = false;
    setMsg(err.message || 'Approval failed.', 'status-err');
  }}
}});

document.getElementById('btn-deny').addEventListener('click', async () => {{
  const btn = document.getElementById('btn-approve');
  const deny = document.getElementById('btn-deny');
  btn.disabled = true;
  deny.disabled = true;
  try {{
    const res = await fetch(`/api/ssh-cert/${{encodeURIComponent(RID)}}/deny`, {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ view_token: TOK }}),
    }});
    const body = await res.json();
    if (!res.ok || !body.ok) throw new Error(body.error || `HTTP ${{res.status}}`);
    document.getElementById('m-status').textContent = 'denied';
    document.getElementById('actions').classList.add('hidden');
    document.getElementById('heading').textContent = 'Request denied';
    setMsg('Denied. No SSH certificate was issued.', 'status-err');
  }} catch (err) {{
    btn.disabled = false;
    deny.disabled = false;
    setMsg(err.message || 'Could not deny request.', 'status-err');
  }}
}});

load();
</script>
</body>
</html>"""


@dataclass
class OwnerKeyEnrollRequest:
    request_id: str
    view_token: str
    pubkey_hex: str
    pubkey_fingerprint: str
    label: str
    key_type: str
    nonce: str
    created_at: float
    expires_at: float
    status: str = "pending"  # pending | approved | denied | expired
    enrolled_key: dict[str, Any] | None = None
    resolution_note: str = ""

    @property
    def payload_to_sign(self) -> bytes:
        return (
            "agent-signet-owner-enroll-v1\n"
            f"request_id={self.request_id}\n"
            f"pubkey_hex={self.pubkey_hex}\n"
            f"label={self.label}\n"
            f"key_type={self.key_type}\n"
            f"nonce={self.nonce}\n"
        ).encode("utf-8")

    def to_approval_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "request_id": self.request_id,
            "label": self.label,
            "key_type": self.key_type,
            "pubkey_fingerprint": self.pubkey_fingerprint,
            "status": self.status,
            "expires_at": int(self.expires_at),
            "payload_to_sign": self.payload_to_sign.decode("utf-8"),
        }


class OwnerKeyEnrollManager:
    """Short-lived pending iOS/device Owner Key enrollment requests approved by an existing Owner Passkey."""

    def __init__(self, ttl_seconds: float = 300.0) -> None:
        self._ttl = float(ttl_seconds)
        self._lock = threading.Lock()
        self._requests: dict[str, OwnerKeyEnrollRequest] = {}

    def _prune_locked(self, now: float) -> None:
        dead: list[str] = []
        for rid, req in self._requests.items():
            if req.status == "pending" and req.expires_at <= now:
                req.status = "expired"
            if req.expires_at + 300.0 <= now:
                dead.append(rid)
        for rid in dead:
            self._requests.pop(rid, None)

    def create(
        self,
        *,
        pubkey_hex: str,
        label: str = "Riptide iPhone Face ID",
        key_type: str = "ios_secure_enclave",
    ) -> OwnerKeyEnrollRequest:
        clean_pk = str(pubkey_hex or "").strip().lower()
        if len(clean_pk) != 130 or not clean_pk.startswith("04"):
            raise ValueError("pubkey_hex must be a 65-byte uncompressed P-256 public key (130 hex chars starting with 04).")
        try:
            pk_bytes = bytes.fromhex(clean_pk)
        except ValueError as exc:
            raise ValueError("Invalid hex in pubkey_hex.") from exc
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(pk_bytes).digest()).decode("ascii").rstrip("=")[:24]
        now = time.time()
        req = OwnerKeyEnrollRequest(
            request_id="okreq_" + secrets.token_hex(8),
            view_token=secrets.token_urlsafe(18),
            pubkey_hex=clean_pk,
            pubkey_fingerprint=fp,
            label=str(label or "Riptide iPhone Face ID").strip()[:80],
            key_type=str(key_type or "ios_secure_enclave").strip()[:40],
            nonce=secrets.token_hex(16),
            created_at=now,
            expires_at=now + self._ttl,
        )
        with self._lock:
            self._prune_locked(now)
            self._requests[req.request_id] = req
        return req

    def get(self, request_id: str) -> OwnerKeyEnrollRequest | None:
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            return self._requests.get(request_id)

    def get_for_approval(self, request_id: str, view_token: str) -> OwnerKeyEnrollRequest | None:
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            req = self._requests.get(request_id)
            if req is None or not hmac.compare_digest(req.view_token, view_token or ""):
                return None
            return req

    def approve(
        self,
        request_id: str,
        *,
        view_token: str,
        owner_keys: list[dict[str, Any]],
        webauthn: dict[str, Any] | None = None,
        signature_der_hex: str = "",
    ) -> tuple[bool, str, OwnerKeyEnrollRequest | None]:
        req = self.get_for_approval(request_id, view_token)
        if req is None:
            return False, "Invalid or expired enrollment request.", None
        if req.status != "pending":
            return False, f"Enrollment request is already {req.status}.", None
        payload = req.payload_to_sign
        verified = False
        err = "Invalid Owner Passkey signature."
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
                ok, msg = verify_webauthn_p256_assertion(
                    pk,
                    payload,
                    authenticator_data_b64=wa_auth,
                    client_data_json_b64=wa_client,
                    signature_der_hex=wa_sig,
                )
                if ok:
                    verified = True
                    break
                err = msg
        elif signature_der_hex:
            for k in owner_keys:
                if not k.get("active", True):
                    continue
                pk = str(k.get("pubkey_hex") or "")
                if pk and verify_p256_ecdsa_sha256(pk, payload, signature_der_hex):
                    verified = True
                    break
        if not verified:
            return False, err, None
        with self._lock:
            if req.status != "pending":
                return False, f"Enrollment request is already {req.status}.", None
            req.status = "approved"
        return True, "Authorized new Owner Face ID device key.", req

    def deny(self, request_id: str, *, view_token: str, note: str = "") -> tuple[bool, str]:
        req = self.get_for_approval(request_id, view_token)
        if req is None:
            return False, "Invalid or expired enrollment request."
        with self._lock:
            if req.status != "pending":
                return False, f"Enrollment request is already {req.status}."
            req.status = "denied"
            req.resolution_note = note[:200]
        return True, "Enrollment request denied."


def render_owner_key_approve_page(request_id: str, view_token: str) -> str:
    """Render Passkey-gated mobile/web approval page for enrolling an iOS Secure Enclave Owner Key."""
    rid_attr = html.escape(request_id, quote=True)
    tok_attr = html.escape(view_token, quote=True)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<title>Authorize Device — Agent Signet</title>
{FAVICON}
<style>
{CSS}
.ssh-card {{
  width: min(440px, 100%);
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 20px;
  padding: 28px 24px;
  box-shadow: var(--shadow);
  display: flex;
  flex-direction: column;
  gap: 16px;
}}
.ssh-card .brand {{ width: 150px; margin: 0 0 6px; }}
.ssh-card h1 {{ font-size: 25px; letter-spacing: -.035em; line-height: 1.15; }}
.ssh-meta {{ display: grid; grid-template-columns: auto 1fr; gap: 6px 14px; font-size: 13.5px; color: var(--muted); }}
.ssh-meta strong {{ color: var(--ink); font-weight: 550; }}
.ssh-actions {{ display: flex; flex-direction: column; gap: 10px; margin-top: 4px; }}
.ssh-actions button {{ width: 100%; min-height: 50px; font-size: 16px; }}
.status-ok {{ color: var(--ok); font-weight: 550; }}
.status-err {{ color: var(--red); font-weight: 500; }}
</style>
</head>
<body>
<main class="gate">
  <div class="ssh-card" id="card" data-rid="{rid_attr}" data-tok="{tok_attr}">
    <div class="brand">{lockup()}</div>
    <h1 id="heading">Authorize iPhone Face ID</h1>
    <p id="sub" style="color:var(--muted)">Loading device details…</p>
    <div class="ssh-meta hidden" id="meta">
      <span>Device</span><strong id="m-label"></strong>
      <span>Key</span><code id="m-fp"></code>
    </div>
    <div class="ssh-actions hidden" id="actions">
      <button type="button" class="primary" id="btn-approve">Authorize with Passkey</button>
      <button type="button" id="btn-deny">Cancel</button>
    </div>
    <p id="msg" role="status"></p>
  </div>
</main>
<script>
const card = document.getElementById('card');
const RID = card.dataset.rid;
const TOK = card.dataset.tok;
let reqData = null;

function b64UrlToBuf(s) {{
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}}
function bufToB64Url(buf) {{
  const bytes = new Uint8Array(buf);
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
}}
function bufToHex(buf) {{
  return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
}}
function setMsg(text, cls) {{
  const el = document.getElementById('msg');
  el.textContent = text;
  el.className = cls || '';
}}

async function load() {{
  try {{
    const res = await fetch(`/api/ssh-cert/owner-key/${{encodeURIComponent(RID)}}?t=${{encodeURIComponent(TOK)}}`);
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || `HTTP ${{res.status}}`);
    reqData = data;
    document.getElementById('m-label').textContent = data.label;
    document.getElementById('m-fp').textContent = data.pubkey_fingerprint;
    document.getElementById('meta').classList.remove('hidden');
    document.getElementById('sub').textContent = 'Lets Riptide seal cron mandates and agent grants on this device using native Face ID.';
    if (data.status === 'pending') {{
      document.getElementById('actions').classList.remove('hidden');
    }} else {{
      setMsg(`Already ${{data.status}}.`, data.status === 'approved' ? 'status-ok' : 'status-err');
    }}
  }} catch (err) {{
    document.getElementById('sub').textContent = '';
    setMsg(err.message || 'Invalid or expired link.', 'status-err');
  }}
}}

document.getElementById('btn-approve').addEventListener('click', async () => {{
  if (!reqData) return;
  const btn = document.getElementById('btn-approve');
  const deny = document.getElementById('btn-deny');
  btn.disabled = true;
  deny.disabled = true;
  setMsg('Confirm with Passkey…', '');
  try {{
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(reqData.payload_to_sign));
    const allowCredentials = (reqData.passkey_credential_ids || []).filter(Boolean).map(id => ({{
      type: 'public-key',
      id: b64UrlToBuf(id),
    }}));
    const assertion = await navigator.credentials.get({{
      publicKey: {{
        challenge: digest,
        rpId: window.location.hostname,
        allowCredentials,
        userVerification: 'required',
        timeout: 60000,
      }},
    }});
    if (!assertion || !assertion.response) throw new Error('Passkey verification cancelled.');
    const webauthn = {{
      credential_id: bufToB64Url(assertion.rawId),
      authenticator_data_b64: bufToB64Url(assertion.response.authenticatorData),
      client_data_json_b64: bufToB64Url(assertion.response.clientDataJSON),
      signature_hex: bufToHex(assertion.response.signature),
    }};
    const res = await fetch(`/api/ssh-cert/owner-key/${{encodeURIComponent(RID)}}/approve`, {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ view_token: TOK, owner_webauthn: webauthn }}),
    }});
    const body = await res.json();
    if (!res.ok || !body.ok) throw new Error(body.error || `HTTP ${{res.status}}`);
    document.getElementById('actions').classList.add('hidden');
    document.getElementById('heading').textContent = 'Device authorized';
    setMsg('Returning to Riptide…', 'status-ok');
    window.location.href = `riptide://signet/owner-enrolled?ok=1&request_id=${{encodeURIComponent(RID)}}`;
  }} catch (err) {{
    btn.disabled = false;
    deny.disabled = false;
    setMsg(err.message || 'Authorization failed.', 'status-err');
  }}
}});

document.getElementById('btn-deny').addEventListener('click', async () => {{
  await fetch(`/api/ssh-cert/owner-key/${{encodeURIComponent(RID)}}/deny`, {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{ view_token: TOK }}),
  }}).catch(() => {{}});
  window.location.href = `riptide://signet/owner-enrolled?error=cancelled&request_id=${{encodeURIComponent(RID)}}`;
}});

load();
</script>
</body>
</html>"""


def render_ssh_enroll_page(token: str, label: str) -> str:
    """Render one-time Face ID Passkey enrollment page for the remote approval domain."""
    tok_attr = html.escape(token, quote=True)
    label_html = html.escape(label or "Owner Passkey")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<title>Enroll Face ID Passkey — Agent Signet</title>
{FAVICON}
<style>
{CSS}
.ssh-card {{
  width: min(420px, 100%);
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 20px;
  padding: 28px 24px;
  box-shadow: var(--shadow);
  display: flex;
  flex-direction: column;
  gap: 16px;
}}
.ssh-card .brand {{ width: 150px; margin: 0 0 6px; }}
.ssh-card h1 {{ font-size: 26px; letter-spacing: -.035em; line-height: 1.15; }}
.ssh-card button {{ width: 100%; min-height: 50px; font-size: 16px; }}
.status-ok {{ color: var(--ok); font-weight: 550; }}
.status-err {{ color: var(--red); font-weight: 500; }}
</style>
</head>
<body>
<main class="gate">
  <div class="ssh-card" id="card" data-tok="{tok_attr}">
    <div class="brand">{lockup()}</div>
    <h1 id="heading">Enroll Face ID Passkey</h1>
    <p style="color:var(--muted)">One-time setup for <strong>{label_html}</strong> on <code id="host"></code>. Your iCloud Passkey lets you approve short-lived VPS root access from your phone with one tap.</p>
    <button type="button" class="primary" id="btn-enroll">Enroll with Face ID</button>
    <p id="msg" role="status"></p>
  </div>
</main>
<script>
const card = document.getElementById('card');
const TOK = card.dataset.tok;
document.getElementById('host').textContent = window.location.hostname;

function bufToB64Url(buf) {{
  const bytes = new Uint8Array(buf);
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
}}
function bufToHex(buf) {{
  return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
}}
function extractP256PubkeyHex(spkiBuf) {{
  const bytes = new Uint8Array(spkiBuf);
  if (bytes.length < 65 || bytes[bytes.length - 65] !== 0x04) {{
    throw new Error('Passkey did not return an uncompressed NIST P-256 public key.');
  }}
  return bufToHex(bytes.slice(bytes.length - 65));
}}
function formatTtl(sec) {{
  return sec >= 60 && sec % 60 === 0 ? `${{sec / 60}} min` : `${{sec}}s`;
}}
function setMsg(text, cls) {{
  const el = document.getElementById('msg');
  el.textContent = text;
  el.className = cls || '';
}}

document.getElementById('btn-enroll').addEventListener('click', async () => {{
  const btn = document.getElementById('btn-enroll');
  btn.disabled = true;
  setMsg('Confirm with Face ID…', '');
  try {{
    if (!window.PublicKeyCredential || !navigator.credentials) {{
      throw new Error('WebAuthn Passkeys are unavailable in this browser.');
    }}
    const randUser = crypto.getRandomValues(new Uint8Array(16));
    const randChallenge = crypto.getRandomValues(new Uint8Array(32));
    const cred = await navigator.credentials.create({{
      publicKey: {{
        rp: {{ name: 'Agent Signet', id: window.location.hostname }},
        user: {{ id: randUser, name: 'owner@agent-signet', displayName: 'Agent Signet Owner' }},
        pubKeyCredParams: [{{ type: 'public-key', alg: -7 }}],
        authenticatorSelection: {{
          authenticatorAttachment: 'platform',
          userVerification: 'required',
          residentKey: 'preferred',
          requireResidentKey: false,
        }},
        challenge: randChallenge,
        timeout: 60000,
      }},
    }});
    if (!cred || !cred.response || typeof cred.response.getPublicKey !== 'function') {{
      throw new Error('Browser did not return a P-256 public key.');
    }}
    const spki = cred.response.getPublicKey();
    if (!spki) throw new Error('Empty SPKI public key.');
    const pubkey_hex = extractP256PubkeyHex(spki);
    const credential_id = bufToB64Url(cred.rawId);
    const res = await fetch(`/api/ssh-cert/enroll/${{encodeURIComponent(TOK)}}`, {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ pubkey_hex, credential_id }}),
    }});
    const body = await res.json();
    if (!res.ok || !body.ok) throw new Error(body.error || `HTTP ${{res.status}}`);
    btn.classList.add('hidden');
    document.getElementById('heading').textContent = 'Face ID Passkey enrolled';
    setMsg(`Enrolled ${{body.key.id}}. You can now approve remote root SSH requests with Face ID.`, 'status-ok');
  }} catch (err) {{
    btn.disabled = false;
    setMsg(err.message || 'Enrollment failed.', 'status-err');
  }}
}});
</script>
</body>
</html>"""
