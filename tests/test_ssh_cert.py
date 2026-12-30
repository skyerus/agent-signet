"""Tests for Passkey-gated ephemeral OpenSSH root certificate minting."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest.mock import patch

from agent_signet.alignment import JudgeConfig
from agent_signet.server import SignetContext, create_server
from agent_signet.ssh_cert import SSHRootCA, validate_ed25519_pubkey


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _openssl_generate_p256_keypair(tmpdir: Path, name: str = "owner") -> tuple[Path, str]:
    priv = tmpdir / f"{name}_priv.pem"
    pub_der = tmpdir / f"{name}_pub.der"
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "DER", "-out", str(pub_der)],
        check=True,
        capture_output=True,
    )
    raw_der = pub_der.read_bytes()
    idx = raw_der.rfind(b"\x03\x42\x00\x04")
    assert idx != -1
    uncompressed = raw_der[idx + 3 : idx + 3 + 65]
    assert len(uncompressed) == 65 and uncompressed[0] == 0x04
    return priv, uncompressed.hex()


def _openssl_sign_sha256(priv_pem: Path, payload: bytes) -> str:
    res = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(priv_pem)],
        input=payload,
        check=True,
        capture_output=True,
    )
    return res.stdout.hex()


def _make_webauthn_assertion(
    priv_pem: Path,
    payload: bytes,
    *,
    credential_id: str,
    origin: str = "https://connect.sablehouse.studio",
    flags: int = 0x05,  # UP (0x01) | UV (0x04)
) -> dict[str, str]:
    parsed = urllib.parse.urlparse(origin)
    rp_id = (parsed.hostname or "").encode("utf-8")
    auth_data = hashlib.sha256(rp_id).digest() + bytes([flags]) + struct.pack(">I", 1)
    client_obj = {
        "type": "webauthn.get",
        "challenge": _b64url(hashlib.sha256(payload).digest()),
        "origin": origin,
    }
    client_raw = json.dumps(client_obj, separators=(",", ":")).encode("utf-8")
    sig_hex = _openssl_sign_sha256(priv_pem, auth_data + hashlib.sha256(client_raw).digest())
    return {
        "credential_id": credential_id,
        "authenticator_data_b64": _b64url(auth_data),
        "client_data_json_b64": _b64url(client_raw),
        "signature_hex": sig_hex,
    }


def _generate_ephemeral_ed25519(tmpdir: Path, name: str = "eph") -> tuple[Path, str]:
    key_path = tmpdir / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key_path)],
        check=True,
        capture_output=True,
    )
    pub_line = (tmpdir / f"{name}.pub").read_text(encoding="utf-8").strip()
    return key_path, pub_line


@unittest.skipUnless(
    shutil.which("ssh-keygen") is not None and shutil.which("openssl") is not None,
    "requires ssh-keygen and openssl binaries",
)
class TestSSHCertFlow(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(
            os.environ,
            SIGNET_QUIET="1",
            SIGNET_PUBLIC_URL="https://connect.sablehouse.studio",
        )
        env.start()
        self.addCleanup(env.stop)

        self.ctx = SignetContext(self.root, judge_config=JudgeConfig(provider="heuristic"))
        self.addCleanup(self.ctx.close)

        _, self.ssh_agent_token = self.ctx.store.create_agent(
            "ssh-requester",
            "SSH Requester",
            [{"integration": "ssh_ca", "instance": "*"}],
        )
        _, self.other_ssh_agent_token = self.ctx.store.create_agent(
            "ssh-requester-2",
            "Other SSH Requester",
            [{"integration": "ssh_ca", "instance": "*"}],
        )
        _, self.unprivileged_token = self.ctx.store.create_agent(
            "plain-agent",
            "Plain Agent",
            [{"integration": "demo-mail", "instance": "work"}],
        )

        self.server = create_server("127.0.0.1", 0, self.ctx)
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def _req(
        self,
        method: str,
        path: str,
        payload: dict | None = None,
        *,
        token: str | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, dict | str, dict[str, str]]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers: dict[str, str] = {}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                if "application/json" in hdrs.get("content-type", ""):
                    return resp.status, json.loads(raw), hdrs
                return resp.status, raw, hdrs
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8")
            hdrs = {k.lower(): v for k, v in exc.headers.items()}
            try:
                body: dict | str = json.loads(raw)
            except Exception:
                body = raw
            return exc.code, body, hdrs

    def test_validate_ed25519_pubkey_and_ca_signing(self) -> None:
        _, pub_line = _generate_ephemeral_ed25519(self.root, "unit_eph")
        normalized, fp = validate_ed25519_pubkey(pub_line)
        self.assertTrue(normalized.startswith("ssh-ed25519 "))
        self.assertTrue(fp.startswith("SHA256:"))

        for bad in [
            "",
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ user@host",
            pub_line + "\ncommand=\"id\"",
            "ssh-ed25519 not-valid-base64!!!",
            "ssh-ed25519 " + base64.b64encode(b"short").decode("ascii"),
        ]:
            with self.assertRaises(ValueError):
                validate_ed25519_pubkey(bad)

        ca = SSHRootCA(self.root / "ca_unit")
        ca_pub = ca.ensure_ca()
        self.assertTrue(ca_pub.startswith("ssh-ed25519 "))
        self.assertEqual(os.stat(ca.key_path).st_mode & 0o777, 0o600)

        cert = ca.sign_user_pubkey(
            pub_line,
            principal="root",
            cert_id="signet:test:1",
            ttl_seconds=99999,  # must clamp to 600s
            permit_pty=False,
        )
        self.assertTrue(cert.startswith("ssh-ed25519-cert-v01@openssh.com "))

        cert_file = self.root / "unit-cert.pub"
        cert_file.write_text(cert + "\n", encoding="utf-8")
        inspect = subprocess.run(
            ["ssh-keygen", "-L", "-f", str(cert_file)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.assertIn("user certificate", inspect)
        self.assertIn("root", inspect)
        self.assertIn("signet:test:1", inspect)
        self.assertNotIn("permit-agent-forwarding", inspect)
        self.assertNotIn("permit-port-forwarding", inspect)
        self.assertNotIn("permit-pty", inspect)
        import datetime
        import re as _re

        m_valid = _re.search(
            r"Valid:\s+from\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\s+to\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})",
            inspect,
        )
        self.assertIsNotNone(m_valid, f"Expected Valid: window in ssh-keygen -L output:\n{inspect}")
        assert m_valid is not None
        valid_from = datetime.datetime.fromisoformat(m_valid.group(1))
        valid_to = datetime.datetime.fromisoformat(m_valid.group(2))
        lifetime_secs = (valid_to - valid_from).total_seconds()
        self.assertGreater(lifetime_secs, 0)
        self.assertLessEqual(
            lifetime_secs,
            635.0,
            f"Expected TTL clamped to <= 600s (+ backdate skew), got {lifetime_secs}s from:\n{inspect}",
        )

        pty_cert = ca.sign_user_pubkey(
            pub_line,
            principal="root",
            cert_id="signet:test:pty",
            ttl_seconds=120,
            permit_pty=True,
        )
        pty_file = self.root / "unit-pty-cert.pub"
        pty_file.write_text(pty_cert + "\n", encoding="utf-8")
        inspect_pty = subprocess.run(
            ["ssh-keygen", "-L", "-f", str(pty_file)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.assertIn("permit-pty", inspect_pty)
        self.assertNotIn("permit-port-forwarding", inspect_pty)

    def test_rbac_fail_closed_enroll_approve_and_single_use_wait(self) -> None:
        _, pub_line = _generate_ephemeral_ed25519(self.root, "flow_eph")

        # 1. RBAC on /v1/ssh-cert/request
        st, _, _ = self._req("POST", "/v1/ssh-cert/request", {"pubkey": pub_line})
        self.assertEqual(st, 401)
        st, _, _ = self._req("POST", "/v1/ssh-cert/request", {"pubkey": pub_line}, token=self.unprivileged_token)
        self.assertEqual(st, 403)

        # 2. Request succeeds for ssh_ca agent and uses SIGNET_PUBLIC_URL
        st, created, _ = self._req(
            "POST",
            "/v1/ssh-cert/request",
            {
                "pubkey": pub_line,
                "principal": "root",
                "command": "systemctl restart caddy",
                "reason": "Apply Caddy config",
                "ttl_seconds": 300,
            },
            token=self.ssh_agent_token,
        )
        self.assertEqual(st, 200, created)
        assert isinstance(created, dict)
        req_id = created["request_id"]
        approve_url = created["approve_url"]
        self.assertTrue(approve_url.startswith("https://connect.sablehouse.studio/ssh-approve/"))
        view_tok = urllib.parse.parse_qs(urllib.parse.urlparse(approve_url).query)["t"][0]

        # 3. Wrong view token rejected; valid view token renders HTML with no-store
        st, _, _ = self._req("GET", f"/ssh-approve/{req_id}?t=wrong")
        self.assertEqual(st, 404)
        st, html_page, hdrs = self._req("GET", f"/ssh-approve/{req_id}?t={view_tok}")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")
        self.assertIn("Approve with Face ID", str(html_page))

        # 4. Fail-closed before any Passkey is enrolled
        priv, pub_hex = _openssl_generate_p256_keypair(self.root, "iphone")
        cred_id = _b64url(b"iphone-faceid-cred-1")
        st, detail, _ = self._req("GET", f"/api/ssh-cert/{req_id}?t={view_tok}")
        self.assertEqual(st, 200)
        assert isinstance(detail, dict)
        self.assertEqual(detail["passkey_credential_ids"], [])
        payload_bytes = detail["payload_to_sign"].encode("utf-8")

        wa_valid = _make_webauthn_assertion(priv, payload_bytes, credential_id=cred_id)
        st, err, _ = self._req(
            "POST",
            f"/api/ssh-cert/{req_id}/approve",
            {"view_token": view_tok, "owner_webauthn": wa_valid},
        )
        self.assertEqual(st, 403, err)

        # 5. Mint one-time enrollment link, enroll iPhone Passkey, verify token cannot be reused
        st, enroll_res, _ = self._req(
            "POST",
            "/admin/api/ssh-cert/enroll-link",
            {"label": "iPhone Face ID"},
            token=self.ctx.admin_token,
        )
        self.assertEqual(st, 200, enroll_res)
        assert isinstance(enroll_res, dict)
        enroll_tok = enroll_res["token"]
        self.assertTrue(enroll_res["enroll_url"].startswith("https://connect.sablehouse.studio/ssh-enroll/"))

        st, enroll_html, hdrs = self._req("GET", f"/ssh-enroll/{enroll_tok}")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        self.assertIn("Enroll with Face ID", str(enroll_html))

        # Malformed pubkey must fail 400 without consuming the link
        st, _, _ = self._req(
            "POST",
            f"/api/ssh-cert/enroll/{enroll_tok}",
            {"pubkey_hex": "deadbeef", "credential_id": cred_id},
        )
        self.assertEqual(st, 400)

        # Valid enrollment succeeds
        st, enr_ok, _ = self._req(
            "POST",
            f"/api/ssh-cert/enroll/{enroll_tok}",
            {"pubkey_hex": pub_hex, "credential_id": cred_id},
        )
        self.assertEqual(st, 200, enr_ok)

        # Token is now burned
        st, _, _ = self._req(
            "POST",
            f"/api/ssh-cert/enroll/{enroll_tok}",
            {"pubkey_hex": pub_hex, "credential_id": cred_id},
        )
        self.assertEqual(st, 404)

        # 6. Negative WebAuthn checks after enrollment
        # 6a. Wrong origin
        wa_bad_origin = _make_webauthn_assertion(priv, payload_bytes, credential_id=cred_id, origin="https://evil.example")
        st, _, _ = self._req(
            "POST",
            f"/api/ssh-cert/{req_id}/approve",
            {"view_token": view_tok, "owner_webauthn": wa_bad_origin},
        )
        self.assertEqual(st, 403)

        # 6b. Missing UV flag (UP only, no biometric)
        wa_no_uv = _make_webauthn_assertion(priv, payload_bytes, credential_id=cred_id, flags=0x01)
        st, _, _ = self._req(
            "POST",
            f"/api/ssh-cert/{req_id}/approve",
            {"view_token": view_tok, "owner_webauthn": wa_no_uv},
        )
        self.assertEqual(st, 403)

        # 6c. Wrong view token
        st, _, _ = self._req(
            "POST",
            f"/api/ssh-cert/{req_id}/approve",
            {"view_token": "wrong", "owner_webauthn": wa_valid},
        )
        self.assertEqual(st, 403)

        # 7. Concurrent /wait wakes immediately on valid Face ID approval
        wait_box: dict[str, object] = {}

        def _waiter() -> None:
            st_w, body_w, _ = self._req(
                "GET",
                f"/v1/ssh-cert/{req_id}/wait?timeout=15",
                token=self.ssh_agent_token,
                timeout=20.0,
            )
            wait_box["status_code"] = st_w
            wait_box["body"] = body_w

        t = threading.Thread(target=_waiter, daemon=True)
        t.start()

        # Other ssh_ca agent cannot peek/steal this request
        st_other, _, _ = self._req("GET", f"/v1/ssh-cert/{req_id}/wait?timeout=1", token=self.other_ssh_agent_token)
        self.assertEqual(st_other, 404)

        # Approve with valid Face ID WebAuthn assertion
        st_app, app_body, _ = self._req(
            "POST",
            f"/api/ssh-cert/{req_id}/approve",
            {"view_token": view_tok, "owner_webauthn": wa_valid},
        )
        self.assertEqual(st_app, 200, app_body)

        t.join(timeout=10.0)
        self.assertEqual(wait_box.get("status_code"), 200)
        wait_body = wait_box["body"]
        assert isinstance(wait_body, dict)
        self.assertTrue(wait_body["ok"])
        self.assertEqual(wait_body["status"], "approved")
        self.assertTrue(wait_body["certificate"].startswith("ssh-ed25519-cert-v01@openssh.com "))

        # 8. Second /wait must NOT return the certificate again
        st2, body2, _ = self._req("GET", f"/v1/ssh-cert/{req_id}/wait?timeout=1", token=self.ssh_agent_token)
        self.assertEqual(st2, 200)
        assert isinstance(body2, dict)
        self.assertEqual(body2["status"], "consumed")
        self.assertNotIn("certificate", body2)

        # 9. Admin CA endpoint returns matching public key
        st_ca, ca_info, _ = self._req("GET", "/admin/api/ssh-cert/ca", token=self.ctx.admin_token)
        self.assertEqual(st_ca, 200)
        assert isinstance(ca_info, dict)
        self.assertTrue(ca_info["ca_public_key"].startswith("ssh-ed25519 "))

        # 10. Audit entries exist
        audit = self.ctx.store.list_audit(limit=30)
        actions = {row["event_type"] for row in audit}
        self.assertTrue({"ssh_cert_requested", "owner_key_enrolled", "ssh_cert_approved", "ssh_cert_issued"}.issubset(actions))

    def test_deny_wakes_waiter_without_cert(self) -> None:
        _, pub_line = _generate_ephemeral_ed25519(self.root, "deny_eph")
        st, created, _ = self._req(
            "POST",
            "/v1/ssh-cert/request",
            {"pubkey": pub_line, "command": "rm -rf /nope"},
            token=self.ssh_agent_token,
        )
        self.assertEqual(st, 200)
        assert isinstance(created, dict)
        req_id = created["request_id"]
        view_tok = urllib.parse.parse_qs(urllib.parse.urlparse(created["approve_url"]).query)["t"][0]

        wait_box: dict[str, object] = {}

        def _waiter() -> None:
            st_w, body_w, _ = self._req(
                "GET",
                f"/v1/ssh-cert/{req_id}/wait?timeout=15",
                token=self.ssh_agent_token,
                timeout=20.0,
            )
            wait_box["status_code"] = st_w
            wait_box["body"] = body_w

        t = threading.Thread(target=_waiter, daemon=True)
        t.start()

        st_d, d_body, _ = self._req(
            "POST",
            f"/api/ssh-cert/{req_id}/deny",
            {"view_token": view_tok, "note": "Not now"},
        )
        self.assertEqual(st_d, 200, d_body)

        t.join(timeout=10.0)
        self.assertEqual(wait_box.get("status_code"), 200)
        wait_body = wait_box["body"]
        assert isinstance(wait_body, dict)
        self.assertFalse(wait_body["ok"])
        self.assertEqual(wait_body["status"], "denied")
        self.assertNotIn("certificate", wait_body)


if __name__ == "__main__":
    unittest.main()
