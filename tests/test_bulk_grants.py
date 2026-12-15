"""Tests for bulk agent grant/revoke API, cryptographic batch policy sealing, and Web UI."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

from agent_signet.alignment import JudgeConfig
from agent_signet.host_auth import host_headers
from agent_signet.server import SignetContext, create_server
from agent_signet.web_ui import DASHBOARD_HTML


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _openssl_generate_p256_keypair(tmpdir: Path) -> tuple[Path, str]:
    tmpdir.mkdir(parents=True, exist_ok=True)
    priv = tmpdir / "priv.pem"
    pub_der = tmpdir / "pub.der"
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
    payload_txt: str,
    *,
    origin: str = "http://localhost:8787",
    rp_id: str = "localhost",
    flags: int = 0x05,
    cred_id: str = "cred-passkey-1",
) -> dict:
    ch_b64u = _b64u(hashlib.sha256(payload_txt.encode("utf-8")).digest())
    client_raw = json.dumps({"type": "webauthn.get", "challenge": ch_b64u, "origin": origin}).encode("utf-8")
    auth_data = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([flags]) + struct.pack(">I", 1)
    sig_hex = _openssl_sign_sha256(priv_pem, auth_data + hashlib.sha256(client_raw).digest())
    return {
        "credential_id": cred_id,
        "authenticator_data_b64": _b64u(auth_data),
        "client_data_json_b64": _b64u(client_raw),
        "signature_hex": sig_hex,
    }


@unittest.skipUnless(shutil.which("openssl") is not None, "requires openssl binary")
class TestBulkGrants(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ctx = SignetContext(self.root, judge_config=JudgeConfig(provider="heuristic"))
        self.addCleanup(self.ctx.close)
        self.ctx.store.upsert_upstream("demo-mail", "work", "builtin_demo", {})
        self.ctx.store.upsert_upstream("demo-mail", "personal", "builtin_demo", {})
        self.ctx.store.upsert_upstream("instagram", "rack", "builtin_demo", {})
        self.ctx.store.upsert_upstream("instagram", "dev", "builtin_demo", {})

        self.agent_tokens: dict[str, str] = {}
        self.agent_keys: dict[str, Path] = {}
        specs = [
            ("local-agy", "Local AGY", [{"integration": "demo-mail", "instance": "work", "hard_confirm": ["delete_permanently"]}]),
            ("vps-hermes", "VPS Hermes", []),
            ("vps-rack", "VPS RACK", [{"integration": "demo-mail", "instance": "personal"}]),
            ("vps-socials", "VPS Socials", []),
        ]
        for aid, name, grants in specs:
            _, tok = self.ctx.store.create_agent(aid, name, grants, assurance_tier="standard")
            self.agent_tokens[aid] = tok
            kp = self.root / f"host-{aid}.key"
            kp.write_text(self.ctx.store.host_key_for_agent(aid).hex(), encoding="ascii")
            self.agent_keys[aid] = kp

        self.server = create_server("127.0.0.1", 0, self.ctx)
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        env = patch.dict(os.environ, SIGNET_QUIET="1")
        env.start()
        self.addCleanup(env.stop)

    def _post_admin(self, path: str, payload: dict) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.ctx.admin_token}",
        }
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def _eval_as(self, agent_id: str, tool_name: str, user_msg: str = "List messages") -> tuple[int, dict]:
        path = "/v1/evaluate"
        payload = {
            "tool_name": tool_name,
            "tool_args": {},
            "conversation_id": f"conv-{agent_id}",
            "user_messages": [user_msg],
        }
        data = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.agent_tokens[agent_id]}",
        }
        with patch.dict(os.environ, SIGNET_HOST_KEY_FILE=str(self.agent_keys[agent_id])):
            headers.update(host_headers(path, data))
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_bulk_grant_and_revoke_unlocked_preserves_existing_custom_rules(self):
        # Bulk grant demo-mail/work + instagram/rack across local-agy and vps-hermes
        # local-agy already has demo-mail/work with hard_confirm -> must be preserved!
        st, body = self._post_admin(
            "/admin/api/agents/bulk-grants",
            {
                "action": "grant",
                "agent_ids": ["local-agy", "vps-hermes", "vps-rack"],
                "grants": [
                    {"integration": "demo-mail", "instance": "work"},
                    {"integration": "instagram", "instance": "rack"},
                ],
            },
        )
        self.assertEqual(st, 200, body)
        self.assertEqual(body["updated_ids"], ["local-agy", "vps-hermes", "vps-rack"])
        self.assertEqual(body["unchanged_ids"], [])

        agy = self.ctx.store.get_agent("local-agy")
        self.assertIsNotNone(agy)
        work_grant = next(g for g in agy["grants"] if g.get("integration") == "demo-mail" and g.get("instance") == "work")
        self.assertEqual(work_grant.get("hard_confirm"), ["delete_permanently"])
        self.assertTrue(any(g.get("integration") == "instagram" and g.get("instance") == "rack" for g in agy["grants"]))

        # Re-applying the same grant is a pure no-op
        st2, body2 = self._post_admin(
            "/admin/api/agents/bulk-grants",
            {
                "action": "grant",
                "agent_ids": ["local-agy", "vps-hermes"],
                "grants": [{"integration": "instagram", "instance": "rack"}],
            },
        )
        self.assertEqual(st2, 200, body2)
        self.assertEqual(body2["updated_ids"], [])
        self.assertEqual(body2["unchanged_ids"], ["local-agy", "vps-hermes"])

        # Bulk revoke instagram/rack across local-agy and vps-hermes, preserving other grants
        st3, body3 = self._post_admin(
            "/admin/api/agents/bulk-grants",
            {
                "action": "revoke",
                "agent_ids": ["local-agy", "vps-hermes", "vps-socials"],
                "grants": [{"integration": "instagram", "instance": "rack"}],
            },
        )
        self.assertEqual(st3, 200, body3)
        self.assertEqual(body3["updated_ids"], ["local-agy", "vps-hermes"])
        self.assertEqual(body3["unchanged_ids"], ["vps-socials"])
        agy_after = self.ctx.store.get_agent("local-agy")
        self.assertEqual(len(agy_after["grants"]), 1)
        self.assertEqual(agy_after["grants"][0]["integration"], "demo-mail")

    def test_bulk_grant_validation_errors(self):
        st_bad_act, _ = self._post_admin(
            "/admin/api/agents/bulk-grants",
            {"action": "purge", "agent_ids": ["vps-hermes"], "grants": [{"integration": "instagram", "instance": "rack"}]},
        )
        self.assertEqual(st_bad_act, 400)

        st_missing, _ = self._post_admin(
            "/admin/api/agents/bulk-grants",
            {"action": "grant", "agent_ids": ["nonexistent-agent"], "grants": [{"integration": "instagram", "instance": "rack"}]},
        )
        self.assertEqual(st_missing, 404)

        self.ctx.store.revoke_agent("vps-socials")
        st_revoked, _ = self._post_admin(
            "/admin/api/agents/bulk-grants",
            {"action": "grant", "agent_ids": ["vps-socials"], "grants": [{"integration": "instagram", "instance": "rack"}]},
        )
        self.assertEqual(st_revoked, 400)

    def test_bulk_grant_one_webauthn_passkey_seals_multiple_agents_and_detects_tampering(self):
        pk_priv, pk_pub = _openssl_generate_p256_keypair(self.root / "wa")
        st_enr, _ = self._post_admin(
            "/admin/api/owner-keys",
            {"pubkey_hex": pk_pub, "credential_id": "cred-passkey-1", "key_type": "webauthn_passkey", "label": "Mac Touch ID"},
        )
        self.assertEqual(st_enr, 200)

        req_payload = {
            "action": "grant",
            "agent_ids": ["vps-hermes", "vps-rack", "vps-socials"],
            "grants": [
                {"integration": "demo-mail", "instance": "work"},
                {"integration": "instagram", "instance": "rack"},
            ],
        }
        # 1. Single 428 challenge covers all 3 agents
        st_428, b428 = self._post_admin("/admin/api/agents/bulk-grants", req_payload)
        self.assertEqual(st_428, 428, b428)
        self.assertEqual(b428["decision"], "owner_touchid_required")
        ch = b428["challenge"]
        self.assertTrue(ch["payload_to_sign"].startswith("signet-policy-batch-v1\ncount=3\n"))

        # 2. Missing UV flag rejected with 403
        bad_wa = _make_webauthn_assertion(pk_priv, ch["payload_to_sign"], flags=0x01)
        st_bad, _ = self._post_admin(
            "/admin/api/agents/bulk-grants",
            {**req_payload, "owner_challenge_id": ch["challenge_id"], "owner_webauthn": bad_wa},
        )
        self.assertEqual(st_bad, 403)

        # 3. Valid single WebAuthn Passkey assertion updates & seals ALL 3 agents atomically
        good_wa = _make_webauthn_assertion(pk_priv, ch["payload_to_sign"])
        st_ok, ok_body = self._post_admin(
            "/admin/api/agents/bulk-grants",
            {**req_payload, "owner_challenge_id": ch["challenge_id"], "owner_webauthn": good_wa},
        )
        self.assertEqual(st_ok, 200, ok_body)
        self.assertEqual(set(ok_body["updated_ids"]), {"vps-hermes", "vps-rack", "vps-socials"})
        for ua in ok_body["agents"]:
            self.assertTrue(ua["policy_sig_hex"])
            self.assertTrue(ua["policy_sig_nonce"].startswith("batch1:"))
            self.assertIn("|webauthn:", ua["policy_sig_nonce"])

        # 4. Every batch-sealed agent passes runtime policy integrity check!
        for aid in ("vps-hermes", "vps-rack", "vps-socials"):
            st_ev, ev = self._eval_as(aid, "demo-mail__work__list_messages")
            self.assertEqual(st_ev, 200, ev)
            self.assertEqual(ev["decision"], "allow", (aid, ev))

        # 5. Direct SQLite tamper on ONE batch-sealed agent fails closed on that agent only
        with self.ctx.store._lock:
            self.ctx.store._conn.execute(
                "UPDATE agents SET grants_json = ? WHERE id = ?",
                (json.dumps([{"integration": "*", "instance": "*"}]), "vps-hermes"),
            )
            self.ctx.store._conn.commit()
            self.ctx.store._agent_auth_cache.clear()
            self.ctx.store._agent_grants_canon_cache.clear()

        st_tamp, tamp_ev = self._eval_as("vps-hermes", "demo-mail__work__list_messages")
        self.assertEqual(st_tamp, 200)
        self.assertEqual(tamp_ev["decision"], "deny")
        self.assertEqual(tamp_ev["tier"], "policy_tamper_detected")

        # Sibling batch-sealed agent remains intact and allowed
        st_sib, sib_ev = self._eval_as("vps-rack", "demo-mail__work__list_messages")
        self.assertEqual(st_sib, 200)
        self.assertEqual(sib_ev["decision"], "allow")

        # 6. Copying a valid batch seal onto a different agent row fails closed!
        rack_agent = self.ctx.store.get_agent("vps-rack")
        with self.ctx.store._lock:
            self.ctx.store._conn.execute(
                "UPDATE agents SET policy_sig_hex = ?, policy_sig_nonce = ?, policy_sig_key_id = ? WHERE id = ?",
                (
                    rack_agent["policy_sig_hex"],
                    rack_agent["policy_sig_nonce"],
                    rack_agent["policy_sig_key_id"],
                    "local-agy",
                ),
            )
            self.ctx.store._conn.commit()
            self.ctx.store._agent_auth_cache.clear()
            self.ctx.store._agent_grants_canon_cache.clear()
        st_copy, copy_ev = self._eval_as("local-agy", "demo-mail__work__list_messages")
        self.assertEqual(st_copy, 200)
        self.assertEqual(copy_ev["decision"], "deny")
        self.assertEqual(copy_ev["tier"], "policy_tamper_detected")

        # 7. Editing one batch-sealed agent independently later keeps other batch-sealed agents valid
        single_grants = [{"integration": "demo-mail", "instance": "work"}]
        st_s428, sb428 = self._post_admin("/admin/api/agents/vps-rack/grants", {"grants": single_grants})
        self.assertEqual(st_s428, 428)
        s_wa = _make_webauthn_assertion(pk_priv, sb428["challenge"]["payload_to_sign"])
        st_sok, sok = self._post_admin(
            "/admin/api/agents/vps-rack/grants",
            {"grants": single_grants, "owner_challenge_id": sb428["challenge"]["challenge_id"], "owner_webauthn": s_wa},
        )
        self.assertEqual(st_sok, 200, sok)
        self.assertTrue(sok["agent"]["policy_sig_nonce"].startswith("webauthn:"))

        st_soc, soc_ev = self._eval_as("vps-socials", "demo-mail__work__list_messages")
        self.assertEqual(st_soc, 200)
        self.assertEqual(soc_ev["decision"], "allow")

        # 8. No-op bulk request under Touch ID lock returns 200 immediately with no 428 prompt
        st_noop, noop_body = self._post_admin(
            "/admin/api/agents/bulk-grants",
            {
                "action": "grant",
                "agent_ids": ["vps-socials"],
                "grants": [{"integration": "instagram", "instance": "rack"}],
            },
        )
        self.assertEqual(st_noop, 200, noop_body)
        self.assertEqual(noop_body["updated_ids"], [])
        self.assertEqual(noop_body["unchanged_ids"], ["vps-socials"])

    def test_bulk_grant_cli_p256_batch_seal(self):
        priv, pub = _openssl_generate_p256_keypair(self.root / "cli")
        st_enr, _ = self._post_admin("/admin/api/owner-keys", {"pubkey_hex": pub, "label": "CLI Touch ID"})
        self.assertEqual(st_enr, 200)

        req_payload = {
            "action": "grant",
            "agent_ids": ["vps-hermes", "vps-socials"],
            "grants": [{"integration": "demo-mail", "instance": "work"}],
        }
        st_428, b428 = self._post_admin("/admin/api/agents/bulk-grants", req_payload)
        self.assertEqual(st_428, 428)
        ch = b428["challenge"]
        sig = _openssl_sign_sha256(priv, ch["payload_to_sign"].encode("utf-8"))
        st_ok, ok_body = self._post_admin(
            "/admin/api/agents/bulk-grants",
            {**req_payload, "owner_challenge_id": ch["challenge_id"], "owner_signature_hex": sig},
        )
        self.assertEqual(st_ok, 200, ok_body)
        for aid in ("vps-hermes", "vps-socials"):
            st_ev, ev = self._eval_as(aid, "demo-mail__work__list_messages")
            self.assertEqual(st_ev, 200)
            self.assertEqual(ev["decision"], "allow")

    def test_dashboard_bulk_ui_js_syntax_and_hooks(self):
        self.assertIn("id=\"bulk-grant-panel\"", DASHBOARD_HTML)
        self.assertIn("/admin/api/agents/bulk-grants", DASHBOARD_HTML)
        self.assertIn("toggleBulkGrantPanel", DASHBOARD_HTML)
        self.assertIn("openBulkGrantForTarget", DASHBOARD_HTML)

        node = shutil.which("node")
        if not node:
            self.skipTest("node binary not installed")
        scripts = re.findall(r"<script[^>]*>(.*?)</script>", DASHBOARD_HTML, flags=re.S)
        self.assertTrue(scripts)
        for idx, code in enumerate(scripts):
            with tempfile.NamedTemporaryFile("w", suffix=f"-bulk-ui-{idx}.js", delete=False) as fh:
                fh.write(code)
                path = fh.name
            try:
                res = subprocess.run([node, "--check", path], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f"JS syntax error in script #{idx}: {res.stderr}")
            finally:
                Path(path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
