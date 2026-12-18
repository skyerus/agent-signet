"""Tests for Milestone 4: Pure-Python NIST P-256 ECDSA Touch ID verification and Hub challenge flow."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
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
from agent_signet.touchid import verify_p256_ecdsa_sha256

ROOT = Path(__file__).resolve().parents[1]


def _openssl_generate_p256_keypair(tmpdir: Path) -> tuple[Path, str]:
    """Generate a real NIST P-256 keypair with OpenSSL and return `(priv_pem_path, uncompressed_pubkey_hex)`."""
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
    # SubjectPublicKeyInfo for P-256 ends with the 65-byte uncompressed point (04 || X || Y)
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


@unittest.skipUnless(shutil.which("openssl") is not None, "requires openssl binary")
class TestTouchIdApproval(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ctx = SignetContext(self.root, judge_config=JudgeConfig(provider="heuristic"))
        self.addCleanup(self.ctx.close)
        self.ctx.store.upsert_upstream("demo-mail", "work", "builtin_demo", {})
        _, self.token = self.ctx.store.create_agent(
            "mac-agent",
            "Mac Agent",
            [{"integration": "demo-mail", "instance": "work", "hard_confirm": ["delete_permanently"]}],
            assurance_tier="standard",
        )
        self.server = create_server("127.0.0.1", 0, self.ctx)
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.key = self.root / "host.key"
        self.key.write_text(self.ctx.store.host_key_for_agent("mac-agent").hex(), encoding="ascii")
        env = patch.dict(os.environ, SIGNET_QUIET="1", SIGNET_HOST_KEY_FILE=str(self.key))
        env.start()
        self.addCleanup(env.stop)

    def _post(self, path: str, payload: dict, *, sign: bool = True, admin: bool = False) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8")
        tok = self.ctx.admin_token if admin else self.token
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {tok}"}
        if sign and not admin:
            headers.update(host_headers(path, data))
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_pure_python_p256_matches_openssl_and_rejects_tampering(self):
        priv, pub_hex = _openssl_generate_p256_keypair(self.root)
        _, other_pub_hex = _openssl_generate_p256_keypair(self.root / "other" if (self.root / "other").mkdir() is None else self.root)
        msg = b"signet-touchid-v1\nchallenge-123\nmac-agent\nmcp:demo-mail/work:delete_permanently"
        sig_hex = _openssl_sign_sha256(priv, msg)

        self.assertTrue(verify_p256_ecdsa_sha256(pub_hex, msg, sig_hex))
        self.assertFalse(verify_p256_ecdsa_sha256(pub_hex, msg + b"!", sig_hex))
        self.assertFalse(verify_p256_ecdsa_sha256(other_pub_hex, msg, sig_hex))
        # Flip last byte of DER signature
        tampered = sig_hex[:-2] + f"{(int(sig_hex[-2:], 16) ^ 0x01):02x}"
        self.assertFalse(verify_p256_ecdsa_sha256(pub_hex, msg, tampered))

    def test_hub_touchid_challenge_mints_single_use_lease_and_blocks_replay(self):
        priv, pub_hex = _openssl_generate_p256_keypair(self.root)
        st_reg, reg = self._post(
            "/admin/api/agents/mac-agent/touchid-keys",
            {"pubkey_hex": pub_hex, "label": "MacBook Pro Touch ID"},
            admin=True,
        )
        self.assertEqual(st_reg, 200, reg)

        # 1. Trigger hard_confirm delete from standard with touchid_capable=True
        st_ev, ev = self._post(
            "/v1/evaluate",
            {
                "tool_name": "demo-mail__work__delete_permanently",
                "tool_args": {"id": "msg_1"},
                "conversation_id": "conv-tid-1",
                "user_messages": ["Delete msg_1 permanently"],
                "touchid_capable": True,
            },
        )
        self.assertEqual(st_ev, 200)
        self.assertEqual(ev["decision"], "touchid_required")
        challenge = ev["challenge"]
        payload = challenge["payload_to_sign"].encode("utf-8")

        # 2. Invalid signature rejected (does not mint lease)
        st_bad, _ = self._post(
            "/v1/touchid/verify",
            {"challenge_id": challenge["challenge_id"], "signature_hex": "3006020101020101"},
            sign=False,
        )
        self.assertEqual(st_bad, 403)

        # 3. Real P-256 signature verified -> mints 30s single-use lease!
        sig_hex = _openssl_sign_sha256(priv, payload)
        st_ok, ok = self._post(
            "/v1/touchid/verify",
            {"challenge_id": challenge["challenge_id"], "signature_hex": sig_hex},
            sign=False,
        )
        self.assertEqual(st_ok, 200, ok)
        self.assertEqual(ok["decision"], "allow")
        self.assertEqual(ok["tier"], "touchid_approved")

        # 4. Replay of the same challenge is rejected
        st_rep, _ = self._post(
            "/v1/touchid/verify",
            {"challenge_id": challenge["challenge_id"], "signature_hex": sig_hex},
            sign=False,
        )
        self.assertEqual(st_rep, 403)

        # 5. Minted lease allows exact MCP call once, then fails closed
        st_mcp, mcp_res = self._post(
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "demo-mail__work__delete_permanently", "arguments": {"id": "msg_1"}},
            },
            sign=False,
        )
        self.assertEqual(st_mcp, 200)
        self.assertFalse(mcp_res["result"].get("isError"), mcp_res)

        st_mcp2, mcp_res2 = self._post(
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "demo-mail__work__delete_permanently", "arguments": {"id": "msg_1"}},
            },
            sign=False,
        )
        self.assertTrue(mcp_res2["result"].get("isError"))
        self.assertIn("Lease Required", mcp_res2["result"]["content"][0]["text"])

    @unittest.skipUnless(sys.platform == "darwin" and shutil.which("swiftc") is not None, "requires macOS + swiftc")
    def test_macos_secure_enclave_binary_init_and_biometry_enforcement(self):
        build_sh = ROOT / "tools" / "touchid-signer" / "build.sh"
        binary = self.root / "signet-touchid"
        key_dir = self.root / "se-keys"
        subprocess.run(["bash", str(build_sh), str(binary)], check=True, capture_output=True)

        st = json.loads(subprocess.check_output([str(binary), "status", "--key-dir", str(key_dir)], text=True))
        self.assertIn("secure_enclave_available", st)
        if not st["secure_enclave_available"]:
            self.skipTest("Secure Enclave not available on this runner")

        res1 = json.loads(
            subprocess.check_output(
                [str(binary), "init", "--tag", "io.agent-signet.touchid.test", "--key-dir", str(key_dir)],
                text=True,
            )
        )
        self.assertTrue(res1["created"])
        self.assertEqual(len(res1["pubkey_hex"]), 130)
        self.assertTrue(res1["pubkey_hex"].startswith("04"))
        key_path = Path(res1["key_path"])
        self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)

        # Idempotent second init returns the exact same public key
        res2 = json.loads(
            subprocess.check_output(
                [str(binary), "init", "--tag", "io.agent-signet.touchid.test", "--key-dir", str(key_dir)],
                text=True,
            )
        )
        self.assertFalse(res2["created"])
        self.assertEqual(res2["pubkey_hex"], res1["pubkey_hex"])

        # Registering the real SE public key on the Hub succeeds
        st_reg, reg = self._post(
            "/admin/api/agents/mac-agent/touchid-keys",
            {"pubkey_hex": res1["pubkey_hex"], "label": "SE Hardware Test"},
            admin=True,
        )
        self.assertEqual(st_reg, 200, reg)

        # Signing with --no-ui MUST be rejected by Secure Enclave hardware (no silent bypass)
        sign_proc = subprocess.run(
            [str(binary), "sign", "--tag", "io.agent-signet.touchid.test", "--key-dir", str(key_dir), "--no-ui"],
            input=b"signet-touchid-v1\nchallenge-1\nmac-agent\ntool",
            capture_output=True,
        )
        self.assertEqual(sign_proc.returncode, 2)

    def test_owner_touchid_gates_policy_mutations_and_detects_direct_db_tampering(self):
        owner_priv, owner_pub = _openssl_generate_p256_keypair(self.root / "owner" if (self.root / "owner").mkdir() is None else self.root)
        attacker_priv, attacker_pub = _openssl_generate_p256_keypair(self.root / "attacker" if (self.root / "attacker").mkdir() is None else self.root)

        # 1. Enroll Owner Touch ID key (first key succeeds via admin.token)
        st_enr, enr = self._post(
            "/admin/api/owner-keys",
            {"pubkey_hex": owner_pub, "label": "Owner MacBook Touch ID"},
            admin=True,
        )
        self.assertEqual(st_enr, 200, enr)
        self.assertTrue(enr["owner_policy_lock_active"])

        # 2. Rogue admin caller cannot enroll a second owner key without Owner Touch ID (428)
        st_rogue_key, rogue_key = self._post(
            "/admin/api/owner-keys",
            {"pubkey_hex": attacker_pub, "label": "Attacker Key"},
            admin=True,
        )
        self.assertEqual(st_rogue_key, 428)
        self.assertEqual(rogue_key["decision"], "owner_touchid_required")

        # 3. Rogue admin caller cannot strip hard_confirm from mac-agent without Owner Touch ID (428)
        stripped_grants = [{"integration": "demo-mail", "instance": "work"}]
        st_428, body_428 = self._post(
            "/admin/api/agents/mac-agent/grants",
            {"grants": stripped_grants},
            admin=True,
        )
        self.assertEqual(st_428, 428, body_428)
        ch = body_428["challenge"]

        # 4. Attacker signature on that challenge is rejected (403)
        bad_sig = _openssl_sign_sha256(attacker_priv, ch["payload_to_sign"].encode("utf-8"))
        st_403, _ = self._post(
            "/admin/api/agents/mac-agent/grants",
            {"grants": stripped_grants, "owner_challenge_id": ch["challenge_id"], "owner_signature_hex": bad_sig},
            admin=True,
        )
        self.assertEqual(st_403, 403)

        # 5. Legitimate Owner Touch ID signature updates grants AND cryptographically seals the policy row
        new_grants = [{"integration": "demo-mail", "instance": "work", "hard_confirm": ["delete_permanently"]}]
        st_ch2, body_ch2 = self._post(
            "/admin/api/agents/mac-agent/grants",
            {"grants": new_grants},
            admin=True,
        )
        self.assertEqual(st_ch2, 428)
        ch2 = body_ch2["challenge"]
        good_sig = _openssl_sign_sha256(owner_priv, ch2["payload_to_sign"].encode("utf-8"))
        st_ok, ok_body = self._post(
            "/admin/api/agents/mac-agent/grants",
            {"grants": new_grants, "owner_challenge_id": ch2["challenge_id"], "owner_signature_hex": good_sig},
            admin=True,
        )
        self.assertEqual(st_ok, 200, ok_body)
        self.assertTrue(ok_body["agent"]["policy_sig_hex"])

        # 6. Normal read works while policy seal is intact
        st_read, read_ev = self._post(
            "/v1/evaluate",
            {
                "tool_name": "demo-mail__work__list_messages",
                "tool_args": {},
                "conversation_id": "conv-sealed",
                "user_messages": ["List messages"],
            },
        )
        self.assertEqual(st_read, 200)
        self.assertEqual(read_ev["decision"], "allow")

        # 7. Direct SQLite DB tampering (stripping hard_confirm behind the Hub's back) -> FAILS CLOSED!
        with self.ctx.store._lock:
            self.ctx.store._conn.execute(
                "UPDATE agents SET grants_json = ? WHERE id = ?",
                (json.dumps([{"integration": "demo-mail", "instance": "work"}]), "mac-agent"),
            )
            self.ctx.store._conn.commit()
            self.ctx.store._agent_auth_cache.clear()

        st_tamp, tamp_ev = self._post(
            "/v1/evaluate",
            {
                "tool_name": "demo-mail__work__delete_permanently",
                "tool_args": {"id": "msg_1"},
                "conversation_id": "conv-sealed",
                "user_messages": ["Delete msg_1"],
            },
        )
        self.assertEqual(st_tamp, 200)
        self.assertEqual(tamp_ev["decision"], "deny")
        self.assertEqual(tamp_ev["tier"], "policy_tamper_detected")

    def test_webauthn_passkey_portal_assertion_seals_policy_and_rejects_uv_missing_or_tamper(self):
        import base64
        import hashlib
        import struct

        def b64u(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

        def make_assertion(priv_pem: Path, payload_txt: str, *, origin: str = "http://localhost:8787", rp_id: str = "localhost", flags: int = 0x05, cred_id: str = "cred-passkey-1") -> dict:
            ch_b64u = b64u(hashlib.sha256(payload_txt.encode("utf-8")).digest())
            client_raw = json.dumps({"type": "webauthn.get", "challenge": ch_b64u, "origin": origin}).encode("utf-8")
            auth_data = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([flags]) + struct.pack(">I", 1)
            sig_hex = _openssl_sign_sha256(priv_pem, auth_data + hashlib.sha256(client_raw).digest())
            return {
                "credential_id": cred_id,
                "authenticator_data_b64": b64u(auth_data),
                "client_data_json_b64": b64u(client_raw),
                "signature_hex": sig_hex,
            }

        wa_dir = self.root / "wa"
        wa_dir.mkdir()
        pk_priv, pk_pub = _openssl_generate_p256_keypair(wa_dir)

        # 1. Enroll WebAuthn Browser Passkey as Owner Key
        st_enr, enr = self._post(
            "/admin/api/owner-keys",
            {"pubkey_hex": pk_pub, "credential_id": "cred-passkey-1", "key_type": "webauthn_passkey", "label": "Chrome Touch ID"},
            admin=True,
        )
        self.assertEqual(st_enr, 200, enr)
        self.assertEqual(enr["key"]["credential_id"], "cred-passkey-1")

        # 2. Request grant edit -> HTTP 428 includes passkey_credential_ids
        new_grants = [{"integration": "demo-mail", "instance": "work", "hard_confirm": ["delete_permanently"]}]
        st_428, b428 = self._post("/admin/api/agents/mac-agent/grants", {"grants": new_grants}, admin=True)
        self.assertEqual(st_428, 428, b428)
        self.assertEqual(b428["passkey_credential_ids"], ["cred-passkey-1"])
        ch = b428["challenge"]

        # 3. Missing UV (Touch ID) flag (0x01 only) -> rejected 403
        no_uv = make_assertion(pk_priv, ch["payload_to_sign"], flags=0x01)
        st_nouv, _ = self._post(
            "/admin/api/agents/mac-agent/grants",
            {"grants": new_grants, "owner_challenge_id": ch["challenge_id"], "owner_webauthn": no_uv},
            admin=True,
        )
        self.assertEqual(st_nouv, 403)

        # 4. Insecure non-localhost HTTP origin -> rejected 403
        bad_orig = make_assertion(pk_priv, ch["payload_to_sign"], origin="http://evil.example.com", rp_id="evil.example.com")
        st_orig, _ = self._post(
            "/admin/api/agents/mac-agent/grants",
            {"grants": new_grants, "owner_challenge_id": ch["challenge_id"], "owner_webauthn": bad_orig},
            admin=True,
        )
        self.assertEqual(st_orig, 403)

        # 5. Valid WebAuthn Passkey assertion -> 200 OK & seals policy with webauthn: nonce
        good_wa = make_assertion(pk_priv, ch["payload_to_sign"])
        st_ok, ok_body = self._post(
            "/admin/api/agents/mac-agent/grants",
            {"grants": new_grants, "owner_challenge_id": ch["challenge_id"], "owner_webauthn": good_wa},
            admin=True,
        )
        self.assertEqual(st_ok, 200, ok_body)
        self.assertTrue(ok_body["agent"]["policy_sig_nonce"].startswith("webauthn:"))

        # 6. Sealed policy passes normal read evaluation
        st_read, read_ev = self._post(
            "/v1/evaluate",
            {
                "tool_name": "demo-mail__work__list_messages",
                "tool_args": {},
                "conversation_id": "conv-wa",
                "user_messages": ["List messages"],
            },
        )
        self.assertEqual(st_read, 200)
        self.assertEqual(read_ev["decision"], "allow")

        # 7. Direct SQLite tamper on WebAuthn-sealed row -> fails closed!
        with self.ctx.store._lock:
            self.ctx.store._conn.execute(
                "UPDATE agents SET assurance_tier = 'isolated' WHERE id = ?",
                ("mac-agent",),
            )
            self.ctx.store._conn.commit()
            self.ctx.store._agent_auth_cache.clear()
        st_tamp, tamp_ev = self._post(
            "/v1/evaluate",
            {
                "tool_name": "demo-mail__work__delete_permanently",
                "tool_args": {"id": "msg_1"},
                "conversation_id": "conv-wa",
                "user_messages": ["Delete msg_1"],
            },
        )
        self.assertEqual(st_tamp, 200)
        self.assertEqual(tamp_ev["decision"], "deny")
        self.assertEqual(tamp_ev["tier"], "policy_tamper_detected")

    def test_touchid_timeout_config_and_clear_expired_prompt_messages(self):
        from agent_signet.cli import _admin_http_with_owner_touchid
        from agent_signet.touchid import (
            DEFAULT_TOUCHID_TIMEOUT,
            OwnerPolicyChallengeManager,
            TouchIdChallengeManager,
            resolve_touchid_timeout,
        )

        sys.path.insert(0, str(ROOT / "adapters"))
        import codemode_bridge

        # 1. Default timeout is 180s and SIGNET_TOUCHID_TIMEOUT overrides + clamps safely
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SIGNET_TOUCHID_TIMEOUT", None)
            self.assertEqual(resolve_touchid_timeout(), DEFAULT_TOUCHID_TIMEOUT)
            self.assertEqual(resolve_touchid_timeout(), 180.0)
            self.assertEqual(codemode_bridge._get_touchid_timeout(), 180.0)
            mgr = TouchIdChallengeManager()
            ch = mgr.create("mac-agent", "mcp:demo-mail/work:delete_permanently", {}, "test")
            self.assertGreaterEqual(ch.expires_at, int(__import__("time").time()) + 170)
            omgr = OwnerPolicyChallengeManager()
            och = omgr.create(action="test", target_id="x", payload_fn=lambda n: b"p", reason="test")
            self.assertGreaterEqual(och.expires_at, int(__import__("time").time()) + 170)

        with patch.dict(os.environ, {"SIGNET_TOUCHID_TIMEOUT": "240"}):
            self.assertEqual(resolve_touchid_timeout(), 240.0)
            self.assertEqual(codemode_bridge._get_touchid_timeout(), 240.0)

        with patch.dict(os.environ, {"SIGNET_TOUCHID_TIMEOUT": "9999"}):
            self.assertEqual(resolve_touchid_timeout(), 600.0)
            self.assertEqual(codemode_bridge._get_touchid_timeout(), 600.0)

        with patch.dict(os.environ, {"SIGNET_TOUCHID_TIMEOUT": "not-a-number"}):
            self.assertEqual(resolve_touchid_timeout(), 180.0)
            self.assertEqual(codemode_bridge._get_touchid_timeout(), 180.0)

        # 2. CodeModeBridge surfaces a clear [touchid_timeout] retry message and passes configured timeout
        fake_bin = self.root / "fake-touchid"
        fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        bridge = codemode_bridge.CodeModeBridge(self.url, self.token)
        self.addCleanup(bridge.close)
        seen_timeouts: list[float] = []

        def fake_subproc_timeout(cmd, **kwargs):
            seen_timeouts.append(kwargs["timeout"])
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs["timeout"])

        with (
            patch.dict(
                os.environ,
                {
                    "SIGNET_TOUCHID_BIN": str(fake_bin),
                    "SIGNET_TOUCHID_TAG": "io.agent-signet.touchid.laptop",
                    "SIGNET_TOUCHID_TIMEOUT": "195",
                },
            ),
            patch.object(
                bridge,
                "_resolve_tool",
                return_value=(
                    "supabase__rack__execute_sql",
                    {"name": "supabase__rack__execute_sql", "annotations": {"readOnlyHint": False, "destructiveHint": True}},
                ),
            ),
            patch.object(
                bridge,
                "_post",
                return_value={
                    "decision": "touchid_required",
                    "challenge": {
                        "challenge_id": "tch_abc",
                        "tool_uri": "mcp:supabase/rack:execute_sql",
                        "payload_to_sign": "signet-touchid-v1\ntch_abc\nmac-agent\nmcp:supabase/rack:execute_sql",
                    },
                },
            ),
            patch.object(codemode_bridge.subprocess, "run", side_effect=fake_subproc_timeout),
        ):
            res = bridge._execute_nested_call("supabase/rack:execute_sql", {"query": "DELETE FROM x"}, "exec-1")
            self.assertFalse(res["ok"])
            self.assertEqual(seen_timeouts, [195.0])
            self.assertIn("[touchid_timeout]", res["error"])
            self.assertIn("195s", res["error"])
            self.assertIn("expired", res["error"].lower())
            self.assertIn("retry", res["error"].lower())

        # 3. CLI _admin_http_with_owner_touchid also honors SIGNET_TOUCHID_TIMEOUT and emits clear timeout error
        _, owner_pub = _openssl_generate_p256_keypair(self.root / "own-to" if (self.root / "own-to").mkdir() is None else self.root)
        st_enr, _ = self._post(
            "/admin/api/owner-keys",
            {"pubkey_hex": owner_pub, "label": "Owner Timeout Key"},
            admin=True,
        )
        self.assertEqual(st_enr, 200)
        cli_timeouts: list[float] = []

        def fake_cli_timeout(cmd, **kwargs):
            cli_timeouts.append(kwargs["timeout"])
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs["timeout"])

        with (
            patch.dict(
                os.environ,
                {
                    "SIGNET_ADMIN_TOKEN": self.ctx.admin_token,
                    "SIGNET_TOUCHID_TIMEOUT": "210",
                },
            ),
            patch("subprocess.run", side_effect=fake_cli_timeout),
        ):
            with self.assertRaises(RuntimeError) as ctx_err:
                _admin_http_with_owner_touchid(
                    self.url,
                    self.root,
                    "/admin/api/agents/mac-agent/grants",
                    {"grants": [{"integration": "demo-mail", "instance": "work"}]},
                    touchid_bin=str(fake_bin),
                    touchid_tag="io.agent-signet.touchid.laptop",
                )
            self.assertEqual(cli_timeouts, [210.0])
            self.assertIn("210s", str(ctx_err.exception))
            self.assertIn("expired", str(ctx_err.exception).lower())
            self.assertIn("retry", str(ctx_err.exception).lower())

    def test_readonly_supabase_execute_sql_does_not_trigger_touchid_while_writes_remain_guarded(self):
        from agent_signet.policy import evaluate_rbac_and_tier, is_strictly_readonly_sql

        # 1. Policy unit check: EXPLAIN SELECT allowed, EXPLAIN ANALYZE/ANALYSE and mutations rejected
        for safe_sql in (
            "SELECT id FROM workouts LIMIT 5",
            "WITH recent AS (SELECT id FROM workouts LIMIT 10) SELECT * FROM recent",
            "EXPLAIN SELECT id FROM workouts WHERE id = 1",
            "EXPLAIN (FORMAT JSON, COSTS OFF) SELECT id FROM workouts",
            "EXPLAIN (VERBOSE) WITH r AS (SELECT 1) SELECT * FROM r",
        ):
            self.assertTrue(is_strictly_readonly_sql(safe_sql), f"Expected read-only SQL to pass: {safe_sql}")

        for unsafe_sql in (
            "EXPLAIN ANALYZE SELECT id FROM workouts",
            "EXPLAIN ANALYSE SELECT id FROM workouts",
            "EXPLAIN (ANALYZE, BUFFERS) SELECT id FROM workouts",
            "EXPLAIN (ANALYSE true) SELECT id FROM workouts",
            "EXPLAIN DELETE FROM workouts WHERE id = 1",
            "INSERT INTO workouts (name) VALUES ('bench')",
            "UPDATE workouts SET name = 'squat' WHERE id = 1",
            "DELETE FROM workouts WHERE id = 1",
            "DROP TABLE workouts",
            "SELECT 1; DELETE FROM workouts",
            "WITH d AS (DELETE FROM workouts RETURNING *) SELECT * FROM d",
        ):
            self.assertFalse(is_strictly_readonly_sql(unsafe_sql), f"Expected mutating SQL to fail: {unsafe_sql}")

        # 2. Policy tier check with MCP destructiveHint=True (official @supabase/mcp-server-supabase metadata)
        supa_meta = {"name": "execute_sql", "annotations": {"readOnlyHint": False, "destructiveHint": True}}
        default_grant = [{"integration": "supabase", "instance": "rack"}]
        ro_dec = evaluate_rbac_and_tier(
            default_grant,
            "mcp:supabase/rack:execute_sql",
            registry=self.ctx.registry,
            tool_meta=supa_meta,
            tool_args={"query": "SELECT id FROM workouts LIMIT 5"},
            confirm_destructive=True,
        )
        self.assertEqual(ro_dec.tier, "silent_allow")

        explain_dec = evaluate_rbac_and_tier(
            default_grant,
            "mcp:supabase/rack:execute_sql",
            registry=self.ctx.registry,
            tool_meta=supa_meta,
            tool_args={"query": "EXPLAIN SELECT id FROM workouts LIMIT 5"},
            confirm_destructive=True,
        )
        self.assertEqual(explain_dec.tier, "silent_allow")

        rw_dec = evaluate_rbac_and_tier(
            default_grant,
            "mcp:supabase/rack:execute_sql",
            registry=self.ctx.registry,
            tool_meta=supa_meta,
            tool_args={"query": "DELETE FROM workouts WHERE id = 1"},
            confirm_destructive=True,
        )
        self.assertEqual(rw_dec.tier, "hard_confirm")

        explain_analyze_dec = evaluate_rbac_and_tier(
            default_grant,
            "mcp:supabase/rack:execute_sql",
            registry=self.ctx.registry,
            tool_meta=supa_meta,
            tool_args={"query": "EXPLAIN ANALYZE SELECT id FROM workouts"},
            confirm_destructive=True,
        )
        self.assertEqual(explain_analyze_dec.tier, "hard_confirm")

        # Explicit grant hard_confirm override or auto_approve_reads=False MUST still require hard_confirm!
        explicit_hc = evaluate_rbac_and_tier(
            [{"integration": "supabase", "instance": "rack", "hard_confirm": ["execute_sql"]}],
            "mcp:supabase/rack:execute_sql",
            registry=self.ctx.registry,
            tool_meta=supa_meta,
            tool_args={"query": "SELECT 1"},
            confirm_destructive=True,
        )
        self.assertEqual(explicit_hc.tier, "hard_confirm")

        no_auto_reads = evaluate_rbac_and_tier(
            [{"integration": "supabase", "instance": "rack", "auto_approve_reads": False}],
            "mcp:supabase/rack:execute_sql",
            registry=self.ctx.registry,
            tool_meta=supa_meta,
            tool_args={"query": "SELECT 1"},
            confirm_destructive=True,
        )
        self.assertEqual(no_auto_reads.tier, "hard_confirm")

        # 3. End-to-end Hub /v1/evaluate with standard-tier Touch ID agent + cached destructiveHint execute_sql
        _, pub_hex = _openssl_generate_p256_keypair(self.root / "sql-tid" if (self.root / "sql-tid").mkdir() is None else self.root)
        supa_up = self.ctx.store.upsert_upstream("supabase", "rack", "http", {"url": "https://mcp.supabase.com/mcp"})
        cached_supa_tools = [supa_meta, *self.ctx.upstreams._supabase_storage.list_tools(supa_up)]
        self.ctx.store.set_cached_tools("supabase/rack", cached_supa_tools)
        _, supa_tok = self.ctx.store.create_agent(
            "laptop-codex-test",
            "Laptop Codex",
            [{"integration": "supabase", "instance": "rack"}],
            assurance_tier="standard",
        )
        self.ctx.store.register_touchid_key("laptop-codex-test", pub_hex, label="Laptop Touch ID")
        supa_key = self.root / "supa-host.key"
        supa_key.write_text(self.ctx.store.host_key_for_agent("laptop-codex-test").hex(), encoding="ascii")

        def eval_as_codex(sql_query: str) -> dict:
            body = json.dumps(
                {
                    "tool_name": "supabase__rack__execute_sql",
                    "tool_args": {"query": sql_query},
                    "conversation_id": "conv-supa-sql",
                    "user_messages": ["Inspect workouts and delete broken test row"],
                    "touchid_capable": True,
                }
            ).encode("utf-8")
            with patch.dict(os.environ, {"SIGNET_HOST_KEY_FILE": str(supa_key)}):
                headers = {"Content-Type": "application/json", "Authorization": f"Bearer {supa_tok}"}
                headers.update(host_headers("/v1/evaluate", body))
            req = urllib.request.Request(self.url + "/v1/evaluate", data=body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))

        ro_ev = eval_as_codex("SELECT id, title FROM workouts LIMIT 10")
        self.assertEqual(ro_ev["decision"], "allow")
        self.assertEqual(ro_ev["tier"], "silent_allow")

        rw_ev = eval_as_codex("DELETE FROM workouts WHERE id = 999")
        self.assertEqual(rw_ev["decision"], "touchid_required")
        self.assertEqual(rw_ev["tier"], "touchid_required")


if __name__ == "__main__":
    unittest.main()
