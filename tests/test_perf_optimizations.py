"""Regression tests for performance optimizations (correctness, isolation, and cache invalidation)."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "adapters"))

import codemode_bridge
import posttool_hook
import pretool_hook
from agent_signet import touchid
from agent_signet.crypto import SecretBox
from agent_signet.http_pool import HTTPConnectionPool
from agent_signet.server import SignetContext, create_server


class TestPerfOptimizations(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="signet-perf-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_http_connection_pool_reuses_sockets_and_handles_gzip(self) -> None:
        accepted_sockets: set[int] = set()

        class KeepAliveHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                accepted_sockets.add(self.connection.fileno())
                payload = json.dumps({"ok": True, "padding": "x" * 2048}).encode("utf-8")
                if "gzip" in (self.headers.get("Accept-Encoding") or "").lower():
                    body = gzip.compress(payload)
                    self.send_response(200)
                    self.send_header("Content-Encoding", "gzip")
                else:
                    body = payload
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), KeepAliveHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        pool = HTTPConnectionPool(max_per_host=4)
        try:
            for _ in range(10):
                resp = pool.request(f"http://127.0.0.1:{port}/ping")
                self.assertEqual(resp.status, 200)
                parsed = json.loads(resp.body.decode("utf-8"))
                self.assertTrue(parsed["ok"])
            # All 10 sequential requests reused a single persistent keep-alive TCP socket
            self.assertEqual(len(accepted_sockets), 1)
        finally:
            pool.close_all()
            srv.shutdown()
            srv.server_close()

    def test_pure_python_jacobian_p256_matches_crypto_backend(self) -> None:
        d = 0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0
        q = touchid._scalar_mult(d, touchid._G)
        assert q is not None
        pub_hex = (b"\x04" + q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")).hex()
        msg = b"signet-perf-p256-verify"
        z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
        k = 0xFEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210
        kp = touchid._scalar_mult(k, touchid._G)
        assert kp is not None
        r = kp[0] % touchid._N
        s = (pow(k, -1, touchid._N) * (z + r * d)) % touchid._N

        def der_int(v: int) -> bytes:
            b = v.to_bytes((v.bit_length() + 7) // 8, "big")
            if b[0] & 0x80:
                b = b"\x00" + b
            return b"\x02" + bytes([len(b)]) + b

        rb, sb = der_int(r), der_int(s)
        der_hex = (b"\x30" + bytes([len(rb) + len(sb)]) + rb + sb).hex()

        orig_flag = touchid._HAS_CRYPTOGRAPHY_P256
        try:
            self.assertTrue(touchid.verify_p256_ecdsa_sha256(pub_hex, msg, der_hex))
            self.assertFalse(touchid.verify_p256_ecdsa_sha256(pub_hex, b"tampered", der_hex))
            touchid._HAS_CRYPTOGRAPHY_P256 = False
            self.assertTrue(touchid.verify_p256_ecdsa_sha256(pub_hex, msg, der_hex))
            self.assertFalse(touchid.verify_p256_ecdsa_sha256(pub_hex, b"tampered", der_hex))
        finally:
            touchid._HAS_CRYPTOGRAPHY_P256 = orig_flag

    def test_secretbox_etm1_roundtrip_big_int_xor(self) -> None:
        box = SecretBox(b"K" * 32)
        box._aesgcm = None
        payload = {"token": "abc" * 500, "empty": "", "nested": {"x": [1, 2, 3]}}
        ct = box.encrypt_json(payload)
        self.assertTrue(ct.startswith("etm1:"))
        self.assertEqual(box.decrypt_json(ct), payload)

    def test_pretool_incremental_transcript_cache_handles_append_and_rewrite(self) -> None:
        tpath = self.tmp / "transcript_full.jsonl"
        filler = json.dumps({"type": "TOOL_RESULT", "content": "x" * 1000}) + "\n"
        rec1 = json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "First request"}) + "\n"
        tpath.write_text(rec1 + filler * 40, encoding="utf-8")

        cache_file = self.tmp / "tcache.json"
        prev_env = os.environ.get("SIGNET_TRANSCRIPT_CACHE_PATH")
        os.environ["SIGNET_TRANSCRIPT_CACHE_PATH"] = str(cache_file)
        try:
            msgs1, _, _ = pretool_hook.extract_trusted_context_bundle(str(tpath))
            self.assertEqual(msgs1, ["First request"])

            # Warm cache hit (unchanged file)
            msgs1_hit, _, _ = pretool_hook.extract_trusted_context_bundle(str(tpath))
            self.assertEqual(msgs1_hit, ["First request"])

            # Append assistant proposal + second user message -> incremental seek picks it up
            with tpath.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Shall I deploy?"}) + "\n")
                fh.write(json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Yes deploy"}) + "\n")
            msgs2, _, prop2 = pretool_hook.extract_trusted_context_bundle(str(tpath))
            self.assertEqual(msgs2, ["First request", "Yes deploy"])
            self.assertEqual(prop2, "Shall I deploy?")

            # Full overwrite with shorter/different content invalidates cache cleanly
            tpath.write_text(
                json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Brand new session"}) + "\n",
                encoding="utf-8",
            )
            msgs3, _, prop3 = pretool_hook.extract_trusted_context_bundle(str(tpath))
            self.assertEqual(msgs3, ["Brand new session"])
            self.assertEqual(prop3, "")
        finally:
            if prev_env is None:
                os.environ.pop("SIGNET_TRANSCRIPT_CACHE_PATH", None)
            else:
                os.environ["SIGNET_TRANSCRIPT_CACHE_PATH"] = prev_env

    def test_posttool_tail_seek_finds_last_output_in_large_transcript(self) -> None:
        tpath = self.tmp / "transcript_full.jsonl"
        filler = json.dumps({"type": "TOOL_RESULT", "content": "A" * 4096}) + "\n"
        with tpath.open("w", encoding="utf-8") as fh:
            for _ in range(250):  # > 1 MB
                fh.write(filler)
            fh.write(json.dumps({"type": "MCP_TOOL_RESULT", "step_index": 99, "content": "TARGET_SNAPSHOT_PAYLOAD"}) + "\n")
        found = posttool_hook._read_last_tool_output(str(tpath), step_idx=99)
        self.assertEqual(found, "TARGET_SNAPSHOT_PAYLOAD")

    def test_codemode_prewarmed_child_isolation_and_timeout(self) -> None:
        os.environ["SIGNET_QUIET"] = "1"
        ctx = SignetContext(data_dir=self.tmp / "hub")
        ctx.store.upsert_upstream("demo-mail", "default", "builtin_demo", {})
        _, token = ctx.store.create_agent("iso-agent", "Iso", [{"integration": "demo-mail", "instance": "default"}])
        srv = create_server("127.0.0.1", 0, ctx)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        bridge = codemode_bridge.CodeModeBridge(f"http://127.0.0.1:{port}", token)
        try:
            r1 = bridge.handle_execute({"code": "leaked_var = 42; print(leaked_var)"})
            self.assertFalse(r1.get("isError"))
            self.assertIn("42", r1["content"][0]["text"])
            # Wait briefly so background pre-warm child is ready
            time.sleep(0.1)
            # Second execution MUST NOT see `leaked_var` from the first run
            r2 = bridge.handle_execute({"code": "print('leaked_var' in dir())"})
            self.assertTrue(r2.get("isError"))  # dir() is blocked by AST guard
            r3 = bridge.handle_execute({"code": "print(leaked_var)"})
            self.assertTrue(r3.get("isError"))
            self.assertIn("NameError", r3["content"][0]["text"])
        finally:
            bridge.close()
            srv.shutdown()
            srv.server_close()
            ctx.close()

    def test_server_dashboard_etag_and_gzip(self) -> None:
        os.environ["SIGNET_QUIET"] = "1"
        ctx = SignetContext(data_dir=self.tmp / "hub2")
        srv = create_server("127.0.0.1", 0, ctx)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{port}/", headers={"Accept-Encoding": "gzip"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get("Content-Encoding"), "gzip")
                etag = resp.headers.get("ETag")
                self.assertTrue(etag)
                html = gzip.decompress(resp.read()).decode("utf-8")
                self.assertIn("Agent Signet", html)

            req304 = urllib.request.Request(f"http://127.0.0.1:{port}/", headers={"If-None-Match": etag})
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(req304, timeout=5)
            self.assertEqual(cm.exception.code, 304)
        finally:
            srv.shutdown()
            srv.server_close()
            ctx.close()

    def test_inference_prompt_prefix_order_and_stable_prior_denials(self) -> None:
        from agent_signet.alignment import _build_user_payload
        from agent_signet.guard import PriorDenial, format_prior_denials_for_prompt

        p1 = _build_user_payload(
            ["Ship the update and notify Alex"],
            "GitHub policy A",
            "mcp:github/personal:create_issue",
            {"title": "Bug"},
            trusted_user_rules=["[source: ~/.gemini/AGENTS.md]\nAlways run tests."],
        )
        p2 = _build_user_payload(
            ["Ship the update and notify Alex"],
            "Gmail policy B (different integration!)",
            "mcp:google-gmail/personal:send_email",
            {"to": "alex@example.com"},
            trusted_user_rules=["[source: ~/.gemini/AGENTS.md]\nAlways run tests."],
        )
        # Stable prefix (trusted_user_rules + verified_user_messages) MUST precede plain_english_policy
        idx_rules = p1.index('"trusted_user_rules"')
        idx_msgs = p1.index('"verified_user_messages"')
        idx_pol = p1.index('"plain_english_policy"')
        self.assertLess(idx_rules, idx_msgs)
        self.assertLess(idx_msgs, idx_pol)
        # Prefix up to plain_english_policy must be byte-identical across different integrations/policies
        self.assertEqual(p1[:idx_pol], p2[: p2.index('"plain_english_policy"')])

        # Prior denials prompt serialization must not include ticking seconds_ago
        d1 = PriorDenial(timestamp=time.time() - 5, tool_name="run_command", args_summary="{}", reason="Blocked").to_dict()
        d2 = PriorDenial(timestamp=time.time() - 45, tool_name="run_command", args_summary="{}", reason="Blocked").to_dict()
        self.assertNotEqual(d1["seconds_ago"], d2["seconds_ago"])
        self.assertEqual(format_prior_denials_for_prompt([d1]), format_prior_denials_for_prompt([d2]))
        self.assertNotIn("seconds_ago", format_prior_denials_for_prompt([d1]))

    def test_inference_provider_prompt_caching_anthropic_openai_gemini(self) -> None:
        from unittest import mock
        from agent_signet.alignment import AlignmentJudge, JudgeConfig
        from agent_signet.http_pool import PooledHTTPResponse

        captured: list[dict] = []

        # 1. Anthropic explicit cache_control markers + usage tracking
        j_ant = AlignmentJudge(JudgeConfig(provider="anthropic", model="claude-haiku-4-5", api_key="k"))

        def fake_ant_req(url, *, method="POST", headers=None, body=None, timeout=30.0, **kw):
            captured.append(json.loads(body.decode("utf-8")))
            resp_obj = {
                "content": [{"type": "text", "text": json.dumps({"decision": "allow", "confidence": 0.95, "plain_english_reason": "ok"})}],
                "usage": {"input_tokens": 100, "cache_read_input_tokens": 900, "cache_creation_input_tokens": 0, "output_tokens": 20},
            }
            return PooledHTTPResponse(200, "OK", {}, json.dumps(resp_obj).encode("utf-8"))

        with mock.patch.object(j_ant._http_pool, "request", side_effect=fake_ant_req):
            v = j_ant.evaluate(["Deploy staging"], "Policy", "local:run_command", {"cmd": "deploy"}, trusted_user_rules=["Rule 1"])
        self.assertEqual(v.decision, "allow")
        req_ant = captured[-1]
        self.assertEqual(req_ant["system"][0]["cache_control"], {"type": "ephemeral"})
        self.assertEqual(req_ant["messages"][0]["content"][0]["cache_control"], {"type": "ephemeral"})
        self.assertIn("verified_user_messages", req_ant["messages"][0]["content"][0]["text"])
        self.assertIn("proposed_tool_call", req_ant["messages"][0]["content"][1]["text"])
        st = j_ant.cache_stats()
        self.assertEqual(st["api_providers"]["cached_read_tokens"], 900)
        self.assertEqual(st["prompt_token_cache_hit_rate"], 0.9)
        j_ant.close()

        # 2. OpenAI prompt_cache_key + cached_tokens usage tracking
        j_oai = AlignmentJudge(JudgeConfig(provider="openai", model="gpt-4.1-mini", api_key="k"))

        def fake_oai_req(url, *, method="POST", headers=None, body=None, timeout=30.0, **kw):
            captured.append(json.loads(body.decode("utf-8")))
            resp_obj = {
                "choices": [{"message": {"content": json.dumps({"decision": "allow", "confidence": 0.9, "plain_english_reason": "ok"})}}],
                "usage": {"prompt_tokens": 1000, "prompt_tokens_details": {"cached_tokens": 800}, "completion_tokens": 20},
            }
            return PooledHTTPResponse(200, "OK", {}, json.dumps(resp_obj).encode("utf-8"))

        with mock.patch.object(j_oai._http_pool, "request", side_effect=fake_oai_req):
            j_oai.evaluate(["Deploy staging"], "Policy", "local:run_command", {"cmd": "deploy"}, session_key="guard:conv-42")
        req_oai = captured[-1]
        self.assertTrue(str(req_oai.get("prompt_cache_key", "")).startswith("signet-"))
        self.assertEqual(j_oai.cache_stats()["prompt_token_cache_hit_rate"], 0.8)
        j_oai.close()

        # 3. Gemini split prefix/suffix parts + cachedContentTokenCount tracking
        j_gem = AlignmentJudge(JudgeConfig(provider="gemini", model="gemini-2.5-flash-lite", api_key="k"))

        def fake_gem_req(url, *, method="POST", headers=None, body=None, timeout=30.0, **kw):
            captured.append(json.loads(body.decode("utf-8")))
            resp_obj = {
                "candidates": [{"content": {"parts": [{"text": json.dumps({"decision": "allow", "confidence": 0.9, "plain_english_reason": "ok"})}]}}],
                "usageMetadata": {"promptTokenCount": 1000, "cachedContentTokenCount": 750, "candidatesTokenCount": 20},
            }
            return PooledHTTPResponse(200, "OK", {}, json.dumps(resp_obj).encode("utf-8"))

        with mock.patch.object(j_gem._http_pool, "request", side_effect=fake_gem_req):
            j_gem.evaluate(["Deploy staging"], "Policy", "local:run_command", {"cmd": "deploy"})
        req_gem = captured[-1]
        parts = req_gem["contents"][0]["parts"]
        self.assertEqual(len(parts), 2)
        self.assertIn("VERIFIED_CONTEXT:", parts[0]["text"])
        self.assertIn("EVALUATE_ACTION:", parts[1]["text"])
        self.assertEqual(j_gem.cache_stats()["prompt_token_cache_hit_rate"], 0.75)
        j_gem.close()

    def test_warm_acp_sliding_window_delta_and_verdict_memoization(self) -> None:
        from unittest import mock
        from agent_signet.alignment import AlignmentJudge, JudgeConfig, _WarmAgyAcpWorker, _compute_message_delta

        # 1. Sliding window delta preserves warm session past 40-message truncation
        prev = ["anchor0", "anchor1", "m2", "m3", "m4", "m5"]
        slid = ["anchor0", "anchor1", "m3", "m4", "m5", "m6_new"]
        self.assertEqual(_compute_message_delta(prev, slid), ["m6_new"])
        # Rewritten/unrelated history MUST return None (fail-closed -> fresh session)
        self.assertIsNone(_compute_message_delta(prev, ["different_anchor", "m6_new"]))

        # 2. Warm ACP worker reuses session on sliding window and tracks session_reuses
        worker = _WarmAgyAcpWorker()
        new_sessions = [0]
        prompts: list[str] = []

        def fake_rpc(method, params, timeout_seconds):
            if method == "session/new":
                new_sessions[0] += 1
                return {"sessionId": f"sid-{new_sessions[0]}"}, ""
            if method == "session/prompt":
                prompts.append(params["prompt"][0]["text"])
                return {"usage": {"inputTokens": 500, "cachedReadTokens": 450}}, json.dumps(
                    {"decision": "allow", "confidence": 0.95, "plain_english_reason": "aligned"}
                )
            return {}, ""

        worker._ensure_started_locked = lambda t: (object(), "/tmp")  # type: ignore[method-assign]
        worker._rpc_locked = fake_rpc  # type: ignore[method-assign]

        worker.evaluate_stateful(
            session_key="s-slide",
            full_prompt="FULL1",
            user_messages=prev,
            plain_english_policy="POL",
            tool_uri="local:run_command",
            tool_args={"cmd": "a"},
            model="m1",
            timeout_seconds=10.0,
        )
        worker.evaluate_stateful(
            session_key="s-slide",
            full_prompt="FULL2",
            user_messages=slid,
            plain_english_policy="POL",
            tool_uri="local:run_command",
            tool_args={"cmd": "b"},
            model="m1",
            timeout_seconds=10.0,
        )
        self.assertEqual(new_sessions[0], 1)
        self.assertEqual(worker.usage_totals["session_reuses"], 1)
        self.assertIn("m6_new", prompts[1])
        self.assertNotIn("anchor0", prompts[1])

        # 3. Exact verdict memoization caches `allow`, misses on any input change, never caches `deny`/`escalate`
        judge = AlignmentJudge(JudgeConfig(provider="openai", model="gpt-4.1-mini", api_key="k"))
        call_count = [0]
        next_decision = ["allow"]

        def fake_oai(*args, **kwargs):
            call_count[0] += 1
            from agent_signet.alignment import AlignmentVerdict

            return AlignmentVerdict(decision=next_decision[0], confidence=0.95, plain_english_reason="ok", provider="openai", model="gpt-4.1-mini")

        with mock.patch.object(judge, "_call_openai_compat", side_effect=fake_oai):
            v1 = judge.evaluate(["Run tests"], "Policy", "local:run_command", {"cmd": "pytest"})
            v2 = judge.evaluate(["Run tests"], "Policy", "local:run_command", {"cmd": "pytest"})
            self.assertEqual(v1.decision, "allow")
            self.assertEqual(v2.decision, "allow")
            self.assertEqual(call_count[0], 1)  # 2nd identical call hit verdict cache!
            self.assertEqual(judge.cache_stats()["verdict_cache"]["hits"], 1)

            # Different args -> cache miss
            judge.evaluate(["Run tests"], "Policy", "local:run_command", {"cmd": "rm -rf /tmp/x"})
            self.assertEqual(call_count[0], 2)

            # New user message -> cache miss
            judge.evaluate(["Run tests", "Actually stop"], "Policy", "local:run_command", {"cmd": "pytest"})
            self.assertEqual(call_count[0], 3)

            # Deny/escalate MUST NEVER be cached
            next_decision[0] = "escalate"
            judge.evaluate(["Check status"], "Policy", "local:run_command", {"cmd": "deploy"})
            judge.evaluate(["Check status"], "Policy", "local:run_command", {"cmd": "deploy"})
            self.assertEqual(call_count[0], 5)

            # update_config clears verdict cache
            next_decision[0] = "allow"
            judge.update_config(JudgeConfig(provider="openai", model="gpt-4.1-mini", api_key="k"))
            judge.evaluate(["Run tests"], "Policy", "local:run_command", {"cmd": "pytest"})
            self.assertEqual(call_count[0], 6)
        judge.close()

    def test_a3_006_hooks_defer_heavy_imports_and_skip_scans_on_fast_exit(self) -> None:
        import subprocess

        probe_code = (
            "import importlib.util, io, json, sys\n"
            "script, payload = sys.argv[1], sys.argv[2]\n"
            "spec = importlib.util.spec_from_file_location('hook_probe', script)\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "if hasattr(mod, 'extract_trusted_context_bundle'):\n"
            "    def _boom(*a, **kw): raise AssertionError('transcript scan should be skipped on fast-exit')\n"
            "    mod.extract_trusted_context_bundle = _boom\n"
            "sys.stdin = io.StringIO(payload)\n"
            "sys.stdout = io.StringIO()\n"
            "rc = mod.main([])\n"
            "heavy = [m for m in ('urllib.request', 'ssl', 'http.client', 'argparse', 'subprocess', 'hashlib', 'pathlib') if m in sys.modules]\n"
            "sys.__stdout__.write(json.dumps({'rc': rc, 'heavy': heavy}))\n"
        )
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("SIGNET_", "AGENT_HUB_", "CREDENTIALS_DIRECTORY"))
        }
        clean_env["PYTHONDONTWRITEBYTECODE"] = "1"
        cases = [
            (ROOT / "adapters" / "pretool_hook.py", {"SIGNET_DISABLED": "1"}, "{}"),
            (
                ROOT / "adapters" / "pretool_hook.py",
                {},
                json.dumps({"tool_name": "read_file", "tool_input": {"Path": "/tmp/a.txt"}, "transcript_path": "/tmp/fake.jsonl"}),
            ),
            (
                ROOT / "adapters" / "pretool_hook.py",
                {},
                json.dumps({"tool_name": "mcp__chrome_devtools__list_pages", "tool_input": {}, "transcript_path": "/tmp/fake.jsonl"}),
            ),
            (
                ROOT / "adapters" / "posttool_hook.py",
                {},
                json.dumps({"tool_name": "read_file", "tool_input": {}, "tool_response": ""}),
            ),
            (
                ROOT / "adapters" / "intent_hook.py",
                {},
                json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": "hi"}),
            ),
        ]
        for script_path, extra_env, payload in cases:
            proc = subprocess.run(
                [sys.executable, "-c", probe_code, str(script_path), payload],
                env={**clean_env, **extra_env},
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            res = json.loads(proc.stdout)
            self.assertEqual(res["rc"], 0, f"{script_path} failed: {res}")
            self.assertEqual(res["heavy"], [], f"{script_path} eagerly imported heavy modules on fast-exit: {res['heavy']}")


if __name__ == "__main__":
    unittest.main()
