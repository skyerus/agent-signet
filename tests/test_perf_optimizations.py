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
        t = threading.Thread(target=srv.serve_forever, daemon=True)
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
        t = threading.Thread(target=srv.serve_forever, daemon=True)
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
        t = threading.Thread(target=srv.serve_forever, daemon=True)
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


if __name__ == "__main__":
    unittest.main()
