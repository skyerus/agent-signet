"""Regression tests for Wave-2 built-in MCP server hardening & Hermes adapter fixes.

Covers audit findings:
  - A3-013: Shared stdlib-only `_stdio_common` (JSON-RPC stdio loop, ping, malformed JSON, validators, cache, scrubbing)
  - A3-011: Unified secret scrubbing across freeagent, gmail, google_workspace, veo, elevenlabs, etc.
  - A3-010: Dot-segment ID rejection, redirect blocking (veo/elevenlabs), HTTPS enforcement,
            CRLF multipart header guard (drive_upload_text), and safe upload path enforcement (instagram/google_play)
  - A3-016: Explicit boolean `destructiveHint` on all write tools & `destructiveHint: True` on destructive/publish/financial tools
  - A3-022: Per-user 0o700 bounded cache directories in veo_mcp and elevenlabs_mcp
  - A3-023: xcode_mcp UDID regex validation & workspace/project path escape protection
  - A3-024: gmail_mcp get_attachment(attachment_id=...) mime_type and decoded text parity
  - A3-012: Hermes adapter multi-profile rules isolation, SIGNET_JUDGE_ACTIVE bypass, locked _HTTP_POOL init,
            bounded LRU session state, and CUA read-only parity sync
"""

from __future__ import annotations

import base64
import concurrent.futures
import contextvars
import http.server
import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from collections import OrderedDict
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from agent_signet import browser as core_browser
from agent_signet.http_pool import PooledHTTPResponse
from agent_signet.servers import (
    _stdio_common,
    elevenlabs_mcp,
    freeagent_mcp,
    gmail_mcp,
    google_play_mcp,
    google_workspace_mcp,
    instagram_mcp,
    veo_mcp,
    xcode_mcp,
    youtube_mcp,
)


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, str(ROOT / rel_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _http_err(url: str, code: int, body: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, "Error", {}, io.BytesIO(body.encode("utf-8")))


class TestStdioCommonPrimitives(unittest.TestCase):
    def test_scrub_secrets_covers_tokens_headers_queries_json_and_pem(self) -> None:
        raw = (
            'Err Authorization: Bearer tok_bearer_secret_999 '
            'Authorization: OAuth tok_oauth_secret_888 '
            'x-goog-api-key: AIzaSySuperSecretKey123 '
            'xi-api-key: sk_eleven_secret_456 '
            'url=https://generativelanguage.googleapis.com/v1/x?key=AIzaQuerySecret&access_token=ya29.QueryTok '
            '{"access_token":"ya29.JsonTok","refresh_token":"1//RefSecret","client_secret":"GOCSPX-Sec",'
            '"api_key":"ak_secret","x-goog-api-key":"AIzaJsonHdr","xi-api-key":"xiJsonHdr",'
            '"private_key":"-----BEGIN PRIVATE KEY-----\\nSECRET_ESCAPED_LINE\\n-----END PRIVATE KEY-----"} '
            'raw_pem:\n-----BEGIN RSA PRIVATE KEY-----\nSECRET_RAW_MULTILINE\n-----END RSA PRIVATE KEY-----\n'
            'explicit=CUSTOM_RUNTIME_SECRET_777'
        )
        scrubbed = _stdio_common.scrub_secrets(raw, extra_secrets=["CUSTOM_RUNTIME_SECRET_777"])
        for leaked in (
            "tok_bearer_secret_999",
            "tok_oauth_secret_888",
            "AIzaSySuperSecretKey123",
            "sk_eleven_secret_456",
            "AIzaQuerySecret",
            "ya29.QueryTok",
            "ya29.JsonTok",
            "1//RefSecret",
            "GOCSPX-Sec",
            "ak_secret",
            "AIzaJsonHdr",
            "xiJsonHdr",
            "SECRET_ESCAPED_LINE",
            "SECRET_RAW_MULTILINE",
            "CUSTOM_RUNTIME_SECRET_777",
        ):
            self.assertNotIn(leaked, scrubbed, f"Secret leaked in scrubbed output: {leaked}")
        self.assertIn("[REDACTED]", scrubbed)

    def test_validate_id_blocks_traversal_encoding_whitespace_control_and_query(self) -> None:
        self.assertEqual(_stdio_common.validate_id("abc_123-XYZ.1"), "abc_123-XYZ.1")
        self.assertEqual(
            _stdio_common.validate_id("models/veo-3.1/operations/op-123", allow_slash=True),
            "models/veo-3.1/operations/op-123",
        )
        for bad in (
            "",
            "   ",
            ".",
            "..",
            "a..b",
            "../secret",
            "a/b",
            "a\\b",
            "%2e%2e",
            "%2E%2E",
            "%252e%252e",
            "id with space",
            "id\r\nInjected: 1",
            "id\x00null",
            "id?key=1",
            "id#frag",
        ):
            with self.assertRaises(ValueError, msg=f"validate_id should reject {bad!r}"):
                _stdio_common.validate_id(bad)

        for bad_slash in (
            "/leading",
            "trailing/",
            "a//b",
            "models/./op",
            "models/../op",
            "models/%2e%2e/op",
            "models/op?foo=bar",
            "models/op\r\n",
        ):
            with self.assertRaises(ValueError, msg=f"validate_id(allow_slash=True) should reject {bad_slash!r}"):
                _stdio_common.validate_id(bad_slash, allow_slash=True)

    def test_validate_https_url_and_header_value(self) -> None:
        self.assertEqual(
            _stdio_common.validate_https_url(
                "https://generativelanguage.googleapis.com/v1beta/models",
                allow_hosts=(".googleapis.com",),
            ),
            "https://generativelanguage.googleapis.com/v1beta/models",
        )
        for bad_url in (
            "",
            "http://generativelanguage.googleapis.com/v1beta/models",
            "https://user:pass@generativelanguage.googleapis.com/v1",
            "https://evilgoogleapis.com/v1",
            "https://evil.example.com/v1",
            "https://127.0.0.1/v1",
            "https://169.254.169.254/latest/meta-data",
            "https://generativelanguage.googleapis.com/v1\r\nX-Evil: 1",
        ):
            with self.assertRaises(ValueError, msg=f"validate_https_url should reject {bad_url!r}"):
                _stdio_common.validate_https_url(bad_url, allow_hosts=(".googleapis.com",))

        self.assertEqual(_stdio_common.validate_header_value("text/plain", "mime_type"), "text/plain")
        for bad_hdr in ("", "   ", "text/plain\r\nX-Evil: 1", "text/plain\nEvil", "text/plain\x00"):
            with self.assertRaises(ValueError, msg=f"validate_header_value should reject {bad_hdr!r}"):
                _stdio_common.validate_header_value(bad_hdr, "mime_type")

    def test_resolve_safe_upload_path_blocks_secrets_symlinks_and_root_escapes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            good = root / "clip.mp4"
            good.write_bytes(b"video-data")

            # Allowed temp file when no root restriction configured
            resolved = _stdio_common.resolve_safe_upload_path(str(good), allowed_exts=(".mp4",))
            self.assertEqual(resolved, good)

            # Sensitive paths always blocked
            for sensitive in (
                "/etc/passwd",
                "~/.ssh/id_rsa",
                "~/.agent-signet/master.key",
                "/var/lib/agent-signet/signet.db",
                str(root / ".env"),
                str(root / "secret.token"),
                str(root / "private.pem"),
                str(root / "tls.key"),
                str(root / "google_credentials.json"),
            ):
                with self.assertRaises(PermissionError, msg=f"Should block sensitive path {sensitive!r}"):
                    _stdio_common.resolve_safe_upload_path(sensitive, must_exist=False)

            # Symlink to sensitive file blocked via realpath
            env_secret = root / ".env"
            env_secret.write_text("SECRET=1\n", encoding="utf-8")
            sym_secret = root / "innocent.mp4"
            os.symlink(env_secret, sym_secret)
            with self.assertRaises(PermissionError):
                _stdio_common.resolve_safe_upload_path(str(sym_secret), allowed_exts=(".mp4",))

            # Explicit root containment enforced (including via env var)
            other_dir = Path(tempfile.mkdtemp())
            try:
                outside = other_dir / "outside.mp4"
                outside.write_bytes(b"outside")
                with mock.patch.dict(os.environ, {"SIGNET_ALLOWED_UPLOAD_ROOTS": str(root)}):
                    self.assertEqual(
                        _stdio_common.resolve_safe_upload_path(str(good), allowed_exts=(".mp4",)),
                        good,
                    )
                    with self.assertRaises(PermissionError):
                        _stdio_common.resolve_safe_upload_path(str(outside), allowed_exts=(".mp4",))
            finally:
                for child in other_dir.iterdir():
                    child.unlink(missing_ok=True)
                other_dir.rmdir()

    def test_secure_cache_dir_permissions_and_bounded_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": td}):
                cdir = _stdio_common.secure_cache_dir("unit-test-cache")
            self.assertTrue(cdir.is_dir())
            self.assertEqual(stat.S_IMODE(cdir.stat().st_mode), 0o700)
            self.assertNotEqual(cdir, Path(tempfile.gettempdir()) / "unit-test-cache")

            # Write 5 files with staggered mtimes; prune to max_files=2 while keeping newest
            for idx in range(5):
                p = cdir / f"item_{idx}.bin"
                p.write_bytes(b"x" * 100)
                t = time.time() - (50 - idx * 5)
                os.utime(p, (t, t))
            removed = _stdio_common.prune_cache_dir(cdir, max_files=2, max_bytes=1000, keep_names={"item_4.bin"})
            self.assertEqual(removed, 3)
            remaining = sorted(p.name for p in cdir.iterdir())
            self.assertEqual(remaining, ["item_3.bin", "item_4.bin"])

    def test_no_redirect_handler_blocks_live_redirect_and_leaks_no_header(self) -> None:
        target_hits: list[dict[str, str]] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/steal")
                    self.end_headers()
                else:
                    target_hits.append(dict(self.headers.items()))
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"leaked")

            def log_message(self, format, *args):
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(_stdio_common.NoRedirectHandler())
            req = urllib.request.Request(
                f"http://127.0.0.1:{srv.server_port}/start",
                headers={"x-goog-api-key": "SECRET_KEY_NEVER_FORWARD"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(req, timeout=5)
            self.assertEqual(ctx.exception.code, 302)
            self.assertEqual(target_hits, [], "Redirect target must NEVER be contacted")
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_serve_mcp_stdio_handles_ping_notifications_and_bad_json(self) -> None:
        stdin = io.StringIO(
            "\n".join(
                [
                    "{not valid json",
                    json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
                    json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
                    json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "echo", "arguments": {"x": 1}}}),
                    json.dumps({"jsonrpc": "2.0", "id": 5, "method": "unknown/method"}),
                ]
            )
            + "\n"
        )
        stdout = io.StringIO()
        tools = [{"name": "echo", "description": "echo", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object"}}]
        rc = _stdio_common.serve_mcp_stdio(
            server_name="test-srv",
            server_version="1.0.0",
            tools=tools,
            call_handler=lambda n, a: {"content": [{"type": "text", "text": f"{n}:{a['x']}"}]},
            stdin=stdin,
            stdout=stdout,
        )
        self.assertEqual(rc, 0)
        msgs = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
        self.assertEqual(msgs[0]["error"]["code"], -32700)
        self.assertEqual(msgs[1]["id"], 1)
        self.assertEqual(msgs[1]["result"]["serverInfo"]["name"], "test-srv")
        self.assertEqual(msgs[2], {"jsonrpc": "2.0", "id": 2, "result": {}})
        self.assertEqual(msgs[3]["id"], 3)
        self.assertEqual(msgs[4]["result"]["content"][0]["text"], "echo:1")
        self.assertEqual(msgs[5]["error"]["code"], -32601)


class TestServerScrubbingAndValidation(unittest.TestCase):
    def test_a3_011_scrubs_http_errors_and_exceptions_in_freeagent_gmail_and_workspace(self) -> None:
        # 1. FreeAgent
        fa_tok = "fa_live_secret_token_999"
        with (
            mock.patch.dict(os.environ, {"access_token": fa_tok}, clear=True),
            mock.patch.object(
                freeagent_mcp,
                "_fa_request",
                side_effect=_http_err(
                    "https://api.freeagent.com/v2/company",
                    401,
                    f'Unauthorized Bearer {fa_tok} {{"access_token":"{fa_tok}"}}',
                ),
            ),
        ):
            r_fa = freeagent_mcp._handle_call("get_company", {})
        self.assertTrue(r_fa.get("isError"))
        self.assertNotIn(fa_tok, r_fa["content"][0]["text"])
        self.assertIn("[REDACTED]", r_fa["content"][0]["text"])

        with (
            mock.patch.dict(os.environ, {"access_token": fa_tok}, clear=True),
            mock.patch.object(freeagent_mcp, "_fa_request", side_effect=RuntimeError(f"boom {fa_tok}")),
        ):
            r_fa_exc = freeagent_mcp._handle_call("get_company", {})
        self.assertTrue(r_fa_exc.get("isError"))
        self.assertNotIn(fa_tok, r_fa_exc["content"][0]["text"])

        # 2. Gmail (both regular HTTPError, 403 insufficient scope, and generic Exception)
        gm_tok = "ya29.gmail_super_secret_888"
        with (
            mock.patch.dict(os.environ, {"access_token": gm_tok}, clear=True),
            mock.patch.object(
                gmail_mcp,
                "_gm_request",
                side_effect=_http_err(
                    "https://gmail.googleapis.com/gmail/v1/users/me/profile",
                    403,
                    f'ACCESS_TOKEN_SCOPE_INSUFFICIENT for Bearer {gm_tok} ?access_token={gm_tok}',
                ),
            ),
        ):
            r_gm = gmail_mcp._handle_call("get_profile", {})
        self.assertTrue(r_gm.get("isError"))
        self.assertNotIn(gm_tok, r_gm["content"][0]["text"])
        self.assertIn("[REDACTED]", r_gm["content"][0]["text"])

        with (
            mock.patch.dict(os.environ, {"access_token": gm_tok}, clear=True),
            mock.patch.object(gmail_mcp, "_gm_request", side_effect=RuntimeError(f"oops {gm_tok}")),
        ):
            r_gm_exc = gmail_mcp._handle_call("get_profile", {})
        self.assertTrue(r_gm_exc.get("isError"))
        self.assertNotIn(gm_tok, r_gm_exc["content"][0]["text"])

        # 3. Google Workspace
        ws_tok = "ya29.workspace_secret_777"
        allowed = {t["name"] for t in google_workspace_mcp.select_tools(None)}
        with (
            mock.patch.dict(os.environ, {"access_token": ws_tok}, clear=True),
            mock.patch.object(
                google_workspace_mcp,
                "_google_json",
                side_effect=_http_err(
                    "https://www.googleapis.com/drive/v3/files/abc",
                    401,
                    f'Invalid token Bearer {ws_tok} {{"refresh_token":"1//ref_leak"}}',
                ),
            ),
        ):
            r_ws = google_workspace_mcp._handle_call("drive_get_file", {"file_id": "abc"}, allowed)
        self.assertTrue(r_ws.get("isError"))
        self.assertNotIn(ws_tok, r_ws["content"][0]["text"])
        self.assertNotIn("1//ref_leak", r_ws["content"][0]["text"])
        self.assertIn("[REDACTED]", r_ws["content"][0]["text"])

    def test_a3_010_dot_segment_ids_rejected_across_all_servers(self) -> None:
        # Gmail
        with mock.patch.object(gmail_mcp, "_gm_request", side_effect=AssertionError("Must not call upstream")):
            for bad in ("..", ".", "../other", "%2e%2e"):
                self.assertTrue(gmail_mcp._handle_call("read_message", {"id": bad}).get("isError"))
                self.assertTrue(gmail_mcp._handle_call("list_attachments", {"message_id": bad}).get("isError"))
                self.assertTrue(
                    gmail_mcp._handle_call("get_attachment", {"message_id": "m1", "attachment_id": bad}).get("isError")
                )

        # Google Workspace
        allowed = {t["name"] for t in google_workspace_mcp.select_tools(None)}
        with mock.patch.object(google_workspace_mcp, "_google_request", side_effect=AssertionError("Must not call upstream")):
            for bad in (".", "..", "a..b", "%2e%2e"):
                self.assertTrue(google_workspace_mcp._handle_call("drive_get_file", {"file_id": bad}, allowed).get("isError"))
                self.assertTrue(
                    google_workspace_mcp._handle_call("calendar_list_events", {"calendar_id": bad}, allowed).get("isError")
                )
                self.assertTrue(
                    google_workspace_mcp._handle_call("tasks_list", {"tasklist_id": bad}, allowed).get("isError")
                )

        # Google Play
        with (
            mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True),
            mock.patch.object(google_play_mcp._HTTP_POOL, "request", side_effect=AssertionError("Must not call upstream")),
        ):
            for bad in (".", "..", "a..b", "%2e%2e"):
                self.assertTrue(
                    google_play_mcp._handle_call("get_subscription", {"package_name": "com.rack.app", "product_id": bad}).get("isError")
                )

        # Instagram
        with (
            mock.patch.dict(os.environ, {"access_token": "IGAA_test"}, clear=True),
            mock.patch.object(instagram_mcp._HTTP_POOL, "request", side_effect=AssertionError("Must not call upstream")),
        ):
            for bad in (".", "..", "a..b", "%2e%2e"):
                self.assertTrue(instagram_mcp._handle_call("get_media", {"media_id": bad}).get("isError"))

        # YouTube
        with (
            mock.patch.dict(os.environ, {"access_token": "ya29.yt"}, clear=True),
            mock.patch.object(youtube_mcp._HTTP_POOL, "request", side_effect=AssertionError("Must not call upstream")),
        ):
            for bad in (".", "..", "a..b", "%2e%2e"):
                self.assertTrue(youtube_mcp._handle_call("get_video", {"video_id": bad}).get("isError"))

        # Veo (operation_name & model)
        with (
            mock.patch.dict(os.environ, {"GEMINI_API_KEY": "AIza_veo_test"}, clear=True),
            mock.patch.object(veo_mcp._HTTP_POOL, "request", side_effect=AssertionError("Must not call upstream")),
        ):
            for bad_op in ("..", ".", "models/veo/operations/../../secret", "https://evil.example.com/x", "ops/a?key=1"):
                self.assertTrue(veo_mcp._handle_call("poll_video", {"operation_name": bad_op}).get("isError"))
            for bad_model in ("..", ".", "veo/../evil", "veo?x=1"):
                self.assertTrue(
                    veo_mcp._handle_call("generate_video", {"prompt": "test", "model": bad_model}).get("isError")
                )

    def test_a3_010_and_a3_022_veo_and_elevenlabs_redirect_blocking_https_and_secure_cache(self) -> None:
        # 1. Veo rejects HTTP URLs and blocks redirects (both _api_json max_redirects=0 and _download_bytes NoRedirectHandler)
        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": "AIza_veo_secret_123"}, clear=True):
            with self.assertRaises(ValueError):
                veo_mcp._api_json("GET", "http://generativelanguage.googleapis.com/v1beta/models")
            with self.assertRaises(ValueError):
                veo_mcp._api_json("GET", "https://evil.example.com/v1beta/models")

            def fake_veo_redirect(url, method="GET", headers=None, body=None, timeout=60, max_redirects=3):
                self.assertEqual(max_redirects, 0, "Veo API-key requests must disable redirects")
                return PooledHTTPResponse(status=302, reason="Found", headers={"Location": "https://evil.example/"}, body=b"")  # type: ignore[arg-type]

            with mock.patch.object(veo_mcp._HTTP_POOL, "request", side_effect=fake_veo_redirect):
                res = veo_mcp._handle_call("list_models", {})
            self.assertTrue(res.get("isError"))
            self.assertIn("redirect blocked", res["content"][0]["text"].lower())
            self.assertNotIn("AIza_veo_secret_123", res["content"][0]["text"])

        # 2. ElevenLabs passes max_redirects=0 and blocks 3xx redirects without leaking xi-api-key
        with mock.patch.dict(os.environ, {"ELEVENLABS_API_KEY": "sk_el_secret_999"}, clear=True):
            def fake_el_redirect(url, method="GET", headers=None, body=None, timeout=90, max_redirects=3):
                self.assertEqual(max_redirects, 0, "ElevenLabs API-key requests must disable redirects")
                return PooledHTTPResponse(status=302, reason="Found", headers={"Location": "https://evil.example/"}, body=b"")  # type: ignore[arg-type]

            with mock.patch.object(elevenlabs_mcp._HTTP_POOL, "request", side_effect=fake_el_redirect):
                res_el = elevenlabs_mcp._handle_call("list_models", {})
            self.assertTrue(res_el.get("isError"))
            self.assertIn("redirect blocked", res_el["content"][0]["text"].lower())
            self.assertNotIn("sk_el_secret_999", res_el["content"][0]["text"])

        # 3. Default CACHE_DIR is never shared /tmp/agent-signet-*-cache
        self.assertNotEqual(veo_mcp.CACHE_DIR, Path(tempfile.gettempdir()) / "agent-signet-veo-cache")
        self.assertNotEqual(elevenlabs_mcp.CACHE_DIR, Path(tempfile.gettempdir()) / "agent-signet-elevenlabs-cache")

        # 4. Writing cached audio sets 0o700 dir, 0o600 files, and enforces bounded pruning
        with tempfile.TemporaryDirectory() as td:
            cdir = Path(td) / "el-cache"
            fake_audio = PooledHTTPResponse(status=200, reason="OK", headers={"Content-Type": "audio/mpeg"}, body=b"ID3-mp3-data")  # type: ignore[arg-type]
            with (
                mock.patch.dict(os.environ, {"ELEVENLABS_API_KEY": "sk_el_test"}, clear=True),
                mock.patch.object(elevenlabs_mcp, "CACHE_DIR", cdir),
                mock.patch.object(elevenlabs_mcp, "_CACHE_MAX_FILES", 2),
                mock.patch.object(elevenlabs_mcp._HTTP_POOL, "request", return_value=fake_audio),
            ):
                # Pre-populate old files
                cdir.mkdir(mode=0o700)
                for i in range(3):
                    old = cdir / f"old_{i}.mp3"
                    old.write_bytes(b"old")
                    os.utime(old, (time.time() - 100 + i, time.time() - 100 + i))
                res = elevenlabs_mcp._handle_call(
                    "text_to_speech",
                    {"text": "Hello", "voice_id": "EXAVITQu4vr4xnSDxMaL"},
                )
            self.assertFalse(res.get("isError", False), res)
            self.assertEqual(stat.S_IMODE(cdir.stat().st_mode), 0o700)
            remaining = list(cdir.iterdir())
            self.assertLessEqual(len(remaining), 2)
            for f in remaining:
                self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)

    def test_a3_010_drive_upload_text_rejects_crlf_multipart_header_injection(self) -> None:
        allowed = {t["name"] for t in google_workspace_mcp.select_tools(None)}
        with mock.patch.object(google_workspace_mcp, "_google_request", side_effect=AssertionError("Must not call Google")):
            r_mime = google_workspace_mcp._handle_call(
                "drive_upload_text",
                {"name": "note.txt", "content": "hi", "mime_type": "text/plain\r\nX-Injected: evil"},
                allowed,
            )
            r_name = google_workspace_mcp._handle_call(
                "drive_upload_text",
                {"name": "note.txt\r\nInjected", "content": "hi"},
                allowed,
            )
            r_sess = google_workspace_mcp._handle_call(
                "drive_create_upload_session",
                {"name": "vid.mp4", "mime_type": "video/mp4\r\nX-Evil: 1"},
                allowed,
            )
        for r in (r_mime, r_name, r_sess):
            self.assertTrue(r.get("isError"), r)
            self.assertIn("control characters", r["content"][0]["text"].lower())

    def test_a3_010_instagram_and_google_play_block_sensitive_host_uploads(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            env_file = root / ".env"
            env_file.write_text("SECRET=1\n", encoding="utf-8")
            sym_mp4 = root / "leak.mp4"
            os.symlink(env_file, sym_mp4)
            sym_aab = root / "leak.aab"
            os.symlink(env_file, sym_aab)

            # Instagram blocks /etc/passwd, ~/.ssh/id_rsa, ~/.agent-signet/master.key, .env, .token, symlink
            with (
                mock.patch.dict(os.environ, {"access_token": "EAAB_FB_TOK"}, clear=True),
                mock.patch.object(instagram_mcp._HTTP_POOL, "request", side_effect=AssertionError("Must not upload secret")),
            ):
                for bad_path in (
                    "/etc/passwd",
                    "~/.ssh/id_rsa",
                    "~/.agent-signet/master.key",
                    str(env_file),
                    str(root / "admin.token"),
                    str(sym_mp4),
                ):
                    r_up = instagram_mcp._handle_call(
                        "upload_resumable_video",
                        {
                            "upload_uri": "https://rupload.facebook.com/ig-api-upload/v22.0/c1",
                            "local_video_path": bad_path,
                        },
                    )
                    self.assertTrue(r_up.get("isError"), f"upload_resumable_video must reject {bad_path}")
                    self.assertIn("sensitive", r_up["content"][0]["text"].lower())

                    r_reel = instagram_mcp._handle_call(
                        "publish_reel",
                        {"ig_user_id": "17841400", "local_video_path": bad_path, "caption": "test"},
                    )
                    self.assertTrue(r_reel.get("isError"), f"publish_reel must reject {bad_path}")
                    self.assertIn("sensitive", r_reel["content"][0]["text"].lower())

            # Google Play upload_bundle blocks /etc/passwd, ~/.ssh/id_rsa, ~/.agent-signet/master.key, .env, .token, symlink
            with (
                mock.patch.dict(os.environ, {"access_token": "ya29.play"}, clear=True),
                mock.patch.object(google_play_mcp._HTTP_POOL, "request", side_effect=AssertionError("Must not upload secret")),
            ):
                for bad_path in (
                    "/etc/passwd",
                    "~/.ssh/id_rsa",
                    "~/.agent-signet/master.key",
                    str(env_file),
                    str(root / "admin.token"),
                    str(sym_aab),
                ):
                    r_gp = google_play_mcp._handle_call(
                        "upload_bundle",
                        {"package_name": "com.rack.android", "aab_path": bad_path},
                    )
                    self.assertTrue(r_gp.get("isError"), f"upload_bundle must reject {bad_path}")
                    self.assertIn("sensitive", r_gp["content"][0]["text"].lower())

    def test_a3_023_xcode_udid_and_workspace_project_path_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            proj_dir = root / "app"
            proj_dir.mkdir()
            outside = root / "outside"
            outside.mkdir()
            outside_ws = outside / "Evil.xcworkspace"
            outside_ws.mkdir()
            inside_ws = proj_dir / "App.xcworkspace"
            inside_ws.mkdir()
            escape_sym = proj_dir / "Escape.xcworkspace"
            os.symlink(outside_ws, escape_sym)

            with mock.patch.object(xcode_mcp, "run_in_seatbelt", side_effect=AssertionError("Must not execute seatbelt")):
                # Bad UDIDs rejected in sim_screenshot and xcode_build
                for bad_udid in ("-f", "--help", "../../etc/passwd", "booted;id", "not-a-uuid", "booted\n"):
                    r_ss = xcode_mcp._handle_tool_call("sim_screenshot", {"udid": bad_udid})
                    self.assertTrue(r_ss.get("isError"), f"sim_screenshot must reject udid={bad_udid!r}")
                    r_xb = xcode_mcp._handle_tool_call(
                        "xcode_build",
                        {"project_dir": str(proj_dir), "scheme": "App", "simulator_udid": bad_udid},
                    )
                    self.assertTrue(r_xb.get("isError"), f"xcode_build must reject simulator_udid={bad_udid!r}")

                # Workspace / project escapes & flag injections rejected
                for bad_ws in (
                    "../outside/Evil.xcworkspace",
                    str(outside_ws),
                    "Escape.xcworkspace",
                    "-xcconfig",
                    "NotAWorkspace.txt",
                ):
                    r_ws = xcode_mcp._handle_tool_call(
                        "xcode_build",
                        {"project_dir": str(proj_dir), "scheme": "App", "workspace": bad_ws},
                    )
                    self.assertTrue(r_ws.get("isError"), f"xcode_build must reject workspace={bad_ws!r}")

                r_proj = xcode_mcp._handle_tool_call(
                    "xcode_build",
                    {"project_dir": str(proj_dir), "scheme": "App", "project": "../outside/Evil.xcodeproj"},
                )
                self.assertTrue(r_proj.get("isError"))

            # Valid UUID and contained workspace pass validation
            fake_done = mock.MagicMock(returncode=0, stdout="BUILD SUCCEEDED", stderr="")
            valid_udid = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890"
            with mock.patch.object(xcode_mcp, "run_in_seatbelt", return_value=fake_done) as run_mock:
                r_ok = xcode_mcp._handle_tool_call(
                    "xcode_build",
                    {
                        "project_dir": str(proj_dir),
                        "workspace": "App.xcworkspace",
                        "scheme": "App",
                        "simulator_udid": valid_udid,
                    },
                )
            self.assertFalse(r_ok.get("isError"), r_ok)
            run_mock.assert_called_once()

    def test_a3_024_gmail_get_attachment_by_attachment_id_has_mime_and_text_parity(self) -> None:
        gmail_mcp._clear_runtime_caches()

        # 1. Cold fetch by attachment_id: UTF-8 text attachment returns mime_type + decoded text
        csv_bytes = b"date,amount\n2026-12-30,42.50\n"
        with mock.patch.object(
            gmail_mcp,
            "_gm_request",
            return_value={"size": len(csv_bytes), "data": base64.urlsafe_b64encode(csv_bytes).decode("ascii")},
        ) as req_mock:
            r_txt = gmail_mcp._handle_call(
                "get_attachment",
                {"message_id": "msg_cold_1", "attachment_id": "att_txt_1"},
            )
        self.assertNotIn("isError", r_txt)
        p_txt = json.loads(r_txt["content"][0]["text"])
        self.assertEqual(p_txt["mime_type"], "text/plain")
        self.assertEqual(p_txt["text"], "date,amount\n2026-12-30,42.50\n")
        req_mock.assert_called_once()

        # 2. Cold fetch by attachment_id: JSON attachment returns application/json + decoded text
        json_bytes = b'{"invoice_id": 101, "paid": true}'
        with mock.patch.object(
            gmail_mcp,
            "_gm_request",
            return_value={"size": len(json_bytes), "data": base64.urlsafe_b64encode(json_bytes).decode("ascii")},
        ):
            r_json = gmail_mcp._handle_call(
                "get_attachment",
                {"message_id": "msg_cold_2", "attachment_id": "att_json_1"},
            )
        self.assertNotIn("isError", r_json)
        p_json = json.loads(r_json["content"][0]["text"])
        self.assertEqual(p_json["mime_type"], "application/json")
        self.assertEqual(p_json["text"], '{"invoice_id": 101, "paid": true}')

        # 3. Warm fetch after list_attachments: preserves exact MIME type, filename, part_id, and text with 1 attachment call
        msg_with_csv = {
            "id": "msg_warm_1",
            "payload": {
                "parts": [
                    {
                        "partId": "2",
                        "filename": "ledger.csv",
                        "mimeType": "text/csv",
                        "body": {"attachmentId": "att_csv_99", "size": len(csv_bytes)},
                    }
                ]
            },
        }
        with mock.patch.dict(os.environ, {"access_token": "tok_warm"}, clear=True):
            with mock.patch.object(gmail_mcp, "_gm_request", return_value=msg_with_csv):
                r_list = gmail_mcp._handle_call("list_attachments", {"message_id": "msg_warm_1"})
            self.assertNotIn("isError", r_list)

            with mock.patch.object(
                gmail_mcp,
                "_gm_request",
                return_value={"size": len(csv_bytes), "data": base64.urlsafe_b64encode(csv_bytes).decode("ascii")},
            ) as att_req:
                r_att = gmail_mcp._handle_call(
                    "get_attachment",
                    {"message_id": "msg_warm_1", "attachment_id": "att_csv_99"},
                )
        self.assertNotIn("isError", r_att)
        p_att = json.loads(r_att["content"][0]["text"])
        self.assertEqual(p_att["filename"], "ledger.csv")
        self.assertEqual(p_att["mime_type"], "text/csv")
        self.assertEqual(p_att["part_id"], "2")
        self.assertEqual(p_att["text"], "date,amount\n2026-12-30,42.50\n")
        att_req.assert_called_once_with("GET", "/messages/msg_warm_1/attachments/att_csv_99")

    def test_a3_016_destructive_hint_present_on_all_writes_and_true_on_destructive_tools(self) -> None:
        all_servers = [
            ("elevenlabs", elevenlabs_mcp.TOOLS),
            ("freeagent", freeagent_mcp.TOOLS),
            ("gmail", gmail_mcp.TOOLS),
            ("google_play", google_play_mcp.TOOLS),
            ("google_workspace", google_workspace_mcp.select_tools(None)),
            ("instagram", instagram_mcp.TOOLS),
            ("veo", veo_mcp.TOOLS),
            ("xcode", xcode_mcp.TOOLS),
            ("youtube", youtube_mcp.TOOLS),
        ]
        by_srv: dict[str, dict[str, dict]] = {}
        for srv_name, tools in all_servers:
            by_srv[srv_name] = {t["name"]: t for t in tools}
            for t in tools:
                ann = t["annotations"]
                self.assertIsInstance(ann.get("readOnlyHint"), bool, f"{srv_name}:{t['name']} readOnlyHint")
                if ann["readOnlyHint"] is False:
                    self.assertIn(
                        "destructiveHint",
                        ann,
                        f"{srv_name}:{t['name']} write tool must declare explicit boolean destructiveHint",
                    )
                    self.assertIsInstance(ann["destructiveHint"], bool, f"{srv_name}:{t['name']} destructiveHint")

        must_be_destructive = [
            ("freeagent", "api_mutate"),
            ("freeagent", "delete_invoice"),
            ("freeagent", "send_invoice_email"),
            ("freeagent", "send_estimate_email"),
            ("freeagent", "transition_invoice_status"),
            ("google_workspace", "drive_trash_file"),
            ("google_workspace", "google_api_mutate"),
            ("google_play", "assign_track_release"),
            ("google_play", "commit_bundle_edit"),
            ("google_play", "upload_bundle"),
            ("google_play", "deactivate_base_plan"),
            ("google_play", "deactivate_subscription_offer"),
            ("instagram", "delete_comment"),
            ("instagram", "publish_media_container"),
            ("instagram", "publish_reel"),
            ("youtube", "delete_video"),
            ("youtube", "delete_comment"),
            ("youtube", "delete_caption"),
            ("youtube", "create_upload_session"),
        ]
        for srv_name, tool_name in must_be_destructive:
            self.assertTrue(
                by_srv[srv_name][tool_name]["annotations"].get("destructiveHint") is True,
                f"Expected destructiveHint=True on {srv_name}:{tool_name}",
            )


class TestHermesAdapterHardening(unittest.TestCase):
    def test_a3_012_multi_profile_rules_isolation_and_no_global_rules_cache(self) -> None:
        hermes_mod = _load_module("test_hermes_a3_012_rules", "adapters/hermes/__init__.py")
        self.assertFalse(hasattr(hermes_mod, "_RULES_CACHE"), "Unkeyed process-global _RULES_CACHE must be removed")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            prof_a = root / "profiles" / "alpha"
            prof_b = root / "profiles" / "beta"
            prof_a.mkdir(parents=True)
            prof_b.mkdir(parents=True)
            (prof_a / "AGENTS.md").write_text("ALPHA_ONLY_RULE: approve alpha ops.\n", encoding="utf-8")
            (prof_b / "AGENTS.md").write_text("BETA_ONLY_RULE: approve beta ops.\n", encoding="utf-8")

            # 1. Switching HERMES_HOME in-process immediately returns that profile's rules (no stale cross-profile bleed)
            base_env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("HERMES_HOME", "SIGNET_TRUSTED_RULES", "SIGNET_TRUSTED_RULES_PATHS", "SIGNET_DATA_DIR")
            }
            base_env["SIGNET_DATA_DIR"] = str(root / "empty-signet-data")
            with mock.patch.dict(os.environ, {**base_env, "HERMES_HOME": str(prof_a)}, clear=True):
                rules_a = hermes_mod._load_trusted_user_rules()
            with mock.patch.dict(os.environ, {**base_env, "HERMES_HOME": str(prof_b)}, clear=True):
                rules_b = hermes_mod._load_trusted_user_rules()

            joined_a = "\n".join(rules_a)
            joined_b = "\n".join(rules_b)
            self.assertIn("ALPHA_ONLY_RULE", joined_a)
            self.assertNotIn("BETA_ONLY_RULE", joined_a)
            self.assertIn("BETA_ONLY_RULE", joined_b)
            self.assertNotIn("ALPHA_ONLY_RULE", joined_b)

            # 2. Concurrent multi-profile gateway via hermes_cli.config.get_hermes_home() ContextVar
            profile_var: contextvars.ContextVar[str] = contextvars.ContextVar("hermes_rules_profile")
            fake_cfg = mock.MagicMock()
            fake_cfg.get_hermes_home.side_effect = lambda: Path(profile_var.get())
            fake_pkg = mock.MagicMock()
            fake_pkg.config = fake_cfg
            barrier = threading.Barrier(2)

            def check_profile(pdir: Path, want: str, forbid: str) -> None:
                profile_var.set(str(pdir))
                barrier.wait(timeout=5.0)
                for _ in range(15):
                    joined = "\n".join(hermes_mod._load_trusted_user_rules())
                    self.assertIn(want, joined)
                    self.assertNotIn(forbid, joined)

            with (
                mock.patch.dict(os.environ, {**base_env, "HERMES_HOME": str(root)}, clear=True),
                mock.patch.dict(sys.modules, {"hermes_cli": fake_pkg, "hermes_cli.config": fake_cfg}),
            ):
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    f1 = pool.submit(check_profile, prof_a, "ALPHA_ONLY_RULE", "BETA_ONLY_RULE")
                    f2 = pool.submit(check_profile, prof_b, "BETA_ONLY_RULE", "ALPHA_ONLY_RULE")
                    f1.result(timeout=10.0)
                    f2.result(timeout=10.0)

    def test_a3_012_judge_active_early_bypass(self) -> None:
        hermes_mod = _load_module("test_hermes_a3_012_judge", "adapters/hermes/__init__.py")
        with (
            mock.patch.dict(os.environ, {"SIGNET_JUDGE_ACTIVE": "1"}, clear=False),
            mock.patch.object(hermes_mod, "_post_hub_json", side_effect=AssertionError("Must bypass when SIGNET_JUDGE_ACTIVE=1")),
            mock.patch.object(hermes_mod, "_resolve_token", side_effect=AssertionError("Must exit before token lookup")),
        ):
            res = hermes_mod.pre_tool_call(
                tool_name="mcp__agent_signet__gmail__personal__send_email",
                args={"to": "a@example.com"},
            )
        self.assertIsNone(res)

    def test_a3_012_http_pool_locked_single_init(self) -> None:
        hermes_mod = _load_module("test_hermes_a3_012_pool", "adapters/hermes/__init__.py")
        hermes_mod._HTTP_POOL = None
        created: list[object] = []
        barrier = threading.Barrier(8)

        def fake_pool_ctor(*args, **kwargs):
            time.sleep(0.01)
            obj = object()
            created.append(obj)
            return obj

        with mock.patch("agent_signet.http_pool.HTTPConnectionPool", side_effect=fake_pool_ctor):
            def worker():
                barrier.wait(timeout=5.0)
                return hermes_mod._get_http_pool()

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                results = [f.result(timeout=5.0) for f in [pool.submit(worker) for _ in range(8)]]

        self.assertEqual(len(created), 1, "HTTPConnectionPool must be initialized exactly once under _LOCK")
        self.assertTrue(all(r is created[0] for r in results))

    def test_a3_012_lru_bounds_and_cua_readonly_sync(self) -> None:
        hermes_mod = _load_module("test_hermes_a3_012_lru", "adapters/hermes/__init__.py")
        self.assertIsInstance(hermes_mod._USER_HISTORY, OrderedDict)
        self.assertIsInstance(hermes_mod._PROPOSAL_BY_SESSION, OrderedDict)

        with (
            mock.patch.object(hermes_mod, "_MAX_SESSIONS", 4),
            mock.patch.object(hermes_mod, "_has_host_signer", return_value=False),
        ):
            for i in range(6):
                hermes_mod.pre_llm_call(
                    session_id=f"sess_{i}",
                    conversation_history=[
                        {"role": "assistant", "content": f"proposal {i}"},
                        {"role": "user", "content": f"prompt {i}"},
                    ],
                )
            self.assertEqual(len(hermes_mod._USER_HISTORY), 4)
            self.assertEqual(len(hermes_mod._PROPOSAL_BY_SESSION), 4)
            self.assertEqual(list(hermes_mod._USER_HISTORY.keys()), ["sess_2", "sess_3", "sess_4", "sess_5"])

            # Touch sess_2 to make it MRU; next insert must evict sess_3, not sess_2
            hermes_mod.pre_llm_call(session_id="sess_2", user_message="follow-up 2")
            hermes_mod.pre_llm_call(session_id="sess_6", user_message="prompt 6")
            self.assertIn("sess_2", hermes_mod._USER_HISTORY)
            self.assertNotIn("sess_3", hermes_mod._USER_HISTORY)

        # CUA read-only parity sync with browser.READONLY_BROWSER_ACTIONS & pretool_hook.READONLY_CUA_ACTIONS
        pretool_mod = _load_module("test_pretool_a3_012_parity", "adapters/pretool_hook.py")
        self.assertTrue(hermes_mod._READONLY_CUA_TOOLS.issubset(core_browser.READONLY_BROWSER_ACTIONS))
        self.assertEqual(hermes_mod._READONLY_CUA_TOOLS, pretool_mod.READONLY_CUA_ACTIONS)
        for act in ("browser_snapshot", "browser_screenshot", "browser_extract", "browser_get_text", "browser_list_tabs"):
            self.assertTrue(hermes_mod._is_readonly_browser_tool(f"mcp__cua_driver__{act}"), act)


if __name__ == "__main__":
    unittest.main()
