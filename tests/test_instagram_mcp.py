from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from agent_signet import server
from agent_signet.crypto import SecretBox
from agent_signet.oauth_onboarding import (
    OAUTH_PROVIDER_PRESETS,
    _TOKEN_FRIENDLY_OAUTH_IDS,
    _infer_catalog_entry,
    complete_oauth_flow,
    connect_direct_integration,
)
from agent_signet.registry import IntegrationRegistry
from agent_signet.servers import instagram_mcp
from agent_signet.storage import SignetStore
from agent_signet.upstreams import UpstreamManager


class _FakeResp:
    def __init__(self, payload: dict | list | str, status: int = 200):
        self.status = status
        if isinstance(payload, (dict, list)):
            self.body = json.dumps(payload).encode("utf-8")
        else:
            self.body = payload.encode("utf-8")


class _FakeUrlopenResp:
    def __init__(self, payload: dict | str):
        raw = json.dumps(payload) if isinstance(payload, dict) else payload
        self._data = raw.encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self) -> "_FakeUrlopenResp":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class TestInstagramMCP(unittest.TestCase):
    def setUp(self) -> None:
        instagram_mcp._IDENTITY_CACHE.clear()

    def test_manifest_and_oauth_preset_registered(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            manifest = IntegrationRegistry(Path(td)).get("instagram")
        self.assertIsNotNone(manifest)
        assert manifest is not None
        self.assertEqual(manifest["id"], "instagram")
        self.assertEqual(manifest["default_transport"]["args"], ["-m", "agent_signet.servers.instagram_mcp"])
        self.assertIn("instagram", OAUTH_PROVIDER_PRESETS)
        preset = OAUTH_PROVIDER_PRESETS["instagram"]
        self.assertFalse(preset["use_pkce"])
        self.assertIn("instagram_business_content_publish", preset["default_scopes"])
        self.assertEqual(preset["env_prefix"], "INSTAGRAM")
        self.assertIn("instagram", _TOKEN_FRIENDLY_OAUTH_IDS)

        class _FakeStore:
            def list_accounts(self):
                return []

        class _FakeCtx:
            store = _FakeStore()

        with mock.patch("agent_signet.oauth_onboarding._collect_oauth_client_candidates", return_value=[]), \
             mock.patch("agent_signet.oauth_onboarding.resolve_oauth_client_credentials", return_value=("", "", "")), \
             mock.patch("agent_signet.oauth_onboarding.list_oauth_client_choices", return_value=[]):
            entry = _infer_catalog_entry(
                _FakeCtx(),
                "instagram",
                manifest,
                preset,
                [],
                {},
            )
        self.assertEqual(entry["token_label"], "Instagram Access Token")
        self.assertTrue(entry["supports_oauth"])
        self.assertTrue(entry["supports_token"])

    def test_oauth_code_exchange_upgrades_to_long_lived_token(self) -> None:
        seen_urls: list[str] = []

        def fake_urlopen(req, timeout=20):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            seen_urls.append(url)
            if url == "https://api.instagram.com/oauth/access_token":
                return _FakeUrlopenResp(
                    {
                        "data": [
                            {
                                "access_token": "IG_SHORT_TOKEN_123",
                                "user_id": "17841400000123456",
                                "permissions": ["instagram_business_basic", "instagram_business_content_publish"],
                            }
                        ]
                    }
                )
            if url.startswith("https://graph.instagram.com/access_token?"):
                self.assertIn("grant_type=ig_exchange_token", url)
                self.assertIn("client_secret=meta-app-secret", url)
                self.assertIn("access_token=IG_SHORT_TOKEN_123", url)
                return _FakeUrlopenResp(
                    {
                        "access_token": "IGAA_LONG_LIVED_TOKEN_999",
                        "token_type": "bearer",
                        "expires_in": 5183944,
                    }
                )
            raise AssertionError(f"Unexpected URL: {url}")

        flow = {
            "integration_id": "instagram",
            "token_url": "https://api.instagram.com/oauth/access_token",
            "redirect_uri": "https://connect.sablehouse.studio/oauth/callback",
            "client_id": "1234567890",
            "client_secret": "meta-app-secret",
            "token_auth_style": "post",
            "use_pkce": False,
        }
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            tok = server._exchange_oauth_code(flow, "auth_code_xyz")

        self.assertEqual(len(seen_urls), 2)
        self.assertEqual(tok["access_token"], "IGAA_LONG_LIVED_TOKEN_999")
        self.assertEqual(tok["user_id"], "17841400000123456")
        self.assertEqual(tok["token_refresh_style"], "instagram_long_lived")
        self.assertEqual(tok["expires_in"], 5183944)
        self.assertIn("instagram_business_content_publish", tok["scope"])

    def test_long_lived_token_auto_refresh_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            box = SecretBox(os.urandom(32))
            store = SignetStore(data_dir / "signet.db", box)
            ups = UpstreamManager(store, data_dir=data_dir, stdio_idle_ttl_seconds=0)
            try:
                now = time.time()
                # Case 1: Fresh (<24h old) -> must NOT refresh
                store.upsert_account(
                    account_id="instagram-fresh",
                    provider="instagram",
                    label="RACK IG",
                    auth_type="oauth2",
                    secrets_dict={
                        "access_token": "IGAA_FRESH",
                        "token_refresh_style": "instagram_long_lived",
                        "issued_at": now - 3600.0,
                        "expires_at": now + 5 * 86400.0,
                    },
                )
                with mock.patch.object(ups._http_pool, "request") as m_req:
                    headers, _ = ups._resolve_account_auth("instagram-fresh")
                m_req.assert_not_called()
                self.assertEqual(headers["Authorization"], "Bearer IGAA_FRESH")

                # Case 2: Old (>24h) and within 14 days of expiry -> auto-refreshes via ig_refresh_token
                store.upsert_account(
                    account_id="instagram-due",
                    provider="instagram",
                    label="RACK IG",
                    auth_type="bearer",
                    secrets_dict={
                        "token": "IGAA_OLD_TOKEN",
                        "access_token": "IGAA_OLD_TOKEN",
                        "token_refresh_style": "instagram_long_lived",
                        "issued_at": now - 48 * 86400.0,
                        "expires_at": now + 10 * 86400.0,
                    },
                )

                def fake_refresh(url, method="GET", headers=None, body=None, timeout=15):
                    self.assertEqual(method, "GET")
                    self.assertIn("https://graph.instagram.com/refresh_access_token?", url)
                    self.assertIn("grant_type=ig_refresh_token", url)
                    self.assertIn("access_token=IGAA_OLD_TOKEN", url)
                    return _FakeResp({"access_token": "IGAA_REFRESHED_TOKEN", "expires_in": 5184000})

                with mock.patch.object(ups._http_pool, "request", side_effect=fake_refresh):
                    headers, env = ups._resolve_account_auth("instagram-due")

                self.assertEqual(headers["Authorization"], "Bearer IGAA_REFRESHED_TOKEN")
                self.assertEqual(env["access_token"], "IGAA_REFRESHED_TOKEN")
                self.assertEqual(env["token"], "IGAA_REFRESHED_TOKEN")
                persisted = store.get_account("instagram-due", include_secrets=True)
                assert persisted is not None
                self.assertEqual(persisted["secrets"]["access_token"], "IGAA_REFRESHED_TOKEN")

                # Case 3: EAA Facebook token -> must NOT call graph.instagram.com/refresh_access_token
                store.upsert_account(
                    account_id="instagram-fb",
                    provider="instagram",
                    label="FB IG",
                    auth_type="bearer",
                    secrets_dict={
                        "token": "EAAB_FB_TOKEN",
                        "issued_at": now - 45 * 86400.0,
                        "expires_at": now + 5 * 86400.0,
                    },
                )
                with mock.patch.object(ups._http_pool, "request") as m_fb:
                    headers, _ = ups._resolve_account_auth("instagram-fb")
                m_fb.assert_not_called()
                self.assertEqual(headers["Authorization"], "Bearer EAAB_FB_TOKEN")
            finally:
                ups.shutdown()

    def test_direct_token_onboarding_sets_instagram_refresh_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            ctx = server.SignetContext(data_dir)
            try:
                res = connect_direct_integration(
                    ctx,
                    integration_id="instagram",
                    instance_id="rack",
                    label="RACK (@joinrack.app)",
                    auth_type="bearer",
                    token="IGAA_DIRECT_TOKEN_123456",
                    grant_agent_id="",
                )
                self.assertTrue(res["ok"])
                self.assertEqual(res["upstream_id"], "instagram/rack")
                acct = ctx.store.get_account("instagram-rack", include_secrets=True)
                assert acct is not None
                self.assertEqual(acct["secrets"]["token_refresh_style"], "instagram_long_lived")
                self.assertGreater(acct["secrets"]["expires_at"], time.time() + 50 * 86400.0)
            finally:
                ctx.upstreams.shutdown()

    def test_complete_oauth_flow_persists_ig_user_id_and_refresh_style(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            ctx = server.SignetContext(data_dir)
            try:
                state, _, _ = ctx.oauth_flows.create(
                    {
                        "account_id": "instagram-rack",
                        "integration_id": "instagram",
                        "instance_id": "rack",
                        "label": "RACK IG",
                        "token_url": "https://api.instagram.com/oauth/access_token",
                        "client_id": "app-id",
                        "client_secret": "app-secret",
                        "scopes": "instagram_business_basic,instagram_business_content_publish",
                        "redirect_uri": "https://connect.sablehouse.studio/oauth/callback",
                        "token_auth_style": "post",
                        "use_pkce": False,
                        "register_upstream": True,
                    }
                )
                result = complete_oauth_flow(
                    ctx,
                    state=state,
                    code="code123",
                    exchange_fn=lambda _f, _c: {
                        "access_token": "IGAA_OAUTH_LONG",
                        "expires_in": 5184000,
                        "user_id": "17841499999999999",
                        "token_refresh_style": "instagram_long_lived",
                        "scope": "instagram_business_basic,instagram_business_content_publish",
                    },
                )
                self.assertTrue(result["ok"])
                acct = ctx.store.get_account("instagram-rack", include_secrets=True)
                assert acct is not None
                self.assertEqual(acct["secrets"]["ig_user_id"], "17841499999999999")
                self.assertEqual(acct["secrets"]["token_refresh_style"], "instagram_long_lived")
            finally:
                ctx.upstreams.shutdown()

    def test_profile_insights_and_ms_to_seconds_conversion(self) -> None:
        def fake_request(url, method="GET", headers=None, body=None, timeout=45.0, raise_for_status=False):
            self.assertEqual(headers["Authorization"], "Bearer IGAA_TEST_SECRET_TOKEN")
            if "/v22.0/me?" in url:
                return _FakeResp(
                    {
                        "id": "999111",
                        "user_id": "17841400000123456",
                        "username": "joinrack.app",
                        "followers_count": 28,
                    }
                )
            if "/v22.0/17935967868161408?" in url:
                return _FakeResp({"id": "17935967868161408", "media_type": "VIDEO", "media_product_type": "REELS"})
            if "/v22.0/17935967868161408/insights?" in url:
                self.assertIn("ig_reels_avg_watch_time", url)
                return _FakeResp(
                    {
                        "data": [
                            {"name": "views", "values": [{"value": 1124}]},
                            {"name": "reach", "values": [{"value": 804}]},
                            {"name": "ig_reels_avg_watch_time", "values": [{"value": 14350}]},
                            {"name": "ig_reels_video_view_total_time", "values": [{"value": 16129400}]},
                        ]
                    }
                )
            raise AssertionError(f"Unexpected request: {method} {url}")

        with mock.patch.dict(os.environ, {"access_token": "IGAA_TEST_SECRET_TOKEN"}, clear=True), \
             mock.patch.object(instagram_mcp._HTTP_POOL, "request", side_effect=fake_request):
            prof_res = instagram_mcp._handle_call("get_account_profile", {})
            self.assertFalse(prof_res.get("isError", False))
            prof = json.loads(prof_res["content"][0]["text"])
            self.assertEqual(prof["username"], "joinrack.app")
            self.assertEqual(prof["api_base"], "https://graph.instagram.com")

            ins_res = instagram_mcp._handle_call("get_media_insights", {"media_id": "17935967868161408"})
            self.assertFalse(ins_res.get("isError", False))
            ins = json.loads(ins_res["content"][0]["text"])
            self.assertEqual(ins["summary"]["views"], 1124)
            self.assertEqual(ins["summary"]["ig_reels_avg_watch_time"], 14350)
            self.assertEqual(ins["summary"]["ig_reels_avg_watch_time_seconds"], 14.35)
            self.assertEqual(ins["summary"]["ig_reels_video_view_total_time_seconds"], 16129.4)

    def test_publish_reel_end_to_end_via_video_url(self) -> None:
        poll_count = {"n": 0}

        def fake_request(url, method="GET", headers=None, body=None, timeout=45.0, raise_for_status=False):
            if "/v22.0/me?" in url:
                return _FakeResp({"id": "999", "user_id": "17841400000123456", "username": "joinrack.app"})
            if method == "POST" and url.endswith("/v22.0/17841400000123456/media"):
                decoded = body.decode("utf-8")
                self.assertIn("media_type=REELS", decoded)
                self.assertIn("video_url=https%3A%2F%2Fcdn.example.com%2Freel.mp4", decoded)
                self.assertIn("cover_url=https%3A%2F%2Fcdn.example.com%2Fcover.jpg", decoded)
                self.assertIn("share_to_feed=true", decoded)
                return _FakeResp({"id": "container_777"})
            if method == "GET" and "/v22.0/container_777?" in url:
                poll_count["n"] += 1
                code = "IN_PROGRESS" if poll_count["n"] == 1 else "FINISHED"
                return _FakeResp({"id": "container_777", "status_code": code})
            if method == "POST" and url.endswith("/v22.0/17841400000123456/media_publish"):
                self.assertIn(b"creation_id=container_777", body)
                return _FakeResp({"id": "179999999999"})
            if method == "GET" and "/v22.0/179999999999?" in url:
                return _FakeResp({"id": "179999999999", "permalink": "https://www.instagram.com/reel/ABC123/"})
            raise AssertionError(f"Unexpected request: {method} {url}")

        with mock.patch.dict(os.environ, {"access_token": "IGAA_PUBLISH_TEST"}, clear=True), \
             mock.patch.object(instagram_mcp._HTTP_POOL, "request", side_effect=fake_request), \
             mock.patch("time.sleep", return_value=None):
            res = instagram_mcp._handle_call(
                "publish_reel",
                {
                    "video_url": "https://cdn.example.com/reel.mp4",
                    "cover_url": "https://cdn.example.com/cover.jpg",
                    "caption": "Four lifts, three runs and Sunday off.\n\nJoin RACK on iPhone. Link in bio.",
                },
            )

        self.assertFalse(res.get("isError", False))
        out = json.loads(res["content"][0]["text"])
        self.assertTrue(out["published"])
        self.assertEqual(out["id"], "179999999999")
        self.assertEqual(out["permalink"], "https://www.instagram.com/reel/ABC123/")
        self.assertEqual(poll_count["n"], 2)

    def test_resumable_upload_via_facebook_graph_and_domain_pinning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vid = Path(td) / "clip.mp4"
            vid.write_bytes(b"fake-mp4-binary-payload")

            # Reject arbitrary non-rupload host so token is never exfiltrated
            with mock.patch.dict(os.environ, {"access_token": "EAAB_FB_SECRET_TOKEN"}, clear=True):
                bad = instagram_mcp._handle_call(
                    "upload_resumable_video",
                    {"upload_uri": "https://evil.example.com/upload", "local_video_path": str(vid)},
                )
            self.assertTrue(bad.get("isError"))
            self.assertIn("rupload.facebook.com", bad["content"][0]["text"])
            self.assertNotIn("EAAB_FB_SECRET_TOKEN", bad["content"][0]["text"])

            def fake_request(url, method="GET", headers=None, body=None, timeout=45.0, raise_for_status=False):
                if url.startswith("https://graph.facebook.com/v22.0/me/accounts?"):
                    return _FakeResp(
                        {"data": [{"id": "page_1", "name": "RACK", "instagram_business_account": {"id": "178414000999", "username": "joinrack.app"}}]}
                    )
                if method == "POST" and url == "https://graph.facebook.com/v22.0/178414000999/media":
                    self.assertIn(b"upload_type=resumable", body)
                    return _FakeResp({"id": "cont_res_1", "uri": "https://rupload.facebook.com/ig-api-upload/v22.0/cont_res_1"})
                if method == "POST" and url == "https://rupload.facebook.com/ig-api-upload/v22.0/cont_res_1":
                    self.assertEqual(headers["Authorization"], "OAuth EAAB_FB_SECRET_TOKEN")
                    self.assertEqual(headers["file_size"], str(len(b"fake-mp4-binary-payload")))
                    self.assertEqual(body, b"fake-mp4-binary-payload")
                    return _FakeResp({"success": True})
                if method == "GET" and url.startswith("https://graph.facebook.com/v22.0/cont_res_1?"):
                    return _FakeResp({"id": "cont_res_1", "status_code": "FINISHED"})
                raise AssertionError(f"Unexpected request: {method} {url}")

            with mock.patch.dict(os.environ, {"access_token": "EAAB_FB_SECRET_TOKEN"}, clear=True), \
                 mock.patch.object(instagram_mcp._HTTP_POOL, "request", side_effect=fake_request):
                res = instagram_mcp._handle_call(
                    "publish_reel",
                    {"local_video_path": str(vid), "caption": "Draft check", "publish": False},
                )
            self.assertFalse(res.get("isError", False))
            out = json.loads(res["content"][0]["text"])
            self.assertFalse(out["published"])
            self.assertEqual(out["creation_id"], "cont_res_1")
            self.assertEqual(out["upload"]["uploaded_bytes"], len(b"fake-mp4-binary-payload"))

    def test_comments_dm_and_secret_scrubbing(self) -> None:
        def fake_request(url, method="GET", headers=None, body=None, timeout=45.0, raise_for_status=False):
            if method == "POST" and url.endswith("/v22.0/cmt_1/replies"):
                return _FakeResp({"id": "rep_1"})
            if method == "DELETE" and url.endswith("/v22.0/cmt_2"):
                return _FakeResp({"success": True})
            if method == "POST" and url.endswith("/v22.0/17841400000123456/messages"):
                parsed = json.loads(body.decode("utf-8"))
                if "comment_id" in parsed["recipient"]:
                    self.assertEqual(parsed["recipient"]["comment_id"], "cmt_trigger_99")
                    self.assertEqual(parsed["message"]["text"], "Here is the Android Parity prompt!")
                    return _FakeResp({"recipient_id": "igsid_99", "message_id": "m_priv_1"})
                self.assertEqual(parsed["recipient"]["id"], "igsid_42")
                self.assertEqual(parsed["message"]["text"], "Here is the prompt!")
                return _FakeResp({"recipient_id": "igsid_42", "message_id": "m_1"})
            if method == "GET" and "/v22.0/bad_id?" in url:
                return _FakeResp({"error": {"message": "Token IGAA_SUPER_SECRET_XYZ invalid", "code": 190}}, status=401)
            raise AssertionError(f"Unexpected request: {method} {url}")

        with mock.patch.dict(
            os.environ,
            {"access_token": "IGAA_SUPER_SECRET_XYZ", "INSTAGRAM_USER_ID": "17841400000123456"},
            clear=True,
        ), mock.patch.object(instagram_mcp._HTTP_POOL, "request", side_effect=fake_request):
            r1 = instagram_mcp._handle_call("reply_to_comment", {"comment_id": "cmt_1", "message": "Sent!"})
            self.assertFalse(r1.get("isError", False))
            r2 = instagram_mcp._handle_call("delete_comment", {"comment_id": "cmt_2"})
            self.assertFalse(r2.get("isError", False))
            r3 = instagram_mcp._handle_call("send_message", {"recipient_id": "igsid_42", "text": "Here is the prompt!"})
            self.assertFalse(r3.get("isError", False))
            r4 = instagram_mcp._handle_call(
                "send_private_reply",
                {"comment_id": "cmt_trigger_99", "text": "Here is the Android Parity prompt!"},
            )
            self.assertFalse(r4.get("isError", False))
            self.assertEqual(json.loads(r4["content"][0]["text"])["message_id"], "m_priv_1")
            bad_pr = instagram_mcp._handle_call("send_private_reply", {"comment_id": "cmt_trigger_99", "text": "   "})
            self.assertTrue(bad_pr.get("isError"))
            err = instagram_mcp._handle_call("get_media", {"media_id": "bad_id"})
            self.assertTrue(err.get("isError"))
            self.assertNotIn("IGAA_SUPER_SECRET_XYZ", err["content"][0]["text"])
            self.assertIn("[REDACTED]", err["content"][0]["text"])

    def test_stdio_jsonrpc_handshake_and_annotations(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "src")
        proc = subprocess.Popen(
            [sys.executable, "-m", "agent_signet.servers.instagram_mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n")
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n")
            proc.stdin.flush()
            init_resp = json.loads(proc.stdout.readline())
            list_resp = json.loads(proc.stdout.readline())
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "signet-instagram")
            tools_by_name = {t["name"]: t for t in list_resp["result"]["tools"]}
            self.assertTrue(tools_by_name["get_account_profile"]["annotations"]["readOnlyHint"])
            self.assertTrue(tools_by_name["get_media_insights"]["annotations"]["readOnlyHint"])
            self.assertFalse(tools_by_name["publish_reel"]["annotations"]["readOnlyHint"])
            self.assertFalse(tools_by_name["send_private_reply"]["annotations"]["readOnlyHint"])
            self.assertTrue(tools_by_name["delete_comment"]["annotations"]["destructiveHint"])
            for tool in list_resp["result"]["tools"]:
                self.assertIn(
                    "instagram",
                    str(tool.get("description") or "").lower(),
                    f"Instagram tool '{tool.get('name')}' description must include 'Instagram' for search discovery",
                )
                self.assertIn("readOnlyHint", tool.get("annotations") or {})
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()


    def test_web_ui_dashboard_script_parses_cleanly(self) -> None:
        import re
        import shutil
        from agent_signet.web_ui import DASHBOARD_HTML

        scripts = re.findall(r"<script[^>]*>(.*?)</script>", DASHBOARD_HTML, re.S)
        self.assertGreaterEqual(len(scripts), 1)
        combined = "\n;\n".join(scripts)
        self.assertNotIn("split(/[\n", combined)
        self.assertIn("'instagram':", combined)
        node_bin = shutil.which("node")
        if node_bin:
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
                tf.write(combined)
                js_path = tf.name
            try:
                proc = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, 0, f"DASHBOARD_HTML JS syntax error: {proc.stderr}")
            finally:
                Path(js_path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
