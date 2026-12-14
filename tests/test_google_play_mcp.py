from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agent_signet.oauth_onboarding import OAUTH_PROVIDER_PRESETS, _TOKEN_FRIENDLY_OAUTH_IDS, _infer_catalog_entry
from agent_signet.registry import IntegrationRegistry
from agent_signet.servers import google_play_mcp


class _FakeResp:
    def __init__(self, payload: dict | list | str, status: int = 200):
        self.status = status
        if isinstance(payload, (dict, list)):
            self.body = json.dumps(payload).encode("utf-8")
        else:
            self.body = payload.encode("utf-8")


def _generate_test_rsa_pem() -> str:
    proc = subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        timeout=15,
    )
    return proc.stdout.decode("utf-8")


class TestGooglePlayMCP(unittest.TestCase):
    def setUp(self) -> None:
        google_play_mcp._TOKEN_CACHE.update({"access_token": "", "expires_at": 0.0, "fingerprint": ""})

    def test_manifest_and_oauth_preset_registered(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            manifest = IntegrationRegistry(Path(td)).get("google-play")
        self.assertIsNotNone(manifest)
        assert manifest is not None
        self.assertEqual(manifest["id"], "google-play")
        self.assertEqual(manifest["default_transport"]["args"], ["-m", "agent_signet.servers.google_play_mcp"])
        self.assertIn("google-play", OAUTH_PROVIDER_PRESETS)
        self.assertIn("https://www.googleapis.com/auth/androidpublisher", OAUTH_PROVIDER_PRESETS["google-play"]["default_scopes"])
        self.assertEqual(OAUTH_PROVIDER_PRESETS["google-play"]["env_prefix"], "GOOGLE")
        self.assertIn("google-play", _TOKEN_FRIENDLY_OAUTH_IDS)

        class _FakeStore:
            def list_accounts(self):
                return []

        class _FakeCtx:
            store = _FakeStore()
            vault = None

        with mock.patch("agent_signet.oauth_onboarding._collect_oauth_client_candidates", return_value=[]), \
             mock.patch("agent_signet.oauth_onboarding.resolve_oauth_client_credentials", return_value=("", "", "")), \
             mock.patch("agent_signet.oauth_onboarding.list_oauth_client_choices", return_value=[]):
            entry = _infer_catalog_entry(
                _FakeCtx(),
                "google-play",
                manifest,
                OAUTH_PROVIDER_PRESETS["google-play"],
                [],
                {},
            )
        self.assertEqual(entry["token_label"], "Service Account JSON")
        self.assertTrue(entry["supports_oauth"])
        self.assertTrue(entry["supports_token"])

    def test_service_account_jwt_exchange_and_caching(self) -> None:
        pem = _generate_test_rsa_pem()
        sa_json = json.dumps(
            {
                "type": "service_account",
                "client_email": "rack-play@rack-android-prod.iam.gserviceaccount.com",
                "private_key": pem,
                "private_key_id": "kid-123",
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        )
        calls: list[tuple[str, str]] = []

        def fake_request(url, method="GET", headers=None, body=None, timeout=60):
            calls.append((method, url))
            if url == "https://oauth2.googleapis.com/token":
                self.assertIn(b"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer", body)
                return _FakeResp({"access_token": "ya29.sa-test-token", "expires_in": 3600})
            if url.endswith("/subscriptions?pageSize=100"):
                self.assertEqual(headers["Authorization"], "Bearer ya29.sa-test-token")
                return _FakeResp({"subscriptions": [{"productId": "rack_pro"}]})
            raise AssertionError(f"Unexpected request: {method} {url}")

        with mock.patch.dict(os.environ, {"GOOGLE_PLAY_SERVICE_ACCOUNT_JSON": sa_json}, clear=True), \
             mock.patch.object(google_play_mcp._HTTP_POOL, "request", side_effect=fake_request):
            r1 = google_play_mcp._handle_call("list_subscriptions", {"package_name": "com.rack.android"})
            r2 = google_play_mcp._handle_call("list_subscriptions", {"package_name": "com.rack.android"})

        self.assertNotIn("isError", r1)
        data1 = json.loads(r1["content"][0]["text"])
        self.assertEqual(data1["count"], 1)
        self.assertEqual(data1["subscriptions"][0]["productId"], "rack_pro")
        self.assertNotIn("isError", r2)
        # Token endpoint called exactly once thanks to cache
        token_calls = [c for c in calls if c[1] == "https://oauth2.googleapis.com/token"]
        self.assertEqual(len(token_calls), 1)

    def test_oauth_bearer_read_tracks_deletes_transient_edit(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_request(url, method="GET", headers=None, body=None, timeout=60):
            calls.append((method, url))
            self.assertEqual(headers["Authorization"], "Bearer ya29.oauth-bearer")
            if method == "POST" and url.endswith("/applications/com.rack.android/edits"):
                return _FakeResp({"id": "edit-42"})
            if method == "GET" and url.endswith("/edits/edit-42/tracks"):
                return _FakeResp({"tracks": [{"track": "internal", "releases": []}]})
            if method == "DELETE" and url.endswith("/edits/edit-42"):
                return _FakeResp("", status=204)
            raise AssertionError(f"Unexpected request: {method} {url}")

        with mock.patch.dict(os.environ, {"access_token": "ya29.oauth-bearer"}, clear=True), \
             mock.patch.object(google_play_mcp._HTTP_POOL, "request", side_effect=fake_request):
            res = google_play_mcp._handle_call("list_tracks", {"package_name": "com.rack.android"})

        self.assertNotIn("isError", res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["tracks"][0]["track"], "internal")
        self.assertEqual([c[0] for c in calls], ["POST", "GET", "DELETE"])

    def test_upload_bundle_and_assign_internal_track(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_request(url, method="GET", headers=None, body=None, timeout=60):
            calls.append((method, url))
            if method == "POST" and url.endswith("/edits"):
                return _FakeResp({"id": "edit-99"})
            if method == "POST" and "/upload/androidpublisher/v3/" in url and "/bundles?" in url:
                self.assertEqual(headers["Content-Type"], "application/octet-stream")
                self.assertTrue(body.startswith(b"PK"))
                return _FakeResp({"versionCode": 206, "sha1": "abc", "sha256": "def"})
            if method == "PUT" and url.endswith("/edits/edit-99/tracks/internal"):
                sent = json.loads(body.decode("utf-8"))
                self.assertEqual(sent["releases"][0]["versionCodes"], ["206"])
                self.assertEqual(sent["releases"][0]["status"], "completed")
                return _FakeResp(sent)
            if method == "POST" and url.endswith("/edits/edit-99:validate"):
                return _FakeResp({"id": "edit-99"})
            if method == "POST" and "/edits/edit-99:commit" in url:
                return _FakeResp({"id": "edit-99", "expiryTimeSeconds": "999999"})
            raise AssertionError(f"Unexpected request: {method} {url}")

        with tempfile.TemporaryDirectory() as td:
            aab = Path(td) / "app-release.aab"
            aab.write_bytes(b"PK\x03\x04fake-aab-bytes")
            with mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True), \
                 mock.patch.object(google_play_mcp._HTTP_POOL, "request", side_effect=fake_request):
                res = google_play_mcp._handle_call(
                    "upload_bundle",
                    {
                        "package_name": "com.rack.android",
                        "aab_path": str(aab),
                        "track": "internal",
                        "release_name": "0.1.6 (206)",
                        "release_notes": [{"language": "en-GB", "text": "Initial Android release"}],
                        "changes_not_sent_for_review": True,
                    },
                )

        self.assertNotIn("isError", res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["bundle"]["versionCode"], 206)
        self.assertEqual(payload["commit"]["id"], "edit-99")
        self.assertIn(("POST", "https://androidpublisher.googleapis.com/androidpublisher/v3/applications/com.rack.android/edits/edit-99:validate"), calls)

    def test_subscription_pricing_and_dot_rejection(self) -> None:
        with mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True):
            bad = google_play_mcp._handle_call(
                "upsert_subscription",
                {"package_name": "com.rack.android", "product_id": "pro.annual", "subscription": {}},
            )
        self.assertTrue(bad.get("isError"))
        self.assertIn("dots", bad["content"][0]["text"])

        def fake_request(url, method="GET", headers=None, body=None, timeout=60):
            if url.endswith("/pricing:convertRegionPrices"):
                sent = json.loads(body.decode("utf-8"))
                self.assertEqual(sent["price"], {"currencyCode": "GBP", "units": "9", "nanos": 990000000})
                return _FakeResp({"convertedRegionPrices": {"GB": {"regionCode": "GB", "price": sent["price"]}}})
            if method == "PATCH" and "/subscriptions/rack_pro?" in url:
                self.assertIn("regionsVersion.version=2022%2F02", url)
                return _FakeResp({"productId": "rack_pro", "basePlans": [{"basePlanId": "monthly"}]})
            if method == "POST" and url.endswith("/basePlans/monthly:activate"):
                return _FakeResp({"productId": "rack_pro"})
            if method == "PATCH" and "/basePlans/monthly/offers/free-trial?" in url:
                return _FakeResp({"offerId": "free-trial", "state": "DRAFT"})
            if method == "POST" and url.endswith("/offers/free-trial:activate"):
                return _FakeResp({"offerId": "free-trial", "state": "ACTIVE"})
            raise AssertionError(f"Unexpected request: {method} {url}")

        with mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True), \
             mock.patch.object(google_play_mcp._HTTP_POOL, "request", side_effect=fake_request):
            conv = google_play_mcp._handle_call(
                "convert_region_prices",
                {"package_name": "com.rack.android", "currency_code": "GBP", "units": "9", "nanos": 990000000},
            )
            sub = google_play_mcp._handle_call(
                "upsert_subscription",
                {"package_name": "com.rack.android", "product_id": "rack_pro", "subscription": {"basePlans": [{"basePlanId": "monthly"}]}},
            )
            act = google_play_mcp._handle_call(
                "activate_base_plan",
                {"package_name": "com.rack.android", "product_id": "rack_pro", "base_plan_id": "monthly"},
            )
            off = google_play_mcp._handle_call(
                "upsert_subscription_offer",
                {
                    "package_name": "com.rack.android",
                    "product_id": "rack_pro",
                    "base_plan_id": "monthly",
                    "offer_id": "free-trial",
                    "offer": {"offerTags": [{"tag": "free-trial"}]},
                },
            )
            act_off = google_play_mcp._handle_call(
                "activate_subscription_offer",
                {"package_name": "com.rack.android", "product_id": "rack_pro", "base_plan_id": "monthly", "offer_id": "free-trial"},
            )

        for r in (conv, sub, act, off, act_off):
            self.assertNotIn("isError", r)

    def test_secret_scrubbing_and_stdio_jsonrpc(self) -> None:
        scrubbed = google_play_mcp._scrub(
            'Error Bearer super-secret-token-12345 {"private_key":"-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"}',
            ["super-secret-token-12345"],
        )
        self.assertNotIn("super-secret-token-12345", scrubbed)
        self.assertNotIn("-----BEGIN PRIVATE KEY-----\nabc", scrubbed)

        reqs = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            ]
        ) + "\n"
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        proc = subprocess.run(
            [sys.executable, "-m", "agent_signet.servers.google_play_mcp"],
            input=reqs.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            check=True,
            timeout=15,
        )
        lines = [json.loads(line) for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "signet-google-play")
        tool_names = {t["name"] for t in lines[1]["result"]["tools"]}
        self.assertIn("upload_bundle", tool_names)
        self.assertIn("upsert_subscription", tool_names)
        self.assertIn("convert_region_prices", tool_names)
        self.assertEqual(len(tool_names), 22)


if __name__ == "__main__":
    unittest.main()
