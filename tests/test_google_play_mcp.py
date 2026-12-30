from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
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


def _http_error(url: str, code: int, message: str) -> urllib.error.HTTPError:
    payload = json.dumps({"error": {"code": code, "message": message, "status": "INVALID_ARGUMENT"}}).encode("utf-8")
    return urllib.error.HTTPError(url, code, "Bad Request", {}, io.BytesIO(payload))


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
        # 1. JSON-escaped private_key field must be fully redacted
        scrubbed_json = google_play_mcp._scrub(
            'Error Bearer super-secret-token-12345 {"private_key":"-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"}',
            ["super-secret-token-12345"],
        )
        self.assertNotIn("super-secret-token-12345", scrubbed_json)
        self.assertNotIn("abc", scrubbed_json)
        self.assertIn('"private_key":"[REDACTED]"', scrubbed_json)

        # 2. Raw multiline PEM block outside JSON must also be fully redacted
        scrubbed_pem = google_play_mcp._scrub(
            "Upstream failure:\n-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQ\n-----END PRIVATE KEY-----\ndone",
            [],
        )
        self.assertNotIn("MIIEvAIBADANBgkqhkiG9w0BAQ", scrubbed_pem)
        self.assertIn("-----BEGIN PRIVATE KEY-----[REDACTED]-----END PRIVATE KEY-----", scrubbed_pem)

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
        self.assertIn("create_bundle_upload_session", tool_names)
        self.assertIn("commit_bundle_edit", tool_names)
        self.assertIn("upsert_subscription", tool_names)
        self.assertIn("convert_region_prices", tool_names)
        self.assertEqual(len(tool_names), 24)

    def test_update_app_details_omits_changes_not_sent_for_review_by_default(self) -> None:
        commit_urls: list[str] = []

        def fake_request(url, method="GET", headers=None, body=None, timeout=60):
            if method == "POST" and url.endswith("/edits"):
                return _FakeResp({"id": "edit-10"})
            if method == "PATCH" and url.endswith("/edits/edit-10/details"):
                return _FakeResp(json.loads(body.decode("utf-8")))
            if method == "POST" and url.endswith("/edits/edit-10:validate"):
                return _FakeResp({"id": "edit-10"})
            if method == "POST" and "/edits/edit-10:commit" in url:
                commit_urls.append(url)
                return _FakeResp({"id": "edit-10"})
            raise AssertionError(f"Unexpected request: {method} {url}")

        with mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True), \
             mock.patch.object(google_play_mcp._HTTP_POOL, "request", side_effect=fake_request):
            r_default = google_play_mcp._handle_call(
                "update_app_details",
                {"package_name": "com.rack.android", "contact_email": "support@rack.app"},
            )
            r_str_false = google_play_mcp._handle_call(
                "update_app_details",
                {
                    "package_name": "com.rack.android",
                    "contact_email": "support@rack.app",
                    "changes_not_sent_for_review": "false",
                },
            )

        self.assertNotIn("isError", r_default)
        self.assertNotIn("isError", r_str_false)
        self.assertEqual(len(commit_urls), 2)
        for u in commit_urls:
            self.assertNotIn("changesNotSentForReview", u)

    def test_update_app_details_retries_without_changes_not_sent_for_review_when_forbidden(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_request(url, method="GET", headers=None, body=None, timeout=60):
            calls.append((method, url))
            if method == "POST" and url.endswith("/edits"):
                return _FakeResp({"id": "edit-11"})
            if method == "PATCH" and url.endswith("/edits/edit-11/details"):
                return _FakeResp(json.loads(body.decode("utf-8")))
            if method == "POST" and url.endswith("/edits/edit-11:validate"):
                return _FakeResp({"id": "edit-11"})
            if method == "POST" and "/edits/edit-11:commit" in url:
                if "changesNotSentForReview=true" in url:
                    raise _http_error(
                        url,
                        400,
                        "Changes are sent for review automatically. The query parameter changesNotSentForReview must not be set.",
                    )
                return _FakeResp({"id": "edit-11"})
            raise AssertionError(f"Unexpected request: {method} {url}")

        with mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True), \
             mock.patch.object(google_play_mcp._HTTP_POOL, "request", side_effect=fake_request):
            res = google_play_mcp._handle_call(
                "update_app_details",
                {
                    "package_name": "com.rack.android",
                    "contact_website": "https://rack.app",
                    "changes_not_sent_for_review": True,
                },
            )

        self.assertNotIn("isError", res)
        commit_calls = [u for m, u in calls if m == "POST" and ":commit" in u]
        self.assertEqual(len(commit_calls), 2)
        self.assertIn("changesNotSentForReview=true", commit_calls[0])
        self.assertNotIn("changesNotSentForReview", commit_calls[1])
        # Edit was committed on retry, not deleted
        self.assertFalse(any(m == "DELETE" for m, _ in calls))

    def test_commit_edit_auto_stages_only_when_flag_omitted_and_play_requires_it(self) -> None:
        commit_calls: list[str] = []
        deleted: list[str] = []

        def fake_request(url, method="GET", headers=None, body=None, timeout=60):
            if method == "POST" and url.endswith("/edits"):
                return _FakeResp({"id": "edit-12"})
            if method == "PATCH" and url.endswith("/edits/edit-12/details"):
                return _FakeResp(json.loads(body.decode("utf-8")))
            if method == "POST" and url.endswith("/edits/edit-12:validate"):
                return _FakeResp({"id": "edit-12"})
            if method == "POST" and "/edits/edit-12:commit" in url:
                commit_calls.append(url)
                if "changesNotSentForReview=true" not in url:
                    raise _http_error(
                        url,
                        400,
                        "Changes cannot be sent for review automatically. Please set the query parameter changesNotSentForReview to true.",
                    )
                return _FakeResp({"id": "edit-12"})
            if method == "DELETE" and url.endswith("/edits/edit-12"):
                deleted.append(url)
                return _FakeResp("", status=204)
            raise AssertionError(f"Unexpected request: {method} {url}")

        with mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True), \
             mock.patch.object(google_play_mcp._HTTP_POOL, "request", side_effect=fake_request):
            # Omitted flag -> automatically retries with changesNotSentForReview=true
            res_auto = google_play_mcp._handle_call(
                "update_app_details",
                {"package_name": "com.rack.android", "contact_email": "support@rack.app"},
            )
            # Explicit False -> respects caller intent and returns actionable error
            res_explicit_false = google_play_mcp._handle_call(
                "update_app_details",
                {
                    "package_name": "com.rack.android",
                    "contact_email": "support@rack.app",
                    "changes_not_sent_for_review": False,
                },
            )

        self.assertNotIn("isError", res_auto)
        self.assertEqual(len(commit_calls), 3)
        self.assertNotIn("changesNotSentForReview", commit_calls[0])
        self.assertIn("changesNotSentForReview=true", commit_calls[1])
        self.assertNotIn("changesNotSentForReview", commit_calls[2])

        self.assertTrue(res_explicit_false.get("isError"))
        err_text = res_explicit_false["content"][0]["text"]
        self.assertIn("HTTP 400", err_text)
        self.assertIn("changes_not_sent_for_review=true", err_text)
        self.assertEqual(len(deleted), 1)

    def test_assign_track_release_explicit_changes_not_sent_for_review_true_surfaces_hint(self) -> None:
        deleted = False

        def fake_request(url, method="GET", headers=None, body=None, timeout=60):
            nonlocal deleted
            if method == "POST" and url.endswith("/edits"):
                return _FakeResp({"id": "edit-13"})
            if method == "PUT" and url.endswith("/edits/edit-13/tracks/production"):
                return _FakeResp(json.loads(body.decode("utf-8")))
            if method == "POST" and url.endswith("/edits/edit-13:validate"):
                return _FakeResp({"id": "edit-13"})
            if method == "POST" and "/edits/edit-13:commit" in url:
                raise _http_error(
                    url,
                    400,
                    "Changes are sent for review automatically. The query parameter changesNotSentForReview must not be set.",
                )
            if method == "DELETE" and url.endswith("/edits/edit-13"):
                deleted = True
                return _FakeResp("", status=204)
            raise AssertionError(f"Unexpected request: {method} {url}")

        with mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True), \
             mock.patch.object(google_play_mcp._HTTP_POOL, "request", side_effect=fake_request):
            res = google_play_mcp._handle_call(
                "assign_track_release",
                {
                    "package_name": "com.rack.android",
                    "track": "production",
                    "version_codes": [206],
                    "status": "completed",
                    "changes_not_sent_for_review": True,
                },
            )

        self.assertTrue(res.get("isError"))
        self.assertTrue(deleted)
        text = res["content"][0]["text"]
        self.assertIn("Hint:", text)
        self.assertIn("status='draft'", text)

    def test_convert_region_prices_validation_and_400_hint(self) -> None:
        with mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True), \
             mock.patch.object(google_play_mcp._HTTP_POOL, "request") as req_mock:
            r_zero = google_play_mcp._handle_call(
                "convert_region_prices",
                {"package_name": "com.rack.android", "currency_code": "GBP", "units": "0", "nanos": 0},
            )
            r_dec = google_play_mcp._handle_call(
                "convert_region_prices",
                {"package_name": "com.rack.android", "currency_code": "GBP", "units": "9.99"},
            )
            r_neg_nanos = google_play_mcp._handle_call(
                "convert_region_prices",
                {"package_name": "com.rack.android", "currency_code": "GBP", "units": "9", "nanos": -1},
            )
            req_mock.assert_not_called()

        self.assertTrue(r_zero.get("isError"))
        self.assertIn("strictly positive", r_zero["content"][0]["text"])
        self.assertTrue(r_dec.get("isError"))
        self.assertIn("nanos", r_dec["content"][0]["text"])
        self.assertTrue(r_neg_nanos.get("isError"))

        def fake_request(url, method="GET", headers=None, body=None, timeout=60):
            sent = json.loads(body.decode("utf-8"))
            if sent["price"]["currencyCode"] == "ARS":
                raise _http_error(url, 400, "Invalid currency code ARS for convertRegionPrices.")
            return _FakeResp({"convertedRegionPrices": {"AR": {"regionCode": "AR", "price": {"currencyCode": "USD", "units": "0", "nanos": 990000000}}}})

        with mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True), \
             mock.patch.object(google_play_mcp._HTTP_POOL, "request", side_effect=fake_request):
            r_sub_unit = google_play_mcp._handle_call(
                "convert_region_prices",
                {"package_name": "com.rack.android", "currency_code": "USD", "units": 0, "nanos": 990000000},
            )
            r_bad_ccy = google_play_mcp._handle_call(
                "convert_region_prices",
                {"package_name": "com.rack.android", "currency_code": "ARS", "units": "5000"},
            )

        self.assertNotIn("isError", r_sub_unit)
        self.assertTrue(r_bad_ccy.get("isError"))
        err_text = r_bad_ccy["content"][0]["text"]
        self.assertIn("HTTP 400", err_text)
        self.assertIn("Hint:", err_text)
        self.assertIn("relativeDiscount", err_text)
        self.assertIn("AR", err_text)

    def test_upsert_subscription_regional_currency_validation_and_400_hint(self) -> None:
        with mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True), \
             mock.patch.object(google_play_mcp._HTTP_POOL, "request") as req_mock:
            # AR with ARS instead of USD -> rejected pre-flight
            r_ar_ars = google_play_mcp._handle_call(
                "upsert_subscription",
                {
                    "package_name": "com.rack.android",
                    "product_id": "rack_pro",
                    "subscription": {
                        "basePlans": [
                            {
                                "basePlanId": "monthly",
                                "autoRenewingBasePlanType": {"billingPeriodDuration": "P1M"},
                                "regionalConfigs": [
                                    {
                                        "regionCode": "AR",
                                        "newSubscriberAvailability": True,
                                        "price": {"currencyCode": "ARS", "units": "5000", "nanos": 0},
                                    }
                                ],
                            }
                        ]
                    },
                },
            )
            # otherRegionsConfig.usdPrice with wrong currency
            r_orc_bad = google_play_mcp._handle_call(
                "upsert_subscription",
                {
                    "package_name": "com.rack.android",
                    "product_id": "rack_pro",
                    "subscription": {
                        "basePlans": [
                            {
                                "basePlanId": "monthly",
                                "otherRegionsConfig": {
                                    "usdPrice": {"currencyCode": "GBP", "units": "9", "nanos": 990000000},
                                },
                            }
                        ]
                    },
                },
            )
            # Invalid regions_version format
            r_bad_rv = google_play_mcp._handle_call(
                "upsert_subscription",
                {
                    "package_name": "com.rack.android",
                    "product_id": "rack_pro",
                    "regions_version": "latest",
                    "subscription": {"basePlans": [{"basePlanId": "monthly"}]},
                },
            )
            # Duplicate regionCode
            r_dup = google_play_mcp._handle_call(
                "upsert_subscription",
                {
                    "package_name": "com.rack.android",
                    "product_id": "rack_pro",
                    "subscription": {
                        "basePlans": [
                            {
                                "basePlanId": "monthly",
                                "regionalConfigs": [
                                    {"regionCode": "US", "price": {"currencyCode": "USD", "units": "9", "nanos": 990000000}},
                                    {"regionCode": "US", "price": {"currencyCode": "USD", "units": "8", "nanos": 990000000}},
                                ],
                            }
                        ]
                    },
                },
            )
            req_mock.assert_not_called()

        self.assertTrue(r_ar_ars.get("isError"))
        self.assertIn("region 'AR' expects currencyCode 'USD' (got 'ARS')", r_ar_ars["content"][0]["text"])
        self.assertIn("convert_region_prices", r_ar_ars["content"][0]["text"])
        self.assertTrue(r_orc_bad.get("isError"))
        self.assertIn("must be 'USD'", r_orc_bad["content"][0]["text"])
        self.assertTrue(r_bad_rv.get("isError"))
        self.assertIn("YYYY/MM", r_bad_rv["content"][0]["text"])
        self.assertTrue(r_dup.get("isError"))
        self.assertIn("Duplicate regionCode", r_dup["content"][0]["text"])

        # Valid AR=USD & GB=GBP succeeds; unknown region 400 gets actionable hint
        def fake_request(url, method="GET", headers=None, body=None, timeout=60):
            sent = json.loads(body.decode("utf-8"))
            regions = {rc["regionCode"] for rc in sent["basePlans"][0].get("regionalConfigs") or []}
            if "AL" in regions:
                raise _http_error(url, 400, "Invalid currency ALL for region AL; expected USD.")
            return _FakeResp({"productId": "rack_pro"})

        with mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True), \
             mock.patch.object(google_play_mcp._HTTP_POOL, "request", side_effect=fake_request):
            r_ok = google_play_mcp._handle_call(
                "upsert_subscription",
                {
                    "package_name": "com.rack.android",
                    "product_id": "rack_pro",
                    "subscription": {
                        "basePlans": [
                            {
                                "basePlanId": "monthly",
                                "autoRenewingBasePlanType": {"billingPeriodDuration": "P1M"},
                                "regionalConfigs": [
                                    {"regionCode": "GB", "price": {"currencyCode": "GBP", "units": "9", "nanos": 990000000}},
                                    {"regionCode": "AR", "price": {"currencyCode": "USD", "units": "4", "nanos": 990000000}},
                                ],
                                "otherRegionsConfig": {
                                    "usdPrice": {"currencyCode": "USD", "units": "9", "nanos": 990000000},
                                    "eurPrice": {"currencyCode": "EUR", "units": "9", "nanos": 990000000},
                                },
                            }
                        ]
                    },
                },
            )
            r_al_400 = google_play_mcp._handle_call(
                "upsert_subscription",
                {
                    "package_name": "com.rack.android",
                    "product_id": "rack_pro",
                    "subscription": {
                        "basePlans": [
                            {
                                "basePlanId": "monthly",
                                "regionalConfigs": [
                                    {"regionCode": "AL", "price": {"currencyCode": "ALL", "units": "500", "nanos": 0}},
                                ],
                            }
                        ]
                    },
                },
            )

        self.assertNotIn("isError", r_ok)
        self.assertTrue(r_al_400.get("isError"))
        self.assertIn("Hint:", r_al_400["content"][0]["text"])
        self.assertIn("convert_region_prices", r_al_400["content"][0]["text"])

    def test_upsert_subscription_offer_validation_and_prorata_400_hint(self) -> None:
        base_args = {
            "package_name": "com.rack.android",
            "product_id": "rack_pro",
            "base_plan_id": "monthly",
            "offer_id": "referral-10-monthly",
        }
        with mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True), \
             mock.patch.object(google_play_mcp._HTTP_POOL, "request") as req_mock:
            # 1. AR with ARS rejected pre-flight
            r_ar = google_play_mcp._handle_call(
                "upsert_subscription_offer",
                {
                    **base_args,
                    "offer": {
                        "phases": [
                            {
                                "duration": "P1M",
                                "recurrenceCount": 1,
                                "regionalConfigs": [
                                    {"regionCode": "AR", "price": {"currencyCode": "ARS", "units": "4000", "nanos": 0}}
                                ],
                            }
                        ]
                    },
                },
            )
            # 2. >2 phases rejected
            r_3phases = google_play_mcp._handle_call(
                "upsert_subscription_offer",
                {**base_args, "offer": {"phases": [{}, {}, {}]}},
            )
            # 3. relativeDiscount=10 (percentage instead of decimal fraction)
            r_rel_pct = google_play_mcp._handle_call(
                "upsert_subscription_offer",
                {
                    **base_args,
                    "offer": {
                        "phases": [
                            {
                                "duration": "P1M",
                                "recurrenceCount": 1,
                                "regionalConfigs": [{"regionCode": "GB", "relativeDiscount": 10}],
                            }
                        ]
                    },
                },
            )
            # 4. Mutually exclusive price + relativeDiscount
            r_mutex = google_play_mcp._handle_call(
                "upsert_subscription_offer",
                {
                    **base_args,
                    "offer": {
                        "phases": [
                            {
                                "duration": "P1M",
                                "recurrenceCount": 1,
                                "regionalConfigs": [
                                    {
                                        "regionCode": "GB",
                                        "price": {"currencyCode": "GBP", "units": "8", "nanos": 990000000},
                                        "relativeDiscount": 0.1,
                                    }
                                ],
                            }
                        ]
                    },
                },
            )
            # 5. Zero price instead of {'free': {}}
            r_zero_price = google_play_mcp._handle_call(
                "upsert_subscription_offer",
                {
                    **base_args,
                    "offer": {
                        "phases": [
                            {
                                "duration": "P7D",
                                "recurrenceCount": 1,
                                "regionalConfigs": [
                                    {"regionCode": "GB", "price": {"currencyCode": "GBP", "units": "0", "nanos": 0}}
                                ],
                            }
                        ]
                    },
                },
            )
            # 6. Free trial < 3 days
            r_short_trial = google_play_mcp._handle_call(
                "upsert_subscription_offer",
                {
                    **base_args,
                    "offer": {
                        "phases": [
                            {
                                "duration": "P2D",
                                "recurrenceCount": 1,
                                "regionalConfigs": [{"regionCode": "GB", "free": {}}],
                            }
                        ]
                    },
                },
            )
            # 7. Wrong otherRegionsConfig key ('price' instead of 'otherRegionsPrices')
            r_wrong_orc = google_play_mcp._handle_call(
                "upsert_subscription_offer",
                {
                    **base_args,
                    "offer": {
                        "phases": [
                            {
                                "duration": "P1M",
                                "recurrenceCount": 1,
                                "otherRegionsConfig": {"price": {"currencyCode": "USD", "units": "8"}},
                            }
                        ]
                    },
                },
            )
            # 7b. Top-level usdPrice inside phase.otherRegionsConfig instead of otherRegionsPrices
            r_top_usd = google_play_mcp._handle_call(
                "upsert_subscription_offer",
                {
                    **base_args,
                    "offer": {
                        "phases": [
                            {
                                "duration": "P1M",
                                "recurrenceCount": 1,
                                "otherRegionsConfig": {"usdPrice": {"currencyCode": "USD", "units": "8"}},
                            }
                        ]
                    },
                },
            )
            # 8. Enabled region in offer.regionalConfigs missing from phase.regionalConfigs
            r_missing_region = google_play_mcp._handle_call(
                "upsert_subscription_offer",
                {
                    **base_args,
                    "offer": {
                        "regionalConfigs": [
                            {"regionCode": "GB", "newSubscriberAvailability": True},
                            {"regionCode": "AR", "newSubscriberAvailability": True},
                        ],
                        "phases": [
                            {
                                "duration": "P1M",
                                "recurrenceCount": 1,
                                "regionalConfigs": [{"regionCode": "GB", "relativeDiscount": 0.1}],
                            }
                        ],
                    },
                },
            )
            req_mock.assert_not_called()

        self.assertIn("region 'AR' expects currencyCode 'USD'", r_ar["content"][0]["text"])
        self.assertIn("1 or 2 phases", r_3phases["content"][0]["text"])
        self.assertIn("0.1 for 10% off", r_rel_pct["content"][0]["text"])
        self.assertIn("mutually exclusive", r_mutex["content"][0]["text"])
        self.assertIn("{'free': {}}", r_zero_price["content"][0]["text"])
        self.assertIn("at least 3 days", r_short_trial["content"][0]["text"])
        self.assertIn("otherRegionsPrices", r_wrong_orc["content"][0]["text"])
        self.assertIn("otherRegionsPrices", r_top_usd["content"][0]["text"])
        self.assertIn("AR", r_missing_region["content"][0]["text"])

        # Valid 2-phase offer succeeds; Play pro-rata 400 returns actionable Hint
        def fake_request(url, method="GET", headers=None, body=None, timeout=60):
            if "offers/bad-prorata?" in url:
                raise _http_error(
                    url,
                    400,
                    "Offer phase price in region GB must be strictly less than the pro-rata base plan price.",
                )
            return _FakeResp({"offerId": "referral-10-monthly", "state": "DRAFT"})

        with mock.patch.dict(os.environ, {"access_token": "ya29.test"}, clear=True), \
             mock.patch.object(google_play_mcp._HTTP_POOL, "request", side_effect=fake_request):
            r_valid = google_play_mcp._handle_call(
                "upsert_subscription_offer",
                {
                    **base_args,
                    "offer": {
                        "regionalConfigs": [
                            {"regionCode": "GB", "newSubscriberAvailability": True},
                            {"regionCode": "AR", "newSubscriberAvailability": True},
                        ],
                        "phases": [
                            {
                                "duration": "P7D",
                                "recurrenceCount": 1,
                                "regionalConfigs": [
                                    {"regionCode": "GB", "free": {}},
                                    {"regionCode": "AR", "free": {}},
                                ],
                                "otherRegionsConfig": {"free": {}},
                            },
                            {
                                "duration": "P1M",
                                "recurrenceCount": 3,
                                "regionalConfigs": [
                                    {"regionCode": "GB", "relativeDiscount": 0.1},
                                    {"regionCode": "AR", "relativeDiscount": 0.1},
                                ],
                                "otherRegionsConfig": {"relativeDiscount": 0.1},
                            },
                        ],
                    },
                },
            )
            r_prorata_400 = google_play_mcp._handle_call(
                "upsert_subscription_offer",
                {
                    "package_name": "com.rack.android",
                    "product_id": "rack_pro",
                    "base_plan_id": "annual",
                    "offer_id": "bad-prorata",
                    "offer": {
                        "phases": [
                            {
                                "duration": "P1M",
                                "recurrenceCount": 1,
                                "regionalConfigs": [
                                    {"regionCode": "GB", "price": {"currencyCode": "GBP", "units": "9", "nanos": 990000000}}
                                ],
                            }
                        ]
                    },
                },
            )

        self.assertNotIn("isError", r_valid)
        self.assertTrue(r_prorata_400.get("isError"))
        err_text = r_prorata_400["content"][0]["text"]
        self.assertIn("HTTP 400", err_text)
        self.assertIn("Hint:", err_text)
        self.assertIn("pro-rata", err_text)
        self.assertIn("relativeDiscount", err_text)

    def test_tool_schemas_document_review_and_pricing_constraints(self) -> None:
        by_name = {t["name"]: t for t in google_play_mcp.TOOLS}

        details = by_name["update_app_details"]
        self.assertIn("changesNotSentForReview", details["description"])
        cnr_desc = details["inputSchema"]["properties"]["changes_not_sent_for_review"]["description"]
        self.assertIn("omit by default", cnr_desc.lower())

        conv = by_name["convert_region_prices"]
        self.assertIn("AR->USD", conv["description"])

        sub = by_name["upsert_subscription"]
        self.assertIn("AR->USD", sub["description"])
        self.assertIn("convert_region_prices", sub["inputSchema"]["properties"]["subscription"]["description"])

        offer = by_name["upsert_subscription_offer"]
        self.assertIn("pro-rata", offer["description"])
        self.assertIn("AR->USD", offer["description"])
        offer_desc = offer["inputSchema"]["properties"]["offer"]["description"]
        self.assertIn("relativeDiscount", offer_desc)
        self.assertIn("pro-rata", offer_desc)


if __name__ == "__main__":
    unittest.main()
