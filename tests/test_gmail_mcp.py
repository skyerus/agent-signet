from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "adapters"))

import codemode_bridge
from agent_signet.http_pool import PooledHTTPResponse
from agent_signet.servers import gmail_mcp


class GmailSettingsToolsTest(unittest.TestCase):
    def test_tools_list_includes_send_as_and_signature_tools(self):
        by_name = {t["name"]: t for t in gmail_mcp.TOOLS}
        self.assertIn("list_send_as", by_name)
        self.assertTrue(by_name["list_send_as"]["annotations"]["readOnlyHint"])
        self.assertIn("get_send_as", by_name)
        self.assertTrue(by_name["get_send_as"]["annotations"]["readOnlyHint"])
        self.assertIn("update_signature", by_name)
        self.assertFalse(by_name["update_signature"]["annotations"]["readOnlyHint"])
        self.assertIn("list_attachments", by_name)
        self.assertTrue(by_name["list_attachments"]["annotations"]["readOnlyHint"])
        self.assertIn("get_attachment", by_name)
        self.assertTrue(by_name["get_attachment"]["annotations"]["readOnlyHint"])

    def test_google_gmail_manifest_includes_settings_basic_scope(self):
        manifest = json.loads((ROOT / "integrations" / "google-gmail.json").read_text("utf-8"))
        self.assertIn("https://www.googleapis.com/auth/gmail.settings.basic", manifest["auth"]["default_scopes"])

    def test_list_send_as_returns_aliases(self):
        with mock.patch.object(
            gmail_mcp,
            "_gm_request",
            return_value={"sendAs": [{"sendAsEmail": "hello@sablehouse.studio", "signature": "<b>Sable</b>"}]},
        ) as req:
            res = gmail_mcp._handle_call("list_send_as", {})
        self.assertNotIn("isError", res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["send_as"][0]["sendAsEmail"], "hello@sablehouse.studio")
        req.assert_called_once_with("GET", "/settings/sendAs")

    def test_get_send_as_resolves_primary_when_omitted(self):
        with mock.patch.object(
            gmail_mcp,
            "_gm_request",
            side_effect=[
                {"emailAddress": "sablehouseltd@gmail.com"},
                {"sendAsEmail": "sablehouseltd@gmail.com", "signature": "<p>Sig</p>"},
            ],
        ) as req:
            res = gmail_mcp._handle_call("get_send_as", {})
        self.assertNotIn("isError", res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["signature"], "<p>Sig</p>")
        self.assertEqual(req.call_args_list[0].args, ("GET", "/profile"))
        self.assertEqual(req.call_args_list[1].args, ("GET", "/settings/sendAs/sablehouseltd%40gmail.com"))

    def test_update_signature_patches_specified_alias_and_optional_fields(self):
        with mock.patch.object(
            gmail_mcp,
            "_gm_request",
            return_value={"sendAsEmail": "hello@sablehouse.studio", "signature": "<p>Updated</p>"},
        ) as req:
            res = gmail_mcp._handle_call(
                "update_signature",
                {
                    "send_as_email": "hello@sablehouse.studio",
                    "signature": "<p>Updated</p>",
                    "display_name": "Sable House",
                    "is_default": True,
                },
            )
        self.assertNotIn("isError", res)
        req.assert_called_once_with(
            "PATCH",
            "/settings/sendAs/hello%40sablehouse.studio",
            body={"signature": "<p>Updated</p>", "displayName": "Sable House", "isDefault": True},
        )

    def test_update_signature_requires_string_signature(self):
        res = gmail_mcp._handle_call("update_signature", {"send_as_email": "hello@sablehouse.studio"})
        self.assertTrue(res.get("isError"))
        self.assertIn("requires a string 'signature'", res["content"][0]["text"])

    def test_insufficient_scope_403_returns_reauth_guidance(self):
        err_body = json.dumps({"error": {"code": 403, "message": "Request had insufficient authentication scopes.", "status": "PERMISSION_DENIED", "details": [{"reason": "ACCESS_TOKEN_SCOPE_INSUFFICIENT"}]}}).encode("utf-8")
        http_err = urllib.error.HTTPError("https://gmail.googleapis.com", 403, "Forbidden", {}, io.BytesIO(err_body))
        with mock.patch.object(gmail_mcp, "_gm_request", side_effect=http_err):
            res = gmail_mcp._handle_call("list_send_as", {})
        self.assertTrue(res.get("isError"))
        text = res["content"][0]["text"]
        self.assertIn("gmail.settings.basic", text)
        self.assertIn("browser UI automation", text)


class GmailAttachmentToolsTest(unittest.TestCase):
    SAMPLE_MSG = {
        "id": "msg_123",
        "threadId": "thr_123",
        "payload": {
            "headers": [
                {"name": "From", "value": "payroll@example.com"},
                {"name": "To", "value": "user@example.com"},
                {"name": "Subject", "value": "Payslip"},
                {"name": "Date", "value": "Fri, 27 Nov 2026 10:00:00 +0000"},
            ],
            "mimeType": "multipart/mixed",
            "parts": [
                {
                    "partId": "0",
                    "mimeType": "text/plain",
                    "body": {"data": base64.urlsafe_b64encode(b"See attached payslip.").decode("ascii")},
                },
                {
                    "partId": "1",
                    "filename": "Payslip_M8.pdf",
                    "mimeType": "application/pdf",
                    "headers": [{"name": "Content-Disposition", "value": 'attachment; filename="Payslip_M8.pdf"'}],
                    "body": {"attachmentId": "ANGjdJ_abc-123", "size": 42},
                },
                {
                    "partId": "2",
                    "filename": "notes.txt",
                    "mimeType": "text/plain",
                    "body": {"data": base64.urlsafe_b64encode(b"inline note text").decode("ascii").rstrip("="), "size": 16},
                },
            ],
        },
    }

    def test_read_message_includes_attachment_details_and_preserves_names(self):
        with mock.patch.object(gmail_mcp, "_gm_request", return_value=self.SAMPLE_MSG) as req:
            res = gmail_mcp._handle_call("read_message", {"id": "msg_123"})
        self.assertNotIn("isError", res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["attachments"], ["Payslip_M8.pdf", "notes.txt"])
        self.assertEqual(len(payload["attachment_details"]), 2)
        self.assertEqual(payload["attachment_details"][0]["attachment_id"], "ANGjdJ_abc-123")
        self.assertEqual(payload["attachment_details"][0]["mime_type"], "application/pdf")
        self.assertTrue(payload["attachment_details"][1]["inline_data"])
        req.assert_called_once_with("GET", "/messages/msg_123", {"format": "full"})

    def test_list_attachments_returns_metadata(self):
        with mock.patch.object(gmail_mcp, "_gm_request", return_value=self.SAMPLE_MSG) as req:
            res = gmail_mcp._handle_call("list_attachments", {"message_id": "msg_123"})
        self.assertNotIn("isError", res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["message_id"], "msg_123")
        self.assertEqual(payload["count"], 2)
        self.assertEqual(payload["attachments"][0]["filename"], "Payslip_M8.pdf")
        self.assertEqual(payload["attachments"][0]["attachment_id"], "ANGjdJ_abc-123")
        req.assert_called_once_with("GET", "/messages/msg_123", {"format": "full"})

    def test_get_attachment_by_attachment_id_decodes_b64url_to_standard_b64(self):
        pdf_bytes = b"%PDF-1.4\n\xff\xfe\x00binary-payslip-data"
        b64url_unpadded = base64.urlsafe_b64encode(pdf_bytes).decode("ascii").rstrip("=")
        with mock.patch.object(gmail_mcp, "_gm_request", return_value={"size": len(pdf_bytes), "data": b64url_unpadded}) as req:
            res = gmail_mcp._handle_call("get_attachment", {"message_id": "msg_123", "attachment_id": "ANGjdJ/abc+1"})
        self.assertNotIn("isError", res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["size_bytes"], len(pdf_bytes))
        self.assertEqual(payload["sha256"], hashlib.sha256(pdf_bytes).hexdigest())
        self.assertEqual(base64.b64decode(payload["data_base64"]), pdf_bytes)
        req.assert_called_once_with("GET", "/messages/msg_123/attachments/ANGjdJ%2Fabc%2B1")

    def test_get_attachment_by_filename_resolves_and_downloads(self):
        pdf_bytes = b"%PDF-1.7 sample"
        b64url = base64.urlsafe_b64encode(pdf_bytes).decode("ascii")
        with mock.patch.object(
            gmail_mcp,
            "_gm_request",
            side_effect=[self.SAMPLE_MSG, {"size": len(pdf_bytes), "data": b64url}],
        ) as req:
            res = gmail_mcp._handle_call("get_attachment", {"message_id": "msg_123", "filename": "payslip_m8.pdf"})
        self.assertNotIn("isError", res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["filename"], "Payslip_M8.pdf")
        self.assertEqual(payload["mime_type"], "application/pdf")
        self.assertEqual(payload["attachment_id"], "ANGjdJ_abc-123")
        self.assertEqual(base64.b64decode(payload["data_base64"]), pdf_bytes)
        self.assertNotIn("text", payload)
        self.assertEqual(req.call_args_list[0].args, ("GET", "/messages/msg_123", {"format": "full"}))
        self.assertEqual(req.call_args_list[1].args, ("GET", "/messages/msg_123/attachments/ANGjdJ_abc-123"))

    def test_get_attachment_inline_text_part_returns_text_and_b64(self):
        with mock.patch.object(gmail_mcp, "_gm_request", return_value=self.SAMPLE_MSG) as req:
            res = gmail_mcp._handle_call("get_attachment", {"message_id": "msg_123", "filename": "notes.txt"})
        self.assertNotIn("isError", res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["text"], "inline note text")
        self.assertEqual(base64.b64decode(payload["data_base64"]), b"inline note text")
        req.assert_called_once_with("GET", "/messages/msg_123", {"format": "full"})

    def test_get_attachment_enforces_max_bytes_and_validation(self):
        err_missing = gmail_mcp._handle_call("get_attachment", {"message_id": "msg_123"})
        self.assertTrue(err_missing.get("isError"))

        big = b"A" * 100
        with mock.patch.object(gmail_mcp, "_gm_request", return_value={"size": 100, "data": base64.urlsafe_b64encode(big).decode("ascii")}):
            err_big = gmail_mcp._handle_call("get_attachment", {"message_id": "msg_123", "attachment_id": "att1", "max_bytes": 50})
        self.assertTrue(err_big.get("isError"))
        self.assertIn("exceeds max_bytes limit", err_big["content"][0]["text"])


class CodeModeMcpFirstGuidanceTest(unittest.TestCase):
    def test_meta_tools_and_empty_search_prefer_expanding_mcp_over_computer_use(self):
        bridge = codemode_bridge.CodeModeBridge("http://127.0.0.1:8787", "tok")
        with mock.patch.object(bridge, "_get", return_value={"accounts": [{"scope": "google-gmail/sable-house", "description": "Sable Gmail"}]}):
            tools = bridge.build_meta_tools()
        by_name = {t["name"]: t for t in tools}
        self.assertIn("browser or desktop computer use", by_name["signet_search"]["description"])
        self.assertIn("expanding the Signet MCP server", by_name["signet_search"]["description"])
        self.assertIn("multi-turn browser UI automation", by_name["signet_execute"]["description"])

        with mock.patch.object(bridge, "fetch_downstream_tools", return_value=[]):
            empty = bridge.handle_search({"query": "signature", "integration": "google-gmail/sable-house"})
        self.assertIn("adding/expanding the tool in Agent Signet", empty["content"][0]["text"])
        self.assertIn("browser computer use", empty["content"][0]["text"])


class GmailQuotaBackoffAndFieldsTest(unittest.TestCase):
    @staticmethod
    def _http_error(code: int, body: dict | str, headers: dict | None = None) -> urllib.error.HTTPError:
        raw = json.dumps(body).encode("utf-8") if isinstance(body, dict) else body.encode("utf-8")
        return urllib.error.HTTPError(
            "https://gmail.googleapis.com/gmail/v1/users/me/messages/m1",
            code,
            "Error",
            headers or {},
            io.BytesIO(raw),
        )

    @staticmethod
    def _ok_response(payload: dict) -> PooledHTTPResponse:
        return PooledHTTPResponse(
            status=200,
            reason="OK",
            headers={},  # type: ignore[arg-type]
            body=json.dumps(payload).encode("utf-8"),
        )

    def test_fetch_pool_concurrency_capped_at_4(self):
        self.assertEqual(gmail_mcp._FETCH_POOL._max_workers, 4)

    def test_gm_request_retries_403_quota_errors_until_success(self):
        quota_errs = [
            self._http_error(
                403,
                {
                    "error": {
                        "code": 403,
                        "message": "Quota exceeded for quota metric 'Total Query Cost' and limit 'Units per minute per user' of service 'gmail.googleapis.com'.",
                        "errors": [{"reason": "rateLimitExceeded"}],
                    }
                },
            ),
            self._http_error(
                403,
                {
                    "error": {
                        "code": 403,
                        "message": "User-rate limit exceeded.",
                        "errors": [{"reason": "userRateLimitExceeded"}],
                    }
                },
            ),
        ]
        with (
            mock.patch.dict(os.environ, {"access_token": "tok-123"}),
            mock.patch.object(
                gmail_mcp._HTTP_POOL,
                "request",
                side_effect=[*quota_errs, self._ok_response({"id": "m1", "snippet": "ok"})],
            ) as req_mock,
            mock.patch.object(gmail_mcp.time, "sleep") as sleep_mock,
            mock.patch.object(gmail_mcp.random, "uniform", return_value=0.1),
        ):
            out = gmail_mcp._gm_request("GET", "/messages/m1")
        self.assertEqual(out, {"id": "m1", "snippet": "ok"})
        self.assertEqual(req_mock.call_count, 3)
        self.assertEqual(sleep_mock.call_count, 2)
        delays = [c.args[0] for c in sleep_mock.call_args_list]
        self.assertAlmostEqual(delays[0], gmail_mcp._BACKOFF_BASE_SECONDS + 0.1)
        self.assertAlmostEqual(delays[1], (gmail_mcp._BACKOFF_BASE_SECONDS * 2) + 0.1)

    def test_gm_request_retries_429_and_honors_retry_after(self):
        err_429 = self._http_error(
            429,
            {"error": {"code": 429, "message": "Too Many Requests"}},
            headers={"Retry-After": "2"},
        )
        with (
            mock.patch.dict(os.environ, {"access_token": "tok-123"}),
            mock.patch.object(
                gmail_mcp._HTTP_POOL,
                "request",
                side_effect=[err_429, self._ok_response({"id": "m2"})],
            ) as req_mock,
            mock.patch.object(gmail_mcp.time, "sleep") as sleep_mock,
        ):
            out = gmail_mcp._gm_request("GET", "/messages/m2")
        self.assertEqual(out, {"id": "m2"})
        self.assertEqual(req_mock.call_count, 2)
        sleep_mock.assert_called_once_with(2.0)

    def test_gm_request_caps_retry_after_and_total_wait_budget(self):
        errs = [
            self._http_error(
                429,
                {"error": {"code": 429, "message": "Too Many Requests"}},
                headers={"Retry-After": "120"},
            )
            for _ in range(6)
        ]
        with (
            mock.patch.dict(os.environ, {"access_token": "tok-123"}),
            mock.patch.object(gmail_mcp._HTTP_POOL, "request", side_effect=errs),
            mock.patch.object(gmail_mcp.time, "sleep") as sleep_mock,
        ):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                gmail_mcp._gm_request("GET", "/messages/m3")
        self.assertEqual(ctx.exception.code, 429)
        self.assertIn("Too Many Requests", ctx.exception.read().decode("utf-8"))
        total_slept = sum(c.args[0] for c in sleep_mock.call_args_list)
        self.assertLessEqual(total_slept, gmail_mcp._BACKOFF_MAX_TOTAL_WAIT_SECONDS)
        self.assertTrue(all(c.args[0] <= gmail_mcp._BACKOFF_MAX_DELAY_SECONDS for c in sleep_mock.call_args_list))

    def test_gm_request_fails_immediately_on_non_quota_403_and_preserves_body(self):
        for body in (
            {
                "error": {
                    "code": 403,
                    "message": "Request had insufficient authentication scopes.",
                    "details": [{"reason": "ACCESS_TOKEN_SCOPE_INSUFFICIENT"}],
                }
            },
            {
                "error": {
                    "code": 403,
                    "message": "Insufficient Permission",
                    "errors": [{"reason": "insufficientPermissions"}],
                }
            },
        ):
            with (
                mock.patch.dict(os.environ, {"access_token": "tok-123"}),
                mock.patch.object(
                    gmail_mcp._HTTP_POOL,
                    "request",
                    side_effect=self._http_error(403, body),
                ) as req_mock,
                mock.patch.object(gmail_mcp.time, "sleep") as sleep_mock,
            ):
                res = gmail_mcp._handle_call("list_send_as", {})
            self.assertEqual(req_mock.call_count, 1)
            sleep_mock.assert_not_called()
            self.assertTrue(res.get("isError"))
            self.assertIn("gmail.settings.basic", res["content"][0]["text"])

    def test_list_messages_passes_fields_projection_and_preserves_output_shape(self):
        msg_1 = {
            "id": "m1",
            "threadId": "t1",
            "snippet": "Invoice attached",
            "labelIds": ["INBOX", "UNREAD"],
            "payload": {
                "headers": [
                    {"name": "From", "value": "billing@example.com"},
                    {"name": "Subject", "value": "Invoice #1042"},
                    {"name": "Date", "value": "Mon, 21 Dec 2026 08:30:00 +0000"},
                ],
                "filename": "",
                "parts": [
                    {"filename": ""},
                    {
                        "filename": "",
                        "parts": [
                            {"filename": "invoice_1042.pdf"},
                            {"filename": "", "parts": [{"filename": "nested_receipt.png"}]},
                        ],
                    },
                ],
            },
        }
        msg_2 = {
            "id": "m2",
            "threadId": "t2",
            "snippet": "Hello there",
            "labelIds": ["INBOX"],
            "payload": {
                "headers": [
                    {"name": "From", "value": "alice@example.com"},
                    {"name": "Subject", "value": "Quick note"},
                    {"name": "Date", "value": "Mon, 21 Dec 2026 09:00:00 +0000"},
                ],
            },
        }

        calls: list[tuple[str, str, dict | None]] = []

        def fake_gm_request(method: str, path: str, query: dict | None = None, body: dict | None = None):
            calls.append((method, path, query))
            if path == "/messages":
                return {"messages": [{"id": "m1"}, {"id": "m2"}]}
            if path == "/messages/m1":
                return msg_1
            if path == "/messages/m2":
                return msg_2
            raise AssertionError(f"Unexpected call: {method} {path} {query}")

        with mock.patch.object(gmail_mcp, "_gm_request", side_effect=fake_gm_request):
            res = gmail_mcp._handle_call("list_messages", {"query": "has:attachment", "max_results": 10})

        self.assertNotIn("isError", res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["count"], 2)
        self.assertEqual(
            payload["messages"][0],
            {
                "id": "m1",
                "thread_id": "t1",
                "date": "Mon, 21 Dec 2026 08:30:00 +0000",
                "from": "billing@example.com",
                "subject": "Invoice #1042",
                "snippet": "Invoice attached",
                "labels": ["INBOX", "UNREAD"],
                "attachments": ["invoice_1042.pdf", "nested_receipt.png"],
            },
        )
        self.assertEqual(
            payload["messages"][1],
            {
                "id": "m2",
                "thread_id": "t2",
                "date": "Mon, 21 Dec 2026 09:00:00 +0000",
                "from": "alice@example.com",
                "subject": "Quick note",
                "snippet": "Hello there",
                "labels": ["INBOX"],
                "attachments": [],
            },
        )

        msg_fetches = [(path, query) for _, path, query in calls if path.startswith("/messages/")]
        self.assertEqual(len(msg_fetches), 2)
        for _, query in msg_fetches:
            assert query is not None
            self.assertEqual(query.get("format"), "full")
            self.assertEqual(query.get("fields"), gmail_mcp._LIST_MESSAGE_FIELDS)
            self.assertIn("payload(headers,filename,parts(", query["fields"])


if __name__ == "__main__":
    unittest.main()
