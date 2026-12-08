from __future__ import annotations

import io
import json
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "adapters"))

import codemode_bridge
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


if __name__ == "__main__":
    unittest.main()
