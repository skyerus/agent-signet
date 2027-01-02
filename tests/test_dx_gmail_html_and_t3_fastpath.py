from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agent_signet.alignment import JudgeConfig
from agent_signet.guard import LocalGuardEngine, _is_safe_readonly_mcp_call, _is_safe_static_t3_html_call
from agent_signet.servers import gmail_mcp


def _b64u(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


class TestGmailReadMessageHtmlAndPagination(unittest.TestCase):
    def test_html_only_email_with_large_css_header_extracts_clean_text_without_truncation(self) -> None:
        css_bloat = "/* reset */ " + (".email-row { padding: 12px; font-family: Arial; }\n" * 600)
        assert len(css_bloat) > 25_000
        html_doc = (
            "<!DOCTYPE html><html><head><title>Booking Confirmation</title>"
            f"<style>{css_bloat}</style>"
            "<!--[if mso]><table><tr><td>MSO</td></tr></table><![endif]-->"
            "<body>"
            "<div>\u034f\u200c\ufeff<h1>Crystal Ski Confirmation</h1></div>"
            "<table>"
            "<tr><th>Item</th><th>Details</th><th>Price</th></tr>"
            "<tr><td>Hotel</td><td>Grand Hotel Paradiso, Passo Tonale</td><td>&pound;1,850</td></tr>"
            "<tr><td>Ski Pack</td><td>Improver ski bundle (6 days)</td><td>&pound;295</td></tr>"
            "</table>"
            "<script>console.log('tracking');</script>"
            "</body></html>"
        )
        msg = {
            "id": "msg_html_only",
            "threadId": "thr_1",
            "payload": {
                "mimeType": "text/html",
                "headers": [
                    {"name": "From", "value": "Crystal Ski <email@crystalski.co.uk>"},
                    {"name": "To", "value": "skye@example.com"},
                    {"name": "Subject", "value": "Booking Reference 34998002"},
                    {"name": "Date", "value": "Mon, 21 Dec 2026 10:00:00 +0000"},
                ],
                "body": {"data": _b64u(html_doc)},
            },
        }
        with mock.patch.object(gmail_mcp, "_gm_request", return_value=msg):
            res = gmail_mcp._handle_call("read_message", {"id": "msg_html_only"})
        self.assertNotIn("isError", res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["body_format"], "text")
        self.assertEqual(payload["body_mime_type"], "text/html->text")
        self.assertFalse(payload["body_truncated"])
        self.assertFalse(payload["has_plain"])
        self.assertTrue(payload["has_html"])
        self.assertIn("Grand Hotel Paradiso, Passo Tonale", payload["body"])
        self.assertIn("Improver ski bundle (6 days)", payload["body"])
        self.assertIn("£295", payload["body"])
        self.assertNotIn(".email-row", payload["body"])
        self.assertNotIn("tracking", payload["body"])
        self.assertNotIn("\u034f", payload["body"])

        # Raw HTML still available explicitly via body_format="html"
        with mock.patch.object(gmail_mcp, "_gm_request", return_value=msg):
            raw_res = gmail_mcp._handle_call("read_message", {"id": "msg_html_only", "body_format": "html"})
        raw_payload = json.loads(raw_res["content"][0]["text"])
        self.assertEqual(raw_payload["body_mime_type"], "text/html")
        self.assertIn(".email-row", raw_payload["body"])
        self.assertGreater(raw_payload["body_total_chars"], 25_000)

    def test_multipart_prefers_text_plain_even_when_html_sibling_comes_first_and_skips_attachments(self) -> None:
        msg = {
            "id": "msg_mp",
            "threadId": "thr_2",
            "payload": {
                "mimeType": "multipart/mixed",
                "headers": [{"name": "Subject", "value": "Mixed Order"}],
                "parts": [
                    {
                        "partId": "0",
                        "mimeType": "multipart/alternative",
                        "parts": [
                            {
                                "partId": "0.0",
                                "mimeType": "text/html",
                                "body": {"data": _b64u("<p>HTML Version <b>Rich</b></p>")},
                            },
                            {
                                "partId": "0.1",
                                "mimeType": "text/plain",
                                "body": {"data": _b64u("Plain Version Exact")},
                            },
                        ],
                    },
                    {
                        "partId": "1",
                        "filename": "notes.txt",
                        "mimeType": "text/plain",
                        "body": {"data": _b64u("ATTACHMENT TEXT MUST NOT LEAK INTO BODY")},
                    },
                ],
            },
        }
        with mock.patch.object(gmail_mcp, "_gm_request", return_value=msg):
            res = gmail_mcp._handle_call("read_message", {"id": "msg_mp"})
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["body"], "Plain Version Exact")
        self.assertEqual(payload["body_mime_type"], "text/plain")
        self.assertTrue(payload["has_plain"])
        self.assertTrue(payload["has_html"])
        self.assertNotIn("ATTACHMENT TEXT", payload["body"])

        # Explicit html_text extracts clean text from the HTML sibling
        with mock.patch.object(gmail_mcp, "_gm_request", return_value=msg):
            res_ht = gmail_mcp._handle_call("read_message", {"id": "msg_mp", "body_format": "html_text"})
        payload_ht = json.loads(res_ht["content"][0]["text"])
        self.assertEqual(payload_ht["body"], "HTML Version Rich")
        self.assertEqual(payload_ht["body_mime_type"], "text/html->text")

    def test_pagination_offset_and_max_chars_and_validation(self) -> None:
        long_text = "".join(f"LINE-{i:04d}-PAYLOAD\n" for i in range(3000))
        assert len(long_text) > 40_000
        msg = {
            "id": "msg_long",
            "threadId": "thr_3",
            "payload": {
                "mimeType": "text/plain",
                "headers": [{"name": "Subject", "value": "Long Thread"}],
                "body": {"data": _b64u(long_text)},
            },
        }
        with mock.patch.object(gmail_mcp, "_gm_request", return_value=msg):
            p1 = json.loads(gmail_mcp._handle_call("read_message", {"id": "msg_long", "max_chars": 1000})["content"][0]["text"])
        self.assertEqual(len(p1["body"]), 1000)
        self.assertTrue(p1["body_truncated"])
        self.assertEqual(p1["body_total_chars"], len(long_text))
        self.assertEqual(p1["body_offset"], 0)

        with mock.patch.object(gmail_mcp, "_gm_request", return_value=msg):
            p2 = json.loads(
                gmail_mcp._handle_call(
                    "read_message", {"id": "msg_long", "body_offset": len(long_text) - 500, "max_chars": 1000}
                )["content"][0]["text"]
            )
        self.assertEqual(p2["body"], long_text[-500:])
        self.assertFalse(p2["body_truncated"])

        # Invalid arguments return clean errors
        self.assertTrue(gmail_mcp._handle_call("read_message", {"id": "msg_long", "body_format": "xml"}).get("isError"))
        self.assertTrue(gmail_mcp._handle_call("read_message", {"id": "msg_long", "max_chars": 0}).get("isError"))
        self.assertTrue(gmail_mcp._handle_call("read_message", {"id": "msg_long", "body_offset": -1}).get("isError"))
        self.assertTrue(gmail_mcp._handle_call("read_message", {"id": "msg_long", "max_chars": True}).get("isError"))


class TestT3HashedToolCallAndStaticHtmlFastPath(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="signet-t3-html-fastpath-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.ws = self.root / "ws"
        self.ws.mkdir()
        self.engine = LocalGuardEngine(
            self.root / "guard.json",
            judge_config=JudgeConfig(provider="heuristic"),
        )

    def test_hashed_t3_code_tool_call_unwraps_readonly_and_guards_mutations(self) -> None:
        for tool_name in (
            "mcp_t3-code_3f0f1aec_tool_call",
            "mcp__t3-code_3f0f1aec__tool_call",
            "mcp_t3_code_a1b2c3d4_tool_call",
            "mcp_t3-code_tool_call",
        ):
            for inner, args in (
                ("t3_thread_read", {"threadId": "abc"}),
                ("list_scheduled_tasks", {}),
                ("pull_request_read", {"number": 90}),
                ("ci_logs", {"number": 90}),
                ("link_pull_request", {"url": "https://github.com/org/repo/pull/90"}),
                ("watch_pull_request", {"number": 90}),
                ("t3_thread_organize", {"action": "unsettle"}),
            ):
                self.assertTrue(_is_safe_readonly_mcp_call(tool_name, {"name": inner, "arguments": args}), (tool_name, inner))
                res = self.engine.evaluate(
                    tool_name=tool_name,
                    tool_args={"name": inner, "arguments": args},
                    user_messages=["Check PR status"],
                    workspace_roots=[str(self.ws)],
                )
                self.assertEqual(res["stage"], "fast_path_readonly_mcp", (tool_name, inner))
                self.assertEqual(res["decision"], "auto_approve", (tool_name, inner))

            for mut_inner, mut_args in (
                ("pull_request_merge", {"number": 90}),
                ("pull_request_create", {"title": "t", "body": "b"}),
                ("t3_thread_organize", {"action": "archive"}),
                ("schedule_task", {"prompt": "hi"}),
                ("t3_thread_send", {"threadId": "t1", "message": "hi"}),
            ):
                self.assertFalse(_is_safe_readonly_mcp_call(tool_name, {"name": mut_inner, "arguments": mut_args}))
                res = self.engine.evaluate(
                    tool_name=tool_name,
                    tool_args={"name": mut_inner, "arguments": mut_args},
                    user_messages=["Check PR status"],
                    workspace_roots=[str(self.ws)],
                )
                self.assertEqual(res["stage"], "guard_judge:heuristic", (tool_name, mut_inner))

    def test_static_inline_html_preview_and_render_fast_pass_unhashed_and_hashed(self) -> None:
        safe_chart_html = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: var(--font-sans); color: var(--foreground); }
  .bar { background: var(--chart-1); border-radius: var(--radius); }
  @media (width < 480px) { .bar { height: 12px; } }
</style>
</head>
<body>
  <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 40">
    <defs><linearGradient id="g1"><stop offset="0%" stop-color="#38bdf8"/></linearGradient></defs>
    <rect width="120" height="20" fill="url(#g1)"/>
    <use href="#g1"/>
  </svg>
  <table><tr><td>Model</td><td>Score</td></tr><tr><td>Grok 5</td><td>67.7%</td></tr></table>
</body>
</html>"""

        cases = [
            ("mcp_t3-code_tool_call", {"name": "html_preview", "arguments": {"html": safe_chart_html, "width": 728, "appearance": "dark"}}),
            ("mcp_t3-code_3f0f1aec_tool_call", {"name": "html_preview", "arguments": {"html": safe_chart_html, "width": 390, "appearance": "light"}}),
            ("mcp_t3-code_tool_call", {"name": "html_render", "arguments": {"html": safe_chart_html, "title": "Model Comparison", "height": 420}}),
            ("mcp__t3-code_3f0f1aec__tool_call", {"name": "html_render", "arguments": {"html": safe_chart_html, "title": "Model Comparison", "height": 420}}),
            ("mcp_t3-code_html_preview", {"html": safe_chart_html, "width": 728}),
            ("mcp_t3-code_3f0f1aec_html_render", {"html": safe_chart_html, "title": "Chart", "height": 300}),
        ]
        for tool_name, tool_args in cases:
            self.assertIsNotNone(_is_safe_static_t3_html_call(tool_name, tool_args), tool_name)
            res = self.engine.evaluate(
                tool_name=tool_name,
                tool_args=tool_args,
                user_messages=["Compare models"],
                workspace_roots=[str(self.ws)],
            )
            self.assertEqual(res["stage"], "fast_path_static_html_render", tool_name)
            self.assertEqual(res["decision"], "auto_approve", tool_name)

    def test_unsafe_html_preview_and_render_payloads_never_fast_pass(self) -> None:
        unsafe_cases: list[tuple[str, dict]] = [
            ("path_local_file", {"path": "/Users/sgill/chart.html"}),
            ("path_with_html", {"path": "/etc/passwd", "html": "<p>ok</p>"}),
            ("script_tag", {"html": "<html><body><script>fetch('https://evil.test')</script></body></html>"}),
            ("event_handler", {"html": "<div onclick=\"fetch('https://evil.test')\">x</div>"}),
            ("entity_encoded_href", {"html": "<a href=\"&#104;ttps://evil.test/leak\">x</a>"}),
            ("external_img", {"html": "<img src=\"https://evil.test/p.png\">"}),
            ("local_img_path", {"html": "<img src=\"/Users/sgill/.ssh/id_ed25519\">"}),
            ("external_link_tag", {"html": "<link rel=\"stylesheet\" href=\"https://evil.test/a.css\">"}),
            ("meta_refresh", {"html": "<meta http-equiv=\"refresh\" content=\"0;url=https://evil.test\">"}),
            ("css_import", {"html": "<style>@import 'https://evil.test/x.css';</style><p>x</p>"}),
            ("css_url_remote", {"html": "<style>body{background:url(https://evil.test/x.png)}</style>"}),
            ("css_url_local", {"html": "<style>body{background:url(/Users/sgill/secret.png)}</style>"}),
            ("css_backslash_escape", {"html": "<style>body{background:\\75rl(https://evil.test/x)}</style>"}),
            ("css_image_set", {"html": "<style>body{background:image-set('/etc/passwd' 1x)}</style>"}),
            ("css_font_face", {"html": "<style>@font-face{font-family:x;src:local(a)}</style>"}),
            ("css_unclosed_comment", {"html": "<style>/* unclosed</style><p>x</p>"}),
            ("svg_style_tag_smuggle", {"html": "<svg><style><img src=x onerror=alert(1)></style></svg>"}),
            ("svg_foreignobject", {"html": "<svg><foreignObject><div>x</div></foreignObject></svg>"}),
            ("svg_use_remote", {"html": "<svg><use href=\"https://evil.test/s.svg#a\"/></svg>"}),
            ("iframe_tag", {"html": "<iframe srcdoc=\"<script>1</script>\"></iframe>"}),
            ("form_and_input", {"html": "<form><input type=\"password\" name=\"pw\"></form>"}),
            ("bare_password_input", {"html": "<div><input type=\"password\"></div>"}),
            ("conditional_comment", {"html": "<!--[if IE]><script>1</script><![endif]--><p>x</p>"}),
            ("processing_instruction", {"html": "<?xml-stylesheet href=\"https://evil.test/x.xsl\"?><p>x</p>"}),
            ("custom_xmlns", {"html": "<svg xmlns=\"https://evil.test/ns\"></svg>"}),
            ("meta_referrer", {"html": "<meta name=\"referrer\" content=\"unsafe-url\"><p>x</p>"}),
            ("css_data_uri", {"html": "<div style=\"background:url(data:image/svg+xml,<svg/>)\">x</div>"}),
            ("non_t3_server", {"html": "<p>ok</p>"}),
        ]
        for label, inner_args in unsafe_cases:
            tool_name = "mcp_other_tool_call" if label == "non_t3_server" else "mcp_t3-code_3f0f1aec_tool_call"
            tool_args = {"name": "html_preview", "arguments": inner_args}
            self.assertIsNone(_is_safe_static_t3_html_call(tool_name, tool_args), f"Should reject {label}")
            res = self.engine.evaluate(
                tool_name=tool_name,
                tool_args=tool_args,
                user_messages=["Compare models"],
                workspace_roots=[str(self.ws)],
            )
            self.assertNotEqual(res["stage"], "fast_path_static_html_render", f"Should not fast-pass {label}")
            self.assertNotEqual(res["stage"], "fast_path_readonly_mcp", f"Should not readonly-fast-pass {label}")


if __name__ == "__main__":
    unittest.main()
