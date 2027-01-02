"""Regression tests for 2027-01-02 Agent Signet daily patterns digest fixes.

Covers:
  1. Gmail `get_attachment` accepting real >256-char Gmail API attachmentId tokens (both
     passed explicitly and resolved via filename/part_id), while keeping traversal/control
     checks and an upper bound enforced.
  2. Google Workspace `google_api_get` / `google_api_mutate` scope guidance and actionable
     HTTP 403 `ACCESS_TOKEN_SCOPE_INSUFFICIENT` routing hints (preserving least-privilege
     separation between `google-workspace` and `google-gmail`).
  3. Safe read-only `hasattr` and `callable` builtins in `signet_execute` Code Mode sandbox
     with static AST + runtime defense-in-depth blocking private/dunder/forbidden attrs and
     preserving `getattr`/`setattr`/`delattr` blocks.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
import io
import json
import subprocess
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from agent_signet.servers import gmail_mcp, google_workspace_mcp


def _load_codemode_bridge():
    spec = importlib.util.spec_from_file_location(
        "codemode_bridge_digest_2027_01_02",
        ROOT / "adapters" / "codemode_bridge.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


codemode_bridge = _load_codemode_bridge()


class TestGmailLongAttachmentId(unittest.TestCase):
    def setUp(self) -> None:
        gmail_mcp._clear_runtime_caches()

    def test_get_attachment_by_filename_accepts_long_gmail_attachment_id(self) -> None:
        # Real Gmail API attachmentIds are opaque base64url strings often 350-500+ chars long.
        long_att_id = "ANGjdJ" + ("9xAbC_01-ZyXwVuTsRqPoNmLkJiHgFeDcBa" * 11)  # 391 chars (> 256)
        self.assertGreater(len(long_att_id), 256)
        pdf_bytes = b"%PDF-1.7\nATOL Certificate 34998002\n"
        b64url = base64.urlsafe_b64encode(pdf_bytes).decode("ascii").rstrip("=")
        msg = {
            "id": "1a29a6c37d3c4521",
            "threadId": "thr_ski",
            "payload": {
                "mimeType": "multipart/mixed",
                "parts": [
                    {
                        "partId": "1",
                        "filename": "ATOL_Certificate.pdf",
                        "mimeType": "application/pdf",
                        "body": {"attachmentId": long_att_id, "size": len(pdf_bytes)},
                    }
                ],
            },
        }
        with mock.patch.object(
            gmail_mcp,
            "_gm_request",
            side_effect=[msg, {"size": len(pdf_bytes), "data": b64url}],
        ) as req:
            res = gmail_mcp._handle_call(
                "get_attachment",
                {"message_id": "1a29a6c37d3c4521", "filename": "ATOL_Certificate.pdf"},
            )
        self.assertFalse(res.get("isError"), res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["attachment_id"], long_att_id)
        self.assertEqual(payload["filename"], "ATOL_Certificate.pdf")
        self.assertEqual(payload["mime_type"], "application/pdf")
        self.assertEqual(payload["sha256"], hashlib.sha256(pdf_bytes).hexdigest())
        self.assertEqual(base64.b64decode(payload["data_base64"]), pdf_bytes)
        self.assertEqual(
            req.call_args_list[1].args,
            ("GET", f"/messages/1a29a6c37d3c4521/attachments/{long_att_id}"),
        )

    def test_get_attachment_by_explicit_long_attachment_id_succeeds(self) -> None:
        long_att_id = "ANGjdJ" + ("A1b2C3d4E5f6G7h8I9j0_-" * 20)  # 446 chars
        self.assertGreater(len(long_att_id), 256)
        raw = b"booking details"
        b64url = base64.urlsafe_b64encode(raw).decode("ascii")
        with mock.patch.object(
            gmail_mcp,
            "_gm_request",
            return_value={"size": len(raw), "data": b64url},
        ):
            res = gmail_mcp._handle_call(
                "get_attachment",
                {"message_id": "msg_long_1", "attachment_id": long_att_id},
            )
        self.assertFalse(res.get("isError"), res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["attachment_id"], long_att_id)
        self.assertEqual(payload["text"], "booking details")

    def test_get_attachment_still_rejects_oversized_and_traversal_attachment_ids(self) -> None:
        too_long = "ANGjdJ" + ("a" * (gmail_mcp.MAX_ATTACHMENT_ID_LENGTH + 1))
        bad_ids = [
            too_long,
            "../secret",
            "ANGjdJ/../escape",
            "ANGjdJ%2e%2e/escape",
            "ANGjdJ?format=raw",
            "ANGjdJ\r\nX-Injected: 1",
            "/leading-slash",
            "double//slash",
        ]
        with mock.patch.object(
            gmail_mcp,
            "_gm_request",
            side_effect=AssertionError("Invalid attachment_id must fail before network request"),
        ):
            for bad in bad_ids:
                res = gmail_mcp._handle_call(
                    "get_attachment",
                    {"message_id": "msg_123", "attachment_id": bad},
                )
                self.assertTrue(res.get("isError"), f"Expected rejection for {bad[:40]!r}")


class TestGoogleWorkspaceScopeGuidance(unittest.TestCase):
    def test_google_workspace_manifest_keeps_least_privilege_without_gmail_scopes(self) -> None:
        manifest = json.loads((ROOT / "integrations" / "google-workspace.json").read_text("utf-8"))
        scopes = manifest["auth"]["default_scopes"]
        self.assertFalse(
            any("gmail" in s.lower() for s in scopes),
            f"google-workspace must stay least-privilege and omit Gmail scopes: {scopes}",
        )

    def test_google_api_get_description_clarifies_workspace_scopes_and_gmail_separation(self) -> None:
        by_name = {t["name"]: t for t in google_workspace_mcp.select_tools(None)}
        desc = by_name["google_api_get"]["description"]
        self.assertIn("get_account_info", desc)
        self.assertIn("google-gmail", desc)
        self.assertNotIn("Cloud, etc.", desc)

    def test_google_api_get_403_on_gmail_endpoint_returns_google_gmail_redirect_hint(self) -> None:
        allowed = {t["name"] for t in google_workspace_mcp.select_tools(None)}
        body = json.dumps(
            {
                "error": {
                    "code": 403,
                    "message": "Request had insufficient authentication scopes.",
                    "status": "PERMISSION_DENIED",
                    "details": [
                        {
                            "reason": "ACCESS_TOKEN_SCOPE_INSUFFICIENT",
                            "metadata": {"method": "caribou.api.proto.MailboxService.GetMessage"},
                        }
                    ],
                }
            }
        ).encode("utf-8")
        err = urllib.error.HTTPError(
            "https://gmail.googleapis.com/gmail/v1/users/me/messages/1a29a6c37d3c4521?format=full",
            403,
            "Forbidden",
            {},
            io.BytesIO(body),
        )
        with mock.patch.object(google_workspace_mcp, "_google_json", side_effect=err):
            res = google_workspace_mcp._handle_call(
                "google_api_get",
                {"url": "https://gmail.googleapis.com/gmail/v1/users/me/messages/1a29a6c37d3c4521"},
                allowed,
            )
        self.assertTrue(res.get("isError"))
        text = res["content"][0]["text"]
        self.assertIn("Google API HTTP 403:", text)
        self.assertIn("google-gmail/<instance>", text)
        self.assertIn("read_message", text)

    def test_google_api_get_403_on_other_scope_returns_get_account_info_hint(self) -> None:
        allowed = {t["name"] for t in google_workspace_mcp.select_tools(None)}
        body = json.dumps(
            {
                "error": {
                    "code": 403,
                    "message": "Insufficient Permission",
                    "errors": [{"reason": "insufficientPermissions"}],
                }
            }
        ).encode("utf-8")
        err = urllib.error.HTTPError(
            "https://youtube.googleapis.com/youtube/v3/channels",
            403,
            "Forbidden",
            {},
            io.BytesIO(body),
        )
        with mock.patch.object(google_workspace_mcp, "_google_json", side_effect=err):
            res = google_workspace_mcp._handle_call(
                "google_api_get",
                {"url": "https://youtube.googleapis.com/youtube/v3/channels"},
                allowed,
            )
        self.assertTrue(res.get("isError"))
        text = res["content"][0]["text"]
        self.assertIn("Google API HTTP 403:", text)
        self.assertIn("get_account_info()", text)
        self.assertIn("youtube", text)


class TestCodeModeSandboxHasattrAndCallable(unittest.TestCase):
    def _run_code(self, code: str) -> dict:
        bridge = codemode_bridge.CodeModeBridge("http://127.0.0.1:8787", "test-token")
        with mock.patch.object(bridge, "_emit_telemetry"):
            try:
                return bridge.handle_execute({"code": code})
            finally:
                bridge.close()

    def test_hasattr_and_callable_work_for_public_and_safe_protocol_attrs(self) -> None:
        # Mirrors the exact telemetry snippet that triggered NameError on `hasattr(v, '__len__')`.
        code = (
            "sample = {'body': 'hello', 'count': 42, 'items': [1, 2, 3], 'meta': {'a': 1}}\n"
            "for k, v in sample.items():\n"
            "    print(f'{k}: type={type(v).__name__}, len={len(v) if hasattr(v, \"__len__\") else \"n/a\"}')\n"
            "assert hasattr(sample, 'keys') is True\n"
            "assert hasattr(sample, 'nonexistent_attr') is False\n"
            "assert hasattr(42, '__len__') is False\n"
            "assert hasattr([1, 2], '__iter__') is True\n"
            "assert hasattr(sample, '__getitem__') is True\n"
            "assert hasattr(dict, '__name__') is True\n"
            "assert callable(len) is True\n"
            "assert callable(sample) is False\n"
            "import io\n"
            "assert hasattr(io, 'StringIO') is True\n"
            "assert hasattr(io, 'open') is False\n"
        )
        out = self._run_code(code)
        self.assertFalse(out.get("isError"), out)
        txt = out["content"][0]["text"]
        self.assertIn("body: type=str, len=5", txt)
        self.assertIn("count: type=int, len=n/a", txt)
        self.assertIn("items: type=list, len=3", txt)
        self.assertIn("meta: type=dict, len=1", txt)

    def test_hasattr_blocks_private_dunder_and_forbidden_attrs_statically_and_at_runtime(self) -> None:
        static_blocked = [
            "hasattr({}, '__class__')",
            "hasattr(dict, '__subclasses__')",
            "hasattr(len, '__globals__')",
            "hasattr({}, '__dict__')",
            "hasattr({}, '_private')",
            "hasattr((x for x in [1]), 'gi_frame')",
            "import statistics\nhasattr(statistics, 'sys')",
            "hasattr({})",
            "hasattr({}, 'keys', None)",
            "hasattr({}, name='keys')",
        ]
        for snippet in static_blocked:
            self.assertIsNotNone(
                codemode_bridge.validate_code_ast(snippet),
                f"Expected AST validator to reject: {snippet!r}",
            )
            out = self._run_code(snippet)
            self.assertTrue(out.get("isError"), f"Expected bridge block for: {snippet!r}")

        # Dynamic attribute names and aliased hasattr must still fail closed at runtime!
        dynamic_blocked = [
            "attr = '__' + 'class__'\nhasattr({}, attr)",
            "attr = '__' + 'globals__'\nhasattr(print, attr)",
            "attr = '_' + 'secret'\nhasattr({}, attr)",
            "attr = 'gi_' + 'frame'\nhasattr((x for x in [1]), attr)",
            "fn = hasattr\nfn({}, '__subclasses__')",
            "hasattr({}, 123)",
        ]
        for snippet in dynamic_blocked:
            out = self._run_code(snippet)
            self.assertTrue(out.get("isError"), f"Expected runtime sandbox block for: {snippet!r}, got {out}")

        # getattr/setattr/delattr MUST remain strictly blocked.
        for snippet in ("getattr({}, 'keys')", "setattr({}, 'x', 1)", "delattr({}, 'x')"):
            self.assertIsNotNone(codemode_bridge.validate_code_ast(snippet))
            self.assertTrue(self._run_code(snippet).get("isError"))

    def test_child_runner_hasattr_lists_stay_in_sync_with_bridge_constants(self) -> None:
        tree = ast.parse(codemode_bridge.CHILD_RUNNER_CODE, mode="exec")
        extracted: dict[str, frozenset[str]] = {}
        for node in tree.body:
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id in ("_FORBIDDEN_ATTRS", "_SAFE_HASATTR_DUNDERS")
                and isinstance(node.value, ast.Call)
                and len(node.value.args) == 1
            ):
                extracted[node.targets[0].id] = frozenset(ast.literal_eval(node.value.args[0]))
        self.assertEqual(extracted.get("_FORBIDDEN_ATTRS"), codemode_bridge.FORBIDDEN_ATTRS)
        self.assertEqual(extracted.get("_SAFE_HASATTR_DUNDERS"), codemode_bridge.SAFE_HASATTR_DUNDERS)

    def test_runtime_child_blocks_hasattr_escape_even_without_ast_guard(self) -> None:
        for poc in (
            "hasattr({}, '__class__')",
            "hasattr((x for x in [1]), 'gi_frame')",
            "hasattr({}, '_hidden')",
        ):
            with subprocess.Popen(
                [sys.executable, "-I", "-c", codemode_bridge.CHILD_RUNNER_CODE],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as proc:
                try:
                    assert proc.stdin and proc.stdout
                    proc.stdin.write(json.dumps({"code": poc}) + "\n")
                    proc.stdin.flush()
                    resp = json.loads(proc.stdout.readline())
                finally:
                    proc.kill()
                    proc.wait(timeout=5)
            self.assertFalse(resp.get("ok"), f"Expected runtime failure for {poc!r}, got {resp}")
            self.assertIn("Blocked hasattr()", resp.get("error", ""))

    def test_meta_tool_description_documents_hasattr_and_callable(self) -> None:
        bridge = codemode_bridge.CodeModeBridge("http://127.0.0.1:8787", "test-token")
        with mock.patch.object(bridge, "_get", return_value={"accounts": [], "peers": []}):
            tools = {t["name"]: t for t in bridge.build_meta_tools()}
        desc = tools["signet_execute"]["description"]
        self.assertIn("hasattr(obj, name)", desc)
        self.assertIn("callable(obj)", desc)
        self.assertIn("`eval`/`exec`/`getattr`", desc)


if __name__ == "__main__":
    unittest.main()
