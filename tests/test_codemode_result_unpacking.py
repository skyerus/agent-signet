from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load_codemode_bridge():
    spec = importlib.util.spec_from_file_location(
        "codemode_bridge_unpack_test", ROOT / "adapters" / "codemode_bridge.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


codemode_bridge = _load_codemode_bridge()


class TestCodeModeResultUnpacking(unittest.TestCase):
    def _bridge(self):
        return codemode_bridge.CodeModeBridge("http://127.0.0.1:8787", "test-token")

    def _call_with_mcp_result(self, mcp_result: dict) -> dict:
        bridge = self._bridge()
        tool_meta = {
            "name": "github__personal__get_file_contents",
            "annotations": {"readOnlyHint": True},
        }
        with (
            mock.patch.object(
                bridge, "_resolve_tool", return_value=("github__personal__get_file_contents", tool_meta)
            ),
            mock.patch.object(
                bridge, "_post", return_value={"jsonrpc": "2.0", "id": 1, "result": mcp_result}
            ),
            mock.patch.object(bridge, "_emit_telemetry"),
        ):
            return bridge._execute_nested_call(
                "github/personal:get_file_contents",
                {"owner": "skyerus", "repo": "agent-signet", "path": "pyproject.toml"},
                "exec-1",
            )

    def test_single_json_text_block_unwraps_to_parsed_json(self):
        reply = self._call_with_mcp_result(
            {"content": [{"type": "text", "text": json.dumps({"sha": "abc", "count": 2})}]}
        )
        self.assertEqual(reply, {"ok": True, "data": {"sha": "abc", "count": 2}})

    def test_single_plain_text_block_unwraps_to_string(self):
        reply = self._call_with_mcp_result(
            {"content": [{"type": "text", "text": "plain text payload"}]}
        )
        self.assertEqual(reply, {"ok": True, "data": "plain text payload"})

    def test_text_plus_embedded_resource_preserves_both_blocks(self):
        mcp_result = {
            "content": [
                {"type": "text", "text": "successfully downloaded text file (SHA: 322e9671)"},
                {
                    "type": "resource",
                    "resource": {
                        "uri": "repo://skyerus/agent-signet/contents/pyproject.toml",
                        "mimeType": "text/plain; charset=utf-8",
                        "text": "[project]\nname = 'agent-signet'\n",
                    },
                },
            ]
        }
        reply = self._call_with_mcp_result(mcp_result)
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["data"], mcp_result)
        self.assertEqual(
            reply["data"]["content"][1]["resource"]["text"],
            "[project]\nname = 'agent-signet'\n",
        )

    def test_text_plus_binary_resource_preserves_blob(self):
        mcp_result = {
            "content": [
                {"type": "text", "text": "successfully downloaded binary file (SHA: deadbeef)"},
                {
                    "type": "resource",
                    "resource": {
                        "uri": "repo://skyerus/agent-signet/contents/logo.png",
                        "mimeType": "image/png",
                        "blob": "iVBORw0KGgo=",
                    },
                },
            ]
        }
        reply = self._call_with_mcp_result(mcp_result)
        self.assertEqual(reply, {"ok": True, "data": mcp_result})

    def test_single_resource_block_is_preserved(self):
        mcp_result = {
            "content": [
                {
                    "type": "resource",
                    "resource": {"uri": "file:///README.md", "mimeType": "text/markdown", "text": "# Hi"},
                }
            ]
        }
        reply = self._call_with_mcp_result(mcp_result)
        self.assertEqual(reply, {"ok": True, "data": mcp_result})

    def test_multiple_text_blocks_do_not_drop_trailing_blocks(self):
        mcp_result = {
            "content": [
                {"type": "text", "text": "header"},
                {"type": "text", "text": "body"},
            ]
        }
        reply = self._call_with_mcp_result(mcp_result)
        self.assertEqual(reply, {"ok": True, "data": mcp_result})

    def test_text_plus_image_block_preserves_image(self):
        mcp_result = {
            "content": [
                {"type": "text", "text": "screenshot captured"},
                {"type": "image", "mimeType": "image/png", "data": "AAAA"},
            ]
        }
        reply = self._call_with_mcp_result(mcp_result)
        self.assertEqual(reply, {"ok": True, "data": mcp_result})

    def test_structured_content_variants(self):
        # Empty content + structuredContent -> unwrap structuredContent
        reply_only = self._call_with_mcp_result({"content": [], "structuredContent": {"id": 42}})
        self.assertEqual(reply_only, {"ok": True, "data": {"id": 42}})

        # Matching single JSON text block + structuredContent -> unwrap parsed dict
        reply_same = self._call_with_mcp_result(
            {
                "content": [{"type": "text", "text": json.dumps({"id": 42})}],
                "structuredContent": {"id": 42},
            }
        )
        self.assertEqual(reply_same, {"ok": True, "data": {"id": 42}})

        # Summary text block + structuredContent -> keep both
        mcp_summary = {
            "content": [{"type": "text", "text": "Found 1 item"}],
            "structuredContent": {"id": 42},
        }
        reply_summary = self._call_with_mcp_result(mcp_summary)
        self.assertEqual(reply_summary, {"ok": True, "data": mcp_summary})

    def test_is_error_extracts_multiblock_and_non_text_safely(self):
        reply_multi = self._call_with_mcp_result(
            {
                "isError": True,
                "content": [
                    {"type": "text", "text": "First error line"},
                    {"type": "text", "text": "Tool not found"},
                ],
            }
        )
        self.assertFalse(reply_multi["ok"])
        self.assertEqual(reply_multi["error"], "First error line\nTool not found")

        reply_non_text = self._call_with_mcp_result(
            {
                "isError": True,
                "content": [{"type": "image", "mimeType": "image/png", "data": "AAAA"}],
            }
        )
        self.assertFalse(reply_non_text["ok"])
        self.assertIn("image", reply_non_text["error"])

        reply_res_err = self._call_with_mcp_result(
            {
                "isError": True,
                "content": [
                    {"type": "resource", "resource": {"uri": "err://1", "text": "permission denied"}}
                ],
            }
        )
        self.assertFalse(reply_res_err["ok"])
        self.assertEqual(reply_res_err["error"], "permission denied")

    def test_handle_execute_sandbox_receives_resource_text_end_to_end(self):
        bridge = self._bridge()
        tool_meta = {
            "name": "github__personal__get_file_contents",
            "annotations": {"readOnlyHint": True},
        }
        mcp_result = {
            "content": [
                {"type": "text", "text": "successfully downloaded text file (SHA: 322e9671)"},
                {
                    "type": "resource",
                    "resource": {
                        "uri": "repo://skyerus/agent-signet/contents/pyproject.toml",
                        "mimeType": "text/plain; charset=utf-8",
                        "text": "[project]\nname = 'agent-signet'\n",
                    },
                },
            ]
        }
        code = (
            "res = signet.call('github/personal:get_file_contents', owner='skyerus', repo='agent-signet', path='pyproject.toml')\n"
            "blocks = res['content']\n"
            "res_block = [b for b in blocks if b.get('type') == 'resource'][0]\n"
            "print(blocks[0]['text'])\n"
            "print(res_block['resource']['text'].strip())\n"
        )
        with (
            mock.patch.object(
                bridge, "_resolve_tool", return_value=("github__personal__get_file_contents", tool_meta)
            ),
            mock.patch.object(
                bridge, "_post", return_value={"jsonrpc": "2.0", "id": 1, "result": mcp_result}
            ),
            mock.patch.object(bridge, "_emit_telemetry"),
        ):
            try:
                out = bridge.handle_execute({"code": code})
            finally:
                bridge.close()

        self.assertFalse(out.get("isError"))
        text = out["content"][0]["text"]
        self.assertIn("successfully downloaded text file (SHA: 322e9671)", text)
        self.assertIn("name = 'agent-signet'", text)


if __name__ == "__main__":
    unittest.main()
