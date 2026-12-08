from __future__ import annotations

import base64
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agent_signet.servers import veo_mcp


class VeoAndNanoBananaMcpTests(unittest.TestCase):
    PNG_BYTES = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + (b"X" * 128)

    def test_tools_include_nano_banana_image_generation_with_expected_annotations(self):
        by_name = {t["name"]: t for t in veo_mcp.TOOLS}
        self.assertIn("generate_image", by_name)
        self.assertIn("download_image", by_name)
        self.assertFalse(by_name["generate_image"]["annotations"]["readOnlyHint"])
        self.assertTrue(by_name["download_image"]["annotations"]["readOnlyHint"])

    def test_list_models_includes_veo_and_nano_banana_by_default(self):
        fake_models = {
            "models": [
                {"name": "models/veo-3.1-fast-generate-preview", "displayName": "Veo 3.1 Fast", "supportedGenerationMethods": ["predictLongRunning"]},
                {"name": "models/gemini-nano-banana-3", "displayName": "Nano Banana 3", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-2.5-flash", "displayName": "Gemini 2.5 Flash", "supportedGenerationMethods": ["generateContent"]},
            ]
        }
        with mock.patch.object(veo_mcp, "_api_key", return_value="test-key"), \
             mock.patch.object(veo_mcp, "_api_json", return_value=fake_models):
            res = veo_mcp._handle_call("list_models", {})
        self.assertNotIn("isError", res)
        payload = json.loads(res["content"][0]["text"])
        ids = [m["id"] for m in payload["models"]]
        self.assertEqual(ids, ["veo-3.1-fast-generate-preview", "gemini-nano-banana-3"])

    def test_generate_image_and_chunked_download_with_nano_banana_3(self):
        ref_b64 = base64.b64encode(b"ref-image").decode("ascii")
        out_b64 = base64.b64encode(self.PNG_BYTES).decode("ascii")
        fake_response = {
            "candidates": [
                {
                    "finishReason": "STOP",
                    "content": {
                        "parts": [
                            {"text": "Generated avatar with transparent background."},
                            {"inlineData": {"mimeType": "image/png", "data": out_b64}},
                        ]
                    },
                }
            ],
            "usageMetadata": {"promptTokenCount": 42, "candidatesTokenCount": 100},
        }

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(veo_mcp, "CACHE_DIR", Path(tmp)), \
                 mock.patch.object(veo_mcp, "_api_key", return_value="test-key"), \
                 mock.patch.object(veo_mcp, "_api_json", return_value=fake_response) as api_json:
                gen = veo_mcp._handle_call(
                    "generate_image",
                    {
                        "prompt": "Obsidian sable sculpture on transparent background",
                        "aspect_ratio": "1:1",
                        "image_size": "2K",
                        "reference_images": [{"data_b64": ref_b64, "mime_type": "image/jpeg"}],
                        "system_instruction": "Keep edges crisp.",
                    },
                )
                self.assertNotIn("isError", gen)
                payload = json.loads(gen["content"][0]["text"])
                self.assertEqual(payload["model"], "gemini-nano-banana-3")
                self.assertEqual(payload["text"], "Generated avatar with transparent background.")
                self.assertEqual(len(payload["images"]), 1)
                img = payload["images"][0]
                self.assertEqual(img["mime_type"], "image/png")
                self.assertEqual(img["extension"], ".png")
                self.assertEqual(img["size_bytes"], len(self.PNG_BYTES))
                self.assertEqual(img["sha256"], hashlib.sha256(self.PNG_BYTES).hexdigest())

                method, path, body = api_json.call_args.args[:3]
                self.assertEqual(method, "POST")
                self.assertEqual(path, "/models/gemini-nano-banana-3:generateContent")
                self.assertEqual(body["generationConfig"]["responseModalities"], ["TEXT", "IMAGE"])
                self.assertEqual(body["generationConfig"]["imageConfig"], {"aspectRatio": "1:1", "imageSize": "2K"})
                self.assertEqual(body["systemInstruction"], {"parts": [{"text": "Keep edges crisp."}]})
                self.assertEqual(body["contents"][0]["parts"][0]["inlineData"]["mimeType"], "image/jpeg")

                # Download in two chunks and reassemble.
                media_id = img["media_id"]
                chunk1 = json.loads(
                    veo_mcp._handle_call("download_image", {"media_id": media_id, "offset_bytes": 0, "max_bytes": 64})["content"][0]["text"]
                )
                self.assertFalse(chunk1["eof"])
                self.assertEqual(chunk1["returned_bytes"], 64)
                chunk2 = json.loads(
                    veo_mcp._handle_call("download_image", {"media_id": media_id, "offset_bytes": 64, "max_bytes": 256})["content"][0]["text"]
                )
                self.assertTrue(chunk2["eof"])
                reassembled = base64.b64decode(chunk1["data_b64"]) + base64.b64decode(chunk2["data_b64"])
                self.assertEqual(reassembled, self.PNG_BYTES)

    def test_generate_and_download_image_validation(self):
        with mock.patch.object(veo_mcp, "_api_key", return_value="test-key"):
            bad_model = veo_mcp._handle_call("generate_image", {"prompt": "hi", "model": "../evil"})
            self.assertTrue(bad_model.get("isError"))

            empty_prompt = veo_mcp._handle_call("generate_image", {"prompt": "   "})
            self.assertTrue(empty_prompt.get("isError"))

            bad_ref = veo_mcp._handle_call("generate_image", {"prompt": "edit", "reference_images": [{"data_b64": "not-base64!!!"}]})
            self.assertTrue(bad_ref.get("isError"))

            bad_id = veo_mcp._handle_call("download_image", {"media_id": "../escape"})
            self.assertTrue(bad_id.get("isError"))


if __name__ == "__main__":
    unittest.main()
