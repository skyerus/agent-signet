#!/usr/bin/env python3
"""
Zero-dependency Google Veo & Nano Banana (Gemini Media API) stdio MCP server hosted inside Agent Signet.

Receives `GEMINI_API_KEY` (or `api_key`) strictly from Agent Signet's encrypted Vault via
process env — agent sandboxes never see the API key.

Tools:
  - list_models    [read-only]  List available Veo video & Nano Banana image models.
  - generate_video [judged]     Start a Veo text-to-video or frames-to-video generation job.
  - poll_video     [read-only]  Poll a long-running operation and return status + video URIs.
  - download_video [read-only]  Download a completed video inside the Hub and read base64 chunks.
  - generate_image [judged]     Generate or edit images with Nano Banana 3 (gemini-nano-banana-3).
  - download_image [read-only]  Read cached generated image bytes from the Hub in base64 chunks.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

BASE = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_MODEL = "veo-3.1-fast-generate-preview"
DEFAULT_IMAGE_MODEL = "gemini-nano-banana-3"
CACHE_DIR = Path(tempfile.gettempdir()) / "agent-signet-veo-cache"
_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_MIME_EXTENSIONS = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/webp": ".webp",
    "image/svg+xml": ".svg",
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "list_models",
        "description": "List available Google Veo video and Nano Banana image generation models (or all Gemini models when include_all=true) on the connected Gemini API account.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_all": {"type": "boolean", "description": "If true, return all model IDs instead of filtering to video/image generation models."},
            },
        },
    },
    {
        "name": "generate_video",
        "description": (
            "Generate a video with Google Veo 3.1 (text-to-video or first/last frame interpolation). "
            "Incurs paid API usage; returns a long-running operation_name for poll_video."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string", "description": "Visual and audio prompt describing the shot."},
                "model": {
                    "type": "string",
                    "description": f"Veo model ID (default: {DEFAULT_MODEL}; also veo-3.1-generate-preview, veo-3.1-fast-generate-001, veo-3.1-generate-001).",
                },
                "aspect_ratio": {"type": "string", "description": "Aspect ratio: 16:9 (default) or 9:16."},
                "resolution": {"type": "string", "description": "Resolution: 720p (default) or 1080p."},
                "duration_seconds": {"type": "integer", "description": "Clip length in seconds (4, 6, or 8; use 8 when supplying end_image_b64)."},
                "negative_prompt": {"type": "string", "description": "Optional elements to avoid."},
                "start_image_b64": {"type": "string", "description": "Optional base64-encoded starting keyframe image."},
                "start_image_mime": {"type": "string", "description": "MIME type for start_image_b64 (default image/png)."},
                "end_image_b64": {"type": "string", "description": "Optional base64-encoded ending keyframe image (requires start_image_b64)."},
                "end_image_mime": {"type": "string", "description": "MIME type for end_image_b64 (default image/png)."},
                "sample_count": {"type": "integer", "description": "Number of samples (1-2, default 1)."},
            },
            "required": ["prompt"],
        },
    },
    {
        "name": "poll_video",
        "description": "Check status of a Veo generate_video operation_name and return completed video URIs when done.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "operation_name": {"type": "string", "description": "Operation resource name returned by generate_video."},
            },
            "required": ["operation_name"],
        },
    },
    {
        "name": "download_video",
        "description": (
            "Download a completed Veo video URI strictly inside the Hub (authenticated with Vault API key), "
            "cache it by media_id, and optionally return a base64 byte slice via offset_bytes + max_bytes."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "video_uri": {"type": "string", "description": "Video URI from poll_video (required on first download unless media_id is cached)."},
                "media_id": {"type": "string", "description": "Cached media_id returned by a previous download_video call."},
                "offset_bytes": {"type": "integer", "description": "Byte offset for reading base64 chunks (default 0)."},
                "max_bytes": {"type": "integer", "description": "Max raw bytes to return base64-encoded in this call (0 = metadata only, max 262144)."},
            },
        },
    },
    {
        "name": "generate_image",
        "description": (
            "Generate or edit images with Google Nano Banana 3 (default: gemini-nano-banana-3) via the Gemini Developer API. "
            "Supports native RGBA alpha transparency, aspect_ratio, image_size (1K/2K/4K), and reference_images for editing. "
            "Incurs paid API usage; caches generated images inside the Hub and returns media_id handles for download_image."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string", "description": "Visual prompt describing the image to generate or edit."},
                "model": {
                    "type": "string",
                    "description": f"Gemini image model ID (default: {DEFAULT_IMAGE_MODEL}; also gemini-nano-banana-2.1, gemini-3-pro-image, gemini-3.1-flash-image, gemini-2.5-flash-image).",
                },
                "aspect_ratio": {
                    "type": "string",
                    "description": "Optional aspect ratio (e.g. 1:1, 16:9, 9:16, 4:3, 3:4, 3:2, 2:3, 21:9).",
                },
                "image_size": {
                    "type": "string",
                    "description": "Optional resolution tier (e.g. 1K, 2K, 4K).",
                },
                "reference_images": {
                    "type": "array",
                    "description": "Optional base64-encoded input images for editing or style/subject reference.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "data_b64": {"type": "string", "description": "Standard base64-encoded image bytes."},
                            "mime_type": {"type": "string", "description": "MIME type (default image/png)."},
                        },
                        "required": ["data_b64"],
                    },
                },
                "system_instruction": {"type": "string", "description": "Optional system instruction guiding style or brand constraints."},
                "response_modalities": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Response modalities (default: ['TEXT', 'IMAGE']).",
                },
            },
            "required": ["prompt"],
        },
    },
    {
        "name": "download_image",
        "description": (
            "Read a generated image cached inside the Hub by media_id (from generate_image) in base64 chunks "
            "(offset_bytes + max_bytes up to 262144 bytes per call)."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "media_id": {"type": "string", "description": "Cached media_id returned by generate_image."},
                "offset_bytes": {"type": "integer", "description": "Byte offset for reading base64 chunks (default 0)."},
                "max_bytes": {"type": "integer", "description": "Max raw bytes to return base64-encoded in this call (default 262144, 0 = metadata only, max 262144)."},
            },
            "required": ["media_id"],
        },
    },
]


def _api_key() -> str:
    for var in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "api_key", "token"):
        val = os.environ.get(var, "").strip()
        if val:
            return val
    raise RuntimeError("Missing GEMINI_API_KEY / api_key in Hub Vault environment.")


def _scrub_key(text: str, key: str) -> str:
    if key and key in text:
        text = text.replace(key, "[REDACTED]")
    return re.sub(r"([?&]key=)[^&\s\"']+", r"\1[REDACTED]", text)


def _api_json(method: str, path: str, body: dict[str, Any] | None = None, timeout: int = 60) -> Any:
    key = _api_key()
    url = path if path.startswith("https://") else BASE + (path if path.startswith("/") else "/" + path)
    headers = {"Accept": "application/json", "x-goog-api-key": key}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw.strip() else {"status": resp.status}


class _KeyPreservingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Preserve x-goog-api-key strictly on trusted Google API redirect hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            host = (urllib.parse.urlparse(newurl).hostname or "").lower()
            if host.endswith(".googleapis.com") or host == "generativelanguage.googleapis.com":
                key = req.get_header("X-goog-api-key")
                if key:
                    new_req.add_header("x-goog-api-key", key)
            else:
                new_req.remove_header("X-goog-api-key")
        return new_req


def _download_bytes(video_uri: str) -> tuple[bytes, str]:
    parsed = urllib.parse.urlparse(video_uri)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not (host.endswith(".googleapis.com") or host == "generativelanguage.googleapis.com"):
        raise ValueError("video_uri must be an https://*.googleapis.com URL returned by poll_video.")
    key = _api_key()
    opener = urllib.request.build_opener(_KeyPreservingRedirectHandler())
    req = urllib.request.Request(video_uri, headers={"x-goog-api-key": key}, method="GET")
    with opener.open(req, timeout=120) as resp:
        mime = resp.headers.get_content_type() or "video/mp4"
        return resp.read(), mime


def _handle_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    key = ""
    try:
        key = _api_key()
        if name == "list_models":
            include_all = bool(args.get("include_all"))
            models = []
            page_token = ""
            for _ in range(10):
                q = f"/models?pageSize=200" + (f"&pageToken={urllib.parse.quote(page_token)}" if page_token else "")
                res = _api_json("GET", q)
                for m in res.get("models") or []:
                    mid = str(m.get("name") or "")
                    methods = m.get("supportedGenerationMethods") or []
                    if (
                        include_all
                        or "veo" in mid.lower()
                        or "video" in mid.lower()
                        or "image" in mid.lower()
                        or "banana" in mid.lower()
                        or "imagen" in mid.lower()
                        or "predictLongRunning" in methods
                        or "predict" in methods
                    ):
                        models.append({
                            "id": mid.removeprefix("models/"),
                            "display_name": m.get("displayName"),
                            "methods": methods,
                        })
                page_token = str(res.get("nextPageToken") or "")
                if not page_token:
                    break
            data: Any = {"count": len(models), "models": models}

        elif name == "generate_video":
            model = str(args.get("model") or DEFAULT_MODEL).strip().removeprefix("models/")
            if not _MODEL_ID_RE.fullmatch(model):
                raise ValueError("Invalid model ID.")
            prompt = str(args.get("prompt") or "").strip()
            if not prompt:
                raise ValueError("prompt is required.")
            instance: dict[str, Any] = {"prompt": prompt}
            start_b64 = str(args.get("start_image_b64") or "").strip()
            end_b64 = str(args.get("end_image_b64") or "").strip()
            if end_b64 and not start_b64:
                raise ValueError("end_image_b64 requires start_image_b64.")
            if start_b64:
                instance["image"] = {
                    "bytesBase64Encoded": start_b64,
                    "mimeType": str(args.get("start_image_mime") or "image/png"),
                }
            if end_b64:
                instance["lastFrame"] = {
                    "bytesBase64Encoded": end_b64,
                    "mimeType": str(args.get("end_image_mime") or "image/png"),
                }

            params: dict[str, Any] = {
                "aspectRatio": str(args.get("aspect_ratio") or "16:9"),
                "sampleCount": max(1, min(int(args.get("sample_count") or 1), 2)),
            }
            if args.get("resolution"):
                params["resolution"] = str(args["resolution"])
            if args.get("duration_seconds") is not None:
                params["durationSeconds"] = int(args["duration_seconds"])
            elif end_b64:
                params["durationSeconds"] = 8
            if args.get("negative_prompt"):
                params["negativePrompt"] = str(args["negative_prompt"])

            res = _api_json("POST", f"/models/{model}:predictLongRunning", {"instances": [instance], "parameters": params}, timeout=90)
            data = {
                "operation_name": res.get("name"),
                "model": model,
                "done": bool(res.get("done", False)),
                "parameters": params,
            }

        elif name == "poll_video":
            op = str(args.get("operation_name") or "").strip().lstrip("/")
            if not op:
                raise ValueError("operation_name is required.")
            res = _api_json("GET", f"/{op}")
            done = bool(res.get("done", False))
            videos = []
            gen_resp = (res.get("response") or {}).get("generateVideoResponse") or {}
            for sample in gen_resp.get("generatedSamples") or []:
                vid = sample.get("video") or {}
                uri = str(vid.get("uri") or "")
                if uri:
                    videos.append({"uri": _scrub_key(uri, key), "mime_type": vid.get("mimeType") or "video/mp4"})
            data = {
                "operation_name": op,
                "done": done,
                "error": res.get("error"),
                "rai_filtered_count": gen_resp.get("raiMediaFilteredCount", 0),
                "rai_filtered_reasons": gen_resp.get("raiMediaFilteredReasons") or [],
                "videos": videos,
            }

        elif name == "download_video":
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            media_id = str(args.get("media_id") or "").strip()
            video_uri = str(args.get("video_uri") or "").strip()
            mime = "video/mp4"
            if media_id:
                if not re.fullmatch(r"[a-f0-9]{16,64}", media_id):
                    raise ValueError("Invalid media_id.")
                cached = CACHE_DIR / f"{media_id}.mp4"
                if not cached.is_file():
                    raise FileNotFoundError(f"media_id not found in Hub cache: {media_id}")
                raw = cached.read_bytes()
            else:
                if not video_uri:
                    raise ValueError("Provide video_uri (or cached media_id).")
                raw, mime = _download_bytes(video_uri)
                media_id = hashlib.sha256(raw).hexdigest()[:24]
                (CACHE_DIR / f"{media_id}.mp4").write_bytes(raw)

            offset = max(0, int(args.get("offset_bytes") or 0))
            max_bytes = max(0, min(int(args.get("max_bytes") or 0), 262144))
            chunk = raw[offset : offset + max_bytes] if max_bytes > 0 else b""
            data = {
                "media_id": media_id,
                "mime_type": mime,
                "size_bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "offset_bytes": offset,
                "returned_bytes": len(chunk),
                "eof": (offset + len(chunk)) >= len(raw),
            }
            if max_bytes > 0:
                data["data_b64"] = base64.b64encode(chunk).decode("ascii")

        elif name == "generate_image":
            model = str(args.get("model") or DEFAULT_IMAGE_MODEL).strip().removeprefix("models/")
            if not _MODEL_ID_RE.fullmatch(model):
                raise ValueError("Invalid model ID.")
            prompt = str(args.get("prompt") or "").strip()
            if not prompt:
                raise ValueError("prompt is required.")

            parts: list[dict[str, Any]] = []
            raw_refs = args.get("reference_images")
            if raw_refs is not None:
                if not isinstance(raw_refs, list):
                    raise ValueError("reference_images must be a list.")
                if len(raw_refs) > 8:
                    raise ValueError("At most 8 reference_images are supported per call.")
                for idx, ref in enumerate(raw_refs):
                    if not isinstance(ref, dict):
                        raise ValueError(f"reference_images[{idx}] must be an object.")
                    ref_b64 = str(ref.get("data_b64") or "").strip()
                    if not ref_b64:
                        raise ValueError(f"reference_images[{idx}].data_b64 is required.")
                    try:
                        base64.b64decode(ref_b64, validate=True)
                    except (ValueError, binascii.Error) as exc:
                        raise ValueError(f"reference_images[{idx}].data_b64 is not valid base64.") from exc
                    parts.append({
                        "inlineData": {
                            "mimeType": str(ref.get("mime_type") or "image/png").strip() or "image/png",
                            "data": ref_b64,
                        }
                    })
            parts.append({"text": prompt})

            raw_modalities = args.get("response_modalities")
            if raw_modalities is None:
                modalities = ["TEXT", "IMAGE"]
            elif isinstance(raw_modalities, list) and raw_modalities and all(isinstance(m, str) and m.strip() for m in raw_modalities):
                modalities = [m.strip().upper() for m in raw_modalities]
            else:
                raise ValueError("response_modalities must be a non-empty list of strings.")

            gen_cfg: dict[str, Any] = {"responseModalities": modalities}
            image_cfg: dict[str, Any] = {}
            if args.get("aspect_ratio"):
                image_cfg["aspectRatio"] = str(args["aspect_ratio"]).strip()
            if args.get("image_size"):
                image_cfg["imageSize"] = str(args["image_size"]).strip()
            if image_cfg:
                gen_cfg["imageConfig"] = image_cfg

            body: dict[str, Any] = {
                "contents": [{"role": "user", "parts": parts}],
                "generationConfig": gen_cfg,
            }
            sys_inst = str(args.get("system_instruction") or "").strip()
            if sys_inst:
                body["systemInstruction"] = {"parts": [{"text": sys_inst}]}

            res = _api_json("POST", f"/models/{model}:generateContent", body, timeout=180)
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            text_parts: list[str] = []
            images: list[dict[str, Any]] = []
            candidates = res.get("candidates") or []
            finish_reason = candidates[0].get("finishReason") if candidates and isinstance(candidates[0], dict) else None

            for cand in candidates:
                if not isinstance(cand, dict):
                    continue
                content = cand.get("content") or {}
                for part in content.get("parts") or []:
                    if not isinstance(part, dict):
                        continue
                    if isinstance(part.get("text"), str) and part["text"]:
                        text_parts.append(part["text"])
                    inline = part.get("inlineData") or part.get("inline_data")
                    if isinstance(inline, dict) and isinstance(inline.get("data"), str) and inline["data"]:
                        raw = base64.b64decode(inline["data"])
                        mime = str(inline.get("mimeType") or inline.get("mime_type") or "image/png").strip().lower()
                        ext = _MIME_EXTENSIONS.get(mime, ".png")
                        digest = hashlib.sha256(raw).hexdigest()
                        media_id = digest[:24]
                        img_path = CACHE_DIR / f"{media_id}.img"
                        meta_path = CACHE_DIR / f"{media_id}.img.json"
                        fd = os.open(img_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                        with os.fdopen(fd, "wb") as fh:
                            fh.write(raw)
                        mfd = os.open(meta_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                        with os.fdopen(mfd, "w", encoding="utf-8") as mh:
                            json.dump({"mime_type": mime, "extension": ext, "sha256": digest, "size_bytes": len(raw)}, mh)
                        images.append({
                            "media_id": media_id,
                            "mime_type": mime,
                            "extension": ext,
                            "size_bytes": len(raw),
                            "sha256": digest,
                        })

            data = {
                "model": model,
                "finish_reason": finish_reason,
                "text": "\n".join(text_parts),
                "images": images,
                "usage_metadata": res.get("usageMetadata"),
            }

        elif name == "download_image":
            media_id = str(args.get("media_id") or "").strip()
            if not re.fullmatch(r"[a-f0-9]{16,64}", media_id):
                raise ValueError("Invalid media_id.")
            img_path = CACHE_DIR / f"{media_id}.img"
            meta_path = CACHE_DIR / f"{media_id}.img.json"
            if not img_path.is_file():
                raise FileNotFoundError(f"media_id not found in Hub cache: {media_id}")
            raw = img_path.read_bytes()
            mime = "image/png"
            ext = ".png"
            if meta_path.is_file():
                try:
                    meta = json.loads(meta_path.read_text("utf-8"))
                    mime = str(meta.get("mime_type") or mime)
                    ext = str(meta.get("extension") or ext)
                except (OSError, ValueError):
                    pass
            offset = max(0, int(args.get("offset_bytes") or 0))
            raw_max = args.get("max_bytes")
            max_bytes = 262144 if raw_max is None else max(0, min(int(raw_max), 262144))
            chunk = raw[offset : offset + max_bytes] if max_bytes > 0 else b""
            data = {
                "media_id": media_id,
                "mime_type": mime,
                "extension": ext,
                "size_bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "offset_bytes": offset,
                "returned_bytes": len(chunk),
                "eof": (offset + len(chunk)) >= len(raw),
            }
            if max_bytes > 0:
                data["data_b64"] = base64.b64encode(chunk).decode("ascii")
        else:
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown Veo tool: {name}"}]}

        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=True)}]}
    except urllib.error.HTTPError as exc:
        detail = _scrub_key(exc.read().decode("utf-8", errors="replace")[:500], key)
        return {"isError": True, "content": [{"type": "text", "text": f"Google Veo HTTP {exc.code}: {detail}"}]}
    except Exception as exc:
        return {"isError": True, "content": [{"type": "text", "text": f"Google Veo error: {_scrub_key(str(exc), key)}"}]}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        rid, method, params = req.get("id"), req.get("method"), req.get("params") or {}
        if "id" not in req or rid is None or str(method or "").startswith("notifications/"):
            continue
        if method == "initialize":
            res: Any = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "signet-google-veo", "version": "0.1.0"}}
        elif method == "tools/list":
            res = {"tools": TOOLS}
        elif method == "tools/call":
            res = _handle_call(str(params.get("name") or ""), params.get("arguments") or {})
        else:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}) + "\n")
            sys.stdout.flush()
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
