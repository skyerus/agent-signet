#!/usr/bin/env python3
"""
Zero-dependency Google Veo (Gemini Developer API) stdio MCP server hosted inside Agent Signet.

Receives `GEMINI_API_KEY` (or `api_key`) strictly from Agent Signet's encrypted Vault via
process env — agent sandboxes never see the API key.

Tools:
  - list_models    [read-only]  List available Veo video models.
  - generate_video [judged]     Start a Veo text-to-video or frames-to-video generation job.
  - poll_video     [read-only]  Poll a long-running operation and return status + video URIs.
  - download_video [read-only]  Download a completed video inside the Hub and read base64 chunks.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from agent_signet.http_pool import HTTPConnectionPool
from agent_signet.servers._stdio_common import (
    NoRedirectHandler,
    ensure_secure_dir,
    prune_cache_dir,
    scrub_secrets,
    secure_cache_dir,
    serve_mcp_stdio,
    validate_https_url,
    validate_id,
)

_HTTP_POOL = HTTPConnectionPool(max_per_host=4, idle_ttl_seconds=60.0)

BASE = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_MODEL = "veo-3.1-fast-generate-preview"
CACHE_DIR = secure_cache_dir("agent-signet-veo-cache", create=False)
_CACHE_MAX_FILES = 32
_CACHE_MAX_BYTES = 1024 * 1024 * 1024

TOOLS: list[dict[str, Any]] = [
    {
        "name": "list_models",
        "description": "List available Google Veo video generation models (or all Gemini models when include_all=true) on the connected Gemini API account.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_all": {"type": "boolean", "description": "If true, return all model IDs instead of filtering to video/Veo models."},
            },
        },
    },
    {
        "name": "generate_video",
        "description": (
            "Generate a video with Google Veo 3.1 (text-to-video or first/last frame interpolation). "
            "Incurs paid API usage; returns a long-running operation_name for poll_video."
        ),
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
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
]


def _api_key() -> str:
    for var in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "api_key", "token"):
        val = os.environ.get(var, "").strip()
        if val:
            return val
    raise RuntimeError("Missing GEMINI_API_KEY / api_key in Hub Vault environment.")


def _scrub_key(text: str, key: str) -> str:
    return scrub_secrets(text, extra_secrets=[key] if key else ())


def _api_json(method: str, path: str, body: dict[str, Any] | None = None, timeout: int = 60) -> Any:
    key = _api_key()
    raw_path = str(path or "").strip()
    if "://" in raw_path or raw_path.startswith("//"):
        url = validate_https_url(raw_path, "url", allow_hosts=(".googleapis.com",))
    else:
        url = validate_https_url(
            BASE + (raw_path if raw_path.startswith("/") else "/" + raw_path),
            "url",
            allow_hosts=(".googleapis.com",),
        )
    headers = {"Accept": "application/json", "x-goog-api-key": key}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    resp = _HTTP_POOL.request(
        url,
        method=method,
        headers=headers,
        body=data,
        timeout=timeout,
        max_redirects=0,
    )
    if 300 <= resp.status < 400:
        raise RuntimeError(f"Google Veo HTTP {resp.status} redirect blocked to prevent API-key leakage.")
    raw = resp.body.decode("utf-8")
    return json.loads(raw) if raw.strip() else {"status": resp.status}


def _download_bytes(video_uri: str) -> tuple[bytes, str]:
    clean_uri = validate_https_url(video_uri, "video_uri", allow_hosts=(".googleapis.com",))
    key = _api_key()
    opener = urllib.request.build_opener(NoRedirectHandler())
    req = urllib.request.Request(clean_uri, headers={"x-goog-api-key": key}, method="GET")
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
                    if include_all or "veo" in mid.lower() or "video" in mid.lower() or "predictLongRunning" in methods or "predict" in methods:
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
            model = validate_id(
                str(args.get("model") or DEFAULT_MODEL).strip().removeprefix("models/"),
                "model",
            )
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
            raw_op = str(args.get("operation_name") or "").strip()
            if not raw_op:
                raise ValueError("operation_name is required.")
            op = validate_id(raw_op.lstrip("/"), "operation_name", allow_slash=True)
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
            cache_dir = ensure_secure_dir(CACHE_DIR)
            media_id = str(args.get("media_id") or "").strip()
            video_uri = str(args.get("video_uri") or "").strip()
            mime = "video/mp4"
            if media_id:
                if not re.fullmatch(r"[a-f0-9]{16,64}", media_id):
                    raise ValueError("Invalid media_id.")
                media_id = validate_id(media_id, "media_id")
                cached = cache_dir / f"{media_id}.mp4"
                if not cached.is_file():
                    raise FileNotFoundError(f"media_id not found in Hub cache: {media_id}")
                raw = cached.read_bytes()
            else:
                if not video_uri:
                    raise ValueError("Provide video_uri (or cached media_id).")
                raw, mime = _download_bytes(video_uri)
                media_id = hashlib.sha256(raw).hexdigest()[:24]
                out_file = cache_dir / f"{media_id}.mp4"
                out_file.write_bytes(raw)
                try:
                    os.chmod(out_file, 0o600)
                except OSError:
                    pass
                prune_cache_dir(
                    cache_dir,
                    max_files=_CACHE_MAX_FILES,
                    max_bytes=_CACHE_MAX_BYTES,
                    keep_names={out_file.name},
                )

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
        else:
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown Veo tool: {name}"}]}

        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=True)}]}
    except urllib.error.HTTPError as exc:
        detail = _scrub_key(exc.read().decode("utf-8", errors="replace")[:500], key)
        return {"isError": True, "content": [{"type": "text", "text": f"Google Veo HTTP {exc.code}: {detail}"}]}
    except Exception as exc:
        return {"isError": True, "content": [{"type": "text", "text": f"Google Veo error: {_scrub_key(str(exc), key)}"}]}


def main() -> int:
    return serve_mcp_stdio(
        server_name="signet-google-veo",
        server_version="0.1.0",
        tools=TOOLS,
        call_handler=_handle_call,
    )


if __name__ == "__main__":
    raise SystemExit(main())
