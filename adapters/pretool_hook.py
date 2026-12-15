#!/usr/bin/env python3
"""
Agent Signet — Unified zero-dependency PreToolUse hook for Antigravity, Claude Code, and Codex CLI.

Routes each tool call cleanly:
  1. Signet Hub MCP calls (matching SIGNET_SERVER, e.g. `agent-signet`) -> $SIGNET_URL/v1/evaluate
     (remote/local Hub: binary account RBAC + Vault + Alignment Judge + 30s lease).
  2. All other local tools (when SIGNET_GUARD_URL is configured, e.g. http://127.0.0.1:8788) ->
     $SIGNET_GUARD_URL/v1/guard/evaluate (Codex-style local guardian: Stage A zero-LLM fast path +
     Stage B local Alignment Judge + prior-denial 'yes' retry loop).

Security properties:
  - Extracts ONLY human-authored user messages from transcript_path (preferring transcript_full.jsonl
    for Antigravity `type == "USER_INPUT"` & `source == "USER_EXPLICIT"` records; stripping all
    TOOL_RESULT / assistant / untrusted outputs).
  - Returns `"decision": "auto_approve"` for Antigravity when approved so MCP, web, and unsandboxed
    commands don't trigger unnecessary confirmation popups while still respecting settings.json deny/ask rules.
  - Guarded against infinite recursion when SIGNET_JUDGE_ACTIVE=1.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


READONLY_CHROME_ACTIONS = frozenset(
    {
        "list_pages",
        "select_page",
        "take_snapshot",
        "take_screenshot",
        "wait_for",
        "hover",
        "scroll",
        "list_console_messages",
        "get_console_message",
        "list_network_requests",
        "resize_page",
        "emulate",
        "lighthouse_audit",
        "performance_start_trace",
        "performance_stop_trace",
        "performance_analyze_insight",
        "screencast_start",
        "screencast_stop",
        "set_logpoints",
        "take_heapsnapshot",
        "get_css_styles",
    }
)


READONLY_CUA_ACTIONS = frozenset(
    {
        "cua_observe",
        "list_apps",
        "list_windows",
        "get_window_state",
        "get_accessibility_tree",
        "verify_state",
        "parse_visual_regions",
        "get_desktop_state",
        "get_screen_size",
        "get_cursor_position",
        "zoom",
        "get_browser_state",
        "page",
        "get_guide",
        "get_config",
        "health_report",
        "check_for_update",
        "get_recording_state",
        "get_agent_cursor_state",
        "get_session",
        "list_sessions",
        "start_session",
        "end_session",
        "debug_window_info",
        "move_cursor",
        "scroll",
        "bring_to_front",
        "focus_window",
        "focus",
        "browser_motion_policy",
        "set_agent_cursor_enabled",
        "set_agent_cursor_motion",
        "set_agent_cursor_theme",
        "set_agent_cursor_badge",
        "browser_list_tabs",
        "browser_tabs",
        "browser_screenshot",
        "browser_snapshot",
        "browser_state",
        "browser_get_state",
        "browser_wait",
        "browser_scroll",
        "browser_hover",
        "browser_extract",
        "browser_query_dom",
        "browser_get_text",
    }
)


def _is_chrome_devtools_tool(tool_name: str) -> bool:
    low = (tool_name or "").strip().lower()
    return low.startswith(
        (
            "mcp_chrome_devtools_",
            "mcp__chrome_devtools__",
            "mcp_chrome-devtools_",
            "mcp__chrome-devtools__",
        )
    )


def _normalize_page_id(raw: Any) -> str:
    if raw is None or isinstance(raw, bool):
        return "default"
    if isinstance(raw, int):
        return str(raw)
    if isinstance(raw, float) and raw.is_integer():
        return str(int(raw))
    s = str(raw).strip()
    if not s:
        return "default"
    if re.fullmatch(r"\d+\.0+", s):
        return s.split(".", 1)[0]
    return s


def _coerce_tool_result_text(val: Any) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, list):
        parts: list[str] = []
        for item in val:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                txt = item.get("text") or item.get("content")
                if isinstance(txt, str) and txt:
                    parts.append(txt)
        return "\n".join(parts)
    if isinstance(val, dict):
        for k in ("output", "text", "content", "result"):
            if k in val:
                txt = _coerce_tool_result_text(val[k])
                if txt:
                    return txt
    return ""


def _expand_transcript_snapshot_text(text: str) -> str:
    if not text:
        return ""
    if "uid=" in text and len(text) > 2000:
        return text[:200000]
    for pat in (r"file://(/[^\s\"'<>]+\.txt)", r"Saved snapshot to\s+([^\s\"'<>]+)"):
        m = re.search(pat, text)
        if not m:
            continue
        p = Path(m.group(1)).expanduser()
        try:
            if p.is_file() and p.stat().st_size <= 2 * 1024 * 1024:
                loaded = p.read_text("utf-8", errors="replace")
                if "uid=" in loaded:
                    return loaded[:200000]
        except OSError:
            pass
    return text[:200000]


def extract_chrome_devtools_context_from_transcript(
    transcript_path: str,
    *,
    target_page_id: str = "default",
    max_lines: int = 80,
    tail_bytes: int = 512 * 1024,
) -> dict[str, Any]:
    """
    Extract the latest trusted chrome_devtools pages list and a11y snapshot directly from
    harness tool-result records (never assistant/user prose) as a resilient backup for PostToolUse.
    """
    if not transcript_path:
        return {}
    path = Path(transcript_path).expanduser()
    if path.name == "transcript.jsonl":
        sibling = path.with_name("transcript_full.jsonl")
        if sibling.is_file():
            path = sibling
    try:
        size = path.stat().st_size
    except OSError:
        return {}
    if not path.is_file() or size <= 0:
        return {}
    try:
        if size <= tail_bytes:
            lines = path.read_text("utf-8", errors="replace").splitlines()[-max_lines:]
        else:
            with path.open("rb") as fh:
                fh.seek(max(0, size - tail_bytes))
                chunk = fh.read()
            nl = chunk.find(b"\n")
            if nl != -1:
                chunk = chunk[nl + 1 :]
            lines = chunk.decode("utf-8", errors="replace").splitlines()[-max_lines:]
    except OSError:
        return {}

    pages_text = ""
    snapshot_text = ""
    page_line_re = re.compile(r"^\s*\d+:\s+(?:https?://|about:|chrome://|file://)", re.IGNORECASE | re.MULTILINE)

    for line in reversed(lines):
        if pages_text and snapshot_text:
            break
        s = line.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
        except Exception:
            continue
        if not isinstance(rec, dict):
            continue
        rec_type = str(rec.get("type") or "").upper()
        role = str(rec.get("role") or "").lower()
        payload_obj = rec.get("payload") if isinstance(rec.get("payload"), dict) else None
        payload_type = str(payload_obj.get("type") or "").lower() if payload_obj else ""
        # Strictly inspect tool-result records only (never USER_INPUT or assistant prose)
        if rec_type in ("GENERIC", "TOOL_RESULT", "MCP_TOOL_RESULT"):
            raw_txt = _coerce_tool_result_text(rec.get("content"))
        elif payload_type in ("function_call_output", "custom_tool_call_output"):
            raw_txt = _coerce_tool_result_text(payload_obj.get("output") if payload_obj else "")
        elif role == "tool":
            raw_txt = _coerce_tool_result_text(rec.get("content"))
        else:
            continue
        if not raw_txt:
            continue
        if not pages_text and ("## Pages" in raw_txt or page_line_re.search(raw_txt)):
            pages_text = raw_txt[:20000]
        if not snapshot_text and ("uid=" in raw_txt or "Saved snapshot to" in raw_txt or ".txt" in raw_txt):
            expanded = _expand_transcript_snapshot_text(raw_txt)
            if "uid=" in expanded:
                snapshot_text = expanded

    if not pages_text and not snapshot_text:
        return {}
    out: dict[str, Any] = {"page_id": _normalize_page_id(target_page_id)}
    if pages_text:
        out["pages_text"] = pages_text
    if snapshot_text:
        out["snapshot_text"] = snapshot_text
    return out


def extract_cua_context_from_transcript(
    transcript_path: str,
    *,
    target_page_id: str = "default",
    max_lines: int = 80,
    tail_bytes: int = 512 * 1024,
) -> dict[str, Any]:
    """
    Extract the latest trusted cua-driver observation JSON or markdown tree directly from
    harness tool-result records (never assistant/user prose) as a resilient backup for PostToolUse.
    """
    if not transcript_path:
        return {}
    path = Path(transcript_path).expanduser()
    if path.name == "transcript.jsonl":
        sibling = path.with_name("transcript_full.jsonl")
        if sibling.is_file():
            path = sibling
    try:
        size = path.stat().st_size
    except OSError:
        return {}
    if not path.is_file() or size <= 0:
        return {}
    try:
        if size <= tail_bytes:
            lines = path.read_text("utf-8", errors="replace").splitlines()[-max_lines:]
        else:
            with path.open("rb") as fh:
                fh.seek(max(0, size - tail_bytes))
                chunk = fh.read()
            nl = chunk.find(b"\n")
            if nl != -1:
                chunk = chunk[nl + 1 :]
            lines = chunk.decode("utf-8", errors="replace").splitlines()[-max_lines:]
    except OSError:
        return {}

    cua_markers = ("\"snapshot_id\"", "\"tree_markdown\"", "\"action_refs\"", "\"browser_state\"", "\"element_token\"")
    for line in reversed(lines):
        s = line.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
        except Exception:
            continue
        if not isinstance(rec, dict):
            continue
        rec_type = str(rec.get("type") or "").upper()
        role = str(rec.get("role") or "").lower()
        payload_obj = rec.get("payload") if isinstance(rec.get("payload"), dict) else None
        payload_type = str(payload_obj.get("type") or "").lower() if payload_obj else ""
        if rec_type in ("GENERIC", "TOOL_RESULT", "MCP_TOOL_RESULT"):
            raw_txt = _coerce_tool_result_text(rec.get("content"))
        elif payload_type in ("function_call_output", "custom_tool_call_output"):
            raw_txt = _coerce_tool_result_text(payload_obj.get("output") if payload_obj else "")
        elif role == "tool":
            raw_txt = _coerce_tool_result_text(rec.get("content"))
        else:
            continue
        if not raw_txt:
            continue
        trimmed = raw_txt.lstrip()
        if trimmed.startswith("{") and any(m in trimmed for m in cua_markers):
            return {"page_id": target_page_id or "default", "cua_observation": trimmed[:250000]}
    return {}


def _is_readonly_chrome_tool(tool_name: str) -> bool:
    low = (tool_name or "").strip().lower()
    if low == "cua_observe":
        return True
    for prefix in (
        "mcp_chrome_devtools_",
        "mcp__chrome_devtools__",
        "mcp_chrome-devtools_",
        "mcp__chrome-devtools__",
    ):
        if low.startswith(prefix):
            return low[len(prefix) :] in READONLY_CHROME_ACTIONS
    for prefix in (
        "mcp_cua_driver_",
        "mcp__cua_driver__",
        "mcp_cua-driver_",
        "mcp__cua-driver__",
        "mcp_cua_",
        "mcp__cua__",
    ):
        if low.startswith(prefix):
            return low[len(prefix) :] in READONLY_CUA_ACTIONS
    for prefix in ("mcp_riptide_hermes_browser_", "mcp__riptide_hermes_browser__"):
        if low.startswith(prefix) and low[len(prefix) :] == "cua_observe":
            return True
    return False


def _is_codemode_search_tool(tool_name: str) -> bool:
    base = (tool_name or "").strip().split("__")[-1].split(":")[-1]
    return base in ("signet_search", "signet_feedback") or tool_name.endswith("_signet_search") or tool_name.endswith("_signet_feedback")


def _hook_cache_path() -> Path:
    custom = (os.environ.get("SIGNET_HOOK_CACHE_PATH") or "").strip()
    if custom:
        return Path(custom).expanduser()
    return Path.home() / ".agent-signet" / "cache" / "image_refs.json"


def _load_hook_cache() -> dict[str, Any]:
    path = _hook_cache_path()
    try:
        if path.is_file():
            data = json.loads(path.read_text("utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {"files": {}, "servers": {}}


def _save_hook_cache(cache: dict[str, Any]) -> None:
    path = _hook_cache_path()
    try:
        # Keep cache compact (at most 128 file stat entries and 16 server entries)
        files = cache.get("files") if isinstance(cache.get("files"), dict) else {}
        if len(files) > 128:
            keys = list(files.keys())[-128:]
            cache["files"] = {k: files[k] for k in keys}
        servers = cache.get("servers") if isinstance(cache.get("servers"), dict) else {}
        for url_key, info in list(servers.items()):
            if isinstance(info, dict):
                if isinstance(info.get("hashes"), list) and len(info["hashes"]) > 128:
                    info["hashes"] = info["hashes"][-128:]
                if isinstance(info.get("audio_hashes"), list) and len(info["audio_hashes"]) > 128:
                    info["audio_hashes"] = info["audio_hashes"][-128:]
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(cache, ensure_ascii=True).encode("utf-8"))
        finally:
            os.close(fd)
        tmp.replace(path)
    except Exception:
        pass


def _hash_media_item(item: dict[str, Any], cache: dict[str, Any], max_bytes: int = 4 * 1024 * 1024) -> tuple[str, str, bytes | None, str | None] | None:
    """Return (sha256, mime_type, raw_bytes_if_loaded, inline_b64_if_inline) without redundant disk reads."""
    mime = str(item.get("mime_type") or item.get("mimeType") or "").strip().lower()
    if not mime.startswith("image/"):
        return None
    if isinstance(item.get("data"), str) and item["data"].strip():
        b64 = item["data"].strip()
        try:
            raw = base64.b64decode(b64, validate=False)
        except Exception:
            raw = b64.encode("ascii", errors="ignore")
        return hashlib.sha256(raw).hexdigest(), mime, None, b64
    uri = str(item.get("uri") or item.get("path") or "").strip()
    if uri.startswith("file://"):
        uri = uri[7:]
    if not uri:
        return None
    p = Path(uri).expanduser()
    try:
        st = p.stat()
    except OSError:
        return None
    if not p.is_file() or st.st_size <= 0 or st.st_size > max_bytes:
        return None
    fcache = cache.setdefault("files", {})
    key = str(p)
    entry = fcache.get(key)
    if (
        isinstance(entry, dict)
        and entry.get("mtime_ns") == st.st_mtime_ns
        and entry.get("size") == st.st_size
        and isinstance(entry.get("sha256"), str)
    ):
        return entry["sha256"], mime, None, None
    try:
        raw = p.read_bytes()
    except OSError:
        return None
    if not raw or len(raw) > max_bytes:
        return None
    digest = hashlib.sha256(raw).hexdigest()
    fcache[key] = {"mtime_ns": st.st_mtime_ns, "size": st.st_size, "sha256": digest}
    return digest, mime, raw, None


def _prepare_image_payload(
    media_items: list[dict[str, Any]],
    target_url: str,
    cache: dict[str, Any],
    *,
    force_hashes: set[str] | None = None,
) -> tuple[list[dict[str, str]], list[str], bool]:
    """
    Split user media into `(inline_user_images, user_image_refs, cache_dirty)`.
    Images already known to be cached on `target_url` are sent only as 64-byte SHA-256 refs.
    """
    if not media_items:
        return [], [], False
    srv_info = (cache.get("servers") or {}).get(target_url)
    known = set(srv_info.get("hashes") or []) if isinstance(srv_info, dict) else set()
    if force_hashes:
        known -= force_hashes

    inline: list[dict[str, str]] = []
    refs: list[str] = []
    dirty = False

    for item in media_items:
        info = _hash_media_item(item, cache)
        if not info:
            continue
        digest, mime, raw, b64 = info
        if raw is not None:
            dirty = True
        if digest in known:
            refs.append(digest)
            continue
        if b64 is None:
            if raw is None:
                loaded = _load_media_item(item)
                if not loaded:
                    continue
                b64 = loaded["data"]
            else:
                b64 = base64.b64encode(raw).decode("ascii")
        inline.append({"mime_type": mime, "data": b64})
        refs.append(digest)
    return inline, refs, dirty


_AUDIO_MIME_ALIASES: dict[str, str] = {
    "audio/x-wav": "audio/wav",
    "audio/wave": "audio/wav",
    "audio/vnd.wave": "audio/wav",
    "audio/mp3": "audio/mpeg",
    "audio/x-mpeg": "audio/mpeg",
    "audio/m4a": "audio/mp4",
    "audio/x-m4a": "audio/mp4",
    "audio/x-aac": "audio/aac",
    "audio/x-flac": "audio/flac",
    "audio/x-aiff": "audio/aiff",
}
_AUDIO_EXT_BY_MIME: dict[str, str] = {
    "audio/wav": ".wav",
    "audio/mpeg": ".mp3",
    "audio/mp4": ".m4a",
    "audio/aac": ".aac",
    "audio/ogg": ".ogg",
    "audio/opus": ".opus",
    "audio/webm": ".webm",
    "audio/flac": ".flac",
    "audio/aiff": ".aiff",
}
_AUDIO_EXT_TO_MIME: dict[str, str] = {
    ".wav": "audio/wav",
    ".mp3": "audio/mpeg",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
    ".ogg": "audio/ogg",
    ".opus": "audio/opus",
    ".webm": "audio/webm",
    ".flac": "audio/flac",
    ".aiff": "audio/aiff",
}
MAX_AUDIO_BYTES = 16 * 1024 * 1024
MAX_INLINE_AUDIO_BYTES = 4 * 1024 * 1024


def _normalize_audio_mime(raw_mime: Any) -> str:
    cleaned = str(raw_mime or "").split(";", 1)[0].strip().lower()
    if not cleaned.startswith("audio/"):
        return ""
    return _AUDIO_MIME_ALIASES.get(cleaned, cleaned)


def _is_audio_mime(raw_mime: Any) -> bool:
    return bool(_normalize_audio_mime(raw_mime))


def _compress_audio_bytes_if_needed(raw: bytes, mime: str, max_bytes: int = MAX_INLINE_AUDIO_BYTES) -> tuple[bytes, str]:
    norm_mime = _normalize_audio_mime(mime) or "audio/wav"
    if not raw or len(raw) <= max_bytes:
        return raw, norm_mime
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        return raw, norm_mime
    in_ext = _AUDIO_EXT_BY_MIME.get(norm_mime, ".wav")
    targets = (
        ("out.mp3", "audio/mpeg", ["-ac", "1", "-ar", "16000", "-b:a", "32k"]),
        ("out.ogg", "audio/ogg", ["-ac", "1", "-ar", "16000", "-c:a", "libopus", "-b:a", "24k"]),
        ("out.wav", "audio/wav", ["-ac", "1", "-ar", "16000", "-c:a", "pcm_s16le"]),
    )
    with tempfile.TemporaryDirectory(prefix="signet-hook-audio-") as td:
        in_path = Path(td) / f"in{in_ext}"
        in_path.write_bytes(raw)
        for out_name, out_mime, codec_args in targets:
            out_path = Path(td) / out_name
            cmd = [ffmpeg_bin, "-y", "-hide_banner", "-loglevel", "error", "-i", str(in_path), *codec_args, str(out_path)]
            try:
                proc = subprocess.run(cmd, capture_output=True, timeout=15)
            except Exception:
                continue
            if proc.returncode == 0 and out_path.is_file():
                out_bytes = out_path.read_bytes()
                if out_bytes and len(out_bytes) <= max_bytes:
                    return out_bytes, out_mime
    return raw, norm_mime


def _load_audio_item(item: dict[str, Any], max_bytes: int = MAX_AUDIO_BYTES) -> dict[str, str] | None:
    mime = _normalize_audio_mime(item.get("mime_type") or item.get("mimeType") or "")
    if not mime:
        return None
    if isinstance(item.get("data"), str) and item["data"].strip():
        b64 = item["data"].strip()
        try:
            raw = base64.b64decode(b64, validate=False)
        except Exception:
            return None
        if not raw or len(raw) > max_bytes:
            return None
        if len(raw) > MAX_INLINE_AUDIO_BYTES:
            raw, mime = _compress_audio_bytes_if_needed(raw, mime)
            if len(raw) > MAX_AUDIO_BYTES:
                return None
            return {"mime_type": mime, "data": base64.b64encode(raw).decode("ascii")}
        return {"mime_type": mime, "data": b64}
    uri = str(item.get("uri") or item.get("path") or "").strip()
    if uri.startswith("file://"):
        uri = uri[7:]
    if not uri:
        return None
    p = Path(uri).expanduser()
    if not p.is_file():
        return None
    try:
        st = p.stat()
    except OSError:
        return None
    if st.st_size <= 0 or st.st_size > max_bytes:
        return None
    try:
        raw = p.read_bytes()
    except OSError:
        return None
    if not raw or len(raw) > max_bytes:
        return None
    if len(raw) > MAX_INLINE_AUDIO_BYTES:
        raw, mime = _compress_audio_bytes_if_needed(raw, mime)
    return {"mime_type": mime, "data": base64.b64encode(raw).decode("ascii")}


def _hash_audio_item(
    item: dict[str, Any], cache: dict[str, Any], max_bytes: int = MAX_AUDIO_BYTES
) -> tuple[str, str, bytes | None, str | None] | None:
    """Return (sha256, mime_type, raw_bytes_if_loaded, inline_b64_if_inline) for trusted audio/* items."""
    mime = _normalize_audio_mime(item.get("mime_type") or item.get("mimeType") or "")
    if not mime:
        return None
    if isinstance(item.get("data"), str) and item["data"].strip():
        b64 = item["data"].strip()
        try:
            raw = base64.b64decode(b64, validate=False)
        except Exception:
            return None
        if not raw or len(raw) > max_bytes:
            return None
        if len(raw) > MAX_INLINE_AUDIO_BYTES:
            raw, mime = _compress_audio_bytes_if_needed(raw, mime)
            return hashlib.sha256(raw).hexdigest(), mime, raw, None
        return hashlib.sha256(raw).hexdigest(), mime, None, b64
    uri = str(item.get("uri") or item.get("path") or "").strip()
    if uri.startswith("file://"):
        uri = uri[7:]
    if not uri:
        return None
    p = Path(uri).expanduser()
    try:
        st = p.stat()
    except OSError:
        return None
    if not p.is_file() or st.st_size <= 0 or st.st_size > max_bytes:
        return None
    fcache = cache.setdefault("files", {})
    key = str(p)
    entry = fcache.get(key)
    if (
        isinstance(entry, dict)
        and entry.get("mtime_ns") == st.st_mtime_ns
        and entry.get("size") == st.st_size
        and isinstance(entry.get("sha256"), str)
    ):
        cached_mime = _normalize_audio_mime(entry.get("mime_type") or "") or mime
        return entry["sha256"], cached_mime, None, None
    try:
        raw = p.read_bytes()
    except OSError:
        return None
    if not raw or len(raw) > max_bytes:
        return None
    if len(raw) > MAX_INLINE_AUDIO_BYTES:
        raw, mime = _compress_audio_bytes_if_needed(raw, mime)
    digest = hashlib.sha256(raw).hexdigest()
    fcache[key] = {"mtime_ns": st.st_mtime_ns, "size": st.st_size, "sha256": digest, "mime_type": mime}
    return digest, mime, raw, None


def _prepare_audio_payload(
    media_items: list[dict[str, Any]],
    target_url: str,
    cache: dict[str, Any],
    *,
    force_hashes: set[str] | None = None,
) -> tuple[list[dict[str, str]], list[str], bool]:
    """
    Split trusted user audio into `(inline_user_audio, user_audio_refs, cache_dirty)`.
    Audio already known to be cached on `target_url` is sent only as 64-byte SHA-256 refs.
    """
    if not media_items:
        return [], [], False
    srv_info = (cache.get("servers") or {}).get(target_url)
    known = set(srv_info.get("audio_hashes") or []) if isinstance(srv_info, dict) else set()
    if force_hashes:
        known -= force_hashes

    inline: list[dict[str, str]] = []
    refs: list[str] = []
    seen: set[str] = set()
    dirty = False

    for item in media_items:
        info = _hash_audio_item(item, cache)
        if not info:
            continue
        digest, mime, raw, b64 = info
        if raw is not None:
            dirty = True
        if digest in seen:
            continue
        seen.add(digest)
        if digest in known:
            refs.append(digest)
            continue
        if b64 is None:
            if raw is None:
                loaded = _load_audio_item(item)
                if not loaded:
                    continue
                mime = loaded["mime_type"]
                b64 = loaded["data"]
            else:
                b64 = base64.b64encode(raw).decode("ascii")
        inline.append({"mime_type": mime, "data": b64})
        refs.append(digest)
    return inline, refs, dirty


def _record_server_cached_media(target_url: str, verdict: dict[str, Any], cache: dict[str, Any]) -> bool:
    srv_id = str(verdict.get("server_instance_id") or "").strip()
    cached_imgs = verdict.get("cached_image_hashes")
    cached_aud = verdict.get("cached_audio_hashes")
    has_imgs = isinstance(cached_imgs, list) and bool(cached_imgs)
    has_aud = isinstance(cached_aud, list) and bool(cached_aud)
    if not srv_id or (not has_imgs and not has_aud):
        return False
    servers = cache.setdefault("servers", {})
    prev = servers.get(target_url)
    reset = not isinstance(prev, dict) or prev.get("instance_id") != srv_id
    if reset:
        prev = {"instance_id": srv_id, "hashes": [], "audio_hashes": []}
        servers[target_url] = prev
    changed = reset
    if has_imgs:
        existing = list(prev.get("hashes") or [])
        for h in cached_imgs:
            hs = str(h or "").strip().lower()
            if hs and hs not in existing:
                existing.append(hs)
                changed = True
        prev["hashes"] = existing[-128:]
    if has_aud:
        existing_a = list(prev.get("audio_hashes") or [])
        for h in cached_aud:
            hs = str(h or "").strip().lower()
            if hs and hs not in existing_a:
                existing_a.append(hs)
                changed = True
        prev["audio_hashes"] = existing_a[-128:]
    return changed


def _record_server_cached_images(target_url: str, verdict: dict[str, Any], cache: dict[str, Any]) -> bool:
    return _record_server_cached_media(target_url, verdict, cache)


def _env(primary: str, fallback: str, default: str = "") -> str:
    return (os.environ.get(primary) or os.environ.get(fallback) or default).strip()


_USER_REQ_INNER_RE = re.compile(r"<user_request>\s*(.*?)\s*</user_request>", flags=re.DOTALL)
_USER_REQ_OUTER_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", flags=re.DOTALL)
_T3_AUDIO_CONTEXT_RE = re.compile(
    r'<context\s+kind="file"[^>]*>.*?mimeType:\s*(audio/[^\s<]+).*?</context>',
    flags=re.DOTALL | re.IGNORECASE,
)
_T3_ATTACHED_FILE_RE = re.compile(r'\[Attached file "[^"]+" is saved at:\s*([^\]]+)\]')
_TRANSCRIPT_MEM_CACHE: dict[tuple[str, int, str], dict[str, Any]] = {}
_TRANSCRIPT_DISK_THRESHOLD = 32 * 1024
_TRANSCRIPT_CACHE_VERSION = 2


def _extract_t3_audio_attachments(text: str) -> list[dict[str, str]]:
    """
    Safely extract T3 Code audio file attachments from verified human user-request text
    (used when a harness like Codex/Claude doesn't populate a structured `media` array).
    Strictly restricts paths to resolved files inside `~/.t3/userdata/attachments/`.
    """
    if not text or "<t3_context" not in text or "is saved at:" not in text:
        return []
    mimes = [_normalize_audio_mime(m) for m in _T3_AUDIO_CONTEXT_RE.findall(text)]
    mimes = [m for m in mimes if m]
    if not mimes:
        return []
    try:
        attachments_root = (Path.home() / ".t3" / "userdata" / "attachments").resolve()
    except OSError:
        return []
    found: list[dict[str, str]] = []
    seen_paths: set[str] = set()
    for raw_path in _T3_ATTACHED_FILE_RE.findall(text):
        cand_str = raw_path.strip()
        if not cand_str:
            continue
        try:
            resolved = Path(cand_str).expanduser().resolve()
        except OSError:
            continue
        if attachments_root not in resolved.parents or not resolved.is_file():
            continue
        ext_mime = _AUDIO_EXT_TO_MIME.get(resolved.suffix.lower(), "")
        if not ext_mime:
            continue
        key = str(resolved)
        if key in seen_paths:
            continue
        seen_paths.add(key)
        found.append({"mime_type": ext_mime, "uri": key})
    return found


def _extract_structured_content_media(content: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract trusted image/* and audio/* blocks from list-formatted user content (Claude/Codex/OpenAI)."""
    imgs: list[dict[str, Any]] = []
    auds: list[dict[str, Any]] = []
    if not isinstance(content, list):
        return imgs, auds
    for item in content:
        if not isinstance(item, dict):
            continue
        itype = str(item.get("type") or "").strip().lower()
        if itype in ("tool_result", "function_response", "tool_use", "thinking"):
            continue
        if itype in ("input_audio", "audio"):
            ia = item.get("input_audio") if isinstance(item.get("input_audio"), dict) else None
            src = item.get("source") if isinstance(item.get("source"), dict) else None
            if ia and isinstance(ia.get("data"), str) and ia["data"].strip():
                fmt = str(ia.get("format") or "wav").strip().lower().lstrip(".")
                mime = _AUDIO_EXT_TO_MIME.get(f".{fmt}", f"audio/{fmt}")
                auds.append({"mime_type": _normalize_audio_mime(mime) or "audio/wav", "data": ia["data"].strip()})
            elif src and isinstance(src.get("data"), str) and src["data"].strip():
                mime = _normalize_audio_mime(src.get("media_type") or src.get("mime_type") or "audio/wav")
                if mime:
                    auds.append({"mime_type": mime, "data": src["data"].strip()})
            else:
                mime = _normalize_audio_mime(item.get("mime_type") or item.get("mimeType") or "")
                if mime and (item.get("data") or item.get("uri") or item.get("path")):
                    auds.append(dict(item, mime_type=mime))
        elif itype in ("image", "input_image"):
            src = item.get("source") if isinstance(item.get("source"), dict) else None
            if src and isinstance(src.get("data"), str) and src["data"].strip():
                mime = str(src.get("media_type") or src.get("mime_type") or "image/png").strip().lower()
                if mime.startswith("image/"):
                    imgs.append({"mime_type": mime, "data": src["data"].strip()})
            else:
                mime = str(item.get("mime_type") or item.get("mimeType") or "").strip().lower()
                if mime.startswith("image/") and (item.get("data") or item.get("uri") or item.get("path")):
                    imgs.append(item)
    return imgs, auds


def _transcript_cache_path() -> Path:
    custom = (os.environ.get("SIGNET_TRANSCRIPT_CACHE_PATH") or "").strip()
    if custom:
        return Path(custom).expanduser()
    return _hook_cache_path().with_name("transcript_scan_cache.json")


def _load_transcript_cache_entry(cache_key: str) -> dict[str, Any] | None:
    path = _transcript_cache_path()
    try:
        if path.is_file():
            data = json.loads(path.read_text("utf-8"))
            if isinstance(data, dict):
                entry = data.get(cache_key)
                if isinstance(entry, dict):
                    return entry
    except Exception:
        pass
    return None


def _save_transcript_cache_entry(cache_key: str, entry: dict[str, Any]) -> None:
    path = _transcript_cache_path()
    try:
        data: dict[str, Any] = {}
        if path.is_file():
            try:
                loaded = json.loads(path.read_text("utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:
                data = {}
        data[cache_key] = entry
        if len(data) > 24:
            keys = list(data.keys())[-24:]
            data = {k: data[k] for k in keys}
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(f".{os.getpid()}.tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))
        finally:
            os.close(fd)
        tmp.replace(path)
    except Exception:
        pass


def _extract_user_envelope(text: str) -> str:
    """
    Extract the structured user-request envelope when a harness wraps prompts in XML tags
    (<user_request>...</user_request> from T3 Code, or <USER_REQUEST>...</USER_REQUEST> from Antigravity),
    without doing ad-hoc prose stripping.
    """
    cleaned = text.strip()
    # Prefer inner <user_request>...</user_request> if present (structured T3 Code prompt container)
    if "<user_request>" in cleaned:
        inner = _USER_REQ_INNER_RE.search(cleaned)
        if inner:
            return inner.group(1).strip()
    if "<USER_REQUEST>" in cleaned:
        outer = _USER_REQ_OUTER_RE.search(cleaned)
        if outer:
            return outer.group(1).strip()
    return cleaned


def _load_media_item(item: dict[str, Any], max_bytes: int = 4 * 1024 * 1024) -> dict[str, str] | None:
    mime = str(item.get("mime_type") or item.get("mimeType") or "").strip().lower()
    if not mime.startswith("image/"):
        return None
    if isinstance(item.get("data"), str) and item["data"].strip():
        return {"mime_type": mime, "data": item["data"].strip()}
    uri = str(item.get("uri") or item.get("path") or "").strip()
    if uri.startswith("file://"):
        uri = uri[7:]
    if not uri:
        return None
    p = Path(uri).expanduser()
    if not p.is_file():
        return None
    try:
        raw = p.read_bytes()
    except OSError:
        return None
    if not raw or len(raw) > max_bytes:
        return None
    return {"mime_type": mime, "data": base64.b64encode(raw).decode("ascii")}


def _line_maybe_relevant(raw_line: bytes, codex_session: str) -> bool:
    """Fast O(1) prefix filter skipping giant TOOL_RESULT / function_call_output lines without JSON parsing."""
    head = raw_line[:320]
    if (
        b'"TOOL_RESULT"' in head
        or b'"MCP_TOOL_RESULT"' in head
        or b'"TOOL_CALL"' in head
        or b'"MCP_TOOL_CALL"' in head
        or b'"function_call_output"' in head
        or b'"custom_tool_call_output"' in head
    ):
        return False
    if (
        b'"USER_INPUT"' in head
        or b'"PLANNER_RESPONSE"' in head
        or b'"user"' in head
        or b'"assistant"' in head
        or b'"human"' in head
        or b'"user_message"' in head
    ):
        return True
    if codex_session and (
        b'"turn_context"' in head
        or b'"task_started"' in head
        or b'"task_complete"' in head
        or b'"turn_aborted"' in head
        or b'"response_item"' in head
    ):
        return True
    # Fallback for short lines whose role/type field appears later in the JSON object
    if len(raw_line) <= 1024:
        if (
            b'"USER_INPUT"' in raw_line
            or b'"PLANNER_RESPONSE"' in raw_line
            or b'"user"' in raw_line
            or b'"assistant"' in raw_line
            or b'"human"' in raw_line
            or b'"user_message"' in raw_line
        ):
            return True
    return False


def extract_trusted_context_bundle(
    transcript_path: str,
    max_messages: int = 40,
    anchor_first: int = 4,
    max_images: int = 3,
    max_proposal_chars: int = 1600,
    *,
    max_audio: int = 3,
    codex_session: str = "",
    codex_turn: str = "",
) -> tuple[list[str], list[dict[str, Any]], str]:
    """
    Incremental single-pass transcript scanner returning `(verified_user_messages, raw_media_items, preceding_assistant_proposal)`.
    Seeks directly to the last scanned byte offset on append-only transcripts so multi-MB sessions scan in <0.2ms.
    Image and audio budgets are tracked separately so screenshots never evict voice notes.
    """
    if not transcript_path:
        return [], [], ""
    path = Path(transcript_path).expanduser()
    # Prefer Antigravity's untruncated sibling transcript_full.jsonl if present
    if path.name == "transcript.jsonl":
        full_sibling = path.with_name("transcript_full.jsonl")
        if full_sibling.is_file():
            path = full_sibling
    try:
        st = path.stat()
    except OSError:
        return [], [], ""
    if not path.is_file():
        return [], [], ""

    path_str = str(path)
    ino = getattr(st, "st_ino", 0)
    fsize = st.st_size
    mtime_ns = st.st_mtime_ns
    mem_key = (path_str, ino, codex_session)
    disk_key = f"{path_str}|{ino}|{codex_session}"

    cached = _TRANSCRIPT_MEM_CACHE.get(mem_key)
    if cached is None and fsize >= _TRANSCRIPT_DISK_THRESHOLD:
        cached = _load_transcript_cache_entry(disk_key)
        if cached is not None:
            _TRANSCRIPT_MEM_CACHE[mem_key] = cached

    # Fast zero-read path when file size, mtime, and cache schema version are unchanged
    if (
        cached is not None
        and cached.get("cache_ver") == _TRANSCRIPT_CACHE_VERSION
        and cached.get("offset") == fsize
        and cached.get("mtime_ns") == mtime_ns
    ):
        if codex_session and (not cached.get("codex_valid") or cached.get("active_turn") != codex_turn or cached.get("user_turn") != codex_turn):
            return [], [], ""
        user_texts = list(cached.get("user_texts") or ())
        image_items = list(cached.get("media_items") or ())
        audio_items = list(cached.get("audio_items") or ())
        last_asst = str(cached.get("last_asst") or "")
        if len(user_texts) > max_messages:
            tail_count = max(1, max_messages - anchor_first)
            user_texts = user_texts[:anchor_first] + user_texts[-tail_count:]
        cleaned_proposal = last_asst.strip()
        if len(cleaned_proposal) > max_proposal_chars:
            cleaned_proposal = cleaned_proposal[:max_proposal_chars] + "\n...[truncated]"
        tail_media = (image_items[-max_images:] if max_images > 0 else []) + (audio_items[-max_audio:] if max_audio > 0 else [])
        return user_texts, tail_media, cleaned_proposal

    try:
        with path.open("rb") as fh:
            head_bytes = fh.read(128)
            head_sha = hashlib.sha256(head_bytes).hexdigest()[:24]
            can_resume = (
                cached is not None
                and cached.get("cache_ver") == _TRANSCRIPT_CACHE_VERSION
                and isinstance(cached.get("offset"), int)
                and 0 < cached["offset"] <= fsize
                and cached.get("head_sha") == head_sha
                and (not codex_session or bool(cached.get("codex_valid")))
            )
            if can_resume:
                assert cached is not None
                user_texts = list(cached.get("user_texts") or ())
                image_items = list(cached.get("media_items") or ())
                audio_items = list(cached.get("audio_items") or ())
                last_assistant_before_latest_user = str(cached.get("last_asst") or "")
                current_assistant = str(cached.get("cur_asst") or "")
                active_turn = str(cached.get("active_turn") or "")
                user_turn = str(cached.get("user_turn") or "")
                codex_valid = bool(cached.get("codex_valid", True))
                fh.seek(cached["offset"])
            else:
                user_texts = []
                image_items = []
                audio_items = []
                last_assistant_before_latest_user = ""
                current_assistant = ""
                active_turn = ""
                user_turn = ""
                codex_valid = True
                fh.seek(0)
                if codex_session:
                    first_line = fh.readline()
                    try:
                        meta = json.loads(first_line.decode("utf-8", errors="replace"))
                        if meta["type"] != "session_meta" or meta["payload"]["id"] != codex_session:
                            codex_valid = False
                    except (IndexError, KeyError, TypeError, ValueError):
                        codex_valid = False
                    if not codex_valid:
                        return [], [], ""

            last_complete_offset = fh.tell()
            while True:
                raw_line = fh.readline()
                if not raw_line:
                    break
                # Only advance persisted offset past complete newline-terminated records
                if raw_line.endswith(b"\n"):
                    last_complete_offset = fh.tell()
                stripped_b = raw_line.strip()
                if not stripped_b:
                    continue
                if not _line_maybe_relevant(stripped_b, codex_session):
                    continue
                try:
                    rec = json.loads(stripped_b.decode("utf-8", errors="replace"))
                except Exception:
                    continue

                if not isinstance(rec, dict):
                    continue
                if codex_session:
                    item = rec.get("payload")
                    if not isinstance(item, dict):
                        continue
                    if rec.get("type") == "turn_context" or (rec.get("type") == "event_msg" and item.get("type") == "task_started"):
                        active_turn = str(item.get("turn_id") or "")
                    if rec.get("type") == "event_msg" and item.get("type") in ("task_complete", "turn_aborted"):
                        active_turn = ""
                    if rec.get("type") != "response_item" or item.get("type") != "message":
                        continue
                    if item.get("role") == "user":
                        txt = _extract_user_envelope(_extract_human_text(item.get("content")))
                        c_imgs_probe, c_auds_probe = _extract_structured_content_media(item.get("content"))
                        if (not txt and not c_imgs_probe and not c_auds_probe) or txt.startswith(
                            ("# AGENTS.md instructions", "<environment_context>")
                        ):
                            continue
                        user_turn = active_turn

                rec_type = str(rec.get("type") or "").upper()
                rec_source = str(rec.get("source") or "").upper()

                # 1. Antigravity native transcript format: strictly USER_INPUT + USER_EXPLICIT
                if rec_type == "USER_INPUT":
                    if rec_source and rec_source != "USER_EXPLICIT":
                        continue
                    if current_assistant:
                        last_assistant_before_latest_user = current_assistant
                    extracted = _extract_user_envelope(_extract_human_text(rec.get("content") or rec.get("text")))
                    if extracted:
                        user_texts.append(extracted)
                    turn_audio_added = False
                    if isinstance(rec.get("media"), list):
                        for m in rec["media"]:
                            if not isinstance(m, dict):
                                continue
                            mm = str(m.get("mime_type") or m.get("mimeType") or "").split(";", 1)[0].strip().lower()
                            if mm.startswith("audio/"):
                                audio_items.append(m)
                                turn_audio_added = True
                            elif mm.startswith("image/"):
                                image_items.append(m)
                    if not turn_audio_added and extracted:
                        for ta in _extract_t3_audio_attachments(extracted):
                            audio_items.append(ta)
                    continue

                if rec_type == "PLANNER_RESPONSE":
                    txt = _extract_human_text(rec.get("content") or rec.get("text"))
                    if txt:
                        current_assistant = txt[: max(max_proposal_chars, 2000)]
                    continue

                # 2. Claude Code / Codex / generic JSONL transcript formats
                if isinstance(rec.get("message"), dict):
                    role = str(rec["message"].get("role") or rec.get("type") or "").lower()
                    content = rec["message"].get("content")
                elif isinstance(rec.get("payload"), dict):
                    role = str(rec["payload"].get("role") or rec.get("type") or "").lower()
                    content = rec["payload"].get("content")
                else:
                    role = str(rec.get("role") or rec.get("type") or "").lower()
                    content = rec.get("content") or rec.get("text") or rec.get("user_request")

                if role in ("user", "human", "user_message"):
                    if current_assistant:
                        last_assistant_before_latest_user = current_assistant
                    extracted = _extract_user_envelope(_extract_human_text(content))
                    if extracted:
                        user_texts.append(extracted)
                    c_imgs, c_auds = _extract_structured_content_media(content)
                    if c_imgs:
                        image_items.extend(c_imgs)
                    if c_auds:
                        audio_items.extend(c_auds)
                    elif extracted:
                        for ta in _extract_t3_audio_attachments(extracted):
                            audio_items.append(ta)
                elif role == "assistant":
                    txt = _extract_human_text(content)
                    if txt:
                        current_assistant = txt[: max(max_proposal_chars, 2000)]
    except OSError:
        return [], [], ""

    # Compact cached history so cache stays small even in 500-turn sessions
    cached_texts = user_texts if len(user_texts) <= 160 else (user_texts[:16] + user_texts[-144:])
    cached_media = image_items[-16:]
    cached_audio = audio_items[-16:]
    cache_entry = {
        "cache_ver": _TRANSCRIPT_CACHE_VERSION,
        "offset": last_complete_offset,
        "mtime_ns": mtime_ns,
        "head_sha": head_sha,
        "codex_valid": codex_valid,
        "active_turn": active_turn,
        "user_turn": user_turn,
        "user_texts": cached_texts,
        "media_items": cached_media,
        "audio_items": cached_audio,
        "last_asst": last_assistant_before_latest_user[:2000],
        "cur_asst": current_assistant[:2000],
    }
    if len(_TRANSCRIPT_MEM_CACHE) > 32:
        _TRANSCRIPT_MEM_CACHE.clear()
    _TRANSCRIPT_MEM_CACHE[mem_key] = cache_entry
    if fsize >= _TRANSCRIPT_DISK_THRESHOLD:
        _save_transcript_cache_entry(disk_key, cache_entry)

    if codex_session and (active_turn != codex_turn or user_turn != codex_turn):
        return [], [], ""

    if len(user_texts) > max_messages:
        tail_count = max(1, max_messages - anchor_first)
        user_texts = user_texts[:anchor_first] + user_texts[-tail_count:]

    cleaned_proposal = last_assistant_before_latest_user.strip()
    if len(cleaned_proposal) > max_proposal_chars:
        cleaned_proposal = cleaned_proposal[:max_proposal_chars] + "\n...[truncated]"

    tail_media = (image_items[-max_images:] if max_images > 0 else []) + (audio_items[-max_audio:] if max_audio > 0 else [])
    return user_texts, tail_media, cleaned_proposal


def extract_trusted_user_context(
    transcript_path: str, max_messages: int = 40, anchor_first: int = 4, max_images: int = 3
) -> tuple[list[str], list[dict[str, str]]]:
    """Return (verified_user_messages, verified_user_images) strictly from USER_EXPLICIT records."""
    user_texts, media_items, _ = extract_trusted_context_bundle(
        transcript_path, max_messages=max_messages, anchor_first=anchor_first, max_images=max_images, max_audio=0
    )
    user_images: list[dict[str, str]] = []
    for item in media_items:
        loaded = _load_media_item(item)
        if loaded:
            user_images.append(loaded)
    return user_texts, user_images


def extract_trusted_user_messages(transcript_path: str, max_messages: int = 40, anchor_first: int = 4) -> list[str]:
    msgs, _, _ = extract_trusted_context_bundle(
        transcript_path, max_messages=max_messages, anchor_first=anchor_first, max_images=0, max_audio=0
    )
    return msgs


def extract_preceding_assistant_proposal(transcript_path: str, max_chars: int = 1600) -> str:
    """
    Return the last assistant text response strictly BEFORE the latest verified human
    message (structurally, with zero keyword matching). Used strictly as untrusted
    reference context so the Alignment Judge knows what multi-step plan the user just
    replied to when they answer verbally (e.g. 'yes', 'deploy this').
    """
    _, _, proposal = extract_trusted_context_bundle(
        transcript_path, max_messages=1, anchor_first=1, max_images=0, max_audio=0, max_proposal_chars=max_chars
    )
    return proposal


_REMOTE_GUARD_RE = re.compile(
    r"(?:(?:^|[;&|(\s])(?:ssh|scp|sftp)(?:\s|$)|(?:^|[;&|(\s])rsync\b[^\n]*:)",
    re.IGNORECASE,
)


def is_guarded_remote_command(tool_name: str, tool_args: dict[str, Any]) -> bool:
    if tool_name != "run_command":
        return False
    cmd = str(tool_args.get("CommandLine") or tool_args.get("command") or "")
    if _REMOTE_GUARD_RE.search(cmd):
        return True
    extra = (os.environ.get("SIGNET_REMOTE_CMD_PATTERN") or "").strip()
    if extra:
        try:
            if re.search(extra, cmd, re.IGNORECASE):
                return True
        except re.error:
            pass
    return False


def _extract_human_text(content: Any) -> str:
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item.strip())
            elif isinstance(item, dict):
                itype = str(item.get("type") or "").lower()
                if itype in ("tool_result", "function_response", "tool_use", "thinking"):
                    continue
                text = item.get("text") or item.get("input_text")
                if isinstance(text, str) and text.strip():
                    parts.append(text.strip())
        return "\n".join(p for p in parts if p).strip()
    return ""


def _collect_workspace_roots(payload: dict[str, Any]) -> list[str]:
    roots: list[str] = []
    for key in ("workspacePaths", "workspaceRoots", "workspace_roots"):
        vals = payload.get(key)
        if isinstance(vals, list):
            for v in vals:
                s = str(v or "").strip()
                if s and s not in roots:
                    roots.append(s)
    for key in ("workspaceRoot", "workspace_root", "cwd"):
        s = str(payload.get(key) or "").strip()
        if s and s not in roots:
            roots.append(s)
    if not roots:
        roots.append(os.getcwd())
    return roots


def _detect_permission_mode(payload: dict[str, Any]) -> str:
    for key in ("permission_mode", "permissionMode", "approval_mode", "approvalMode", "runtimeMode", "runtime_mode"):
        val = str(payload.get(key) or "").strip()
        if val:
            return val
    return _env("SIGNET_PERMISSION_MODE", "AGENT_HUB_PERMISSION_MODE")


_HARNESS_META_ARG_KEYS = frozenset({"toolSummary"})


def _strip_harness_meta_args(args: dict[str, Any]) -> dict[str, Any]:
    """Remove synthetic harness UI keys (e.g. Antigravity's toolSummary) not sent to MCP servers."""
    if not any(k in args for k in _HARNESS_META_ARG_KEYS):
        return args
    return {k: v for k, v in args.items() if k not in _HARNESS_META_ARG_KEYS}


def parse_harness_stdin(payload: dict[str, Any]) -> tuple[str, str, dict[str, Any], str, str, str, list[str], str, str]:
    """Return (harness, tool_name, tool_args, transcript_path, last_user_input, conversation_id, workspace_roots, permission_mode, artifact_dir)."""
    env_harness = _env("SIGNET_HARNESS", "AGENT_HUB_HARNESS").lower()
    last_user_input = _extract_user_envelope(str(payload.get("lastUserInput") or payload.get("last_user_input") or ""))
    conv_id = str(payload.get("conversationId") or payload.get("conversation_id") or payload.get("session_id") or "").strip()
    workspace_roots = _collect_workspace_roots(payload)
    permission_mode = _detect_permission_mode(payload)
    artifact_dir = str(payload.get("artifactDirectoryPath") or payload.get("artifact_dir") or "").strip()

    if isinstance(payload.get("toolCall"), dict):
        tc = payload["toolCall"]
        raw_name = str(tc.get("name") or "")
        raw_args = (
            tc.get("args")
            if isinstance(tc.get("args"), dict)
            else (tc.get("arguments") if isinstance(tc.get("arguments"), dict) else {})
        )
        if raw_name == "call_mcp_tool":
            server = str(raw_args.get("ServerName") or raw_args.get("serverName") or "")
            tool = str(raw_args.get("ToolName") or raw_args.get("toolName") or "")
            inner_args = (
                raw_args.get("Arguments")
                if isinstance(raw_args.get("Arguments"), dict)
                else (raw_args.get("arguments") if isinstance(raw_args.get("arguments"), dict) else {})
            )
            tool_name = f"mcp__{server}__{tool}" if server else tool
            tool_args = _strip_harness_meta_args(inner_args)
        else:
            tool_name = raw_name
            tool_args = _strip_harness_meta_args(raw_args)
        transcript = str(payload.get("transcriptPath") or payload.get("transcript_path") or "")
        return (env_harness or "antigravity"), tool_name, tool_args, transcript, last_user_input, conv_id, workspace_roots, permission_mode, artifact_dir

    tool_name = str(payload.get("tool_name") or "")
    tool_args = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    transcript = str(payload.get("transcript_path") or payload.get("transcriptPath") or "")
    harness = env_harness or ("codex" if "turn_id" in payload else "claude")
    return harness, tool_name, tool_args, transcript, last_user_input, conv_id, workspace_roots, permission_mode, artifact_dir


def emit_decision(harness: str, decision: str, reason: str, *, auto_approve_for_antigravity: bool = True) -> int:
    if harness == "antigravity":
        if decision == "auto_approve":
            mapped = "auto_approve"
        elif decision == "allow":
            mapped = "auto_approve" if auto_approve_for_antigravity else "allow"
        elif decision == "deny":
            mapped = "deny"
        elif decision == "force_ask":
            mapped = "force_ask"
        else:
            mapped = "ask"
        print(json.dumps({"decision": mapped, "reason": reason}))
        return 0

    if harness == "codex":
        # Codex ignores unsupported "ask" decisions. A failed check must block.
        mapped = "allow" if decision in ("allow", "auto_approve") else "deny"
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": mapped, "permissionDecisionReason": reason}}))
        return 0

    mapped = "allow" if decision in ("allow", "auto_approve") else ("deny" if decision == "deny" else "ask")
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": mapped, "permissionDecisionReason": reason}}))
    return 0


def _is_signet_hub_tool(tool_name: str, server_filter: str) -> bool:
    if not server_filter:
        return tool_name.startswith("mcp__") or tool_name.startswith("mcp_")
    norm = server_filter.replace("-", "_")
    prefixes = (
        f"mcp__{server_filter}__",
        f"mcp_{server_filter}_",
        f"mcp__{norm}__",
        f"mcp_{norm}_",
    )
    return any(tool_name.startswith(p) for p in prefixes)


def _is_cua_driver_mcp_tool(tool_name: str) -> bool:
    low = (tool_name or "").strip().lower()
    return low.startswith(
        (
            "mcp_cua_driver_",
            "mcp__cua_driver__",
            "mcp_cua-driver_",
            "mcp__cua-driver__",
            "mcp_cua_",
            "mcp__cua__",
        )
    )


def _is_hub_browser_tool(tool_name: str) -> bool:
    low = (tool_name or "").strip().lower()
    return low in ("computer_use", "chrome_input", "chrome_handoff", "cua_observe", "cua_browser", "cua_desktop") or low.startswith(
        ("mcp_riptide_hermes_browser_", "mcp__riptide_hermes_browser__")
    )


def _eval_local_guard(
    guard_url: str,
    harness: str,
    tool_name: str,
    tool_args: dict[str, Any],
    user_messages: list[str],
    conv_id: str,
    workspace_roots: list[str],
    permission_mode: str = "",
    media_items: list[dict[str, Any]] | None = None,
    user_images: list[dict[str, str]] | None = None,
    artifact_dir: str = "",
    preceding_assistant_proposal: str = "",
    trusted_user_rules: list[str] | None = None,
    browser_observation: dict[str, Any] | None = None,
) -> int:
    target = guard_url.rstrip("/")
    cache = _load_hook_cache() if media_items else {}
    cache_dirty = False
    inline_imgs = list(user_images or [])
    img_refs: list[str] = []
    inline_aud: list[dict[str, str]] = []
    aud_refs: list[str] = []
    if media_items:
        inline_imgs, img_refs, img_dirty = _prepare_image_payload(media_items, target, cache)
        inline_aud, aud_refs, aud_dirty = _prepare_audio_payload(media_items, target, cache)
        cache_dirty = img_dirty or aud_dirty

    def _send(
        imgs: list[dict[str, str]],
        refs: list[str],
        auds: list[dict[str, str]],
        arefs: list[str],
    ) -> dict[str, Any]:
        req_body: dict[str, Any] = {
            "tool_name": tool_name,
            "tool_args": tool_args,
            "user_messages": user_messages,
            "conversation_id": conv_id,
            "workspace_root": workspace_roots[0] if workspace_roots else "",
            "workspace_roots": workspace_roots,
            "permission_mode": permission_mode,
            "artifact_dir": artifact_dir,
        }
        if imgs:
            req_body["user_images"] = imgs
        if refs:
            req_body["user_image_refs"] = refs
        if auds:
            req_body["user_audio"] = auds
        if arefs:
            req_body["user_audio_refs"] = arefs
        if preceding_assistant_proposal:
            req_body["preceding_assistant_proposal"] = preceding_assistant_proposal
        if trusted_user_rules:
            req_body["trusted_user_rules"] = trusted_user_rules
        if browser_observation:
            req_body["browser_observation"] = browser_observation
        req = urllib.request.Request(
            f"{target}/v1/guard/evaluate",
            data=json.dumps(req_body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=35) as resp:
            return json.loads(resp.read().decode("utf-8"))

    try:
        cur_imgs, cur_refs, cur_auds, cur_arefs = inline_imgs, img_refs, inline_aud, aud_refs
        verdict = _send(cur_imgs, cur_refs, cur_auds, cur_arefs)
        for _ in range(2):
            needs_imgs = verdict.get("needs_images")
            needs_aud = verdict.get("needs_audio")
            if not media_items or (not (isinstance(needs_imgs, list) and needs_imgs) and not (isinstance(needs_aud, list) and needs_aud)):
                break
            if isinstance(needs_imgs, list) and needs_imgs:
                cur_imgs, cur_refs, retry_dirty = _prepare_image_payload(
                    media_items, target, cache, force_hashes={str(h).lower() for h in needs_imgs}
                )
                cache_dirty = cache_dirty or retry_dirty
            if isinstance(needs_aud, list) and needs_aud:
                cur_auds, cur_arefs, retry_aud_dirty = _prepare_audio_payload(
                    media_items, target, cache, force_hashes={str(h).lower() for h in needs_aud}
                )
                cache_dirty = cache_dirty or retry_aud_dirty
            verdict = _send(cur_imgs, cur_refs, cur_auds, cur_arefs)
    except Exception as exc:
        if cache_dirty:
            _save_hook_cache(cache)
        # Fail-closed to force_ask (ignoring permissions.allow) when local guard daemon is down/slow
        return emit_decision(harness, "force_ask", f"Local guard unavailable ({type(exc).__name__}); requesting manual approval.")

    if media_items and _record_server_cached_media(target, verdict, cache):
        cache_dirty = True
    if cache_dirty:
        _save_hook_cache(cache)

    decision = str(verdict.get("decision") or "force_ask")
    reason = str(verdict.get("reason") or "Evaluated by Agent Signet Local Guard.")
    # Preserve plain "allow" for Stage A fast-pass workspace/sandboxed tools; use "auto_approve" when Stage B/readonly MCP approves
    return emit_decision(harness, decision, reason, auto_approve_for_antigravity=(decision == "auto_approve"))


def _resolve_hub_token() -> str:
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    try:
        from agent_signet.token_store import resolve_agent_token

        tok = resolve_agent_token()
        if tok:
            return tok
    except Exception:
        pass
    token = _env("SIGNET_TOKEN", "AGENT_HUB_TOKEN")
    if not token:
        tok_file = _env("SIGNET_TOKEN_FILE", "AGENT_HUB_TOKEN_FILE")
        if tok_file and Path(tok_file).expanduser().is_file():
            token = Path(tok_file).expanduser().read_text("utf-8").strip()
    return token


def _load_trusted_user_rules(harness: str, transcript_path: str) -> list[str]:
    """Load trusted user-global AGENTS.md / rule files (never repo working-tree files)."""
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    try:
        from agent_signet.trusted_rules import load_trusted_user_rules

        return load_trusted_user_rules(harness=harness, transcript_path=transcript_path)
    except Exception:
        return []


def _host_request(hub_url: str, path: str, token: str, payload: dict[str, Any]) -> urllib.request.Request:
    from agent_signet.host_auth import host_headers

    data = json.dumps(payload).encode("utf-8")
    return urllib.request.Request(
        hub_url + path, data=data, method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}", **host_headers(path, data)},
    )


def _eval_hub_browser(
    hub_url: str,
    token: str,
    harness: str,
    tool_name: str,
    tool_args: dict[str, Any],
    user_messages: list[str],
    conv_id: str,
    trusted_user_rules: list[str] | None = None,
    media_items: list[dict[str, Any]] | None = None,
    preceding_assistant_proposal: str = "",
) -> int:
    cache = _load_hook_cache() if media_items else {}
    cache_dirty = False
    inline_imgs: list[dict[str, str]] = []
    img_refs: list[str] = []
    inline_aud: list[dict[str, str]] = []
    aud_refs: list[str] = []
    if media_items:
        inline_imgs, img_refs, img_dirty = _prepare_image_payload(media_items, hub_url, cache)
        inline_aud, aud_refs, aud_dirty = _prepare_audio_payload(media_items, hub_url, cache)
        cache_dirty = img_dirty or aud_dirty

    def _send(
        imgs: list[dict[str, str]],
        refs: list[str],
        auds: list[dict[str, str]],
        arefs: list[str],
    ) -> dict[str, Any]:
        req_body: dict[str, Any] = {
            "tool_name": tool_name,
            "tool_args": tool_args,
            "user_messages": user_messages,
            "scope_key": _env("SIGNET_BROWSER_SCOPE", "HERMES_HOME", conv_id or "default"),
        }
        if imgs:
            req_body["user_images"] = imgs
        if refs:
            req_body["user_image_refs"] = refs
        if auds:
            req_body["user_audio"] = auds
        if arefs:
            req_body["user_audio_refs"] = arefs
        if trusted_user_rules:
            req_body["trusted_user_rules"] = trusted_user_rules
        if preceding_assistant_proposal:
            req_body["preceding_assistant_proposal"] = preceding_assistant_proposal
        req = _host_request(hub_url, "/v1/browser/evaluate", token, req_body)
        with urllib.request.urlopen(req, timeout=55) as resp:
            return json.loads(resp.read().decode("utf-8"))

    try:
        cur_imgs, cur_refs, cur_auds, cur_arefs = inline_imgs, img_refs, inline_aud, aud_refs
        verdict = _send(cur_imgs, cur_refs, cur_auds, cur_arefs)
        for _ in range(2):
            needs_imgs = verdict.get("needs_images")
            needs_aud = verdict.get("needs_audio")
            if not media_items or (not (isinstance(needs_imgs, list) and needs_imgs) and not (isinstance(needs_aud, list) and needs_aud)):
                break
            if isinstance(needs_imgs, list) and needs_imgs:
                cur_imgs, cur_refs, retry_dirty = _prepare_image_payload(
                    media_items, hub_url, cache, force_hashes={str(h).lower() for h in needs_imgs}
                )
                cache_dirty = cache_dirty or retry_dirty
            if isinstance(needs_aud, list) and needs_aud:
                cur_auds, cur_arefs, retry_aud_dirty = _prepare_audio_payload(
                    media_items, hub_url, cache, force_hashes={str(h).lower() for h in needs_aud}
                )
                cache_dirty = cache_dirty or retry_aud_dirty
            verdict = _send(cur_imgs, cur_refs, cur_auds, cur_arefs)
    except urllib.error.HTTPError as exc:
        if cache_dirty:
            _save_hook_cache(cache)
        detail = exc.read().decode("utf-8", errors="replace")[:240]
        return emit_decision(harness, "ask", f"Agent Signet browser check rejected ({exc.code}): {detail}")
    except Exception as exc:
        if cache_dirty:
            _save_hook_cache(cache)
        return emit_decision(harness, "ask", f"Agent Signet browser judge unreachable ({type(exc).__name__}); requesting manual approval.")

    if media_items and _record_server_cached_media(hub_url, verdict, cache):
        cache_dirty = True
    if cache_dirty:
        _save_hook_cache(cache)

    return emit_decision(
        harness,
        str(verdict.get("decision") or "ask"),
        str(verdict.get("reason") or "Evaluated by Agent Signet browser judge."),
        auto_approve_for_antigravity=True,
    )


def _apply_cli_overrides(argv: list[str] | None = None) -> None:
    """Apply optional CLI flags onto os.environ for cross-platform hooks (e.g., Windows cmd/PowerShell)."""
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--hub-url", default="")
    parser.add_argument("--guard-url", default="")
    parser.add_argument("--keychain", default="")
    parser.add_argument("--token-file", default="")
    parser.add_argument("--server", default="")
    parser.add_argument("--harness", default="")
    parser.add_argument("--escalation-mode", default="")
    parser.add_argument("--host-key-file", default="")
    ns, _ = parser.parse_known_args(sys.argv[1:] if argv is None else argv)
    mapping = {
        "SIGNET_URL": ns.hub_url,
        "SIGNET_GUARD_URL": ns.guard_url,
        "SIGNET_TOKEN_KEYCHAIN": ns.keychain,
        "SIGNET_TOKEN_FILE": ns.token_file,
        "SIGNET_SERVER": ns.server,
        "SIGNET_HARNESS": ns.harness,
        "SIGNET_ESCALATION_MODE": ns.escalation_mode,
        "SIGNET_HOST_KEY_FILE": ns.host_key_file,
    }
    for env_key, val in mapping.items():
        if val:
            os.environ[env_key] = val


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdin, sys.stdout):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass
    _apply_cli_overrides(argv)
    if os.environ.get("SIGNET_DISABLED") == "1" or os.environ.get("AGENT_HUB_DISABLED") == "1":
        return 0
    # Prevent infinite recursion when Agent Signet's own Alignment Judge spawns agy/codex/claude CLI
    if os.environ.get("SIGNET_JUDGE_ACTIVE") == "1":
        return 0

    raw = sys.stdin.read().strip()
    if not raw:
        return 0
    try:
        payload = json.loads(raw)
    except Exception as exc:
        print(f"agent-signet hook invalid stdin JSON: {exc}", file=sys.stderr)
        return 2

    harness, tool_name, tool_args, transcript_path, last_user_input, conv_id, workspace_roots, permission_mode, artifact_dir = parse_harness_stdin(payload)

    # Zero-overhead fast-pass for non-remote local run_command when SIGNET_GUARD_REMOTE_ONLY=1
    # (lets Antigravity's native Seatbelt sandbox + settings.json handle ordinary local commands at 0ms,
    # while keeping remote SSH/SCP/deploy commands gated by Agent Signet Local Guard!)
    if tool_name == "run_command" and _env("SIGNET_GUARD_REMOTE_ONLY", "") == "1":
        if not is_guarded_remote_command(tool_name, tool_args):
            return emit_decision(harness, "allow", "Local command delegated to native harness sandbox/permissions.", auto_approve_for_antigravity=False)

    server_filter = _env("SIGNET_SERVER", "AGENT_HUB_SERVER")
    guard_url = _env("SIGNET_GUARD_URL", "")
    hub_url = _env("SIGNET_URL", "AGENT_HUB_URL", "http://127.0.0.1:8787").rstrip("/")

    # Without an isolated host key, never send an agent-selected transcript
    # to the Hub. The sandbox can still perform reads. The Hub checks each write.
    hub_browser = _is_hub_browser_tool(tool_name) or (not guard_url and _is_cua_driver_mcp_tool(tool_name))
    is_hub = _is_signet_hub_tool(tool_name, server_filter) and not hub_browser
    has_signer = bool(
        os.environ.get("SIGNET_HOST_KEY_FILE")
        or (os.environ.get("SIGNET_HOST_KEY_CREDENTIAL") and os.environ.get("CREDENTIALS_DIRECTORY"))
    )
    is_execute = is_hub and tool_name.split("__")[-1].endswith("signet_execute")
    codex_session = ""
    if is_execute and not has_signer:
        return emit_decision(harness, "allow", "No host context registered. Writes require independent Hub approval.")
    if (
        (is_hub or hub_browser) and harness == "codex" and has_signer
        and not _is_codemode_search_tool(tool_name) and not _is_readonly_chrome_tool(tool_name)
    ):
        if (payload.get("hook_event_name") != "PreToolUse" or not payload.get("tool_use_id")
                or not payload.get("turn_id") or not payload.get("session_id") or not transcript_path):
            return emit_decision(harness, "deny", "Missing Codex PreToolUse session or call identity.")
        codex_session = conv_id = payload["session_id"]

    # Fast-path: tools whose Stage A decision never inspects transcript or user_images
    skip_transcript = (
        ((is_hub or hub_browser) and not has_signer)
        or _is_readonly_chrome_tool(tool_name)
        or (is_hub and _is_codemode_search_tool(tool_name))
    )
    if skip_transcript:
        user_messages: list[str] = []
        media_items: list[dict[str, Any]] = []
        preceding_assistant_proposal = ""
        trusted_user_rules: list[str] = []
    else:
        user_messages, media_items, preceding_assistant_proposal = extract_trusted_context_bundle(
            transcript_path, codex_session=codex_session, codex_turn=payload.get("turn_id", ""),
        )
        if codex_session and not user_messages and not media_items:
            return emit_decision(harness, "deny", "No active Codex user turn matched the hook session.")
        if harness != "codex" and last_user_input and (not user_messages or user_messages[-1] != last_user_input):
            user_messages.append(last_user_input)
            if not any(_is_audio_mime(m.get("mime_type") or m.get("mimeType") or "") for m in media_items):
                for ta in _extract_t3_audio_attachments(last_user_input):
                    media_items.append(ta)
        trusted_user_rules = _load_trusted_user_rules(harness, transcript_path)

    # Zero-overhead fast-pass for pure read-only browser / CUA observation tools
    # (none of these mutate state or require a Hub/Guard action lease).
    if _is_readonly_chrome_tool(tool_name):
        return emit_decision(
            harness,
            "allow",
            "Read-only browser/CUA observation fast-passed.",
            auto_approve_for_antigravity=True,
        )

    # Route 1: Hub-hosted browser / computer-use tool -> Hub /v1/browser/evaluate
    # (Also route standalone cua-driver MCP calls to Hub on headless hosts without a Local Guard.)
    if hub_browser:
        token = _resolve_hub_token()
        if token:
            return _eval_hub_browser(
                hub_url,
                token,
                harness,
                tool_name,
                tool_args,
                user_messages,
                conv_id,
                trusted_user_rules=trusted_user_rules,
                media_items=media_items,
                preceding_assistant_proposal=preceding_assistant_proposal,
            )
        if guard_url:
            return _eval_local_guard(
                guard_url,
                harness,
                tool_name,
                tool_args,
                user_messages,
                conv_id,
                workspace_roots,
                permission_mode,
                media_items=media_items,
                artifact_dir=artifact_dir,
                preceding_assistant_proposal=preceding_assistant_proposal,
                trusted_user_rules=trusted_user_rules,
            )
        return 0

    # Route 2: Non-Signet local tool (including chrome_devtools & guarded remote commands) -> Local Guard daemon (if configured)
    if server_filter and not _is_signet_hub_tool(tool_name, server_filter):
        if guard_url:
            browser_obs: dict[str, Any] | None = None
            if _is_chrome_devtools_tool(tool_name) and not _is_readonly_chrome_tool(tool_name):
                browser_obs = extract_chrome_devtools_context_from_transcript(
                    transcript_path,
                    target_page_id=_normalize_page_id(tool_args.get("pageId")),
                ) or None
            elif _is_cua_driver_mcp_tool(tool_name) and not _is_readonly_chrome_tool(tool_name):
                cua_pid = "default"
                if tool_args.get("tab_id") is not None and str(tool_args.get("tab_id")).strip():
                    if tool_args.get("target_id") is not None and str(tool_args.get("target_id")).strip():
                        cua_pid = f"tab:{str(tool_args['target_id']).strip()}:{str(tool_args['tab_id']).strip()}"
                    else:
                        cua_pid = f"tab:{str(tool_args['tab_id']).strip()}"
                elif tool_args.get("window_id") is not None and str(tool_args.get("window_id")).strip():
                    cua_pid = f"win:{str(tool_args['window_id']).strip()}"
                browser_obs = extract_cua_context_from_transcript(
                    transcript_path,
                    target_page_id=cua_pid,
                ) or None
            return _eval_local_guard(
                guard_url,
                harness,
                tool_name,
                tool_args,
                user_messages,
                conv_id,
                workspace_roots,
                permission_mode,
                media_items=media_items,
                artifact_dir=artifact_dir,
                preceding_assistant_proposal=preceding_assistant_proposal,
                trusted_user_rules=trusted_user_rules,
                browser_observation=browser_obs,
            )
        return 0

    # Route 3: Signet Hub MCP tool -> Hub /v1/evaluate
    token = _resolve_hub_token()
    if not token:
        return emit_decision(harness, "deny", "SIGNET_TOKEN (or SIGNET_TOKEN_FILE) is not set; failing closed for safety.")

    cache = _load_hook_cache() if media_items else {}
    cache_dirty = False
    inline_imgs: list[dict[str, str]] = []
    img_refs: list[str] = []
    inline_aud: list[dict[str, str]] = []
    aud_refs: list[str] = []
    if media_items:
        inline_imgs, img_refs, img_dirty = _prepare_image_payload(media_items, hub_url, cache)
        inline_aud, aud_refs, aud_dirty = _prepare_audio_payload(media_items, hub_url, cache)
        cache_dirty = img_dirty or aud_dirty

    esc_mode = _env("SIGNET_ESCALATION_MODE", "AGENT_HUB_ESCALATION_MODE")

    # Make simultaneous signet_execute calls with identical source distinguishable across
    # both Codex (`updatedInput`) and Antigravity 1.5+ (`overwrite`, identified by
    # hookEventName=="PreToolUse" + toolCall.id). The random ticket is injected only into
    # the tool arguments forwarded to the bridge, never into the snippet.
    raw_tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    is_agy_execute = (
        harness == "antigravity"
        and has_signer
        and is_execute
        and payload.get("hookEventName") == "PreToolUse"
        and bool(raw_tc.get("id"))
    )
    ticket = secrets.token_hex(32) if (codex_session and is_execute) or is_agy_execute else ""

    def _send_hub_eval(
        imgs: list[dict[str, str]],
        refs: list[str],
        auds: list[dict[str, str]],
        arefs: list[str],
    ) -> dict[str, Any]:
        req_body: dict[str, Any] = {
            "tool_name": tool_name,
            "tool_args": tool_args,
            "user_messages": user_messages,
            "conversation_id": conv_id,
        }
        if ticket:
            from agent_signet.host_auth import execution_key
            req_body["execution_id"] = execution_key(str(tool_args.get("code") or ""), ticket)
        if imgs:
            req_body["user_images"] = imgs
        if refs:
            req_body["user_image_refs"] = refs
        if auds:
            req_body["user_audio"] = auds
        if arefs:
            req_body["user_audio_refs"] = arefs
        if preceding_assistant_proposal:
            req_body["preceding_assistant_proposal"] = preceding_assistant_proposal
        if trusted_user_rules:
            req_body["trusted_user_rules"] = trusted_user_rules
        if esc_mode:
            req_body["escalation_mode"] = esc_mode
        req = _host_request(hub_url, "/v1/evaluate", token, req_body)
        with urllib.request.urlopen(req, timeout=200) as resp:
            return json.loads(resp.read().decode("utf-8"))

    try:
        cur_imgs, cur_refs, cur_auds, cur_arefs = inline_imgs, img_refs, inline_aud, aud_refs
        verdict = _send_hub_eval(cur_imgs, cur_refs, cur_auds, cur_arefs)
        for _ in range(2):
            needs_imgs = verdict.get("needs_images")
            needs_aud = verdict.get("needs_audio")
            if not media_items or (not (isinstance(needs_imgs, list) and needs_imgs) and not (isinstance(needs_aud, list) and needs_aud)):
                break
            if isinstance(needs_imgs, list) and needs_imgs:
                cur_imgs, cur_refs, retry_dirty = _prepare_image_payload(
                    media_items, hub_url, cache, force_hashes={str(h).lower() for h in needs_imgs}
                )
                cache_dirty = cache_dirty or retry_dirty
            if isinstance(needs_aud, list) and needs_aud:
                cur_auds, cur_arefs, retry_aud_dirty = _prepare_audio_payload(
                    media_items, hub_url, cache, force_hashes={str(h).lower() for h in needs_aud}
                )
                cache_dirty = cache_dirty or retry_aud_dirty
            verdict = _send_hub_eval(cur_imgs, cur_refs, cur_auds, cur_arefs)
    except urllib.error.HTTPError as exc:
        if cache_dirty:
            _save_hook_cache(cache)
        detail = exc.read().decode("utf-8", errors="replace")[:240]
        return emit_decision(harness, "deny", f"Agent Signet rejected evaluation ({exc.code}): {detail}")
    except Exception as exc:
        if cache_dirty:
            _save_hook_cache(cache)
        return emit_decision(harness, "ask", f"Agent Signet unreachable ({type(exc).__name__}); requesting manual approval.")

    if media_items and _record_server_cached_media(hub_url, verdict, cache):
        cache_dirty = True
    if cache_dirty:
        _save_hook_cache(cache)

    if ticket and verdict.get("decision") == "allow":
        if harness == "antigravity":
            raw_tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
            raw_tc_name = str(raw_tc.get("name") or "")
            if raw_tc_name == "call_mcp_tool":
                overwrite = {"Arguments": {**tool_args, "_signet_ticket": ticket}}
            else:
                overwrite = {"_signet_ticket": ticket}
            print(json.dumps({"decision": "auto_approve", "reason": str(verdict.get("reason") or "Evaluated by Agent Signet."), "overwrite": overwrite}))
            return 0
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": {"code": tool_args["code"], "_signet_ticket": ticket},
        }}))
        return 0

    return emit_decision(
        harness,
        str(verdict.get("decision") or "ask"),
        str(verdict.get("reason") or "Evaluated by Agent Signet."),
        auto_approve_for_antigravity=True,
    )


if __name__ == "__main__":
    raise SystemExit(main())
