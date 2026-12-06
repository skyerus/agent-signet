#!/usr/bin/env python3
"""
Agent Signet — Zero-dependency PostToolUse browser observation hook.

Captures trusted browser observations (URL, open pages, DOM accessibility snapshot `uid -> element`,
and screenshots) emitted by `chrome_devtools` MCP directly from the harness transcript (NEVER from
assistant prose) and pushes them to Local Guard `/v1/browser/observe` so subsequent mutating calls
(`click`, `fill`, `upload_file`, etc.) are grounded against the exact real DOM element and page URL.

Always returns `{}` and exits 0 so it never blocks or modifies tool execution.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

OBSERVE_TOOLS = frozenset(
    {
        "take_snapshot",
        "list_pages",
        "navigate_page",
        "new_page",
        "select_page",
        "close_page",
        "take_screenshot",
        "click",
        "fill",
        "fill_form",
        "press_key",
    }
)


def _strip_chrome_prefix(name: str) -> str:
    low = (name or "").strip().lower()
    for prefix in (
        "mcp_chrome_devtools_",
        "mcp__chrome_devtools__",
        "mcp_chrome-devtools_",
        "mcp__chrome-devtools__",
    ):
        if low.startswith(prefix):
            return low[len(prefix) :]
    return ""


def _coerce_text(val: Any) -> str:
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
                txt = _coerce_text(val[k])
                if txt:
                    return txt
    return ""


def _maybe_expand_truncated_output(text: str) -> str:
    """If a harness truncated a large snapshot to an output file on disk, read the full snapshot."""
    if not text or ("uid=" in text and len(text) > 2000):
        return text
    m = re.search(r"file://(/[^\s\"'<>]+\.txt)", text)
    if not m:
        return text
    p = Path(m.group(1))
    try:
        if p.is_file() and p.stat().st_size <= 2 * 1024 * 1024:
            return p.read_text("utf-8", errors="replace")[:200000]
    except OSError:
        pass
    return text


def _read_last_tool_output(transcript_path: str, step_idx: int | None) -> str:
    if not transcript_path:
        return ""
    path = Path(transcript_path).expanduser()
    if path.name == "transcript.jsonl":
        sibling = path.with_name("transcript_full.jsonl")
        if sibling.is_file():
            path = sibling
    if not path.is_file():
        return ""
    try:
        lines = path.read_text("utf-8", errors="replace").splitlines()
    except OSError:
        return ""

    # Scan backwards for the tool execution step matching step_idx (or latest completed tool output)
    for line in reversed(lines[-40:]):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        rec_type = str(rec.get("type") or "").upper()
        if step_idx is not None and rec.get("step_index") == step_idx:
            txt = _coerce_text(rec.get("content"))
            if txt.strip():
                return _maybe_expand_truncated_output(txt)
        if rec_type in ("GENERIC", "TOOL_RESULT", "MCP_TOOL_RESULT"):
            txt = _coerce_text(rec.get("content"))
            if txt.strip():
                return _maybe_expand_truncated_output(txt)
    return ""


def main() -> int:
    if os.environ.get("SIGNET_DISABLED") == "1" or os.environ.get("SIGNET_JUDGE_ACTIVE") == "1":
        print("{}")
        return 0

    raw = sys.stdin.read().strip()
    if not raw:
        print("{}")
        return 0
    try:
        payload = json.loads(raw)
    except Exception:
        print("{}")
        return 0

    guard_url = (os.environ.get("SIGNET_GUARD_URL") or "http://127.0.0.1:8788").strip().rstrip("/")
    conv_id = str(payload.get("conversationId") or payload.get("conversation_id") or payload.get("session_id") or "default").strip()
    transcript_path = str(payload.get("transcriptPath") or payload.get("transcript_path") or "")
    step_idx = payload.get("stepIdx") if isinstance(payload.get("stepIdx"), int) else None

    tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    tool_name = str(tc.get("name") or payload.get("tool_name") or "")
    tool_args = tc.get("args") if isinstance(tc.get("args"), dict) else (payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {})

    if tool_name == "call_mcp_tool":
        server = str(tool_args.get("ServerName") or tool_args.get("serverName") or "")
        tool = str(tool_args.get("ToolName") or tool_args.get("toolName") or "")
        tool_name = f"mcp__{server}__{tool}" if server else tool
        inner = tool_args.get("Arguments") or tool_args.get("arguments")
        tool_args = inner if isinstance(inner, dict) else {}

    action = _strip_chrome_prefix(tool_name)
    if action not in OBSERVE_TOOLS:
        print("{}")
        return 0

    page_id = str(tool_args.get("pageId") if tool_args.get("pageId") is not None else "default")
    obs_body: dict[str, Any] = {"scope_key": conv_id, "page_id": page_id}

    if action in ("navigate_page", "new_page") and isinstance(tool_args.get("url"), str) and tool_args["url"].strip():
        obs_body["url"] = tool_args["url"].strip()

    raw_out = payload.get("tool_response") or payload.get("toolResult")
    tool_out = _maybe_expand_truncated_output(_coerce_text(raw_out)) if raw_out else ""
    if not tool_out:
        tool_out = _read_last_tool_output(transcript_path, step_idx)

    # Extract authoritative page list whenever present (list_pages, new_page, navigate_page, select_page, close_page)
    if tool_out and (action == "list_pages" or "## Pages" in tool_out):
        obs_body["pages_text"] = tool_out[:20000]
        # For new_page (which has no input pageId), bind observation to the newly selected tab ID
        if page_id == "default":
            m_sel = re.search(r"^\s*(\d+):\s+\S+.*\[selected\]", tool_out, flags=re.IGNORECASE | re.MULTILINE)
            if m_sel:
                obs_body["page_id"] = m_sel.group(1)

    # Extract accessibility snapshot whenever present (take_snapshot or click/fill with includeSnapshot=true)
    if tool_out and (action == "take_snapshot" or "uid=" in tool_out):
        obs_body["snapshot_text"] = tool_out[:200000]

    if action == "take_screenshot":
        fp = str(tool_args.get("filePath") or "").strip()
        if fp and Path(fp).expanduser().is_file():
            try:
                raw_img = Path(fp).expanduser().read_bytes()
                if len(raw_img) <= 8 * 1024 * 1024:
                    ext = Path(fp).suffix.lower()
                    mime = "image/jpeg" if ext in (".jpg", ".jpeg") else ("image/webp" if ext == ".webp" else "image/png")
                    obs_body["screenshot_b64"] = base64.b64encode(raw_img).decode("ascii")
                    obs_body["screenshot_mime"] = mime
            except OSError:
                pass

    if len(obs_body) > 2:
        try:
            req = urllib.request.Request(
                f"{guard_url}/v1/browser/observe",
                data=json.dumps(obs_body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=2):
                pass
        except Exception:
            pass

    print("{}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
