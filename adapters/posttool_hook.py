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

import argparse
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


OBSERVE_CUA_TOOLS = frozenset(
    {
        "get_window_state",
        "get_desktop_state",
        "get_browser_state",
        "get_accessibility_tree",
        "list_windows",
        "browser_prepare",
        "browser_navigate",
        "browser_click",
        "browser_type",
        "browser_select",
        "browser_pointer",
        "click",
        "double_click",
        "set_value",
        "type_text",
        "run_steps",
        "page",
        "zoom",
        "cua_observe",
        "cua_browser",
        "cua_desktop",
    }
)


def _strip_browser_prefix(name: str) -> tuple[str, str]:
    low = (name or "").strip().lower()
    for prefix in (
        "mcp_chrome_devtools_",
        "mcp__chrome_devtools__",
        "mcp_chrome-devtools_",
        "mcp__chrome-devtools__",
    ):
        if low.startswith(prefix):
            return "chrome_devtools", low[len(prefix) :]
    for prefix in (
        "mcp_cua_driver_",
        "mcp__cua_driver__",
        "mcp_cua-driver_",
        "mcp__cua-driver__",
        "mcp_cua_",
        "mcp__cua__",
        "mcp_riptide_hermes_browser_",
        "mcp__riptide_hermes_browser__",
    ):
        if low.startswith(prefix):
            return "cua_driver", low[len(prefix) :]
    if low in ("cua_observe", "cua_browser", "cua_desktop"):
        return "cua_driver", low
    return "", ""


def _strip_chrome_prefix(name: str) -> str:
    driver, action = _strip_browser_prefix(name)
    return action if driver == "chrome_devtools" else ""


def _extract_image_block(val: Any) -> tuple[str, str]:
    """Extract (base64_data, mime_type) from an MCP tool_response / content block if present."""
    if isinstance(val, list):
        for item in val:
            b64, mime = _extract_image_block(item)
            if b64:
                return b64, mime
    elif isinstance(val, dict):
        if val.get("type") == "image" and isinstance(val.get("data"), str) and val["data"].strip():
            return val["data"].strip(), str(val.get("mimeType") or val.get("mime_type") or "image/png")
        for key in ("content", "result", "output"):
            if key in val:
                b64, mime = _extract_image_block(val[key])
                if b64:
                    return b64, mime
    return "", ""


def _extract_cua_surface_id(tool_args: dict[str, Any]) -> str:
    tab_id = tool_args.get("tab_id")
    target_id = tool_args.get("target_id")
    if tab_id is not None and str(tab_id).strip():
        if target_id is not None and str(target_id).strip():
            return f"tab:{str(target_id).strip()}:{str(tab_id).strip()}"
        return f"tab:{str(tab_id).strip()}"
    target = tool_args.get("target")
    if isinstance(target, dict):
        kind = str(target.get("kind") or "").strip().lower()
        if kind == "window" and target.get("window_id") is not None and str(target.get("window_id")).strip():
            return f"win:{str(target['window_id']).strip()}"
        if kind == "desktop":
            return "desktop"
    if tool_args.get("window_id") is not None and str(tool_args.get("window_id")).strip():
        return f"win:{str(tool_args['window_id']).strip()}"
    if str(tool_args.get("scope") or "").strip().lower() == "desktop":
        return "desktop"
    return "default"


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
        if isinstance(val.get("structuredContent"), dict):
            return json.dumps(val["structuredContent"], ensure_ascii=True)
        for k in ("output", "text", "content", "result"):
            if k in val:
                txt = _coerce_text(val[k])
                if txt:
                    return txt
        if any(k in val for k in ("snapshot_id", "tree_markdown", "elements", "action_refs", "browser_state", "observation", "observe")):
            return json.dumps(val, ensure_ascii=True)
    return ""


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


def _maybe_read_snapshot_file(file_path: str) -> str:
    fp = (file_path or "").strip()
    if not fp:
        return ""
    p = Path(fp).expanduser()
    try:
        if p.is_file() and p.stat().st_size <= 2 * 1024 * 1024:
            text = p.read_text("utf-8", errors="replace")
            if "uid=" in text:
                return text[:200000]
    except OSError:
        pass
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
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                return fh.read(200000)
    except OSError:
        pass
    return text


def _read_tail_lines(path: Path, max_lines: int = 40, tail_bytes: int = 512 * 1024) -> list[str]:
    """Read only the tail of a potentially multi-MB JSONL transcript by seeking from EOF."""
    try:
        size = path.stat().st_size
        if size <= 0:
            return []
        if size <= tail_bytes:
            return path.read_text("utf-8", errors="replace").splitlines()[-max_lines:]
        with path.open("rb") as fh:
            fh.seek(max(0, size - tail_bytes))
            chunk = fh.read()
        # Drop the partial first line after seeking into the middle of the file
        nl = chunk.find(b"\n")
        if nl != -1:
            chunk = chunk[nl + 1 :]
        lines = chunk.decode("utf-8", errors="replace").splitlines()
        return lines[-max_lines:]
    except OSError:
        return []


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
    lines = _read_tail_lines(path, max_lines=40)

    # Scan backwards for the tool execution step matching step_idx (or latest completed tool output)
    for line in reversed(lines):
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


def _apply_cli_overrides(argv: list[str] | None = None) -> None:
    """Apply optional CLI flags onto os.environ for cross-platform hooks (e.g., Windows cmd/PowerShell)."""
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--guard-url", default="")
    ns, _ = parser.parse_known_args(sys.argv[1:] if argv is None else argv)
    if ns.guard_url:
        os.environ["SIGNET_GUARD_URL"] = ns.guard_url


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdin, sys.stdout):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass
    _apply_cli_overrides(argv)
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

    driver, action = _strip_browser_prefix(tool_name)
    if driver == "chrome_devtools":
        if action not in OBSERVE_TOOLS:
            print("{}")
            return 0
    elif driver == "cua_driver":
        if action not in OBSERVE_CUA_TOOLS:
            print("{}")
            return 0
    else:
        print("{}")
        return 0

    if driver == "cua_driver":
        page_id = _extract_cua_surface_id(tool_args)
    else:
        page_id = _normalize_page_id(tool_args.get("pageId"))
    obs_body: dict[str, Any] = {"scope_key": conv_id, "page_id": page_id}

    if action in ("navigate_page", "new_page", "browser_navigate") and isinstance(tool_args.get("url"), str) and tool_args["url"].strip():
        obs_body["url"] = tool_args["url"].strip()

    raw_out = (
        payload.get("tool_response")
        or payload.get("toolResult")
        or payload.get("tool_result")
        or payload.get("toolOutput")
        or payload.get("result")
        or payload.get("output")
        or tc.get("result")
    )
    tool_out = _maybe_expand_truncated_output(_coerce_text(raw_out)) if raw_out else ""
    if not tool_out:
        tool_out = _read_last_tool_output(transcript_path, step_idx)

    if driver == "cua_driver":
        if tool_out and tool_out.lstrip().startswith("{"):
            obs_body["cua_observation"] = tool_out[:250000]
        elif tool_out:
            obs_body["snapshot_text"] = tool_out[:200000]
        img_b64, img_mime = _extract_image_block(raw_out)
        if img_b64:
            obs_body["screenshot_b64"] = img_b64
            obs_body["screenshot_mime"] = img_mime
    else:
        # Extract authoritative page list whenever present (list_pages, new_page, navigate_page, select_page, close_page)
        if tool_out and (action == "list_pages" or "## Pages" in tool_out):
            obs_body["pages_text"] = tool_out[:20000]
            # For new_page (which has no input pageId), bind observation to the newly selected tab ID
            if page_id == "default":
                m_sel = re.search(r"^\s*(\d+):\s+\S+.*\[selected\]", tool_out, flags=re.IGNORECASE | re.MULTILINE)
                if m_sel:
                    obs_body["page_id"] = m_sel.group(1)

        # Extract accessibility snapshot whenever present (take_snapshot, filePath snapshot, or click/fill with includeSnapshot=true)
        snap_text = ""
        if action == "take_snapshot" and isinstance(tool_args.get("filePath"), str) and tool_args["filePath"].strip():
            snap_text = _maybe_read_snapshot_file(tool_args["filePath"])
        if not snap_text and tool_out and (action == "take_snapshot" or "uid=" in tool_out):
            snap_text = tool_out[:200000]
        if snap_text:
            obs_body["snapshot_text"] = snap_text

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
