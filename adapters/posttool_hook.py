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

import os
import sys

if __name__ == "__main__" and (
    os.environ.get("SIGNET_DISABLED") == "1"
    or os.environ.get("SIGNET_JUDGE_ACTIVE") == "1"
):
    print("{}")
    raise SystemExit(0)

import json
import re


def __getattr__(name: str) -> Any:
    if name == "urllib":
        import urllib.request

        globals()["urllib"] = sys.modules["urllib"]
        return sys.modules["urllib"]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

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
        "drag",
        "hover",
        "wait_for",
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
        "browser_batch",
        "browser_tabs",
        "click",
        "double_click",
        "right_click",
        "set_value",
        "type_text",
        "run_steps",
        "verify_state",
        "page",
        "zoom",
        "cua_observe",
        "cua_browser",
        "cua_desktop",
    }
)

_A11Y_UID_LINE_RE = re.compile(r"^\s*(?:[-*]\s+)?uid=[A-Za-z0-9_:-]+\s+[A-Za-z0-9_-]+", re.MULTILINE)
_CUA_JSON_MARKERS = (
    '"snapshot_id"',
    '"tree_markdown"',
    '"action_refs"',
    '"content_refs"',
    '"browser_state"',
    '"window_state"',
    '"element_token"',
    '"window_id"',
    '"target_id"',
    '"tab_id"',
    '"screenshot_file_path"',
)
_SENSITIVE_PATH_FRAGMENTS = (
    "/.ssh/",
    "/.ssh",
    "/.aws/",
    "/.aws",
    "/.gnupg/",
    "/.agent-signet/",
    "/etc/passwd",
    "/etc/shadow",
    "/.git-credentials",
)
_SENSITIVE_PATH_SUFFIXES = (".env", ".pem", ".key", ".p12", ".pfx")
_IMAGE_EXT_MIME = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
}


def _is_safe_artifact_path(path_str: str) -> bool:
    raw = (path_str or "").strip()
    if not raw:
        return False
    norm = os.path.expanduser(raw).replace("\\", "/").lower()
    for frag in _SENSITIVE_PATH_FRAGMENTS:
        if frag in norm or norm.endswith(frag.rstrip("/")):
            return False
    base = norm.rsplit("/", 1)[-1]
    if base.startswith(".env") or any(base.endswith(suf) for suf in _SENSITIVE_PATH_SUFFIXES):
        return False
    return True


def _has_a11y_snapshot_lines(text: str) -> bool:
    return bool(text and _A11Y_UID_LINE_RE.search(text))


def _extract_json_object_text(text: str) -> str:
    """Strip Antigravity Created At / Completed At headers and return a JSON object string if present."""
    raw = (text or "").strip()
    if not raw:
        return ""
    if raw.startswith("{"):
        return raw
    lines = raw.splitlines()
    idx = 0
    while idx < len(lines):
        stripped = lines[idx].strip()
        if not stripped:
            idx += 1
            continue
        low = stripped.lower()
        if (
            low.startswith("created at:")
            or low.startswith("completed at:")
            or low.startswith("command exited with code")
            or low == "command output:"
            or low == "output:"
        ):
            idx += 1
            continue
        break
    if idx < len(lines):
        rem = "\n".join(lines[idx:]).lstrip()
        if rem.startswith("{"):
            return rem
    for i, line in enumerate(lines[:16]):
        if line.lstrip().startswith("{"):
            cand = "\n".join(lines[i:]).strip()
            if cand.startswith("{"):
                return cand
    return ""


def _read_image_file_b64(file_path: str, max_bytes: int = 8 * 1024 * 1024) -> tuple[str, str]:
    import base64
    from pathlib import Path

    fp = (file_path or "").strip()
    if not fp or not _is_safe_artifact_path(fp):
        return "", ""
    p = Path(fp).expanduser()
    mime = _IMAGE_EXT_MIME.get(p.suffix.lower(), "")
    if not mime:
        return "", ""
    try:
        if p.is_file() and 0 < p.stat().st_size <= max_bytes:
            return base64.b64encode(p.read_bytes()).decode("ascii"), mime
    except OSError:
        pass
    return "", ""


_POSTTOOL_CHROME_RE = re.compile(
    r"^(?:mcp__(?:chrome[_-]devtools)(?:[_-][0-9a-f]{6,16})?__|mcp_(?:chrome[_-]devtools)(?:[_-][0-9a-f]{8,16})?_)(.+)$",
    re.IGNORECASE,
)
_POSTTOOL_CUA_RE = re.compile(
    r"^(?:mcp__(?:cua[_-]driver|cua|riptide[_-]hermes[_-]browser)(?:[_-][0-9a-f]{6,16})?__|mcp_(?:cua[_-]driver|cua|riptide[_-]hermes[_-]browser)(?:[_-][0-9a-f]{8,16})?_)(.+)$",
    re.IGNORECASE,
)


def _strip_browser_prefix(name: str) -> tuple[str, str]:
    low = (name or "").strip().lower()
    m = _POSTTOOL_CHROME_RE.match(low)
    if m is not None:
        return "chrome_devtools", m.group(1)
    m = _POSTTOOL_CUA_RE.match(low)
    if m is not None:
        return "cua_driver", m.group(1)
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
    if isinstance(tool_args.get("steps"), list):
        for step in tool_args["steps"]:
            if not isinstance(step, dict):
                continue
            step_args = step.get("args") if isinstance(step.get("args"), dict) else step
            if step_args.get("tab_id") is not None and str(step_args.get("tab_id")).strip():
                if step_args.get("target_id") is not None and str(step_args.get("target_id")).strip():
                    return f"tab:{str(step_args['target_id']).strip()}:{str(step_args['tab_id']).strip()}"
                return f"tab:{str(step_args['tab_id']).strip()}"
            if step_args.get("window_id") is not None and str(step_args.get("window_id")).strip():
                return f"win:{str(step_args['window_id']).strip()}"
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
    from pathlib import Path

    fp = (file_path or "").strip()
    if not fp or not _is_safe_artifact_path(fp):
        return ""
    p = Path(fp).expanduser()
    try:
        if p.is_file() and p.stat().st_size <= 4 * 1024 * 1024:
            text = p.read_text("utf-8", errors="replace")
            if _has_a11y_snapshot_lines(text):
                return text[:1000000]
    except OSError:
        pass
    return ""


def _maybe_expand_truncated_output(text: str) -> str:
    """If a harness truncated a large snapshot or CUA JSON to an output file on disk, read the full file."""
    if not text:
        return text
    # Inspect only leading non-DOM header lines so webpage DOM text cannot trigger arbitrary file reads.
    header_lines: list[str] = []
    for ln in text.splitlines()[:12]:
        if _A11Y_UID_LINE_RE.match(ln):
            break
        header_lines.append(ln)
    header = "\n".join(header_lines)
    if not header:
        return text

    candidates: list[tuple[str, bool]] = []
    m_file = re.search(r"file://(/[^\s\"'<>]+?\.(?:txt|json|md|log))", header, flags=re.IGNORECASE)
    if m_file and ("truncated" in header.lower() or "full output" in header.lower() or "output.txt" in m_file.group(1).lower()):
        candidates.append((m_file.group(1), True))
    m_saved = re.search(r"Saved snapshot to\s+([^\s\"'<>]+)", header)
    if m_saved:
        candidates.append((m_saved.group(1).rstrip(".,;"), False))

    for raw_path, allow_any_structured in candidates:
        if not _is_safe_artifact_path(raw_path):
            continue
        from pathlib import Path

        p = Path(raw_path).expanduser()
        try:
            if not p.is_file() or p.stat().st_size > 4 * 1024 * 1024:
                continue
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                loaded = fh.read(1000000)
        except OSError:
            continue
        if _has_a11y_snapshot_lines(loaded):
            return loaded
        if allow_any_structured:
            json_txt = _extract_json_object_text(loaded)
            if json_txt and any(mk in json_txt for mk in _CUA_JSON_MARKERS):
                return json_txt
            if "## Pages" in loaded:
                return loaded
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


def _extract_transcript_record_tool_output(rec: dict[str, Any]) -> tuple[str, str, str]:
    """Return (text, img_b64, img_mime) from a tool-result transcript record (never user/assistant prose)."""
    rec_type = str(rec.get("type") or "").upper()
    role = str(rec.get("role") or "").lower()
    payload_obj = rec.get("payload") if isinstance(rec.get("payload"), dict) else None
    payload_type = str(payload_obj.get("type") or "").lower() if payload_obj else ""

    if rec_type in ("GENERIC", "TOOL_RESULT", "MCP_TOOL_RESULT"):
        content = rec.get("content")
        img_b64, img_mime = _extract_image_block(content)
        if not img_b64 and isinstance(rec.get("media"), list):
            for m in rec["media"]:
                if isinstance(m, dict) and str(m.get("mime_type") or m.get("mimeType") or "").lower().startswith("image/"):
                    if isinstance(m.get("data"), str) and m["data"].strip():
                        img_b64 = m["data"].strip()
                        img_mime = str(m.get("mime_type") or m.get("mimeType") or "image/png")
                        break
                    uri = str(m.get("uri") or m.get("path") or "").strip()
                    if uri.startswith("file://"):
                        uri = uri[7:]
                    if uri:
                        img_b64, img_mime = _read_image_file_b64(uri)
                        if img_b64:
                            break
        return _coerce_text(content), img_b64, img_mime

    if payload_type in ("function_call_output", "custom_tool_call_output") and payload_obj is not None:
        out_val = payload_obj.get("output")
        img_b64, img_mime = _extract_image_block(out_val)
        return _coerce_text(out_val), img_b64, img_mime

    if role == "tool":
        content = rec.get("content")
        img_b64, img_mime = _extract_image_block(content)
        return _coerce_text(content), img_b64, img_mime

    # Claude Code JSONL embeds tool_result blocks inside user message content lists
    msg = rec.get("message") if isinstance(rec.get("message"), dict) else None
    msg_content = msg.get("content") if isinstance(msg, dict) else None
    if isinstance(msg_content, list):
        texts: list[str] = []
        found_b64, found_mime = "", ""
        for item in msg_content:
            if isinstance(item, dict) and str(item.get("type") or "").lower() == "tool_result":
                t = _coerce_text(item.get("content"))
                if t:
                    texts.append(t)
                if not found_b64:
                    found_b64, found_mime = _extract_image_block(item.get("content"))
        if texts or found_b64:
            return "\n".join(texts), found_b64, found_mime

    return "", "", ""


def _read_last_tool_output_and_image(transcript_path: str, step_idx: int | None) -> tuple[str, str, str]:
    if not transcript_path:
        return "", "", ""
    from pathlib import Path

    path = Path(transcript_path).expanduser()
    if path.name == "transcript.jsonl":
        sibling = path.with_name("transcript_full.jsonl")
        if sibling.is_file():
            path = sibling
    if not path.is_file():
        return "", "", ""
    lines = _read_tail_lines(path, max_lines=60, tail_bytes=2 * 1024 * 1024)

    fallback: tuple[str, str, str] | None = None
    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if not isinstance(rec, dict):
            continue
        if step_idx is not None and rec.get("step_index") == step_idx:
            txt, img_b64, img_mime = _extract_transcript_record_tool_output(rec)
            if not txt and not img_b64:
                txt = _coerce_text(rec.get("content"))
                img_b64, img_mime = _extract_image_block(rec.get("content"))
            if txt.strip() or img_b64:
                return (_maybe_expand_truncated_output(txt) if txt.strip() else ""), img_b64, img_mime
        txt, img_b64, img_mime = _extract_transcript_record_tool_output(rec)
        if (txt.strip() or img_b64) and fallback is None:
            fallback = (_maybe_expand_truncated_output(txt) if txt.strip() else ""), img_b64, img_mime
            if step_idx is None:
                return fallback
    return fallback if fallback is not None else ("", "", "")


def _read_last_tool_output(transcript_path: str, step_idx: int | None) -> str:
    txt, _, _ = _read_last_tool_output_and_image(transcript_path, step_idx)
    return txt


def _apply_cli_overrides(argv: list[str] | None = None) -> None:
    """Apply optional CLI flags onto os.environ for cross-platform hooks (e.g., Windows cmd/PowerShell)."""
    args = sys.argv[1:] if argv is None else argv
    if not args:
        return
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--guard-url" and i + 1 < len(args):
            if args[i + 1]:
                os.environ["SIGNET_GUARD_URL"] = args[i + 1]
            i += 2
            continue
        if tok.startswith("--guard-url="):
            val = tok.split("=", 1)[1]
            if val:
                os.environ["SIGNET_GUARD_URL"] = val
        i += 1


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
    img_b64, img_mime = _extract_image_block(raw_out) if raw_out else ("", "")
    if not tool_out or (not img_b64 and action in ("take_screenshot", "get_window_state", "get_desktop_state", "get_browser_state", "zoom", "cua_observe")):
        t_out, t_img_b64, t_img_mime = _read_last_tool_output_and_image(transcript_path, step_idx)
        if not tool_out:
            tool_out = t_out
        if not img_b64 and t_img_b64:
            img_b64, img_mime = t_img_b64, t_img_mime

    if driver == "cua_driver":
        json_out = _extract_json_object_text(tool_out) if tool_out else ""
        if json_out:
            obs_body["cua_observation"] = json_out[:500000]
            if not img_b64:
                m_sfp = re.search(r'"screenshot_file_path"\s*:\s*"((?:[^"\\]|\\.)+)"', json_out[:8000])
                if m_sfp:
                    sfp = m_sfp.group(1).replace('\\"', '"').replace("\\\\", "\\")
                    img_b64, img_mime = _read_image_file_b64(sfp)
        elif tool_out:
            obs_body["snapshot_text"] = tool_out[:500000]
        if not img_b64 and isinstance(tool_args.get("screenshot_out_file"), str) and tool_args["screenshot_out_file"].strip():
            img_b64, img_mime = _read_image_file_b64(tool_args["screenshot_out_file"])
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
        if not snap_text and tool_out and (action == "take_snapshot" or _has_a11y_snapshot_lines(tool_out)):
            snap_text = tool_out[:1000000]
        if snap_text:
            obs_body["snapshot_text"] = snap_text

        if action == "take_screenshot":
            if not img_b64:
                fp = str(tool_args.get("filePath") or "").strip()
                if fp:
                    img_b64, img_mime = _read_image_file_b64(fp)
            if not img_b64 and tool_out:
                m_ss = re.search(r"Saved screenshot to\s+([^\s\"'<>]+)", tool_out[:2000])
                if m_ss:
                    img_b64, img_mime = _read_image_file_b64(m_ss.group(1).rstrip(".,;"))
            if img_b64:
                obs_body["screenshot_b64"] = img_b64
                obs_body["screenshot_mime"] = img_mime

    if len(obs_body) > 2:
        try:
            import urllib.request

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
