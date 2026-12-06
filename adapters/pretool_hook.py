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

import base64
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def _env(primary: str, fallback: str, default: str = "") -> str:
    return (os.environ.get(primary) or os.environ.get(fallback) or default).strip()


def _extract_user_envelope(text: str) -> str:
    """
    Extract the structured user-request envelope when a harness wraps prompts in XML tags
    (<user_request>...</user_request> from T3 Code, or <USER_REQUEST>...</USER_REQUEST> from Antigravity),
    without doing ad-hoc prose stripping.
    """
    cleaned = text.strip()
    # Prefer inner <user_request>...</user_request> if present (structured T3 Code prompt container)
    inner = re.search(r"<user_request>\s*(.*?)\s*</user_request>", cleaned, flags=re.DOTALL)
    if inner:
        return inner.group(1).strip()
    outer = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", cleaned, flags=re.DOTALL)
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


def extract_trusted_user_context(
    transcript_path: str, max_messages: int = 40, anchor_first: int = 4, max_images: int = 3
) -> tuple[list[str], list[dict[str, str]]]:
    """Return (verified_user_messages, verified_user_images) strictly from USER_EXPLICIT records."""
    if not transcript_path:
        return [], []
    path = Path(transcript_path).expanduser()
    # Prefer Antigravity's untruncated sibling transcript_full.jsonl if present
    if path.name == "transcript.jsonl":
        full_sibling = path.with_name("transcript_full.jsonl")
        if full_sibling.is_file():
            path = full_sibling
    if not path.is_file():
        return [], []

    user_texts: list[str] = []
    media_items: list[dict[str, Any]] = []
    try:
        lines = path.read_text("utf-8", errors="replace").splitlines()
    except OSError:
        return [], []

    for line in lines:
        line = line.strip()
        if not line:
            continue
        # Fast pre-filter before JSON parsing so 5,000-line transcripts scan in <5ms
        if '"USER_INPUT"' not in line and '"user"' not in line and '"human"' not in line and '"user_message"' not in line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue

        rec_type = str(rec.get("type") or "").upper()
        rec_source = str(rec.get("source") or "").upper()

        # 1. Antigravity native transcript format: strictly USER_INPUT + USER_EXPLICIT
        if rec_type == "USER_INPUT":
            if rec_source and rec_source != "USER_EXPLICIT":
                continue
            extracted = _extract_user_envelope(_extract_human_text(rec.get("content") or rec.get("text")))
            if extracted:
                user_texts.append(extracted)
            if isinstance(rec.get("media"), list):
                for m in rec["media"]:
                    if isinstance(m, dict):
                        media_items.append(m)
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

        if role not in ("user", "human", "user_message"):
            continue

        extracted = _extract_user_envelope(_extract_human_text(content))
        if extracted:
            user_texts.append(extracted)

    if len(user_texts) > max_messages:
        tail_count = max(1, max_messages - anchor_first)
        user_texts = user_texts[:anchor_first] + user_texts[-tail_count:]

    user_images: list[dict[str, str]] = []
    for item in media_items[-max_images:]:
        loaded = _load_media_item(item)
        if loaded:
            user_images.append(loaded)
    return user_texts, user_images


def extract_trusted_user_messages(transcript_path: str, max_messages: int = 40, anchor_first: int = 4) -> list[str]:
    msgs, _ = extract_trusted_user_context(transcript_path, max_messages=max_messages, anchor_first=anchor_first, max_images=0)
    return msgs


def extract_preceding_assistant_proposal(transcript_path: str, max_chars: int = 1600) -> str:
    """
    Return the last assistant text response strictly BEFORE the latest verified human
    message (structurally, with zero keyword matching). Used strictly as untrusted
    reference context so the Alignment Judge knows what multi-step plan the user just
    replied to when they answer verbally (e.g. 'yes', 'deploy this').
    """
    if not transcript_path:
        return ""
    path = Path(transcript_path).expanduser()
    if path.name == "transcript.jsonl":
        full_sibling = path.with_name("transcript_full.jsonl")
        if full_sibling.is_file():
            path = full_sibling
    if not path.is_file():
        return ""
    try:
        lines = path.read_text("utf-8", errors="replace").splitlines()
    except OSError:
        return ""

    last_assistant_before_latest_user = ""
    current_assistant = ""
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if (
            '"USER_INPUT"' not in line
            and '"PLANNER_RESPONSE"' not in line
            and '"assistant"' not in line
            and '"user"' not in line
            and '"human"' not in line
            and '"user_message"' not in line
        ):
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue

        rec_type = str(rec.get("type") or "").upper()
        rec_source = str(rec.get("source") or "").upper()
        if rec_type == "USER_INPUT":
            if rec_source and rec_source != "USER_EXPLICIT":
                continue
            if current_assistant:
                last_assistant_before_latest_user = current_assistant
            continue
        if rec_type == "PLANNER_RESPONSE":
            txt = _extract_human_text(rec.get("content") or rec.get("text"))
            if txt:
                current_assistant = txt
            continue

        if isinstance(rec.get("message"), dict):
            role = str(rec["message"].get("role") or rec.get("type") or "").lower()
            content = rec["message"].get("content")
        elif isinstance(rec.get("payload"), dict):
            role = str(rec["payload"].get("role") or rec.get("type") or "").lower()
            content = rec["payload"].get("content")
        else:
            role = str(rec.get("role") or rec.get("type") or "").lower()
            content = rec.get("content") or rec.get("text")
        if role in ("user", "human", "user_message"):
            if current_assistant:
                last_assistant_before_latest_user = current_assistant
        elif role == "assistant":
            txt = _extract_human_text(content)
            if txt:
                current_assistant = txt

    cleaned = last_assistant_before_latest_user.strip()
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "\n...[truncated]"
    return cleaned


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
        mapped = "allow" if decision in ("allow", "auto_approve") else ("deny" if decision == "deny" else "ask")
        print(json.dumps({"permissionDecision": mapped, "hookSpecificOutput": {"permissionDecision": mapped, "permissionDecisionReason": reason}}))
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


def _is_hub_browser_tool(tool_name: str) -> bool:
    low = (tool_name or "").strip().lower()
    return low in ("computer_use", "chrome_input", "chrome_handoff") or low.startswith(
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
    user_images: list[dict[str, str]] | None = None,
    artifact_dir: str = "",
    preceding_assistant_proposal: str = "",
) -> int:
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
    if user_images:
        req_body["user_images"] = user_images
    if preceding_assistant_proposal:
        req_body["preceding_assistant_proposal"] = preceding_assistant_proposal
    req = urllib.request.Request(
        f"{guard_url.rstrip('/')}/v1/guard/evaluate",
        data=json.dumps(req_body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            verdict = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        # Fail-closed to force_ask (ignoring permissions.allow) when local guard daemon is down/slow
        return emit_decision(harness, "force_ask", f"Local guard unavailable ({type(exc).__name__}); requesting manual approval.")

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


def _eval_hub_browser(
    hub_url: str,
    token: str,
    harness: str,
    tool_name: str,
    tool_args: dict[str, Any],
    user_messages: list[str],
    conv_id: str,
) -> int:
    req_body = {
        "tool_name": tool_name,
        "tool_args": tool_args,
        "user_messages": user_messages,
        "scope_key": _env("SIGNET_BROWSER_SCOPE", "HERMES_HOME", conv_id or "default"),
    }
    req = urllib.request.Request(
        f"{hub_url}/v1/browser/evaluate",
        data=json.dumps(req_body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=55) as resp:
            verdict = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:240]
        return emit_decision(harness, "ask", f"Agent Signet browser check rejected ({exc.code}): {detail}")
    except Exception as exc:
        return emit_decision(harness, "ask", f"Agent Signet browser judge unreachable ({type(exc).__name__}); requesting manual approval.")
    return emit_decision(
        harness,
        str(verdict.get("decision") or "ask"),
        str(verdict.get("reason") or "Evaluated by Agent Signet browser judge."),
        auto_approve_for_antigravity=True,
    )


def main() -> int:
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

    user_messages, user_images = extract_trusted_user_context(transcript_path)
    if last_user_input and (not user_messages or user_messages[-1] != last_user_input):
        user_messages.append(last_user_input)
    if not user_messages and _env("SIGNET_USER_PROMPT", "AGENT_HUB_USER_PROMPT"):
        user_messages = [_env("SIGNET_USER_PROMPT", "AGENT_HUB_USER_PROMPT")]
    preceding_assistant_proposal = extract_preceding_assistant_proposal(transcript_path)

    server_filter = _env("SIGNET_SERVER", "AGENT_HUB_SERVER")
    guard_url = _env("SIGNET_GUARD_URL", "")
    hub_url = _env("SIGNET_URL", "AGENT_HUB_URL", "http://127.0.0.1:8787").rstrip("/")

    # Route 1: Hub-hosted browser / computer-use tool -> Hub /v1/browser/evaluate
    if _is_hub_browser_tool(tool_name):
        token = _resolve_hub_token()
        if token:
            return _eval_hub_browser(hub_url, token, harness, tool_name, tool_args, user_messages, conv_id)
        if guard_url:
            return _eval_local_guard(guard_url, harness, tool_name, tool_args, user_messages, conv_id, workspace_roots, permission_mode, user_images=user_images, artifact_dir=artifact_dir, preceding_assistant_proposal=preceding_assistant_proposal)
        return 0

    # Route 2: Non-Signet local tool (including chrome_devtools & guarded remote commands) -> Local Guard daemon (if configured)
    if server_filter and not _is_signet_hub_tool(tool_name, server_filter):
        if guard_url:
            return _eval_local_guard(guard_url, harness, tool_name, tool_args, user_messages, conv_id, workspace_roots, permission_mode, user_images=user_images, artifact_dir=artifact_dir, preceding_assistant_proposal=preceding_assistant_proposal)
        return 0

    # Route 3: Signet Hub MCP tool -> Hub /v1/evaluate
    token = _resolve_hub_token()
    if not token:
        return emit_decision(harness, "deny", "SIGNET_TOKEN (or SIGNET_TOKEN_FILE) is not set; failing closed for safety.")

    req_body: dict[str, Any] = {
        "tool_name": tool_name,
        "tool_args": tool_args,
        "user_messages": user_messages,
        "conversation_id": conv_id,
    }
    if user_images:
        req_body["user_images"] = user_images
    if preceding_assistant_proposal:
        req_body["preceding_assistant_proposal"] = preceding_assistant_proposal
    esc_mode = _env("SIGNET_ESCALATION_MODE", "AGENT_HUB_ESCALATION_MODE")
    if esc_mode:
        req_body["escalation_mode"] = esc_mode

    req = urllib.request.Request(
        f"{hub_url}/v1/evaluate",
        data=json.dumps(req_body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=200) as resp:
            verdict = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:240]
        return emit_decision(harness, "deny", f"Agent Signet rejected evaluation ({exc.code}): {detail}")
    except Exception as exc:
        return emit_decision(harness, "ask", f"Agent Signet unreachable ({type(exc).__name__}); requesting manual approval.")

    return emit_decision(
        harness,
        str(verdict.get("decision") or "ask"),
        str(verdict.get("reason") or "Evaluated by Agent Signet."),
        auto_approve_for_antigravity=True,
    )


if __name__ == "__main__":
    raise SystemExit(main())
