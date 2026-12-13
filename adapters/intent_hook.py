#!/usr/bin/env python3
"""
Agent Signet — Zero-dependency Ingress Prompt Hook for Codex (`UserPromptSubmit`, `Stop`)
and Antigravity (`PreInvocation`, `Stop`).

Pushes verified human prompts and mid-turn steering messages directly into the Hub's
append-only SHA-256-chained Conversation Ledger (`/v1/intent/append`) as soon as they
enter the harness, and closes turns on `Stop` (`/v1/intent/close-turn`).

Security properties:
  - Requires `SIGNET_HOST_KEY_FILE` (fails safe as no-op when unconfigured).
  - Never appends prompts from subagent conversations (`conversationId != rootConversationId`
    or Codex `subAgent` / `exec` sessions); instead links child sessions to their root human
    session via `/v1/intent/link-subagent`.
  - Always emits strict schema-valid JSON (`{}` for Antigravity/Codex observer events).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def _ensure_src_path() -> None:
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)


def _env(primary: str, fallback: str = "", default: str = "") -> str:
    return (os.environ.get(primary) or (os.environ.get(fallback) if fallback else "") or default).strip()


def _resolve_hub_token() -> str:
    _ensure_src_path()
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


def _post_signed(hub_url: str, path: str, token: str, payload: dict[str, Any]) -> dict[str, Any]:
    _ensure_src_path()
    from agent_signet.host_auth import host_headers

    data = json.dumps(payload, ensure_ascii=True).encode("utf-8")
    req = urllib.request.Request(
        hub_url.rstrip("/") + path,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            **host_headers(path, data),
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _extract_envelope(text: str) -> str:
    from adapters.pretool_hook import _extract_user_envelope  # type: ignore

    return _extract_user_envelope(text)


def _read_codex_session_source(transcript_path: str, session_id: str) -> tuple[str, str]:
    """Return `(thread_source, source)` from line 1 of a Codex rollout file."""
    if not transcript_path:
        return "", ""
    p = Path(transcript_path).expanduser()
    if not p.is_file():
        return "", ""
    try:
        with p.open("r", encoding="utf-8", errors="replace") as f:
            first = json.loads(f.readline())
        if first.get("type") != "session_meta":
            return "", ""
        meta = first.get("payload") or {}
        if session_id and meta.get("id") != session_id:
            return "", ""
        raw_src = meta.get("source")
        if isinstance(raw_src, dict):
            src = "subagent" if ("subAgent" in raw_src or "subagent" in raw_src) else ""
        else:
            src = str(raw_src or "").strip().lower()
        return str(meta.get("thread_source") or "").strip().lower(), src
    except Exception:
        return "", ""


def _read_antigravity_user_messages(transcript_path: str) -> list[str]:
    if not transcript_path:
        return []
    path = Path(transcript_path).expanduser()
    if path.name == "transcript.jsonl":
        full_sibling = path.with_name("transcript_full.jsonl")
        if full_sibling.is_file():
            path = full_sibling
    if not path.is_file():
        return []
    root_dir = str(Path(__file__).resolve().parents[1])
    if root_dir not in sys.path:
        sys.path.insert(0, root_dir)
    from adapters.pretool_hook import extract_trusted_user_messages

    return extract_trusted_user_messages(str(path), max_messages=60, anchor_first=4)


def process_event(payload: dict[str, Any], *, hub_url: str, token: str) -> dict[str, Any]:
    """Handle one Codex or Antigravity lifecycle event. Returns status dict."""
    event = str(payload.get("hookEventName") or payload.get("hook_event_name") or "").strip()
    harness = _env("SIGNET_HARNESS", "AGENT_HUB_HARNESS").lower()
    if not harness:
        harness = "antigravity" if ("hookEventName" in payload or "conversationId" in payload) else "codex"

    session_id = str(payload.get("conversationId") or payload.get("conversation_id") or payload.get("session_id") or "").strip()
    turn_id = str(payload.get("turn_id") or payload.get("turnId") or "").strip()
    transcript_path = str(payload.get("transcriptPath") or payload.get("transcript_path") or "").strip()

    if not session_id:
        return {"skipped": "missing_session_id"}

    if event == "Stop":
        return _post_signed(hub_url, "/v1/intent/close-turn", token, {"session_id": session_id, "turn_id": turn_id})

    # Antigravity PreInvocation
    if harness == "antigravity" or event == "PreInvocation":
        root_id = str(
            payload.get("rootConversationId")
            or payload.get("parentConversationId")
            or os.environ.get("ANTIGRAVITY_ROOT_CONVERSATION_ID")
            or ""
        ).strip()
        if root_id and root_id != session_id:
            return _post_signed(
                hub_url,
                "/v1/intent/link-subagent",
                token,
                {"session_id": session_id, "root_session_id": root_id, "harness": "antigravity"},
            )

        msgs = _read_antigravity_user_messages(transcript_path)
        raw_last = str(payload.get("lastUserInput") or "").strip()
        if raw_last:
            root_dir = str(Path(__file__).resolve().parents[1])
            if root_dir not in sys.path:
                sys.path.insert(0, root_dir)
            from adapters.pretool_hook import _extract_user_envelope

            cleaned_last = _extract_user_envelope(raw_last)
            if cleaned_last and (not msgs or msgs[-1] != cleaned_last):
                msgs.append(cleaned_last)
        if not msgs:
            return {"skipped": "no_user_messages"}

        # Append monotonically; Hub deduplicates identical trailing entries on repeated invocations.
        inv_num = payload.get("invocationNum")
        effective_turn = turn_id or f"inv-{len(msgs)}"
        return _post_signed(
            hub_url,
            "/v1/intent/append",
            token,
            {
                "session_id": session_id,
                "turn_id": effective_turn,
                "prompts": msgs,
                "source": "user_explicit",
                "harness": "antigravity",
                "invocation_num": inv_num,
            },
        )

    # Codex UserPromptSubmit
    if event == "UserPromptSubmit" or harness == "codex":
        thread_source, sess_source = _read_codex_session_source(transcript_path, session_id)
        allow_exec = os.environ.get("SIGNET_ALLOW_CODEX_EXEC", "").strip() == "1"
        if thread_source and thread_source != "user":
            return {"rejected": f"non_user_thread_source:{thread_source}"}
        if sess_source.startswith("subagent") or (sess_source == "exec" and not allow_exec):
            return {"rejected": f"non_human_source:{sess_source}"}

        raw_prompt = str(payload.get("prompt") or payload.get("user_prompt") or payload.get("input") or "").strip()
        if not raw_prompt:
            return {"skipped": "empty_prompt"}
        return _post_signed(
            hub_url,
            "/v1/intent/append",
            token,
            {
                "session_id": session_id,
                "turn_id": turn_id,
                "text": raw_prompt,
                "source": sess_source or "cli",
                "harness": "codex",
            },
        )

    return {"skipped": f"unhandled_event:{event}"}


def _apply_cli_overrides(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--hub-url", default="")
    parser.add_argument("--keychain", default="")
    parser.add_argument("--token-file", default="")
    parser.add_argument("--host-key-file", default="")
    ns, _ = parser.parse_known_args(sys.argv[1:] if argv is None else argv)
    mapping = {
        "SIGNET_URL": ns.hub_url,
        "SIGNET_TOKEN_KEYCHAIN": ns.keychain,
        "SIGNET_TOKEN_FILE": ns.token_file,
        "SIGNET_HOST_KEY_FILE": ns.host_key_file,
    }
    for env_key, val in mapping.items():
        if val:
            os.environ[env_key] = val


def main(argv: list[str] | None = None) -> int:
    _apply_cli_overrides(argv)
    if os.environ.get("SIGNET_DISABLED") == "1" or os.environ.get("SIGNET_JUDGE_ACTIVE") == "1":
        print("{}")
        return 0
    if not os.environ.get("SIGNET_HOST_KEY_FILE"):
        print("{}")
        return 0

    raw = sys.stdin.read().strip()
    if not raw:
        print("{}")
        return 0
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            print("{}")
            return 0
    except Exception:
        print("{}")
        return 0

    # Fast skip unhandled events BEFORE resolving OS Keychain token (avoids spawning /usr/bin/security)
    ev_name = str(payload.get("hook_event_name") or payload.get("event") or payload.get("hookEventName") or "").strip()
    if ev_name and ev_name not in ("PreInvocation", "UserPromptSubmit", "Stop", "PostInvocation", "TurnEnd", "turn_end"):
        print("{}")
        return 0

    token = _resolve_hub_token()
    if not token:
        print("{}")
        return 0
    hub_url = _env("SIGNET_URL", "AGENT_HUB_URL", "http://127.0.0.1:8787")
    try:
        process_event(payload, hub_url=hub_url, token=token)
    except Exception:
        # Observer hooks must never crash or corrupt the harness turn; Hub enforces fail-closed at write time.
        pass
    print("{}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
