"""Recover a pending Codex MCP call on the isolated host when no hook ticket arrived.

MCP metadata is a locator, never authority. Read only the host's session store,
require a completed UserMessage and a still-open tool item in the same active
turn, and leave authentication and the actual decision to the Hub.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID


def _rollout(root: Path, session: str) -> Path | None:
    # Codex creates UUIDv7 thread IDs. Account for local-time filename dates.
    uid = UUID(session)
    if uid.version != 7 or str(uid) != session:
        return None
    date = datetime.fromtimestamp((uid.int >> 80) / 1000, timezone.utc).date()
    candidates = []
    for offset in (0, -1, 1):
        directory = root / (date + timedelta(days=offset)).strftime("%Y/%m/%d")
        candidates.extend(directory.glob(f"rollout-*-{session}.jsonl"))
    if len(candidates) != 1:
        return None
    path = candidates[0]
    if path.resolve(strict=True) != path or not path.is_file():
        return None
    return path


def _messages(
    path: Path, session: str, turn: str, item_id: str, call_id: str,
    names: tuple[str, ...], arguments: dict[str, str],
) -> list[str]:
    history: deque[str] = deque(maxlen=12)
    active = ""
    have_prompt = False
    pending = ""
    with path.open("rb") as stream:
        first = json.loads(stream.readline())
        source = first["payload"]
        if first["type"] != "session_meta" or source["id"] != session or source.get("thread_source") != "user":
            return []
        for line in stream:
            # Long sessions contain large binary tool outputs. Never read these
            # as instructions. Only the harness's user event is prompt evidence.
            if not any(tag in line[:160] for tag in (b'"event_msg"', b'"turn_context"', b'"response_item"')):
                continue
            if b'"response_item"' in line[:160] and b"_call" not in line[:260]:
                continue
            rec = json.loads(line)
            kind, data = rec["type"], rec["payload"]
            event = data.get("type")
            if kind == "turn_context" or (kind == "event_msg" and event == "task_started"):
                active = data.get("turn_id")
                if active != turn:
                    have_prompt = False
                    pending = ""
            elif kind == "event_msg" and event in ("task_complete", "turn_aborted"):
                active, have_prompt, pending = "", False, ""
            elif kind == "event_msg" and event == "item_completed":
                item = data.get("item", {})
                if (
                    item.get("type") != "UserMessage"
                    or data.get("thread_id") != session
                    or data.get("turn_id") != active
                ):
                    continue
                prompt = "\n".join(v["text"] for v in item["content"] if v.get("type") == "text").strip()
                if active == turn:
                    if pending or not prompt:
                        return []
                    have_prompt = True
                if prompt:
                    history.append(prompt)
            elif kind == "response_item" and active == turn:
                if data.get("id") == item_id and have_prompt:
                    if pending:
                        return []
                    if event == "custom_tool_call" and data["name"] == "exec" and call_id.startswith("exec-"):
                        pending = data["call_id"]
                    elif (
                        event == "function_call"
                        and data["call_id"] == call_id
                        and data["name"] in names
                    ):
                        actual = json.loads(data["arguments"])
                        if all(actual.get(k) == v for k, v in arguments.items()):
                            pending = data["call_id"]
                if (
                    pending
                    and event in ("custom_tool_call_output", "function_call_output")
                    and data.get("call_id") == pending
                ):
                    return []
    return list(history) if active == turn and have_prompt and pending else []


def active_call(meta: dict[str, Any], names: tuple[str, ...], arguments: dict[str, str]) -> list[str]:
    """Resolve a pending call from harness metadata, never from the tool's own arguments."""
    try:
        turn_meta = meta["x-codex-turn-metadata"]
        session, turn = meta["threadId"], turn_meta["turn_id"]
        item, call = meta["itemId"], meta["callId"]
        if not all(isinstance(v, str) and 0 < len(v) <= 160 for v in (session, turn, item, call)):
            return []
        if (
            meta["sessionId"] != session
            or turn_meta["session_id"] != session
            or turn_meta["thread_id"] != session
            or turn_meta["thread_source"] != "user"
        ):
            return []
        root = (
            Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").expanduser().resolve(strict=True)
            / "sessions"
        )
        path = _rollout(root, session)
        if path is None:
            return []
        return _messages(path, session, turn, item, call, names, arguments)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return []


def codex_registration(meta: dict[str, Any], code: str) -> dict[str, Any] | None:
    """Called only by the protected bridge, with protocol metadata outside tool arguments."""
    if not os.environ.get("SIGNET_HOST_KEY_FILE"):
        return None
    names = ("mcp__agent-signet__signet_execute", "mcp__agent_signet__signet_execute")
    messages = active_call(meta, names, {"code": code})
    if not messages:
        return None
    session, turn = meta["threadId"], meta["x-codex-turn-metadata"]["turn_id"]
    item, call = meta["itemId"], meta["callId"]
    identity = json.dumps([session, turn, item, call, code], separators=(",", ":")).encode()
    return {
        "tool_name": "signet_execute",
        "tool_args": {},
        "conversation_id": session,
        "execution_id": "call:" + hashlib.sha256(b"codex-mcp-v1\x00" + identity).hexdigest(),
        "user_messages": messages,
    }
