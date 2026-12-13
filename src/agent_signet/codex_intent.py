"""Recover a pending Codex MCP call on the isolated host when no hook ticket arrived.

MCP metadata is a locator, never authority. Read only the host's session store,
require a completed UserMessage and a still-open tool item in the same active
turn, and leave authentication and the actual decision to the Hub.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from collections import deque
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

_ROLLOUT_CACHE_LOCK = threading.Lock()
_ROLLOUT_CACHE: dict[tuple[str, str], tuple[str, int, Path]] = {}


def _rollout(root: Path, session: str) -> Path | None:
    # Codex creates UUIDv7 thread IDs. Account for local-time filename dates.
    uid = UUID(session)
    if uid.version != 7 or str(uid) != session:
        return None
    # Resumed threads can have several branches. Only Codex knows which
    # one is active. Never guess by mtime or fall back to an old open item
    # if an index exists but its entry cannot be verified.
    indexes = [p for p in root.parent.glob("state_*.sqlite") if p.stem[6:].isdecimal()]
    if indexes:
        index = max(indexes, key=lambda p: int(p.stem[6:]))
        try:
            if index.is_symlink() or not index.is_file():
                return None
            idx_mtime = index.stat().st_mtime_ns
            wal_path = Path(str(index) + "-wal")
            if wal_path.is_file():
                idx_mtime ^= wal_path.stat().st_mtime_ns
            cache_key = (str(root), session)
            with _ROLLOUT_CACHE_LOCK:
                hit = _ROLLOUT_CACHE.get(cache_key)
                if hit is not None and hit[0] == str(index) and hit[1] == idx_mtime and hit[2].is_file():
                    return hit[2]
            with closing(sqlite3.connect(index.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
                db.execute("PRAGMA trusted_schema = OFF")
                row = db.execute("SELECT rollout_path FROM threads WHERE id = ?", (session,)).fetchone()
            if not row or not isinstance(row[0], str):
                return None
            path = Path(row[0])
            if not path.is_relative_to(root) or path.resolve(strict=True) != path or not path.is_file():
                return None
            if not path.name.startswith("rollout-") or path.suffix != ".jsonl":
                return None
            if not path.stem.endswith("-" + session):
                prefix, _, suffix = path.stem.rpartition("_")
                part = UUID(suffix)
                if not prefix.endswith("-" + session) or part.version != 7 or str(part) != suffix:
                    return None
            with _ROLLOUT_CACHE_LOCK:
                if len(_ROLLOUT_CACHE) > 64:
                    _ROLLOUT_CACHE.clear()
                _ROLLOUT_CACHE[cache_key] = (str(index), idx_mtime, path)
            return path
        except (OSError, RuntimeError, ValueError, sqlite3.Error):
            return None

    # Legacy file-only Codex homes have a single dated rollout.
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


def _is_interactive_codex_source(meta_payload: dict[str, Any], *, allow_exec: bool = False) -> bool:
    """Reject non-interactive `codex exec` and `subAgent` sessions unless explicitly opted in."""
    if meta_payload.get("thread_source") != "user":
        return False
    sess_source = meta_payload.get("source")
    if sess_source is None:
        return True  # Older synthetic fixtures without a `source` field
    if isinstance(sess_source, dict):
        if "subAgent" in sess_source or "subagent" in sess_source:
            return False
        return False
    norm = str(sess_source).strip().lower()
    if norm.startswith("subagent"):
        return False
    if norm == "exec":
        return allow_exec
    return norm in ("cli", "vscode", "appserver")


def _messages(
    path: Path, session: str, turn: str, item_id: str, call_id: str, code: str, *, allow_exec: bool = False
) -> list[str]:
    history: deque[str] = deque(maxlen=12)
    active = ""
    have_prompt = False
    pending = ""
    with path.open("rb") as stream:
        first = json.loads(stream.readline())
        source = first["payload"]
        if first["type"] != "session_meta" or source["id"] != session or not _is_interactive_codex_source(source, allow_exec=allow_exec):
            return []
        for line in stream:
            # Long sessions contain large binary tool outputs. Never read these
            # as instructions. Only the harness's user event is prompt evidence.
            head = line[:260]
            if b'"turn_context"' in head:
                pass
            elif b'"event_msg"' in head:
                if (
                    b'"task_started"' not in head
                    and b'"task_complete"' not in head
                    and b'"turn_aborted"' not in head
                    and b'"item_completed"' not in head
                ):
                    continue
            elif b'"response_item"' in head:
                # Skip all response_items outside the target turn, and skip giant tool outputs unless awaiting pending call
                if active != turn:
                    continue
                if b'"function_call"' not in head and b'"custom_tool_call"' not in head:
                    if not (pending and (b'"function_call_output"' in head or b'"custom_tool_call_output"' in head)):
                        continue
            else:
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
                        and data["name"]
                        in ("mcp__agent-signet__signet_execute", "mcp__agent_signet__signet_execute")
                        and json.loads(data["arguments"]).get("code") == code
                    ):
                        pending = data["call_id"]
                if (
                    pending
                    and event in ("custom_tool_call_output", "function_call_output")
                    and data.get("call_id") == pending
                ):
                    return []
    return list(history) if active == turn and have_prompt and pending else []


def codex_registration(meta: dict[str, Any], code: str) -> dict[str, Any] | None:
    """Called only by the protected bridge, with protocol metadata outside tool arguments."""
    if not os.environ.get("SIGNET_HOST_KEY_FILE"):
        return None
    try:
        turn_meta = meta["x-codex-turn-metadata"]
        session, turn = meta["threadId"], turn_meta["turn_id"]
        item, call = meta["itemId"], meta["callId"]
        if not all(isinstance(v, str) and 0 < len(v) <= 160 for v in (session, turn, item, call)):
            return None
        if (
            meta["sessionId"] != session
            or turn_meta["session_id"] != session
            or turn_meta["thread_id"] != session
            or turn_meta["thread_source"] != "user"
        ):
            return None
        root = (
            Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").expanduser().resolve(strict=True)
            / "sessions"
        )
        path = _rollout(root, session)
        if path is None:
            return None
        allow_exec = os.environ.get("SIGNET_ALLOW_CODEX_EXEC", "").strip() == "1"
        messages = _messages(path, session, turn, item, call, code, allow_exec=allow_exec)
        if not messages:
            return None
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return None
    identity = json.dumps([session, turn, item, call, code], separators=(",", ":")).encode()
    return {
        "tool_name": "signet_execute",
        "tool_args": {},
        "conversation_id": session,
        "execution_id": "call:" + hashlib.sha256(b"codex-mcp-v1\x00" + identity).hexdigest(),
        "user_messages": messages,
    }
