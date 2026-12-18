"""Recover a pending Codex MCP call on the isolated host when no hook ticket arrived.

MCP metadata is a locator, never authority. Read only the host's session store,
require a completed UserMessage and a still-open tool item in the same active
turn, and leave authentication and the actual decision to the Hub.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
from collections import deque
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

from .host_auth import has_host_key

_ROLLOUT_CACHE_LOCK = threading.Lock()
_ROLLOUT_CACHE: dict[tuple[str, str], tuple[str, tuple[int, int, int, int, bytes], Path]] = {}
_RUNNING_CELL_RE = re.compile(
    r"^Script running with cell ID ([A-Za-z0-9:_-]{1,64})\nWall time [0-9]+(?:\.[0-9]+)? seconds?\nOutput:(?:\n|$)"
)
_MAX_FORK_DEPTH = 8


def _running_cell_id(output: Any) -> str:
    """Return the cell ID when a Codex Code Mode output header indicates an in-flight yield."""
    if isinstance(output, str):
        header = output
    elif (
        isinstance(output, list)
        and output
        and isinstance(output[0], dict)
        and output[0].get("type") == "input_text"
        and isinstance(output[0].get("text"), str)
    ):
        header = output[0]["text"]
    else:
        return ""
    match = _RUNNING_CELL_RE.match(header)
    return match.group(1) if match else ""


def _wait_cell_id(arguments: Any) -> str | None:
    """Parse a Codex `wait` function_call's target cell_id; return None if malformed."""
    if not isinstance(arguments, str):
        return None
    try:
        parsed = json.loads(arguments)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    raw = parsed.get("cell_id")
    if isinstance(raw, str):
        return raw
    if isinstance(raw, int) and not isinstance(raw, bool):
        return str(raw)
    return ""


def _rollout(root: Path, session: str) -> Path | None:
    # Codex creates UUIDv7 thread IDs. Account for local-time filename dates.
    try:
        uid = UUID(session)
    except (ValueError, TypeError, AttributeError):
        return None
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
            idx_st = index.stat()
            with index.open("rb") as idx_fh:
                # SQLite header bytes 24..28 hold the big-endian file change counter incremented on every commit,
                # avoiding stale hits when rapid writes land within the same coarse OS mtime tick (e.g. Linux ext4).
                idx_chg = idx_fh.read(28)[24:28]
            wal_path = Path(str(index) + "-wal")
            if wal_path.is_file():
                wal_st = wal_path.stat()
                idx_stamp = (idx_st.st_mtime_ns, idx_st.st_size, wal_st.st_mtime_ns, wal_st.st_size, idx_chg)
            else:
                idx_stamp = (idx_st.st_mtime_ns, idx_st.st_size, 0, 0, idx_chg)
            cache_key = (str(root), session)
            with _ROLLOUT_CACHE_LOCK:
                hit = _ROLLOUT_CACHE.get(cache_key)
                if hit is not None and hit[0] == str(index) and hit[1] == idx_stamp and hit[2].is_file():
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
                _ROLLOUT_CACHE[cache_key] = (str(index), idx_stamp, path)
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


def _is_interactive_codex_source(
    meta_payload: dict[str, Any],
    *,
    allow_exec: bool = False,
    root: Path | None = None,
    _seen: set[str] | None = None,
) -> bool:
    """Reject non-interactive `codex exec` and `subAgent` sessions unless explicitly opted in."""
    thread_source = meta_payload.get("thread_source")
    if thread_source != "user":
        # Codex omits `thread_source` in session_meta on forked user threads (`forked_from_id`).
        # Accept only when the parent thread in the host's rollout store is a verified user thread.
        parent_id = meta_payload.get("forked_from_id")
        if thread_source is not None or not isinstance(parent_id, str) or root is None:
            return False
        seen = set(_seen) if _seen is not None else set()
        cur_id = meta_payload.get("id")
        if isinstance(cur_id, str):
            seen.add(cur_id)
        if parent_id in seen or len(seen) > _MAX_FORK_DEPTH:
            return False
        parent_path = _rollout(root, parent_id)
        if parent_path is None:
            return False
        try:
            with parent_path.open("rb") as parent_stream:
                parent_first = json.loads(parent_stream.readline())
        except (OSError, ValueError):
            return False
        if not isinstance(parent_first, dict) or parent_first.get("type") != "session_meta":
            return False
        parent_payload = parent_first.get("payload")
        if not isinstance(parent_payload, dict) or parent_payload.get("id") != parent_id:
            return False
        if not _is_interactive_codex_source(parent_payload, allow_exec=allow_exec, root=root, _seen=seen):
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
    path: Path,
    session: str,
    turn: str,
    item_id: str,
    call_id: str,
    code: str,
    *,
    allow_exec: bool = False,
    root: Path | None = None,
) -> list[str]:
    history: deque[str] = deque(maxlen=12)
    active = ""
    have_prompt = False
    pending = ""
    pending_is_exec = False
    pending_cell_id = ""
    pending_wait_calls: set[str] = set()
    with path.open("rb") as stream:
        first = json.loads(stream.readline())
        source = first["payload"]
        if (
            first["type"] != "session_meta"
            or source["id"] != session
            or not _is_interactive_codex_source(source, allow_exec=allow_exec, root=root)
        ):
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
                    pending_is_exec = False
                    pending_cell_id = ""
                    pending_wait_calls.clear()
            elif kind == "event_msg" and event in ("task_complete", "turn_aborted"):
                active, have_prompt, pending = "", False, ""
                pending_is_exec = False
                pending_cell_id = ""
                pending_wait_calls.clear()
            elif kind == "event_msg" and event == "item_completed":
                item = data.get("item", {})
                if data.get("thread_id") != session or data.get("turn_id") != active:
                    continue
                item_type = item.get("type")
                if item_type == "McpToolCall" and active == turn and item.get("id") == call_id:
                    return []
                if item_type != "UserMessage":
                    continue
                prompt = "\n".join(
                    v["text"]
                    for v in item["content"]
                    if isinstance(v, dict) and v.get("type") == "text" and isinstance(v.get("text"), str)
                ).strip()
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
                    if event == "custom_tool_call" and data.get("name") == "exec" and call_id.startswith("exec-"):
                        if isinstance(data.get("call_id"), str) and data["call_id"]:
                            pending = data["call_id"]
                            pending_is_exec = True
                            pending_cell_id = ""
                            pending_wait_calls.clear()
                    elif (
                        event == "function_call"
                        and data.get("call_id") == call_id
                        and data.get("name")
                        in ("mcp__agent-signet__signet_execute", "mcp__agent_signet__signet_execute")
                        and isinstance(data.get("arguments"), str)
                        and json.loads(data["arguments"]).get("code") == code
                    ):
                        pending = data["call_id"]
                        pending_is_exec = False
                        pending_cell_id = ""
                        pending_wait_calls.clear()
                elif pending_cell_id and event == "function_call" and data.get("name") == "wait":
                    wait_cid = _wait_cell_id(data.get("arguments"))
                    if wait_cid is None:
                        return []
                    if wait_cid == pending_cell_id:
                        wcall = data.get("call_id")
                        if not isinstance(wcall, str) or not wcall:
                            return []
                        pending_wait_calls.add(wcall)
                if pending and event == "custom_tool_call_output" and data.get("call_id") == pending:
                    # A Codex Code Mode `exec` cell can yield while still running (for example,
                    # `// @exec: {"yield_time_ms": 1000}` during Guardian review or a slow step).
                    # Keep the cell open only when Codex's own output header proves it is still running.
                    if pending_is_exec and not pending_cell_id:
                        running_cid = _running_cell_id(data.get("output"))
                        if running_cid:
                            pending_cell_id = running_cid
                            continue
                    return []
                if pending and event == "function_call_output":
                    out_call_id = data.get("call_id")
                    if not pending_is_exec and out_call_id == pending:
                        return []
                    if pending_cell_id and out_call_id in pending_wait_calls:
                        pending_wait_calls.discard(out_call_id)
                        if _running_cell_id(data.get("output")) != pending_cell_id:
                            return []
    return list(history) if active == turn and have_prompt and pending else []


def codex_registration(meta: dict[str, Any], code: str) -> dict[str, Any] | None:
    """Called only by the protected bridge, with protocol metadata outside tool arguments."""
    if not has_host_key():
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
        messages = _messages(path, session, turn, item, call, code, allow_exec=allow_exec, root=root)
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
