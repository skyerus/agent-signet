"""Recover a pending Codex MCP call on the isolated host when no hook ticket arrived.

MCP metadata is a locator, never authority. Read only the host's session store,
require a completed UserMessage and a still-open tool item in the same active
turn, and leave authentication and the actual decision to the Hub.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sqlite3
import threading
from collections import OrderedDict
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

from .audio import (
    MAX_AUDIO_BYTES,
    extract_structured_audio_blocks,
    extract_t3_audio_attachments,
    load_and_prepare_audio_item,
)
from .host_auth import has_host_key
from .t3_lineage import (
    is_t3_agent_sender_message,
    merge_parent_and_child_context,
    resolve_t3_delegated_context,
)

_ROLLOUT_CACHE_LOCK = threading.Lock()
_ROLLOUT_CACHE: dict[tuple[str, str], tuple[str, tuple[int, int, int, int, bytes], Path]] = {}
_AUDIO_FILE_CACHE_LOCK = threading.Lock()
_AUDIO_FILE_CACHE: OrderedDict[tuple[str, int, int], tuple[str, str, bytes]] = OrderedDict()
_RUNNING_CELL_RE = re.compile(
    r"^Script running with cell ID ([A-Za-z0-9:_-]{1,64})\nWall time [0-9]+(?:\.[0-9]+)? seconds?\nOutput:(?:\n|$)"
)
_SYNTHETIC_WAKEUP_RE = re.compile(
    r'^(?:Delegated task finished\. Read the result with task_status\b|Delegated task "[^"\n]+" \[[A-Za-z0-9_ -]+\] in child thread \S+)'
)
_MAX_FORK_DEPTH = 8
_MAX_HISTORY_MESSAGES = 20
_ANCHOR_FIRST_MESSAGES = 4
_MAX_CODEX_AUDIO_REFS = 8
_MAX_CODEX_INLINE_AUDIO = 4
_MAX_PROPOSAL_CHARS = 1600
_DATA_IMAGE_URL_RE = re.compile(r"^data:(image/[a-z0-9.+-]+);base64,([A-Za-z0-9+/=\s]+)$", re.IGNORECASE)
_MAX_CODEX_INLINE_IMAGE_B64 = 4 * 1024 * 1024


def _extract_codex_inline_images(content: Any) -> list[dict[str, str]]:
    if not isinstance(content, list):
        return []
    images: list[dict[str, str]] = []
    for item in content:
        if not isinstance(item, dict):
            continue
        itype = str(item.get("type") or "").lower()
        if itype not in ("image", "input_image"):
            continue
        raw_url = item.get("image_url") or item.get("url")
        if isinstance(raw_url, dict):
            raw_url = raw_url.get("url")
        if not isinstance(raw_url, str):
            continue
        m = _DATA_IMAGE_URL_RE.match(raw_url.strip())
        if not m:
            continue
        b64 = re.sub(r"\s+", "", m.group(2))
        if b64 and len(b64) <= _MAX_CODEX_INLINE_IMAGE_B64:
            images.append({"mime_type": m.group(1).lower(), "data": b64})
    return images


def _is_synthetic_delegated_wakeup(text: str) -> bool:
    return bool(text and _SYNTHETIC_WAKEUP_RE.match(text.strip()))


def _extract_agent_message_text(content: Any) -> str:
    if not isinstance(content, list):
        return ""
    return "\n".join(
        v["text"]
        for v in content
        if isinstance(v, dict)
        and str(v.get("type") or "").lower() in ("text", "output_text")
        and isinstance(v.get("text"), str)
    ).strip()


def _load_cached_audio_item(item: dict[str, Any]) -> tuple[str, str, bytes] | None:
    """Load/compress/hash a trusted Codex audio attachment with in-process mtime/size caching."""
    if not isinstance(item, dict):
        return None
    if isinstance(item.get("data"), str) and item["data"].strip():
        return load_and_prepare_audio_item(item, max_bytes=MAX_AUDIO_BYTES, require_magic=False)
    uri = str(item.get("uri") or item.get("path") or "").strip()
    if uri.startswith("file://"):
        uri = uri[7:]
    if not uri:
        return None
    try:
        resolved = Path(uri).expanduser().resolve()
        st = resolved.stat()
    except OSError:
        return None
    if not resolved.is_file() or st.st_size <= 0 or st.st_size > MAX_AUDIO_BYTES:
        return None
    cache_key = (str(resolved), st.st_mtime_ns, st.st_size)
    with _AUDIO_FILE_CACHE_LOCK:
        hit = _AUDIO_FILE_CACHE.get(cache_key)
        if hit is not None:
            _AUDIO_FILE_CACHE.move_to_end(cache_key)
            return hit
    loaded = load_and_prepare_audio_item(
        {**item, "uri": str(resolved)},
        max_bytes=MAX_AUDIO_BYTES,
        require_magic=True,
    )
    if loaded is None:
        return None
    with _AUDIO_FILE_CACHE_LOCK:
        _AUDIO_FILE_CACHE[cache_key] = loaded
        _AUDIO_FILE_CACHE.move_to_end(cache_key)
        while len(_AUDIO_FILE_CACHE) > 64:
            _AUDIO_FILE_CACHE.popitem(last=False)
    return loaded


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


_SIGNET_EXECUTE_TOOL_NAMES = (
    "mcp__agent-signet__signet_execute",
    "mcp__agent_signet__signet_execute",
)


def _extract_codex_turn(
    path: Path,
    session: str,
    turn: str,
    item_id: str,
    call_id: str,
    code: str = "",
    *,
    names: tuple[str, ...] | None = None,
    arguments: dict[str, Any] | None = None,
    allow_exec: bool = False,
    root: Path | None = None,
    compact_history: bool = True,
) -> tuple[list[str], list[dict[str, Any]], str]:
    expected_names = names if names is not None else _SIGNET_EXECUTE_TOOL_NAMES
    expected_args = arguments if arguments is not None else {"code": code}
    history: list[tuple[str, list[dict[str, Any]]]] = []
    current_assistant = ""
    last_assistant_before_latest_user = ""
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
            return [], [], ""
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
                    return [], [], ""
                if item_type == "AgentMessage":
                    agent_text = _extract_agent_message_text(item.get("content"))
                    if agent_text:
                        current_assistant = agent_text[: max(_MAX_PROPOSAL_CHARS, 2000)]
                    continue
                if item_type != "UserMessage":
                    continue
                content = item.get("content")
                if not isinstance(content, list):
                    continue
                prompt = "\n".join(
                    v["text"]
                    for v in content
                    if isinstance(v, dict) and v.get("type") == "text" and isinstance(v.get("text"), str)
                ).strip()
                turn_audios = extract_structured_audio_blocks(content)
                if not turn_audios and prompt:
                    turn_audios = extract_t3_audio_attachments(prompt)

                # Synthetic delegated-task wakeups and T3 agent-authored inter-thread prompts must
                # never pollute verified human history, evict earlier voice notes, or overwrite
                # the preceding assistant proposal.
                if is_t3_agent_sender_message(prompt) or (not turn_audios and _is_synthetic_delegated_wakeup(prompt)):
                    if active == turn:
                        if pending or not history:
                            return [], [], ""
                        have_prompt = True
                    continue

                if not prompt and turn_audios:
                    prompt = "[Voice attachment]"
                if active == turn:
                    if pending or not prompt:
                        return [], [], ""
                    have_prompt = True
                if prompt:
                    if current_assistant:
                        last_assistant_before_latest_user = current_assistant
                        current_assistant = ""
                    history.append((prompt, turn_audios))
            elif kind == "response_item" and active == turn:
                if data.get("id") == item_id and have_prompt:
                    if pending:
                        return [], [], ""
                    if event == "custom_tool_call" and data.get("name") == "exec" and call_id.startswith("exec-"):
                        if isinstance(data.get("call_id"), str) and data["call_id"]:
                            pending = data["call_id"]
                            pending_is_exec = True
                            pending_cell_id = ""
                            pending_wait_calls.clear()
                    elif (
                        event == "function_call"
                        and data.get("call_id") == call_id
                        and data.get("name") in expected_names
                        and isinstance(data.get("arguments"), str)
                    ):
                        actual = json.loads(data["arguments"])
                        if isinstance(actual, dict) and all(actual.get(k) == v for k, v in expected_args.items()):
                            pending = data["call_id"]
                            pending_is_exec = False
                            pending_cell_id = ""
                            pending_wait_calls.clear()
                elif pending_cell_id and event == "function_call" and data.get("name") == "wait":
                    wait_cid = _wait_cell_id(data.get("arguments"))
                    if wait_cid is None:
                        return [], [], ""
                    if wait_cid == pending_cell_id:
                        wcall = data.get("call_id")
                        if not isinstance(wcall, str) or not wcall:
                            return [], [], ""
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
                    return [], [], ""
                if pending and event == "function_call_output":
                    out_call_id = data.get("call_id")
                    if not pending_is_exec and out_call_id == pending:
                        return [], [], ""
                    if pending_cell_id and out_call_id in pending_wait_calls:
                        pending_wait_calls.discard(out_call_id)
                        if _running_cell_id(data.get("output")) != pending_cell_id:
                            return [], [], ""
    if not (active == turn and have_prompt and pending and history):
        return [], [], ""
    if compact_history and len(history) > _MAX_HISTORY_MESSAGES:
        tail_count = _MAX_HISTORY_MESSAGES - _ANCHOR_FIRST_MESSAGES
        compacted = history[:_ANCHOR_FIRST_MESSAGES] + history[-tail_count:]
    else:
        compacted = history
    messages = [txt for txt, _ in compacted]
    positioned_audios: list[dict[str, Any]] = []
    for idx, (_, auds) in enumerate(compacted):
        for aud in auds:
            positioned_audios.append({**aud, "message_index": idx})
    cleaned_proposal = last_assistant_before_latest_user.strip()
    if len(cleaned_proposal) > _MAX_PROPOSAL_CHARS:
        cleaned_proposal = cleaned_proposal[:_MAX_PROPOSAL_CHARS] + "\n...[truncated]"
    return messages, positioned_audios, cleaned_proposal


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
    messages, _, _ = _extract_codex_turn(path, session, turn, item_id, call_id, code, allow_exec=allow_exec, root=root)
    return messages


def _prepare_codex_audio_fields(
    audio_items: list[dict[str, Any]],
    *,
    known_audio_hashes: set[str] | None = None,
    max_audio: int = _MAX_CODEX_AUDIO_REFS,
    max_inline_audio: int = _MAX_CODEX_INLINE_AUDIO,
) -> tuple[list[dict[str, str]], list[str], dict[str, int]]:
    """Prepare deduplicated, bounded `(user_audio, user_audio_refs, user_audio_positions)`."""
    if not audio_items:
        return [], [], {}
    known = {str(h).strip().lower() for h in (known_audio_hashes or ()) if str(h).strip()}
    # Deduplicate by SHA-256 while preserving chronological order (latest position wins if repeated)
    ordered: list[tuple[str, str, bytes, int]] = []
    idx_by_hash: dict[str, int] = {}
    for item in audio_items:
        msg_idx = item.get("message_index")
        if isinstance(msg_idx, bool) or not isinstance(msg_idx, int):
            continue
        loaded = _load_cached_audio_item(item)
        if loaded is None:
            continue
        digest, mime, raw_bytes = loaded
        if digest in idx_by_hash:
            pos_i = idx_by_hash[digest]
            prev_d, prev_m, prev_raw, _ = ordered[pos_i]
            ordered[pos_i] = (prev_d, prev_m, prev_raw, msg_idx)
        else:
            idx_by_hash[digest] = len(ordered)
            ordered.append((digest, mime, raw_bytes, msg_idx))
    if not ordered:
        return [], [], {}
    # Keep the newest `max_audio` voice attachments so Hub's ref cap never drops recent speech
    if len(ordered) > max_audio:
        ordered = ordered[-max_audio:]
    # If more than `max_inline_audio` items are uncached on a cold upload, keep only the newest
    # `max_inline_audio` uncached blobs so Hub's `raw_uaud[:4]` cap never drops the newest turn.
    uncached_digests = [d for d, _, _, _ in ordered if d not in known]
    allowed_uncached = set(uncached_digests[-max_inline_audio:]) if len(uncached_digests) > max_inline_audio else set(uncached_digests)

    inline_audio: list[dict[str, str]] = []
    audio_refs: list[str] = []
    audio_positions: dict[str, int] = {}
    for digest, mime, raw_bytes, msg_idx in ordered:
        if digest in known:
            audio_refs.append(digest)
            audio_positions[digest] = msg_idx
        elif digest in allowed_uncached:
            inline_audio.append({"mime_type": mime, "data": base64.b64encode(raw_bytes).decode("ascii")})
            audio_refs.append(digest)
            audio_positions[digest] = msg_idx
    return inline_audio, audio_refs, audio_positions


def _verify_codex_subagent_turn(
    path: Path,
    session: str,
    turn: str,
    item_id: str,
    call_id: str,
    code: str,
) -> tuple[bool, list[str], list[dict[str, Any]], str]:
    """
    Verify that a T3-delegated Codex subagent rollout (`thread_source == 'subagent'`) has an
    active, still-open pending Signet tool call `(turn, item_id, call_id, code)`. Also returns
    any genuine non-agent direct human turns recorded in the child rollout.
    """
    history: list[tuple[str, list[dict[str, Any]]]] = []
    current_assistant = ""
    last_assistant_before_latest_user = ""
    active = ""
    have_turn_input = False
    pending = ""
    pending_is_exec = False
    pending_cell_id = ""
    pending_wait_calls: set[str] = set()

    with path.open("rb") as stream:
        first = json.loads(stream.readline())
        source = first["payload"]
        if (
            first.get("type") != "session_meta"
            or source.get("id") != session
            or source.get("thread_source") != "subagent"
        ):
            return False, [], [], ""
        sess_src = source.get("source")
        if isinstance(sess_src, dict):
            return False, [], [], ""
        if str(sess_src or "").strip().lower() == "exec":
            return False, [], [], ""

        for line in stream:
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
                    have_turn_input = False
                    pending = ""
                    pending_is_exec = False
                    pending_cell_id = ""
                    pending_wait_calls.clear()
            elif kind == "event_msg" and event in ("task_complete", "turn_aborted"):
                active, have_turn_input, pending = "", False, ""
                pending_is_exec = False
                pending_cell_id = ""
                pending_wait_calls.clear()
            elif kind == "event_msg" and event == "item_completed":
                item = data.get("item", {})
                if data.get("thread_id") != session or data.get("turn_id") != active:
                    continue
                item_type = item.get("type")
                if item_type == "McpToolCall" and active == turn and item.get("id") == call_id:
                    return False, [], [], ""
                if item_type == "AgentMessage":
                    agent_text = _extract_agent_message_text(item.get("content"))
                    if agent_text:
                        current_assistant = agent_text[: max(_MAX_PROPOSAL_CHARS, 2000)]
                    continue
                if item_type != "UserMessage":
                    continue
                content = item.get("content")
                if not isinstance(content, list):
                    continue
                prompt = "\n".join(
                    v["text"]
                    for v in content
                    if isinstance(v, dict) and v.get("type") == "text" and isinstance(v.get("text"), str)
                ).strip()
                turn_audios = extract_structured_audio_blocks(content)
                if not turn_audios and prompt:
                    turn_audios = extract_t3_audio_attachments(prompt)
                if is_t3_agent_sender_message(prompt) or (not turn_audios and _is_synthetic_delegated_wakeup(prompt)):
                    if active == turn:
                        if pending:
                            return False, [], [], ""
                        have_turn_input = True
                    continue
                if not prompt and turn_audios:
                    prompt = "[Voice attachment]"
                if active == turn:
                    if pending or not prompt:
                        return False, [], [], ""
                    have_turn_input = True
                if prompt:
                    if current_assistant:
                        last_assistant_before_latest_user = current_assistant
                        current_assistant = ""
                    history.append((prompt, turn_audios))
            elif kind == "response_item" and active == turn:
                if data.get("id") == item_id and have_turn_input:
                    if pending:
                        return False, [], [], ""
                    if event == "custom_tool_call" and data.get("name") == "exec" and call_id.startswith("exec-"):
                        if isinstance(data.get("call_id"), str) and data["call_id"]:
                            pending = data["call_id"]
                            pending_is_exec = True
                            pending_cell_id = ""
                            pending_wait_calls.clear()
                    elif (
                        event == "function_call"
                        and data.get("call_id") == call_id
                        and data.get("name") in _SIGNET_EXECUTE_TOOL_NAMES
                        and isinstance(data.get("arguments"), str)
                    ):
                        actual = json.loads(data["arguments"])
                        if isinstance(actual, dict) and actual.get("code") == code:
                            pending = data["call_id"]
                            pending_is_exec = False
                            pending_cell_id = ""
                            pending_wait_calls.clear()
                elif pending_cell_id and event == "function_call" and data.get("name") == "wait":
                    wait_cid = _wait_cell_id(data.get("arguments"))
                    if wait_cid is None:
                        return False, [], [], ""
                    if wait_cid == pending_cell_id:
                        wcall = data.get("call_id")
                        if not isinstance(wcall, str) or not wcall:
                            return False, [], [], ""
                        pending_wait_calls.add(wcall)
                if pending and event == "custom_tool_call_output" and data.get("call_id") == pending:
                    if pending_is_exec and not pending_cell_id:
                        running_cid = _running_cell_id(data.get("output"))
                        if running_cid:
                            pending_cell_id = running_cid
                            continue
                    return False, [], [], ""
                if pending and event == "function_call_output":
                    out_call_id = data.get("call_id")
                    if not pending_is_exec and out_call_id == pending:
                        return False, [], [], ""
                    if pending_cell_id and out_call_id in pending_wait_calls:
                        pending_wait_calls.discard(out_call_id)
                        if _running_cell_id(data.get("output")) != pending_cell_id:
                            return False, [], [], ""

    if not (active == turn and have_turn_input and pending):
        return False, [], [], ""
    messages = [txt for txt, _ in history]
    positioned_audios: list[dict[str, Any]] = []
    for idx, (_, auds) in enumerate(history):
        for aud in auds:
            positioned_audios.append({**aud, "message_index": idx})
    cleaned_proposal = last_assistant_before_latest_user.strip()
    if len(cleaned_proposal) > _MAX_PROPOSAL_CHARS:
        cleaned_proposal = cleaned_proposal[:_MAX_PROPOSAL_CHARS] + "\n...[truncated]"
    return True, messages, positioned_audios, cleaned_proposal


def extract_codex_human_context(
    session: str,
    *,
    codex_home: Path | None = None,
    max_messages: int = _MAX_HISTORY_MESSAGES,
    anchor_first: int = _ANCHOR_FIRST_MESSAGES,
    max_images: int = 3,
    max_audio: int = _MAX_CODEX_AUDIO_REFS,
    max_proposal_chars: int = _MAX_PROPOSAL_CHARS,
) -> tuple[list[str], list[dict[str, Any]], str]:
    """
    Extract verified human messages, human audio/images, and preceding assistant proposal from an
    interactive root Codex rollout (never requiring an active Signet MCP call on the parent).
    """
    try:
        base_home = codex_home if codex_home is not None else Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
        root = base_home.expanduser().resolve(strict=True) / "sessions"
    except OSError:
        return [], [], ""
    path = _rollout(root, session)
    if path is None:
        return [], [], ""

    history: list[tuple[str, list[dict[str, Any]]]] = []
    image_items: list[dict[str, str]] = []
    current_assistant = ""
    last_assistant_before_latest_user = ""

    try:
        with path.open("rb") as stream:
            first_line = stream.readline()
            if not first_line:
                return [], [], ""
            first = json.loads(first_line)
            source = first.get("payload")
            if (
                first.get("type") != "session_meta"
                or not isinstance(source, dict)
                or source.get("id") != session
                or not _is_interactive_codex_source(source, allow_exec=False, root=root)
            ):
                return [], [], ""
            for line in stream:
                head = line[:260]
                if b'"event_msg"' not in head or b'"item_completed"' not in head:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get("type") != "event_msg":
                    continue
                data = rec.get("payload")
                if not isinstance(data, dict) or data.get("type") != "item_completed":
                    continue
                if data.get("thread_id") != session:
                    continue
                item = data.get("item")
                if not isinstance(item, dict):
                    continue
                item_type = item.get("type")
                if item_type == "AgentMessage":
                    agent_text = _extract_agent_message_text(item.get("content"))
                    if agent_text:
                        current_assistant = agent_text[: max(max_proposal_chars, 2000)]
                    continue
                if item_type != "UserMessage":
                    continue
                content = item.get("content")
                if not isinstance(content, list):
                    continue
                prompt = "\n".join(
                    v["text"]
                    for v in content
                    if isinstance(v, dict) and v.get("type") == "text" and isinstance(v.get("text"), str)
                ).strip()
                turn_audios = extract_structured_audio_blocks(content)
                if not turn_audios and prompt:
                    turn_audios = extract_t3_audio_attachments(prompt)
                turn_images = _extract_codex_inline_images(content)
                if is_t3_agent_sender_message(prompt) or (
                    not turn_audios and not turn_images and _is_synthetic_delegated_wakeup(prompt)
                ):
                    continue
                if not prompt and turn_audios:
                    prompt = "[Voice attachment]"
                elif not prompt and turn_images:
                    prompt = "[Image attachment]"
                if not prompt:
                    continue
                if current_assistant:
                    last_assistant_before_latest_user = current_assistant
                    current_assistant = ""
                history.append((prompt, turn_audios))
                if turn_images:
                    image_items.extend(turn_images)
    except (OSError, ValueError, TypeError, KeyError):
        return [], [], ""

    if not history:
        return [], [], ""

    if len(history) > max_messages:
        tail_count = max(1, max_messages - anchor_first)
        eff_anchor = max(0, max_messages - tail_count)
        compacted = history[:eff_anchor] + history[-tail_count:]
    else:
        compacted = history
    messages = [txt for txt, _ in compacted]
    positioned_audios: list[dict[str, Any]] = []
    for idx, (_, auds) in enumerate(compacted):
        for aud in auds:
            positioned_audios.append({**aud, "message_index": idx})
    cleaned_proposal = last_assistant_before_latest_user.strip()
    if len(cleaned_proposal) > max_proposal_chars:
        cleaned_proposal = cleaned_proposal[:max_proposal_chars] + "\n...[truncated]"
    media_items: list[dict[str, Any]] = (
        (image_items[-max_images:] if max_images > 0 else [])
        + (positioned_audios[-max_audio:] if max_audio > 0 else [])
    )
    return messages, media_items, cleaned_proposal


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
        allow_exec = os.environ.get("SIGNET_ALLOW_CODEX_EXEC", "").strip() == "1"
        messages, _, _ = _extract_codex_turn(
            path,
            session,
            turn,
            item,
            call,
            names=names,
            arguments=arguments,
            allow_exec=allow_exec,
            root=root,
            compact_history=False,
        )
        return messages
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return []


def codex_registration(
    meta: dict[str, Any],
    code: str,
    *,
    known_audio_hashes: set[str] | None = None,
) -> dict[str, Any] | None:
    """Called only by the protected bridge, with protocol metadata outside tool arguments."""
    if not has_host_key():
        return None
    inline_images: list[dict[str, str]] = []
    try:
        turn_meta = meta["x-codex-turn-metadata"]
        session, turn = meta["threadId"], turn_meta["turn_id"]
        item, call = meta["itemId"], meta["callId"]
        if not all(isinstance(v, str) and 0 < len(v) <= 160 for v in (session, turn, item, call)):
            return None
        thread_source = turn_meta["thread_source"]
        if (
            meta["sessionId"] != session
            or turn_meta["session_id"] != session
            or turn_meta["thread_id"] != session
            or thread_source not in ("user", "subagent")
        ):
            return None
        codex_home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").expanduser().resolve(strict=True)
        root = codex_home / "sessions"
        path = _rollout(root, session)
        if path is None:
            return None

        if thread_source == "subagent":
            ok, child_msgs, child_audios, child_proposal = _verify_codex_subagent_turn(
                path, session, turn, item, call, code
            )
            if not ok:
                return None
            delegated = resolve_t3_delegated_context(
                driver="codex",
                native_session_id=session,
                codex_home=codex_home,
                max_messages=_MAX_HISTORY_MESSAGES,
                anchor_first=_ANCHOR_FIRST_MESSAGES,
                max_images=2,
                max_audio=_MAX_CODEX_AUDIO_REFS,
                max_proposal_chars=_MAX_PROPOSAL_CHARS,
            )
            if delegated is None:
                return None
            _, root_msgs, root_media, root_proposal = delegated
            messages, merged_media, preceding_proposal = merge_parent_and_child_context(
                root_msgs,
                root_media,
                root_proposal,
                child_msgs,
                child_audios,
                child_proposal,
                max_messages=_MAX_HISTORY_MESSAGES,
                anchor_first=_ANCHOR_FIRST_MESSAGES,
                max_images=2,
                max_audio=_MAX_CODEX_AUDIO_REFS,
            )
            audio_items = [
                m
                for m in merged_media
                if isinstance(m, dict)
                and str(m.get("mime_type") or m.get("mimeType") or "").split(";", 1)[0].strip().lower().startswith("audio/")
            ]
            for m in merged_media:
                if not isinstance(m, dict):
                    continue
                mm = str(m.get("mime_type") or m.get("mimeType") or "").split(";", 1)[0].strip().lower()
                if mm.startswith("image/") and isinstance(m.get("data"), str) and 0 < len(m["data"]) <= _MAX_CODEX_INLINE_IMAGE_B64:
                    inline_images.append({"mime_type": mm, "data": m["data"].strip()})
            inline_images = inline_images[-2:]
        else:
            allow_exec = os.environ.get("SIGNET_ALLOW_CODEX_EXEC", "").strip() == "1"
            messages, audio_items, preceding_proposal = _extract_codex_turn(
                path, session, turn, item, call, code, allow_exec=allow_exec, root=root
            )
        if not messages:
            return None
        inline_audio, audio_refs, audio_positions = _prepare_codex_audio_fields(
            audio_items,
            known_audio_hashes=known_audio_hashes,
        )
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return None
    identity = json.dumps([session, turn, item, call, code], separators=(",", ":")).encode()
    reg: dict[str, Any] = {
        "tool_name": "signet_execute",
        "tool_args": {},
        "conversation_id": session,
        "execution_id": "call:" + hashlib.sha256(b"codex-mcp-v1\x00" + identity).hexdigest(),
        "user_messages": messages,
    }
    if preceding_proposal:
        reg["preceding_assistant_proposal"] = preceding_proposal
    if inline_images:
        reg["user_images"] = inline_images
    if inline_audio:
        reg["user_audio"] = inline_audio
    if audio_refs:
        reg["user_audio_refs"] = audio_refs
    if audio_positions and (inline_audio or audio_refs):
        reg["user_audio_positions"] = audio_positions
    return reg
