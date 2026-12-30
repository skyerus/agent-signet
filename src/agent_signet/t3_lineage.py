"""Host-verified T3 Code delegated subagent lineage & root human context resolution.

Security invariants:
  - NEVER trust delegated agent prompt text (such as `[T3 Code: the agent in T3 thread "..."
    sent this message, not the user.]`) as human `USER_EXPLICIT` authority, and NEVER parse
    or trust a parent thread ID from prompt text.
  - Resolve parent lineage ONLY via read-only inspection (`mode=ro`, `PRAGMA trusted_schema = OFF`)
    of host-local `~/.t3/userdata/statev2.sqlite` keyed strictly by the harness's own native
    session/conversation UUID.
  - Fail closed on symlinks, missing/ambiguous rows, dead/completed child delegations,
    cycles/depth > 4, archived/deleted/system/scheduled root threads, or missing native
    human transcripts.
  - Extract ONLY verified human messages, human audio/images, and the preceding assistant
    proposal from the root thread's native host transcript (Codex rollout or Antigravity
    `transcript_full.jsonl` / `transcript.jsonl`).
"""

from __future__ import annotations

import os
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

_MAX_PARENT_HOPS = 4
_HUMAN_CREATION_SOURCES = frozenset({"web", "mobile", "desktop", "cli"})
_AUTOMATED_CREATION_SOURCES = frozenset({"scheduled", "cron", "webhook"})
_AUTOMATED_MSG_PREFIXES = (
    "scheduled-task-message:",
    "scheduled-task:",
    "message:scheduled",
    "scheduled:",
    "message:cron",
    "message:webhook",
)
_ALLOWED_SERVER_WAKEUP_PREFIXES = ("message:thread:", "message:restart-continuation:")
_ALLOWED_PROVIDER_WAKEUP_PREFIXES = ("message:thread:",)
_ALLOWED_PROVIDER_WAKEUP_KINDS = frozenset({"background_task"})
_MAX_SUBAGENT_STEP0_LINE_BYTES = 2 * 1024 * 1024

_T3_AGENT_SENDER_RE = re.compile(
    r'^\[T3 Code:\s+the agent in T3 thread "[^"\n]{1,256}" sent this message,\s+not the user\.\](?:\s|$)'
)
_SYNTHETIC_DELEGATED_WAKEUP_RE = re.compile(
    r'^(?:Delegated task "[^"\n]+" \[[A-Za-z0-9_ -]+\] in child thread \S+|Delegated task finished\. Read the result with task_status\b)'
)
_USER_REQ_INNER_RE = re.compile(r"<user_request>\s*(.*?)\s*</user_request>", flags=re.DOTALL)
_USER_REQ_OUTER_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", flags=re.DOTALL)
_HEX_DIR_RE = re.compile(r"^[0-9a-f]{16,128}$")
_AGY_SYS_MSG_SENDER_RE = re.compile(r"\[Message\]\s+[^\n]*?\bsender=([0-9a-fA-F-]{36})\b")


@dataclass(frozen=True)
class T3DelegatedParent:
    child_thread_id: str
    child_provider_thread_id: str
    root_thread_id: str
    root_provider_thread_id: str
    root_driver: str
    root_native_id: str
    hop_count: int


def is_t3_agent_sender_message(text: str) -> bool:
    """Return True for T3 Code agent-authored inter-thread/delegation prompts (never human intent)."""
    return bool(text and _T3_AGENT_SENDER_RE.match(text.strip()))


def is_synthetic_delegated_wakeup(text: str) -> bool:
    """Return True for synthetic T3 Code child-completion wakeups (never human intent)."""
    return bool(text and _SYNTHETIC_DELEGATED_WAKEUP_RE.match(text.strip()))


def _canonical_uuid(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    try:
        parsed = UUID(s)
    except (ValueError, TypeError, AttributeError):
        return ""
    if str(parsed) != s.lower():
        return ""
    return str(parsed)


def extract_antigravity_brain_session_id(transcript_path: str) -> str:
    """Extract canonical Antigravity conversation UUID from a `.../brain/<uuid>/.system_generated/logs/...` path."""
    if not transcript_path:
        return ""
    try:
        parts = Path(transcript_path).expanduser().parts
    except Exception:
        return ""
    for idx in range(len(parts) - 3):
        if parts[idx] == "brain" and parts[idx + 2] == ".system_generated" and parts[idx + 3] == "logs":
            return _canonical_uuid(parts[idx + 1])
    return ""


def _resolve_t3_userdata_dir(userdata_dir: Path | None = None) -> Path | None:
    if userdata_dir is not None:
        base = userdata_dir.expanduser()
    else:
        env_dir = (os.environ.get("SIGNET_T3_USERDATA_DIR") or "").strip()
        base = Path(env_dir).expanduser() if env_dir else (Path.home() / ".t3" / "userdata")
    try:
        resolved = base.resolve(strict=True)
    except OSError:
        return None
    if not resolved.is_dir():
        return None
    return resolved


def _open_t3_state_db(userdata_dir: Path | None = None) -> tuple[Path, sqlite3.Connection] | None:
    base = _resolve_t3_userdata_dir(userdata_dir)
    if base is None:
        return None
    db_path = base / "statev2.sqlite"
    try:
        if db_path.is_symlink() or not db_path.is_file() or db_path.resolve(strict=True) != db_path:
            return None
        conn = sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=1.0)
        conn.execute("PRAGMA trusted_schema = OFF")
        return base, conn
    except (OSError, RuntimeError, ValueError, sqlite3.Error):
        return None


def _parse_json_dict(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, str) or not raw:
        return {}
    import json

    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def _is_automated_message_id(msg_id: str) -> bool:
    low = (msg_id or "").strip().lower()
    return bool(low and low.startswith(_AUTOMATED_MSG_PREFIXES))


def _is_allowed_agent_wakeup(trig_msg_id: str, m_payload: dict[str, Any]) -> bool:
    """Return True only for T3 internal wakeup/continuation messages (never external/inter-thread/MCP prompts)."""
    if str(m_payload.get("senderThreadId") or "").strip():
        return False
    m_src = str(m_payload.get("creationSource") or "").strip().lower()
    if m_src == "server":
        return trig_msg_id.startswith(_ALLOWED_SERVER_WAKEUP_PREFIXES)
    if m_src == "provider":
        if not trig_msg_id.startswith(_ALLOWED_PROVIDER_WAKEUP_PREFIXES):
            return False
        notif = m_payload.get("notification")
        source = notif.get("source") if isinstance(notif, dict) else None
        kind = str(source.get("kind") or "").strip().lower() if isinstance(source, dict) else ""
        return kind in _ALLOWED_PROVIDER_WAKEUP_KINDS
    return False


def _extract_antigravity_subagent_sender(transcript_path: Path) -> str:
    """Return canonical sender UUID from a native Antigravity subagent's step-0 SYSTEM_MESSAGE, or ''."""
    import json

    try:
        if transcript_path.is_symlink() or not transcript_path.is_file():
            return ""
        with transcript_path.open("rb") as fh:
            first_line = fh.readline(_MAX_SUBAGENT_STEP0_LINE_BYTES)
    except OSError:
        return ""
    if not first_line:
        return ""
    try:
        rec = json.loads(first_line.decode("utf-8", errors="replace"))
    except ValueError:
        return ""
    if not isinstance(rec, dict):
        return ""
    if rec.get("step_index") != 0:
        return ""
    if str(rec.get("source") or "").upper() != "SYSTEM":
        return ""
    if str(rec.get("type") or "").upper() != "SYSTEM_MESSAGE":
        return ""
    content = rec.get("content")
    if not isinstance(content, str) or not content:
        return ""
    m = _AGY_SYS_MSG_SENDER_RE.search(content[:2048])
    return _canonical_uuid(m.group(1)) if m else ""


def _verify_antigravity_parent_spawned_child(
    parent_brain_dir: Path,
    child_native_id: str,
    expected_child_logs_dir: Path,
) -> bool:
    """Verify the sibling parent Antigravity brain's runtime transcript spawned `child_native_id`."""
    import json

    try:
        if parent_brain_dir.is_symlink() or not parent_brain_dir.is_dir():
            return False
        logs_dir = parent_brain_dir / ".system_generated" / "logs"
        if logs_dir.is_symlink() or not logs_dir.is_dir():
            return False
        parent_logs: list[Path] = []
        for fname in ("transcript.jsonl", "transcript_full.jsonl"):
            cand = logs_dir / fname
            if not cand.is_symlink() and cand.is_file() and cand.resolve(strict=True) == cand:
                parent_logs.append(cand)
        if not parent_logs:
            return False
    except OSError:
        return False

    needle_id = child_native_id.encode("ascii")
    needle_hdr = b"Created the following subagent:"
    decoder = json.JSONDecoder()
    for parent_log in parent_logs:
        try:
            with parent_log.open("rb") as fh:
                for raw_line in fh:
                    if needle_id not in raw_line or needle_hdr not in raw_line:
                        continue
                    try:
                        rec = json.loads(raw_line.decode("utf-8", errors="replace"))
                    except ValueError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    if str(rec.get("type") or "").upper() != "GENERIC":
                        continue
                    if str(rec.get("source") or "").upper() != "MODEL":
                        continue
                    content = rec.get("content")
                    if not isinstance(content, str):
                        continue
                    lines = content.splitlines()
                    idx = 0
                    while idx < len(lines):
                        st = lines[idx].strip()
                        if not st or st.startswith("Created At:") or st.startswith("Completed At:"):
                            idx += 1
                            continue
                        break
                    if idx >= len(lines) or lines[idx].strip() != "Created the following subagent:":
                        continue
                    rest = "\n".join(lines[idx + 1 :]).lstrip()
                    if not rest.startswith("{"):
                        continue
                    try:
                        meta, _ = decoder.raw_decode(rest)
                    except ValueError:
                        continue
                    if not isinstance(meta, dict):
                        continue
                    if _canonical_uuid(str(meta.get("conversationId") or "")) != child_native_id:
                        continue
                    log_uri = str(meta.get("logAbsoluteUri") or "").strip()
                    if log_uri:
                        if not log_uri.startswith("file://"):
                            continue
                        try:
                            uri_path = Path(log_uri[7:]).resolve(strict=True)
                        except OSError:
                            continue
                        if uri_path.parent != expected_child_logs_dir:
                            continue
                    return True
        except OSError:
            continue
    return False


def _resolve_root_from_parent_thread(
    db: sqlite3.Connection,
    *,
    eff_child_tid: str,
    eff_child_pt: str,
    parent_thread_id: str,
    parent_run_id: str,
    initial_hops: int,
) -> T3DelegatedParent | None:
    """Walk ancestor chain from `parent_thread_id`, verify human root invariants, and build T3DelegatedParent."""
    visited = {eff_child_tid}
    cur_thread_id = parent_thread_id
    cur_run_id = parent_run_id
    hops = initial_hops
    while True:
        if cur_thread_id in visited:
            return None
        visited.add(cur_thread_id)
        anc = db.execute(
            """
            SELECT thread_id, run_id
            FROM orchestration_v2_projection_subagents
            WHERE origin IN ('app_owned', 'provider_native')
              AND child_thread_id = ?
            ORDER BY CASE WHEN status = 'running' THEN 0 ELSE 1 END, rowid DESC
            LIMIT 1
            """,
            (cur_thread_id,),
        ).fetchone()
        if not anc:
            break
        if hops >= _MAX_PARENT_HOPS:
            return None
        next_tid, next_rid = anc
        if not isinstance(next_tid, str) or not next_tid:
            return None
        cur_thread_id = next_tid
        cur_run_id = next_rid if isinstance(next_rid, str) else ""
        hops += 1

    # 5. Verify root thread is live, non-archived, non-deleted, and not a system/scheduled thread
    if cur_thread_id.startswith("thread:delegated-task:"):
        return None
    t_row = db.execute(
        """
        SELECT thread_id, active_provider_thread_id, archived_at, deleted_at, payload_json
        FROM orchestration_v2_projection_threads
        WHERE thread_id = ?
        """,
        (cur_thread_id,),
    ).fetchone()
    if not t_row:
        return None
    _rtid, active_pt_id, archived_at, deleted_at, t_pjson = t_row
    if archived_at is not None or deleted_at is not None:
        return None
    t_payload = _parse_json_dict(t_pjson)
    t_created_by = str(t_payload.get("createdBy") or "").strip().lower()
    t_creation_src = str(t_payload.get("creationSource") or "").strip().lower()
    if t_created_by == "system" or t_creation_src in _AUTOMATED_CREATION_SOURCES:
        return None

    # 6. Verify root thread has verified direct human messages & triggering run is not scheduled/automated
    human_row = db.execute(
        """
        SELECT MAX(rowid)
        FROM orchestration_v2_projection_messages
        WHERE thread_id = ?
          AND role = 'user'
          AND lower(json_extract(payload_json, '$.createdBy')) = 'user'
          AND lower(json_extract(payload_json, '$.creationSource')) IN ('web', 'mobile', 'desktop', 'cli')
        """,
        (cur_thread_id,),
    ).fetchone()
    max_human_rowid = human_row[0] if human_row else None
    if max_human_rowid is None:
        return None

    newer_auto = db.execute(
        """
        SELECT 1
        FROM orchestration_v2_projection_messages
        WHERE thread_id = ?
          AND role = 'user'
          AND rowid > ?
          AND (
            lower(message_id) LIKE 'scheduled-task-message:%'
            OR lower(message_id) LIKE 'scheduled-task:%'
            OR lower(message_id) LIKE 'message:scheduled%'
            OR lower(message_id) LIKE 'scheduled:%'
            OR lower(message_id) LIKE 'message:cron%'
            OR lower(message_id) LIKE 'message:webhook%'
            OR lower(json_extract(payload_json, '$.creationSource')) IN ('scheduled', 'cron', 'webhook', 'mcp')
            OR trim(coalesce(json_extract(payload_json, '$.senderThreadId'), '')) != ''
          )
        LIMIT 1
        """,
        (cur_thread_id, max_human_rowid),
    ).fetchone()
    if newer_auto is not None:
        return None

    run_pt_id = ""
    if cur_run_id:
        r_row = db.execute(
            """
            SELECT provider_thread_id, payload_json
            FROM orchestration_v2_projection_runs
            WHERE run_id = ? AND thread_id = ?
            """,
            (cur_run_id, cur_thread_id),
        ).fetchone()
        if r_row:
            run_pt_id = str(r_row[0] or "").strip()
            r_payload = _parse_json_dict(r_row[1])
            if r_payload.get("scheduledTaskId"):
                return None
            trig_msg_id = str(r_payload.get("userMessageId") or "").strip()
            if _is_automated_message_id(trig_msg_id):
                return None
            if trig_msg_id:
                m_row = db.execute(
                    """
                    SELECT payload_json
                    FROM orchestration_v2_projection_messages
                    WHERE message_id = ? AND thread_id = ?
                    """,
                    (trig_msg_id, cur_thread_id),
                ).fetchone()
                if m_row:
                    m_payload = _parse_json_dict(m_row[0])
                    m_by = str(m_payload.get("createdBy") or "").strip().lower()
                    m_src = str(m_payload.get("creationSource") or "").strip().lower()
                    if m_src in _AUTOMATED_CREATION_SOURCES:
                        return None
                    if m_by == "user":
                        if m_src and m_src not in _HUMAN_CREATION_SOURCES:
                            if not (m_src == "server" and trig_msg_id.startswith("async-answer:")):
                                return None
                    elif m_by == "agent":
                        # Allow only internal server/provider background-task/subagent wakeups or
                        # restart-continuations on a thread whose latest non-wakeup prompt is human.
                        if not _is_allowed_agent_wakeup(trig_msg_id, m_payload):
                            return None
                    else:
                        return None

    # 7. Resolve root provider thread -> verified native provider session ID
    root_pt_id = run_pt_id or str(active_pt_id or "").strip()
    if not root_pt_id:
        return None
    root_pt_row = db.execute(
        """
        SELECT driver, payload_json
        FROM orchestration_v2_projection_provider_threads
        WHERE provider_thread_id = ? AND thread_id = ?
        """,
        (root_pt_id, cur_thread_id),
    ).fetchone()
    if not root_pt_row:
        return None
    root_pt_driver = str(root_pt_row[0] or "").strip().lower()
    root_pt_payload = _parse_json_dict(root_pt_row[1])
    root_ref = root_pt_payload.get("nativeThreadRef") if isinstance(root_pt_payload.get("nativeThreadRef"), dict) else {}
    root_driver = str(root_ref.get("driver") or root_pt_driver).strip().lower()
    root_native_id = _canonical_uuid(str(root_ref.get("nativeId") or ""))
    if root_driver not in ("codex", "antigravity") or not root_native_id:
        return None

    return T3DelegatedParent(
        child_thread_id=eff_child_tid,
        child_provider_thread_id=eff_child_pt,
        root_thread_id=cur_thread_id,
        root_provider_thread_id=root_pt_id,
        root_driver=root_driver,
        root_native_id=root_native_id,
        hop_count=hops,
    )


def _resolve_antigravity_native_subagent_via_brain(
    db: sqlite3.Connection,
    *,
    native_session_id: str,
    userdata_dir: Path | None = None,
) -> T3DelegatedParent | None:
    """
    Host-verified fallback for parallel Antigravity native subagents (`invoke_subagent`) when T3's
    projection leaves `provider_thread_id = NULL`. Requires two-way host filesystem verification
    between sibling brain transcripts AND a live running parent thread in `statev2.sqlite`.
    """
    child_transcript = _locate_antigravity_transcript(native_session_id, userdata_dir=userdata_dir)
    if child_transcript is None:
        return None
    try:
        # <agy_root>/<hex>/<variant>/brain/<uuid>/.system_generated/logs/transcript[_full].jsonl
        if len(child_transcript.parents) < 4:
            return None
        brain_root = child_transcript.parents[3]
        if brain_root.name != "brain" or brain_root.is_symlink() or child_transcript.parents[2].name != native_session_id:
            return None
        brain_root = brain_root.resolve(strict=True)
    except OSError:
        return None

    visited = {native_session_id}
    cur_sid = native_session_id
    cur_transcript = child_transcript
    hops = 0

    while hops < _MAX_PARENT_HOPS:
        sender_uuid = _extract_antigravity_subagent_sender(cur_transcript)
        if not sender_uuid or sender_uuid in visited:
            return None
        visited.add(sender_uuid)
        hops += 1

        parent_brain_dir = brain_root / sender_uuid
        try:
            if parent_brain_dir.is_symlink() or not parent_brain_dir.is_dir():
                return None
            parent_brain_resolved = parent_brain_dir.resolve(strict=True)
            if parent_brain_resolved.parent != brain_root:
                return None
        except OSError:
            return None

        if not _verify_antigravity_parent_spawned_child(parent_brain_resolved, cur_sid, cur_transcript.parent):
            return None

        pt_rows = db.execute(
            """
            SELECT provider_thread_id, thread_id, driver, payload_json
            FROM orchestration_v2_projection_provider_threads
            WHERE lower(driver) = 'antigravity'
              AND lower(json_extract(payload_json, '$.nativeThreadRef.nativeId')) = ?
            """,
            (sender_uuid,),
        ).fetchall()
        matched_pts: set[tuple[str, str]] = set()
        for pt_id, tid, _drv, pjson in pt_rows:
            pl = _parse_json_dict(pjson)
            ref = pl.get("nativeThreadRef") if isinstance(pl.get("nativeThreadRef"), dict) else {}
            ref_drv = str(ref.get("driver") or "").strip().lower()
            if ref_drv and ref_drv != "antigravity":
                continue
            if isinstance(pt_id, str) and pt_id and isinstance(tid, str) and tid:
                matched_pts.add((pt_id, tid))
        if len(matched_pts) > 1:
            return None
        if len(matched_pts) == 1:
            parent_pt_id, parent_thread_id = next(iter(matched_pts))
            live_run = db.execute(
                """
                SELECT run_id
                FROM orchestration_v2_projection_runs
                WHERE thread_id = ? AND status = 'running'
                ORDER BY rowid DESC
                LIMIT 1
                """,
                (parent_thread_id,),
            ).fetchone()
            if not live_run or not isinstance(live_run[0], str) or not live_run[0]:
                return None
            return _resolve_root_from_parent_thread(
                db,
                eff_child_tid=f"antigravity:native-subagent:{native_session_id}",
                eff_child_pt=f"antigravity:native-subagent:{native_session_id}",
                parent_thread_id=parent_thread_id,
                parent_run_id=live_run[0],
                initial_hops=hops,
            )

        # Nested native subagent-of-subagent: continue walking upward via sibling brain transcripts
        next_logs = parent_brain_resolved / ".system_generated" / "logs"
        next_transcript: Path | None = None
        for fname in ("transcript_full.jsonl", "transcript.jsonl"):
            cand = next_logs / fname
            try:
                if not cand.is_symlink() and cand.is_file() and cand.resolve(strict=True) == cand:
                    next_transcript = cand
                    break
            except OSError:
                continue
        if next_transcript is None:
            return None
        cur_sid = sender_uuid
        cur_transcript = next_transcript

    return None


def resolve_t3_delegated_parent(
    *,
    driver: str,
    native_session_id: str,
    userdata_dir: Path | None = None,
) -> T3DelegatedParent | None:
    """
    Resolve an active host-local T3 Code delegated child session to its verified root human thread.

    Returns `None` (fail closed) whenever the session is not an active subagent child of a live,
    non-archived, non-deleted, non-scheduled thread with verified direct human messages.
    """
    norm_driver = (driver or "").strip().lower()
    if norm_driver not in ("antigravity", "codex"):
        return None
    norm_sid = _canonical_uuid(native_session_id)
    if not norm_sid:
        return None

    opened = _open_t3_state_db(userdata_dir)
    if opened is None:
        return None
    _, conn = opened
    try:
        with closing(conn) as db:
            # 1. Strictly map (driver, native_session_id) -> child provider thread
            pt_rows = db.execute(
                """
                SELECT provider_thread_id, thread_id, driver, payload_json
                FROM orchestration_v2_projection_provider_threads
                WHERE lower(driver) = ?
                  AND lower(json_extract(payload_json, '$.nativeThreadRef.nativeId')) = ?
                """,
                (norm_driver, norm_sid),
            ).fetchall()
            if not pt_rows:
                if norm_driver == "antigravity":
                    return _resolve_antigravity_native_subagent_via_brain(
                        db,
                        native_session_id=norm_sid,
                        userdata_dir=userdata_dir,
                    )
                return None

            matched_pts: set[tuple[str, str]] = set()
            for pt_id, tid, _drv, pjson in pt_rows:
                pl = _parse_json_dict(pjson)
                ref = pl.get("nativeThreadRef") if isinstance(pl.get("nativeThreadRef"), dict) else {}
                ref_drv = str(ref.get("driver") or "").strip().lower()
                if ref_drv and ref_drv != norm_driver:
                    continue
                if isinstance(pt_id, str) and pt_id and isinstance(tid, str) and tid:
                    matched_pts.add((pt_id, tid))
            if len(matched_pts) != 1:
                return None
            child_pt_id, child_thread_id = next(iter(matched_pts))

            # 2. Locate the active delegation row for this child provider thread
            sub_row = db.execute(
                """
                SELECT subagent_id, thread_id, run_id, provider_thread_id, child_thread_id, origin, status
                FROM orchestration_v2_projection_subagents
                WHERE origin IN ('app_owned', 'provider_native')
                  AND (provider_thread_id = ? OR child_thread_id = ?)
                ORDER BY CASE WHEN status = 'running' THEN 0 ELSE 1 END, rowid DESC
                LIMIT 1
                """,
                (child_pt_id, child_thread_id),
            ).fetchone()
            if not sub_row:
                return None
            _sub_id, parent_thread_id, parent_run_id, sub_pt_id, sub_child_tid, _origin, sub_status = sub_row
            if not isinstance(parent_thread_id, str) or not parent_thread_id:
                return None
            eff_child_tid = sub_child_tid if isinstance(sub_child_tid, str) and sub_child_tid else child_thread_id
            eff_child_pt = sub_pt_id if isinstance(sub_pt_id, str) and sub_pt_id else child_pt_id

            # 3. Liveness guard: child subagent OR child run on this exact provider_thread_id MUST be running
            is_live = str(sub_status or "").strip().lower() == "running"
            if not is_live:
                live_run = db.execute(
                    """
                    SELECT 1
                    FROM orchestration_v2_projection_runs
                    WHERE thread_id = ? AND provider_thread_id = ? AND status = 'running'
                    LIMIT 1
                    """,
                    (eff_child_tid, eff_child_pt),
                ).fetchone()
                is_live = live_run is not None
            if not is_live:
                return None

            return _resolve_root_from_parent_thread(
                db,
                eff_child_tid=eff_child_tid,
                eff_child_pt=eff_child_pt,
                parent_thread_id=parent_thread_id,
                parent_run_id=parent_run_id if isinstance(parent_run_id, str) else "",
                initial_hops=1,
            )
    except (OSError, ValueError, TypeError, sqlite3.Error):
        return None


def _extract_user_envelope(text: str) -> str:
    cleaned = text.strip()
    if "<user_request>" in cleaned:
        inner = _USER_REQ_INNER_RE.search(cleaned)
        if inner:
            return inner.group(1).strip()
    if "<USER_REQUEST>" in cleaned:
        outer = _USER_REQ_OUTER_RE.search(cleaned)
        if outer:
            return outer.group(1).strip()
    return cleaned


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


def _remap_audio_indices(items: list[dict[str, Any]], *, anchor_first: int, drop: int) -> list[dict[str, Any]]:
    if drop <= 0 or not items:
        return list(items)
    remapped: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        idx = item.get("message_index")
        if isinstance(idx, bool) or not isinstance(idx, int):
            remapped.append(item)
            continue
        if idx >= anchor_first + drop:
            new_idx = idx - drop
        elif idx >= anchor_first:
            new_idx = anchor_first - 1
        else:
            new_idx = idx
        remapped.append({**item, "message_index": new_idx})
    return remapped


def _locate_antigravity_transcript(native_session_id: str, userdata_dir: Path | None = None) -> Path | None:
    norm_sid = _canonical_uuid(native_session_id)
    if not norm_sid:
        return None
    base = _resolve_t3_userdata_dir(userdata_dir)
    if base is None:
        return None
    agy_root = base / "providers" / "antigravity"
    try:
        if agy_root.is_symlink() or not agy_root.is_dir():
            return None
        agy_root_resolved = agy_root.resolve(strict=True)
    except OSError:
        return None

    matches: list[Path] = []
    try:
        entries = sorted(agy_root_resolved.iterdir(), key=lambda p: p.name)
    except OSError:
        return None
    for entry in entries:
        if entry.is_symlink() or not entry.is_dir() or not _HEX_DIR_RE.fullmatch(entry.name):
            continue
        for variant in ("antigravity-acp", "antigravity-cli", "antigravity"):
            logs_dir = entry / variant / "brain" / norm_sid / ".system_generated" / "logs"
            if not logs_dir.is_dir() or logs_dir.is_symlink():
                continue
            for fname in ("transcript_full.jsonl", "transcript.jsonl"):
                cand = logs_dir / fname
                try:
                    if cand.is_symlink() or not cand.is_file():
                        continue
                    resolved = cand.resolve(strict=True)
                    if resolved == cand and resolved.is_relative_to(agy_root_resolved):
                        matches.append(resolved)
                        break
                except OSError:
                    continue
    if len(matches) != 1:
        return None
    return matches[0]


def read_antigravity_human_context(
    native_session_id: str,
    *,
    userdata_dir: Path | None = None,
    max_messages: int = 40,
    anchor_first: int = 4,
    max_images: int = 3,
    max_audio: int = 3,
    max_proposal_chars: int = 1600,
) -> tuple[list[str], list[dict[str, Any]], str]:
    """Read ONLY verified human USER_INPUT (`USER_EXPLICIT`) turns + proposal from a root Antigravity transcript."""
    import json

    path = _locate_antigravity_transcript(native_session_id, userdata_dir=userdata_dir)
    if path is None:
        return [], [], ""

    user_texts: list[str] = []
    image_items: list[dict[str, Any]] = []
    audio_items: list[dict[str, Any]] = []
    last_assistant_before_latest_user = ""
    current_assistant = ""

    try:
        with path.open("rb") as fh:
            for raw_line in fh:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                head = stripped[:512]
                if (
                    b'"USER_INPUT"' not in head
                    and b'"PLANNER_RESPONSE"' not in head
                ):
                    tail = stripped if len(stripped) <= 1024 else stripped[-512:]
                    if b'"USER_INPUT"' not in tail and b'"PLANNER_RESPONSE"' not in tail:
                        continue
                try:
                    rec = json.loads(stripped.decode("utf-8", errors="replace"))
                except ValueError:
                    continue
                if not isinstance(rec, dict):
                    continue
                rec_type = str(rec.get("type") or "").upper()
                if rec_type == "USER_INPUT":
                    rec_source = str(rec.get("source") or "").upper()
                    if rec_source and rec_source != "USER_EXPLICIT":
                        continue
                    extracted = _extract_user_envelope(_extract_human_text(rec.get("content") or rec.get("text")))
                    if is_synthetic_delegated_wakeup(extracted) or is_t3_agent_sender_message(extracted):
                        continue
                    turn_media = rec.get("media") if isinstance(rec.get("media"), list) else []
                    turn_imgs: list[dict[str, Any]] = []
                    turn_auds: list[dict[str, Any]] = []
                    for m in turn_media:
                        if not isinstance(m, dict):
                            continue
                        mm = str(m.get("mime_type") or m.get("mimeType") or "").split(";", 1)[0].strip().lower()
                        if mm.startswith("audio/"):
                            turn_auds.append(m)
                        elif mm.startswith("image/"):
                            turn_imgs.append(m)
                    if not turn_auds and extracted:
                        from .audio import extract_t3_audio_attachments

                        turn_auds = extract_t3_audio_attachments(extracted)
                    if not extracted and not turn_auds and not turn_imgs:
                        continue
                    if current_assistant:
                        last_assistant_before_latest_user = current_assistant
                        current_assistant = ""
                    if extracted:
                        user_texts.append(extracted)
                    elif turn_auds:
                        user_texts.append("[Voice attachment]")
                    turn_msg_idx = len(user_texts) - 1
                    image_items.extend(turn_imgs)
                    for aud in turn_auds:
                        audio_items.append({**aud, "message_index": turn_msg_idx})
                elif rec_type == "PLANNER_RESPONSE":
                    txt = _extract_human_text(rec.get("content") or rec.get("text"))
                    if txt:
                        current_assistant = txt[: max(max_proposal_chars, 2000)]
    except OSError:
        return [], [], ""

    if len(user_texts) > max_messages:
        tail_count = max(1, max_messages - anchor_first)
        eff_anchor = max(0, max_messages - tail_count)
        drop = len(user_texts) - (eff_anchor + tail_count)
        user_texts = user_texts[:eff_anchor] + user_texts[-tail_count:]
        audio_items = _remap_audio_indices(audio_items, anchor_first=eff_anchor, drop=drop)

    cleaned_proposal = last_assistant_before_latest_user.strip()
    if len(cleaned_proposal) > max_proposal_chars:
        cleaned_proposal = cleaned_proposal[:max_proposal_chars] + "\n...[truncated]"

    tail_media = (image_items[-max_images:] if max_images > 0 else []) + (audio_items[-max_audio:] if max_audio > 0 else [])
    return user_texts, tail_media, cleaned_proposal


def resolve_t3_delegated_context(
    *,
    driver: str,
    native_session_id: str,
    userdata_dir: Path | None = None,
    codex_home: Path | None = None,
    max_messages: int = 40,
    anchor_first: int = 4,
    max_images: int = 3,
    max_audio: int = 3,
    max_proposal_chars: int = 1600,
) -> tuple[T3DelegatedParent, list[str], list[dict[str, Any]], str] | None:
    """
    Resolve an active T3 delegated child session to its verified root human conversation context.
    Returns `(parent_info, user_messages, media_items, preceding_assistant_proposal)` or `None`.
    """
    parent = resolve_t3_delegated_parent(
        driver=driver,
        native_session_id=native_session_id,
        userdata_dir=userdata_dir,
    )
    if parent is None:
        return None

    if parent.root_driver == "antigravity":
        msgs, media, proposal = read_antigravity_human_context(
            parent.root_native_id,
            userdata_dir=userdata_dir,
            max_messages=max_messages,
            anchor_first=anchor_first,
            max_images=max_images,
            max_audio=max_audio,
            max_proposal_chars=max_proposal_chars,
        )
    elif parent.root_driver == "codex":
        from .codex_intent import extract_codex_human_context

        msgs, media, proposal = extract_codex_human_context(
            parent.root_native_id,
            codex_home=codex_home,
            max_messages=min(max_messages, 40),
            anchor_first=anchor_first,
            max_images=max_images,
            max_audio=max_audio,
            max_proposal_chars=max_proposal_chars,
        )
    else:
        return None

    if not msgs and not media:
        return None
    return parent, msgs, media, proposal


def merge_parent_and_child_context(
    root_messages: list[str],
    root_media: list[dict[str, Any]],
    root_proposal: str,
    child_messages: list[str],
    child_media: list[dict[str, Any]],
    child_proposal: str,
    *,
    max_messages: int = 40,
    anchor_first: int = 4,
    max_images: int = 3,
    max_audio: int = 3,
) -> tuple[list[str], list[dict[str, Any]], str]:
    """Merge verified root human turns before any genuine direct human turns in the child session."""
    combined_msgs = list(root_messages) + list(child_messages)
    offset = len(root_messages)

    images: list[dict[str, Any]] = []
    audios: list[dict[str, Any]] = []
    for item in root_media:
        if not isinstance(item, dict):
            continue
        mm = str(item.get("mime_type") or item.get("mimeType") or "").split(";", 1)[0].strip().lower()
        if mm.startswith("audio/"):
            audios.append(dict(item))
        elif mm.startswith("image/"):
            images.append(dict(item))
    for item in child_media:
        if not isinstance(item, dict):
            continue
        mm = str(item.get("mime_type") or item.get("mimeType") or "").split(";", 1)[0].strip().lower()
        if mm.startswith("audio/"):
            copied = dict(item)
            idx = copied.get("message_index")
            if isinstance(idx, int) and not isinstance(idx, bool):
                copied["message_index"] = idx + offset
            audios.append(copied)
        elif mm.startswith("image/"):
            images.append(dict(item))

    if len(combined_msgs) > max_messages:
        tail_count = max(1, max_messages - anchor_first)
        eff_anchor = max(0, max_messages - tail_count)
        drop = len(combined_msgs) - (eff_anchor + tail_count)
        combined_msgs = combined_msgs[:eff_anchor] + combined_msgs[-tail_count:]
        audios = _remap_audio_indices(audios, anchor_first=eff_anchor, drop=drop)

    combined_media = (images[-max_images:] if max_images > 0 else []) + (audios[-max_audio:] if max_audio > 0 else [])
    proposal = child_proposal if (child_messages and child_proposal) else (root_proposal or child_proposal)
    return combined_msgs, combined_media, proposal
