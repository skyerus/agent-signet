"""Append-only, SHA-256 hash-chained Conversation Ledger for Agent Signet.

Records verified human prompts and mid-turn steering messages at ingress (from a
trusted host prompt proxy, isolated gateway, or authenticated ingress hook) so
subsequent tool calls can never omit, reorder, or rewrite earlier instructions.

Privacy invariant: ledger state is kept in bounded ephemeral memory (no plaintext
chat transcripts are persisted to SQLite).
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

GENESIS_HASH = "0" * 64

ALLOWED_HUMAN_SOURCES = frozenset(
    {
        "user_explicit",
        "human_proxy",
        "cli",
        "vscode",
        "appserver",
        "acp",
        "gateway",
        "user",
    }
)

REJECTED_NONHUMAN_SOURCES = frozenset(
    {
        "exec",
        "subagent",
        "subagentreview",
        "subagentcompact",
        "subagentthreadspawn",
        "subagentother",
        "hook_injected",
        "system",
        "tool_result",
        "assistant",
        "cron",
        "synthetic",
    }
)


def normalize_prompt_source(raw: Any) -> str:
    """Normalize a harness prompt source label (string or Codex tagged dict)."""
    if isinstance(raw, dict):
        if "subAgent" in raw or "subagent" in raw:
            return "subagent"
        if "custom" in raw:
            return str(raw.get("custom") or "").strip().lower()
        return ""
    return str(raw or "").strip().lower().replace("-", "_")


def is_human_prompt_source(raw: Any) -> bool:
    """Return True only for explicitly allowed human-origin prompt sources."""
    norm = normalize_prompt_source(raw)
    if not norm:
        return True  # Default when a trusted host proxy omits explicit source
    if norm in REJECTED_NONHUMAN_SOURCES or norm.startswith("subagent"):
        return False
    return norm in ALLOWED_HUMAN_SOURCES


def _compute_entry_hash(prev_hash: str, seq: int, turn_id: str, source: str, text: str) -> str:
    h = hashlib.sha256()
    h.update(prev_hash.encode("ascii"))
    h.update(b"\n")
    h.update(str(seq).encode("ascii"))
    h.update(b"\n")
    h.update(turn_id.encode("utf-8"))
    h.update(b"\n")
    h.update(source.encode("utf-8"))
    h.update(b"\n")
    h.update(text.encode("utf-8"))
    return h.hexdigest()


@dataclass(frozen=True)
class LedgerEntry:
    seq: int
    turn_id: str
    text: str
    source: str
    harness: str
    created_at: float
    prev_hash: str
    entry_hash: str
    media_refs: tuple[str, ...] = ()
    client_seq: int | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "turn_id": self.turn_id,
            "source": self.source,
            "harness": self.harness,
            "created_at": self.created_at,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "media_count": len(self.media_refs),
        }


@dataclass
class LedgerSession:
    agent_id: str
    session_id: str
    harness: str = ""
    root_session_id: str = ""
    active_turn_id: str = ""
    turn_open: bool = False
    entries: list[LedgerEntry] = field(default_factory=list)
    updated_at: float = field(default_factory=time.monotonic)
    max_client_seq: int = -1

    @property
    def chain_head(self) -> str:
        return self.entries[-1].entry_hash if self.entries else GENESIS_HASH


class ConversationLedger:
    """Thread-safe, append-only, hash-chained in-memory session prompt ledger."""

    def __init__(
        self,
        *,
        max_sessions: int = 256,
        session_ttl_seconds: float = 12 * 3600.0,
        max_entries_per_session: int = 200,
    ) -> None:
        self._lock = threading.Lock()
        self._max_sessions = max_sessions
        self._ttl = session_ttl_seconds
        self._max_entries = max_entries_per_session
        self._sessions: OrderedDict[tuple[str, str], LedgerSession] = OrderedDict()

    def _prune_locked(self, now: float) -> None:
        dead = [k for k, s in self._sessions.items() if (now - s.updated_at) > self._ttl]
        for k in dead:
            self._sessions.pop(k, None)
        while len(self._sessions) > self._max_sessions:
            self._sessions.popitem(last=False)

    def link_subagent_session(
        self,
        agent_id: str,
        session_id: str,
        root_session_id: str,
        *,
        harness: str = "",
    ) -> dict[str, Any]:
        """Bind a child/subagent session to its root human conversation without appending prompts."""
        sid = session_id.strip()
        rid = root_session_id.strip()
        if not sid or not rid or sid == rid:
            raise ValueError("Distinct session_id and root_session_id are required.")
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            key = (agent_id, sid)
            sess = self._sessions.get(key)
            if sess is None:
                sess = LedgerSession(agent_id=agent_id, session_id=sid, harness=harness, root_session_id=rid, updated_at=now)
                self._sessions[key] = sess
            else:
                if sess.entries:
                    raise ValueError("Cannot convert a session with recorded human entries into a subagent session.")
                sess.root_session_id = rid
                sess.updated_at = now
                self._sessions.move_to_end(key)
            return {"session_id": sid, "root_session_id": rid, "linked": True}

    def append(
        self,
        agent_id: str,
        session_id: str,
        text: str,
        *,
        turn_id: str = "",
        source: str = "user_explicit",
        harness: str = "",
        media_refs: list[str] | tuple[str, ...] | None = None,
        client_seq: int | None = None,
    ) -> tuple[LedgerEntry, bool]:
        """Append a verified human prompt. Returns `(entry, appended_new)`."""
        sid = session_id.strip()
        cleaned = str(text or "").strip()
        if not sid:
            raise ValueError("session_id is required.")
        if not cleaned:
            raise ValueError("Prompt text must be non-empty.")
        if not is_human_prompt_source(source):
            raise PermissionError(f"Prompt source '{normalize_prompt_source(source)}' is not human-authored.")
        norm_source = normalize_prompt_source(source) or "user_explicit"
        norm_turn = str(turn_id or "").strip()
        norm_media = tuple(str(r).strip().lower() for r in (media_refs or ()) if str(r or "").strip())

        now = time.monotonic()
        wall_now = time.time()
        with self._lock:
            self._prune_locked(now)
            key = (agent_id, sid)
            sess = self._sessions.get(key)
            if sess is None:
                sess = LedgerSession(agent_id=agent_id, session_id=sid, harness=harness.strip().lower(), updated_at=now)
                self._sessions[key] = sess
            else:
                if sess.root_session_id:
                    raise PermissionError("Subagent sessions cannot append new human prompts; only root sessions can.")
                sess.updated_at = now
                if harness and not sess.harness:
                    sess.harness = harness.strip().lower()
                self._sessions.move_to_end(key)

            # Idempotent deduplication for hooks that fire multiple times per turn (e.g., PreInvocation)
            if client_seq is not None and client_seq <= sess.max_client_seq and sess.entries:
                for existing in reversed(sess.entries):
                    if existing.client_seq == client_seq and existing.text == cleaned:
                        if norm_turn:
                            sess.active_turn_id = norm_turn
                        sess.turn_open = True
                        return existing, False
                raise ValueError(f"Non-monotonic client_seq {client_seq} <= {sess.max_client_seq}.")

            if sess.entries:
                last = sess.entries[-1]
                if last.text == cleaned and (
                    (norm_turn and last.turn_id == norm_turn)
                    or (client_seq is not None and last.client_seq == client_seq)
                ):
                    sess.turn_open = True
                    return last, False

            seq = (sess.entries[-1].seq + 1) if sess.entries else 1
            prev_hash = sess.chain_head
            entry_hash = _compute_entry_hash(prev_hash, seq, norm_turn, norm_source, cleaned)
            entry = LedgerEntry(
                seq=seq,
                turn_id=norm_turn,
                text=cleaned,
                source=norm_source,
                harness=sess.harness or harness.strip().lower(),
                created_at=wall_now,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
                media_refs=norm_media,
                client_seq=client_seq,
            )
            sess.entries.append(entry)
            if len(sess.entries) > self._max_entries:
                # Preserve the opening anchor entries plus the newest window; chain remains intact via stored prev_hash.
                sess.entries = sess.entries[:4] + sess.entries[-(self._max_entries - 4) :]
            if client_seq is not None:
                sess.max_client_seq = client_seq
            if norm_turn:
                sess.active_turn_id = norm_turn
            sess.turn_open = True
            return entry, True

    def close_turn(self, agent_id: str, session_id: str, *, turn_id: str = "") -> bool:
        """Close the active turn window so post-turn calls cannot piggyback on finished prompts."""
        sid = session_id.strip()
        if not sid:
            return False
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            sess = self._sessions.get((agent_id, sid))
            if sess is None:
                return False
            if turn_id and sess.active_turn_id and sess.active_turn_id != turn_id.strip():
                return False
            sess.turn_open = False
            sess.updated_at = now
            return True

    def get_session_context(
        self,
        agent_id: str,
        session_id: str,
        *,
        require_open_turn: bool = False,
    ) -> dict[str, Any] | None:
        """Return immutable recorded messages and chain state for a session (resolving root lineage)."""
        sid = session_id.strip()
        if not sid:
            return None
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            sess = self._sessions.get((agent_id, sid))
            if sess is None:
                return None
            # Follow subagent -> root lineage (bounded hops to prevent cycles)
            visited = {sid}
            resolved = sess
            while resolved.root_session_id:
                parent_id = resolved.root_session_id
                if parent_id in visited:
                    return None
                visited.add(parent_id)
                parent = self._sessions.get((agent_id, parent_id))
                if parent is None:
                    return None
                resolved = parent

            if not resolved.entries:
                return None
            if require_open_turn and not resolved.turn_open:
                return None

            media_refs: list[str] = []
            seen_refs: set[str] = set()
            for e in resolved.entries:
                for ref in e.media_refs:
                    if ref not in seen_refs:
                        seen_refs.add(ref)
                        media_refs.append(ref)

            return {
                "session_id": resolved.session_id,
                "requested_session_id": sid,
                "is_subagent": resolved.session_id != sid,
                "harness": resolved.harness,
                "active_turn_id": resolved.active_turn_id,
                "turn_open": resolved.turn_open,
                "chain_head": resolved.chain_head,
                "entry_count": len(resolved.entries),
                "user_messages": [e.text for e in resolved.entries],
                "media_refs": media_refs,
            }

    def verify_chain(self, agent_id: str, session_id: str) -> bool:
        """Verify every SHA-256 link in an uncompacted session chain."""
        with self._lock:
            sess = self._sessions.get((agent_id, session_id.strip()))
            if sess is None or not sess.entries:
                return False
            prev = GENESIS_HASH
            for idx, entry in enumerate(sess.entries):
                if idx == 0 and entry.seq == 1 and entry.prev_hash != GENESIS_HASH:
                    return False
                if idx > 0 and entry.seq == sess.entries[idx - 1].seq + 1 and entry.prev_hash != prev:
                    return False
                expected = _compute_entry_hash(entry.prev_hash, entry.seq, entry.turn_id, entry.source, entry.text)
                if entry.entry_hash != expected:
                    return False
                prev = entry.entry_hash
            return True
