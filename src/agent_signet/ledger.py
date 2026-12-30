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
    """Normalize a harness prompt source label (string or Codex tagged dict).

    Only `None` or an empty/whitespace string is treated as omitted (`""`).
    Unrecognized or empty dict payloads fail closed as non-empty unknown labels.
    """
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw.strip().lower().replace("-", "_")
    if isinstance(raw, dict):
        if any(str(k).strip().lower().startswith("subagent") for k in raw):
            return "subagent"
        if "custom" in raw:
            custom_val = str(raw.get("custom") or "").strip().lower().replace("-", "_")
            return custom_val or "unknown_dict"
        keys = ",".join(sorted(str(k).strip().lower() for k in raw if str(k).strip()))
        return f"unknown_dict:{keys}" if keys else "unknown_dict"
    text = str(raw).strip().lower().replace("-", "_")
    return text or "unknown_source"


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


_SHORT_AFFIRMATIVE_STEERS = frozenset(
    {
        "ok",
        "okay",
        "k",
        "kk",
        "yes",
        "y",
        "yep",
        "yeah",
        "yup",
        "ya",
        "sure",
        "confirm",
        "confirmed",
        "approve",
        "approved",
        "proceed",
        "continue",
        "do it",
        "do that",
        "go ahead",
        "go for it",
        "go",
        "send it",
        "run it",
        "ship it",
        "sounds good",
        "looks good",
        "lgtm",
        "yes please",
        "yes do it",
        "yes go ahead",
        "yes proceed",
        "ok go ahead",
        "ok do it",
        "ok proceed",
        "okay go ahead",
        "okay do it",
        "okay proceed",
        "please proceed",
        "please do",
    }
)


def is_short_affirmative_steer(text: str) -> bool:
    """Return True for brief affirmative mid-turn confirmation steers (e.g. 'ok', 'yes', 'do it')."""
    cleaned = str(text or "").strip()
    if not cleaned or len(cleaned) > 32:
        return False
    norm = " ".join(cleaned.lower().strip(" \t\r\n.!?,;:\"'()").split())
    return norm in _SHORT_AFFIRMATIVE_STEERS


def compute_snapshot_alignment(
    existing: tuple[str, ...] | list[str],
    incoming: list[str],
) -> tuple[dict[int, int], list[tuple[int, str]]]:
    """
    Align an incoming prompt snapshot against the ledger's existing prompt sequence.

    Returns `(matched_indices, new_items)`:
      - `matched_indices`: maps `incoming_idx -> existing_idx` for entries already present.
      - `new_items`: list of `(incoming_idx, text)` strictly extending the existing history.

    Supports:
      1. Exact prefix / append-only extension (including omitted-suffix detection -> `new_items=[]`).
      2. Pure tail sliding windows (e.g. Hermes `collected[-12:]`).
      3. Anchor-preserving sliding windows (e.g. Antigravity `anchor_first=4` + recent tail),
         plus stale/delayed out-of-order snapshot detection (`new_items=[]`).
      4. Single-item short affirmative mid-turn steers (e.g. `"ok"`, `"yes"`, `"do it"`) that
         happen to match an earlier prompt in the conversation (`new_items=[(0, text)]`).
    """
    if not incoming:
        return {}, []
    if not existing:
        return {}, list(enumerate(incoming))

    e_len = len(existing)
    n_len = len(incoming)

    # 0. Single-item short affirmative mid-turn steer (e.g. "ok", "yes", "do it"):
    #    Do not drop a single confirmation steer as a prefix replay or tail overlap when
    #    the user previously sent the same brief affirmative earlier in the conversation.
    if n_len == 1 and is_short_affirmative_steer(incoming[0]):
        return {}, [(0, incoming[0])]

    # 1. Exact prefix match (identical replay, omitted prefix, or append-only extension)
    if n_len <= e_len and all(existing[i] == incoming[i] for i in range(n_len)):
        return {i: i for i in range(n_len)}, []
    if n_len > e_len and all(existing[i] == incoming[i] for i in range(e_len)):
        return {i: i for i in range(e_len)}, [(i, incoming[i]) for i in range(e_len, n_len)]

    # 2. Pure tail sliding window (suffix of existing matches prefix of incoming)
    max_tail_overlap = min(e_len, n_len)
    for overlap in range(max_tail_overlap, 0, -1):
        if all(existing[e_len - overlap + i] == incoming[i] for i in range(overlap)):
            matched = {i: (e_len - overlap + i) for i in range(overlap)}
            new_items = [(i, incoming[i]) for i in range(overlap, n_len)]
            return matched, new_items

    # 3. Anchor-preserving sliding window (matching opening anchors + trailing suffix overlap)
    common_prefix = 0
    limit = min(e_len, n_len)
    while common_prefix < limit and existing[common_prefix] == incoming[common_prefix]:
        common_prefix += 1

    if common_prefix >= 1:
        for anchor_len in range(common_prefix, 0, -1):
            max_overlap = min(e_len - anchor_len, n_len - anchor_len)
            for overlap in range(max_overlap, 1, -1):
                if all(existing[e_len - overlap + j] == incoming[anchor_len + j] for j in range(overlap)):
                    matched = {i: i for i in range(anchor_len)}
                    for j in range(overlap):
                        matched[anchor_len + j] = e_len - overlap + j
                    new_items = [(i, incoming[i]) for i in range(anchor_len + overlap, n_len)]
                    return matched, new_items

        # Detect out-of-order delayed anchored snapshot whose tail is a contiguous sublist of existing
        for anchor_len in range(common_prefix, 0, -1):
            rem_len = n_len - anchor_len
            if rem_len < 2 or rem_len > (e_len - anchor_len):
                continue
            for pos in range(e_len - rem_len, anchor_len - 1, -1):
                if all(existing[pos + j] == incoming[anchor_len + j] for j in range(rem_len)):
                    matched = {i: i for i in range(anchor_len)}
                    for j in range(rem_len):
                        matched[anchor_len + j] = pos + j
                    return matched, []

    # 4. Detect out-of-order delayed pure tail snapshot contained inside existing
    if n_len >= 2 and n_len <= e_len:
        for pos in range(e_len - n_len, -1, -1):
            if all(existing[pos + j] == incoming[j] for j in range(n_len)):
                return {j: pos + j for j in range(n_len)}, []

    # 5. Disjoint / unaligned
    return {}, list(enumerate(incoming))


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
    client_seq_index: dict[int, LedgerEntry] = field(default_factory=dict)
    entry_media_refs: dict[int, tuple[str, ...]] = field(default_factory=dict)
    cached_texts: tuple[str, ...] = ()
    cached_media_refs: tuple[str, ...] = ()
    cached_media_ref_positions: dict[str, int] = field(default_factory=dict)

    @property
    def chain_head(self) -> str:
        return self.entries[-1].entry_hash if self.entries else GENESIS_HASH

    def rebuild_projections(self) -> None:
        self.cached_texts = tuple(e.text for e in self.entries)
        media: list[str] = []
        positions: dict[str, int] = {}
        seen: set[str] = set()
        active_seqs = {e.seq for e in self.entries}
        if self.entry_media_refs:
            self.entry_media_refs = {s: refs for s, refs in self.entry_media_refs.items() if s in active_seqs}
        for idx, e in enumerate(self.entries):
            extra = self.entry_media_refs.get(e.seq, ())
            for ref in (*e.media_refs, *extra):
                if ref not in seen:
                    seen.add(ref)
                    media.append(ref)
                positions[ref] = idx
        self.cached_media_refs = tuple(media)
        self.cached_media_ref_positions = positions
        self.client_seq_index = {e.client_seq: e for e in self.entries if e.client_seq is not None}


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
        # Sessions are kept in recency order via move_to_end, so expired entries sit at the head.
        while self._sessions:
            first_key, sess = next(iter(self._sessions.items()))
            if (now - sess.updated_at) > self._ttl:
                self._sessions.pop(first_key, None)
            else:
                break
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
        norm_source = normalize_prompt_source(source)
        if norm_source and (norm_source in REJECTED_NONHUMAN_SOURCES or norm_source.startswith("subagent") or norm_source not in ALLOWED_HUMAN_SOURCES):
            raise PermissionError(f"Prompt source '{norm_source}' is not human-authored.")
        norm_source = norm_source or "user_explicit"
        norm_turn = str(turn_id or "").strip()
        norm_media = tuple(str(r).strip().lower() for r in (media_refs or ()) if str(r or "").strip())

        now = time.monotonic()
        wall_now = time.time()
        with self._lock:
            return self._append_locked(
                agent_id,
                sid,
                cleaned,
                norm_turn=norm_turn,
                norm_source=norm_source,
                harness=harness,
                norm_media=norm_media,
                client_seq=client_seq,
                now=now,
                wall_now=wall_now,
            )

    def append_batch(
        self,
        agent_id: str,
        session_id: str,
        texts: list[str],
        *,
        turn_id: str = "",
        source: str = "user_explicit",
        harness: str = "",
        media_refs: list[str] | tuple[str, ...] | None = None,
        media_ref_positions: dict[str, int] | None = None,
        client_seq: int | None = None,
        snapshot: bool = False,
    ) -> tuple[LedgerEntry, int]:
        """Append a batch of verified human prompts under a single lock acquisition."""
        sid = session_id.strip()
        if not sid or not texts:
            raise ValueError("session_id and non-empty prompts are required.")
        norm_source = normalize_prompt_source(source)
        if norm_source and (norm_source in REJECTED_NONHUMAN_SOURCES or norm_source.startswith("subagent") or norm_source not in ALLOWED_HUMAN_SOURCES):
            raise PermissionError(f"Prompt source '{norm_source}' is not human-authored.")
        norm_source = norm_source or "user_explicit"
        norm_turn = str(turn_id or "").strip()
        norm_media = tuple(str(r).strip().lower() for r in (media_refs or ()) if str(r or "").strip())
        cleaned_texts: list[str] = []
        for txt in texts:
            cleaned = str(txt or "").strip()
            if not cleaned:
                raise ValueError("Prompt text must be non-empty.")
            cleaned_texts.append(cleaned)

        last_idx = len(cleaned_texts) - 1
        media_by_idx: dict[int, list[str]] = {}
        norm_pos: dict[str, int] = {}
        if isinstance(media_ref_positions, dict):
            for k, v in media_ref_positions.items():
                key = str(k or "").strip().lower()
                if key and not isinstance(v, bool) and isinstance(v, int):
                    norm_pos[key] = v
        for ref in norm_media:
            pos = norm_pos.get(ref, last_idx)
            pos = max(0, min(pos, last_idx))
            media_by_idx.setdefault(pos, []).append(ref)

        now = time.monotonic()
        wall_now = time.time()
        appended = 0
        last_entry: LedgerEntry | None = None
        with self._lock:
            self._prune_locked(now)
            if snapshot and client_seq is None:
                key = (agent_id, sid)
                sess = self._sessions.get(key)
                if sess is not None and sess.root_session_id:
                    raise PermissionError("Subagent sessions cannot append new human prompts; only root sessions can.")
                matched_map, items_to_append = compute_snapshot_alignment(
                    sess.cached_texts if sess is not None else (),
                    cleaned_texts,
                )
                if sess is not None and matched_map and media_by_idx:
                    media_dirty = False
                    for p_idx, refs in media_by_idx.items():
                        e_idx = matched_map.get(p_idx)
                        if e_idx is None or not (0 <= e_idx < len(sess.entries)):
                            continue
                        target_entry = sess.entries[e_idx]
                        existing_for_entry = set(target_entry.media_refs) | set(sess.entry_media_refs.get(target_entry.seq, ()))
                        added_refs = tuple(r for r in refs if r not in existing_for_entry)
                        if added_refs:
                            sess.entry_media_refs[target_entry.seq] = sess.entry_media_refs.get(target_entry.seq, ()) + added_refs
                            media_dirty = True
                    if media_dirty:
                        sess.rebuild_projections()
                if not items_to_append and sess is not None and sess.entries:
                    sess.updated_at = now
                    if norm_turn:
                        sess.active_turn_id = norm_turn
                    sess.turn_open = True
                    self._sessions.move_to_end(key)
                    return sess.entries[-1], 0
            else:
                items_to_append = list(enumerate(cleaned_texts))

            for step_i, (orig_idx, cleaned) in enumerate(items_to_append):
                seq_arg = (client_seq + step_i) if client_seq is not None else None
                entry, is_new = self._append_locked(
                    agent_id,
                    sid,
                    cleaned,
                    norm_turn=norm_turn,
                    norm_source=norm_source,
                    harness=harness,
                    norm_media=tuple(media_by_idx.get(orig_idx, ())),
                    client_seq=seq_arg,
                    now=now,
                    wall_now=wall_now,
                    skip_prune=True,
                )
                last_entry = entry
                if is_new:
                    appended += 1
        assert last_entry is not None
        return last_entry, appended

    def _append_locked(
        self,
        agent_id: str,
        sid: str,
        cleaned: str,
        *,
        norm_turn: str,
        norm_source: str,
        harness: str,
        norm_media: tuple[str, ...],
        client_seq: int | None,
        now: float,
        wall_now: float,
        skip_prune: bool = False,
    ) -> tuple[LedgerEntry, bool]:
        if not skip_prune:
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

        def _attach_media_to_existing(target: LedgerEntry) -> None:
            if not norm_media:
                return
            existing_for_entry = set(target.media_refs) | set(sess.entry_media_refs.get(target.seq, ()))
            added_refs = tuple(r for r in norm_media if r not in existing_for_entry)
            if added_refs:
                sess.entry_media_refs[target.seq] = sess.entry_media_refs.get(target.seq, ()) + added_refs
                sess.rebuild_projections()

        # Idempotent deduplication for hooks that fire multiple times per turn (e.g., PreInvocation)
        if client_seq is not None and client_seq <= sess.max_client_seq and sess.entries:
            existing = sess.client_seq_index.get(client_seq)
            if existing is not None and existing.text == cleaned:
                _attach_media_to_existing(existing)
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
                _attach_media_to_existing(last)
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
            sess.rebuild_projections()
        else:
            sess.cached_texts = sess.cached_texts + (cleaned,)
            if norm_media:
                entry_idx = len(sess.entries) - 1
                existing_refs = set(sess.cached_media_refs)
                added = tuple(r for r in norm_media if r not in existing_refs)
                if added:
                    sess.cached_media_refs = sess.cached_media_refs + added
                for r in norm_media:
                    sess.cached_media_ref_positions[r] = entry_idx
            if client_seq is not None:
                sess.client_seq_index[client_seq] = entry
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
            key = (agent_id, sid)
            sess = self._sessions.get(key)
            if sess is None:
                return False
            if turn_id and sess.active_turn_id and sess.active_turn_id != turn_id.strip():
                return False
            sess.turn_open = False
            sess.updated_at = now
            self._sessions.move_to_end(key)
            return True

    def has_open_turn(self, agent_id: str, session_id: str) -> bool:
        """Return True if the session currently has an open active turn in the ledger."""
        sid = session_id.strip()
        if not sid:
            return False
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            sess = self._sessions.get((agent_id, sid))
            return bool(sess is not None and sess.turn_open)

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

            return {
                "session_id": resolved.session_id,
                "requested_session_id": sid,
                "is_subagent": resolved.session_id != sid,
                "harness": resolved.harness,
                "active_turn_id": resolved.active_turn_id,
                "turn_open": resolved.turn_open,
                "chain_head": resolved.chain_head,
                "entry_count": len(resolved.entries),
                "user_messages": list(resolved.cached_texts),
                "media_refs": list(resolved.cached_media_refs),
                "media_ref_positions": dict(resolved.cached_media_ref_positions),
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
