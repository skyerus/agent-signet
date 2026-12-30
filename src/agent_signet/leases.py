"""In-memory single-use TTL approval leases binding /v1/evaluate to MCP tools/call."""

from __future__ import annotations

import base64
import hashlib
import secrets
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any

from .crypto import canonical_json, compute_call_fingerprint
from .ledger import is_short_affirmative_steer


@dataclass(frozen=True)
class Lease:
    fingerprint: str
    agent_id: str
    tool_uri: str
    expires_at: float
    decision_source: str  # "fast_pass" | "alignment_judge" | "human_approved"
    reason: str


@dataclass(frozen=True)
class LeaseRejection:
    fingerprint: str
    agent_id: str
    tool_uri: str
    expires_at: float
    decision: str  # "ask" | "deny"
    stage: str
    reason: str


class LeaseStore:
    """Thread-safe single-use approval lease cache (no DB transcript storage required)."""

    def __init__(self, default_ttl_seconds: float = 30.0) -> None:
        self._ttl = default_ttl_seconds
        self._lock = threading.Lock()
        self._leases: dict[str, deque[Lease]] = {}
        self._rejections: dict[str, LeaseRejection] = {}
        self._last_prune: float = 0.0

    def mint(
        self,
        agent_id: str,
        tool_uri: str,
        tool_args: dict[str, Any],
        decision_source: str,
        reason: str = "",
        ttl_seconds: float | None = None,
    ) -> Lease:
        now = time.monotonic()
        fp = compute_call_fingerprint(agent_id, tool_uri, tool_args)
        lease = Lease(
            fingerprint=fp,
            agent_id=agent_id,
            tool_uri=tool_uri,
            expires_at=now + (ttl_seconds if ttl_seconds is not None else self._ttl),
            decision_source=decision_source,
            reason=reason,
        )
        with self._lock:
            self._maybe_prune_locked(now)
            bucket = self._leases.get(fp)
            if bucket is None:
                bucket = deque()
                self._leases[fp] = bucket
            bucket.append(lease)
        return lease

    def _consume_fp_locked(self, fp: str, now: float) -> Lease | None:
        bucket = self._leases.get(fp)
        if not bucket:
            return None
        while bucket:
            lease = bucket.popleft()
            if lease.expires_at > now:
                if not bucket:
                    self._leases.pop(fp, None)
                return lease
        self._leases.pop(fp, None)
        return None

    def consume(self, agent_id: str, tool_uri: str, tool_args: dict[str, Any]) -> Lease | None:
        now = time.monotonic()
        fp = compute_call_fingerprint(agent_id, tool_uri, tool_args)
        with self._lock:
            self._maybe_prune_locked(now)
            return self._consume_fp_locked(fp, now)

    def consume_any(self, agent_id: str, tool_uris: list[str] | tuple[str, ...], tool_args: dict[str, Any]) -> Lease | None:
        """Try consuming a lease for the first matching tool_uri, serializing tool_args only once."""
        if not tool_uris:
            return None
        now = time.monotonic()
        args_json = canonical_json(tool_args)
        aid_json = canonical_json(agent_id)
        fps = [
            hashlib.sha256(
                f'{{"agent_id":{aid_json},"tool_args":{args_json},"tool_uri":{canonical_json(uri)}}}'.encode("utf-8")
            ).hexdigest()
            for uri in tool_uris
        ]
        with self._lock:
            self._maybe_prune_locked(now)
            for fp in fps:
                lease = self._consume_fp_locked(fp, now)
                if lease is not None:
                    return lease
        return None

    def record_rejection(
        self,
        agent_id: str,
        tool_uri: str,
        tool_args: dict[str, Any],
        decision: str,
        stage: str,
        reason: str = "",
        ttl_seconds: float | None = None,
    ) -> LeaseRejection:
        """Record a short-lived diagnostic reason when /v1/browser/evaluate withholds a lease."""
        now = time.monotonic()
        fp = compute_call_fingerprint(agent_id, tool_uri, tool_args)
        rej = LeaseRejection(
            fingerprint=fp,
            agent_id=agent_id,
            tool_uri=tool_uri,
            expires_at=now + (ttl_seconds if ttl_seconds is not None else self._ttl),
            decision=decision,
            stage=stage,
            reason=reason,
        )
        with self._lock:
            self._maybe_prune_locked(now)
            self._rejections[fp] = rej
        return rej

    def consume_rejection_any(
        self,
        agent_id: str,
        tool_uris: list[str] | tuple[str, ...],
        tool_args: dict[str, Any],
    ) -> LeaseRejection | None:
        """Look up and consume a recent matching rejection diagnostic (never grants a lease)."""
        if not tool_uris:
            return None
        now = time.monotonic()
        args_json = canonical_json(tool_args)
        aid_json = canonical_json(agent_id)
        fps = [
            hashlib.sha256(
                f'{{"agent_id":{aid_json},"tool_args":{args_json},"tool_uri":{canonical_json(uri)}}}'.encode("utf-8")
            ).hexdigest()
            for uri in tool_uris
        ]
        with self._lock:
            self._maybe_prune_locked(now)
            for fp in fps:
                rej = self._rejections.pop(fp, None)
                if rej is not None and rej.expires_at > now:
                    return rej
        return None

    def _maybe_prune_locked(self, now: float) -> None:
        if len(self._leases) > 512 or len(self._rejections) > 512 or (now - self._last_prune) >= 5.0:
            self._prune_locked(now)
            self._last_prune = now

    def _prune_locked(self, now: float) -> None:
        expired_keys = []
        for fp, bucket in self._leases.items():
            while bucket and bucket[0].expires_at <= now:
                bucket.popleft()
            if not bucket:
                expired_keys.append(fp)
        for fp in expired_keys:
            self._leases.pop(fp, None)
        expired_rej = [fp for fp, rej in self._rejections.items() if rej.expires_at <= now]
        for fp in expired_rej:
            self._rejections.pop(fp, None)


class ExecutionContextStore:
    """
    Ephemeral in-memory store (default 90s TTL) holding verified user_messages, conversation_id,
    user_images, and preceding_assistant_proposal for an active `signet_execute` Code Mode run
    so every nested write tool call inside the script shares stateful KV-cache + conversational
    retry memory without persisting chat transcripts to SQLite.
    """

    def __init__(self, default_ttl_seconds: float = 300.0, max_items: int = 512) -> None:
        self._ttl = default_ttl_seconds
        self._max_items = max(16, int(max_items))
        self._lock = threading.Lock()
        self._contexts: OrderedDict[tuple[str, str], tuple[float, dict[str, Any]]] = OrderedDict()
        self._last_prune: float = 0.0

    @staticmethod
    def _key(agent_id: str, execution_id: str) -> tuple[str, str]:
        return agent_id, execution_id

    @staticmethod
    def _cap_messages_and_positions(
        raw_msgs: list[str],
        raw_positions: dict[str, int] | None,
        *,
        max_msgs: int = 60,
        anchor_first: int = 4,
    ) -> tuple[list[str], dict[str, int]]:
        if len(raw_msgs) > max_msgs:
            drop = len(raw_msgs) - max_msgs
            clean = raw_msgs[:anchor_first] + raw_msgs[anchor_first + drop :]
        else:
            drop = 0
            clean = list(raw_msgs)
        norm_positions: dict[str, int] = {}
        if isinstance(raw_positions, dict):
            for k, v in list(raw_positions.items())[:32]:
                key = str(k or "").strip().lower()
                if not key or isinstance(v, bool) or not isinstance(v, int):
                    continue
                if drop > 0:
                    if v >= anchor_first + drop:
                        v = v - drop
                    elif v >= anchor_first:
                        v = anchor_first - 1
                norm_positions[key] = v
        return clean, norm_positions

    def delete(self, agent_id: str, execution_id: str) -> bool:
        """Invalidate and remove a cached execution context (e.g. when a turn closes)."""
        with self._lock:
            return self._contexts.pop(self._key(agent_id, execution_id), None) is not None

    def put(
        self,
        agent_id: str,
        execution_id: str,
        user_messages: list[str],
        *,
        conversation_id: str = "",
        user_images: list[dict[str, str]] | None = None,
        user_audio: list[dict[str, str]] | None = None,
        user_audio_positions: dict[str, int] | None = None,
        pre_resolved_audio_refs: list[str] | None = None,
        preceding_assistant_proposal: str = "",
        trusted_user_rules: list[str] | None = None,
        ttl_seconds: float | None = None,
        merge_if_active: bool = False,
    ) -> bool:
        now = time.monotonic()
        raw_clean = [str(m).strip() for m in user_messages if str(m).strip()]
        conv_id = str(conversation_id or "").strip()
        inc_images = list(user_images) if user_images else []
        inc_audio = list(user_audio) if user_audio else []
        inc_positions: dict[str, int] = {}
        if isinstance(user_audio_positions, dict):
            for k, v in list(user_audio_positions.items())[:32]:
                key = str(k or "").strip().lower()
                if key and not isinstance(v, bool) and isinstance(v, int):
                    inc_positions[key] = v
        inc_preresolved = [str(r).strip().lower() for r in (pre_resolved_audio_refs or []) if str(r or "").strip()]
        inc_proposal = str(preceding_assistant_proposal or "").strip()[:1600]
        inc_rules = [str(r).strip() for r in (trusted_user_rules or []) if str(r).strip()]

        with self._lock:
            self._maybe_prune_locked(now)
            key = self._key(agent_id, execution_id)
            existing = self._contexts.get(key)
            if existing is not None and existing[0] <= now:
                self._contexts.pop(key, None)
                existing = None
            if execution_id.startswith("call:") and existing is not None:
                return False

            should_merge = False
            if existing is not None and execution_id.startswith("turn:"):
                prev = existing[1]
                prev_conv = str(prev.get("conversation_id") or "").strip()
                same_conv = (not conv_id) or (not prev_conv) or (conv_id == prev_conv)
                if same_conv and (
                    merge_if_active
                    or (len(raw_clean) == 1 and is_short_affirmative_steer(raw_clean[0]))
                ):
                    should_merge = True

            if should_merge and existing is not None:
                prev = existing[1]
                prev_msgs = list(prev.get("user_messages") or [])
                base_offset = len(prev_msgs)
                combined_msgs = prev_msgs + raw_clean
                combined_pos = dict(prev.get("user_audio_positions") or {})
                for k, v in inc_positions.items():
                    combined_pos[k] = base_offset + max(0, v)
                clean, norm_positions = self._cap_messages_and_positions(combined_msgs, combined_pos)

                merged_images = list(prev.get("user_images") or [])
                seen_imgs = {
                    (str(i.get("mime_type") or i.get("media_type") or ""), str(i.get("data") or ""))
                    for i in merged_images
                    if isinstance(i, dict)
                }
                for img in inc_images:
                    if isinstance(img, dict):
                        sig = (str(img.get("mime_type") or img.get("media_type") or ""), str(img.get("data") or ""))
                        if sig not in seen_imgs:
                            seen_imgs.add(sig)
                            merged_images.append(img)

                merged_audio = list(prev.get("user_audio") or [])
                seen_aud = {str(a.get("data") or "") for a in merged_audio if isinstance(a, dict)}
                for aud in inc_audio:
                    if isinstance(aud, dict):
                        d = str(aud.get("data") or "")
                        if d and d not in seen_aud:
                            seen_aud.add(d)
                            merged_audio.append(aud)

                merged_preresolved = list(prev.get("pre_resolved_audio_refs") or [])
                for ref in inc_preresolved:
                    if ref not in merged_preresolved:
                        merged_preresolved.append(ref)

                payload: dict[str, Any] = {
                    "user_messages": clean,
                    "conversation_id": conv_id or str(prev.get("conversation_id") or ""),
                    "user_images": merged_images,
                    "user_audio": merged_audio,
                    "user_audio_positions": norm_positions,
                    "pre_resolved_audio_refs": merged_preresolved,
                    "preceding_assistant_proposal": inc_proposal or str(prev.get("preceding_assistant_proposal") or ""),
                    "trusted_user_rules": inc_rules or list(prev.get("trusted_user_rules") or []),
                }
            else:
                clean, norm_positions = self._cap_messages_and_positions(raw_clean, inc_positions)
                payload = {
                    "user_messages": clean,
                    "conversation_id": conv_id,
                    "user_images": inc_images,
                    "user_audio": inc_audio,
                    "user_audio_positions": norm_positions,
                    "pre_resolved_audio_refs": inc_preresolved,
                    "preceding_assistant_proposal": inc_proposal,
                    "trusted_user_rules": inc_rules,
                }

            self._contexts[key] = (now + (ttl_seconds or self._ttl), payload)
            self._contexts.move_to_end(key)
            while len(self._contexts) > self._max_items:
                self._contexts.popitem(last=False)
            return True

    def get_context(
        self, agent_id: str, execution_id: str, *, run_id: str = "", conversation_id: str = ""
    ) -> dict[str, Any]:
        """A signed registration for a snippet belongs to one bridge run, even for identical code."""

        now = time.monotonic()
        with self._lock:
            self._maybe_prune_locked(now)
            key = self._key(agent_id, execution_id)
            entry = self._contexts.get(key)
            if entry is not None and entry[0] <= now:
                self._contexts.pop(key, None)
                entry = None
            if entry and run_id:
                saved = entry[1]
                if conversation_id and saved["conversation_id"] and conversation_id != saved["conversation_id"]:
                    entry = None
                elif not execution_id.startswith("turn:") and saved.setdefault("run_id", run_id) != run_id:
                    entry = None
            if not entry:
                return {
                    "user_messages": [],
                    "conversation_id": "",
                    "user_images": [],
                    "user_audio": [],
                    "user_audio_positions": {},
                    "pre_resolved_audio_refs": [],
                    "preceding_assistant_proposal": "",
                    "trusted_user_rules": [],
                }
            ctx = entry[1]
            # Keep active multi-call Code Mode runs alive while the same run_id is still executing.
            if run_id and not execution_id.startswith("turn:"):
                self._contexts[key] = (max(entry[0], now + self._ttl), ctx)
                self._contexts.move_to_end(key)
            return {
                "user_messages": list(ctx.get("user_messages") or []),
                "conversation_id": str(ctx.get("conversation_id") or ""),
                "user_images": list(ctx.get("user_images") or []),
                "user_audio": list(ctx.get("user_audio") or []),
                "user_audio_positions": dict(ctx.get("user_audio_positions") or {}),
                "pre_resolved_audio_refs": list(ctx.get("pre_resolved_audio_refs") or []),
                "preceding_assistant_proposal": str(ctx.get("preceding_assistant_proposal") or ""),
                "trusted_user_rules": list(ctx.get("trusted_user_rules") or []),
            }

    def get(self, agent_id: str, execution_id: str) -> list[str]:
        now = time.monotonic()
        with self._lock:
            entry = self._contexts.get(self._key(agent_id, execution_id))
            if entry is None or entry[0] <= now:
                return []
            return list(entry[1].get("user_messages") or [])

    def _maybe_prune_locked(self, now: float) -> None:
        if len(self._contexts) > self._max_items or (now - self._last_prune) >= 5.0:
            self._prune_locked(now)
            self._last_prune = now

    def _prune_locked(self, now: float) -> None:
        dead = [k for k, (exp, _) in self._contexts.items() if exp <= now]
        for k in dead:
            self._contexts.pop(k, None)


def compute_image_sha256(b64_data: str) -> str:
    """Compute SHA-256 hex digest of a base64-encoded image payload."""
    try:
        raw = base64.b64decode(b64_data, validate=False)
    except Exception:
        raw = b64_data.encode("ascii", errors="ignore")
    return hashlib.sha256(raw).hexdigest()


class ImageBlobCache:
    """
    Thread-safe ephemeral content-addressed cache for trusted user_images.

    Eliminates repeated multi-MB base64 uploads over SSH/HTTP on consecutive hook calls
    by letting hooks send 64-byte SHA-256 refs after the first upload. If a ref is
    missing (e.g. after server restart or TTL eviction), callers report `missing_refs`
    so the hook transparently re-uploads once (100% fail-closed).
    """

    def __init__(
        self,
        max_items: int = 64,
        ttl_seconds: float = 3600.0,
        *,
        allowed_prefixes: tuple[str, ...] = ("image/",),
        instance_id: str | None = None,
    ) -> None:
        self._max_items = max_items
        self._ttl = ttl_seconds
        self._allowed_prefixes = tuple(str(p).strip().lower() for p in allowed_prefixes if str(p).strip()) or ("image/",)
        self._lock = threading.Lock()
        self._blobs: OrderedDict[str, tuple[float, dict[str, str]]] = OrderedDict()
        self.instance_id: str = str(instance_id).strip() if instance_id else secrets.token_hex(8)

    def _prune_locked(self, now: float) -> None:
        # OrderedDict is kept in access/insertion order, so check head first
        while self._blobs:
            first_key, (exp, _) = next(iter(self._blobs.items()))
            if exp <= now:
                self._blobs.pop(first_key, None)
            else:
                break

    def _prepare_inline_images(self, images: list[dict[str, str]] | None) -> list[tuple[str, dict[str, str]]]:
        """Decode and hash inline media blobs outside the cache lock."""
        if not images:
            return []
        prepared: list[tuple[str, dict[str, str]]] = []
        for item in images:
            if not isinstance(item, dict):
                continue
            mime = str(item.get("mime_type") or item.get("mimeType") or "").split(";", 1)[0].strip().lower()
            data = str(item.get("data") or "").strip()
            if not data or not any(mime.startswith(pref) for pref in self._allowed_prefixes):
                continue
            digest = compute_image_sha256(data)
            prepared.append((digest, {"mime_type": mime, "data": data}))
        return prepared

    def get_blob(self, digest: str) -> dict[str, str] | None:
        """Fetch a single cached media blob by SHA-256 digest without modifying missing state."""
        h = str(digest or "").strip().lower()
        if not h:
            return None
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._blobs.get(h)
            if entry is None or entry[0] <= now:
                self._blobs.pop(h, None)
                return None
            self._blobs.move_to_end(h)
            return dict(entry[1])

    def put_images(self, images: list[dict[str, str]] | None) -> list[str]:
        """Store images by SHA-256 and return their digests."""
        prepared = self._prepare_inline_images(images)
        if not prepared:
            return []
        now = time.monotonic()
        hashes: list[str] = []
        with self._lock:
            self._prune_locked(now)
            for digest, blob in prepared:
                self._blobs[digest] = (now + self._ttl, blob)
                self._blobs.move_to_end(digest)
                hashes.append(digest)
            while len(self._blobs) > self._max_items:
                self._blobs.popitem(last=False)
        return hashes

    def resolve_and_merge(
        self,
        inline_images: list[dict[str, str]] | None,
        image_refs: list[str] | None,
    ) -> tuple[list[dict[str, str]], list[str], list[str]]:
        """
        Ingest any inline images and resolve any SHA-256 refs in a single lock acquisition.

        Returns `(combined_images, cached_hashes, missing_refs)` preserving ref order.
        """
        prepared = self._prepare_inline_images(inline_images)
        now = time.monotonic()
        uploaded_hashes: list[str] = []
        resolved: list[dict[str, str]] = []
        seen: set[str] = set()
        missing: list[str] = []

        with self._lock:
            self._prune_locked(now)
            for digest, blob in prepared:
                self._blobs[digest] = (now + self._ttl, blob)
                self._blobs.move_to_end(digest)
                uploaded_hashes.append(digest)
            while len(self._blobs) > self._max_items:
                self._blobs.popitem(last=False)

            for ref in image_refs or []:
                h = str(ref or "").strip().lower()
                if not h or h in seen:
                    continue
                entry = self._blobs.get(h)
                if entry is None:
                    missing.append(h)
                    continue
                exp, blob = entry
                if exp <= now:
                    self._blobs.pop(h, None)
                    missing.append(h)
                    continue
                self._blobs.move_to_end(h)
                resolved.append(dict(blob))
                seen.add(h)

            for h in uploaded_hashes:
                if h in seen:
                    continue
                entry = self._blobs.get(h)
                if entry is not None:
                    resolved.append(dict(entry[1]))
                    seen.add(h)

        all_cached = list(dict.fromkeys([*(r for r in (image_refs or []) if str(r).strip().lower() in seen), *uploaded_hashes]))
        return resolved, all_cached, missing


MediaBlobCache = ImageBlobCache


class CronRunCounter:
    """Thread-safe bounded counter enforcing max_writes_per_run for Owner-Sealed Cron Mandates."""

    def __init__(self, window_seconds: float = 3600.0, max_items: int = 1024) -> None:
        self._window = float(window_seconds)
        self._max_items = max(32, int(max_items))
        self._lock = threading.Lock()
        self._runs: OrderedDict[tuple[str, str, str], tuple[float, int]] = OrderedDict()

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, (exp, _) in self._runs.items() if exp <= now]
        for k in expired:
            self._runs.pop(k, None)

    def count(self, agent_id: str, mandate_id: str, run_key: str) -> int:
        now = time.monotonic()
        key = (agent_id, mandate_id, run_key or "default")
        with self._lock:
            self._prune_locked(now)
            entry = self._runs.get(key)
            if entry is None or entry[0] <= now:
                self._runs.pop(key, None)
                return 0
            return entry[1]

    def increment(self, agent_id: str, mandate_id: str, run_key: str) -> int:
        now = time.monotonic()
        key = (agent_id, mandate_id, run_key or "default")
        with self._lock:
            self._prune_locked(now)
            entry = self._runs.get(key)
            cur = entry[1] if (entry is not None and entry[0] > now) else 0
            nxt = cur + 1
            self._runs[key] = (now + self._window, nxt)
            self._runs.move_to_end(key)
            while len(self._runs) > self._max_items:
                self._runs.popitem(last=False)
            return nxt
