"""In-memory single-use TTL approval leases binding /v1/evaluate to MCP tools/call."""

from __future__ import annotations

import base64
import hashlib
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from .crypto import compute_call_fingerprint


@dataclass(frozen=True)
class Lease:
    fingerprint: str
    agent_id: str
    tool_uri: str
    expires_at: float
    decision_source: str  # "fast_pass" | "alignment_judge" | "human_approved"
    reason: str


class LeaseStore:
    """Thread-safe single-use approval lease cache (no DB transcript storage required)."""

    def __init__(self, default_ttl_seconds: float = 30.0) -> None:
        self._ttl = default_ttl_seconds
        self._lock = threading.Lock()
        self._leases: dict[str, list[Lease]] = {}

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
            self._prune_locked(now)
            self._leases.setdefault(fp, []).append(lease)
        return lease

    def consume(self, agent_id: str, tool_uri: str, tool_args: dict[str, Any]) -> Lease | None:
        now = time.monotonic()
        fp = compute_call_fingerprint(agent_id, tool_uri, tool_args)
        with self._lock:
            self._prune_locked(now)
            bucket = self._leases.get(fp)
            if not bucket:
                return None
            lease = bucket.pop(0)
            if not bucket:
                self._leases.pop(fp, None)
            return lease

    def _prune_locked(self, now: float) -> None:
        expired_keys = []
        for fp, bucket in self._leases.items():
            alive = [l for l in bucket if l.expires_at > now]
            if alive:
                self._leases[fp] = alive
            else:
                expired_keys.append(fp)
        for fp in expired_keys:
            self._leases.pop(fp, None)


class ExecutionContextStore:
    """
    Ephemeral in-memory store (default 90s TTL) holding verified user_messages, conversation_id,
    user_images, and preceding_assistant_proposal for an active `signet_execute` Code Mode run
    so every nested write tool call inside the script shares stateful KV-cache + conversational
    retry memory without persisting chat transcripts to SQLite.
    """

    def __init__(self, default_ttl_seconds: float = 90.0) -> None:
        self._ttl = default_ttl_seconds
        self._lock = threading.Lock()
        self._contexts: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}

    @staticmethod
    def _key(agent_id: str, execution_id: str) -> tuple[str, str]:
        return agent_id, execution_id

    def put(
        self,
        agent_id: str,
        execution_id: str,
        user_messages: list[str],
        *,
        conversation_id: str = "",
        user_images: list[dict[str, str]] | None = None,
        preceding_assistant_proposal: str = "",
        trusted_user_rules: list[str] | None = None,
        ttl_seconds: float | None = None,
    ) -> bool:
        now = time.monotonic()
        clean = [str(m).strip() for m in user_messages if str(m).strip()][-20:]
        payload: dict[str, Any] = {
            "user_messages": clean,
            "conversation_id": str(conversation_id or "").strip(),
            "user_images": list(user_images) if user_images else [],
            "preceding_assistant_proposal": str(preceding_assistant_proposal or "").strip()[:1600],
            "trusted_user_rules": [str(r).strip() for r in (trusted_user_rules or []) if str(r).strip()],
        }
        with self._lock:
            self._prune_locked(now)
            key = self._key(agent_id, execution_id)
            if execution_id.startswith("call:") and key in self._contexts:
                return False
            self._contexts[key] = (now + (ttl_seconds or self._ttl), payload)
            return True

    def get_context(
        self, agent_id: str, execution_id: str, *, run_id: str = "", conversation_id: str = ""
    ) -> dict[str, Any]:
        """A signed registration for a snippet belongs to one bridge run, even for identical code."""

        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._contexts.get(self._key(agent_id, execution_id))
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
                    "preceding_assistant_proposal": "",
                    "trusted_user_rules": [],
                }
            ctx = entry[1]
            return {
                "user_messages": list(ctx.get("user_messages") or []),
                "conversation_id": str(ctx.get("conversation_id") or ""),
                "user_images": list(ctx.get("user_images") or []),
                "preceding_assistant_proposal": str(ctx.get("preceding_assistant_proposal") or ""),
                "trusted_user_rules": list(ctx.get("trusted_user_rules") or []),
            }

    def get(self, agent_id: str, execution_id: str) -> list[str]:
        return list(self.get_context(agent_id, execution_id)["user_messages"])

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

    def __init__(self, max_items: int = 64, ttl_seconds: float = 3600.0) -> None:
        self._max_items = max_items
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._blobs: OrderedDict[str, tuple[float, dict[str, str]]] = OrderedDict()
        self.instance_id: str = secrets.token_hex(8)

    def _prune_locked(self, now: float) -> None:
        dead = [h for h, (exp, _) in self._blobs.items() if exp <= now]
        for h in dead:
            self._blobs.pop(h, None)

    def put_images(self, images: list[dict[str, str]] | None) -> list[str]:
        """Store images by SHA-256 and return their digests."""
        if not images:
            return []
        now = time.monotonic()
        hashes: list[str] = []
        with self._lock:
            self._prune_locked(now)
            for item in images:
                if not isinstance(item, dict):
                    continue
                mime = str(item.get("mime_type") or "").strip().lower()
                data = str(item.get("data") or "").strip()
                if not mime.startswith("image/") or not data:
                    continue
                digest = compute_image_sha256(data)
                self._blobs[digest] = (now + self._ttl, {"mime_type": mime, "data": data})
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
        Ingest any inline images and resolve any SHA-256 refs.

        Returns `(combined_images, cached_hashes, missing_refs)` preserving ref order.
        """
        uploaded_hashes = self.put_images(inline_images)
        now = time.monotonic()
        resolved: list[dict[str, str]] = []
        seen: set[str] = set()
        missing: list[str] = []

        with self._lock:
            self._prune_locked(now)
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
