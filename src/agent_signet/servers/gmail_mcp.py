#!/usr/bin/env python3
"""
Lightweight Gmail REST API v1 stdio MCP server hosted inside Agent Signet.

Receives `access_token` (and optional `expected_mailbox` guard) strictly from Agent Signet's
encrypted Vault via process env (auto-refreshed by UpstreamManager).
"""

from __future__ import annotations

import base64
from collections import OrderedDict
import difflib
import hashlib
import io
import json
import math
import mimetypes
import os
import random
import re
import threading
import time
import urllib.error
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any

from agent_signet.http_pool import HTTPConnectionPool
from agent_signet.servers._stdio_common import (
    scrub_secrets,
    serve_mcp_stdio,
    validate_header_value,
    validate_id,
)

_HTTP_POOL = HTTPConnectionPool(max_per_host=8, idle_ttl_seconds=60.0)
_FETCH_POOL = ThreadPoolExecutor(max_workers=4)

BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
UPLOAD_BASE = "https://gmail.googleapis.com/upload/gmail/v1/users/me"
MAX_OUTBOUND_ATTACHMENT_BYTES = 5 * 1024 * 1024
MAX_OUTBOUND_ATTACHMENTS = 20
_SIMPLE_RAW_MIME_LIMIT = 3_500_000
_SAFE_MIME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,127}$")
_LIST_MESSAGE_FIELDS = (
    "id,threadId,snippet,labelIds,"
    "payload(headers,filename,parts(filename,parts(filename,parts(filename))))"
)
_LIST_MESSAGE_METADATA_FIELDS = "id,threadId,snippet,labelIds,payload(headers)"
_MAX_QUOTA_RETRIES = 5
_BACKOFF_BASE_SECONDS = 1.0
_BACKOFF_MAX_DELAY_SECONDS = 10.0
_BACKOFF_MAX_TOTAL_WAIT_SECONDS = 28.0
_LIST_FETCH_RATE_PER_SECOND = 12.0
_LIST_FETCH_BURST = 12.0
_LIST_META_CACHE_TTL_SECONDS = 120.0
_LIST_META_CACHE_MAX = 512
_QUOTA_403_TOKENS = (
    "ratelimitexceeded",
    "userratelimitexceeded",
    "quota exceeded",
    "total query cost",
)
_NON_RETRYABLE_403_TOKENS = (
    "access_token_scope_insufficient",
    "insufficientpermissions",
    "insufficient permission",
    "dailylimitexceeded",
)


class _QuotaPacer:
    """Thread-safe token-bucket pacer + shared 403/429 cooldown gate for Gmail API calls."""

    def __init__(self, rate_per_second: float = _LIST_FETCH_RATE_PER_SECOND, burst: float = _LIST_FETCH_BURST) -> None:
        self._rate = max(1.0, float(rate_per_second))
        self._burst = max(1.0, float(burst))
        self._lock = threading.Lock()
        self._tokens = self._burst
        self._last_refill = time.monotonic()
        self._cooldown_until = 0.0

    def reset(self) -> None:
        with self._lock:
            self._tokens = self._burst
            self._last_refill = time.monotonic()
            self._cooldown_until = 0.0

    def record_cooldown(self, delay: float) -> float:
        now = time.monotonic()
        target = now + max(0.0, float(delay))
        with self._lock:
            if target > self._cooldown_until:
                self._cooldown_until = target
            # Drain burst tokens on a quota hit so sibling workers resume smoothly after cooldown.
            self._tokens = 0.0
            self._last_refill = max(self._last_refill, now)
            return self._cooldown_until

    def finish_cooldown(self, until: float) -> None:
        """Clear the shared cooldown once the thread that set it finishes sleeping."""
        with self._lock:
            if self._cooldown_until <= until:
                self._cooldown_until = 0.0

    def pending_peer_cooldown(self, own_until: float) -> tuple[float, float]:
        """Return `(wait_seconds, shared_until)` if another thread raised a newer cooldown."""
        now = time.monotonic()
        with self._lock:
            if self._cooldown_until <= own_until or self._cooldown_until <= now:
                return 0.0, max(own_until, self._cooldown_until)
            return self._cooldown_until - now, self._cooldown_until

    def acquire_rate_slot(self) -> float:
        """Reserve one paced request slot, returning the sleep duration applied (0 when burst available)."""
        with self._lock:
            now = time.monotonic()
            elapsed = max(0.0, now - self._last_refill)
            self._tokens = min(self._burst, self._tokens + elapsed * self._rate)
            self._last_refill = now
            wait = 0.0
            if self._tokens >= 1.0:
                self._tokens -= 1.0
            else:
                wait = (1.0 - self._tokens) / self._rate
                self._tokens = 0.0
                self._last_refill = now + wait
            if self._cooldown_until > now:
                wait = max(wait, self._cooldown_until - now)
        if wait > 0.0:
            time.sleep(wait)
        return wait


_QUOTA_PACER = _QuotaPacer()
_LIST_META_CACHE_LOCK = threading.Lock()
_LIST_META_CACHE: OrderedDict[tuple[str, str, bool], tuple[float, dict[str, Any]]] = OrderedDict()
_ATTACHMENT_META_CACHE: OrderedDict[tuple[str, str], tuple[float, list[dict[str, Any]]]] = OrderedDict()
_ATTACHMENT_META_CACHE_MAX = 256


def _token_cache_key(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16] if token else ""


def _put_cached_attachment_meta(token: str, msg_id: str, attachments: list[dict[str, Any]]) -> None:
    if not msg_id or not attachments:
        return
    key = (_token_cache_key(token), msg_id)
    now = time.monotonic()
    snapshot = [dict(item) for item in attachments]
    with _LIST_META_CACHE_LOCK:
        _ATTACHMENT_META_CACHE[key] = (now + _LIST_META_CACHE_TTL_SECONDS, snapshot)
        _ATTACHMENT_META_CACHE.move_to_end(key)
        while _ATTACHMENT_META_CACHE:
            first_k, (exp, _) = next(iter(_ATTACHMENT_META_CACHE.items()))
            if exp <= now or len(_ATTACHMENT_META_CACHE) > _ATTACHMENT_META_CACHE_MAX:
                _ATTACHMENT_META_CACHE.pop(first_k, None)
            else:
                break


def _get_cached_attachment_meta(token: str, msg_id: str) -> list[dict[str, Any]] | None:
    key = (_token_cache_key(token), msg_id)
    now = time.monotonic()
    with _LIST_META_CACHE_LOCK:
        hit = _ATTACHMENT_META_CACHE.get(key)
        if hit is None:
            return None
        exp, items = hit
        if exp <= now:
            _ATTACHMENT_META_CACHE.pop(key, None)
            return None
        _ATTACHMENT_META_CACHE.move_to_end(key)
        return [dict(item) for item in items]


def _get_cached_list_item(token: str, msg_id: str, include_attachments: bool) -> dict[str, Any] | None:
    if not token:
        return None
    key = (_token_cache_key(token), msg_id, include_attachments)
    now = time.monotonic()
    with _LIST_META_CACHE_LOCK:
        hit = _LIST_META_CACHE.get(key)
        if hit is None:
            return None
        exp, item = hit
        if exp <= now:
            _LIST_META_CACHE.pop(key, None)
            return None
        _LIST_META_CACHE.move_to_end(key)
        return dict(item)


def _put_cached_list_item(token: str, msg_id: str, include_attachments: bool, item: dict[str, Any]) -> None:
    if not token:
        return
    key = (_token_cache_key(token), msg_id, include_attachments)
    now = time.monotonic()
    with _LIST_META_CACHE_LOCK:
        _LIST_META_CACHE[key] = (now + _LIST_META_CACHE_TTL_SECONDS, dict(item))
        _LIST_META_CACHE.move_to_end(key)
        while _LIST_META_CACHE:
            first_k, (exp, _) = next(iter(_LIST_META_CACHE.items()))
            if exp <= now or len(_LIST_META_CACHE) > _LIST_META_CACHE_MAX:
                _LIST_META_CACHE.pop(first_k, None)
            else:
                break


def _clear_runtime_caches() -> None:
    _QUOTA_PACER.reset()
    with _LIST_META_CACHE_LOCK:
        _LIST_META_CACHE.clear()
        _ATTACHMENT_META_CACHE.clear()

TOOLS: list[dict[str, Any]] = [
    {"name": "get_profile", "description": "Get verified Gmail mailbox address and message counts.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
    {
        "name": "list_messages",
        "description": (
            "Search and list recent Gmail messages using Gmail query syntax with metadata (from, subject, date, snippet, attachments). "
            "Prefer focused date/sender queries and modest max_results (default 20, max 50) or include_attachments=false for broad scans "
            "to conserve Gmail Total Query Cost quota."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Optional Gmail search query (e.g. 'from:alice subject:invoice has:attachment')."},
                "max_results": {"type": "integer", "description": "Max messages to return (default 20, max 50)."},
                "include_attachments": {
                    "type": "boolean",
                    "description": "Include attachment filenames (default true). Set false for lighter metadata-only scans.",
                },
            },
        },
    },
    {
        "name": "read_message",
        "description": (
            "Read or get a specific Gmail message body, headers, and attachment metadata by ID "
            "(accepts 'id' or 'message_id'; alias: get_message). Defaults to clean text "
            "(converts HTML-only emails to readable text without CSS/tag bloat) up to 32,000 chars; "
            "supports body_format ('text'|'html_text'|'html'), body_offset, and max_chars (up to 200,000) "
            "for long emails."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Gmail message ID."},
                "message_id": {"type": "string", "description": "Optional alias for 'id'."},
                "body_format": {
                    "type": "string",
                    "enum": ["text", "html_text", "html"],
                    "description": (
                        "Body extraction mode: 'text' (default; prefers text/plain, converts HTML-only emails "
                        "to clean readable text), 'html_text' (clean readable text extracted from HTML part), "
                        "or 'html' (raw HTML)."
                    ),
                },
                "max_chars": {
                    "type": "integer",
                    "description": "Max body characters to return (default 32000, max 200000).",
                },
                "body_offset": {
                    "type": "integer",
                    "description": "Character offset into the extracted body for reading long messages (default 0).",
                },
            },
            "required": ["id"],
        },
    },
    {"name": "list_attachments", "description": "List attachments on a Gmail message with attachment_id, filename, mime_type, size, and part_id.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"message_id": {"type": "string", "description": "Gmail message ID."}}, "required": ["message_id"]}},
    {"name": "get_attachment", "description": "Download a Gmail message attachment by message_id and attachment_id (or filename/part_id). Returns metadata, sha256, standard base64 data (data_base64), and UTF-8 text for text MIME types.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"message_id": {"type": "string", "description": "Gmail message ID."}, "attachment_id": {"type": "string", "description": "Gmail attachment ID from read_message or list_attachments."}, "filename": {"type": "string", "description": "Attachment filename to match if attachment_id is omitted."}, "part_id": {"type": "string", "description": "MIME part ID to match if attachment_id is omitted."}, "max_bytes": {"type": "integer", "description": "Optional safety cap on decoded attachment bytes (default 10485760 = 10 MiB, max 26214400 = 25 MiB)."}}, "required": ["message_id"]}},
    {"name": "list_labels", "description": "List Gmail labels.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
    {
        "name": "create_draft",
        "description": (
            "Create a Gmail draft (optionally with file attachments, cc/bcc, or thread reply) without sending. "
            "Supports inline text/base64 attachments up to 5 MiB total; for larger ZIPs/media, upload via "
            "google-workspace drive_create_upload_session and share the link."
        ),
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string", "description": "Recipient email address(es)."},
                "subject": {"type": "string", "description": "Email subject line."},
                "body": {"type": "string", "description": "Plain-text email body."},
                "cc": {"type": "string", "description": "Optional comma-separated CC recipients."},
                "bcc": {"type": "string", "description": "Optional comma-separated BCC recipients."},
                "thread_id": {"type": "string", "description": "Optional Gmail thread ID to attach this draft to."},
                "in_reply_to": {"type": "string", "description": "Optional RFC 5322 Message-ID header for reply threading."},
                "attachments": {
                    "type": "array",
                    "description": (
                        "Optional list of file attachments (up to 5 MiB total decoded; each object needs "
                        "'filename' plus either 'content_base64' or 'content_text', and optional 'mime_type')."
                    ),
                    "items": {
                        "type": "object",
                        "properties": {
                            "filename": {"type": "string", "description": "Attachment filename (e.g. 'walkthrough.zip')."},
                            "mime_type": {"type": "string", "description": "Optional MIME type (auto-guessed from filename if omitted)."},
                            "content_base64": {"type": "string", "description": "Base64-encoded binary file content."},
                            "content_text": {"type": "string", "description": "UTF-8 text file content (mutually exclusive with content_base64)."},
                        },
                        "required": ["filename"],
                    },
                },
            },
            "required": ["to", "subject", "body"],
        },
    },
    {
        "name": "send_email",
        "description": (
            "Send an email from this connected Gmail account (optionally with file attachments, cc/bcc, or thread reply). "
            "Supports inline text/base64 attachments up to 5 MiB total; for larger ZIPs/media, upload via "
            "google-workspace drive_create_upload_session and share the link."
        ),
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string", "description": "Recipient email address(es)."},
                "subject": {"type": "string", "description": "Email subject line."},
                "body": {"type": "string", "description": "Plain-text email body."},
                "cc": {"type": "string", "description": "Optional comma-separated CC recipients."},
                "bcc": {"type": "string", "description": "Optional comma-separated BCC recipients."},
                "thread_id": {"type": "string", "description": "Optional Gmail thread ID to attach this reply to."},
                "in_reply_to": {"type": "string", "description": "Optional RFC 5322 Message-ID header for reply threading."},
                "attachments": {
                    "type": "array",
                    "description": (
                        "Optional list of file attachments (up to 5 MiB total decoded; each object needs "
                        "'filename' plus either 'content_base64' or 'content_text', and optional 'mime_type')."
                    ),
                    "items": {
                        "type": "object",
                        "properties": {
                            "filename": {"type": "string", "description": "Attachment filename (e.g. 'walkthrough.zip')."},
                            "mime_type": {"type": "string", "description": "Optional MIME type (auto-guessed from filename if omitted)."},
                            "content_base64": {"type": "string", "description": "Base64-encoded binary file content."},
                            "content_text": {"type": "string", "description": "UTF-8 text file content (mutually exclusive with content_base64)."},
                        },
                        "required": ["filename"],
                    },
                },
            },
            "required": ["to", "subject", "body"],
        },
    },
    {"name": "list_send_as", "description": "List Gmail send-as aliases and their current HTML email signatures and defaults.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
    {"name": "get_send_as", "description": "Read settings and current HTML signature for a specific Gmail send-as address (defaults to the primary mailbox address).", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"send_as_email": {"type": "string", "description": "Send-as email address (omit or pass 'me' for the primary mailbox address)."}}}},
    {"name": "update_signature", "description": "Update the HTML email signature (and optional display name / reply-to) for a Gmail send-as address via the Gmail Settings API.", "annotations": {"readOnlyHint": False, "destructiveHint": False}, "inputSchema": {"type": "object", "properties": {"send_as_email": {"type": "string", "description": "Send-as email address to update (omit or pass 'me' for the primary mailbox address)."}, "signature": {"type": "string", "description": "HTML email signature to set (pass empty string to clear)."}, "display_name": {"type": "string", "description": "Optional display name for this send-as alias."}, "reply_to_address": {"type": "string", "description": "Optional reply-to email address."}, "treat_as_alias": {"type": "boolean", "description": "Optional treatAsAlias flag."}, "is_default": {"type": "boolean", "description": "Optional isDefault flag."}}, "required": ["signature"]}},
]


def _is_retryable_quota_error(status: int, detail: str) -> bool:
    if status == 429:
        return True
    if status != 403:
        return False
    lowered = detail.lower()
    if any(tok in lowered for tok in _NON_RETRYABLE_403_TOKENS):
        return False
    return any(tok in lowered for tok in _QUOTA_403_TOKENS)


def _parse_retry_after(headers: Any) -> float | None:
    if not headers:
        return None
    val = None
    if hasattr(headers, "get"):
        val = headers.get("Retry-After")
        if val is None and hasattr(headers, "items"):
            for k, v in headers.items():
                if str(k).lower() == "retry-after":
                    val = v
                    break
    if val is None:
        return None
    raw = str(val).strip()
    if not raw:
        return None
    try:
        secs = float(raw)
        return secs if (math.isfinite(secs) and secs >= 0.0) else None
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, delta)
    except Exception:
        return None


def _compute_retry_delay(attempt: int, retry_after: float | None) -> float:
    if retry_after is not None and retry_after > 0:
        return min(retry_after, _BACKOFF_MAX_DELAY_SECONDS)
    base = min(_BACKOFF_BASE_SECONDS * (2 ** attempt), _BACKOFF_MAX_DELAY_SECONDS)
    return base + random.uniform(0.0, base * 0.25)


def _gm_http_with_retry(
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    data: bytes | None = None,
    timeout: float = 25.0,
) -> Any:
    total_wait = 0.0
    own_cooldown_until = 0.0
    for attempt in range(_MAX_QUOTA_RETRIES + 1):
        peer_wait, shared_until = _QUOTA_PACER.pending_peer_cooldown(own_cooldown_until)
        if peer_wait > 0.0:
            remaining = _BACKOFF_MAX_TOTAL_WAIT_SECONDS - total_wait
            if remaining > 0.0:
                clipped = min(peer_wait, _BACKOFF_MAX_DELAY_SECONDS, remaining)
                time.sleep(clipped)
                total_wait += clipped
            own_cooldown_until = shared_until
        try:
            resp = _HTTP_POOL.request(url, method=method, headers=headers, body=data, timeout=timeout)
            raw = resp.body.decode("utf-8")
            return json.loads(raw) if raw.strip() else {"status": resp.status}
        except urllib.error.HTTPError as exc:
            try:
                err_bytes = exc.read() if exc.fp is not None else b""
            except Exception:
                err_bytes = b""
            detail = err_bytes.decode("utf-8", errors="replace")
            if attempt >= _MAX_QUOTA_RETRIES or not _is_retryable_quota_error(exc.code, detail):
                raise urllib.error.HTTPError(
                    exc.url, exc.code, exc.msg, exc.headers, io.BytesIO(err_bytes)
                ) from None
            remaining = _BACKOFF_MAX_TOTAL_WAIT_SECONDS - total_wait
            if remaining <= 0:
                raise urllib.error.HTTPError(
                    exc.url, exc.code, exc.msg, exc.headers, io.BytesIO(err_bytes)
                ) from None
            delay = min(_compute_retry_delay(attempt, _parse_retry_after(exc.headers)), remaining)
            own_cooldown_until = _QUOTA_PACER.record_cooldown(delay)
            try:
                time.sleep(delay)
            finally:
                _QUOTA_PACER.finish_cooldown(own_cooldown_until)
            total_wait += delay
    raise RuntimeError("Gmail request exhausted retry loop unexpectedly.")


def _gm_request(method: str, path: str, query: dict[str, Any] | None = None, body: dict[str, Any] | None = None) -> Any:
    token = os.environ.get("access_token", "").strip()
    if not token:
        raise RuntimeError("Missing Gmail access_token in Hub Vault environment.")
    url = BASE + (path if path.startswith("/") else "/" + path)
    if query:
        clean_q = {k: str(v) for k, v in query.items() if v is not None and str(v) != ""}
        if clean_q:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(clean_q)
    headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    return _gm_http_with_retry(method, url, headers=headers, data=data, timeout=25.0)


def _gm_upload_multipart(path: str, metadata: dict[str, Any], mime_bytes: bytes) -> Any:
    token = os.environ.get("access_token", "").strip()
    if not token:
        raise RuntimeError("Missing Gmail access_token in Hub Vault environment.")
    url = UPLOAD_BASE + (path if path.startswith("/") else "/" + path) + "?uploadType=multipart"
    boundary = f"signet_gmail_{uuid.uuid4().hex}"
    meta_bytes = json.dumps(metadata, ensure_ascii=True).encode("utf-8")
    payload = (
        f"--{boundary}\r\n"
        "Content-Type: application/json; charset=UTF-8\r\n\r\n"
    ).encode("ascii") + meta_bytes + (
        f"\r\n--{boundary}\r\n"
        "Content-Type: message/rfc822\r\n\r\n"
    ).encode("ascii") + mime_bytes + f"\r\n--{boundary}--\r\n".encode("ascii")
    headers = {
        "Accept": "application/json",
        "Authorization": f"Bearer {token}",
        "Content-Type": f"multipart/related; boundary={boundary}",
    }
    return _gm_http_with_retry("POST", url, headers=headers, data=payload, timeout=45.0)


DEFAULT_MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
HARD_MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
# Gmail REST API v1 attachmentId values are opaque base64url tokens that routinely exceed 256 chars.
MAX_ATTACHMENT_ID_LENGTH = 2048
TEXT_MIME_TYPES = frozenset(
    {
        "application/json",
        "application/xml",
        "application/csv",
        "application/javascript",
        "application/x-yaml",
    }
)


def _validate_attachment_id(attachment_id: str) -> str:
    return validate_id(
        attachment_id,
        "attachment_id",
        allow_slash=True,
        max_length=MAX_ATTACHMENT_ID_LENGTH,
    )


def _sniff_attachment_mime(raw_bytes: bytes, filename: str = "") -> str:
    """Best-effort MIME type inference for get_attachment(attachment_id=...) parity."""
    if filename:
        guessed = mimetypes.guess_type(filename)[0]
        if guessed and _SAFE_MIME_RE.match(guessed):
            return guessed
    if not raw_bytes:
        return ""
    if raw_bytes.startswith(b"%PDF-"):
        return "application/pdf"
    if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if raw_bytes.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if raw_bytes.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if raw_bytes.startswith(b"PK\x03\x04"):
        return "application/zip"
    if raw_bytes.startswith(b"\x1f\x8b"):
        return "application/gzip"
    if b"\x00" in raw_bytes:
        return "application/octet-stream"
    sample = raw_bytes[:65536]
    try:
        decoded = sample.decode("utf-8")
    except UnicodeDecodeError:
        return "application/octet-stream"
    if any(ord(ch) < 32 and ch not in ("\t", "\n", "\r", "\x0c") for ch in decoded):
        return "application/octet-stream"
    stripped = decoded.lstrip()
    if stripped.startswith(("{", "[")) and len(raw_bytes) <= 512_000:
        try:
            json.loads(raw_bytes.decode("utf-8"))
            return "application/json"
        except Exception:
            pass
    low_head = stripped[:64].lower()
    if low_head.startswith(("<?xml", "<svg")):
        return "application/xml"
    if low_head.startswith(("<!doctype html", "<html")):
        return "text/html"
    return "text/plain"


def _b64url_decode(data: str) -> bytes:
    clean = re.sub(r"\s+", "", data)
    pad = (-len(clean)) % 4
    return base64.urlsafe_b64decode(clean + ("=" * pad))


def _attachment_names(part: dict[str, Any]) -> list[str]:
    out = []
    if part.get("filename"):
        out.append(str(part["filename"]))
    for ch in part.get("parts") or []:
        if isinstance(ch, dict):
            out.extend(_attachment_names(ch))
    return out


def _extract_attachments(part: dict[str, Any], *, include_raw_inline: bool = False) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    body = part.get("body") or {}
    filename = str(part.get("filename") or "")
    attachment_id = str(body.get("attachmentId") or "")
    if filename or attachment_id:
        hdrs = {str(h.get("name") or "").lower(): str(h.get("value") or "") for h in (part.get("headers") or []) if isinstance(h, dict)}
        entry: dict[str, Any] = {
            "part_id": str(part.get("partId") or ""),
            "filename": filename,
            "mime_type": str(part.get("mimeType") or ""),
            "size": int(body.get("size") or 0),
            "attachment_id": attachment_id,
            "content_id": hdrs.get("content-id", ""),
            "disposition": hdrs.get("content-disposition", ""),
            "inline_data": bool(body.get("data")) and not bool(attachment_id),
        }
        if include_raw_inline and body.get("data"):
            entry["_inline_b64url"] = str(body["data"])
        out.append(entry)
    for ch in part.get("parts") or []:
        if isinstance(ch, dict):
            out.extend(_extract_attachments(ch, include_raw_inline=include_raw_inline))
    return out


def _match_attachment(attachments: list[dict[str, Any]], *, attachment_id: str, filename: str, part_id: str) -> dict[str, Any] | None:
    if attachment_id:
        for item in attachments:
            if item.get("attachment_id") == attachment_id:
                return item
    if part_id:
        for item in attachments:
            if item.get("part_id") == part_id:
                return item
    if filename:
        for item in attachments:
            if item.get("filename") == filename:
                return item
        lowered = filename.lower()
        for item in attachments:
            if str(item.get("filename") or "").lower() == lowered:
                return item
    return None


DEFAULT_MAX_BODY_CHARS = 32_000
HARD_MAX_BODY_CHARS = 200_000
_VALID_BODY_FORMATS = frozenset({"text", "html_text", "html"})
_HTML_SKIP_TAGS = frozenset({"style", "script", "title", "noscript", "template", "svg"})
_HTML_BLOCK_TAGS = frozenset(
    {
        "p", "div", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6",
        "br", "hr", "section", "article", "header", "footer",
        "blockquote", "pre", "table", "thead", "tbody", "tfoot", "dl", "dt", "dd",
    }
)
_HTML_CELL_TAGS = frozenset({"td", "th"})
_INVISIBLE_EMAIL_CHARS_RE = re.compile(r"[\u034f\u200b\u200c\u200d\ufeff\u00ad]+")
_MULTI_SPACE_RE = re.compile(r"[ \t\r\f\v]+")
_MULTI_BLANK_LINE_RE = re.compile(r"\n{3,}")


class _HTMLTextExtractor(HTMLParser):
    """Lightweight stdlib HTML-to-text converter that strips style/script/head bloat."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._skip_depth = 0
        self._line_has_text = False
        self._need_cell_sep = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "body":
            self._skip_depth = 0
            self._chunks.append("\n")
            self._line_has_text = False
            self._need_cell_sep = False
            return
        if t in _HTML_SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t in _HTML_BLOCK_TAGS:
            self._chunks.append("\n")
            self._line_has_text = False
            self._need_cell_sep = False

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if self._skip_depth > 0:
            return
        if t in _HTML_BLOCK_TAGS:
            self._chunks.append("\n")
            self._line_has_text = False
            self._need_cell_sep = False

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _HTML_SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return
        if t in _HTML_BLOCK_TAGS:
            self._chunks.append("\n")
            self._line_has_text = False
            self._need_cell_sep = False
        elif t in _HTML_CELL_TAGS and self._line_has_text:
            self._need_cell_sep = True

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0 or not data:
            return
        cleaned = _INVISIBLE_EMAIL_CHARS_RE.sub("", data)
        cleaned = _MULTI_SPACE_RE.sub(" ", cleaned.replace("\n", " "))
        if not cleaned.strip():
            if self._line_has_text and not self._need_cell_sep and cleaned:
                self._chunks.append(" ")
            return
        if self._need_cell_sep:
            self._chunks.append(" | ")
            self._need_cell_sep = False
        self._chunks.append(cleaned)
        self._line_has_text = True

    def text(self) -> str:
        raw = "".join(self._chunks)
        lines = [_MULTI_SPACE_RE.sub(" ", ln).strip() for ln in raw.split("\n")]
        joined = "\n".join(lines)
        return _MULTI_BLANK_LINE_RE.sub("\n\n", joined).strip()


def _html_to_text(raw_html: str) -> str:
    if not raw_html:
        return ""
    parser = _HTMLTextExtractor()
    try:
        parser.feed(raw_html)
        parser.close()
    except Exception:
        pass
    out = parser.text()
    if out:
        return out
    # Fallback strip if HTML was severely malformed
    stripped = re.sub(r"<(style|script|head)[^>]*>.*?</\1>", " ", raw_html, flags=re.I | re.S)
    stripped = re.sub(r"<[^>]+>", " ", stripped)
    stripped = _INVISIBLE_EMAIL_CHARS_RE.sub("", stripped)
    return _MULTI_SPACE_RE.sub(" ", stripped).strip()


def _is_attachment_part(part: dict[str, Any]) -> bool:
    if str(part.get("filename") or "").strip():
        return True
    body = part.get("body") or {}
    if str(body.get("attachmentId") or "").strip():
        return True
    for h in part.get("headers") or []:
        if isinstance(h, dict) and str(h.get("name") or "").lower() == "content-disposition":
            if str(h.get("value") or "").strip().lower().startswith("attachment"):
                return True
    return False


def _extract_body_parts(payload: dict[str, Any]) -> tuple[str, str, str]:
    """Walk the full MIME tree skipping attachments; return (plain_text, html_text, other_text)."""
    plain_parts: list[str] = []
    html_parts: list[str] = []
    other_parts: list[str] = []

    def _walk(node: dict[str, Any]) -> None:
        if _is_attachment_part(node):
            return
        mime = str(node.get("mimeType") or "").strip().lower()
        body_data = (node.get("body") or {}).get("data")
        if body_data and isinstance(body_data, str):
            decoded = _b64url_decode(body_data).decode("utf-8", errors="replace")
            if mime == "text/plain":
                plain_parts.append(decoded)
            elif mime == "text/html":
                html_parts.append(decoded)
            elif not mime.startswith("multipart/"):
                other_parts.append(decoded)
        for ch in node.get("parts") or []:
            if isinstance(ch, dict):
                _walk(ch)

    _walk(payload)
    return ("\n\n".join(plain_parts), "\n\n".join(html_parts), "\n\n".join(other_parts))


def _extract_body_text(payload: dict[str, Any]) -> str:
    plain_text, html_text, other_text = _extract_body_parts(payload)
    if plain_text.strip():
        return plain_text
    if html_text.strip():
        return _html_to_text(html_text)
    return other_text


def _sanitize_header(value: Any, field_name: str) -> str:
    raw = str(value or "")
    if "\r" in raw or "\n" in raw or "\x00" in raw:
        raise ValueError(f"Invalid '{field_name}': line breaks or control characters are not allowed in email headers.")
    s = raw.strip()
    if not s:
        return ""
    return validate_header_value(s, field_name)


def _normalize_outbound_attachments(raw_attachments: Any) -> list[dict[str, Any]]:
    if raw_attachments is None:
        return []
    if not isinstance(raw_attachments, list):
        raise ValueError("'attachments' must be a list of attachment objects.")
    if len(raw_attachments) > MAX_OUTBOUND_ATTACHMENTS:
        raise ValueError(f"Too many attachments ({len(raw_attachments)} > max {MAX_OUTBOUND_ATTACHMENTS}).")

    normalized: list[dict[str, Any]] = []
    total_bytes = 0
    for idx, item in enumerate(raw_attachments):
        if not isinstance(item, dict):
            raise ValueError(f"attachments[{idx}] must be an object.")
        raw_name = str(item.get("filename") or "").strip()
        if not raw_name or "/" in raw_name or "\\" in raw_name or ".." in raw_name or "\r" in raw_name or "\n" in raw_name or "\x00" in raw_name:
            raise ValueError(f"attachments[{idx}].filename must be a plain filename without path separators or control characters.")
        has_b64 = item.get("content_base64") is not None and str(item.get("content_base64")).strip() != ""
        has_text = item.get("content_text") is not None
        if has_b64 and has_text:
            raise ValueError(f"attachments[{idx}] ('{raw_name}') cannot specify both 'content_base64' and 'content_text'.")
        if not has_b64 and not has_text:
            raise ValueError(f"attachments[{idx}] ('{raw_name}') requires either 'content_base64' or 'content_text'.")
        if has_b64:
            b64_str = re.sub(r"\s+", "", str(item["content_base64"]))
            try:
                raw_bytes = base64.b64decode(b64_str, validate=True)
            except Exception:
                try:
                    raw_bytes = _b64url_decode(b64_str)
                except Exception:
                    raise ValueError(f"attachments[{idx}] ('{raw_name}') contains invalid base64 in 'content_base64'.") from None
        else:
            raw_bytes = str(item["content_text"]).encode("utf-8")

        total_bytes += len(raw_bytes)
        if total_bytes > MAX_OUTBOUND_ATTACHMENT_BYTES:
            raise ValueError(
                f"Total decoded attachment size ({total_bytes} bytes) exceeds inline limit ({MAX_OUTBOUND_ATTACHMENT_BYTES} bytes = 5 MiB). "
                "For larger ZIPs or media files, upload via google-workspace drive_create_upload_session + drive_share_file and include the Drive link in the email body."
            )

        raw_mime = str(item.get("mime_type") or "").strip()
        if raw_mime:
            if not _SAFE_MIME_RE.match(raw_mime):
                raise ValueError(f"attachments[{idx}] ('{raw_name}') has invalid mime_type: {raw_mime!r}")
            mime_type = raw_mime
        else:
            guessed = mimetypes.guess_type(raw_name)[0]
            mime_type = guessed if (guessed and _SAFE_MIME_RE.match(guessed)) else ("text/plain" if has_text else "application/octet-stream")
        maintype, subtype = mime_type.split("/", 1)
        normalized.append(
            {
                "filename": raw_name,
                "mime_type": mime_type,
                "maintype": maintype,
                "subtype": subtype,
                "raw_bytes": raw_bytes,
                "size_bytes": len(raw_bytes),
                "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            }
        )
    return normalized


def _build_raw_mime_bytes(
    to: str,
    subject: str,
    body: str,
    *,
    cc: str = "",
    bcc: str = "",
    in_reply_to: str = "",
    attachments: list[dict[str, Any]] | None = None,
) -> bytes:
    msg = EmailMessage()
    clean_to = _sanitize_header(to, "to")
    if not clean_to:
        raise ValueError("'to' must be a non-empty recipient address.")
    msg["To"] = clean_to
    clean_cc = _sanitize_header(cc, "cc")
    if clean_cc:
        msg["Cc"] = clean_cc
    clean_bcc = _sanitize_header(bcc, "bcc")
    if clean_bcc:
        msg["Bcc"] = clean_bcc
    msg["Subject"] = _sanitize_header(subject, "subject")
    clean_reply = _sanitize_header(in_reply_to, "in_reply_to")
    if clean_reply:
        msg["In-Reply-To"] = clean_reply
        msg["References"] = clean_reply
    msg.set_content(body)
    for att in attachments or []:
        msg.add_attachment(
            att["raw_bytes"],
            maintype=att["maintype"],
            subtype=att["subtype"],
            filename=att["filename"],
        )
    return msg.as_bytes()


def _build_raw_mime(to: str, subject: str, body: str) -> str:
    return base64.urlsafe_b64encode(_build_raw_mime_bytes(to, subject, body)).decode("ascii")


def _resolve_send_as_email(args: dict[str, Any]) -> str:
    raw = str(args.get("send_as_email") or "").strip()
    if raw and raw.lower() != "me":
        return raw
    profile = _gm_request("GET", "/profile")
    email = str(profile.get("emailAddress") or "").strip()
    if not email:
        raise RuntimeError("Could not determine primary Gmail address from /profile.")
    return email


def _handle_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "get_profile":
            data = _gm_request("GET", "/profile")
        elif name == "list_labels":
            data = _gm_request("GET", "/labels")
        elif name == "list_send_as":
            res = _gm_request("GET", "/settings/sendAs")
            data = {"send_as": res.get("sendAs") or []}
        elif name == "get_send_as":
            addr = validate_id(_resolve_send_as_email(args), "send_as_email")
            quoted = urllib.parse.quote(addr, safe="")
            data = _gm_request("GET", f"/settings/sendAs/{quoted}")
        elif name == "update_signature":
            if "signature" not in args or not isinstance(args.get("signature"), str):
                return {"isError": True, "content": [{"type": "text", "text": "update_signature requires a string 'signature' argument."}]}
            addr = validate_id(_resolve_send_as_email(args), "send_as_email")
            quoted = urllib.parse.quote(addr, safe="")
            patch_body: dict[str, Any] = {"signature": args["signature"]}
            if args.get("display_name") is not None:
                patch_body["displayName"] = str(args["display_name"])
            if args.get("reply_to_address") is not None:
                patch_body["replyToAddress"] = str(args["reply_to_address"])
            if args.get("treat_as_alias") is not None:
                patch_body["treatAsAlias"] = bool(args["treat_as_alias"])
            if args.get("is_default") is not None:
                patch_body["isDefault"] = bool(args["is_default"])
            data = _gm_request("PATCH", f"/settings/sendAs/{quoted}", body=patch_body)
        elif name == "list_messages":
            max_r = max(1, min(int(args.get("max_results") or 20), 50))
            include_attachments = True if args.get("include_attachments") is None else bool(args.get("include_attachments"))
            token = os.environ.get("access_token", "").strip()
            listing = _gm_request("GET", "/messages", {"q": args.get("query") or "", "maxResults": max_r})
            msg_stubs = (listing.get("messages") or [])[:max_r]

            def _fetch_msg(stub: dict[str, Any]) -> dict[str, Any]:
                raw_id = validate_id(str(stub["id"]), "message_id")
                cached = _get_cached_list_item(token, raw_id, include_attachments)
                if cached is not None:
                    return cached
                if token:
                    _QUOTA_PACER.acquire_rate_slot()
                msg_id = urllib.parse.quote(raw_id, safe="")
                if include_attachments:
                    req_query: dict[str, Any] = {"format": "full", "fields": _LIST_MESSAGE_FIELDS}
                else:
                    req_query = {"format": "metadata", "fields": _LIST_MESSAGE_METADATA_FIELDS}
                full = _gm_request("GET", f"/messages/{msg_id}", req_query)
                payload = full.get("payload") or {}
                hdrs = {h["name"].lower(): h["value"] for h in (payload.get("headers") or [])}
                item = {
                    "id": full.get("id"),
                    "thread_id": full.get("threadId"),
                    "date": hdrs.get("date"),
                    "from": hdrs.get("from"),
                    "subject": hdrs.get("subject"),
                    "snippet": full.get("snippet"),
                    "labels": full.get("labelIds") or [],
                    "attachments": _attachment_names(payload) if include_attachments else [],
                }
                _put_cached_list_item(token, raw_id, include_attachments, item)
                return item

            if len(msg_stubs) <= 1:
                items = [_fetch_msg(m) for m in msg_stubs]
            else:
                items = list(_FETCH_POOL.map(_fetch_msg, msg_stubs))
            data = {"count": len(items), "messages": items}
        elif name in ("read_message", "get_message"):
            raw_msg_id = str(args.get("id") or args.get("message_id") or "").strip()
            if not raw_msg_id:
                return {"isError": True, "content": [{"type": "text", "text": f"{name} requires a non-empty 'id' (or 'message_id') argument."}]}
            raw_msg_id = validate_id(raw_msg_id, "message_id")
            body_format = str(args.get("body_format") or "text").strip().lower()
            if body_format not in _VALID_BODY_FORMATS:
                return {
                    "isError": True,
                    "content": [
                        {
                            "type": "text",
                            "text": f"Invalid body_format {body_format!r}; expected one of: text, html_text, html.",
                        }
                    ],
                }
            raw_max = args.get("max_chars")
            if raw_max is None:
                max_chars = DEFAULT_MAX_BODY_CHARS
            else:
                if isinstance(raw_max, bool):
                    return {"isError": True, "content": [{"type": "text", "text": "'max_chars' must be a positive integer."}]}
                try:
                    max_chars = int(raw_max)
                except (TypeError, ValueError):
                    return {"isError": True, "content": [{"type": "text", "text": "'max_chars' must be a positive integer."}]}
                if max_chars < 1:
                    return {"isError": True, "content": [{"type": "text", "text": "'max_chars' must be >= 1."}]}
                max_chars = min(max_chars, HARD_MAX_BODY_CHARS)
            raw_offset = args.get("body_offset")
            if raw_offset is None:
                body_offset = 0
            else:
                if isinstance(raw_offset, bool):
                    return {"isError": True, "content": [{"type": "text", "text": "'body_offset' must be a non-negative integer."}]}
                try:
                    body_offset = int(raw_offset)
                except (TypeError, ValueError):
                    return {"isError": True, "content": [{"type": "text", "text": "'body_offset' must be a non-negative integer."}]}
                if body_offset < 0:
                    return {"isError": True, "content": [{"type": "text", "text": "'body_offset' must be >= 0."}]}

            msg_id = urllib.parse.quote(raw_msg_id, safe="")
            full = _gm_request("GET", f"/messages/{msg_id}", {"format": "full"})
            payload = full.get("payload") or {}
            hdrs = {h["name"].lower(): h["value"] for h in (payload.get("headers") or [])}
            att_details = _extract_attachments(payload)
            token = os.environ.get("access_token", "").strip()
            _put_cached_attachment_meta(token, str(full.get("id") or raw_msg_id), att_details)

            plain_text, html_text, other_text = _extract_body_parts(payload)
            has_plain = bool(plain_text.strip())
            has_html = bool(html_text.strip())
            if body_format == "html":
                if html_text:
                    full_body, body_mime = html_text, "text/html"
                elif plain_text:
                    full_body, body_mime = plain_text, "text/plain"
                else:
                    full_body, body_mime = other_text, ("text/plain" if other_text else "")
            elif body_format == "html_text":
                if html_text:
                    full_body, body_mime = _html_to_text(html_text), "text/html->text"
                elif plain_text:
                    full_body, body_mime = plain_text, "text/plain"
                else:
                    full_body, body_mime = other_text, ("text/plain" if other_text else "")
            else:
                if has_plain:
                    full_body, body_mime = plain_text, "text/plain"
                elif has_html:
                    full_body, body_mime = _html_to_text(html_text), "text/html->text"
                else:
                    full_body, body_mime = other_text, ("text/plain" if other_text else "")

            total_chars = len(full_body)
            body_slice = full_body[body_offset : body_offset + max_chars]
            data = {
                "id": full.get("id"),
                "thread_id": full.get("threadId"),
                "date": hdrs.get("date"),
                "from": hdrs.get("from"),
                "to": hdrs.get("to"),
                "subject": hdrs.get("subject"),
                "attachments": _attachment_names(payload),
                "attachment_details": att_details,
                "body": body_slice,
                "body_format": body_format,
                "body_mime_type": body_mime,
                "body_total_chars": total_chars,
                "body_offset": body_offset,
                "body_truncated": (body_offset + max_chars) < total_chars,
                "has_plain": has_plain,
                "has_html": has_html,
            }
        elif name == "list_attachments":
            raw_msg_id = str(args.get("message_id") or args.get("id") or "").strip()
            if not raw_msg_id:
                return {"isError": True, "content": [{"type": "text", "text": "list_attachments requires a non-empty 'message_id' argument."}]}
            raw_msg_id = validate_id(raw_msg_id, "message_id")
            quoted_msg = urllib.parse.quote(raw_msg_id, safe="")
            full = _gm_request("GET", f"/messages/{quoted_msg}", {"format": "full"})
            payload = full.get("payload") or {}
            attachments = _extract_attachments(payload)
            token = os.environ.get("access_token", "").strip()
            _put_cached_attachment_meta(token, str(full.get("id") or raw_msg_id), attachments)
            data = {
                "message_id": str(full.get("id") or raw_msg_id),
                "count": len(attachments),
                "attachments": attachments,
            }
        elif name == "get_attachment":
            raw_msg_id = str(args.get("message_id") or args.get("id") or "").strip()
            if not raw_msg_id:
                return {"isError": True, "content": [{"type": "text", "text": "get_attachment requires a non-empty 'message_id' argument."}]}
            raw_msg_id = validate_id(raw_msg_id, "message_id")
            attachment_id = str(args.get("attachment_id") or "").strip()
            filename = str(args.get("filename") or "").strip()
            part_id = str(args.get("part_id") or "").strip()
            if not (attachment_id or filename or part_id):
                return {"isError": True, "content": [{"type": "text", "text": "get_attachment requires at least one of 'attachment_id', 'filename', or 'part_id'."}]}
            if attachment_id:
                attachment_id = _validate_attachment_id(attachment_id)
            max_bytes = max(1, min(int(args.get("max_bytes") or DEFAULT_MAX_ATTACHMENT_BYTES), HARD_MAX_ATTACHMENT_BYTES))
            quoted_msg = urllib.parse.quote(raw_msg_id, safe="")

            matched: dict[str, Any] | None = None
            token = os.environ.get("access_token", "").strip()
            if not attachment_id:
                full = _gm_request("GET", f"/messages/{quoted_msg}", {"format": "full"})
                payload = full.get("payload") or {}
                candidates = _extract_attachments(payload, include_raw_inline=True)
                _put_cached_attachment_meta(token, str(full.get("id") or raw_msg_id), _extract_attachments(payload))
                matched = _match_attachment(candidates, attachment_id="", filename=filename, part_id=part_id)
                if matched is None:
                    available = [c["filename"] or f"part:{c['part_id']}" for c in candidates]
                    return {"isError": True, "content": [{"type": "text", "text": f"Attachment not found on message {raw_msg_id}. Available attachments: {available}"}]}
                attachment_id = str(matched.get("attachment_id") or "")
                if attachment_id:
                    attachment_id = _validate_attachment_id(attachment_id)
            else:
                cached_atts = _get_cached_attachment_meta(token, raw_msg_id)
                if cached_atts:
                    matched = _match_attachment(cached_atts, attachment_id=attachment_id, filename=filename, part_id=part_id)

            att_resp: dict[str, Any] = {}
            if attachment_id:
                quoted_att = urllib.parse.quote(attachment_id, safe="")
                att_resp = _gm_request("GET", f"/messages/{quoted_msg}/attachments/{quoted_att}")
                raw_b64url = str(att_resp.get("data") or "")
            elif matched and matched.get("_inline_b64url"):
                raw_b64url = str(matched["_inline_b64url"])
            else:
                return {"isError": True, "content": [{"type": "text", "text": f"Attachment on message {raw_msg_id} has neither attachmentId nor inline data."}]}

            raw_bytes = _b64url_decode(raw_b64url)
            if len(raw_bytes) > max_bytes:
                return {"isError": True, "content": [{"type": "text", "text": f"Attachment size ({len(raw_bytes)} bytes) exceeds max_bytes limit ({max_bytes} bytes)."}]}

            resolved_filename = str((matched or {}).get("filename") or filename)
            resolved_mime = str(
                (matched or {}).get("mime_type")
                or att_resp.get("mimeType")
                or att_resp.get("mime_type")
                or ""
            ).strip()
            if not resolved_mime:
                resolved_mime = _sniff_attachment_mime(raw_bytes, resolved_filename)
            resolved_part_id = str((matched or {}).get("part_id") or part_id)
            data = {
                "message_id": raw_msg_id,
                "attachment_id": attachment_id,
                "part_id": resolved_part_id,
                "filename": resolved_filename,
                "mime_type": resolved_mime,
                "size_bytes": len(raw_bytes),
                "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                "data_base64": base64.b64encode(raw_bytes).decode("ascii"),
            }
            mime_lower = resolved_mime.lower()
            if (mime_lower.startswith("text/") or mime_lower in TEXT_MIME_TYPES) and len(raw_bytes) <= 512_000:
                data["text"] = raw_bytes.decode("utf-8", errors="replace")
        elif name == "create_draft":
            attachments = _normalize_outbound_attachments(args.get("attachments"))
            thread_id = str(args.get("thread_id") or "").strip()
            mime_bytes = _build_raw_mime_bytes(
                str(args.get("to") or ""),
                str(args.get("subject") or ""),
                str(args.get("body") or ""),
                cc=str(args.get("cc") or ""),
                bcc=str(args.get("bcc") or ""),
                in_reply_to=str(args.get("in_reply_to") or ""),
                attachments=attachments,
            )
            if len(mime_bytes) > _SIMPLE_RAW_MIME_LIMIT:
                meta: dict[str, Any] = {"message": {"threadId": thread_id}} if thread_id else {"message": {}}
                data = _gm_upload_multipart("/drafts", meta, mime_bytes)
            else:
                msg_obj: dict[str, Any] = {"raw": base64.urlsafe_b64encode(mime_bytes).decode("ascii")}
                if thread_id:
                    msg_obj["threadId"] = thread_id
                data = _gm_request("POST", "/drafts", body={"message": msg_obj})
            if attachments and isinstance(data, dict):
                data = {
                    **data,
                    "attachments": [
                        {
                            "filename": a["filename"],
                            "mime_type": a["mime_type"],
                            "size_bytes": a["size_bytes"],
                            "sha256": a["sha256"],
                        }
                        for a in attachments
                    ],
                }
        elif name == "send_email":
            attachments = _normalize_outbound_attachments(args.get("attachments"))
            thread_id = str(args.get("thread_id") or "").strip()
            mime_bytes = _build_raw_mime_bytes(
                str(args.get("to") or ""),
                str(args.get("subject") or ""),
                str(args.get("body") or ""),
                cc=str(args.get("cc") or ""),
                bcc=str(args.get("bcc") or ""),
                in_reply_to=str(args.get("in_reply_to") or ""),
                attachments=attachments,
            )
            if len(mime_bytes) > _SIMPLE_RAW_MIME_LIMIT:
                meta = {"threadId": thread_id} if thread_id else {}
                data = _gm_upload_multipart("/messages/send", meta, mime_bytes)
            else:
                send_body: dict[str, Any] = {"raw": base64.urlsafe_b64encode(mime_bytes).decode("ascii")}
                if thread_id:
                    send_body["threadId"] = thread_id
                data = _gm_request("POST", "/messages/send", body=send_body)
            if attachments and isinstance(data, dict):
                data = {
                    **data,
                    "attachments": [
                        {
                            "filename": a["filename"],
                            "mime_type": a["mime_type"],
                            "size_bytes": a["size_bytes"],
                            "sha256": a["sha256"],
                        }
                        for a in attachments
                    ],
                }
        else:
            known = [str(t["name"]) for t in TOOLS]
            close = difflib.get_close_matches(name, known, n=3, cutoff=0.5)
            hint = f" Did you mean: {', '.join(close)}?" if close else f" Available tools: {', '.join(known)}."
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown Gmail tool: {name}.{hint}"}]}
        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=True)}]}
    except urllib.error.HTTPError as exc:
        tok = os.environ.get("access_token", "").strip()
        detail = scrub_secrets(exc.read().decode("utf-8", errors="replace")[:400], extra_secrets=[tok] if tok else ())
        if exc.code == 403 and any(tok_s in detail for tok_s in ("ACCESS_TOKEN_SCOPE_INSUFFICIENT", "insufficientPermissions", "Insufficient Permission")):
            return {
                "isError": True,
                "content": [{
                    "type": "text",
                    "text": (
                        f"Gmail HTTP 403 (missing OAuth scope): {detail}\n"
                        "Re-authorize this Gmail account in Agent Signet with scope "
                        "'https://www.googleapis.com/auth/gmail.settings.basic' to read/update send-as signatures via API "
                        "instead of falling back to browser UI automation."
                    ),
                }],
            }
        return {"isError": True, "content": [{"type": "text", "text": f"Gmail HTTP {exc.code}: {detail}"}]}
    except Exception as exc:
        tok = os.environ.get("access_token", "").strip()
        return {"isError": True, "content": [{"type": "text", "text": f"Gmail error: {scrub_secrets(str(exc), extra_secrets=[tok] if tok else ())}"}]}


def main() -> int:
    return serve_mcp_stdio(
        server_name="signet-gmail",
        server_version="0.1.0",
        tools=TOOLS,
        call_handler=_handle_call,
    )


if __name__ == "__main__":
    raise SystemExit(main())
