#!/usr/bin/env python3
"""
Lightweight Gmail REST API v1 stdio MCP server hosted inside Agent Signet.

Receives `access_token` (and optional `expected_mailbox` guard) strictly from Agent Signet's
encrypted Vault via process env (auto-refreshed by UpstreamManager).
"""

from __future__ import annotations

import base64
import difflib
import hashlib
import io
import json
import math
import os
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import parsedate_to_datetime
from typing import Any

from agent_signet.http_pool import HTTPConnectionPool

_HTTP_POOL = HTTPConnectionPool(max_per_host=8, idle_ttl_seconds=60.0)
_FETCH_POOL = ThreadPoolExecutor(max_workers=4)

BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
_LIST_MESSAGE_FIELDS = (
    "id,threadId,snippet,labelIds,"
    "payload(headers,filename,parts(filename,parts(filename,parts(filename))))"
)
_MAX_QUOTA_RETRIES = 4
_BACKOFF_BASE_SECONDS = 0.5
_BACKOFF_MAX_DELAY_SECONDS = 8.0
_BACKOFF_MAX_TOTAL_WAIT_SECONDS = 15.0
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

TOOLS: list[dict[str, Any]] = [
    {"name": "get_profile", "description": "Get verified Gmail mailbox address and message counts.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
    {
        "name": "list_messages",
        "description": "Search and list recent Gmail messages using Gmail query syntax with metadata (from, subject, date, snippet, attachments).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Optional Gmail search query (e.g. 'from:alice subject:invoice has:attachment')."},
                "max_results": {"type": "integer", "description": "Max messages to return (default 20, max 50)."},
            },
        },
    },
    {"name": "read_message", "description": "Read or get a specific Gmail message body, headers, and attachment metadata by ID (accepts 'id' or 'message_id'; alias: get_message).", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"id": {"type": "string", "description": "Gmail message ID."}, "message_id": {"type": "string", "description": "Optional alias for 'id'."}}, "required": ["id"]}},
    {"name": "list_attachments", "description": "List attachments on a Gmail message with attachment_id, filename, mime_type, size, and part_id.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"message_id": {"type": "string", "description": "Gmail message ID."}}, "required": ["message_id"]}},
    {"name": "get_attachment", "description": "Download a Gmail message attachment by message_id and attachment_id (or filename/part_id). Returns metadata, sha256, standard base64 data (data_base64), and UTF-8 text for text MIME types.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"message_id": {"type": "string", "description": "Gmail message ID."}, "attachment_id": {"type": "string", "description": "Gmail attachment ID from read_message or list_attachments."}, "filename": {"type": "string", "description": "Attachment filename to match if attachment_id is omitted."}, "part_id": {"type": "string", "description": "MIME part ID to match if attachment_id is omitted."}, "max_bytes": {"type": "integer", "description": "Optional safety cap on decoded attachment bytes (default 10485760 = 10 MiB, max 26214400 = 25 MiB)."}}, "required": ["message_id"]}},
    {"name": "list_labels", "description": "List Gmail labels.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
    {"name": "create_draft", "description": "Create a Gmail draft without sending.", "annotations": {"readOnlyHint": False}, "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}, "required": ["to", "subject", "body"]}},
    {"name": "send_email", "description": "Send an email from this connected Gmail account.", "annotations": {"readOnlyHint": False}, "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}, "required": ["to", "subject", "body"]}},
    {"name": "list_send_as", "description": "List Gmail send-as aliases and their current HTML email signatures and defaults.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
    {"name": "get_send_as", "description": "Read settings and current HTML signature for a specific Gmail send-as address (defaults to the primary mailbox address).", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"send_as_email": {"type": "string", "description": "Send-as email address (omit or pass 'me' for the primary mailbox address)."}}}},
    {"name": "update_signature", "description": "Update the HTML email signature (and optional display name / reply-to) for a Gmail send-as address via the Gmail Settings API.", "annotations": {"readOnlyHint": False}, "inputSchema": {"type": "object", "properties": {"send_as_email": {"type": "string", "description": "Send-as email address to update (omit or pass 'me' for the primary mailbox address)."}, "signature": {"type": "string", "description": "HTML email signature to set (pass empty string to clear)."}, "display_name": {"type": "string", "description": "Optional display name for this send-as alias."}, "reply_to_address": {"type": "string", "description": "Optional reply-to email address."}, "treat_as_alias": {"type": "boolean", "description": "Optional treatAsAlias flag."}, "is_default": {"type": "boolean", "description": "Optional isDefault flag."}}, "required": ["signature"]}},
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

    total_wait = 0.0
    for attempt in range(_MAX_QUOTA_RETRIES + 1):
        try:
            resp = _HTTP_POOL.request(url, method=method, headers=headers, body=data, timeout=25)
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
            time.sleep(delay)
            total_wait += delay
    raise RuntimeError("Gmail request exhausted retry loop unexpectedly.")


DEFAULT_MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
HARD_MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
TEXT_MIME_TYPES = frozenset({"application/json", "application/xml"})


def _b64url_decode(data: str) -> bytes:
    pad = (-len(data)) % 4
    return base64.urlsafe_b64decode(data + ("=" * pad))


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


def _extract_body_text(payload: dict[str, Any]) -> str:
    body_data = (payload.get("body") or {}).get("data")
    if body_data and payload.get("mimeType") == "text/plain":
        return base64.urlsafe_b64decode(body_data + "===").decode("utf-8", errors="replace")
    for part in payload.get("parts") or []:
        if isinstance(part, dict):
            txt = _extract_body_text(part)
            if txt:
                return txt
    if body_data:
        return base64.urlsafe_b64decode(body_data + "===").decode("utf-8", errors="replace")
    return ""


def _build_raw_mime(to: str, subject: str, body: str) -> str:
    msg = EmailMessage()
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    return base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")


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
            addr = _resolve_send_as_email(args)
            quoted = urllib.parse.quote(addr, safe="")
            data = _gm_request("GET", f"/settings/sendAs/{quoted}")
        elif name == "update_signature":
            if "signature" not in args or not isinstance(args.get("signature"), str):
                return {"isError": True, "content": [{"type": "text", "text": "update_signature requires a string 'signature' argument."}]}
            addr = _resolve_send_as_email(args)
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
            listing = _gm_request("GET", "/messages", {"q": args.get("query") or "", "maxResults": max_r})
            msg_stubs = (listing.get("messages") or [])[:max_r]

            def _fetch_msg(stub: dict[str, Any]) -> dict[str, Any]:
                msg_id = urllib.parse.quote(str(stub["id"]), safe="")
                full = _gm_request(
                    "GET",
                    f"/messages/{msg_id}",
                    {"format": "full", "fields": _LIST_MESSAGE_FIELDS},
                )
                payload = full.get("payload") or {}
                hdrs = {h["name"].lower(): h["value"] for h in (payload.get("headers") or [])}
                return {
                    "id": full.get("id"),
                    "thread_id": full.get("threadId"),
                    "date": hdrs.get("date"),
                    "from": hdrs.get("from"),
                    "subject": hdrs.get("subject"),
                    "snippet": full.get("snippet"),
                    "labels": full.get("labelIds") or [],
                    "attachments": _attachment_names(payload),
                }

            if len(msg_stubs) <= 1:
                items = [_fetch_msg(m) for m in msg_stubs]
            else:
                items = list(_FETCH_POOL.map(_fetch_msg, msg_stubs))
            data = {"count": len(items), "messages": items}
        elif name in ("read_message", "get_message"):
            raw_msg_id = str(args.get("id") or args.get("message_id") or "").strip()
            if not raw_msg_id:
                return {"isError": True, "content": [{"type": "text", "text": f"{name} requires a non-empty 'id' (or 'message_id') argument."}]}
            msg_id = urllib.parse.quote(raw_msg_id, safe="")
            full = _gm_request("GET", f"/messages/{msg_id}", {"format": "full"})
            payload = full.get("payload") or {}
            hdrs = {h["name"].lower(): h["value"] for h in (payload.get("headers") or [])}
            data = {
                "id": full.get("id"),
                "thread_id": full.get("threadId"),
                "date": hdrs.get("date"),
                "from": hdrs.get("from"),
                "to": hdrs.get("to"),
                "subject": hdrs.get("subject"),
                "attachments": _attachment_names(payload),
                "attachment_details": _extract_attachments(payload),
                "body": _extract_body_text(payload)[:16000],
            }
        elif name == "list_attachments":
            raw_msg_id = str(args.get("message_id") or args.get("id") or "").strip()
            if not raw_msg_id:
                return {"isError": True, "content": [{"type": "text", "text": "list_attachments requires a non-empty 'message_id' argument."}]}
            quoted_msg = urllib.parse.quote(raw_msg_id, safe="")
            full = _gm_request("GET", f"/messages/{quoted_msg}", {"format": "full"})
            payload = full.get("payload") or {}
            attachments = _extract_attachments(payload)
            data = {
                "message_id": str(full.get("id") or raw_msg_id),
                "count": len(attachments),
                "attachments": attachments,
            }
        elif name == "get_attachment":
            raw_msg_id = str(args.get("message_id") or args.get("id") or "").strip()
            if not raw_msg_id:
                return {"isError": True, "content": [{"type": "text", "text": "get_attachment requires a non-empty 'message_id' argument."}]}
            attachment_id = str(args.get("attachment_id") or "").strip()
            filename = str(args.get("filename") or "").strip()
            part_id = str(args.get("part_id") or "").strip()
            if not (attachment_id or filename or part_id):
                return {"isError": True, "content": [{"type": "text", "text": "get_attachment requires at least one of 'attachment_id', 'filename', or 'part_id'."}]}
            max_bytes = max(1, min(int(args.get("max_bytes") or DEFAULT_MAX_ATTACHMENT_BYTES), HARD_MAX_ATTACHMENT_BYTES))
            quoted_msg = urllib.parse.quote(raw_msg_id, safe="")

            matched: dict[str, Any] | None = None
            if not attachment_id:
                full = _gm_request("GET", f"/messages/{quoted_msg}", {"format": "full"})
                payload = full.get("payload") or {}
                candidates = _extract_attachments(payload, include_raw_inline=True)
                matched = _match_attachment(candidates, attachment_id="", filename=filename, part_id=part_id)
                if matched is None:
                    available = [c["filename"] or f"part:{c['part_id']}" for c in candidates]
                    return {"isError": True, "content": [{"type": "text", "text": f"Attachment not found on message {raw_msg_id}. Available attachments: {available}"}]}
                attachment_id = str(matched.get("attachment_id") or "")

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
            resolved_mime = str((matched or {}).get("mime_type") or "")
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
            raw = _build_raw_mime(str(args["to"]), str(args["subject"]), str(args["body"]))
            data = _gm_request("POST", "/drafts", body={"message": {"raw": raw}})
        elif name == "send_email":
            raw = _build_raw_mime(str(args["to"]), str(args["subject"]), str(args["body"]))
            data = _gm_request("POST", "/messages/send", body={"raw": raw})
        else:
            known = [str(t["name"]) for t in TOOLS]
            close = difflib.get_close_matches(name, known, n=3, cutoff=0.5)
            hint = f" Did you mean: {', '.join(close)}?" if close else f" Available tools: {', '.join(known)}."
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown Gmail tool: {name}.{hint}"}]}
        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=True)}]}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:400]
        if exc.code == 403 and any(tok in detail for tok in ("ACCESS_TOKEN_SCOPE_INSUFFICIENT", "insufficientPermissions", "Insufficient Permission")):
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
        return {"isError": True, "content": [{"type": "text", "text": f"Gmail error: {exc}"}]}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        rid, method, params = req.get("id"), req.get("method"), req.get("params") or {}
        if "id" not in req or rid is None or str(method or "").startswith("notifications/"):
            continue
        if method == "initialize":
            res: Any = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "signet-gmail", "version": "0.1.0"}}
        elif method == "tools/list":
            res = {"tools": TOOLS}
        elif method == "tools/call":
            res = _handle_call(str(params.get("name") or ""), params.get("arguments") or {})
        else:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}) + "\n")
            sys.stdout.flush()
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
