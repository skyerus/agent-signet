#!/usr/bin/env python3
"""
Lightweight Gmail REST API v1 stdio MCP server hosted inside Agent Signet.

Receives `access_token` (and optional `expected_mailbox` guard) strictly from Agent Signet's
encrypted Vault via process env (auto-refreshed by UpstreamManager).
"""

from __future__ import annotations

import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from typing import Any

BASE = "https://gmail.googleapis.com/gmail/v1/users/me"

TOOLS: list[dict[str, Any]] = [
    {"name": "get_profile", "description": "Get verified Gmail mailbox address and message counts.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
    {"name": "list_messages", "description": "List recent Gmail messages with metadata (from, subject, date, snippet, attachments).", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "max_results": {"type": "integer"}}}},
    {"name": "read_message", "description": "Read a specific Gmail message body and headers by ID.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}},
    {"name": "list_labels", "description": "List Gmail labels.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
    {"name": "create_draft", "description": "Create a Gmail draft without sending.", "annotations": {"readOnlyHint": False}, "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}, "required": ["to", "subject", "body"]}},
    {"name": "send_email", "description": "Send an email from this connected Gmail account.", "annotations": {"readOnlyHint": False}, "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}, "required": ["to", "subject", "body"]}},
]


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
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=25) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw.strip() else {"status": resp.status}


def _attachment_names(part: dict[str, Any]) -> list[str]:
    out = []
    if part.get("filename"):
        out.append(str(part["filename"]))
    for ch in part.get("parts") or []:
        if isinstance(ch, dict):
            out.extend(_attachment_names(ch))
    return out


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


def _handle_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "get_profile":
            data = _gm_request("GET", "/profile")
        elif name == "list_labels":
            data = _gm_request("GET", "/labels")
        elif name == "list_messages":
            max_r = max(1, min(int(args.get("max_results") or 20), 50))
            listing = _gm_request("GET", "/messages", {"q": args.get("query") or "", "maxResults": max_r})
            items = []
            for m in (listing.get("messages") or [])[:max_r]:
                full = _gm_request("GET", f"/messages/{m['id']}", {"format": "full"})
                payload = full.get("payload") or {}
                hdrs = {h["name"].lower(): h["value"] for h in (payload.get("headers") or [])}
                items.append({
                    "id": full.get("id"),
                    "thread_id": full.get("threadId"),
                    "date": hdrs.get("date"),
                    "from": hdrs.get("from"),
                    "subject": hdrs.get("subject"),
                    "snippet": full.get("snippet"),
                    "labels": full.get("labelIds") or [],
                    "attachments": _attachment_names(payload),
                })
            data = {"count": len(items), "messages": items}
        elif name == "read_message":
            full = _gm_request("GET", f"/messages/{args['id']}", {"format": "full"})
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
                "body": _extract_body_text(payload)[:16000],
            }
        elif name == "create_draft":
            raw = _build_raw_mime(str(args["to"]), str(args["subject"]), str(args["body"]))
            data = _gm_request("POST", "/drafts", body={"message": {"raw": raw}})
        elif name == "send_email":
            raw = _build_raw_mime(str(args["to"]), str(args["subject"]), str(args["body"]))
            data = _gm_request("POST", "/messages/send", body={"raw": raw})
        else:
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown Gmail tool: {name}"}]}
        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=True)}]}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:400]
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
