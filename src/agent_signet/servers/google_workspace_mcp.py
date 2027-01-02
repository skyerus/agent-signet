#!/usr/bin/env python3
"""
Zero-dependency unified Google Workspace & Google APIs stdio MCP server hosted inside Agent Signet.

Receives `access_token` (auto-refreshed by Agent Signet's UpstreamManager) strictly from the
encrypted Vault via process env — agent sandboxes never see Google OAuth credentials.

Supports optional product scoping via `--products drive,docs,sheets,calendar,tasks,generic`
(defaults to all products for the global `google-workspace` integration).

Large local file uploads use Google Drive's Resumable Upload API (`drive_create_upload_session`):
  1. Agent calls `drive_create_upload_session(name, mime_type, folder_id?)` (Alignment-Judge-gated).
  2. Hub initiates the resumable upload with the Vault's OAuth token and returns Google's
     single-file, credential-free `upload_url`.
  3. Agent streams bytes directly to `upload_url` (e.g. via `curl -X PUT --upload-file`) with
     zero OAuth credentials exposed and zero VPS blob storage overhead.
  4. Agent calls `drive_share_file(file_id, ...)` to get a ready-to-share `webViewLink`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import urllib.error
import urllib.parse
import uuid
from typing import Any

from agent_signet.http_pool import HTTPConnectionPool
from agent_signet.servers._stdio_common import (
    scrub_secrets,
    serve_mcp_stdio,
    validate_header_value,
    validate_https_url,
    validate_id,
)

_HTTP_POOL = HTTPConnectionPool(max_per_host=8, idle_ttl_seconds=60.0)

DRIVE_API = "https://www.googleapis.com/drive/v3"
DRIVE_UPLOAD_API = "https://www.googleapis.com/upload/drive/v3"
DOCS_API = "https://docs.googleapis.com/v1"
SHEETS_API = "https://sheets.googleapis.com/v4"
CALENDAR_API = "https://www.googleapis.com/calendar/v3"
TASKS_API = "https://tasks.googleapis.com/tasks/v1"
OAUTH_USERINFO_API = "https://www.googleapis.com/oauth2/v2/userinfo"

GOOGLE_EXPORT_MIME: dict[str, str] = {
    "application/vnd.google-apps.document": "text/plain",
    "application/vnd.google-apps.spreadsheet": "text/csv",
    "application/vnd.google-apps.presentation": "text/plain",
    "application/vnd.google-apps.drawing": "image/svg+xml",
}

SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,256}$")
ALL_GROUPS = ("account", "drive", "docs", "sheets", "calendar", "tasks", "generic")

TOOL_SPECS: list[tuple[str, dict[str, Any]]] = [
    # --- Account / Identity ---
    (
        "account",
        {
            "name": "get_account_info",
            "description": "Get the connected Google account email, Drive storage quota, and granted OAuth scopes.",
            "annotations": {"readOnlyHint": True},
            "inputSchema": {"type": "object", "properties": {}},
        },
    ),
    # --- Google Drive ---
    (
        "drive",
        {
            "name": "drive_list_files",
            "description": "Search or list Google Drive files and folders. Returns id, name, mimeType, size, modifiedTime, and webViewLink.",
            "annotations": {"readOnlyHint": True},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "search": {"type": "string", "description": "Simple keyword search against file names (auto-escaped)."},
                    "folder_id": {"type": "string", "description": "Optional parent folder ID to list inside."},
                    "mime_type": {"type": "string", "description": "Optional exact MIME type filter (e.g. 'application/vnd.google-apps.folder')."},
                    "raw_query": {"type": "string", "description": "Optional raw Drive API v3 `q` expression (overrides `search` if provided)."},
                    "page_size": {"type": "integer", "description": "Max files to return (1-100, default 25)."},
                    "include_shared_drives": {"type": "boolean", "description": "Include Shared Drives (default true)."},
                },
            },
        },
    ),
    (
        "drive",
        {
            "name": "drive_get_file",
            "description": "Get full metadata, share links, and permissions for a Google Drive file or folder.",
            "annotations": {"readOnlyHint": True},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_id": {"type": "string", "description": "Google Drive file ID."},
                },
                "required": ["file_id"],
            },
        },
    ),
    (
        "drive",
        {
            "name": "drive_read_text",
            "description": "Read text content of a Google Drive file (auto-exports Google Docs/Slides as plain text and Sheets as CSV).",
            "annotations": {"readOnlyHint": True},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_id": {"type": "string", "description": "Google Drive file ID."},
                    "export_mime_type": {"type": "string", "description": "Optional export MIME override for Google Docs/Sheets/Slides (e.g. 'text/markdown', 'text/csv')."},
                    "max_chars": {"type": "integer", "description": "Maximum characters to return (default 32000, max 100000)."},
                },
                "required": ["file_id"],
            },
        },
    ),
    (
        "drive",
        {
            "name": "drive_create_folder",
            "description": "Create a new folder in Google Drive.",
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Folder name."},
                    "parent_id": {"type": "string", "description": "Optional parent folder ID."},
                },
                "required": ["name"],
            },
        },
    ),
    (
        "drive",
        {
            "name": "drive_create_upload_session",
            "description": (
                "Start a Google Drive resumable upload session for any local file (video, image, PDF, ZIP/archive, etc., "
                "including large email attachments to share via link). "
                "Returns a single-file, credential-free `upload_url` so the caller can stream the file directly via "
                "HTTP PUT (`curl -X PUT -H 'Content-Type: <mime_type>' --upload-file <path> <upload_url>`) without exposing OAuth tokens."
            ),
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Target filename in Google Drive (e.g. 'rack-release-film.mp4')."},
                    "mime_type": {"type": "string", "description": "MIME type of the file (e.g. 'video/mp4', 'image/png', 'application/pdf')."},
                    "folder_id": {"type": "string", "description": "Optional destination Drive folder ID."},
                    "description": {"type": "string", "description": "Optional file description."},
                    "file_id": {"type": "string", "description": "Optional existing file ID to overwrite in place via PATCH."},
                },
                "required": ["name", "mime_type"],
            },
        },
    ),
    (
        "drive",
        {
            "name": "drive_upload_text",
            "description": "Directly create a small text/markdown/JSON/CSV/HTML file in Google Drive in a single call.",
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Filename in Google Drive."},
                    "content": {"type": "string", "description": "UTF-8 text content to upload."},
                    "mime_type": {"type": "string", "description": "MIME type (default 'text/plain')."},
                    "folder_id": {"type": "string", "description": "Optional destination folder ID."},
                    "convert_to_google_doc": {"type": "boolean", "description": "If true, convert into a native Google Doc on upload."},
                },
                "required": ["name", "content"],
            },
        },
    ),
    (
        "drive",
        {
            "name": "drive_share_file",
            "description": (
                "Share a Google Drive file or folder (e.g. anyone with link or specific email) and return its shareable "
                "webViewLink and direct webContentLink download/media delivery URL (note: for short-lived Hub-signed "
                "private downloads without making a file public, use drive_create_download_session)."
            ),
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_id": {"type": "string", "description": "Google Drive file or folder ID."},
                    "scope_type": {"type": "string", "description": "Permission scope: 'anyone', 'user', 'group', or 'domain' (default 'anyone')."},
                    "role": {"type": "string", "description": "Access role: 'reader', 'commenter', or 'writer' (default 'reader')."},
                    "email": {"type": "string", "description": "Target email address (required when scope_type is 'user' or 'group')."},
                    "domain": {"type": "string", "description": "Target domain (required when scope_type is 'domain')."},
                    "notify": {"type": "boolean", "description": "Send Google notification email to recipient (default false)."},
                },
                "required": ["file_id"],
            },
        },
    ),
    (
        "drive",
        {
            "name": "drive_move_or_rename",
            "description": "Rename a Google Drive file/folder and/or move it between parent folders.",
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_id": {"type": "string", "description": "Google Drive file or folder ID."},
                    "name": {"type": "string", "description": "Optional new filename."},
                    "add_parent_id": {"type": "string", "description": "Optional destination folder ID to add."},
                    "remove_parent_id": {"type": "string", "description": "Optional current parent folder ID to remove."},
                },
                "required": ["file_id"],
            },
        },
    ),
    (
        "drive",
        {
            "name": "drive_trash_file",
            "description": "Move a Google Drive file or folder to Trash (recoverable).",
            "annotations": {"readOnlyHint": False, "destructiveHint": True},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_id": {"type": "string", "description": "Google Drive file or folder ID."},
                },
                "required": ["file_id"],
            },
        },
    ),
    # --- Google Docs ---
    (
        "docs",
        {
            "name": "docs_get",
            "description": "Read a Google Doc's title and extracted plain text via the Google Docs API.",
            "annotations": {"readOnlyHint": True},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "document_id": {"type": "string", "description": "Google Doc ID."},
                    "max_chars": {"type": "integer", "description": "Max characters to return (default 32000)."},
                },
                "required": ["document_id"],
            },
        },
    ),
    (
        "docs",
        {
            "name": "docs_create",
            "description": "Create a new Google Doc with optional initial text body.",
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Document title."},
                    "body_text": {"type": "string", "description": "Optional initial plain text content."},
                },
                "required": ["title"],
            },
        },
    ),
    (
        "docs",
        {
            "name": "docs_append_text",
            "description": "Append text to the end of an existing Google Doc.",
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "document_id": {"type": "string", "description": "Google Doc ID."},
                    "text": {"type": "string", "description": "Text to append."},
                },
                "required": ["document_id", "text"],
            },
        },
    ),
    # --- Google Sheets ---
    (
        "sheets",
        {
            "name": "sheets_read_range",
            "description": "Read spreadsheet metadata and/or cell values from a Google Sheet range (e.g. 'Sheet1!A1:F50').",
            "annotations": {"readOnlyHint": True},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "spreadsheet_id": {"type": "string", "description": "Google Sheets spreadsheet ID."},
                    "range": {"type": "string", "description": "Optional A1 range (e.g. 'Sheet1!A1:G50'). Omit to return sheet titles and metadata."},
                },
                "required": ["spreadsheet_id"],
            },
        },
    ),
    (
        "sheets",
        {
            "name": "sheets_append_rows",
            "description": "Append rows to a Google Sheet range.",
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "spreadsheet_id": {"type": "string", "description": "Google Sheets spreadsheet ID."},
                    "range": {"type": "string", "description": "Target A1 range (e.g. 'Sheet1!A1')."},
                    "values": {"type": "array", "items": {"type": "array"}, "description": "2D array of rows to append."},
                    "value_input_option": {"type": "string", "description": "'USER_ENTERED' (default) or 'RAW'."},
                },
                "required": ["spreadsheet_id", "range", "values"],
            },
        },
    ),
    (
        "sheets",
        {
            "name": "sheets_update_range",
            "description": "Overwrite cell values in a specific Google Sheet range.",
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "spreadsheet_id": {"type": "string", "description": "Google Sheets spreadsheet ID."},
                    "range": {"type": "string", "description": "Exact A1 range to update (e.g. 'Sheet1!A2:D5')."},
                    "values": {"type": "array", "items": {"type": "array"}, "description": "2D array of cell values."},
                    "value_input_option": {"type": "string", "description": "'USER_ENTERED' (default) or 'RAW'."},
                },
                "required": ["spreadsheet_id", "range", "values"],
            },
        },
    ),
    # --- Google Calendar ---
    (
        "calendar",
        {
            "name": "calendar_list_calendars",
            "description": "List Google Calendars accessible by this account.",
            "annotations": {"readOnlyHint": True},
            "inputSchema": {"type": "object", "properties": {}},
        },
    ),
    (
        "calendar",
        {
            "name": "calendar_list_events",
            "description": "List events from a Google Calendar (defaults to primary calendar).",
            "annotations": {"readOnlyHint": True},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "calendar_id": {"type": "string", "description": "Calendar ID (default 'primary')."},
                    "time_min": {"type": "string", "description": "Optional RFC3339 lower bound (e.g. '2026-12-06T00:00:00Z')."},
                    "time_max": {"type": "string", "description": "Optional RFC3339 upper bound."},
                    "query": {"type": "string", "description": "Optional free-text search filter."},
                    "max_results": {"type": "integer", "description": "Max events (1-100, default 25)."},
                },
            },
        },
    ),
    (
        "calendar",
        {
            "name": "calendar_create_event",
            "description": "Create an event on a Google Calendar.",
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "summary": {"type": "string", "description": "Event title."},
                    "start": {"type": "string", "description": "RFC3339 timestamp (e.g. '2026-12-07T10:00:00Z') or YYYY-MM-DD for all-day."},
                    "end": {"type": "string", "description": "RFC3339 timestamp or YYYY-MM-DD for all-day."},
                    "calendar_id": {"type": "string", "description": "Calendar ID (default 'primary')."},
                    "description": {"type": "string", "description": "Optional event description."},
                    "location": {"type": "string", "description": "Optional location."},
                    "attendees": {"type": "array", "items": {"type": "string"}, "description": "Optional list of attendee emails."},
                    "timezone": {"type": "string", "description": "Optional IANA timezone (e.g. 'Europe/London')."},
                },
                "required": ["summary", "start", "end"],
            },
        },
    ),
    # --- Google Tasks ---
    (
        "tasks",
        {
            "name": "tasks_list",
            "description": "List Google Task lists and tasks.",
            "annotations": {"readOnlyHint": True},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tasklist_id": {"type": "string", "description": "Optional tasklist ID (omit to list all task lists and '@default' tasks)."},
                    "show_completed": {"type": "boolean", "description": "Include completed tasks (default false)."},
                },
            },
        },
    ),
    (
        "tasks",
        {
            "name": "tasks_create",
            "description": "Create a new task in Google Tasks.",
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Task title."},
                    "notes": {"type": "string", "description": "Optional notes."},
                    "due": {"type": "string", "description": "Optional RFC3339 due date."},
                    "tasklist_id": {"type": "string", "description": "Target tasklist ID (default '@default')."},
                },
                "required": ["title"],
            },
        },
    ),
    # --- Universal Google API escape hatch ---
    (
        "generic",
        {
            "name": "google_api_get",
            "description": (
                "Generic read-only GET request to Google REST API endpoints under https://*.googleapis.com/ "
                "covered by this account's granted Workspace OAuth scopes (Drive, Docs, Sheets, Slides, Calendar, Tasks — call get_account_info to inspect scopes). "
                "Does not carry Gmail, YouTube, Analytics, Search Console, or Play scopes; use their dedicated Signet integrations (e.g. google-gmail) instead."
            ),
            "annotations": {"readOnlyHint": True},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Full https://*.googleapis.com/... URL."},
                    "query": {"type": "object", "description": "Optional query parameters dictionary."},
                },
                "required": ["url"],
            },
        },
    ),
    (
        "generic",
        {
            "name": "google_api_mutate",
            "description": (
                "Generic Alignment-Judge-gated POST/PATCH/PUT/DELETE request to Google REST API endpoints "
                "under https://*.googleapis.com/ covered by this account's granted Workspace OAuth scopes "
                "(use dedicated Signet integrations such as google-gmail for Gmail)."
            ),
            "annotations": {"readOnlyHint": False, "destructiveHint": True},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "method": {"type": "string", "description": "HTTP method: POST, PATCH, PUT, or DELETE."},
                    "url": {"type": "string", "description": "Full https://*.googleapis.com/... URL."},
                    "query": {"type": "object", "description": "Optional query parameters dictionary."},
                    "body": {"type": "object", "description": "Optional JSON request body."},
                },
                "required": ["method", "url"],
            },
        },
    ),
]


def _validate_google_url(url: str) -> str:
    """Enforce strict HTTPS googleapis.com host allowlist to prevent SSRF / token exfiltration."""
    return validate_https_url(url, "url", allow_hosts=(".googleapis.com",))


def _validate_id(value: str, field_name: str = "id") -> str:
    v = validate_id(value, field_name)
    if not SAFE_ID_RE.match(v):
        raise ValueError(f"Invalid {field_name}: {value!r}")
    return v


def _require_token() -> str:
    tok = os.environ.get("access_token", "").strip()
    if not tok:
        raise RuntimeError("Missing Google OAuth2 access_token in Agent Signet Vault environment.")
    return tok


def _google_request(
    method: str,
    url: str,
    *,
    query: dict[str, Any] | None = None,
    body: Any = None,
    raw_bytes: bytes | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], bytes]:
    clean_url = _validate_google_url(url)
    if query:
        clean_q = {
            str(k): ("true" if v is True else "false" if v is False else str(v))
            for k, v in query.items()
            if v is not None and str(v) != ""
        }
        if clean_q:
            sep = "&" if "?" in clean_url else "?"
            clean_url += sep + urllib.parse.urlencode(clean_q)
    headers: dict[str, str] = {
        "Accept": "application/json",
        "Authorization": f"Bearer {_require_token()}",
    }
    data: bytes | None = None
    if raw_bytes is not None:
        data = raw_bytes
    elif body is not None:
        headers["Content-Type"] = "application/json; charset=UTF-8"
        data = json.dumps(body).encode("utf-8")
    if extra_headers:
        headers.update(extra_headers)
    resp = _HTTP_POOL.request(
        clean_url,
        method=method.upper(),
        headers=headers,
        body=data,
        timeout=timeout,
    )
    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    return int(resp.status), resp_headers, resp.body


def _google_json(
    method: str,
    url: str,
    *,
    query: dict[str, Any] | None = None,
    body: Any = None,
    raw_bytes: bytes | None = None,
    extra_headers: dict[str, str] | None = None,
) -> Any:
    status, _, raw = _google_request(
        method, url, query=query, body=body, raw_bytes=raw_bytes, extra_headers=extra_headers
    )
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return {"status": status}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"status": status, "text": text[:32000]}


def _escape_drive_q(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _extract_doc_text(doc: dict[str, Any]) -> str:
    chunks: list[str] = []
    body = doc.get("body") or {}
    for elem in body.get("content") or []:
        if "paragraph" in elem:
            for pe in (elem["paragraph"].get("elements") or []):
                tr = pe.get("textRun")
                if tr and tr.get("content"):
                    chunks.append(str(tr["content"]))
        elif "table" in elem:
            for row in (elem["table"].get("tableRows") or []):
                cells: list[str] = []
                for cell in (row.get("tableCells") or []):
                    cell_parts: list[str] = []
                    for ce in (cell.get("content") or []):
                        if "paragraph" in ce:
                            for pe in (ce["paragraph"].get("elements") or []):
                                tr = pe.get("textRun")
                                if tr and tr.get("content"):
                                    cell_parts.append(str(tr["content"]).strip())
                    cells.append(" ".join(p for p in cell_parts if p))
                chunks.append(" | ".join(cells) + "\n")
    return "".join(chunks)


def _format_event_time(val: str, timezone: str = "") -> dict[str, str]:
    s = str(val or "").strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        return {"date": s}
    out: dict[str, str] = {"dateTime": s}
    if timezone:
        out["timeZone"] = timezone
    return out


def _handle_call(name: str, args: dict[str, Any], allowed_tools: set[str]) -> dict[str, Any]:
    if name not in allowed_tools:
        return {"isError": True, "content": [{"type": "text", "text": f"Tool '{name}' is not enabled on this Google server."}]}
    try:
        # --- Account ---
        if name == "get_account_info":
            tok = os.environ.get("access_token", "").strip()
            out: dict[str, Any] = {"granted_scopes": os.environ.get("scope", "").split()}
            try:
                out["userinfo"] = _google_json("GET", OAUTH_USERINFO_API)
            except Exception as exc:
                out["userinfo_error"] = scrub_secrets(str(exc), extra_secrets=[tok] if tok else ())
            try:
                out["drive"] = _google_json("GET", f"{DRIVE_API}/about", query={"fields": "user,storageQuota"})
            except Exception as exc:
                out["drive_error"] = scrub_secrets(str(exc), extra_secrets=[tok] if tok else ())
            data: Any = out

        # --- Google Drive ---
        elif name == "drive_list_files":
            raw_q = str(args.get("raw_query") or "").strip()
            if raw_q:
                q = raw_q
            else:
                clauses = ["trashed = false"]
                search = str(args.get("search") or "").strip()
                if search:
                    clauses.append(f"name contains '{_escape_drive_q(search)}'")
                folder_id = str(args.get("folder_id") or "").strip()
                if folder_id:
                    clauses.append(f"'{_validate_id(folder_id, 'folder_id')}' in parents")
                mime_type = str(args.get("mime_type") or "").strip()
                if mime_type:
                    clauses.append(f"mimeType = '{_escape_drive_q(mime_type)}'")
                q = " and ".join(clauses)
            page_size = max(1, min(int(args.get("page_size") or 25), 100))
            inc_shared = bool(args.get("include_shared_drives", True))
            res = _google_json(
                "GET",
                f"{DRIVE_API}/files",
                query={
                    "q": q,
                    "pageSize": page_size,
                    "orderBy": "modifiedTime desc",
                    "fields": "files(id,name,mimeType,size,modifiedTime,webViewLink,parents,shared)",
                    "supportsAllDrives": inc_shared,
                    "includeItemsFromAllDrives": inc_shared,
                },
            )
            files = res.get("files") or []
            data = {"count": len(files), "query": q, "files": files}

        elif name == "drive_get_file":
            fid = _validate_id(args.get("file_id", ""), "file_id")
            data = _google_json(
                "GET",
                f"{DRIVE_API}/files/{urllib.parse.quote(fid, safe='')}",
                query={
                    "fields": "id,name,mimeType,size,description,createdTime,modifiedTime,webViewLink,webContentLink,parents,shared,permissions(id,type,role,emailAddress,domain)",
                    "supportsAllDrives": True,
                },
            )

        elif name == "drive_read_text":
            fid = _validate_id(args.get("file_id", ""), "file_id")
            max_chars = max(256, min(int(args.get("max_chars") or 32000), 100000))
            meta = _google_json(
                "GET",
                f"{DRIVE_API}/files/{urllib.parse.quote(fid, safe='')}",
                query={"fields": "id,name,mimeType,size", "supportsAllDrives": True},
            )
            mtype = str(meta.get("mimeType") or "")
            export_mime = str(args.get("export_mime_type") or "").strip() or GOOGLE_EXPORT_MIME.get(mtype, "")
            if mtype.startswith("application/vnd.google-apps."):
                if not export_mime:
                    raise ValueError(f"Google Workspace file type '{mtype}' requires an explicit export_mime_type.")
                _, _, raw = _google_request(
                    "GET",
                    f"{DRIVE_API}/files/{urllib.parse.quote(fid, safe='')}/export",
                    query={"mimeType": export_mime},
                )
            else:
                _, _, raw = _google_request(
                    "GET",
                    f"{DRIVE_API}/files/{urllib.parse.quote(fid, safe='')}",
                    query={"alt": "media", "supportsAllDrives": True},
                )
            text = raw.decode("utf-8", errors="replace")
            data = {
                "id": meta.get("id"),
                "name": meta.get("name"),
                "mimeType": mtype,
                "exported_as": export_mime or mtype,
                "truncated": len(text) > max_chars,
                "content": text[:max_chars],
            }

        elif name == "drive_create_folder":
            folder_name = str(args.get("name") or "").strip()
            if not folder_name:
                raise ValueError("Folder 'name' is required.")
            meta_body: dict[str, Any] = {
                "name": folder_name,
                "mimeType": "application/vnd.google-apps.folder",
            }
            if args.get("parent_id"):
                meta_body["parents"] = [_validate_id(args["parent_id"], "parent_id")]
            data = _google_json(
                "POST",
                f"{DRIVE_API}/files",
                query={"fields": "id,name,mimeType,webViewLink,parents", "supportsAllDrives": True},
                body=meta_body,
            )

        elif name == "drive_create_upload_session":
            fname = validate_header_value(args.get("name"), "name")
            mtype = validate_header_value(args.get("mime_type"), "mime_type")
            if any(ch.isspace() for ch in mtype):
                raise ValueError("Invalid mime_type: whitespace is not allowed.")
            meta_body = {"name": fname, "mimeType": mtype}
            folder_id = str(args.get("folder_id") or "").strip()
            if folder_id:
                meta_body["parents"] = [_validate_id(folder_id, "folder_id")]
            if args.get("description"):
                meta_body["description"] = str(args["description"])
            existing_id = str(args.get("file_id") or "").strip()
            if existing_id:
                fid = _validate_id(existing_id, "file_id")
                method = "PATCH"
                url = f"{DRIVE_UPLOAD_API}/files/{urllib.parse.quote(fid, safe='')}"
                meta_body.pop("parents", None)
            else:
                method = "POST"
                url = f"{DRIVE_UPLOAD_API}/files"
            status, resp_headers, _ = _google_request(
                method,
                url,
                query={
                    "uploadType": "resumable",
                    "supportsAllDrives": True,
                    "fields": "id,name,mimeType,size,webViewLink,webContentLink",
                },
                body=meta_body,
                extra_headers={"X-Upload-Content-Type": mtype},
            )
            upload_url = resp_headers.get("location", "").strip()
            if not upload_url:
                raise RuntimeError(f"Drive resumable init returned HTTP {status} without a Location upload URL.")
            upload_url = _validate_google_url(upload_url)
            data = {
                "upload_url": upload_url,
                "name": fname,
                "mime_type": mtype,
                "folder_id": folder_id or None,
                "file_id": existing_id or None,
                "next_step": (
                    f"Stream the local file directly with: "
                    f"curl -sS -X PUT -H 'Content-Type: {mtype}' --upload-file '/abs/path/to/file' '{upload_url}' "
                    "(no OAuth header required; response JSON contains the uploaded Drive file id). "
                    "Call drive_share_file(file_id=...) afterwards to generate a share link."
                ),
            }

        elif name == "drive_upload_text":
            fname = validate_header_value(args.get("name"), "name")
            content = str(args.get("content") if args.get("content") is not None else "")
            mtype = validate_header_value(args.get("mime_type") or "text/plain", "mime_type")
            if any(ch.isspace() for ch in mtype) or "/" not in mtype:
                raise ValueError(f"Invalid mime_type: {mtype!r}")
            target_mime = "application/vnd.google-apps.document" if args.get("convert_to_google_doc") else mtype
            meta_body = {"name": fname, "mimeType": target_mime}
            if args.get("folder_id"):
                meta_body["parents"] = [_validate_id(args["folder_id"], "folder_id")]
            boundary = f"signet_{uuid.uuid4().hex}"
            multipart = (
                f"--{boundary}\r\n"
                "Content-Type: application/json; charset=UTF-8\r\n\r\n"
                f"{json.dumps(meta_body)}\r\n"
                f"--{boundary}\r\n"
                f"Content-Type: {mtype}; charset=UTF-8\r\n\r\n"
                f"{content}\r\n"
                f"--{boundary}--\r\n"
            ).encode("utf-8")
            data = _google_json(
                "POST",
                f"{DRIVE_UPLOAD_API}/files",
                query={
                    "uploadType": "multipart",
                    "supportsAllDrives": True,
                    "fields": "id,name,mimeType,size,webViewLink,webContentLink",
                },
                raw_bytes=multipart,
                extra_headers={"Content-Type": f"multipart/related; boundary={boundary}"},
            )

        elif name == "drive_share_file":
            fid = _validate_id(args.get("file_id", ""), "file_id")
            scope_type = str(args.get("scope_type") or "anyone").strip().lower()
            role = str(args.get("role") or "reader").strip().lower()
            if scope_type not in {"anyone", "user", "group", "domain"}:
                raise ValueError("scope_type must be one of: anyone, user, group, domain")
            if role not in {"reader", "commenter", "writer"}:
                raise ValueError("role must be one of: reader, commenter, writer")
            perm_body: dict[str, Any] = {"type": scope_type, "role": role}
            if scope_type in {"user", "group"}:
                email = str(args.get("email") or "").strip()
                if not email or "@" not in email:
                    raise ValueError(f"'email' is required when scope_type='{scope_type}'.")
                perm_body["emailAddress"] = email
            elif scope_type == "domain":
                domain = str(args.get("domain") or "").strip()
                if not domain:
                    raise ValueError("'domain' is required when scope_type='domain'.")
                perm_body["domain"] = domain
            notify = bool(args.get("notify", False))
            q_perm: dict[str, Any] = {"supportsAllDrives": True}
            if scope_type in {"user", "group"}:
                q_perm["sendNotificationEmail"] = notify
            perm = _google_json(
                "POST",
                f"{DRIVE_API}/files/{urllib.parse.quote(fid, safe='')}/permissions",
                query=q_perm,
                body=perm_body,
            )
            file_info = _google_json(
                "GET",
                f"{DRIVE_API}/files/{urllib.parse.quote(fid, safe='')}",
                query={"fields": "id,name,mimeType,webViewLink,webContentLink", "supportsAllDrives": True},
            )
            data = {"permission": perm, "file": file_info, "share_url": file_info.get("webViewLink")}

        elif name == "drive_move_or_rename":
            fid = _validate_id(args.get("file_id", ""), "file_id")
            q_upd: dict[str, Any] = {
                "supportsAllDrives": True,
                "fields": "id,name,mimeType,parents,webViewLink",
            }
            if args.get("add_parent_id"):
                q_upd["addParents"] = _validate_id(args["add_parent_id"], "add_parent_id")
            if args.get("remove_parent_id"):
                q_upd["removeParents"] = _validate_id(args["remove_parent_id"], "remove_parent_id")
            body_upd: dict[str, Any] = {}
            if args.get("name"):
                body_upd["name"] = str(args["name"]).strip()
            data = _google_json(
                "PATCH",
                f"{DRIVE_API}/files/{urllib.parse.quote(fid, safe='')}",
                query=q_upd,
                body=body_upd,
            )

        elif name == "drive_trash_file":
            fid = _validate_id(args.get("file_id", ""), "file_id")
            data = _google_json(
                "PATCH",
                f"{DRIVE_API}/files/{urllib.parse.quote(fid, safe='')}",
                query={"supportsAllDrives": True, "fields": "id,name,trashed"},
                body={"trashed": True},
            )

        # --- Google Docs ---
        elif name == "docs_get":
            did = _validate_id(args.get("document_id", ""), "document_id")
            max_chars = max(256, min(int(args.get("max_chars") or 32000), 100000))
            doc = _google_json("GET", f"{DOCS_API}/documents/{urllib.parse.quote(did, safe='')}")
            txt = _extract_doc_text(doc)
            data = {
                "documentId": doc.get("documentId"),
                "title": doc.get("title"),
                "revisionId": doc.get("revisionId"),
                "truncated": len(txt) > max_chars,
                "text": txt[:max_chars],
            }

        elif name == "docs_create":
            title = str(args.get("title") or "").strip()
            if not title:
                raise ValueError("'title' is required.")
            created = _google_json("POST", f"{DOCS_API}/documents", body={"title": title})
            doc_id = created.get("documentId")
            body_text = str(args.get("body_text") or "")
            if doc_id and body_text:
                _google_json(
                    "POST",
                    f"{DOCS_API}/documents/{urllib.parse.quote(str(doc_id), safe='')}:batchUpdate",
                    body={"requests": [{"insertText": {"location": {"index": 1}, "text": body_text}}]},
                )
            data = {
                "documentId": doc_id,
                "title": created.get("title"),
                "webViewLink": f"https://docs.google.com/document/d/{doc_id}/edit" if doc_id else None,
            }

        elif name == "docs_append_text":
            did = _validate_id(args.get("document_id", ""), "document_id")
            text = str(args.get("text") or "")
            if not text:
                raise ValueError("'text' is required.")
            doc = _google_json("GET", f"{DOCS_API}/documents/{urllib.parse.quote(did, safe='')}")
            elems = (doc.get("body") or {}).get("content") or []
            end_idx = max(1, int((elems[-1].get("endIndex") or 2) - 1)) if elems else 1
            data = _google_json(
                "POST",
                f"{DOCS_API}/documents/{urllib.parse.quote(did, safe='')}:batchUpdate",
                body={"requests": [{"insertText": {"location": {"index": end_idx}, "text": text}}]},
            )

        # --- Google Sheets ---
        elif name == "sheets_read_range":
            sid = _validate_id(args.get("spreadsheet_id", ""), "spreadsheet_id")
            rng = str(args.get("range") or "").strip()
            if rng:
                data = _google_json(
                    "GET",
                    f"{SHEETS_API}/spreadsheets/{urllib.parse.quote(sid, safe='')}/values/{urllib.parse.quote(rng, safe='!:')}",
                )
            else:
                meta = _google_json(
                    "GET",
                    f"{SHEETS_API}/spreadsheets/{urllib.parse.quote(sid, safe='')}",
                    query={"fields": "spreadsheetId,properties.title,spreadsheetUrl,sheets.properties(sheetId,title,gridProperties)"},
                )
                data = meta

        elif name == "sheets_append_rows":
            sid = _validate_id(args.get("spreadsheet_id", ""), "spreadsheet_id")
            rng = str(args.get("range") or "").strip()
            values = args.get("values")
            if not rng or not isinstance(values, list):
                raise ValueError("'range' and list 'values' are required.")
            vio = str(args.get("value_input_option") or "USER_ENTERED").strip().upper()
            data = _google_json(
                "POST",
                f"{SHEETS_API}/spreadsheets/{urllib.parse.quote(sid, safe='')}/values/{urllib.parse.quote(rng, safe='!:')}:append",
                query={"valueInputOption": vio, "insertDataOption": "INSERT_ROWS"},
                body={"values": values},
            )

        elif name == "sheets_update_range":
            sid = _validate_id(args.get("spreadsheet_id", ""), "spreadsheet_id")
            rng = str(args.get("range") or "").strip()
            values = args.get("values")
            if not rng or not isinstance(values, list):
                raise ValueError("'range' and list 'values' are required.")
            vio = str(args.get("value_input_option") or "USER_ENTERED").strip().upper()
            data = _google_json(
                "PUT",
                f"{SHEETS_API}/spreadsheets/{urllib.parse.quote(sid, safe='')}/values/{urllib.parse.quote(rng, safe='!:')}",
                query={"valueInputOption": vio},
                body={"values": values},
            )

        # --- Google Calendar ---
        elif name == "calendar_list_calendars":
            res = _google_json("GET", f"{CALENDAR_API}/users/me/calendarList")
            items = [
                {
                    "id": c.get("id"),
                    "summary": c.get("summary"),
                    "primary": bool(c.get("primary")),
                    "accessRole": c.get("accessRole"),
                    "timeZone": c.get("timeZone"),
                }
                for c in (res.get("items") or [])
            ]
            data = {"count": len(items), "calendars": items}

        elif name == "calendar_list_events":
            cid = _validate_id(str(args.get("calendar_id") or "primary").strip(), "calendar_id")
            q_cal: dict[str, Any] = {
                "singleEvents": True,
                "orderBy": "startTime",
                "maxResults": max(1, min(int(args.get("max_results") or 25), 100)),
            }
            if args.get("time_min"):
                q_cal["timeMin"] = str(args["time_min"])
            if args.get("time_max"):
                q_cal["timeMax"] = str(args["time_max"])
            if args.get("query"):
                q_cal["q"] = str(args["query"])
            res = _google_json(
                "GET",
                f"{CALENDAR_API}/calendars/{urllib.parse.quote(cid, safe='')}/events",
                query=q_cal,
            )
            events = [
                {
                    "id": e.get("id"),
                    "summary": e.get("summary"),
                    "start": e.get("start"),
                    "end": e.get("end"),
                    "location": e.get("location"),
                    "htmlLink": e.get("htmlLink"),
                    "status": e.get("status"),
                }
                for e in (res.get("items") or [])
            ]
            data = {"count": len(events), "calendar_id": cid, "events": events}

        elif name == "calendar_create_event":
            cid = _validate_id(str(args.get("calendar_id") or "primary").strip(), "calendar_id")
            summary = str(args.get("summary") or "").strip()
            start = str(args.get("start") or "").strip()
            end = str(args.get("end") or "").strip()
            if not all([summary, start, end]):
                raise ValueError("'summary', 'start', and 'end' are required.")
            tz = str(args.get("timezone") or "").strip()
            ev_body: dict[str, Any] = {
                "summary": summary,
                "start": _format_event_time(start, tz),
                "end": _format_event_time(end, tz),
            }
            if args.get("description"):
                ev_body["description"] = str(args["description"])
            if args.get("location"):
                ev_body["location"] = str(args["location"])
            if isinstance(args.get("attendees"), list) and args["attendees"]:
                ev_body["attendees"] = [{"email": str(e).strip()} for e in args["attendees"] if str(e).strip()]
            data = _google_json(
                "POST",
                f"{CALENDAR_API}/calendars/{urllib.parse.quote(cid, safe='')}/events",
                body=ev_body,
            )

        # --- Google Tasks ---
        elif name == "tasks_list":
            raw_tl = str(args.get("tasklist_id") or "").strip()
            tl_id = _validate_id(raw_tl, "tasklist_id") if raw_tl else ""
            show_done = bool(args.get("show_completed", False))
            if tl_id:
                res = _google_json(
                    "GET",
                    f"{TASKS_API}/lists/{urllib.parse.quote(tl_id, safe='')}/tasks",
                    query={"showCompleted": show_done, "showHidden": show_done},
                )
                data = {"tasklist_id": tl_id, "tasks": res.get("items") or []}
            else:
                lists_res = _google_json("GET", f"{TASKS_API}/users/@me/lists")
                default_tasks = _google_json(
                    "GET",
                    f"{TASKS_API}/lists/@default/tasks",
                    query={"showCompleted": show_done, "showHidden": show_done},
                )
                data = {
                    "tasklists": lists_res.get("items") or [],
                    "default_tasks": default_tasks.get("items") or [],
                }

        elif name == "tasks_create":
            title = str(args.get("title") or "").strip()
            if not title:
                raise ValueError("'title' is required.")
            tl_id = _validate_id(str(args.get("tasklist_id") or "@default").strip(), "tasklist_id")
            t_body: dict[str, Any] = {"title": title}
            if args.get("notes"):
                t_body["notes"] = str(args["notes"])
            if args.get("due"):
                t_body["due"] = str(args["due"])
            data = _google_json(
                "POST",
                f"{TASKS_API}/lists/{urllib.parse.quote(tl_id, safe='')}/tasks",
                body=t_body,
            )

        # --- Universal Google API ---
        elif name == "google_api_get":
            url = _validate_google_url(args.get("url", ""))
            query = args.get("query") if isinstance(args.get("query"), dict) else None
            data = _google_json("GET", url, query=query)

        elif name == "google_api_mutate":
            method = str(args.get("method") or "").strip().upper()
            if method not in {"POST", "PATCH", "PUT", "DELETE"}:
                raise ValueError("method must be one of: POST, PATCH, PUT, DELETE")
            url = _validate_google_url(args.get("url", ""))
            query = args.get("query") if isinstance(args.get("query"), dict) else None
            body = args.get("body")
            data = _google_json(method, url, query=query, body=body)

        else:
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown Google Workspace tool: {name}"}]}

        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=True)}]}
    except urllib.error.HTTPError as exc:
        tok = os.environ.get("access_token", "").strip()
        detail = scrub_secrets(exc.read().decode("utf-8", errors="replace")[:600], extra_secrets=[tok] if tok else ())
        msg = f"Google API HTTP {exc.code}: {detail}"
        if exc.code == 403 and any(
            marker in detail
            for marker in ("ACCESS_TOKEN_SCOPE_INSUFFICIENT", "insufficientPermissions", "Insufficient Permission")
        ):
            target_url = str(getattr(exc, "url", "") or args.get("url") or "").lower()
            detail_low = detail.lower()
            if "gmail.googleapis.com" in target_url or "gmail.googleapis.com" in detail_low or "mailboxservice" in detail_low:
                msg += (
                    "\nHint: google-workspace tokens intentionally omit Gmail OAuth scopes for least-privilege isolation. "
                    "Use the dedicated google-gmail/<instance> integration instead "
                    "(read_message supports body_format='text'|'html_text'|'html', body_offset, and max_chars; get_attachment downloads attachments)."
                )
            else:
                msg += (
                    "\nHint: this google-workspace account lacks the OAuth scope for this endpoint. "
                    "Call get_account_info() to inspect granted scopes, or use a dedicated Signet integration "
                    "(e.g. google-gmail, youtube, google-analytics, google-search-console, google-play)."
                )
        return {"isError": True, "content": [{"type": "text", "text": msg}]}
    except Exception as exc:
        tok = os.environ.get("access_token", "").strip()
        return {"isError": True, "content": [{"type": "text", "text": f"Google Workspace error: {scrub_secrets(str(exc), extra_secrets=[tok] if tok else ())}"}]}


def select_tools(products: list[str] | None = None) -> list[dict[str, Any]]:
    if not products:
        enabled = set(ALL_GROUPS)
    else:
        enabled = {"account"} | {p.strip().lower() for p in products if p.strip()}
    return [spec for group, spec in TOOL_SPECS if group in enabled]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Agent Signet unified Google Workspace stdio MCP server.")
    parser.add_argument(
        "--products",
        default="",
        help="Optional comma-separated product filter (drive,docs,sheets,calendar,tasks,generic). Empty enables all.",
    )
    ns = parser.parse_args(argv)
    products = [p.strip() for p in ns.products.split(",") if p.strip()] if ns.products else None
    tools = select_tools(products)
    allowed_names = {t["name"] for t in tools}
    return serve_mcp_stdio(
        server_name="signet-google-workspace",
        server_version="0.1.0",
        tools=tools,
        call_handler=lambda n, a: _handle_call(n, a, allowed_names),
    )


if __name__ == "__main__":
    raise SystemExit(main())
