"""
Secretless binary Google Drive download sessions hosted inside Agent Signet.

Mirrors `drive_create_upload_session` (resumable uploads) and `supabase_tools.py`
(`storage_create_signed_url`) for reading private binary files (MP4, WebP, PNG, PDF,
ZIP, audio, etc.) from Google Drive without exposing OAuth tokens to agent sandboxes
and without making private files public or caching blobs on the Hub disk.

Flow:
  1. Agent calls `drive_create_download_session(file_id, expires_in?, export_mime_type?)`
     on any connected `google-workspace/*` or `google-drive/*` upstream (`readOnlyHint: True`).
  2. Hub verifies Drive file access & metadata using the Vault's auto-refreshed OAuth token
     strictly in Hub RAM, then mints a short-lived, single-file, AES-256-GCM / EtM-SHA256
     authenticated token via `SecretBox` bound to `(upstream_id, account_id, agent_id, file_id, exp)`.
  3. Agent streams bytes directly via `curl -sSL '<download_url>' -o <filename>` against
     `GET /v1/downloads/drive/<token>`.
  4. Hub verifies token authenticity, expiry, active upstream/account binding, and active agent
     status, resolves a fresh OAuth access token strictly in Hub RAM, and proxies the Drive
     media/export stream in 64 KB chunks with O(1) memory and zero Hub disk writes.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from .crypto import SecretBox

DRIVE_API = "https://www.googleapis.com/drive/v3"
DRIVE_DOWNLOAD_PATH_PREFIX = "/v1/downloads/drive/"
DRIVE_DOWNLOAD_TOOL_NAME = "drive_create_download_session"

DEFAULT_EXPIRES_IN = 300
MIN_EXPIRES_IN = 10
MAX_EXPIRES_IN = 1800
STREAM_CHUNK_SIZE = 65536
_USER_AGENT = "Agent-Signet/0.2"

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,256}$")
_SAFE_MIME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,127}$")
_SAFE_RANGE_RE = re.compile(r"^bytes=\d*-\d*(?:,\s*\d*-\d*)*$")
_SAFE_URL_TOKEN_RE = re.compile(r"^(?:gcm1|etm1)\.[A-Za-z0-9_=-]{16,4096}$")

_GOOGLE_WORKSPACE_EXPORT_SUGGESTIONS: dict[str, tuple[str, ...]] = {
    "application/vnd.google-apps.document": (
        "application/pdf",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "text/plain",
        "text/markdown",
    ),
    "application/vnd.google-apps.spreadsheet": (
        "application/pdf",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "text/csv",
    ),
    "application/vnd.google-apps.presentation": (
        "application/pdf",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "text/plain",
    ),
    "application/vnd.google-apps.drawing": (
        "image/png",
        "image/svg+xml",
        "application/pdf",
    ),
}

DRIVE_DOWNLOAD_TOOL_SPEC: dict[str, Any] = {
    "name": DRIVE_DOWNLOAD_TOOL_NAME,
    "description": (
        "Mint a short-lived, Hub-signed (presigned), single-file, credential-free download URL for any private or shared "
        "Google Drive binary file (MP4, WebP, PNG, PDF, ZIP, audio, etc.) or exported Google Workspace "
        "document. Streams through the Agent Signet Hub using its Vault OAuth credentials without "
        "exposing tokens to the caller (use `curl -sSL '<download_url>' -o <filename>` to download; "
        "for public external media delivery URLs use `drive_share_file` or Supabase Storage `storage_create_signed_url`)."
    ),
    "annotations": {"readOnlyHint": True},
    "inputSchema": {
        "type": "object",
        "properties": {
            "file_id": {
                "type": "string",
                "description": "Google Drive file ID to download.",
            },
            "expires_in": {
                "type": "integer",
                "description": (
                    f"Download URL lifetime in seconds ({MIN_EXPIRES_IN}-{MAX_EXPIRES_IN}, "
                    f"default {DEFAULT_EXPIRES_IN})."
                ),
            },
            "export_mime_type": {
                "type": "string",
                "description": (
                    "Optional export MIME type required only for native Google Docs/Sheets/Slides/Drawings "
                    "(e.g. 'application/pdf', 'text/csv', 'image/png'). Omit for binary files like MP4/PNG/PDF."
                ),
            },
        },
        "required": ["file_id"],
    },
}


class DriveDownloadAuthError(Exception):
    """Raised when a signed Drive download token is invalid, tampered, expired, or revoked."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class VerifiedDownloadGrant:
    upstream_id: str
    account_id: str
    agent_id: str
    file_id: str
    filename: str
    mime_type: str
    export_mime_type: str
    expires_at: int


def get_drive_download_tool_spec(tool_name: str) -> dict[str, Any] | None:
    if tool_name == DRIVE_DOWNLOAD_TOOL_NAME:
        return dict(DRIVE_DOWNLOAD_TOOL_SPEC)
    return None


def is_google_drive_upstream(upstream: dict[str, Any]) -> bool:
    """Return True if this upstream serves Google Drive tools."""
    integ = str(upstream.get("integration_id") or "").strip().lower()
    if integ not in ("google-workspace", "google-drive"):
        return False
    cfg = upstream.get("config") if isinstance(upstream.get("config"), dict) else {}
    if cfg.get("disable_download_tools") is True:
        return False
    args = cfg.get("args")
    if isinstance(args, list):
        str_args = [str(a).strip() for a in args]
        for idx, tok in enumerate(str_args):
            products_raw = ""
            if tok == "--products" and idx + 1 < len(str_args):
                products_raw = str_args[idx + 1]
            elif tok.startswith("--products="):
                products_raw = tok.split("=", 1)[1]
            if products_raw:
                enabled = {p.strip().lower() for p in products_raw.split(",") if p.strip()}
                if "drive" not in enabled:
                    return False
    return True


def _validate_file_id(raw: Any) -> str:
    fid = str(raw or "").strip()
    if not fid or ".." in fid or not _SAFE_ID_RE.match(fid):
        raise ValueError("Invalid file_id: must be a Google Drive file ID without path traversal.")
    return fid


def _validate_mime_type(raw: Any) -> str:
    mtype = str(raw or "").strip()
    if not mtype:
        return ""
    if not _SAFE_MIME_RE.match(mtype):
        raise ValueError("Invalid export_mime_type: must be a valid MIME type like 'application/pdf'.")
    return mtype


def _parse_expires_in(raw: Any) -> int:
    if raw is None or raw == "":
        return DEFAULT_EXPIRES_IN
    if isinstance(raw, bool):
        raise ValueError(f"Invalid 'expires_in': must be an integer between {MIN_EXPIRES_IN} and {MAX_EXPIRES_IN}.")
    try:
        val = int(raw)
    except (TypeError, ValueError):
        raise ValueError(
            f"Invalid 'expires_in': must be an integer between {MIN_EXPIRES_IN} and {MAX_EXPIRES_IN}."
        ) from None
    if val < MIN_EXPIRES_IN or val > MAX_EXPIRES_IN:
        raise ValueError(f"Invalid 'expires_in': must be between {MIN_EXPIRES_IN} and {MAX_EXPIRES_IN} seconds.")
    return val


def sanitize_filename(raw_name: str, fallback: str = "download") -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f/\\]+", "_", str(raw_name or "")).strip(" .\"'")
    if not cleaned or cleaned in (".", ".."):
        cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", fallback).strip(" .") or "download"
    return cleaned[:200]


def build_content_disposition(filename: str) -> str:
    safe = sanitize_filename(filename)
    ascii_safe = re.sub(r'[^A-Za-z0-9._ ()+-]', "_", safe).strip() or "download"
    utf8_quoted = urllib.parse.quote(safe, safe="")
    return f'attachment; filename="{ascii_safe}"; filename*=UTF-8\'\'{utf8_quoted}'


def validate_range_header(raw_range: str | None) -> str | None:
    if not raw_range:
        return None
    cleaned = raw_range.strip()
    if not cleaned or len(cleaned) > 128 or not _SAFE_RANGE_RE.match(cleaned):
        return None
    return cleaned


def _redact_secrets(text: str, secrets_list: list[str]) -> str:
    out = str(text or "")
    for sec in secrets_list:
        if sec and len(sec) >= 6:
            out = out.replace(sec, "[REDACTED]")
    out = re.sub(r"Bearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [REDACTED]", out, flags=re.IGNORECASE)
    return out


def _encode_url_token(box_token: str) -> str:
    prefix, sep, rest = box_token.partition(":")
    if not sep or prefix not in ("gcm1", "etm1") or not rest:
        raise RuntimeError("Unexpected SecretBox token format.")
    return f"{prefix}.{rest.rstrip('=')}"


def _decode_url_token(url_token: str) -> str:
    cleaned = str(url_token or "").strip()
    if not _SAFE_URL_TOKEN_RE.match(cleaned):
        raise DriveDownloadAuthError(403, "Invalid download token.")
    prefix, _, rest = cleaned.partition(".")
    pad = (-len(rest)) % 4
    return f"{prefix}:{rest}{'=' * pad}"


def _validate_drive_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host != "www.googleapis.com":
        raise RuntimeError(f"Refused non-Google Drive URL host: {host!r}")
    return url


def _extract_bearer_secrets(vault_headers: dict[str, str]) -> list[str]:
    secrets_list: list[str] = []
    auth = str(vault_headers.get("Authorization") or vault_headers.get("authorization") or "")
    if auth.lower().startswith("bearer "):
        tok = auth[7:].strip()
        if tok:
            secrets_list.append(tok)
    return secrets_list


class DriveDownloadManager:
    """Mints and verifies Hub-signed single-file Google Drive download sessions."""

    def __init__(self, secret_box: SecretBox) -> None:
        self._box = secret_box

    @staticmethod
    def handles_tool(tool_name: str) -> bool:
        return tool_name == DRIVE_DOWNLOAD_TOOL_NAME

    @staticmethod
    def list_tools(upstream: dict[str, Any]) -> list[dict[str, Any]]:
        if not is_google_drive_upstream(upstream):
            return []
        return [dict(DRIVE_DOWNLOAD_TOOL_SPEC)]

    @staticmethod
    def expected_tool_names(upstream: dict[str, Any]) -> set[str]:
        return {DRIVE_DOWNLOAD_TOOL_NAME} if is_google_drive_upstream(upstream) else set()

    def _fetch_file_metadata(self, file_id: str, vault_headers: dict[str, str], timeout: float = 20.0) -> dict[str, Any]:
        auth_header = str(vault_headers.get("Authorization") or vault_headers.get("authorization") or "").strip()
        if not auth_header:
            raise RuntimeError("No Google OAuth access token is available for this account. Reconnect the account in Agent Signet.")
        secrets_list = _extract_bearer_secrets(vault_headers)
        url = _validate_drive_url(
            f"{DRIVE_API}/files/{urllib.parse.quote(file_id, safe='')}"
            "?fields=id,name,mimeType,size&supportsAllDrives=true"
        )
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": auth_header,
                "Accept": "application/json",
                "User-Agent": _USER_AGENT,
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {}
            if not isinstance(parsed, dict):
                raise RuntimeError("Unexpected Google Drive metadata response.")
            return parsed
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:400]
            except Exception:
                pass
            safe_err = _redact_secrets(err_body, secrets_list)
            raise RuntimeError(f"Google Drive metadata lookup failed (HTTP {exc.code}): {safe_err}") from None
        except Exception as exc:
            safe_err = _redact_secrets(str(exc), secrets_list)
            raise RuntimeError(f"Google Drive metadata lookup error: {safe_err}") from None

    def create_download_session(
        self,
        upstream: dict[str, Any],
        tool_args: dict[str, Any],
        *,
        vault_headers: dict[str, str],
        public_base_url: str,
        agent_id: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        args = tool_args if isinstance(tool_args, dict) else {}
        try:
            file_id = _validate_file_id(args.get("file_id"))
            expires_in = _parse_expires_in(args.get("expires_in"))
            export_mime = _validate_mime_type(args.get("export_mime_type"))
            account_id = str(upstream.get("account_id") or "").strip()
            if not account_id:
                raise RuntimeError(f"Upstream '{upstream.get('id')}' has no linked Google account.")
            base_url = (public_base_url or os.environ.get("SIGNET_PUBLIC_URL") or "http://127.0.0.1:8787").strip().rstrip("/")
            parsed_base = urllib.parse.urlparse(base_url)
            if parsed_base.scheme not in ("http", "https") or not parsed_base.netloc:
                raise RuntimeError("Unable to determine valid Agent Signet Hub base URL for download_url.")

            meta = self._fetch_file_metadata(file_id, vault_headers)
            file_mime = str(meta.get("mimeType") or "application/octet-stream").strip()
            raw_name = str(meta.get("name") or file_id)
            safe_name = sanitize_filename(raw_name, fallback=file_id)

            if file_mime == "application/vnd.google-apps.folder":
                raise ValueError(
                    f"'{raw_name}' ({file_id}) is a Google Drive folder, not a downloadable file. "
                    "Use drive_list_files(folder_id=...) to inspect its contents."
                )

            is_native_google_doc = file_mime.startswith("application/vnd.google-apps.")
            if is_native_google_doc and not export_mime:
                suggestions = _GOOGLE_WORKSPACE_EXPORT_SUGGESTIONS.get(file_mime, ("application/pdf", "text/plain"))
                raise ValueError(
                    f"'{raw_name}' is a native Google Workspace file ({file_mime}) and cannot be downloaded raw. "
                    f"Pass export_mime_type (e.g. {', '.join(suggestions)}) or use drive_read_text."
                )
            if not is_native_google_doc and export_mime:
                raise ValueError(
                    f"export_mime_type only applies to native Google Workspace files; '{raw_name}' is already '{file_mime}'. "
                    "Omit export_mime_type to download the original binary file."
                )

            effective_mime = export_mime or file_mime
            ts_now = int(time.time() if now is None else now)
            expires_at = ts_now + expires_in

            token_payload = {
                "v": 1,
                "k": "drive_dl",
                "uid": str(upstream.get("id") or ""),
                "aid": account_id,
                "ag": str(agent_id or ""),
                "fid": file_id,
                "name": safe_name,
                "mime": effective_mime,
                "exp_mime": export_mime,
                "exp": expires_at,
            }
            url_token = _encode_url_token(self._box.encrypt_json(token_payload))
            download_url = f"{base_url}{DRIVE_DOWNLOAD_PATH_PREFIX}{url_token}"

            size_val: int | None = None
            raw_size = meta.get("size")
            if raw_size is not None and str(raw_size).isdigit():
                size_val = int(raw_size)

            out: dict[str, Any] = {
                "download_url": download_url,
                "file_id": file_id,
                "name": raw_name,
                "safe_filename": safe_name,
                "mime_type": effective_mime,
                "source_mime_type": file_mime,
                "size": size_val,
                "export_mime_type": export_mime or None,
                "expires_in": expires_in,
                "expires_at": expires_at,
                "next_step": (
                    f"Stream the file locally without OAuth credentials using: "
                    f"curl -sSL '{download_url}' -o '{safe_name}' "
                    f"(link expires in {expires_in}s; supports HTTP Range requests)."
                ),
            }
            return {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=True)}]}
        except Exception as exc:
            secrets_list = _extract_bearer_secrets(vault_headers)
            safe_msg = _redact_secrets(str(exc), secrets_list)
            return {"isError": True, "content": [{"type": "text", "text": safe_msg}]}

    def verify_download_token(self, url_token: str, *, now: float | None = None) -> VerifiedDownloadGrant:
        box_token = _decode_url_token(url_token)
        try:
            payload = self._box.decrypt_json(box_token)
        except Exception:
            raise DriveDownloadAuthError(403, "Invalid or tampered download token.") from None

        if not isinstance(payload, dict) or payload.get("v") != 1 or payload.get("k") != "drive_dl":
            raise DriveDownloadAuthError(403, "Invalid download token payload.")

        ts_now = time.time() if now is None else now
        try:
            expires_at = int(payload["exp"])
        except Exception:
            raise DriveDownloadAuthError(403, "Invalid download token expiry.") from None
        if ts_now > expires_at:
            raise DriveDownloadAuthError(401, "Download link has expired. Mint a new session with drive_create_download_session.")

        try:
            file_id = _validate_file_id(payload.get("fid"))
            export_mime = _validate_mime_type(payload.get("exp_mime"))
        except ValueError:
            raise DriveDownloadAuthError(403, "Invalid file descriptor in download token.") from None

        upstream_id = str(payload.get("uid") or "").strip()
        account_id = str(payload.get("aid") or "").strip()
        if not upstream_id or not account_id:
            raise DriveDownloadAuthError(403, "Incomplete download token binding.")

        return VerifiedDownloadGrant(
            upstream_id=upstream_id,
            account_id=account_id,
            agent_id=str(payload.get("ag") or "").strip(),
            file_id=file_id,
            filename=sanitize_filename(str(payload.get("name") or file_id), fallback=file_id),
            mime_type=str(payload.get("mime") or "application/octet-stream").strip() or "application/octet-stream",
            export_mime_type=export_mime,
            expires_at=expires_at,
        )

    def open_upstream_stream(
        self,
        grant: VerifiedDownloadGrant,
        *,
        vault_headers: dict[str, str],
        range_header: str | None = None,
        timeout: float = 60.0,
    ) -> Any:
        auth_header = str(vault_headers.get("Authorization") or vault_headers.get("authorization") or "").strip()
        if not auth_header:
            raise DriveDownloadAuthError(502, "No Google OAuth access token available for this account.")

        quoted_fid = urllib.parse.quote(grant.file_id, safe="")
        if grant.export_mime_type:
            qs = urllib.parse.urlencode({"mimeType": grant.export_mime_type})
            url = _validate_drive_url(f"{DRIVE_API}/files/{quoted_fid}/export?{qs}")
        else:
            url = _validate_drive_url(f"{DRIVE_API}/files/{quoted_fid}?alt=media&supportsAllDrives=true")

        headers: dict[str, str] = {
            "Authorization": auth_header,
            "User-Agent": _USER_AGENT,
        }
        valid_range = validate_range_header(range_header)
        if valid_range and not grant.export_mime_type:
            headers["Range"] = valid_range

        req = urllib.request.Request(url, headers=headers, method="GET")
        return urllib.request.urlopen(req, timeout=timeout)
