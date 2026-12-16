"""
Secretless Supabase MCP enhancement & Storage file-transfer tools hosted inside Agent Signet.

Provides two capabilities automatically across every connected `supabase/*` upstream
(`supabase/sable-house`, `supabase/rack`, and any future project):

1. Official Supabase MCP feature-group enrichment:
   Supabase's hosted MCP (`https://mcp.supabase.com/mcp`) disables the `storage` feature
   group by default unless `?features=...storage` is specified. When a Supabase upstream
   uses `mcp.supabase.com` without an explicit `features=` parameter, Signet automatically
   enables the full official feature set (including `storage`, preserving `read_only=true`
   and scoping out `account` when `project_ref` is set).

2. Secretless Supabase Storage file-transfer tools (mirroring `drive_create_upload_session`):
   - `storage_list_buckets`          (read-only)
   - `storage_list_objects`          (read-only)
   - `storage_create_upload_session` (write/judged) — mints a short-lived signed upload URL
                                     so callers upload local binary files directly via
                                     `curl -X PUT --upload-file` without exposing keys.
   - `storage_upload_object`         (write/judged) — uploads a small text or base64 object
                                     directly to a Supabase Storage bucket via Hub credentials.
   - `storage_create_signed_url`     (read-only, short TTL <= 3600s) — mints a short-lived
                                     signed download URL for private bucket objects.
   - `storage_get_public_url`        (read-only) — constructs the direct public object URL
                                     for an object in a public Supabase Storage bucket.
   - `storage_delete_object`         (write/judged, destructive)

Security invariants:
  - Zero external runtime dependencies (Python 3.11+ stdlib only).
  - `service_role` / `sb_secret_...` keys are resolved strictly inside Hub RAM (from direct
    Vault secrets or via `GET https://api.supabase.com/v1/projects/{ref}/api-keys?reveal=true`
    using the Vault account's Bearer token), never persisted to disk, never returned in
    tool outputs, and scrubbed from error strings.
  - Bucket names, object paths, project refs, and signed URL origins are strictly validated
    to prevent path traversal and SSRF.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

DEFAULT_MANAGEMENT_API_BASE = "https://api.supabase.com/v1"
SUPABASE_MCP_HOST = "mcp.supabase.com"

SUPABASE_MCP_FEATURES_ALL: tuple[str, ...] = (
    "docs",
    "account",
    "database",
    "debugging",
    "development",
    "functions",
    "branching",
    "feedback",
    "notebooks",
    "storage",
)

SUPABASE_MCP_FEATURES_PROJECT_SCOPED: tuple[str, ...] = (
    "docs",
    "database",
    "debugging",
    "development",
    "functions",
    "branching",
    "feedback",
    "notebooks",
    "storage",
)

_PROJECT_REF_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,62}$")
_BUCKET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SORT_COLUMNS = frozenset({"name", "created_at", "updated_at", "last_accessed_at"})
_SORT_ORDERS = frozenset({"asc", "desc"})
_ALLOWED_SIGNED_URL_MIN_TTL = 10
_ALLOWED_SIGNED_URL_DEFAULT_TTL = 300
_ALLOWED_SIGNED_URL_MAX_TTL = 3600
_DEFAULT_UPLOAD_EXPIRES_IN = 7200
_MAX_DIRECT_UPLOAD_BYTES = 5 * 1024 * 1024
_MAX_DELETE_PATHS = 1000
_KEY_CACHE_TTL_SECONDS = 300.0
_USER_AGENT = "Agent-Signet/0.2"

SUPABASE_STORAGE_TOOL_SPECS: tuple[dict[str, Any], ...] = (
    {
        "name": "storage_list_buckets",
        "description": (
            "List all Supabase Storage buckets in this project (id, name, public, "
            "file_size_limit, allowed_mime_types, created_at, updated_at)."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "storage_list_objects",
        "description": (
            "List objects and virtual folders inside a Supabase Storage bucket, "
            "optionally filtered by folder prefix or search substring."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "bucket": {
                    "type": "string",
                    "description": "Bucket name or ID (e.g. 'sable-library-private').",
                },
                "prefix": {
                    "type": "string",
                    "description": "Optional folder prefix inside the bucket (e.g. 'videos/2026'). Default ''.",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of entries to return (1-1000, default 100).",
                },
                "offset": {
                    "type": "integer",
                    "description": "Pagination offset (default 0).",
                },
                "search": {
                    "type": "string",
                    "description": "Optional case-insensitive filename substring filter.",
                },
                "sort_by": {
                    "type": "string",
                    "description": "Sort column: name, created_at, updated_at, or last_accessed_at (default 'name').",
                },
                "sort_order": {
                    "type": "string",
                    "description": "Sort direction: 'asc' or 'desc' (default 'asc').",
                },
            },
            "required": ["bucket"],
        },
    },
    {
        "name": "storage_create_upload_session",
        "description": (
            "Mint a short-lived, single-object signed upload URL for a Supabase Storage bucket "
            "(including private buckets) using the Hub's stored credentials. Returns a credential-free "
            "`upload_url` so the caller can stream any local binary file (MP4, WebP, PNG, PDF, audio, etc.) "
            "directly via `curl -sS -X PUT -H 'Content-Type: <content_type>' --upload-file <local_path> <upload_url>` "
            "without exposing service_role/secret keys."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "bucket": {
                    "type": "string",
                    "description": "Target Supabase Storage bucket name/ID (e.g. 'sable-library-private').",
                },
                "path": {
                    "type": "string",
                    "description": "Destination object path inside the bucket (e.g. 'clips/launch-film.mp4').",
                },
                "content_type": {
                    "type": "string",
                    "description": "Expected MIME type for the PUT upload (e.g. 'video/mp4', 'image/webp'). Default 'application/octet-stream'.",
                },
                "upsert": {
                    "type": "boolean",
                    "description": "If true, allow overwriting an existing object at `path` (sets x-upsert: true when minting the upload token). Default false.",
                },
            },
            "required": ["bucket", "path"],
        },
    },
    {
        "name": "storage_upload_object",
        "description": (
            "Upload a small UTF-8 text or base64-encoded object (<= 5 MiB) directly into a Supabase Storage "
            "bucket at `path` using the Hub's stored credentials without exposing service_role/secret keys. "
            "Returns the uploaded object metadata and public bucket URL pattern; for larger binary files "
            "(video, audio, archives), use `storage_create_upload_session` to mint a signed upload URL."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "bucket": {
                    "type": "string",
                    "description": "Target Supabase Storage bucket name/ID.",
                },
                "path": {
                    "type": "string",
                    "description": "Destination object path inside the bucket (e.g. 'assets/manifest.json').",
                },
                "content": {
                    "type": "string",
                    "description": "UTF-8 text content to upload (mutually exclusive with content_base64).",
                },
                "content_base64": {
                    "type": "string",
                    "description": "Base64-encoded binary content to upload (<= 5 MiB decoded; mutually exclusive with content).",
                },
                "content_type": {
                    "type": "string",
                    "description": "MIME type (default 'text/plain; charset=utf-8' for content, 'application/octet-stream' for content_base64).",
                },
                "upsert": {
                    "type": "boolean",
                    "description": "If true, overwrite an existing object at `path` (sends x-upsert: true). Default false.",
                },
                "cache_control": {
                    "type": ["integer", "string"],
                    "description": "Optional cache lifetime in seconds (e.g. 3600) or Cache-Control header value.",
                },
            },
            "required": ["bucket", "path"],
        },
    },
    {
        "name": "storage_create_signed_url",
        "description": (
            "Mint a short-lived, read-only signed download URL for an object in a private or public "
            "Supabase Storage bucket. Returns `signed_url` for direct download (`curl -sSL -o <file> <signed_url>`) "
            "without exposing project credentials. Lifetime is capped at 3600 seconds (default 300s)."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "bucket": {
                    "type": "string",
                    "description": "Supabase Storage bucket name/ID.",
                },
                "path": {
                    "type": "string",
                    "description": "Exact object path inside the bucket.",
                },
                "expires_in": {
                    "type": "integer",
                    "description": "Signed URL lifetime in seconds (10-3600, default 300).",
                },
                "download": {
                    "type": ["boolean", "string"],
                    "description": "Optional: pass true or a custom filename to force Content-Disposition: attachment.",
                },
            },
            "required": ["bucket", "path"],
        },
    },
    {
        "name": "storage_get_public_url",
        "description": (
            "Get the direct public object URL for an object in a public Supabase Storage bucket "
            "(`/storage/v1/object/public/<bucket>/<path>`), with optional download filename query parameter. "
            "Read-only helper; for private buckets use `storage_create_signed_url`."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "bucket": {
                    "type": "string",
                    "description": "Public Supabase Storage bucket name/ID.",
                },
                "path": {
                    "type": "string",
                    "description": "Exact object path inside the bucket.",
                },
                "download": {
                    "type": ["boolean", "string"],
                    "description": "Optional: pass true or a custom filename to force Content-Disposition: attachment.",
                },
            },
            "required": ["bucket", "path"],
        },
    },
    {
        "name": "storage_delete_object",
        "description": (
            "Permanently delete one or more objects from a Supabase Storage bucket by exact object path(s). "
            "Irreversible destructive operation."
        ),
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "bucket": {
                    "type": "string",
                    "description": "Supabase Storage bucket name/ID.",
                },
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Exact object path(s) inside the bucket to delete (1-1000 paths).",
                },
            },
            "required": ["bucket", "paths"],
        },
    },
)

SUPABASE_STORAGE_TOOLS_BY_NAME: dict[str, dict[str, Any]] = {
    spec["name"]: spec for spec in SUPABASE_STORAGE_TOOL_SPECS
}
SUPABASE_STORAGE_READONLY_NAMES: frozenset[str] = frozenset(
    spec["name"] for spec in SUPABASE_STORAGE_TOOL_SPECS if spec.get("annotations", {}).get("readOnlyHint")
)


def is_supabase_storage_tool(tool_name: str) -> bool:
    return tool_name in SUPABASE_STORAGE_TOOLS_BY_NAME


def get_supabase_storage_tool_spec(tool_name: str) -> dict[str, Any] | None:
    spec = SUPABASE_STORAGE_TOOLS_BY_NAME.get(tool_name)
    return dict(spec) if spec is not None else None


def is_supabase_read_only(upstream: dict[str, Any]) -> bool:
    """Return True when a Supabase upstream is explicitly configured as read-only."""
    cfg = upstream.get("config") if isinstance(upstream.get("config"), dict) else {}
    if cfg.get("read_only") is True:
        return True
    raw_url = str(cfg.get("url") or "").strip()
    if raw_url:
        parsed = urllib.parse.urlparse(raw_url)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        vals = [v.strip().lower() for v in qs.get("read_only", [])]
        if any(v in ("1", "true", "yes") for v in vals):
            return True
    args = cfg.get("args")
    if isinstance(args, list) and any(str(a).strip() in ("--read-only", "--read-only=true") for a in args):
        return True
    return False


def get_storage_tools_for_upstream(upstream: dict[str, Any]) -> list[dict[str, Any]]:
    """Return Hub-hosted Supabase Storage tools applicable to this upstream."""
    cfg = upstream.get("config") if isinstance(upstream.get("config"), dict) else {}
    if cfg.get("disable_storage_tools") is True:
        return []
    ro = is_supabase_read_only(upstream)
    out: list[dict[str, Any]] = []
    for spec in SUPABASE_STORAGE_TOOL_SPECS:
        if ro and spec["name"] not in SUPABASE_STORAGE_READONLY_NAMES:
            continue
        out.append(dict(spec))
    return out


def enrich_supabase_mcp_url(raw_url: str, config: dict[str, Any] | None = None) -> str:
    """
    Ensure official Supabase hosted MCP URLs enable all useful feature groups (including `storage`)
    when `features=` was not explicitly configured on the URL.

    Respects:
      - Non-Supabase hosts (returned unchanged unless `config["auto_enable_features"] is True`).
      - `config["auto_enable_features"] is False` (explicit opt-out).
      - Existing explicit `features=` query parameter on `raw_url` (preserved verbatim).
      - Explicit `read_only=true` and all other query parameters (preserved verbatim).
      - `project_ref=` scoping (omits `account` when project-scoped).
    """
    url = str(raw_url or "").strip()
    if not url:
        return url
    cfg = config if isinstance(config, dict) else {}
    if cfg.get("auto_enable_features") is False:
        return url

    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    is_official_host = host == SUPABASE_MCP_HOST or host.endswith("." + SUPABASE_MCP_HOST)
    if not is_official_host and cfg.get("auto_enable_features") is not True:
        return url

    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    existing_keys = {k.lower() for k, _ in query_pairs}
    if "features" in existing_keys:
        return url

    explicit_features = cfg.get("features")
    if isinstance(explicit_features, (list, tuple)):
        feat_list = [str(f).strip().lower() for f in explicit_features if str(f).strip()]
    elif isinstance(explicit_features, str) and explicit_features.strip():
        feat_list = [f.strip().lower() for f in explicit_features.split(",") if f.strip()]
    else:
        has_project_ref = "project_ref" in existing_keys or bool(str(cfg.get("project_ref") or "").strip())
        feat_list = list(SUPABASE_MCP_FEATURES_PROJECT_SCOPED if has_project_ref else SUPABASE_MCP_FEATURES_ALL)

    if not feat_list:
        return url

    query_pairs.append(("features", ",".join(feat_list)))
    new_query = urllib.parse.urlencode(query_pairs, safe=",")
    return urllib.parse.urlunparse(parsed._replace(query=new_query))


def _extract_project_ref_from_url(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    parsed = urllib.parse.urlparse(raw)
    qs = urllib.parse.parse_qs(parsed.query)
    for key in ("project_ref", "project_id"):
        vals = qs.get(key)
        if vals and vals[0].strip():
            cand = vals[0].strip().lower()
            if _PROJECT_REF_RE.fullmatch(cand):
                return cand
    host = (parsed.hostname or "").lower()
    if host.endswith(".supabase.co"):
        sub = host[: -len(".supabase.co")]
        if _PROJECT_REF_RE.fullmatch(sub):
            return sub
    return ""


def _extract_project_ref_from_stdio_args(args: Any) -> str:
    if not isinstance(args, list):
        return ""
    for i, raw in enumerate(args):
        tok = str(raw or "").strip()
        if tok.startswith("--project-ref="):
            cand = tok.split("=", 1)[1].strip().lower()
            if _PROJECT_REF_RE.fullmatch(cand):
                return cand
        if tok == "--project-ref" and i + 1 < len(args):
            cand = str(args[i + 1] or "").strip().lower()
            if _PROJECT_REF_RE.fullmatch(cand):
                return cand
    return ""


def _validate_supabase_base_url(url: str) -> str:
    raw = str(url or "").strip().rstrip("/")
    if not raw:
        raise ValueError("Supabase project URL is empty.")
    parsed = urllib.parse.urlparse(raw)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and host:
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")
    if parsed.scheme == "http" and host in ("127.0.0.1", "localhost"):
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")
    raise ValueError(f"Unsafe or invalid Supabase URL '{raw}': expected https:// origin.")


def _parse_int(val: Any, *, name: str, default: int, minimum: int, maximum: int) -> int:
    if val is None:
        return default
    if isinstance(val, bool):
        raise ValueError(f"Invalid '{name}': expected integer, got boolean.")
    try:
        parsed = int(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid '{name}': expected integer.") from exc
    return max(minimum, min(maximum, parsed))


def _validate_bucket(bucket: Any) -> str:
    val = str(bucket or "").strip()
    if not val or not _BUCKET_RE.fullmatch(val):
        raise ValueError(
            "Invalid 'bucket': must be 1-128 characters matching [A-Za-z0-9._-] and start with an alphanumeric character."
        )
    return val


def _validate_object_path(path: Any, *, allow_empty: bool = False) -> str:
    raw = str(path if path is not None else "").strip()
    while raw.startswith("/"):
        raw = raw[1:]
    if not raw:
        if allow_empty:
            return ""
        raise ValueError("Object 'path' is required and cannot be empty.")
    if any(ch in raw for ch in ("\x00", "\r", "\n", "?", "#", "\\")):
        raise ValueError("Invalid object 'path': contains forbidden control, query, fragment, or backslash characters.")
    segments = raw.split("/")
    for seg in segments:
        if seg in ("..", "."):
            raise ValueError("Invalid object 'path': path traversal segments ('.' or '..') are not allowed.")
    cleaned = "/".join(seg for seg in segments if seg != "")
    if not cleaned and not allow_empty:
        raise ValueError("Object 'path' is required and cannot be empty.")
    return cleaned


def _encode_object_path(path: str) -> str:
    return "/".join(urllib.parse.quote(seg, safe="") for seg in path.split("/"))


def _resolve_signed_storage_url(supabase_url: str, raw_url: str) -> str:
    """Resolve a Supabase Storage relative or absolute signed URL and enforce same-origin safety."""
    base = _validate_supabase_base_url(supabase_url)
    base_parsed = urllib.parse.urlparse(base)
    cand = str(raw_url or "").strip()
    if not cand:
        raise RuntimeError("Supabase Storage response did not include a signed URL.")
    if cand.startswith("https://") or cand.startswith("http://"):
        full = cand
    elif cand.startswith("/storage/v1/"):
        full = f"{base}{cand}"
    elif cand.startswith("/"):
        full = f"{base}/storage/v1{cand}"
    else:
        full = f"{base}/storage/v1/{cand}"
    full_parsed = urllib.parse.urlparse(full)
    if (full_parsed.scheme, full_parsed.netloc) != (base_parsed.scheme, base_parsed.netloc):
        raise RuntimeError("Refused signed URL pointing outside the configured Supabase project origin.")
    return full


def _extract_jwt_ttl_seconds(token: str) -> int | None:
    """Decode an unverified JWT payload's exp - iat for informational expires_in reporting."""
    parts = str(token or "").split(".")
    if len(parts) != 3:
        return None
    try:
        payload_b64 = parts[1]
        pad = "=" * ((4 - len(payload_b64) % 4) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(payload_b64 + pad).decode("utf-8"))
        exp = decoded.get("exp")
        iat = decoded.get("iat")
        if isinstance(exp, (int, float)):
            if isinstance(iat, (int, float)) and exp > iat:
                return int(round(exp - iat))
            rem = int(round(exp - time.time()))
            if rem > 0:
                return rem
    except Exception:
        return None
    return None


def _is_jwt_like(key: str) -> bool:
    parts = key.strip().split(".")
    return len(parts) == 3 and all(bool(p) for p in parts)


def _build_storage_auth_headers(api_key: str) -> dict[str, str]:
    """
    Build Supabase Storage auth headers appropriate for the key type:
      - New `sb_secret_...` keys MUST be sent via `apikey` only (sending them in
        `Authorization: Bearer` triggers Supabase gateway 'Invalid JWT' 401s).
      - Legacy `service_role` JWT keys are sent via both `apikey` and `Authorization: Bearer`.
    """
    headers: dict[str, str] = {
        "apikey": api_key,
        "User-Agent": _USER_AGENT,
        "Accept": "application/json",
    }
    if _is_jwt_like(api_key) and not api_key.startswith("sb_secret_"):
        headers["Authorization"] = f"Bearer {api_key}"
    return headers


def _redact_secrets(text: str, secrets_to_hide: list[str]) -> str:
    out = str(text or "")
    for sec in secrets_to_hide:
        if sec and len(sec) >= 8:
            out = out.replace(sec, "[REDACTED]")
    return out


def _select_privileged_api_keys(items: Any) -> list[str]:
    """
    Extract active secret / service_role keys from Supabase Management API
    `GET /v1/projects/{ref}/api-keys?reveal=true` response in priority order.
    """
    if not isinstance(items, list):
        return []
    secret_keys: list[str] = []
    legacy_service_keys: list[str] = []
    for entry in items:
        if not isinstance(entry, dict):
            continue
        if entry.get("disabled") is True or entry.get("revoked") is True:
            continue
        raw_key = str(entry.get("api_key") or "").strip()
        if not raw_key or "..." in raw_key or "…" in raw_key:
            continue
        ktype = str(entry.get("type") or "").strip().lower()
        kname = str(entry.get("name") or "").strip().lower()
        if ktype == "secret" or raw_key.startswith("sb_secret_"):
            if raw_key not in secret_keys:
                secret_keys.append(raw_key)
        elif kname == "service_role" or (ktype == "legacy" and "service" in kname):
            if raw_key not in legacy_service_keys:
                legacy_service_keys.append(raw_key)
    # Prefer modern sb_secret_ keys first, with legacy service_role JWT as automatic fallback
    # (and caller retries across candidates if one returns 401/403).
    return secret_keys + [k for k in legacy_service_keys if k not in secret_keys]


@dataclass
class _CachedKeySet:
    expires_at: float
    keys: list[str]


class SupabaseStorageManager:
    """Executes secretless Supabase Storage operations strictly inside the Hub."""

    def __init__(self, key_cache_ttl_seconds: float = _KEY_CACHE_TTL_SECONDS) -> None:
        self._lock = threading.Lock()
        self._key_cache: dict[str, _CachedKeySet] = {}
        self._project_cache: dict[str, tuple[str, str]] = {}
        self._key_cache_ttl = max(0.0, float(key_cache_ttl_seconds))

    def handles_tool(self, tool_name: str) -> bool:
        return is_supabase_storage_tool(tool_name)

    def list_tools(self, upstream: dict[str, Any]) -> list[dict[str, Any]]:
        return get_storage_tools_for_upstream(upstream)

    def expected_tool_names(self, upstream: dict[str, Any]) -> set[str]:
        return {t["name"] for t in self.list_tools(upstream)}

    def invalidate_cache(self, upstream_id: str | None = None) -> None:
        with self._lock:
            if upstream_id:
                for k in list(self._key_cache):
                    if k.startswith(f"{upstream_id}:"):
                        self._key_cache.pop(k, None)
                self._project_cache.pop(upstream_id, None)
            else:
                self._key_cache.clear()
                self._project_cache.clear()

    def resolve_project(
        self,
        upstream: dict[str, Any],
        vault_env: dict[str, str],
        account_meta: dict[str, Any] | None = None,
        fetch_project_url_fn: Callable[[], str] | None = None,
    ) -> tuple[str, str]:
        """Resolve `(project_ref, supabase_url)` for a connected Supabase upstream."""
        uid = str(upstream.get("id") or "")
        cfg = upstream.get("config") if isinstance(upstream.get("config"), dict) else {}
        meta = account_meta if isinstance(account_meta, dict) else {}

        explicit_url = str(
            cfg.get("supabase_url")
            or vault_env.get("supabase_url")
            or vault_env.get("SUPABASE_URL")
            or meta.get("supabase_url")
            or ""
        ).strip()

        ref = ""
        for cand in (
            cfg.get("project_ref"),
            _extract_project_ref_from_url(str(cfg.get("url") or "")),
            _extract_project_ref_from_url(explicit_url),
            vault_env.get("project_ref"),
            vault_env.get("SUPABASE_PROJECT_REF"),
            meta.get("project_ref"),
            _extract_project_ref_from_stdio_args(cfg.get("args")),
        ):
            val = str(cand or "").strip().lower()
            if val and _PROJECT_REF_RE.fullmatch(val):
                ref = val
                break

        if not ref and not explicit_url and uid:
            with self._lock:
                cached = self._project_cache.get(uid)
            if cached:
                return cached

        if not ref and not explicit_url and fetch_project_url_fn is not None:
            try:
                discovered_url = str(fetch_project_url_fn() or "").strip()
            except Exception:
                discovered_url = ""
            if discovered_url:
                explicit_url = discovered_url
                ref = _extract_project_ref_from_url(discovered_url)

        if explicit_url:
            base_url = _validate_supabase_base_url(explicit_url)
            if not ref:
                ref = _extract_project_ref_from_url(base_url) or str(upstream.get("instance_id") or "default")
        elif ref:
            base_url = f"https://{ref}.supabase.co"
        else:
            raise RuntimeError(
                f"Could not determine Supabase project_ref or supabase_url for '{uid or 'supabase'}'. "
                "Include '?project_ref=<ref>' on the upstream MCP URL or set 'project_ref' in upstream config."
            )

        if uid:
            with self._lock:
                self._project_cache[uid] = (ref, base_url)
        return ref, base_url

    def _resolve_storage_keys(
        self,
        upstream: dict[str, Any],
        project_ref: str,
        vault_headers: dict[str, str],
        vault_env: dict[str, str],
        *,
        force_refresh: bool = False,
    ) -> list[str]:
        """Resolve Storage API secret key(s) strictly inside Hub memory."""
        direct_keys: list[str] = []
        for field_name in (
            "service_role_key",
            "SUPABASE_SERVICE_ROLE_KEY",
            "secret_key",
            "SUPABASE_SECRET_KEY",
            "storage_api_key",
        ):
            val = str(vault_env.get(field_name) or "").strip()
            if val and val not in direct_keys:
                direct_keys.append(val)
        if direct_keys:
            return direct_keys

        # Extract Management API Bearer token from the upstream's Vault account
        mgmt_token = ""
        auth_hdr = str(vault_headers.get("Authorization") or "").strip()
        if auth_hdr.lower().startswith("bearer "):
            mgmt_token = auth_hdr[7:].strip()
        if not mgmt_token:
            for k in ("access_token", "token", "SUPABASE_ACCESS_TOKEN", "api_key"):
                v = str(vault_env.get(k) or "").strip()
                if v:
                    mgmt_token = v
                    break
        if not mgmt_token:
            raise RuntimeError(
                f"Supabase upstream '{upstream.get('id')}' has no Vault access token or service_role_key configured."
            )

        uid = str(upstream.get("id") or "supabase")
        tok_digest = hashlib.sha256(mgmt_token.encode("utf-8")).hexdigest()[:16]
        cache_key = f"{uid}:{project_ref}:{tok_digest}"
        now = time.monotonic()
        if not force_refresh and self._key_cache_ttl > 0:
            with self._lock:
                cached = self._key_cache.get(cache_key)
                if cached and cached.expires_at > now and cached.keys:
                    return list(cached.keys)

        cfg = upstream.get("config") if isinstance(upstream.get("config"), dict) else {}
        mgmt_base = str(cfg.get("management_api_url") or DEFAULT_MANAGEMENT_API_BASE).strip().rstrip("/")
        mgmt_base = _validate_supabase_base_url(mgmt_base)
        url = f"{mgmt_base}/projects/{urllib.parse.quote(project_ref, safe='')}/api-keys?reveal=true"
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {mgmt_token}",
                "Accept": "application/json",
                "User-Agent": _USER_AGENT,
            },
            method="GET",
        )
        timeout = float(cfg.get("timeout", 20))
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace").strip()
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:240]
            except Exception:
                pass
            detail = _redact_secrets(err_body, [mgmt_token])
            raise RuntimeError(
                f"Supabase Management API returned HTTP {exc.code} while resolving Storage credentials "
                f"for project '{project_ref}'. Ensure the Vault Supabase token has API key read access, "
                f"or store 'service_role_key' / 'secret_key' in the Hub Vault account. Detail: {detail}"
            ) from None
        except Exception as exc:
            raise RuntimeError(
                f"Failed to contact Supabase Management API for project '{project_ref}': "
                f"{_redact_secrets(str(exc), [mgmt_token])}"
            ) from None

        try:
            parsed = json.loads(raw) if raw else []
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Invalid JSON from Supabase Management API api-keys endpoint: {exc}") from None

        keys = _select_privileged_api_keys(parsed)
        if not keys:
            raise RuntimeError(
                f"No active secret or service_role API key was revealed for Supabase project '{project_ref}'. "
                "Verify the Supabase token has API Key Secrets read permission or add 'service_role_key' "
                "to the Hub's encrypted Vault account."
            )

        if self._key_cache_ttl > 0:
            with self._lock:
                self._key_cache[cache_key] = _CachedKeySet(
                    expires_at=time.monotonic() + self._key_cache_ttl,
                    keys=list(keys),
                )
        return keys

    def _storage_request(
        self,
        *,
        upstream: dict[str, Any],
        project_ref: str,
        supabase_url: str,
        vault_headers: dict[str, str],
        vault_env: dict[str, str],
        method: str,
        api_path: str,
        data_bytes: bytes | None = None,
        content_type: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        cfg = upstream.get("config") if isinstance(upstream.get("config"), dict) else {}
        timeout = float(cfg.get("timeout", 30))
        url = f"{supabase_url}/storage/v1{api_path}"

        keys = self._resolve_storage_keys(upstream, project_ref, vault_headers, vault_env, force_refresh=False)
        tried_refresh = False
        all_seen_keys: list[str] = list(keys)

        while True:
            last_auth_error: str | None = None
            for api_key in keys:
                headers = _build_storage_auth_headers(api_key)
                if content_type:
                    headers["Content-Type"] = content_type
                if extra_headers:
                    headers.update(extra_headers)
                req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
                try:
                    with urllib.request.urlopen(req, timeout=timeout) as resp:
                        raw = resp.read().decode("utf-8", errors="replace").strip()
                    if not raw:
                        return {}
                    try:
                        return json.loads(raw)
                    except json.JSONDecodeError:
                        return {"raw": raw}
                except urllib.error.HTTPError as exc:
                    err_body = ""
                    try:
                        err_body = exc.read().decode("utf-8", errors="replace")[:400]
                    except Exception:
                        pass
                    safe_err = _redact_secrets(err_body, all_seen_keys)
                    if exc.code in (401, 403):
                        last_auth_error = f"HTTP {exc.code}: {safe_err}"
                        continue
                    raise RuntimeError(f"Supabase Storage API {method} {api_path} failed (HTTP {exc.code}): {safe_err}") from None
                except Exception as exc:
                    safe_err = _redact_secrets(str(exc), all_seen_keys)
                    raise RuntimeError(f"Supabase Storage API {method} {api_path} error: {safe_err}") from None

            if not tried_refresh:
                tried_refresh = True
                fresh_keys = self._resolve_storage_keys(
                    upstream, project_ref, vault_headers, vault_env, force_refresh=True
                )
                new_candidates = [k for k in fresh_keys if k not in all_seen_keys]
                all_seen_keys.extend(new_candidates)
                if new_candidates:
                    keys = new_candidates
                    continue

            raise RuntimeError(
                f"Supabase Storage API {method} {api_path} authentication failed: {last_auth_error or 'unauthorized'}"
            )

    def _storage_json_request(
        self,
        *,
        upstream: dict[str, Any],
        project_ref: str,
        supabase_url: str,
        vault_headers: dict[str, str],
        vault_env: dict[str, str],
        method: str,
        api_path: str,
        body: Any = None,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        data_bytes = json.dumps(body).encode("utf-8") if body is not None else None
        return self._storage_request(
            upstream=upstream,
            project_ref=project_ref,
            supabase_url=supabase_url,
            vault_headers=vault_headers,
            vault_env=vault_env,
            method=method,
            api_path=api_path,
            data_bytes=data_bytes,
            content_type="application/json" if data_bytes is not None else None,
            extra_headers=extra_headers,
        )

    def call_tool(
        self,
        upstream: dict[str, Any],
        tool_name: str,
        tool_args: dict[str, Any],
        *,
        vault_headers: dict[str, str],
        vault_env: dict[str, str],
        account_meta: dict[str, Any] | None = None,
        fetch_project_url_fn: Callable[[], str] | None = None,
    ) -> dict[str, Any]:
        if not self.handles_tool(tool_name):
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown Supabase Storage tool: {tool_name}"}]}

        if is_supabase_read_only(upstream) and tool_name not in SUPABASE_STORAGE_READONLY_NAMES:
            return {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": f"Tool '{tool_name}' is disabled because upstream '{upstream.get('id')}' is configured as read_only.",
                    }
                ],
            }

        args = tool_args if isinstance(tool_args, dict) else {}
        try:
            project_ref, supabase_url = self.resolve_project(
                upstream,
                vault_env,
                account_meta=account_meta,
                fetch_project_url_fn=fetch_project_url_fn,
            )

            if tool_name == "storage_list_buckets":
                raw = self._storage_json_request(
                    upstream=upstream,
                    project_ref=project_ref,
                    supabase_url=supabase_url,
                    vault_headers=vault_headers,
                    vault_env=vault_env,
                    method="GET",
                    api_path="/bucket",
                )
                buckets = raw if isinstance(raw, list) else []
                payload: dict[str, Any] = {
                    "project_ref": project_ref,
                    "count": len(buckets),
                    "buckets": buckets,
                }

            elif tool_name == "storage_list_objects":
                bucket = _validate_bucket(args.get("bucket"))
                prefix = _validate_object_path(args.get("prefix", ""), allow_empty=True)
                limit = _parse_int(args.get("limit"), name="limit", default=100, minimum=1, maximum=1000)
                offset = _parse_int(args.get("offset"), name="offset", default=0, minimum=0, maximum=10_000_000)
                sort_by = str(args.get("sort_by") or "name").strip()
                if sort_by not in _SORT_COLUMNS:
                    raise ValueError(f"Invalid 'sort_by': must be one of {sorted(_SORT_COLUMNS)}.")
                sort_order = str(args.get("sort_order") or "asc").strip().lower()
                if sort_order not in _SORT_ORDERS:
                    raise ValueError("Invalid 'sort_order': must be 'asc' or 'desc'.")
                req_body: dict[str, Any] = {
                    "prefix": prefix,
                    "limit": limit,
                    "offset": offset,
                    "sortBy": {"column": sort_by, "order": sort_order},
                }
                search = str(args.get("search") or "").strip()
                if search:
                    req_body["search"] = search

                raw = self._storage_json_request(
                    upstream=upstream,
                    project_ref=project_ref,
                    supabase_url=supabase_url,
                    vault_headers=vault_headers,
                    vault_env=vault_env,
                    method="POST",
                    api_path=f"/object/list/{urllib.parse.quote(bucket, safe='')}",
                    body=req_body,
                )
                entries = raw if isinstance(raw, list) else []
                normalized: list[dict[str, Any]] = []
                for item in entries:
                    if not isinstance(item, dict):
                        continue
                    name = str(item.get("name") or "")
                    full_path = f"{prefix.rstrip('/')}/{name}" if prefix else name
                    meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else None
                    is_folder = item.get("id") is None and meta is None
                    normalized.append(
                        {
                            "name": name,
                            "path": full_path,
                            "id": item.get("id"),
                            "is_folder": is_folder,
                            "size": meta.get("size") if meta else None,
                            "mime_type": meta.get("mimetype") if meta else None,
                            "created_at": item.get("created_at"),
                            "updated_at": item.get("updated_at"),
                            "last_accessed_at": item.get("last_accessed_at"),
                        }
                    )
                payload = {
                    "project_ref": project_ref,
                    "bucket": bucket,
                    "prefix": prefix,
                    "limit": limit,
                    "offset": offset,
                    "count": len(normalized),
                    "objects": normalized,
                }

            elif tool_name == "storage_create_upload_session":
                bucket = _validate_bucket(args.get("bucket"))
                obj_path = _validate_object_path(args.get("path"))
                content_type = str(args.get("content_type") or "application/octet-stream").strip()
                if not content_type or any(ch in content_type for ch in ("\r", "\n")):
                    raise ValueError("Invalid 'content_type'.")
                upsert = bool(args.get("upsert", False))
                extra_headers = {"x-upsert": "true"} if upsert else None
                encoded_path = _encode_object_path(obj_path)
                raw = self._storage_json_request(
                    upstream=upstream,
                    project_ref=project_ref,
                    supabase_url=supabase_url,
                    vault_headers=vault_headers,
                    vault_env=vault_env,
                    method="POST",
                    api_path=f"/object/upload/sign/{urllib.parse.quote(bucket, safe='')}/{encoded_path}",
                    body={},
                    extra_headers=extra_headers,
                )
                if not isinstance(raw, dict):
                    raise RuntimeError("Unexpected response from Supabase signed upload endpoint.")
                raw_url = str(raw.get("url") or raw.get("signedUrl") or raw.get("signedURL") or "").strip()
                upload_url = _resolve_signed_storage_url(supabase_url, raw_url)
                token = str(raw.get("token") or "").strip()
                if not token:
                    qs = urllib.parse.parse_qs(urllib.parse.urlparse(upload_url).query)
                    token = (qs.get("token") or [""])[0]
                expires_in = _extract_jwt_ttl_seconds(token) or _DEFAULT_UPLOAD_EXPIRES_IN
                payload = {
                    "project_ref": project_ref,
                    "upload_url": upload_url,
                    "token": token,
                    "bucket": bucket,
                    "path": obj_path,
                    "content_type": content_type,
                    "upsert": upsert,
                    "expires_in": expires_in,
                    "next_step": (
                        f"Stream the local file directly with: "
                        f"curl -sS -X PUT -H 'Content-Type: {content_type}' "
                        f"--upload-file '/abs/path/to/file' '{upload_url}' "
                        "(no Authorization or apikey header required)."
                    ),
                }

            elif tool_name == "storage_upload_object":
                bucket = _validate_bucket(args.get("bucket"))
                obj_path = _validate_object_path(args.get("path"))
                has_text = args.get("content") is not None
                has_b64 = args.get("content_base64") is not None
                if has_text == has_b64:
                    raise ValueError("Provide exactly one of 'content' (UTF-8 string) or 'content_base64'.")
                if has_text:
                    if not isinstance(args["content"], str):
                        raise ValueError("'content' must be a string.")
                    data_bytes = args["content"].encode("utf-8")
                    default_ct = "text/plain; charset=utf-8"
                else:
                    if not isinstance(args["content_base64"], str):
                        raise ValueError("'content_base64' must be a base64-encoded string.")
                    try:
                        data_bytes = base64.b64decode(args["content_base64"], validate=True)
                    except Exception as exc:
                        raise ValueError(f"Invalid 'content_base64': {exc}") from None
                    default_ct = "application/octet-stream"
                if len(data_bytes) > _MAX_DIRECT_UPLOAD_BYTES:
                    raise ValueError(
                        f"Direct upload payload ({len(data_bytes)} bytes) exceeds {_MAX_DIRECT_UPLOAD_BYTES} bytes. "
                        "Use storage_create_upload_session to stream larger binary files via signed upload URL."
                    )
                content_type = str(args.get("content_type") or default_ct).strip()
                if not content_type or any(ch in content_type for ch in ("\r", "\n", "\x00")):
                    raise ValueError("Invalid 'content_type'.")
                upsert = bool(args.get("upsert", False))
                extra_headers: dict[str, str] = {}
                if upsert:
                    extra_headers["x-upsert"] = "true"
                raw_cc = args.get("cache_control")
                if raw_cc is not None and raw_cc != "":
                    if isinstance(raw_cc, bool) or (isinstance(raw_cc, int) and raw_cc < 0):
                        raise ValueError("Invalid 'cache_control': expected non-negative integer seconds or Cache-Control string.")
                    cc_str = str(raw_cc).strip()
                    if any(ch in cc_str for ch in ("\r", "\n", "\x00")):
                        raise ValueError("Invalid 'cache_control'.")
                    extra_headers["cache-control"] = f"max-age={cc_str}" if cc_str.isdigit() else cc_str
                encoded_path = _encode_object_path(obj_path)
                raw = self._storage_request(
                    upstream=upstream,
                    project_ref=project_ref,
                    supabase_url=supabase_url,
                    vault_headers=vault_headers,
                    vault_env=vault_env,
                    method="POST",
                    api_path=f"/object/{urllib.parse.quote(bucket, safe='')}/{encoded_path}",
                    data_bytes=data_bytes,
                    content_type=content_type,
                    extra_headers=extra_headers or None,
                )
                public_url = f"{supabase_url}/storage/v1/object/public/{urllib.parse.quote(bucket, safe='')}/{encoded_path}"
                payload = {
                    "project_ref": project_ref,
                    "bucket": bucket,
                    "path": obj_path,
                    "key": raw.get("Key") if isinstance(raw, dict) and raw.get("Key") else f"{bucket}/{obj_path}",
                    "id": raw.get("Id") or raw.get("id") if isinstance(raw, dict) else None,
                    "size_bytes": len(data_bytes),
                    "content_type": content_type,
                    "upsert": upsert,
                    "public_url": public_url,
                    "note": "public_url is directly accessible only if the bucket is public; use storage_create_signed_url for private buckets.",
                }

            elif tool_name == "storage_get_public_url":
                bucket = _validate_bucket(args.get("bucket"))
                obj_path = _validate_object_path(args.get("path"))
                encoded_path = _encode_object_path(obj_path)
                public_url = f"{supabase_url}/storage/v1/object/public/{urllib.parse.quote(bucket, safe='')}/{encoded_path}"
                download_opt = args.get("download")
                if download_opt is True:
                    public_url = f"{public_url}?download="
                elif isinstance(download_opt, str) and download_opt.strip():
                    fname = download_opt.strip()
                    if any(ch in fname for ch in ("\r", "\n", "\x00")):
                        raise ValueError("Invalid 'download' filename.")
                    public_url = f"{public_url}?download={urllib.parse.quote(fname, safe='')}"
                payload = {
                    "project_ref": project_ref,
                    "bucket": bucket,
                    "path": obj_path,
                    "public_url": public_url,
                    "note": "Works directly only for public Supabase Storage buckets; use storage_create_signed_url for private buckets.",
                }

            elif tool_name == "storage_create_signed_url":
                bucket = _validate_bucket(args.get("bucket"))
                obj_path = _validate_object_path(args.get("path"))
                expires_in = _parse_int(
                    args.get("expires_in"),
                    name="expires_in",
                    default=_ALLOWED_SIGNED_URL_DEFAULT_TTL,
                    minimum=_ALLOWED_SIGNED_URL_MIN_TTL,
                    maximum=_ALLOWED_SIGNED_URL_MAX_TTL,
                )
                encoded_path = _encode_object_path(obj_path)
                raw = self._storage_json_request(
                    upstream=upstream,
                    project_ref=project_ref,
                    supabase_url=supabase_url,
                    vault_headers=vault_headers,
                    vault_env=vault_env,
                    method="POST",
                    api_path=f"/object/sign/{urllib.parse.quote(bucket, safe='')}/{encoded_path}",
                    body={"expiresIn": expires_in},
                )
                if not isinstance(raw, dict):
                    raise RuntimeError("Unexpected response from Supabase signed download endpoint.")
                raw_url = str(raw.get("signedURL") or raw.get("signedUrl") or raw.get("url") or "").strip()
                signed_url = _resolve_signed_storage_url(supabase_url, raw_url)
                download_opt = args.get("download")
                if download_opt is True:
                    sep = "&" if "?" in signed_url else "?"
                    signed_url = f"{signed_url}{sep}download="
                elif isinstance(download_opt, str) and download_opt.strip():
                    fname = download_opt.strip()
                    if any(ch in fname for ch in ("\r", "\n", "\x00")):
                        raise ValueError("Invalid 'download' filename.")
                    sep = "&" if "?" in signed_url else "?"
                    signed_url = f"{signed_url}{sep}download={urllib.parse.quote(fname, safe='')}"
                payload = {
                    "project_ref": project_ref,
                    "signed_url": signed_url,
                    "bucket": bucket,
                    "path": obj_path,
                    "expires_in": expires_in,
                    "next_step": (
                        f"Download directly with: curl -sSL -o '/abs/path/to/output' '{signed_url}' "
                        "(no Authorization or apikey header required)."
                    ),
                }

            elif tool_name == "storage_delete_object":
                bucket = _validate_bucket(args.get("bucket"))
                raw_paths = args.get("paths")
                if isinstance(raw_paths, str):
                    raw_paths = [raw_paths]
                if not isinstance(raw_paths, list) or not raw_paths:
                    raise ValueError("'paths' must be a non-empty list of object paths to delete.")
                if len(raw_paths) > _MAX_DELETE_PATHS:
                    raise ValueError(f"Cannot delete more than {_MAX_DELETE_PATHS} paths in a single call.")
                cleaned_paths = [_validate_object_path(p) for p in raw_paths]
                raw = self._storage_json_request(
                    upstream=upstream,
                    project_ref=project_ref,
                    supabase_url=supabase_url,
                    vault_headers=vault_headers,
                    vault_env=vault_env,
                    method="DELETE",
                    api_path=f"/object/{urllib.parse.quote(bucket, safe='')}",
                    body={"prefixes": cleaned_paths},
                )
                deleted = raw if isinstance(raw, list) else ([raw] if raw else [])
                payload = {
                    "project_ref": project_ref,
                    "bucket": bucket,
                    "requested_paths": cleaned_paths,
                    "deleted_count": len(deleted),
                    "deleted": deleted,
                }
            else:
                return {"isError": True, "content": [{"type": "text", "text": f"Unhandled Supabase Storage tool: {tool_name}"}]}

            return {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=True)}]}
        except Exception as exc:
            return {"isError": True, "content": [{"type": "text", "text": f"Supabase Storage error: {exc}"}]}
