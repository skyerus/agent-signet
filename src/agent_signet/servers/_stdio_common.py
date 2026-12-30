"""Shared stdlib-only security, validation, cache, and JSON-RPC helpers for built-in stdio MCP servers.

Zero third-party dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

# Sensitive path fragments (checked lowercase with POSIX forward slashes on both raw and realpath).
_SENSITIVE_DIR_FRAGMENTS: tuple[str, ...] = (
    "/.ssh/",
    "/.aws/",
    "/.gnupg/",
    "/.kube/",
    "/.docker/",
    "/.agent-signet/",
    "/.codex/",
    "/.gemini/",
    "/.claude/",
    "/.hermes/",
    "/.t3/",
    "/library/keychains/",
    "/etc/",
    "/var/lib/agent-signet/",
    "/var/run/agent-signet/",
    "/var/db/agent-signet/",
    "/etc/credstore",
    "/proc/",
    "/sys/",
)

_SENSITIVE_BASENAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "authorized_keys",
        "known_hosts",
        "passwd",
        "shadow",
        "sudoers",
        "master.key",
        "host.key",
        "admin.token",
        "signet.token",
        "signet.db",
        "vault.db",
    }
)

_SENSITIVE_SUFFIXES: tuple[str, ...] = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".token",
    ".kdbx",
)

_SENSITIVE_NAME_SUBSTRINGS: tuple[str, ...] = (
    "credentials",
    "service_account",
    "service-account",
)

_BEARER_RE = re.compile(r"(\bBearer\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_AUTH_HDR_RE = re.compile(
    r'("?\bAuthorization"?\s*[:=]\s*"?(?:Bearer|OAuth|Basic)\s+)[^\s,;\"\'\}]+',
    re.IGNORECASE,
)
_API_KEY_HDR_RE = re.compile(
    r"(\b(?:x-goog-api-key|xi-api-key|x-api-key)\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;\"'\}]+)",
    re.IGNORECASE,
)
_JSON_SECRET_RE = re.compile(
    r'("(?:access_token|refresh_token|client_secret|api_key|private_key|id_token|x-goog-api-key|xi-api-key|x-api-key)"\s*:\s*")((?:\\.|[^"\\])*)(")',
    re.IGNORECASE,
)
_QUERY_KEY_RE = re.compile(
    r"([?&](?:key|access_token|refresh_token|client_secret|api_key|token)=)[^&\s\"'<>]+",
    re.IGNORECASE,
)
_FORM_SECRET_RE = re.compile(
    r"((?:^|[?&;\s])(?:access_token|refresh_token|client_secret|api_key)=)[^&\s\"'<>]+",
    re.IGNORECASE,
)
_PEM_BLOCK_RE = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z0-9 ]*PRIVATE KEY-----)"
)
_PEM_TRUNCATED_RE = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)(?!\[REDACTED\])[^\"]*"
)


def scrub_secrets(text: Any, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub API keys, Bearer/OAuth tokens, secret JSON/query fields, and PEM private keys."""
    out = str(text)
    if not out:
        return out

    # Explicit runtime secrets first (longest first to avoid partial substring remnants)
    explicit: list[str] = []
    for sec in extra_secrets:
        if not sec:
            continue
        s = str(sec).strip()
        if len(s) >= 4:
            explicit.append(s)
            # Also redact JSON-escaped form if secret contains newlines (e.g. PEM private_key)
            if "\n" in s:
                explicit.append(s.replace("\n", "\\n"))
    for s in sorted(set(explicit), key=len, reverse=True):
        if s in out:
            out = out.replace(s, "[REDACTED]")

    out = _JSON_SECRET_RE.sub(r"\1[REDACTED]\3", out)
    out = _PEM_BLOCK_RE.sub(r"\1[REDACTED]\2", out)
    out = _PEM_TRUNCATED_RE.sub(r"\1[REDACTED]", out)
    out = _AUTH_HDR_RE.sub(r"\1[REDACTED]", out)
    out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _API_KEY_HDR_RE.sub(r"\1[REDACTED]", out)
    out = _QUERY_KEY_RE.sub(r"\1[REDACTED]", out)
    out = _FORM_SECRET_RE.sub(r"\1[REDACTED]", out)
    return out


def _has_control_chars(s: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in s)


def validate_header_value(value: Any, label: str = "header") -> str:
    """Reject CR, LF, NUL, and other ASCII control characters in HTTP/multipart header values."""
    if value is None:
        raise ValueError(f"Invalid {label}: value is required.")
    s = str(value)
    if "\r" in s or "\n" in s or "\x00" in s or _has_control_chars(s):
        raise ValueError(f"Invalid {label}: control characters / line breaks are not allowed.")
    cleaned = s.strip()
    if not cleaned:
        raise ValueError(f"Invalid {label}: value must not be empty.")
    return cleaned


def validate_id(
    value: Any,
    label: str = "id",
    *,
    allow_slash: bool = False,
    allow_dash: bool = False,
    max_length: int = 256,
) -> str:
    """Validate a resource identifier against path traversal, dot-segments, and injection chars."""
    if value is None:
        raise ValueError(f"Invalid {label}: must be a non-empty string.")
    raw = str(value)
    if not raw or _has_control_chars(raw) or any(ch.isspace() for ch in raw):
        raise ValueError(f"Invalid {label}: empty, whitespace, or control characters are not allowed.")
    if len(raw) > max_length:
        raise ValueError(f"Invalid {label}: exceeds maximum length ({max_length}).")
    if allow_dash and raw == "-":
        return raw
    if "\\" in raw or "?" in raw or "#" in raw:
        raise ValueError(f"Invalid {label}: backslashes and query/fragment characters are not allowed.")

    lowered = raw.lower()
    if "%2e" in lowered or "%2f" in lowered or "%5c" in lowered or "%00" in lowered or "%0a" in lowered or "%0d" in lowered:
        raise ValueError(f"Invalid {label}: percent-encoded path/control sequences are not allowed.")

    unquoted = urllib.parse.unquote(raw)
    unquoted_low = unquoted.lower()
    if (
        _has_control_chars(unquoted)
        or "\\" in unquoted
        or ".." in unquoted
        or "%2e" in unquoted_low
        or "%2f" in unquoted_low
        or "%5c" in unquoted_low
    ):
        raise ValueError(f"Invalid {label}: path traversal or control sequence detected.")

    if allow_slash:
        if raw.startswith("/") or raw.endswith("/") or "//" in raw:
            raise ValueError(f"Invalid {label}: empty path segments are not allowed.")
        segments = raw.split("/")
        for seg in segments:
            if not seg or seg in (".", "..") or ".." in seg:
                raise ValueError(f"Invalid {label}: dot-segment path traversal is not allowed.")
            uq_seg = urllib.parse.unquote(seg)
            if uq_seg in (".", "..") or ".." in uq_seg:
                raise ValueError(f"Invalid {label}: encoded dot-segment traversal is not allowed.")
    else:
        if "/" in raw or raw in (".", "..") or ".." in raw:
            raise ValueError(f"Invalid {label}: slashes and dot-segments are not allowed.")
        if unquoted in (".", "..") or "/" in unquoted:
            raise ValueError(f"Invalid {label}: encoded path separator or dot-segment is not allowed.")

    return raw


def _is_loopback_or_link_local(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return True
    if h in ("localhost", "localhost.localdomain") or h.endswith(".localhost") or h.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_private
    except ValueError:
        return False


def _host_matches_allowlist(host: str, allow_hosts: Iterable[str]) -> bool:
    h = host.lower().rstrip(".")
    for entry in allow_hosts:
        rule = str(entry or "").strip().lower().rstrip(".")
        if not rule:
            continue
        if rule.startswith("."):
            bare = rule[1:]
            if h == bare or h.endswith(rule):
                return True
        elif h == rule:
            return True
    return False


def validate_https_url(
    url: Any,
    label: str = "url",
    *,
    allow_hosts: Iterable[str] | None = None,
    reject_loopback: bool = True,
) -> str:
    """Validate an HTTPS URL, rejecting userinfo, control chars, loopback/metadata, and disallowed hosts."""
    if url is None:
        raise ValueError(f"Invalid {label}: URL is required.")
    raw = str(url).strip()
    if not raw or _has_control_chars(raw) or any(ch.isspace() for ch in raw):
        raise ValueError(f"Invalid {label}: URL must not be empty or contain whitespace/control characters.")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Invalid {label}: only https:// URLs are permitted.")
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise ValueError(f"Invalid {label}: userinfo credentials in URL authority are not permitted.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError(f"Invalid {label}: URL is missing a hostname.")
    if reject_loopback and _is_loopback_or_link_local(host):
        raise ValueError(f"Invalid {label}: loopback/private host '{host}' is not permitted.")
    if allow_hosts is not None:
        allowed_list = [str(h).strip() for h in allow_hosts if str(h).strip()]
        if not _host_matches_allowlist(host, allowed_list):
            raise ValueError(
                f"Refusing {label} host '{host}'; allowed host(s): {', '.join(allowed_list)}."
            )
    return raw


def _is_sensitive_path(path_str: str) -> bool:
    norm = path_str.replace("\\", "/").lower()
    if not norm.startswith("/"):
        norm = "/" + norm
    check_dir = norm if norm.endswith("/") else norm + "/"
    for frag in _SENSITIVE_DIR_FRAGMENTS:
        if frag in check_dir:
            return True
    base = os.path.basename(norm.rstrip("/"))
    if not base:
        return False
    if base in _SENSITIVE_BASENAMES or base.startswith(".env."):
        return True
    if any(base.endswith(suf) for suf in _SENSITIVE_SUFFIXES):
        return True
    if any(sub in base for sub in _SENSITIVE_NAME_SUBSTRINGS):
        return True
    return False


def resolve_safe_upload_path(
    path_str: Any,
    *,
    allowed_roots: Iterable[str | Path] | None = None,
    allowed_exts: Iterable[str] | None = None,
    env_roots_var: str = "SIGNET_ALLOWED_UPLOAD_ROOTS",
    must_exist: bool = True,
) -> Path:
    """Resolve and validate a local file path for hub-side upload against secret exfiltration & root escapes."""
    if path_str is None:
        raise ValueError("Upload path is required.")
    raw = str(path_str).strip()
    if not raw or _has_control_chars(raw):
        raise ValueError("Invalid upload path: empty or contains control characters.")

    expanded = os.path.expanduser(raw)
    abs_norm = os.path.normpath(os.path.abspath(expanded))
    real_str = os.path.realpath(expanded)
    real_path = Path(real_str)

    if _is_sensitive_path(abs_norm) or _is_sensitive_path(real_str):
        raise PermissionError(f"Refusing to upload sensitive host path: {raw!r}")

    roots: list[Path] = []
    if allowed_roots is not None:
        for r in allowed_roots:
            rs = str(r).strip()
            if rs:
                roots.append(Path(os.path.realpath(os.path.expanduser(rs))))
    else:
        env_raw = (os.environ.get(env_roots_var) or "").strip()
        if env_raw:
            for part in env_raw.split(os.pathsep):
                ps = part.strip()
                if ps:
                    roots.append(Path(os.path.realpath(os.path.expanduser(ps))))

    if roots:
        if not any(real_path == root or root in real_path.parents for root in roots):
            raise PermissionError(
                f"Upload path '{real_path}' is outside allowed upload roots ({env_roots_var})."
            )

    if allowed_exts is not None:
        exts = {
            (e.lower() if e.startswith(".") else f".{e.lower()}")
            for e in allowed_exts
            if str(e).strip()
        }
        if exts and real_path.suffix.lower() not in exts:
            raise ValueError(
                f"Upload path '{real_path.name}' must have one of allowed extensions: {', '.join(sorted(exts))}."
            )

    if must_exist and not real_path.is_file():
        raise FileNotFoundError(f"Upload file not found: {real_path}")

    return real_path


def _default_cache_base() -> Path:
    xdg = (os.environ.get("XDG_CACHE_HOME") or "").strip()
    if xdg:
        return Path(xdg).expanduser() / "agent-signet"
    home = Path.home()
    if sys.platform == "darwin":
        return home / "Library" / "Caches" / "agent-signet"
    return home / ".cache" / "agent-signet"


def ensure_secure_dir(target: Path) -> Path:
    """Ensure `target` is a real (non-symlink) directory owned by the current user with 0o700 permissions."""
    if os.path.lexists(target) and target.is_symlink():
        raise PermissionError(f"Refusing symlink cache directory: {target}")
    target.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        st = target.lstat()
        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError(f"Cache path is not a directory: {target}")
        if st.st_uid != os.getuid():
            raise PermissionError(f"Cache directory is not owned by current user: {target}")
        os.chmod(target, 0o700)
        st_after = target.lstat()
        if (st_after.st_mode & 0o077) != 0:
            raise PermissionError(f"Failed to enforce 0o700 mode on cache directory: {target}")
    return target


def secure_cache_dir(app_name: str, *, create: bool = True) -> Path:
    """Return (and optionally create) a 0o700 per-user cache directory (never shared /tmp/<name>)."""
    safe_name = validate_id(app_name, "cache_app_name")
    primary = _default_cache_base() / safe_name
    uid_suffix = str(os.getuid()) if hasattr(os, "getuid") else "user"
    fallback = Path(tempfile.gettempdir()) / f"{safe_name}-{uid_suffix}"
    if not create:
        return primary
    try:
        return ensure_secure_dir(primary)
    except OSError:
        return ensure_secure_dir(fallback)


def prune_cache_dir(
    cache_dir: Path,
    *,
    max_files: int = 64,
    max_bytes: int = 512 * 1024 * 1024,
    keep_names: Iterable[str] = (),
) -> int:
    """Evict oldest cached files in `cache_dir` until file count and total bytes stay within bounds."""
    if not cache_dir.is_dir():
        return 0
    keep = set(keep_names)
    entries: list[tuple[float, int, Path]] = []
    total_bytes = 0
    try:
        for child in cache_dir.iterdir():
            if child.is_symlink() or not child.is_file():
                continue
            try:
                st = child.stat()
            except OSError:
                continue
            total_bytes += st.st_size
            entries.append((st.st_mtime, st.st_size, child))
    except OSError:
        return 0

    if len(entries) <= max_files and total_bytes <= max_bytes:
        return 0

    # Oldest first
    entries.sort(key=lambda item: item[0])
    removed = 0
    remaining_files = len(entries)
    for _, size, path in entries:
        if remaining_files <= max_files and total_bytes <= max_bytes:
            break
        if path.name in keep:
            continue
        try:
            path.unlink()
            removed += 1
            remaining_files -= 1
            total_bytes -= size
        except OSError:
            continue
    return removed


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block all HTTP redirects so API-key / auth headers can never leak across redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect blocked ({code}) to prevent credential leakage",
            headers,
            fp,
        )


def serve_mcp_stdio(
    *,
    server_name: str,
    server_version: str,
    tools: list[dict[str, Any]],
    call_handler: Callable[[str, dict[str, Any]], dict[str, Any]],
    stdin: Any = None,
    stdout: Any = None,
) -> int:
    """Shared JSON-RPC 2.0 stdio loop with `ping`, malformed-JSON handling, and notification ignoring."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    for line in in_stream:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            out_stream.write(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "Parse error"},
                    },
                    ensure_ascii=True,
                )
                + "\n"
            )
            out_stream.flush()
            continue
        if not isinstance(req, dict):
            continue
        rid = req.get("id")
        method = str(req.get("method") or "")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        if "id" not in req or rid is None or method.startswith("notifications/"):
            continue
        if method == "initialize":
            resp: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "protocolVersion": str(params.get("protocolVersion") or "2025-06-18"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": server_name, "version": server_version},
                },
            }
        elif method == "ping":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}}
        elif method == "tools/call":
            raw_args = params.get("arguments")
            call_args = raw_args if isinstance(raw_args, dict) else {}
            resp = {
                "jsonrpc": "2.0",
                "id": rid,
                "result": call_handler(str(params.get("name") or ""), call_args),
            }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": rid,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        out_stream.write(json.dumps(resp, ensure_ascii=True) + "\n")
        out_stream.flush()
    return 0
