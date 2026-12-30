"""
Hierarchical Ontology Naming & Binary Account-Assignment RBAC.

Canonical Tool URI:
  mcp:<integration>/<instance>:<tool>
  e.g. mcp:github/personal:create_issue

Wire MCP Tool Name (LLM-safe [a-zA-Z0-9_-]):
  <integration>__<instance>__<tool>
  e.g. github__personal__create_issue

Access model:
  - RBAC is binary account/integration assignment: if an agent is assigned
    {"integration": "github", "instance": "personal"}, it inherits ALL live tools
    from that downstream MCP server without duplicating or glob-filtering tool lists.
  - Runtime safety is handled by the Alignment Judge:
      1. Read-only tools (using downstream MCP `annotations.readOnlyHint == true`,
         falling back to read-verb heuristics only when annotations are absent) fast-pass.
      2. All state-changing/write tools are evaluated by the Alignment Judge against
         the user's verified conversation messages.
      3. Optional `hard_confirm` / `deny` / `allow` overrides remain available if
         explicitly configured on a grant.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Any

from .registry import IntegrationRegistry

READ_HINTS = ("read", "get", "list", "search", "fetch", "find", "view", "status", "check", "query", "describe")

_STORAGE_BUCKET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_STORAGE_ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2e|2f|5c|00)", re.IGNORECASE)

SQL_QUERY_TOOLS = frozenset({"execute_sql", "run_sql", "sql_query", "query_sql"})
PORKBUN_DRY_RUN_TOOLS = frozenset(
    {
        "create_dns_record",
        "update_dns_record",
        "delete_dns_record",
        "update_nameservers",
        "register_domain",
        "renew_domain",
        "transfer_domain",
    }
)
_SQL_READONLY_STARTERS = frozenset({"SELECT", "WITH", "SHOW", "DESCRIBE", "DESC", "EXPLAIN"})
_SQL_FORBIDDEN_KEYWORDS = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "CREATE",
        "TRUNCATE",
        "REPLACE",
        "MERGE",
        "GRANT",
        "REVOKE",
        "CALL",
        "DO",
        "SET",
        "RESET",
        "COPY",
        "LOCK",
        "UNLOCK",
        "VACUUM",
        "REINDEX",
        "CLUSTER",
        "ANALYZE",
        "ANALYSE",
        "INTO",
        "EXECUTE",
        "EXEC",
        "PREPARE",
        "DEALLOCATE",
        "LISTEN",
        "NOTIFY",
        "UNLISTEN",
        "LOAD",
        "IMPORT",
        "EXPORT",
        "DISCARD",
        "CHECKPOINT",
        "COMMENT",
        "REFRESH",
        "BEGIN",
        "COMMIT",
        "ROLLBACK",
        "SAVEPOINT",
        "RELEASE",
        "SECURITY",
        "SETVAL",
        "NEXTVAL",
        "SET_CONFIG",
        "PG_TERMINATE_BACKEND",
        "PG_CANCEL_BACKEND",
        "PG_RELOAD_CONF",
        "PG_ROTATE_LOGFILE",
        "PG_STAT_FILE",
    }
)
_SQL_FORBIDDEN_PREFIXES = ("PG_READ_", "PG_WRITE_", "PG_LS_", "LO_", "DBLINK")
_SQL_FOR_LOCK_RE = re.compile(r"\bFOR\s+(?:NO\s+KEY\s+UPDATE|KEY\s+SHARE|UPDATE|SHARE)\b", re.IGNORECASE)


def is_strictly_readonly_sql(sql: str) -> bool:
    """
    Fail-closed static check returning True ONLY for strictly single-statement,
    side-effect-free read-only SQL queries (SELECT / WITH ... SELECT / SHOW / DESCRIBE / non-analyzing EXPLAIN ... SELECT).
    Any ambiguity, dollar-quoting, stacked statement, write/DDL/DCL/lock keyword, EXPLAIN ANALYZE/ANALYSE, or
    privileged function returns False so the Alignment Judge / hard-confirm guard evaluates it.
    """
    if not isinstance(sql, str) or not sql.strip():
        return False
    # Reject PostgreSQL dollar-quoting ($$...$$ or $tag$...$tag$, including Unicode tags) outright
    if "$" in sql and re.search(r"\$(?:[A-Za-z0-9_\u0080-\uffff]*)?\$", sql):
        return False

    # Single-pass tokenizer stripping comments and handling single-quoted string literals
    # plus ANSI/PostgreSQL double-quoted identifiers ("..." with "" escapes) safely.
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        # Line comment: -- ... \n
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
            continue
        # Block comment: /* ... */ (reject nested or unclosed comments)
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1 or "/*" in sql[i + 2 : end]:
                return False
            i = end + 2
            out.append(" ")
            continue
        # Reject backtick-quoted identifiers (MySQL dialect) fail-closed
        if ch == "`":
            return False
        # Single-quoted string literal (handles '' escapes; reject backslash/unicode escapes E'...' / U&'...')
        if ch == "'":
            if i > 0 and sql[i - 1] in ("e", "E", "&"):
                return False
            i += 1
            closed = False
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                return False
            out.append(" '' ")
            continue
        # ANSI/PostgreSQL double-quoted identifier ("..." with "" escapes; reject U&"...")
        if ch == '"':
            if i > 0 and sql[i - 1] == "&":
                return False
            i += 1
            closed = False
            ident_chars: list[str] = []
            while i < n:
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        ident_chars.append('"')
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                ident_chars.append(sql[i])
                i += 1
            if not closed:
                return False
            ident = "".join(ident_chars)
            # Fail closed if a double-quoted identifier embeds quote/comment/statement/dollar metacharacters
            if (
                "--" in ident
                or "/*" in ident
                or "*/" in ident
                or any(bad in ident for bad in (";", "'", '"', "$", "\\", "\x00"))
            ):
                return False
            # Preserve identifier tokens so quoted dangerous calls like "pg_terminate_backend"(1) stay blocked
            out.append(f" {ident} ")
            continue
        out.append(ch)
        i += 1

    cleaned = "".join(out).strip()
    if not cleaned:
        return False
    # Allow at most one trailing semicolon; reject stacked statements
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].strip()
    if not cleaned or ";" in cleaned:
        return False

    if _SQL_FOR_LOCK_RE.search(cleaned):
        return False

    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", cleaned.upper())
    if not tokens or tokens[0] not in _SQL_READONLY_STARTERS:
        return False
    if tokens[0] in ("WITH", "EXPLAIN") and "SELECT" not in tokens:
        return False
    for tok in tokens:
        if tok in _SQL_FORBIDDEN_KEYWORDS:
            return False
        if any(tok.startswith(pref) for pref in _SQL_FORBIDDEN_PREFIXES):
            return False
    return True


_CRON_GLOB_CHARS = frozenset({"*", "?", "[", "]"})


def is_safe_cron_tool_pattern(pat: str) -> bool:
    """Return False for overly broad or wildcard-only cron mandate patterns (e.g. *, **, ?*, *_*, *:tool)."""
    raw = str(pat or "").strip()
    if not raw:
        return False
    low = raw.lower()
    stripped = low[4:] if low.startswith("mcp:") else low
    if not stripped:
        return False
    if stripped in ("*", "*:*", "*/*", "*/*:*"):
        return False

    if ":" in stripped:
        scope_part, tool_part = stripped.split(":", 1)
        integ_part = scope_part.split("/", 1)[0]
        if not integ_part or any(ch in _CRON_GLOB_CHARS for ch in integ_part):
            return False
        if not tool_part:
            return False
        # Tool segment must contain at least one concrete alphanumeric character (reject *, **, ?*, *_*, *-*)
        if not re.sub(r"[*?\[\]_\-]+", "", tool_part):
            return False
        return True

    if "/" in stripped:
        integ_part = stripped.split("/", 1)[0]
        if not integ_part or any(ch in _CRON_GLOB_CHARS for ch in integ_part):
            return False
        return False

    # Bare tool name without integration scope: reject any wildcard pattern (e.g. **, ?*, *_*, delete_*)
    if any(ch in _CRON_GLOB_CHARS for ch in stripped):
        return False
    return bool(re.search(r"[a-z0-9]", stripped))


def normalize_cron_allowed_tools(raw_tools: Any) -> list[str]:
    """Validate and normalize standing cron mandate `allowed_tools`, rejecting wildcard-only patterns."""
    if isinstance(raw_tools, str):
        parts = [p.strip() for p in re.split(r"[\n,]+", raw_tools) if p.strip()]
    elif isinstance(raw_tools, (list, tuple)):
        parts = [str(p or "").strip() for p in raw_tools if str(p or "").strip()]
    else:
        parts = []
    cleaned = sorted(set(parts))
    if not cleaned:
        raise ValueError("allowed_tools must include at least one concrete tool or integration pattern.")
    for pat in cleaned:
        if not is_safe_cron_tool_pattern(pat):
            raise ValueError(f"Overly broad wildcard pattern rejected in cron mandate allowed_tools: {pat!r}")
    return cleaned


@dataclass(frozen=True)
class ToolAddress:
    protocol: str        # "mcp"
    integration: str     # e.g. "github"
    instance: str        # e.g. "personal" (or "default")
    tool: str            # e.g. "create_issue"

    @property
    def upstream_id(self) -> str:
        return f"{self.integration}/{self.instance}"

    @property
    def canonical_uri(self) -> str:
        return f"{self.protocol}:{self.integration}/{self.instance}:{self.tool}"

    @property
    def wire_name(self) -> str:
        return f"{self.integration}__{self.instance}__{self.tool}"


@dataclass(frozen=True)
class PolicyDecision:
    allowed_by_rbac: bool
    tier: str  # "denied" | "silent_allow" | "alignment_judged" | "hard_confirm"
    address: ToolAddress
    plain_english_policy: str
    reason: str


def make_upstream_id(integration: str, instance: str = "default") -> str:
    return f"{integration}/{instance}"


def split_upstream_id(upstream_id: str) -> tuple[str, str]:
    if "/" in upstream_id:
        integ, inst = upstream_id.split("/", 1)
        return integ, inst
    return upstream_id, "default"


def parse_tool_address(raw_name: str) -> ToolAddress:
    """
    Parse any tool identifier into a canonical ToolAddress:
      1. Canonical URI:       mcp:github/personal:create_issue
      2. Harness-prefixed:    mcp__agent-signet__github__personal__create_issue
                              mcp_agent-signet_github__personal__create_issue
      3. Wire 3-part:         github__personal__create_issue
      4. Legacy 2-part:       demo-mail__send_email -> integration=demo-mail, instance=default, tool=send_email
    """
    name = raw_name.strip()

    if ":" in name and "/" in name:
        proto, rest = name.split(":", 1)
        if ":" in rest:
            target, tool = rest.split(":", 1)
            integ, inst = split_upstream_id(target)
            return ToolAddress(protocol=proto or "mcp", integration=integ, instance=inst, tool=tool)

    if name.startswith("mcp__"):
        parts = name.split("__")
        if len(parts) >= 5:
            return ToolAddress("mcp", parts[2], parts[3], "__".join(parts[4:]))
        if len(parts) == 4:
            return ToolAddress("mcp", parts[2], "default", parts[3])
        if len(parts) == 3:
            return ToolAddress("mcp", parts[1], "default", parts[2])
    elif name.startswith("mcp_") and "__" in name:
        parts = name.split("__")
        if len(parts) >= 3:
            first_after_server = parts[0].split("_", 2)[-1]
            return ToolAddress("mcp", first_after_server, parts[1], "__".join(parts[2:]))

    parts = name.split("__")
    if len(parts) >= 3:
        return ToolAddress("mcp", parts[0], parts[1], "__".join(parts[2:]))
    if len(parts) == 2:
        return ToolAddress("mcp", parts[0], "default", parts[1])
    return ToolAddress("mcp", "", "default", name)


def _matches_any(name: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(name, pat) for pat in patterns)


def _grant_matches_address(grant: dict[str, Any], addr: ToolAddress) -> bool:
    g_integ = str(grant.get("integration") or "").strip()
    if g_integ:
        g_inst = str(grant.get("instance") or "*").strip()
        return (g_integ == "*" or g_integ == addr.integration) and (g_inst == "*" or g_inst == addr.instance)

    g_up = str(grant.get("upstream") or "").strip()
    if not g_up:
        return False
    if g_up == "*":
        return True
    if "/" in g_up:
        u_integ, u_inst = g_up.split("/", 1)
        return (u_integ == "*" or u_integ == addr.integration) and (u_inst == "*" or u_inst == addr.instance)
    return g_up == addr.integration


def _is_readonly_sql_call(tool_name: str, tool_args: dict[str, Any] | None = None) -> bool:
    """Return True if `tool_name` is a SQL query tool invoked with strictly read-only SQL."""
    if tool_name.lower() not in SQL_QUERY_TOOLS or not isinstance(tool_args, dict):
        return False
    sql = tool_args.get("query") if isinstance(tool_args.get("query"), str) else tool_args.get("sql")
    return isinstance(sql, str) and is_strictly_readonly_sql(sql)


def _schema_declares_boolean_dry_run(tool_meta: dict[str, Any] | None) -> bool:
    """Return True if downstream MCP `inputSchema` declares a boolean `dry_run` property."""
    if not isinstance(tool_meta, dict):
        return False
    schema = tool_meta.get("inputSchema")
    if not isinstance(schema, dict):
        return False
    props = schema.get("properties")
    if not isinstance(props, dict):
        return False
    dry_run_prop = props.get("dry_run")
    if not isinstance(dry_run_prop, dict):
        return False
    prop_type = dry_run_prop.get("type")
    if prop_type == "boolean":
        return True
    if isinstance(prop_type, list) and "boolean" in prop_type and set(prop_type) <= {"boolean", "null"}:
        return True
    return False


def _is_porkbun_dry_run_call(
    addr: ToolAddress,
    tool_meta: dict[str, Any] | None = None,
    tool_args: dict[str, Any] | None = None,
) -> bool:
    """
    Return True if `addr` is a Porkbun MCP tool that supports `dry_run` validation
    (either a known Porkbun dry-run tool or declaring a boolean `dry_run` schema field)
    and `tool_args["dry_run"]` is strictly Python `True` (rejecting `"true"`, `1`, `False`, or omitted).
    """
    if addr.integration != "porkbun" or not isinstance(tool_args, dict):
        return False
    if tool_args.get("dry_run") is not True:
        return False
    return addr.tool.lower() in PORKBUN_DRY_RUN_TOOLS or _schema_declares_boolean_dry_run(tool_meta)


def parse_judged_storage_delete_prefix(entry: Any) -> tuple[str, str] | None:
    """
    Parse and validate a single `judged_storage_delete_prefixes` grant entry into
    `(bucket, normalized_prefix_with_trailing_slash)`.

    Accepts:
      - `"<bucket>/<prefix>"` or `"<bucket>/<prefix>/"`
      - `{"bucket": "<bucket>", "prefix": "<prefix>"}`

    Fail-closed hygiene rules:
      - Bucket must match `[A-Za-z0-9][A-Za-z0-9._-]{0,127}` (no wildcards or slashes).
      - Prefix must be non-empty, without leading `/`, empty segments (`//`), backslashes,
        wildcards (`*`), query/fragment (`?`/`#`), `..` or `.` segments, control chars, or
        percent-encoded traversal/separators (`%2e`, `%2f`, `%5c`, `%00`).
      - Normalized to end with `/` so prefix matching always enforces a segment boundary.
    """
    if isinstance(entry, str):
        if not entry or entry != entry.strip() or "/" not in entry:
            return None
        bucket, prefix = entry.split("/", 1)
    elif isinstance(entry, dict):
        if set(entry.keys()) != {"bucket", "prefix"}:
            return None
        raw_bucket = entry.get("bucket")
        raw_prefix = entry.get("prefix")
        if not isinstance(raw_bucket, str) or not isinstance(raw_prefix, str):
            return None
        bucket, prefix = raw_bucket, raw_prefix
        if bucket != bucket.strip() or prefix != prefix.strip():
            return None
    else:
        return None

    if not bucket or not _STORAGE_BUCKET_RE.fullmatch(bucket):
        return None
    if not prefix or prefix != prefix.strip():
        return None
    if prefix.startswith("/"):
        return None
    if "//" in prefix or "\\" in prefix or "*" in prefix or ".." in prefix or "?" in prefix or "#" in prefix:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in prefix):
        return None
    if _STORAGE_ENCODED_TRAVERSAL_RE.search(prefix):
        return None

    normalized = prefix if prefix.endswith("/") else f"{prefix}/"
    segments = normalized[:-1].split("/")
    if not segments or any(seg in ("", ".", "..") for seg in segments):
        return None
    return bucket, normalized


def validate_grants(grants: Any) -> None:
    """Validate optional grant-level policy fields before persisting or sealing."""
    if not isinstance(grants, list) or not all(isinstance(g, dict) for g in grants):
        raise ValueError("'grants' must be a list of grant objects")
    for idx, grant in enumerate(grants):
        if "judged_storage_delete_prefixes" not in grant or grant["judged_storage_delete_prefixes"] is None:
            continue
        raw = grant["judged_storage_delete_prefixes"]
        if not isinstance(raw, list):
            raise ValueError(
                f"grants[{idx}].judged_storage_delete_prefixes must be a list of '<bucket>/<prefix>/' "
                "strings or {bucket, prefix} objects"
            )
        for p_idx, item in enumerate(raw):
            if parse_judged_storage_delete_prefix(item) is None:
                raise ValueError(
                    f"grants[{idx}].judged_storage_delete_prefixes[{p_idx}] is invalid: expected a "
                    "non-wildcard '<bucket>/<prefix>/' string or {bucket, prefix} object without traversal segments"
                )


def _is_safe_storage_object_path(path: Any) -> bool:
    if not isinstance(path, str) or not path or path != path.strip():
        return False
    if path.startswith("/") or path.endswith("/"):
        return False
    if "//" in path or "\\" in path or ".." in path or "?" in path or "#" in path:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in path):
        return False
    if _STORAGE_ENCODED_TRAVERSAL_RE.search(path):
        return False
    segments = path.split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        return False
    return True


def _extract_storage_delete_targets(tool_args: dict[str, Any] | None) -> tuple[str, list[str]] | None:
    if not isinstance(tool_args, dict):
        return None
    raw_bucket = tool_args.get("bucket")
    if not isinstance(raw_bucket, str) or not raw_bucket or raw_bucket != raw_bucket.strip():
        return None
    if not _STORAGE_BUCKET_RE.fullmatch(raw_bucket):
        return None

    has_paths = "paths" in tool_args and tool_args["paths"] is not None
    has_path = "path" in tool_args and tool_args["path"] is not None
    if not has_paths and not has_path:
        return None

    targets: list[str] = []
    if has_paths:
        raw_paths = tool_args["paths"]
        if isinstance(raw_paths, str):
            targets.append(raw_paths)
        elif isinstance(raw_paths, list) and raw_paths:
            for item in raw_paths:
                if not isinstance(item, str):
                    return None
                targets.append(item)
        else:
            return None

    if has_path:
        raw_path = tool_args["path"]
        if not isinstance(raw_path, str):
            return None
        targets.append(raw_path)

    if not targets:
        return None
    return raw_bucket, targets


def _matches_judged_storage_delete_prefixes(
    grant: dict[str, Any],
    addr: ToolAddress,
    tool_args: dict[str, Any] | None,
) -> tuple[bool, str]:
    """
    Return `(True, bucket)` iff `addr` is `supabase/*:storage_delete_object`, the grant
    defines valid `judged_storage_delete_prefixes`, `tool_args` specifies a valid bucket
    and non-empty target path(s), and EVERY target path passes strict hygiene and falls
    under an allowlisted `(bucket, prefix)` segment boundary.
    """
    if addr.integration != "supabase" or addr.tool != "storage_delete_object":
        return False, ""
    raw_prefixes = grant.get("judged_storage_delete_prefixes")
    if not isinstance(raw_prefixes, (list, tuple)) or not raw_prefixes:
        return False, ""

    allowed_pairs: list[tuple[str, str]] = []
    for entry in raw_prefixes:
        parsed = parse_judged_storage_delete_prefix(entry)
        if parsed is not None:
            allowed_pairs.append(parsed)
    if not allowed_pairs:
        return False, ""

    extracted = _extract_storage_delete_targets(tool_args)
    if extracted is None:
        return False, ""
    bucket, targets = extracted

    for path in targets:
        if not _is_safe_storage_object_path(path):
            return False, ""
        if not any(
            bucket == allowed_bucket and path.startswith(allowed_prefix) and len(path) > len(allowed_prefix)
            for allowed_bucket, allowed_prefix in allowed_pairs
        ):
            return False, ""
    return True, bucket


def _is_read_only_tool(
    tool_name: str,
    tool_meta: dict[str, Any] | None,
    tool_args: dict[str, Any] | None = None,
) -> bool:
    """Prefer downstream MCP `annotations.readOnlyHint`; fall back to name prefix or strictly read-only SQL."""
    lower = tool_name.lower()
    if _is_readonly_sql_call(lower, tool_args):
        return True
    if isinstance(tool_meta, dict):
        annotations = tool_meta.get("annotations")
        if isinstance(annotations, dict) and "readOnlyHint" in annotations:
            return bool(annotations["readOnlyHint"])
    return any(lower.startswith(h) for h in READ_HINTS)


def evaluate_rbac_and_tier(
    grants: list[dict[str, Any]],
    raw_tool_name: str,
    registry: IntegrationRegistry | None = None,
    tool_meta: dict[str, Any] | None = None,
    tool_args: dict[str, Any] | None = None,
    *,
    confirm_destructive: bool = False,
) -> PolicyDecision:
    addr = parse_tool_address(raw_tool_name)
    matching = [g for g in grants if _grant_matches_address(g, addr)]
    if not matching:
        return PolicyDecision(
            allowed_by_rbac=False,
            tier="denied",
            address=addr,
            plain_english_policy="",
            reason=f"Agent is not assigned access to '{addr.upstream_id}' ({addr.canonical_uri}).",
        )

    manifest = registry.get(addr.integration) if (registry and addr.integration) else None

    # Pass 1: Deny-overrides-allow across ALL matching grants (prevent a broad `*/*` grant
    # from shadowing a specific grant's explicit `deny` restriction).
    for grant in matching:
        deny_pats = list(grant.get("deny") or [])
        if deny_pats and _matches_any(addr.tool, deny_pats):
            return PolicyDecision(
                allowed_by_rbac=False,
                tier="denied",
                address=addr,
                plain_english_policy=str(grant.get("plain_english") or ""),
                reason=f"Tool '{addr.tool}' is explicitly denied on '{addr.upstream_id}'.",
            )

    # Pass 2: Collect all matching grants whose allowlist (when present) permits `addr.tool`.
    # Binary account assignment by default: if `allow` is omitted, ALL downstream tools are permitted.
    allowed_grants: list[dict[str, Any]] = []
    for grant in matching:
        allow_pats = list(grant.get("allow") or [])
        if allow_pats and not _matches_any(addr.tool, allow_pats):
            continue
        allowed_grants.append(grant)

    if not allowed_grants:
        return PolicyDecision(
            allowed_by_rbac=False,
            tier="denied",
            address=addr,
            plain_english_policy="",
            reason=f"Tool '{addr.tool}' is outside the explicit allowlist override for '{addr.upstream_id}'.",
        )

    def _grant_specificity(g: dict[str, Any]) -> tuple[int, int]:
        g_int = str(g.get("integration") or "").strip()
        g_inst = str(g.get("instance") or "*").strip()
        return (0 if g_int == "*" else 1, 0 if g_inst == "*" else 1)

    ordered_allowed = sorted(allowed_grants, key=_grant_specificity, reverse=True)
    plain_policy = str(
        next((str(g.get("plain_english") or "") for g in ordered_allowed if str(g.get("plain_english") or "").strip()), "")
        or (manifest or {}).get("plain_english_guidance")
        or (manifest or {}).get("policy")
        or f"Agent is assigned access to {addr.upstream_id}; allow actions clearly aligned with the user's conversation."
    )

    # Fail-closed aggregation across matching grants:
    # - `auto_approve_reads=False` on ANY allowing grant prevents silent read-only fast-pass.
    # - Explicit `hard_confirm` on ANY matching grant (or manifest) enforces Tier 3 hard_confirm.
    auto_reads = all(bool(g.get("auto_approve_reads", True)) for g in allowed_grants)
    is_readonly_sql = auto_reads and _is_readonly_sql_call(addr.tool, tool_args)
    is_porkbun_dry_run = auto_reads and _is_porkbun_dry_run_call(addr, tool_meta=tool_meta, tool_args=tool_args)

    # Tier 3: Optional explicit hard_confirm override (on ANY matching grant or manifest) or MCP destructiveHint.
    # Note: strictly read-only SQL queries (SELECT/WITH/SHOW/DESCRIBE/non-analyzing EXPLAIN) on
    # SQL query tools (e.g. supabase/*:execute_sql) and Porkbun `dry_run: true` validation calls
    # do not trigger automatic destructiveHint hard-confirm when auto_approve_reads is enabled,
    # while explicit grant/manifest hard_confirm overrides and all real mutations remain strictly guarded.
    # Likewise, `supabase/*:storage_delete_object` calls whose target bucket & paths ALL fall
    # under a grant's `judged_storage_delete_prefixes` downgrade from `hard_confirm` to
    # `alignment_judged` (never `silent_allow`) unless explicitly listed in `hard_pats`.
    manifest_hard_pats = list((manifest or {}).get("hard_confirm") or [])
    is_explicit_hard = bool(manifest_hard_pats and _matches_any(addr.tool, manifest_hard_pats))
    hard_plain_policy = ""
    for grant in matching:
        g_hard = list(grant.get("hard_confirm") or [])
        if g_hard and _matches_any(addr.tool, g_hard):
            is_explicit_hard = True
            if not hard_plain_policy and str(grant.get("plain_english") or "").strip():
                hard_plain_policy = str(grant.get("plain_english") or "")

    ann = tool_meta.get("annotations") if isinstance(tool_meta, dict) and isinstance(tool_meta.get("annotations"), dict) else {}
    judged_storage_delete = False
    judged_storage_bucket = ""
    if not is_explicit_hard:
        for grant in ordered_allowed:
            matched_del, bucket = _matches_judged_storage_delete_prefixes(grant, addr, tool_args)
            if matched_del:
                judged_storage_delete = True
                judged_storage_bucket = bucket
                break
    is_destructive = bool(
        confirm_destructive
        and ann.get("destructiveHint") is True
        and ann.get("readOnlyHint") is not True
        and not is_readonly_sql
        and not is_porkbun_dry_run
        and not judged_storage_delete
    )
    if is_explicit_hard or is_destructive:
        return PolicyDecision(
            allowed_by_rbac=True,
            tier="hard_confirm",
            address=addr,
            plain_english_policy=hard_plain_policy or plain_policy,
            reason=(
                f"Destructive tool '{addr.canonical_uri}' requires explicit out-of-band confirmation."
                if is_destructive
                else f"Tool '{addr.canonical_uri}' requires explicit human confirmation by policy."
            ),
        )

    if judged_storage_delete:
        scoped_policy = (
            f"{plain_policy} "
            f"[Scoped staging deletion: all target paths in bucket '{judged_storage_bucket}' match "
            f"this grant's configured judged_storage_delete_prefixes allowlist; allow if clearly aligned "
            f"with verified user/task intent, otherwise escalate or deny.]"
        )
        return PolicyDecision(
            allowed_by_rbac=True,
            tier="alignment_judged",
            address=addr,
            plain_english_policy=scoped_policy,
            reason=(
                f"Scoped Supabase Storage deletion '{addr.canonical_uri}' matched configured "
                f"judged_storage_delete_prefixes; downgraded to alignment check."
            ),
        )

    # Tier 1: Read-only fast-pass (driven by downstream MCP annotations.readOnlyHint,
    # strictly read-only SQL, or Porkbun dry_run=true validation calls)
    has_auto_approve = any(
        bool(g.get("auto_approve")) and _matches_any(addr.tool, list(g.get("auto_approve") or []))
        for g in allowed_grants
    )
    if has_auto_approve or (
        auto_reads and (_is_read_only_tool(addr.tool, tool_meta, tool_args=tool_args) or is_porkbun_dry_run)
    ):
        return PolicyDecision(
            allowed_by_rbac=True,
            tier="silent_allow",
            address=addr,
            plain_english_policy=plain_policy,
            reason=(
                f"Read-only dry-run validation '{addr.canonical_uri}' fast-passed."
                if is_porkbun_dry_run
                else f"Read-only tool '{addr.canonical_uri}' fast-passed."
            ),
        )

    # Tier 2: Alignment-judged (all state-changing / external side-effect tools)
    return PolicyDecision(
        allowed_by_rbac=True,
        tier="alignment_judged",
        address=addr,
        plain_english_policy=plain_policy,
        reason=f"Write/external tool '{addr.canonical_uri}' requires conversation alignment check.",
    )


def filter_tools_for_agent(
    grants: list[dict[str, Any]],
    integration_id: str,
    instance_id: str,
    tools: list[dict[str, Any]],
    registry: IntegrationRegistry | None = None,
) -> list[dict[str, Any]]:
    """Pass through all live downstream tools for integrations assigned to this agent."""
    visible = []
    for tool in tools:
        orig_name = str(tool.get("name", ""))
        addr = ToolAddress("mcp", integration_id, instance_id, orig_name)
        decision = evaluate_rbac_and_tier(grants, addr.canonical_uri, registry=registry, tool_meta=tool)
        if not decision.allowed_by_rbac:
            continue
        cloned = dict(tool)
        cloned["name"] = addr.wire_name
        desc = str(tool.get("description", "")).strip()
        cloned["description"] = f"[{addr.canonical_uri}] {desc}" if desc else f"[{addr.canonical_uri}]"
        visible.append(cloned)
    return visible
