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

SQL_QUERY_TOOLS = frozenset({"execute_sql", "run_sql", "sql_query", "query_sql"})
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
    # Reject PostgreSQL dollar-quoting ($$...$$ or $tag$...$tag$) outright
    if "$" in sql and re.search(r"\$[A-Za-z0-9_]*\$", sql):
        return False

    # Single-pass tokenizer stripping comments and single-quoted string literals safely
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
        # Single-quoted string literal (handles '' escapes; reject backslash escapes in E'...')
        if ch == "'":
            if i > 0 and sql[i - 1] in ("e", "E"):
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
    if "integration" in grant:
        g_integ = str(grant.get("integration") or "")
        g_inst = str(grant.get("instance") or "*")
        return (g_integ == "*" or g_integ == addr.integration) and (g_inst == "*" or g_inst == addr.instance)

    g_up = str(grant.get("upstream") or "")
    if g_up == "*":
        return True
    if "/" in g_up:
        return g_up == addr.upstream_id
    return g_up == addr.integration


def _is_readonly_sql_call(tool_name: str, tool_args: dict[str, Any] | None = None) -> bool:
    """Return True if `tool_name` is a SQL query tool invoked with strictly read-only SQL."""
    if tool_name.lower() not in SQL_QUERY_TOOLS or not isinstance(tool_args, dict):
        return False
    sql = tool_args.get("query") if isinstance(tool_args.get("query"), str) else tool_args.get("sql")
    return isinstance(sql, str) and is_strictly_readonly_sql(sql)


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

    for grant in matching:
        # Optional explicit deny override
        deny_pats = list(grant.get("deny") or [])
        if deny_pats and _matches_any(addr.tool, deny_pats):
            return PolicyDecision(
                allowed_by_rbac=False,
                tier="denied",
                address=addr,
                plain_english_policy=str(grant.get("plain_english") or ""),
                reason=f"Tool '{addr.tool}' is explicitly denied on '{addr.upstream_id}'.",
            )

        # Binary account assignment by default: if `allow` is omitted, ALL downstream tools are permitted.
        allow_pats = list(grant.get("allow") or [])
        if allow_pats and not _matches_any(addr.tool, allow_pats):
            continue

        plain_policy = str(
            grant.get("plain_english")
            or (manifest or {}).get("plain_english_guidance")
            or (manifest or {}).get("policy")
            or f"Agent is assigned access to {addr.upstream_id}; allow actions clearly aligned with the user's conversation."
        )

        auto_pats = list(grant.get("auto_approve") or [])
        auto_reads = bool(grant.get("auto_approve_reads", True))
        is_readonly_sql = auto_reads and _is_readonly_sql_call(addr.tool, tool_args)

        # Tier 3: Optional explicit hard_confirm override (on grant or manifest) or MCP destructiveHint.
        # Note: strictly read-only SQL queries (SELECT/WITH/SHOW/DESCRIBE/non-analyzing EXPLAIN) on
        # SQL query tools (e.g. supabase/*:execute_sql) do not trigger automatic destructiveHint
        # hard-confirm when auto_approve_reads is enabled, while explicit grant/manifest hard_confirm
        # overrides and all SQL writes/DDL/mutations remain strictly guarded.
        hard_pats = list(grant.get("hard_confirm") or []) + list((manifest or {}).get("hard_confirm") or [])
        ann = tool_meta.get("annotations") if isinstance(tool_meta, dict) and isinstance(tool_meta.get("annotations"), dict) else {}
        is_destructive = bool(
            confirm_destructive
            and ann.get("destructiveHint") is True
            and ann.get("readOnlyHint") is not True
            and not is_readonly_sql
        )
        if (hard_pats and _matches_any(addr.tool, hard_pats)) or is_destructive:
            return PolicyDecision(
                allowed_by_rbac=True,
                tier="hard_confirm",
                address=addr,
                plain_english_policy=plain_policy,
                reason=(
                    f"Destructive tool '{addr.canonical_uri}' requires explicit out-of-band confirmation."
                    if is_destructive
                    else f"Tool '{addr.canonical_uri}' requires explicit human confirmation by policy."
                ),
            )

        # Tier 1: Read-only fast-pass (driven by downstream MCP annotations.readOnlyHint or strictly read-only SQL)
        if (auto_pats and _matches_any(addr.tool, auto_pats)) or (
            auto_reads and _is_read_only_tool(addr.tool, tool_meta, tool_args=tool_args)
        ):
            return PolicyDecision(
                allowed_by_rbac=True,
                tier="silent_allow",
                address=addr,
                plain_english_policy=plain_policy,
                reason=f"Read-only tool '{addr.canonical_uri}' fast-passed.",
            )

        # Tier 2: Alignment-judged (all state-changing / external side-effect tools)
        return PolicyDecision(
            allowed_by_rbac=True,
            tier="alignment_judged",
            address=addr,
            plain_english_policy=plain_policy,
            reason=f"Write/external tool '{addr.canonical_uri}' requires conversation alignment check.",
        )

    return PolicyDecision(
        allowed_by_rbac=False,
        tier="denied",
        address=addr,
        plain_english_policy="",
        reason=f"Tool '{addr.tool}' is outside the explicit allowlist override for '{addr.upstream_id}'.",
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
