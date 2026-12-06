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
from dataclasses import dataclass
from typing import Any

from .registry import IntegrationRegistry

READ_HINTS = ("read", "get", "list", "search", "fetch", "find", "view", "status", "check", "query", "describe")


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


def _is_read_only_tool(tool_name: str, tool_meta: dict[str, Any] | None) -> bool:
    """Prefer downstream MCP `annotations.readOnlyHint`; fall back to name prefix only if omitted."""
    if isinstance(tool_meta, dict):
        annotations = tool_meta.get("annotations")
        if isinstance(annotations, dict) and "readOnlyHint" in annotations:
            return bool(annotations["readOnlyHint"])
    lower = tool_name.lower()
    return any(lower.startswith(h) for h in READ_HINTS)


def evaluate_rbac_and_tier(
    grants: list[dict[str, Any]],
    raw_tool_name: str,
    registry: IntegrationRegistry | None = None,
    tool_meta: dict[str, Any] | None = None,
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
            or f"Agent is assigned access to {addr.upstream_id}; allow actions clearly aligned with the user's conversation."
        )

        # Tier 3: Optional explicit hard_confirm override (on grant or manifest)
        hard_pats = list(grant.get("hard_confirm") or []) + list((manifest or {}).get("hard_confirm") or [])
        if hard_pats and _matches_any(addr.tool, hard_pats):
            return PolicyDecision(
                allowed_by_rbac=True,
                tier="hard_confirm",
                address=addr,
                plain_english_policy=plain_policy,
                reason=f"Tool '{addr.canonical_uri}' requires explicit human confirmation by policy.",
            )

        # Tier 1: Read-only fast-pass (driven by downstream MCP annotations.readOnlyHint)
        auto_pats = list(grant.get("auto_approve") or [])
        auto_reads = bool(grant.get("auto_approve_reads", True))
        if (auto_pats and _matches_any(addr.tool, auto_pats)) or (auto_reads and _is_read_only_tool(addr.tool, tool_meta)):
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
