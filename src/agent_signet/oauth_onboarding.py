"""Shared OAuth2 PKCE onboarding catalog, client-credential resolution, and Vault completion."""

from __future__ import annotations

import os
import re
import time
from typing import Any, Callable


OAUTH_PROVIDER_PRESETS: dict[str, dict[str, Any]] = {
    "github": {
        "id": "github",
        "name": "GitHub",
        "description": "Repositories, pull requests, issues, and deploy webhooks via MCP.",
        "authorize_url": "https://github.com/login/oauth/authorize",
        "token_url": "https://github.com/login/oauth/access_token",
        "default_scopes": "repo read:user",
        "token_auth_style": "post",
        "use_pkce": True,
        "env_prefix": "GITHUB",
    },
    "google-workspace": {
        "id": "google-workspace",
        "name": "Google Workspace",
        "description": "Drive, Docs, Sheets, Calendar, and Tasks via Signet's Google Workspace MCP.",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent",
        "token_url": "https://oauth2.googleapis.com/token",
        "default_scopes": (
            "https://www.googleapis.com/auth/drive "
            "https://www.googleapis.com/auth/documents "
            "https://www.googleapis.com/auth/spreadsheets "
            "https://www.googleapis.com/auth/presentations "
            "https://www.googleapis.com/auth/calendar "
            "https://www.googleapis.com/auth/tasks "
            "https://www.googleapis.com/auth/userinfo.email"
        ),
        "token_auth_style": "post",
        "use_pkce": True,
        "env_prefix": "GOOGLE",
    },
    "google-gmail": {
        "id": "google-gmail",
        "name": "Gmail",
        "description": "Read, draft, and send email through Signet's guarded Gmail MCP.",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent",
        "token_url": "https://oauth2.googleapis.com/token",
        "default_scopes": (
            "https://www.googleapis.com/auth/gmail.modify "
            "https://www.googleapis.com/auth/gmail.send "
            "https://www.googleapis.com/auth/gmail.settings.basic"
        ),
        "token_auth_style": "post",
        "use_pkce": True,
        "env_prefix": "GOOGLE",
    },
    "google-drive": {
        "id": "google-drive",
        "name": "Google Drive",
        "description": "Search, read, and upload Drive files through Agent Signet MCP.",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent",
        "token_url": "https://oauth2.googleapis.com/token",
        "default_scopes": (
            "https://www.googleapis.com/auth/drive "
            "https://www.googleapis.com/auth/userinfo.email"
        ),
        "token_auth_style": "post",
        "use_pkce": True,
        "env_prefix": "GOOGLE",
    },
    "google-calendar": {
        "id": "google-calendar",
        "name": "Google Calendar",
        "description": "Inspect schedules and manage events through Agent Signet MCP.",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent",
        "token_url": "https://oauth2.googleapis.com/token",
        "default_scopes": (
            "https://www.googleapis.com/auth/calendar "
            "https://www.googleapis.com/auth/userinfo.email"
        ),
        "token_auth_style": "post",
        "use_pkce": True,
        "env_prefix": "GOOGLE",
    },
    "slack": {
        "id": "slack",
        "name": "Slack",
        "description": "Read channels and send guarded Slack messages via MCP.",
        "authorize_url": "https://slack.com/oauth/v2/authorize",
        "token_url": "https://slack.com/api/oauth.v2.access",
        "default_scopes": "channels:read chat:write users:read",
        "token_auth_style": "post",
        "use_pkce": True,
        "env_prefix": "SLACK",
    },
    "linear": {
        "id": "linear",
        "name": "Linear",
        "description": "Track issues, projects, and cycles via Agent Signet MCP.",
        "authorize_url": "https://linear.app/oauth/authorize",
        "token_url": "https://api.linear.app/oauth/token",
        "default_scopes": "read write",
        "token_auth_style": "post",
        "use_pkce": True,
        "env_prefix": "LINEAR",
    },
    "freeagent": {
        "id": "freeagent",
        "name": "FreeAgent",
        "description": "Invoices, bills, bank transactions, and accounting via MCP.",
        "authorize_url": "https://api.freeagent.com/v2/approve_app",
        "token_url": "https://api.freeagent.com/v2/token_endpoint",
        "default_scopes": "",
        "token_auth_style": "basic",
        "use_pkce": True,
        "env_prefix": "FREEAGENT",
    },
}

_SAFE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def normalize_id(raw: str, fallback: str = "default") -> str:
    val = re.sub(r"[^a-z0-9._-]+", "-", str(raw or "").strip().lower()).strip("-")
    if not val or not _SAFE_ID_RE.fullmatch(val):
        return fallback
    return val


def _env_keys_for_provider(integration_id: str) -> list[str]:
    preset = OAUTH_PROVIDER_PRESETS.get(integration_id) or {}
    norm = re.sub(r"[^A-Z0-9]+", "_", integration_id.upper()).strip("_")
    prefixes = [norm]
    env_p = str(preset.get("env_prefix") or "").strip().upper()
    if env_p and env_p not in prefixes:
        prefixes.append(env_p)
    return prefixes


def resolve_oauth_client_credentials(ctx: Any, integration_id: str) -> tuple[str, str, str]:
    """Resolve (client_id, client_secret, source) for an integration from encrypted settings, env, or existing Vault accounts."""
    integ = str(integration_id or "").strip().lower()
    if not integ:
        return "", "", ""

    # 1. Encrypted OAuth client credentials saved via /admin/api/oauth/clients
    saved = ctx.store.get_setting("oauth_clients") or {}
    if isinstance(saved, dict):
        keys_to_try = [integ]
        if integ.startswith("google-"):
            keys_to_try.append("google")
        for key in keys_to_try:
            entry = saved.get(key)
            if isinstance(entry, dict) and entry.get("client_id"):
                cid = str(entry.get("client_id") or "").strip()
                csec = ""
                enc_sec = str(entry.get("client_secret_enc") or "").strip()
                if enc_sec:
                    try:
                        csec = str(ctx.secret_box.decrypt_json(enc_sec).get("client_secret") or "")
                    except Exception:
                        csec = ""
                elif entry.get("client_secret"):
                    csec = str(entry.get("client_secret") or "")
                if cid:
                    return cid, csec, "saved_client"

    # 2. Environment variables: SIGNET_OAUTH_<INTEGRATION>_CLIENT_ID / _CLIENT_SECRET
    for prefix in _env_keys_for_provider(integ):
        cid = os.environ.get(f"SIGNET_OAUTH_{prefix}_CLIENT_ID", "").strip()
        if cid:
            csec = os.environ.get(f"SIGNET_OAUTH_{prefix}_CLIENT_SECRET", "").strip()
            return cid, csec, "env"

    # 3. Reuse existing OAuth app client_id / client_secret from an already-connected Vault account of same provider family
    family = "google" if integ.startswith("google-") else integ
    for acct in ctx.store.list_accounts():
        prov = str(acct.get("provider") or "").strip().lower()
        if prov == integ or (family == "google" and prov.startswith("google-")):
            try:
                full = ctx.store.get_account(str(acct["id"]), include_secrets=True) or {}
                sec = full.get("secrets") or {}
            except Exception:
                continue
            cid = str((sec or {}).get("client_id") or "").strip()
            if cid:
                csec = str((sec or {}).get("client_secret") or "").strip()
                return cid, csec, "vault_account"

    return "", "", ""


def save_oauth_client_credentials(
    ctx: Any,
    integration_id: str,
    client_id: str,
    client_secret: str = "",
) -> dict[str, Any]:
    """Persist reusable OAuth app client credentials with client_secret encrypted via SecretBox."""
    integ = normalize_id(integration_id, "")
    if not integ:
        raise ValueError("Invalid integration_id.")
    cid = str(client_id or "").strip()
    if not cid:
        raise ValueError("client_id is required.")
    saved = ctx.store.get_setting("oauth_clients")
    clients = dict(saved) if isinstance(saved, dict) else {}
    entry: dict[str, Any] = {
        "integration_id": integ,
        "client_id": cid,
        "has_client_secret": bool(client_secret.strip()),
        "updated_at": time.time(),
    }
    if client_secret.strip():
        entry["client_secret_enc"] = ctx.secret_box.encrypt_json({"client_secret": client_secret.strip()})
    clients[integ] = entry
    ctx.store.set_setting("oauth_clients", clients)
    return {
        "integration_id": integ,
        "client_id": cid,
        "has_client_secret": entry["has_client_secret"],
    }


def list_oauth_providers_status(ctx: Any) -> dict[str, Any]:
    """Build sanitized provider catalog + connected account/upstream status for mobile & web onboarding."""
    accounts = ctx.store.list_accounts()
    upstreams = ctx.store.list_upstreams()

    upstreams_by_acct: dict[str, list[dict[str, Any]]] = {}
    upstreams_by_integ: dict[str, list[dict[str, Any]]] = {}
    for up in upstreams:
        acct_id = str(up.get("account_id") or "")
        if acct_id:
            upstreams_by_acct.setdefault(acct_id, []).append(up)
        integ = str(up.get("integration_id") or "")
        if integ:
            upstreams_by_integ.setdefault(integ, []).append(up)

    providers: list[dict[str, Any]] = []
    for pid, preset in OAUTH_PROVIDER_PRESETS.items():
        cid, _, source = resolve_oauth_client_credentials(ctx, pid)
        connected: list[dict[str, Any]] = []
        for up in upstreams_by_integ.get(pid, []):
            connected.append(
                {
                    "upstream_id": str(up.get("id") or f"{pid}/{up.get('instance_id') or 'default'}"),
                    "integration_id": pid,
                    "instance_id": str(up.get("instance_id") or "default"),
                    "account_id": str(up.get("account_id") or ""),
                    "label": str(up.get("description") or up.get("id") or pid),
                    "transport": str(up.get("transport") or "http"),
                }
            )
        providers.append(
            {
                "id": pid,
                "name": preset["name"],
                "description": preset["description"],
                "default_scopes": preset["default_scopes"],
                "configured": bool(cid),
                "credential_source": source,
                "connected_instances": connected,
            }
        )

    sanitized_accounts = []
    for acct in accounts:
        aid = str(acct.get("id") or "")
        ups = upstreams_by_acct.get(aid, [])
        sanitized_accounts.append(
            {
                "account_id": aid,
                "provider": str(acct.get("provider") or ""),
                "label": str(acct.get("label") or aid),
                "auth_type": str(acct.get("auth_type") or ""),
                "upstreams": [str(u.get("id") or "") for u in ups],
            }
        )

    return {
        "ok": True,
        "providers": providers,
        "accounts": sanitized_accounts,
    }


def _grant_agents_access(ctx: Any, integration_id: str, instance_id: str, grant_agent_id: str) -> list[str]:
    """Ensure requested agent(s) have RBAC grant for integration_id/instance_id without clobbering existing grants."""
    target = str(grant_agent_id or "").strip()
    if not target:
        return []
    agents = ctx.store.list_agents()
    selected = agents if target == "*" else [a for a in agents if str(a.get("id") or "") == target]
    granted: list[str] = []
    for agent_row in selected:
        aid = str(agent_row.get("id") or "")
        if not aid:
            continue
        grants = list(agent_row.get("grants") or [])
        already = False
        for g in grants:
            if not isinstance(g, dict):
                continue
            g_int = str(g.get("integration") or "")
            g_inst = str(g.get("instance") or "*")
            if g_int in ("*", integration_id) and g_inst in ("*", instance_id):
                already = True
                break
        if not already:
            grants.append({"integration": integration_id, "instance": instance_id})
            ctx.store.update_agent_grants(aid, grants)
        granted.append(aid)
    return granted


def complete_oauth_flow(
    ctx: Any,
    *,
    state: str,
    code: str,
    exchange_fn: Callable[[dict[str, Any], str], dict[str, Any]],
    grant_agent_id: str = "",
    onboarded_via: str = "oauth_pkce",
) -> dict[str, Any]:
    """Complete a server-side OAuth2 PKCE flow: exchange code, encrypt into Vault, register MCP upstream, and grant RBAC."""
    st = str(state or "").strip()
    cd = str(code or "").strip()
    if not st or not cd:
        raise ValueError("Missing OAuth state or authorization code.")
    flow = ctx.oauth_flows.pop(st)
    if not flow:
        raise LookupError("Expired or unknown OAuth state. Please restart the connection.")

    tok = exchange_fn(flow, cd)
    if tok.get("error"):
        desc = tok.get("error_description") or tok.get("error")
        raise RuntimeError(f"OAuth provider rejected token exchange: {desc}")
    access_token = str(tok.get("access_token") or "").strip()
    if not access_token:
        raise ValueError(f"Token response missing access_token: {list(tok.keys())}")

    expires_in = float(tok.get("expires_in") or 3600)
    resolved_scopes = str(tok.get("scope") or flow.get("scopes") or "")
    secrets_dict: dict[str, Any] = {
        "access_token": access_token,
        "refresh_token": str(tok.get("refresh_token") or ""),
        "expires_at": time.time() + max(60.0, expires_in - 60.0),
        "client_id": str(flow.get("client_id") or ""),
        "client_secret": str(flow.get("client_secret") or ""),
        "token_url": str(flow.get("token_url") or ""),
        "token_auth_style": str(flow.get("token_auth_style") or "post"),
        "scope": resolved_scopes,
    }

    acct_id = str(flow["account_id"])
    integ = str(flow["integration_id"])
    inst = str(flow.get("instance_id") or "default")
    label = str(flow.get("label") or f"{integ}/{inst}")

    ctx.store.upsert_account(
        account_id=acct_id,
        provider=integ,
        label=label,
        auth_type="oauth2",
        secrets_dict=secrets_dict,
        metadata={"onboarded_via": onboarded_via},
    )

    upstream_id = ""
    if flow.get("register_upstream", True):
        manifest = ctx.registry.get(integ)
        default_t = (manifest or {}).get("default_transport") or {}
        transport = str(flow.get("transport") or default_t.get("type") or "http")
        ucfg = dict(flow.get("upstream_config") or {})
        if not ucfg:
            if transport == "stdio" and default_t.get("command"):
                ucfg = {
                    "command": default_t["command"],
                    "args": list(default_t.get("args") or []),
                }
            elif default_t.get("url"):
                ucfg = {"url": default_t["url"]}
        up = ctx.store.upsert_upstream(
            integration_id=integ,
            instance_id=inst,
            transport=transport,
            config=ucfg,
            account_id=acct_id,
            description=str(flow.get("label") or (manifest or {}).get("description") or ""),
        )
        upstream_id = str(up.get("id") or f"{integ}/{inst}")
        ctx.upstreams.invalidate_tool_cache(upstream_id)

    effective_grant = str(grant_agent_id or flow.get("grant_agent_id") or "").strip()
    granted_agents = _grant_agents_access(ctx, integ, inst, effective_grant) if effective_grant else []

    ctx.store.record_audit(
        "admin",
        "oauth_onboarded",
        upstream_id or f"{integ}/{inst}",
        "allow",
        f"Connected '{acct_id}' via {onboarded_via}",
        "admin",
        0,
    )

    return {
        "ok": True,
        "account_id": acct_id,
        "integration_id": integ,
        "instance_id": inst,
        "upstream_id": upstream_id or f"{integ}/{inst}",
        "label": label,
        "scopes": resolved_scopes,
        "granted_agents": granted_agents,
    }
