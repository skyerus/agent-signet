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
    "google-play": {
        "id": "google-play",
        "name": "Google Play Developer API",
        "description": "Upload AABs, manage release tracks, testers, listings, subscriptions, offers, and pricing via Signet's Google Play MCP.",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent",
        "token_url": "https://oauth2.googleapis.com/token",
        "default_scopes": (
            "https://www.googleapis.com/auth/androidpublisher "
            "https://www.googleapis.com/auth/userinfo.email"
        ),
        "token_auth_style": "post",
        "use_pkce": True,
        "env_prefix": "GOOGLE",
    },
    "google-colab": {
        "id": "google-colab",
        "name": "Google Colab",
        "description": "Provision CPU/GPU/TPU Colab runtimes and execute Python code via official Colab MCP.",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent",
        "token_url": "https://oauth2.googleapis.com/token",
        "default_scopes": (
            "https://www.googleapis.com/auth/colaboratory "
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
    "instagram": {
        "id": "instagram",
        "name": "Instagram Graph API",
        "description": "Publish Reels/posts, read Reel & account Insights, manage comments/replies, and handle DMs via Signet's Instagram MCP.",
        "authorize_url": "https://www.instagram.com/oauth/authorize?enable_fb_login=0&force_authentication=1",
        "token_url": "https://api.instagram.com/oauth/access_token",
        "default_scopes": (
            "instagram_business_basic,"
            "instagram_business_content_publish,"
            "instagram_business_manage_insights,"
            "instagram_business_manage_comments,"
            "instagram_business_manage_messages"
        ),
        "token_auth_style": "post",
        "use_pkce": False,
        "env_prefix": "INSTAGRAM",
    },
    "youtube": {
        "id": "youtube",
        "name": "YouTube Data & Analytics API",
        "description": "Upload and schedule Shorts/videos, inspect channel & video retention analytics, and manage comments via Signet's YouTube MCP.",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent",
        "token_url": "https://oauth2.googleapis.com/token",
        "default_scopes": (
            "https://www.googleapis.com/auth/youtube.upload "
            "https://www.googleapis.com/auth/youtube.force-ssl "
            "https://www.googleapis.com/auth/yt-analytics.readonly "
            "https://www.googleapis.com/auth/userinfo.email"
        ),
        "token_auth_style": "post",
        "use_pkce": True,
        "env_prefix": "GOOGLE",
    },
}

_SAFE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def _parse_scopes(raw: Any) -> list[str]:
    """Normalize a space/comma-delimited scope string or list into unique scope strings."""
    if not raw:
        return []
    tokens: list[str] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                tokens.extend(re.split(r"[\s,]+", item.strip()))
    elif isinstance(raw, str):
        tokens.extend(re.split(r"[\s,]+", raw.strip()))
    seen: set[str] = set()
    out: list[str] = []
    for tok in tokens:
        clean = tok.strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def _get_account_full_cached(
    ctx: Any,
    account_id: str,
    account_full_cache: dict[str, dict[str, Any] | None] | None = None,
) -> dict[str, Any] | None:
    aid = str(account_id or "").strip()
    if not aid:
        return None
    if account_full_cache is not None and aid in account_full_cache:
        return account_full_cache[aid]
    try:
        full = ctx.store.get_account(aid, include_secrets=True)
    except Exception:
        full = None
    if account_full_cache is not None:
        account_full_cache[aid] = full if isinstance(full, dict) else None
    return full if isinstance(full, dict) else None


def _extract_account_scopes(
    ctx: Any,
    account_id: str,
    cache: dict[str, list[str]] | None = None,
    *,
    account_full_cache: dict[str, dict[str, Any] | None] | None = None,
) -> list[str]:
    """Return non-sensitive granted OAuth scopes stored on a Vault account (never tokens/secrets)."""
    aid = str(account_id or "").strip()
    if not aid:
        return []
    if cache is not None and aid in cache:
        return cache[aid]
    scopes: list[str] = []
    full = _get_account_full_cached(ctx, aid, account_full_cache)
    if isinstance(full, dict):
        secrets = full.get("secrets") if isinstance(full.get("secrets"), dict) else {}
        meta = full.get("metadata") if isinstance(full.get("metadata"), dict) else {}
        scopes = _parse_scopes(secrets.get("scope") or secrets.get("scopes"))
        if not scopes:
            scopes = _parse_scopes(meta.get("scope") or meta.get("scopes"))
    if cache is not None:
        cache[aid] = scopes
    return scopes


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


def _mask_client_id(client_id: str) -> str:
    cid = str(client_id or "").strip()
    if len(cid) <= 18:
        return cid
    return f"{cid[:10]}…{cid[-12:]}"


def _infer_instance_hint(account_id: str, provider: str, upstreams: list[dict[str, Any]]) -> list[str]:
    hints: list[str] = []
    for up in upstreams:
        if str(up.get("account_id") or "") == account_id:
            inst = normalize_id(str(up.get("instance_id") or ""), "")
            if inst and inst not in hints:
                hints.append(inst)
    aid = str(account_id or "").strip().lower()
    prov = str(provider or "").strip().lower()
    if prov and aid.startswith(f"{prov}-"):
        suffix = normalize_id(aid[len(prov) + 1 :], "")
        if suffix and suffix not in hints:
            hints.append(suffix)
    elif prov == "google" and aid.startswith("gmail-"):
        suffix = normalize_id(aid[len("gmail-") :], "")
        if suffix and suffix not in hints:
            hints.append(suffix)
    return hints


def _oauth_provider_family(integration_id: str) -> str:
    integ = str(integration_id or "").strip().lower()
    if not integ:
        return ""
    preset = OAUTH_PROVIDER_PRESETS.get(integ) or {}
    if integ == "google" or integ.startswith("google-") or str(preset.get("env_prefix") or "").strip().upper() == "GOOGLE":
        return "google"
    return integ


def _collect_oauth_client_candidates(
    ctx: Any,
    integration_id: str,
    *,
    saved_clients: dict[str, Any] | None = None,
    upstreams: list[dict[str, Any]] | None = None,
    accounts: list[dict[str, Any]] | None = None,
    account_full_cache: dict[str, dict[str, Any] | None] | None = None,
    saved_secret_cache: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Collect deduplicated reusable OAuth app candidates for an integration or provider family."""
    integ = str(integration_id or "").strip().lower()
    if not integ:
        return []

    family = _oauth_provider_family(integ)
    candidates: list[dict[str, Any]] = []
    by_client_id: dict[str, dict[str, Any]] = {}

    def _add_candidate(
        *,
        key: str,
        label: str,
        source: str,
        client_id: str,
        client_secret: str,
        hints: list[str],
    ) -> None:
        cid = str(client_id or "").strip()
        if not cid:
            return
        existing = by_client_id.get(cid)
        if existing is not None:
            for h in hints:
                if h and h not in existing["instance_hints"]:
                    existing["instance_hints"].append(h)
            if not existing["instance_hint"] and existing["instance_hints"]:
                existing["instance_hint"] = existing["instance_hints"][0]
            if not existing["client_secret"] and client_secret:
                existing["client_secret"] = client_secret
            return
        clean_hints = [h for h in hints if h]
        item = {
            "id": key,
            "label": label,
            "source": source,
            "client_id": cid,
            "client_secret": str(client_secret or ""),
            "client_id_preview": _mask_client_id(cid),
            "instance_hint": clean_hints[0] if clean_hints else "",
            "instance_hints": clean_hints,
        }
        by_client_id[cid] = item
        candidates.append(item)

    # 1. Encrypted OAuth client credentials saved via /admin/api/oauth/clients
    saved = saved_clients if saved_clients is not None else (ctx.store.get_setting("oauth_clients") or {})
    if isinstance(saved, dict):
        keys_to_try = [integ]
        if family == "google":
            if "google" not in keys_to_try:
                keys_to_try.append("google")
            for k in sorted(saved.keys()):
                if _oauth_provider_family(str(k)) == "google" and k not in keys_to_try:
                    keys_to_try.append(str(k))
        for key in keys_to_try:
            entry = saved.get(key)
            if isinstance(entry, dict) and entry.get("client_id"):
                cid = str(entry.get("client_id") or "").strip()
                csec = ""
                enc_sec = str(entry.get("client_secret_enc") or "").strip()
                if enc_sec:
                    if saved_secret_cache is not None and key in saved_secret_cache:
                        csec = saved_secret_cache[key]
                    else:
                        try:
                            csec = str(ctx.secret_box.decrypt_json(enc_sec).get("client_secret") or "")
                        except Exception:
                            csec = ""
                        if saved_secret_cache is not None:
                            saved_secret_cache[key] = csec
                elif entry.get("client_secret"):
                    csec = str(entry.get("client_secret") or "")
                preset_name = (OAUTH_PROVIDER_PRESETS.get(key) or {}).get("name") or key
                _add_candidate(
                    key=f"saved:{key}",
                    label=f"Saved {preset_name} app",
                    source="saved_client",
                    client_id=cid,
                    client_secret=csec,
                    hints=[],
                )

    # 2. Environment variables: SIGNET_OAUTH_<INTEGRATION>_CLIENT_ID / _CLIENT_SECRET
    for prefix in _env_keys_for_provider(integ):
        cid = os.environ.get(f"SIGNET_OAUTH_{prefix}_CLIENT_ID", "").strip()
        if cid:
            csec = os.environ.get(f"SIGNET_OAUTH_{prefix}_CLIENT_SECRET", "").strip()
            _add_candidate(
                key=f"env:{prefix.lower()}",
                label=f"Env {prefix} OAuth app",
                source="env",
                client_id=cid,
                client_secret=csec,
                hints=[],
            )

    # 3. Reuse existing OAuth app client_id / client_secret from already-connected Vault accounts
    all_upstreams = upstreams if upstreams is not None else ctx.store.list_upstreams()
    all_accounts = accounts if accounts is not None else ctx.store.list_accounts()
    direct_acct_ids = {
        str(up.get("account_id") or "")
        for up in all_upstreams
        if str(up.get("integration_id") or "").strip().lower() == integ and str(up.get("account_id") or "")
    }
    matching_accounts: list[dict[str, Any]] = []
    for acct in all_accounts:
        prov = str(acct.get("provider") or "").strip().lower()
        if prov == integ or (family == "google" and _oauth_provider_family(prov) == "google"):
            matching_accounts.append(acct)
    # Prefer accounts already linked to an upstream of this integration so their labels/hints win deduplication.
    matching_accounts.sort(key=lambda a: 0 if str(a.get("id") or "") in direct_acct_ids else 1)

    for acct in matching_accounts:
        prov = str(acct.get("provider") or "").strip().lower()
        aid = str(acct.get("id") or "")
        full = _get_account_full_cached(ctx, aid, account_full_cache)
        if not full:
            continue
        sec = full.get("secrets") or {}
        cid = str((sec or {}).get("client_id") or "").strip()
        if cid:
            csec = str((sec or {}).get("client_secret") or "").strip()
            hints = _infer_instance_hint(aid, prov, all_upstreams)
            raw_label = str(acct.get("label") or aid).strip()
            if hints and hints[0].lower() not in raw_label.lower():
                label = f"{raw_label} ({hints[0]})"
            else:
                label = raw_label
            _add_candidate(
                key=f"vault:{aid}",
                label=label,
                source="vault_account",
                client_id=cid,
                client_secret=csec,
                hints=hints,
            )

    return candidates


def _resolve_account_oauth_client_meta(
    ctx: Any,
    account_id: str,
    candidates: list[dict[str, Any]],
    *,
    account_full_cache: dict[str, dict[str, Any] | None] | None = None,
) -> tuple[str, str]:
    """Return non-sensitive (oauth_client_key, client_id_preview) for an existing Vault account."""
    aid = str(account_id or "").strip()
    if not aid:
        return "", ""
    full = _get_account_full_cached(ctx, aid, account_full_cache)
    if not full:
        return "", ""
    sec = full.get("secrets") or {}
    cid = str((sec or {}).get("client_id") or "").strip()
    if not cid:
        return "", ""
    preview = _mask_client_id(cid)
    for c in candidates:
        if c.get("id") == f"vault:{aid}" or c.get("client_id") == cid:
            return str(c.get("id") or ""), preview
    return f"vault:{aid}", preview


def _format_oauth_client_choices(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "id": c["id"],
            "label": c["label"],
            "source": c["source"],
            "client_id_preview": c["client_id_preview"],
            "instance_hint": c["instance_hint"],
        }
        for c in candidates
    ]


def list_oauth_client_choices(
    ctx: Any,
    integration_id: str,
    *,
    candidates: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Return sanitized reusable OAuth app choices (never exposing raw client_secret)."""
    resolved = candidates if candidates is not None else _collect_oauth_client_candidates(ctx, integration_id)
    return _format_oauth_client_choices(resolved)


def resolve_oauth_client_credentials(
    ctx: Any,
    integration_id: str,
    *,
    instance_id: str = "",
    oauth_client_key: str = "",
    existing_account_id: str = "",
    candidates: list[dict[str, Any]] | None = None,
) -> tuple[str, str, str]:
    """Resolve (client_id, client_secret, source) for an integration from encrypted settings, env, or existing Vault accounts."""
    resolved = candidates if candidates is not None else _collect_oauth_client_candidates(ctx, integration_id)

    wanted_key = str(oauth_client_key or "").strip()
    if wanted_key:
        for c in resolved:
            if c["id"] == wanted_key or c["id"] in (f"vault:{wanted_key}", f"saved:{wanted_key}"):
                return c["client_id"], c["client_secret"], c["source"]
        raise ValueError(f"Unknown oauth_client_key '{wanted_key}' for integration '{integration_id}'.")

    # When reconnecting an existing Vault account, prefer its exact stored OAuth app credentials first.
    existing_aid = str(existing_account_id or "").strip()
    if existing_aid:
        try:
            full = ctx.store.get_account(existing_aid, include_secrets=True) or {}
            sec = full.get("secrets") or {}
        except Exception:
            sec = {}
        ecid = str((sec or {}).get("client_id") or "").strip()
        if ecid:
            ecsec = str((sec or {}).get("client_secret") or "").strip()
            for c in resolved:
                if c["client_id"] == ecid:
                    return c["client_id"], ecsec or c["client_secret"], c["source"]
            return ecid, ecsec, "vault_account"

    if not resolved:
        return "", "", ""

    norm_inst = normalize_id(instance_id, "") if str(instance_id or "").strip() else ""
    if norm_inst:
        for c in resolved:
            if norm_inst in c["instance_hints"] or c["id"].endswith(f"-{norm_inst}") or c["id"].endswith(f":{norm_inst}"):
                return c["client_id"], c["client_secret"], c["source"]

    first = resolved[0]
    return first["client_id"], first["client_secret"], first["source"]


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


def list_oauth_providers_status(
    ctx: Any,
    *,
    accounts: list[dict[str, Any]] | None = None,
    upstreams: list[dict[str, Any]] | None = None,
    saved_clients: dict[str, Any] | None = None,
    candidates_by_integ: dict[str, list[dict[str, Any]]] | None = None,
    account_full_cache: dict[str, dict[str, Any] | None] | None = None,
    saved_secret_cache: dict[str, str] | None = None,
    scope_cache: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """Build sanitized provider catalog + connected account/upstream status for mobile & web onboarding."""
    all_accounts = accounts if accounts is not None else ctx.store.list_accounts()
    all_upstreams = upstreams if upstreams is not None else ctx.store.list_upstreams()
    all_saved = saved_clients if saved_clients is not None else (ctx.store.get_setting("oauth_clients") or {})
    acct_cache = account_full_cache if account_full_cache is not None else {}
    sec_cache = saved_secret_cache if saved_secret_cache is not None else {}
    sc_cache = scope_cache if scope_cache is not None else {}
    cand_map = candidates_by_integ if candidates_by_integ is not None else {}

    upstreams_by_acct: dict[str, list[dict[str, Any]]] = {}
    upstreams_by_integ: dict[str, list[dict[str, Any]]] = {}
    for up in all_upstreams:
        acct_id = str(up.get("account_id") or "")
        if acct_id:
            upstreams_by_acct.setdefault(acct_id, []).append(up)
        integ = str(up.get("integration_id") or "")
        if integ:
            upstreams_by_integ.setdefault(integ, []).append(up)

    providers: list[dict[str, Any]] = []
    for pid, preset in OAUTH_PROVIDER_PRESETS.items():
        if pid not in cand_map:
            cand_map[pid] = _collect_oauth_client_candidates(
                ctx,
                pid,
                saved_clients=all_saved,
                upstreams=all_upstreams,
                accounts=all_accounts,
                account_full_cache=acct_cache,
                saved_secret_cache=sec_cache,
            )
        candidates = cand_map[pid]
        cid, _, source = resolve_oauth_client_credentials(ctx, pid, candidates=candidates)
        available_clients = _format_oauth_client_choices(candidates)
        connected: list[dict[str, Any]] = []
        for up in upstreams_by_integ.get(pid, []):
            aid = str(up.get("account_id") or "")
            client_key, client_preview = _resolve_account_oauth_client_meta(
                ctx, aid, candidates, account_full_cache=acct_cache
            )
            connected.append(
                {
                    "upstream_id": str(up.get("id") or f"{pid}/{up.get('instance_id') or 'default'}"),
                    "integration_id": pid,
                    "instance_id": str(up.get("instance_id") or "default"),
                    "account_id": aid,
                    "label": str(up.get("description") or up.get("id") or pid),
                    "transport": str(up.get("transport") or "http"),
                    "scopes": _extract_account_scopes(ctx, aid, sc_cache, account_full_cache=acct_cache),
                    "oauth_client_key": client_key,
                    "client_id_preview": client_preview,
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
                "available_clients": available_clients,
                "connected_instances": connected,
            }
        )

    sanitized_accounts = []
    for acct in all_accounts:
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


def _grant_agents_access(
    ctx: Any, integration_id: str, instance_id: str, grant_agent_id: str
) -> tuple[list[str], list[str]]:
    """Ensure requested agent(s) have RBAC grant for integration_id/instance_id without clobbering existing grants.

    Never silently mutates grants on sealed agents or when Owner Policy Lock is active; returns
    `(granted_agents, pending_seal_agents)` so callers surface an explicit seal-required notice
    instead of corrupting `policy_sig_hex` into `policy_tamper_detected`.
    """
    target = str(grant_agent_id or "").strip()
    if not target:
        return [], []
    owner_lock_active = bool(ctx.store.list_owner_touchid_keys(active_only=True))
    agents = ctx.store.list_agents()
    selected = agents if target == "*" else [a for a in agents if str(a.get("id") or "") == target]
    granted: list[str] = []
    pending_seal: list[str] = []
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
        if already:
            granted.append(aid)
            continue
        is_sealed = bool(str(agent_row.get("policy_sig_hex") or "").strip())
        if owner_lock_active or is_sealed:
            pending_seal.append(aid)
            continue
        grants.append({"integration": integration_id, "instance": instance_id})
        ctx.store.update_agent_grants(aid, grants)
        granted.append(aid)
    return granted, pending_seal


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

    acct_id = str(flow["account_id"])
    integ = str(flow["integration_id"])
    inst = str(flow.get("instance_id") or "default")
    label = str(flow.get("label") or f"{integ}/{inst}")

    existing_acct = ctx.store.get_account(acct_id, include_secrets=True) or {}
    existing_sec = existing_acct.get("secrets") if isinstance(existing_acct.get("secrets"), dict) else {}
    existing_meta = existing_acct.get("metadata") if isinstance(existing_acct.get("metadata"), dict) else {}

    refresh_token = str(tok.get("refresh_token") or "").strip()
    if not refresh_token:
        refresh_token = str(existing_sec.get("refresh_token") or "").strip()

    secrets_dict: dict[str, Any] = dict(existing_sec)
    secrets_dict.pop("scopes", None)
    secrets_dict.update(
        {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "expires_at": time.time() + max(60.0, expires_in - 60.0),
            "client_id": str(flow.get("client_id") or ""),
            "client_secret": str(flow.get("client_secret") or ""),
            "token_url": str(flow.get("token_url") or ""),
            "token_auth_style": str(flow.get("token_auth_style") or "post"),
            "scope": resolved_scopes,
        }
    )
    if tok.get("user_id") is not None and str(tok.get("user_id")).strip():
        secrets_dict["ig_user_id"] = str(tok["user_id"]).strip()
    if tok.get("token_refresh_style"):
        secrets_dict["token_refresh_style"] = str(tok["token_refresh_style"]).strip()
    if tok.get("issued_at") is not None:
        secrets_dict["issued_at"] = float(tok["issued_at"])
    elif integ == "instagram":
        secrets_dict["issued_at"] = time.time()

    merged_meta = dict(existing_meta)
    merged_meta["onboarded_via"] = onboarded_via

    ctx.store.upsert_account(
        account_id=acct_id,
        provider=integ,
        label=label,
        auth_type="oauth2",
        secrets_dict=secrets_dict,
        metadata=merged_meta,
    )

    upstream_id = ""
    if flow.get("register_upstream", True):
        manifest = ctx.registry.get(integ)
        default_t = (manifest or {}).get("default_transport") or {}
        existing_up = ctx.store.get_upstream(f"{integ}/{inst}")
        explicit_transport = str(flow.get("transport") or "").strip()
        if explicit_transport:
            transport = explicit_transport
        elif existing_up and existing_up.get("transport"):
            transport = str(existing_up.get("transport"))
        else:
            transport = str(default_t.get("type") or "http")

        ucfg = dict(flow.get("upstream_config") or {})
        if not ucfg:
            if (
                existing_up
                and str(existing_up.get("transport") or "") == transport
                and isinstance(existing_up.get("config"), dict)
                and existing_up.get("config")
            ):
                ucfg = dict(existing_up["config"])
            elif transport == "stdio" and default_t.get("command"):
                ucfg = {
                    "command": default_t["command"],
                    "args": list(default_t.get("args") or []),
                }
                if isinstance(default_t.get("env"), dict) and default_t["env"]:
                    ucfg["env"] = dict(default_t["env"])
            elif default_t.get("url"):
                ucfg = {"url": default_t["url"]}
                if default_t.get("timeout") is not None:
                    ucfg["timeout"] = default_t["timeout"]
                if isinstance(default_t.get("headers"), dict) and default_t["headers"]:
                    ucfg["headers"] = dict(default_t["headers"])

        up_desc = str(
            flow.get("upstream_description")
            or (existing_up.get("description") if existing_up else "")
            or flow.get("label")
            or (manifest or {}).get("description")
            or ""
        )
        up = ctx.store.upsert_upstream(
            integration_id=integ,
            instance_id=inst,
            transport=transport,
            config=ucfg,
            account_id=acct_id,
            description=up_desc,
        )
        upstream_id = str(up.get("id") or f"{integ}/{inst}")
        ctx.upstreams.invalidate_tool_cache(upstream_id)

    effective_grant = str(grant_agent_id or flow.get("grant_agent_id") or "").strip()
    if effective_grant:
        granted_agents, pending_seal_agents = _grant_agents_access(ctx, integ, inst, effective_grant)
    else:
        granted_agents, pending_seal_agents = [], []

    ctx.store.record_audit(
        "admin",
        "oauth_onboarded",
        upstream_id or f"{integ}/{inst}",
        "allow",
        f"Connected '{acct_id}' via {onboarded_via}",
        "admin",
        0,
    )

    out: dict[str, Any] = {
        "ok": True,
        "account_id": acct_id,
        "integration_id": integ,
        "instance_id": inst,
        "upstream_id": upstream_id or f"{integ}/{inst}",
        "label": label,
        "scopes": resolved_scopes,
        "granted_agents": granted_agents,
        "pending_seal_agents": pending_seal_agents,
        "seal_required": bool(pending_seal_agents),
    }
    if pending_seal_agents:
        out["seal_notice"] = (
            "Owner Policy Lock is active; approve and seal grants via "
            "/admin/api/agents/bulk-grants or /admin/api/agents/<id>/grants."
        )
    return out


_TOKEN_FRIENDLY_OAUTH_IDS = {"github", "linear", "slack", "google-play", "instagram"}
_HIDDEN_CATALOG_IDS = {"demo-mail", "peer"}


def _infer_catalog_entry(
    ctx: Any,
    integ_id: str,
    manifest: dict[str, Any] | None,
    preset: dict[str, Any] | None,
    connected_ups: list[dict[str, Any]],
    accounts_by_id: dict[str, dict[str, Any]],
    scope_cache: dict[str, list[str]] | None = None,
    *,
    candidates: list[dict[str, Any]] | None = None,
    account_full_cache: dict[str, dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    auth = (manifest or {}).get("auth") if isinstance((manifest or {}).get("auth"), dict) else {}
    default_t = (manifest or {}).get("default_transport") if isinstance((manifest or {}).get("default_transport"), dict) else {}
    auth_type_raw = str(auth.get("type") or "").strip().lower()
    supports_oauth = preset is not None or auth_type_raw == "oauth2"
    if supports_oauth:
        resolved_candidates = candidates if candidates is not None else _collect_oauth_client_candidates(ctx, integ_id)
        cid, _, cred_source = resolve_oauth_client_credentials(ctx, integ_id, candidates=resolved_candidates)
        available_clients = _format_oauth_client_choices(resolved_candidates)
    else:
        resolved_candidates = []
        cid, cred_source, available_clients = "", "", []

    if not supports_oauth:
        supports_token = auth_type_raw != "none"
    else:
        supports_token = integ_id in _TOKEN_FRIENDLY_OAUTH_IDS

    if auth_type_raw in ("api_key", "bearer", "oauth2", "none"):
        effective_auth_type = auth_type_raw
    elif supports_oauth:
        effective_auth_type = "oauth2"
    else:
        effective_auth_type = "api_key"

    if integ_id == "github":
        token_label = "Personal Access Token"
    elif integ_id == "google-play":
        token_label = "Service Account JSON"
    elif integ_id == "instagram":
        token_label = "Instagram Access Token"
    elif effective_auth_type == "api_key":
        token_label = "API Key"
    elif effective_auth_type == "bearer":
        token_label = "Access Token"
    else:
        token_label = "API Token"

    connected_list: list[dict[str, Any]] = []
    for up in connected_ups:
        aid = str(up.get("account_id") or "")
        acct = accounts_by_id.get(aid) or {}
        cfg = up.get("config") if isinstance(up.get("config"), dict) else {}
        client_key, client_preview = (
            _resolve_account_oauth_client_meta(ctx, aid, resolved_candidates, account_full_cache=account_full_cache)
            if supports_oauth
            else ("", "")
        )
        connected_list.append(
            {
                "upstream_id": str(up.get("id") or f"{integ_id}/{up.get('instance_id') or 'default'}"),
                "integration_id": integ_id,
                "instance_id": str(up.get("instance_id") or "default"),
                "account_id": aid,
                "label": str(acct.get("label") or up.get("description") or up.get("id") or integ_id),
                "transport": str(up.get("transport") or "http"),
                "url": str(cfg.get("url") or ""),
                "auth_type": str(acct.get("auth_type") or effective_auth_type),
                "scopes": _extract_account_scopes(ctx, aid, scope_cache, account_full_cache=account_full_cache),
                "oauth_client_key": client_key,
                "client_id_preview": client_preview,
            }
        )

    name = str(
        (preset or {}).get("name")
        or (manifest or {}).get("display_name")
        or (manifest or {}).get("name")
        or integ_id.replace("-", " ").title()
    )
    desc = str((preset or {}).get("description") or (manifest or {}).get("description") or "")
    category = str((manifest or {}).get("category") or ("productivity" if integ_id.startswith("google-") else "integrations"))
    default_scopes = str((preset or {}).get("default_scopes") or "")
    if not default_scopes and isinstance(auth.get("default_scopes"), list):
        default_scopes = " ".join(str(s) for s in auth["default_scopes"])

    return {
        "id": integ_id,
        "name": name,
        "description": desc,
        "category": category,
        "supports_oauth": supports_oauth,
        "oauth_configured": bool(cid),
        "oauth_credential_source": cred_source,
        "available_clients": available_clients,
        "default_scopes": default_scopes,
        "supports_token": supports_token,
        "token_label": token_label,
        "auth_type": effective_auth_type,
        "default_transport": str(default_t.get("type") or "http"),
        "default_url": str(default_t.get("url") or ""),
        "connected_instances": connected_list,
    }


def build_mobile_overview(ctx: Any, *, detect_providers_fn: Callable[[], list[dict[str, Any]]]) -> dict[str, Any]:
    """Return full Agent Signet mobile control-plane state (catalog, upstreams, agents, judge, escalations, audit)."""
    accounts = ctx.store.list_accounts()
    upstreams = ctx.store.list_upstreams()
    saved_clients = ctx.store.get_setting("oauth_clients") or {}
    agents = ctx.store.list_agents()
    manifests = ctx.registry.list_all()
    pending_escs = ctx.store.list_escalations(status="pending")
    audit_entries = ctx.store.list_audit(limit=30)

    accounts_by_id = {str(a.get("id") or ""): a for a in accounts}
    manifests_by_id = {str(m.get("id") or ""): m for m in manifests if isinstance(m, dict) and m.get("id")}
    scope_cache: dict[str, list[str]] = {}
    account_full_cache: dict[str, dict[str, Any] | None] = {}
    saved_secret_cache: dict[str, str] = {}
    candidates_by_integ: dict[str, list[dict[str, Any]]] = {}
    upstreams_by_integ: dict[str, list[dict[str, Any]]] = {}

    def _get_candidates(integ_key: str) -> list[dict[str, Any]]:
        if integ_key not in candidates_by_integ:
            candidates_by_integ[integ_key] = _collect_oauth_client_candidates(
                ctx,
                integ_key,
                saved_clients=saved_clients,
                upstreams=upstreams,
                accounts=accounts,
                account_full_cache=account_full_cache,
                saved_secret_cache=saved_secret_cache,
            )
        return candidates_by_integ[integ_key]

    formatted_upstreams: list[dict[str, Any]] = []
    for up in upstreams:
        integ = str(up.get("integration_id") or "")
        if integ == "peer":
            continue
        upstreams_by_integ.setdefault(integ, []).append(up)
        aid = str(up.get("account_id") or "")
        acct = accounts_by_id.get(aid) or {}
        cfg = up.get("config") if isinstance(up.get("config"), dict) else {}
        manifest = manifests_by_id.get(integ)
        auth_cfg = (manifest or {}).get("auth") if isinstance((manifest or {}).get("auth"), dict) else {}
        supports_oauth = integ in OAUTH_PROVIDER_PRESETS or str(auth_cfg.get("type") or "").strip().lower() == "oauth2"
        if supports_oauth:
            client_key, client_preview = _resolve_account_oauth_client_meta(
                ctx, aid, _get_candidates(integ), account_full_cache=account_full_cache
            )
        else:
            client_key, client_preview = "", ""
        formatted_upstreams.append(
            {
                "upstream_id": str(up.get("id") or f"{integ}/{up.get('instance_id') or 'default'}"),
                "integration_id": integ,
                "instance_id": str(up.get("instance_id") or "default"),
                "account_id": aid,
                "label": str(acct.get("label") or up.get("description") or up.get("id") or integ),
                "transport": str(up.get("transport") or "http"),
                "url": str(cfg.get("url") or ""),
                "auth_type": str(acct.get("auth_type") or "none"),
                "scopes": _extract_account_scopes(ctx, aid, scope_cache, account_full_cache=account_full_cache),
                "oauth_client_key": client_key,
                "client_id_preview": client_preview,
            }
        )

    ordered_ids: list[str] = []
    for pid in OAUTH_PROVIDER_PRESETS:
        if pid not in ordered_ids:
            ordered_ids.append(pid)
    for mid in sorted(manifests_by_id):
        if mid not in ordered_ids and mid not in _HIDDEN_CATALOG_IDS:
            ordered_ids.append(mid)
    for uid_integ in sorted(upstreams_by_integ):
        if uid_integ and uid_integ not in ordered_ids and uid_integ not in _HIDDEN_CATALOG_IDS:
            ordered_ids.append(uid_integ)

    catalog: list[dict[str, Any]] = []
    for cid in ordered_ids:
        manifest = manifests_by_id.get(cid)
        preset = OAUTH_PROVIDER_PRESETS.get(cid)
        auth_cfg = (manifest or {}).get("auth") if isinstance((manifest or {}).get("auth"), dict) else {}
        supports_oauth = preset is not None or str(auth_cfg.get("type") or "").strip().lower() == "oauth2"
        catalog.append(
            _infer_catalog_entry(
                ctx,
                cid,
                manifest,
                preset,
                upstreams_by_integ.get(cid, []),
                accounts_by_id,
                scope_cache,
                candidates=_get_candidates(cid) if supports_oauth else [],
                account_full_cache=account_full_cache,
            )
        )

    jcfg = ctx.judge.config
    oauth_status = list_oauth_providers_status(
        ctx,
        accounts=accounts,
        upstreams=upstreams,
        saved_clients=saved_clients,
        candidates_by_integ=candidates_by_integ,
        account_full_cache=account_full_cache,
        saved_secret_cache=saved_secret_cache,
        scope_cache=scope_cache,
    )
    owner_keys_all = ctx.store.list_owner_touchid_keys(active_only=False)
    owner_keys_active = [k for k in owner_keys_all if k.get("active")]
    cron_mandates = [ctx.format_cron_mandate_for_admin(m) for m in ctx.store.list_cron_mandates()]

    formatted_agents: list[dict[str, Any]] = []
    for ag in agents:
        is_active = bool(ag.get("active", True))
        formatted_agents.append(
            {
                **ag,
                "active": is_active,
                "revoked": not is_active,
            }
        )

    formatted_escalations: list[dict[str, Any]] = []
    for esc in pending_escs:
        judge_reason = str(esc.get("judge_reason") or esc.get("reason") or "")
        esc_ts = float(esc.get("created_at") or esc.get("ts") or 0.0)
        formatted_escalations.append(
            {
                **esc,
                "judge_reason": judge_reason,
                "reason": judge_reason,
                "ts": esc_ts,
                "created_at": esc_ts,
            }
        )

    formatted_audit: list[dict[str, Any]] = []
    for entry in audit_entries:
        audit_ts = float(entry.get("ts") or entry.get("created_at") or entry.get("timestamp") or 0.0)
        audit_reason = str(entry.get("reason") or entry.get("judge_reason") or "")
        formatted_audit.append(
            {
                **entry,
                "ts": audit_ts,
                "created_at": audit_ts,
                "timestamp": audit_ts,
                "reason": audit_reason,
                "judge_reason": audit_reason,
            }
        )

    return {
        "ok": True,
        "health": {
            "status": "ok",
            "service": "agent-signet",
            "judge_provider": jcfg.provider,
            "judge_model": jcfg.model,
            "integrations": len(catalog),
            "accounts": len(accounts),
            "upstreams": len(formatted_upstreams),
            "agents": len(formatted_agents),
            "pending_escalations": len(formatted_escalations),
        },
        "catalog": catalog,
        "providers": oauth_status["providers"],
        "accounts": oauth_status["accounts"],
        "upstreams": formatted_upstreams,
        "agents": formatted_agents,
        "cron_mandates": cron_mandates,
        "owner_keys": {
            "owner_policy_lock_active": bool(owner_keys_active),
            "passkey_credential_ids": [k["credential_id"] for k in owner_keys_active if k.get("credential_id")],
            "keys": owner_keys_all,
        },
        "judge": {
            "judge": jcfg.to_public_dict(),
            "available_providers": detect_providers_fn(),
        },
        "escalations": formatted_escalations,
        "audit": formatted_audit,
    }


def connect_direct_integration(
    ctx: Any,
    *,
    integration_id: str,
    instance_id: str = "personal",
    label: str = "",
    auth_type: str = "",
    token: str = "",
    secrets: dict[str, Any] | None = None,
    url: str = "",
    transport: str = "",
    grant_agent_id: str = "*",
) -> dict[str, Any]:
    """Connect an API-key, Bearer-token, or custom HTTP MCP integration directly from mobile into Signet Vault."""
    integ = normalize_id(integration_id, "")
    inst = normalize_id(instance_id or "personal", "personal")
    if not integ:
        raise ValueError("Valid integration_id is required.")

    manifest = ctx.registry.get(integ)
    auth_meta = (manifest or {}).get("auth") if isinstance((manifest or {}).get("auth"), dict) else {}
    default_t = (manifest or {}).get("default_transport") if isinstance((manifest or {}).get("default_transport"), dict) else {}

    eff_auth = str(auth_type or auth_meta.get("type") or ("bearer" if token.strip() else "none")).strip().lower()
    if eff_auth not in ("api_key", "bearer", "none", "oauth2", "custom"):
        raise ValueError(f"Unsupported auth_type '{eff_auth}'.")

    clean_url = str(url or "").strip()
    if clean_url and not (clean_url.startswith("https://") or clean_url.startswith("http://")):
        raise ValueError("MCP server URL must start with https:// or http://.")

    eff_transport = str(transport or ("http" if clean_url else default_t.get("type") or "http")).strip().lower()
    ucfg: dict[str, Any] = {}
    if clean_url:
        ucfg = {"url": clean_url}
        eff_transport = "http"
    elif eff_transport == "stdio" and default_t.get("command"):
        ucfg = {
            "command": default_t["command"],
            "args": list(default_t.get("args") or []),
        }
    elif default_t.get("url"):
        ucfg = {"url": default_t["url"]}
        if default_t.get("timeout") is not None:
            ucfg["timeout"] = default_t["timeout"]
        if isinstance(default_t.get("headers"), dict) and default_t["headers"]:
            ucfg["headers"] = dict(default_t["headers"])
        eff_transport = "http"
    else:
        raise ValueError(
            f"Provide an MCP server URL for '{integ}' (no default transport URL is defined)."
        )

    clean_label = str(label or f"{(manifest or {}).get('display_name') or integ} ({inst})").strip()
    acct_id: str | None = None
    secrets_dict: dict[str, Any] = dict(secrets or {})
    tok = str(token or "").strip()
    if eff_auth != "none":
        if tok:
            if eff_auth == "api_key":
                secrets_dict.setdefault("api_key", tok)
                env_var = str(auth_meta.get("env_var") or "").strip()
                if env_var:
                    secrets_dict.setdefault(env_var, tok)
            else:
                secrets_dict.setdefault("token", tok)
                secrets_dict.setdefault("access_token", tok)
                if integ == "instagram" and tok.startswith("IG"):
                    now_ts = time.time()
                    secrets_dict.setdefault("token_refresh_style", "instagram_long_lived")
                    secrets_dict.setdefault("issued_at", now_ts)
                    secrets_dict.setdefault("expires_at", now_ts + 55.0 * 86400.0)
        if not secrets_dict:
            raise ValueError("Provide an API key or access token (or select No Auth).")
        acct_id = f"{integ}-{inst}"
        ctx.store.upsert_account(
            account_id=acct_id,
            provider=integ,
            label=clean_label,
            auth_type=eff_auth,
            secrets_dict=secrets_dict,
            metadata={"onboarded_via": "mobile_direct"},
        )

    up = ctx.store.upsert_upstream(
        integration_id=integ,
        instance_id=inst,
        transport=eff_transport,
        config=ucfg,
        account_id=acct_id,
        description=clean_label,
    )
    upstream_id = str(up.get("id") or f"{integ}/{inst}")
    ctx.upstreams.invalidate_tool_cache(upstream_id)
    if grant_agent_id:
        granted_agents, pending_seal_agents = _grant_agents_access(ctx, integ, inst, grant_agent_id)
    else:
        granted_agents, pending_seal_agents = [], []
    ctx.store.record_audit(
        "admin",
        "connection_created",
        upstream_id,
        "allow",
        f"Connected '{upstream_id}' ({eff_auth}) via mobile setup",
        "admin",
        0,
    )
    out: dict[str, Any] = {
        "ok": True,
        "account_id": acct_id or "",
        "integration_id": integ,
        "instance_id": inst,
        "upstream_id": upstream_id,
        "label": clean_label,
        "auth_type": eff_auth,
        "granted_agents": granted_agents,
        "pending_seal_agents": pending_seal_agents,
        "seal_required": bool(pending_seal_agents),
    }
    if pending_seal_agents:
        out["seal_notice"] = (
            "Owner Policy Lock is active; approve and seal grants via "
            "/admin/api/agents/bulk-grants or /admin/api/agents/<id>/grants."
        )
    return out


def disconnect_integration(ctx: Any, *, upstream_id: str, delete_account: bool = True) -> dict[str, Any]:
    """Remove an MCP upstream and clean up its Vault account if no other upstream references it."""
    uid = str(upstream_id or "").strip()
    if not uid or "/" not in uid:
        raise ValueError("Valid upstream_id ('integration/instance') is required.")
    existing = ctx.store.get_upstream(uid)
    if not existing:
        raise LookupError(f"Connection '{uid}' not found.")
    acct_id = str(existing.get("account_id") or "")
    deleted_up = ctx.store.delete_upstream(uid)
    ctx.upstreams.invalidate_tool_cache(uid)
    deleted_acct = False
    if delete_account and acct_id:
        still_used = any(str(u.get("account_id") or "") == acct_id for u in ctx.store.list_upstreams())
        if not still_used:
            deleted_acct = ctx.store.delete_account(acct_id)
    ctx.store.record_audit(
        "admin",
        "connection_removed",
        uid,
        "allow",
        f"Disconnected '{uid}' (account_removed={deleted_acct})",
        "admin",
        0,
    )
    return {
        "ok": True,
        "upstream_id": uid,
        "deleted_upstream": deleted_up,
        "deleted_account": deleted_acct,
    }
