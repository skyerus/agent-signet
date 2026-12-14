#!/usr/bin/env python3
"""
Zero-dependency Google Play Developer API (Android Publisher v3) stdio MCP server
hosted inside Agent Signet.

Supports two authentication modes strictly inside the Hub Vault environment
(agent sandboxes never see credentials):
  1. Service Account JSON (`GOOGLE_PLAY_SERVICE_ACCOUNT_JSON`, `service_account_json`,
     or a JSON string starting with `{` in `api_key` / `token` / `access_token`),
     exchanged via RS256 JWT assertion at Google's OAuth2 token endpoint.
  2. OAuth2 Bearer access token (`access_token`, `ACCESS_TOKEN`, `GOOGLE_ACCESS_TOKEN`,
     `OAUTH_ACCESS_TOKEN`, or non-JSON `token`) provisioned via Agent Signet OAuth2 PKCE.

Read-only tools (`readOnlyHint: True`):
  - get_app_details
  - list_tracks
  - list_bundles
  - list_testers
  - list_subscriptions
  - get_subscription
  - list_subscription_offers
  - convert_region_prices
  - get_subscription_purchase_v2
  - list_reviews

Mutating tools (`readOnlyHint: False`):
  - upload_bundle
  - assign_track_release
  - update_testers
  - upsert_subscription
  - activate_base_plan
  - deactivate_base_plan
  - upsert_subscription_offer
  - activate_subscription_offer
  - deactivate_subscription_offer
  - acknowledge_subscription_purchase
  - update_app_details
  - update_listing
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from agent_signet.http_pool import HTTPConnectionPool

_HTTP_POOL = HTTPConnectionPool(max_per_host=4, idle_ttl_seconds=60.0)

API_BASE = "https://androidpublisher.googleapis.com/androidpublisher/v3"
UPLOAD_BASE = "https://androidpublisher.googleapis.com/upload/androidpublisher/v3"
PLAY_SCOPE = "https://www.googleapis.com/auth/androidpublisher"
DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token"
DEFAULT_REGIONS_VERSION = "2022/02"

_TOKEN_CACHE: dict[str, Any] = {"access_token": "", "expires_at": 0.0, "fingerprint": ""}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "get_app_details",
        "description": "Read Google Play app details (defaultLanguage, contactEmail, contactPhone, contactWebsite) for a package.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId (e.g. com.rack.android)."},
            },
            "required": ["package_name"],
        },
    },
    {
        "name": "list_tracks",
        "description": "List all Google Play release tracks (internal, alpha, beta, production, custom) and their active/draft releases.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
            },
            "required": ["package_name"],
        },
    },
    {
        "name": "list_bundles",
        "description": "List uploaded Android App Bundles (versionCode, sha1, sha256) in Google Play Console.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
            },
            "required": ["package_name"],
        },
    },
    {
        "name": "list_testers",
        "description": "Read configured tester Google Groups for a Google Play track (internal, alpha, beta).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "track": {"type": "string", "description": "Track name (default: internal)."},
            },
            "required": ["package_name"],
        },
    },
    {
        "name": "list_subscriptions",
        "description": "List Google Play monetization subscriptions, base plans, and regional pricing for a package.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "show_archived": {"type": "boolean", "description": "Include archived subscriptions (default false)."},
                "page_size": {"type": "integer", "description": "Max items per page (default 100)."},
            },
            "required": ["package_name"],
        },
    },
    {
        "name": "get_subscription",
        "description": "Fetch a single Google Play monetization subscription by product_id.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "product_id": {"type": "string", "description": "Subscription product ID (e.g. rack_pro)."},
            },
            "required": ["package_name", "product_id"],
        },
    },
    {
        "name": "list_subscription_offers",
        "description": "List Google Play offers under a subscription product_id and base_plan_id (use '-' for all base plans).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "product_id": {"type": "string", "description": "Subscription product ID (e.g. rack_pro)."},
                "base_plan_id": {"type": "string", "description": "Base plan ID (e.g. monthly, annual, or '-' for all)."},
            },
            "required": ["package_name", "product_id", "base_plan_id"],
        },
    },
    {
        "name": "convert_region_prices",
        "description": (
            "Convert a base currency Money price (e.g. GBP 9.99) into localized prices for all Google Play regions "
            "via pricing:convertRegionPrices (read-only helper for global subscription/offer setup)."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "currency_code": {"type": "string", "description": "ISO 4217 currency code (e.g. GBP, USD)."},
                "units": {"type": "string", "description": "Whole units as string or integer (e.g. '9')."},
                "nanos": {"type": "integer", "description": "Fractional nanos (e.g. 990000000 for .99)."},
            },
            "required": ["package_name", "currency_code", "units"],
        },
    },
    {
        "name": "get_subscription_purchase_v2",
        "description": "Verify a Google Play Billing subscription purchase token via purchases.subscriptionsv2.get.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "purchase_token": {"type": "string", "description": "Google Play purchase token."},
            },
            "required": ["package_name", "purchase_token"],
        },
    },
    {
        "name": "list_reviews",
        "description": "List recent Google Play user reviews for a package.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "max_results": {"type": "integer", "description": "Maximum reviews to return (default 50)."},
                "translation_language": {"type": "string", "description": "Optional BCP-47 language to translate reviews into."},
            },
            "required": ["package_name"],
        },
    },
    {
        "name": "upload_bundle",
        "description": (
            "Upload a signed local Android App Bundle (.aab) to Google Play, optionally assign it to a track "
            "(internal, alpha, beta, production), validate, and commit the edit."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "aab_path": {"type": "string", "description": "Absolute local path to the signed .aab file."},
                "track": {"type": "string", "description": "Optional track to assign immediately (e.g. internal, alpha, beta, production)."},
                "status": {"type": "string", "description": "Release status when track is set: draft, inProgress, halted, or completed (default: completed for internal, draft otherwise)."},
                "release_name": {"type": "string", "description": "Human-readable release name (e.g. 0.1.6 (206))."},
                "release_notes": {
                    "type": "array",
                    "description": "Localized release notes: [{language: 'en-GB', text: '...'}].",
                    "items": {
                        "type": "object",
                        "properties": {
                            "language": {"type": "string"},
                            "text": {"type": "string"},
                        },
                        "required": ["language", "text"],
                    },
                },
                "user_fraction": {"type": "number", "description": "Rollout fraction (0 < x < 1) when status is inProgress."},
                "changes_not_sent_for_review": {"type": "boolean", "description": "Pass true if app is still in draft or changes should be staged without review."},
            },
            "required": ["package_name", "aab_path"],
        },
    },
    {
        "name": "assign_track_release",
        "description": "Create or update a release on a Google Play track for existing uploaded versionCodes.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "track": {"type": "string", "description": "Track name (internal, alpha, beta, production)."},
                "version_codes": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "Uploaded bundle versionCode integers.",
                },
                "status": {"type": "string", "description": "Release status: draft, inProgress, halted, or completed."},
                "release_name": {"type": "string", "description": "Release display name."},
                "release_notes": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "language": {"type": "string"},
                            "text": {"type": "string"},
                        },
                        "required": ["language", "text"],
                    },
                },
                "user_fraction": {"type": "number", "description": "Rollout fraction (0 < x < 1) when status is inProgress."},
                "changes_not_sent_for_review": {"type": "boolean", "description": "Stage without submitting for review."},
            },
            "required": ["package_name", "track", "version_codes", "status"],
        },
    },
    {
        "name": "update_testers",
        "description": "Update tester Google Groups for a Google Play testing track (internal, alpha, beta).",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "track": {"type": "string", "description": "Testing track (internal, alpha, beta)."},
                "google_groups": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of Google Group email addresses.",
                },
                "changes_not_sent_for_review": {"type": "boolean"},
            },
            "required": ["package_name", "track", "google_groups"],
        },
    },
    {
        "name": "upsert_subscription",
        "description": (
            "Create or update a Google Play monetization subscription (listings, basePlans, taxAndComplianceSettings). "
            "Uses regionsVersion.version (default 2022/02)."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "product_id": {"type": "string", "description": "Subscription product ID (lowercase alnum/underscores, no dots, e.g. rack_pro)."},
                "subscription": {"type": "object", "description": "Full Subscription resource payload (listings, basePlans, taxAndComplianceSettings, etc.)."},
                "regions_version": {"type": "string", "description": "Regions version (default: 2022/02)."},
                "update_mask": {"type": "string", "description": "Comma-separated field mask when updating (default: listings,basePlans,taxAndComplianceSettings)."},
                "allow_missing": {"type": "boolean", "description": "Create subscription if missing during PATCH (default true)."},
                "latency_tolerance": {"type": "string", "description": "Optional latencyTolerance (e.g. PRODUCT_UPDATE_LATENCY_TOLERANCE_LATENCY_SENSITIVE)."},
            },
            "required": ["package_name", "product_id", "subscription"],
        },
    },
    {
        "name": "activate_base_plan",
        "description": "Activate a draft or inactive subscription base plan so it becomes purchasable.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string"},
                "product_id": {"type": "string"},
                "base_plan_id": {"type": "string"},
                "latency_tolerance": {"type": "string"},
            },
            "required": ["package_name", "product_id", "base_plan_id"],
        },
    },
    {
        "name": "deactivate_base_plan",
        "description": "Deactivate an active subscription base plan so new users cannot purchase it.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string"},
                "product_id": {"type": "string"},
                "base_plan_id": {"type": "string"},
                "latency_tolerance": {"type": "string"},
            },
            "required": ["package_name", "product_id", "base_plan_id"],
        },
    },
    {
        "name": "upsert_subscription_offer",
        "description": "Create or update a Google Play subscription offer (intro free trial, referral discount, promo phases, tags, targeting).",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string"},
                "product_id": {"type": "string"},
                "base_plan_id": {"type": "string"},
                "offer_id": {"type": "string", "description": "Offer ID (lowercase alnum/hyphens, e.g. free-trial, referral-10-monthly)."},
                "offer": {"type": "object", "description": "SubscriptionOffer payload (phases, targeting, offerTags, regionalConfigs, otherRegionsConfig)."},
                "regions_version": {"type": "string", "description": "Regions version (default: 2022/02)."},
                "update_mask": {"type": "string", "description": "Comma-separated updateMask when patching (default: phases,targeting,offerTags,regionalConfigs,otherRegionsConfig)."},
                "allow_missing": {"type": "boolean", "description": "Create offer if missing during PATCH (default true)."},
                "latency_tolerance": {"type": "string"},
            },
            "required": ["package_name", "product_id", "base_plan_id", "offer_id", "offer"],
        },
    },
    {
        "name": "activate_subscription_offer",
        "description": "Activate a draft or inactive subscription offer.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string"},
                "product_id": {"type": "string"},
                "base_plan_id": {"type": "string"},
                "offer_id": {"type": "string"},
                "latency_tolerance": {"type": "string"},
            },
            "required": ["package_name", "product_id", "base_plan_id", "offer_id"],
        },
    },
    {
        "name": "deactivate_subscription_offer",
        "description": "Deactivate an active subscription offer.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string"},
                "product_id": {"type": "string"},
                "base_plan_id": {"type": "string"},
                "offer_id": {"type": "string"},
                "latency_tolerance": {"type": "string"},
            },
            "required": ["package_name", "product_id", "base_plan_id", "offer_id"],
        },
    },
    {
        "name": "acknowledge_subscription_purchase",
        "description": "Acknowledge a Google Play subscription purchase token via purchases.subscriptions.acknowledge.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string"},
                "subscription_id": {"type": "string"},
                "purchase_token": {"type": "string"},
                "developer_payload": {"type": "string"},
            },
            "required": ["package_name", "subscription_id", "purchase_token"],
        },
    },
    {
        "name": "update_app_details",
        "description": "Update Google Play app contact details (defaultLanguage, contactEmail, contactPhone, contactWebsite).",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string"},
                "default_language": {"type": "string"},
                "contact_email": {"type": "string"},
                "contact_phone": {"type": "string"},
                "contact_website": {"type": "string"},
                "changes_not_sent_for_review": {"type": "boolean"},
            },
            "required": ["package_name"],
        },
    },
    {
        "name": "update_listing",
        "description": "Create or update a localized Google Play store listing (title, shortDescription, fullDescription, video).",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string"},
                "language": {"type": "string", "description": "BCP-47 locale (e.g. en-GB, en-US)."},
                "title": {"type": "string", "description": "Store listing app title (max 30 chars)."},
                "short_description": {"type": "string", "description": "Short description (max 80 chars)."},
                "full_description": {"type": "string", "description": "Full description (max 4000 chars)."},
                "video": {"type": "string", "description": "Optional YouTube promo video URL."},
                "changes_not_sent_for_review": {"type": "boolean"},
            },
            "required": ["package_name", "language", "title", "short_description", "full_description"],
        },
    },
]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _scrub(text: str, secrets: list[str] | None = None) -> str:
    out = text
    for sec in secrets or []:
        if sec and len(sec) >= 6 and sec in out:
            out = out.replace(sec, "[REDACTED]")
    out = re.sub(r"(Bearer\s+)[A-Za-z0-9._~+/=-]+", r"\1[REDACTED]", out, flags=re.IGNORECASE)
    out = re.sub(r"(\"private_key\"\s*:\s*\")[^\"]+(\")", r"\1[REDACTED]\2", out)
    out = re.sub(r"(\"access_token\"\s*:\s*\")[^\"]+(\")", r"\1[REDACTED]\2", out)
    out = re.sub(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----)", r"\1[REDACTED]\2", out)
    return out


def _validate_package_name(raw: Any) -> str:
    pkg = str(raw or "").strip()
    if not pkg or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+", pkg):
        raise ValueError("Invalid package_name: expected Android applicationId such as com.rack.android.")
    return pkg


def _validate_id(raw: Any, field: str, allow_dash: bool = False) -> str:
    val = str(raw or "").strip()
    if allow_dash and val == "-":
        return val
    if not val or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", val):
        raise ValueError(f"Invalid {field}.")
    return val


def _extract_service_account_json() -> dict[str, Any] | None:
    for var in (
        "GOOGLE_PLAY_SERVICE_ACCOUNT_JSON",
        "service_account_json",
        "SERVICE_ACCOUNT_JSON",
        "api_key",
        "token",
        "access_token",
    ):
        raw = os.environ.get(var, "").strip()
        if not raw:
            continue
        if raw.startswith("{"):
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"Invalid JSON in {var}: {exc.msg}") from exc
            if isinstance(parsed, dict) and parsed.get("client_email") and parsed.get("private_key"):
                return parsed
            raise RuntimeError(f"{var} JSON is missing required client_email or private_key.")
    return None


def _sign_rs256(signing_input: bytes, private_key_pem: str) -> bytes:
    """Sign JWT input with RSASSA-PKCS1-v1_5 SHA-256 via cryptography or openssl CLI."""
    pem_normalized = private_key_pem.replace("\\n", "\n")
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        key = serialization.load_pem_private_key(pem_normalized.encode("utf-8"), password=None)
        return key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    except ImportError:
        pass

    tmp_path = ""
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="signet-gp-", suffix=".pem")
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(pem_normalized)
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", tmp_path],
            input=signing_input,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=15,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"openssl RS256 signing failed: {proc.stderr.decode('utf-8', errors='replace')[:200]}")
        return proc.stdout
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _exchange_service_account_token(sa: dict[str, Any]) -> str:
    client_email = str(sa.get("client_email") or "").strip()
    private_key = str(sa.get("private_key") or "").strip()
    token_uri = str(sa.get("token_uri") or DEFAULT_TOKEN_URI).strip()
    parsed_uri = urllib.parse.urlparse(token_uri)
    if parsed_uri.scheme != "https" or not (parsed_uri.hostname or "").endswith(".googleapis.com"):
        raise RuntimeError("Service account token_uri must be an https://*.googleapis.com URL.")

    fingerprint = f"{client_email}:{token_uri}"
    now = time.time()
    if (
        _TOKEN_CACHE["access_token"]
        and _TOKEN_CACHE["fingerprint"] == fingerprint
        and now < float(_TOKEN_CACHE["expires_at"]) - 60.0
    ):
        return str(_TOKEN_CACHE["access_token"])

    iat = int(now)
    header = {"alg": "RS256", "typ": "JWT"}
    if sa.get("private_key_id"):
        header["kid"] = str(sa["private_key_id"])
    claim_set = {
        "iss": client_email,
        "scope": PLAY_SCOPE,
        "aud": token_uri,
        "iat": iat,
        "exp": iat + 3600,
    }
    signing_input = f"{_b64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))}.{_b64url(json.dumps(claim_set, separators=(',', ':')).encode('utf-8'))}".encode("ascii")
    signature = _sign_rs256(signing_input, private_key)
    assertion = f"{signing_input.decode('ascii')}.{_b64url(signature)}"

    form_body = urllib.parse.urlencode(
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
        }
    ).encode("utf-8")
    resp = _HTTP_POOL.request(
        token_uri,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        body=form_body,
        timeout=30,
    )
    payload = json.loads(resp.body.decode("utf-8"))
    access_token = str(payload.get("access_token") or "").strip()
    if not access_token:
        raise RuntimeError("Google OAuth2 token exchange succeeded without access_token.")
    expires_in = int(payload.get("expires_in") or 3600)
    _TOKEN_CACHE.update(
        {
            "access_token": access_token,
            "expires_at": now + max(120, expires_in),
            "fingerprint": fingerprint,
        }
    )
    return access_token


def _resolve_bearer_token() -> tuple[str, list[str]]:
    sa = _extract_service_account_json()
    if sa is not None:
        tok = _exchange_service_account_token(sa)
        return tok, [tok, str(sa.get("private_key") or "")]
    for var in ("access_token", "ACCESS_TOKEN", "GOOGLE_ACCESS_TOKEN", "OAUTH_ACCESS_TOKEN", "token"):
        val = os.environ.get(var, "").strip()
        if val and not val.startswith("{"):
            return val, [val]
    raise RuntimeError(
        "Missing Google Play credentials in Hub Vault environment. "
        "Provide GOOGLE_PLAY_SERVICE_ACCOUNT_JSON (Service Account JSON) or connect Google Play via OAuth2."
    )


def _api_request(
    method: str,
    path: str,
    *,
    query: dict[str, Any] | None = None,
    body: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
    content_type: str | None = None,
    base_url: str = API_BASE,
    timeout: int = 60,
    token: str | None = None,
) -> Any:
    if token is None:
        token, _ = _resolve_bearer_token()
    url = path if path.startswith("https://") else base_url + (path if path.startswith("/") else "/" + path)
    if query:
        filtered = {k: ("true" if v is True else "false" if v is False else str(v)) for k, v in query.items() if v is not None and v != ""}
        if filtered:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urllib.parse.urlencode(filtered)}"

    headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
    data: bytes | None = None
    if raw_body is not None:
        data = raw_body
        headers["Content-Type"] = content_type or "application/octet-stream"
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = content_type or "application/json"

    resp = _HTTP_POOL.request(url, method=method, headers=headers, body=data, timeout=timeout)
    text = resp.body.decode("utf-8", errors="replace").strip()
    if not text:
        return {"ok": True, "status": resp.status}
    return json.loads(text)


def _open_edit(package_name: str, token: str) -> str:
    res = _api_request("POST", f"/applications/{urllib.parse.quote(package_name, safe='')}/edits", body={}, token=token)
    edit_id = str(res.get("id") or "").strip()
    if not edit_id:
        raise RuntimeError("Google Play edits.insert did not return an edit id.")
    return edit_id


def _delete_edit_quietly(package_name: str, edit_id: str, token: str) -> None:
    try:
        _api_request(
            "DELETE",
            f"/applications/{urllib.parse.quote(package_name, safe='')}/edits/{urllib.parse.quote(edit_id, safe='')}",
            token=token,
        )
    except Exception:
        pass


def _commit_edit(package_name: str, edit_id: str, token: str, changes_not_sent_for_review: bool = False) -> dict[str, Any]:
    pkg = urllib.parse.quote(package_name, safe="")
    eid = urllib.parse.quote(edit_id, safe="")
    _api_request("POST", f"/applications/{pkg}/edits/{eid}:validate", body={}, token=token)
    q = {"changesNotSentForReview": True} if changes_not_sent_for_review else None
    return _api_request("POST", f"/applications/{pkg}/edits/{eid}:commit", query=q, body={}, token=token)


def _build_release_object(
    *,
    version_codes: list[int],
    status: str,
    release_name: str = "",
    release_notes: list[dict[str, Any]] | None = None,
    user_fraction: float | None = None,
) -> dict[str, Any]:
    allowed = {"draft", "inProgress", "halted", "completed"}
    if status not in allowed:
        raise ValueError(f"status must be one of {sorted(allowed)}.")
    release: dict[str, Any] = {
        "versionCodes": [str(int(v)) for v in version_codes],
        "status": status,
    }
    if release_name:
        release["name"] = release_name
    if release_notes:
        release["releaseNotes"] = [
            {"language": str(item["language"]).strip(), "text": str(item["text"])}
            for item in release_notes
            if item.get("language") and item.get("text") is not None
        ]
    if user_fraction is not None:
        frac = float(user_fraction)
        if not (0.0 < frac < 1.0):
            raise ValueError("user_fraction must be strictly between 0 and 1.")
        release["userFraction"] = frac
    return release


def _handle_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    secrets: list[str] = []
    try:
        token, secrets = _resolve_bearer_token()
        pkg = _validate_package_name(args.get("package_name"))
        pkg_q = urllib.parse.quote(pkg, safe="")

        if name == "get_app_details":
            edit_id = _open_edit(pkg, token)
            try:
                data: Any = _api_request("GET", f"/applications/{pkg_q}/edits/{urllib.parse.quote(edit_id, safe='')}/details", token=token)
            finally:
                _delete_edit_quietly(pkg, edit_id, token)

        elif name == "list_tracks":
            edit_id = _open_edit(pkg, token)
            try:
                res = _api_request("GET", f"/applications/{pkg_q}/edits/{urllib.parse.quote(edit_id, safe='')}/tracks", token=token)
                data = {"package_name": pkg, "tracks": res.get("tracks") or []}
            finally:
                _delete_edit_quietly(pkg, edit_id, token)

        elif name == "list_bundles":
            edit_id = _open_edit(pkg, token)
            try:
                res = _api_request("GET", f"/applications/{pkg_q}/edits/{urllib.parse.quote(edit_id, safe='')}/bundles", token=token)
                data = {"package_name": pkg, "bundles": res.get("bundles") or []}
            finally:
                _delete_edit_quietly(pkg, edit_id, token)

        elif name == "list_testers":
            track = _validate_id(args.get("track") or "internal", "track")
            edit_id = _open_edit(pkg, token)
            try:
                res = _api_request(
                    "GET",
                    f"/applications/{pkg_q}/edits/{urllib.parse.quote(edit_id, safe='')}/testers/{urllib.parse.quote(track, safe='')}",
                    token=token,
                )
                data = {"package_name": pkg, "track": track, "google_groups": res.get("googleGroups") or []}
            finally:
                _delete_edit_quietly(pkg, edit_id, token)

        elif name == "list_subscriptions":
            show_archived = bool(args.get("show_archived", False))
            page_size = max(1, min(int(args.get("page_size") or 100), 1000))
            items: list[dict[str, Any]] = []
            page_token = ""
            for _ in range(10):
                q: dict[str, Any] = {"pageSize": page_size}
                if show_archived:
                    q["showArchived"] = True
                if page_token:
                    q["pageToken"] = page_token
                res = _api_request("GET", f"/applications/{pkg_q}/subscriptions", query=q, token=token)
                items.extend(res.get("subscriptions") or [])
                page_token = str(res.get("nextPageToken") or "")
                if not page_token:
                    break
            data = {"package_name": pkg, "count": len(items), "subscriptions": items}

        elif name == "get_subscription":
            product_id = _validate_id(args.get("product_id"), "product_id")
            data = _api_request(
                "GET",
                f"/applications/{pkg_q}/subscriptions/{urllib.parse.quote(product_id, safe='')}",
                token=token,
            )

        elif name == "list_subscription_offers":
            product_id = _validate_id(args.get("product_id"), "product_id")
            base_plan_id = _validate_id(args.get("base_plan_id"), "base_plan_id", allow_dash=True)
            offers: list[dict[str, Any]] = []
            page_token = ""
            for _ in range(10):
                q = {"pageToken": page_token} if page_token else None
                res = _api_request(
                    "GET",
                    f"/applications/{pkg_q}/subscriptions/{urllib.parse.quote(product_id, safe='')}"
                    f"/basePlans/{urllib.parse.quote(base_plan_id, safe='')}/offers",
                    query=q,
                    token=token,
                )
                offers.extend(res.get("subscriptionOffers") or [])
                page_token = str(res.get("nextPageToken") or "")
                if not page_token:
                    break
            data = {
                "package_name": pkg,
                "product_id": product_id,
                "base_plan_id": base_plan_id,
                "count": len(offers),
                "offers": offers,
            }

        elif name == "convert_region_prices":
            currency = str(args.get("currency_code") or "").strip().upper()
            if not re.fullmatch(r"[A-Z]{3}", currency):
                raise ValueError("currency_code must be a 3-letter ISO 4217 code (e.g. GBP).")
            units = str(args.get("units")).strip()
            if not re.fullmatch(r"\d+", units):
                raise ValueError("units must be a non-negative integer string.")
            nanos = int(args.get("nanos") or 0)
            if not (0 <= nanos < 1_000_000_000):
                raise ValueError("nanos must be between 0 and 999999999.")
            data = _api_request(
                "POST",
                f"/applications/{pkg_q}/pricing:convertRegionPrices",
                body={"price": {"currencyCode": currency, "units": units, "nanos": nanos}},
                token=token,
            )

        elif name == "get_subscription_purchase_v2":
            purchase_token = str(args.get("purchase_token") or "").strip()
            if not purchase_token:
                raise ValueError("purchase_token is required.")
            secrets.append(purchase_token)
            data = _api_request(
                "GET",
                f"/applications/{pkg_q}/purchases/subscriptionsv2/tokens/{urllib.parse.quote(purchase_token, safe='')}",
                token=token,
            )

        elif name == "list_reviews":
            q = {"maxResults": max(1, min(int(args.get("max_results") or 50), 100))}
            if args.get("translation_language"):
                q["translationLanguage"] = str(args["translation_language"]).strip()
            res = _api_request("GET", f"/applications/{pkg_q}/reviews", query=q, token=token)
            data = {"package_name": pkg, "reviews": res.get("reviews") or [], "token_pagination": res.get("tokenPagination")}

        elif name == "upload_bundle":
            aab_path_raw = str(args.get("aab_path") or "").strip()
            if not aab_path_raw:
                raise ValueError("aab_path is required.")
            aab_path = Path(aab_path_raw).expanduser().resolve()
            if not aab_path.is_file() or aab_path.suffix.lower() != ".aab":
                raise ValueError(f"aab_path must point to an existing .aab file: {aab_path}")
            aab_bytes = aab_path.read_bytes()
            if len(aab_bytes) < 4 or aab_bytes[:2] != b"PK":
                raise ValueError("aab_path does not appear to be a valid ZIP/AAB archive.")

            edit_id = _open_edit(pkg, token)
            try:
                bundle_res = _api_request(
                    "POST",
                    f"/applications/{pkg_q}/edits/{urllib.parse.quote(edit_id, safe='')}/bundles",
                    query={"uploadType": "media"},
                    raw_body=aab_bytes,
                    content_type="application/octet-stream",
                    base_url=UPLOAD_BASE,
                    timeout=300,
                    token=token,
                )
                version_code = int(bundle_res["versionCode"])
                track_res = None
                track = str(args.get("track") or "").strip()
                if track:
                    track = _validate_id(track, "track")
                    default_status = "completed" if track == "internal" else "draft"
                    status = str(args.get("status") or default_status).strip()
                    release = _build_release_object(
                        version_codes=[version_code],
                        status=status,
                        release_name=str(args.get("release_name") or "").strip(),
                        release_notes=args.get("release_notes"),
                        user_fraction=args.get("user_fraction"),
                    )
                    track_res = _api_request(
                        "PUT",
                        f"/applications/{pkg_q}/edits/{urllib.parse.quote(edit_id, safe='')}/tracks/{urllib.parse.quote(track, safe='')}",
                        body={"track": track, "releases": [release]},
                        token=token,
                    )
                commit_res = _commit_edit(
                    pkg,
                    edit_id,
                    token,
                    changes_not_sent_for_review=bool(args.get("changes_not_sent_for_review", False)),
                )
                data = {
                    "package_name": pkg,
                    "bundle": bundle_res,
                    "track": track_res,
                    "commit": commit_res,
                }
            except Exception:
                _delete_edit_quietly(pkg, edit_id, token)
                raise

        elif name == "assign_track_release":
            track = _validate_id(args.get("track"), "track")
            version_codes = [int(v) for v in (args.get("version_codes") or [])]
            if not version_codes:
                raise ValueError("version_codes must be a non-empty list of integers.")
            release = _build_release_object(
                version_codes=version_codes,
                status=str(args.get("status") or "").strip(),
                release_name=str(args.get("release_name") or "").strip(),
                release_notes=args.get("release_notes"),
                user_fraction=args.get("user_fraction"),
            )
            edit_id = _open_edit(pkg, token)
            try:
                track_res = _api_request(
                    "PUT",
                    f"/applications/{pkg_q}/edits/{urllib.parse.quote(edit_id, safe='')}/tracks/{urllib.parse.quote(track, safe='')}",
                    body={"track": track, "releases": [release]},
                    token=token,
                )
                commit_res = _commit_edit(
                    pkg,
                    edit_id,
                    token,
                    changes_not_sent_for_review=bool(args.get("changes_not_sent_for_review", False)),
                )
                data = {"package_name": pkg, "track": track_res, "commit": commit_res}
            except Exception:
                _delete_edit_quietly(pkg, edit_id, token)
                raise

        elif name == "update_testers":
            track = _validate_id(args.get("track"), "track")
            groups = [str(g).strip() for g in (args.get("google_groups") or []) if str(g).strip()]
            edit_id = _open_edit(pkg, token)
            try:
                testers_res = _api_request(
                    "PUT",
                    f"/applications/{pkg_q}/edits/{urllib.parse.quote(edit_id, safe='')}/testers/{urllib.parse.quote(track, safe='')}",
                    body={"googleGroups": groups},
                    token=token,
                )
                commit_res = _commit_edit(
                    pkg,
                    edit_id,
                    token,
                    changes_not_sent_for_review=bool(args.get("changes_not_sent_for_review", False)),
                )
                data = {"package_name": pkg, "track": track, "testers": testers_res, "commit": commit_res}
            except Exception:
                _delete_edit_quietly(pkg, edit_id, token)
                raise

        elif name == "upsert_subscription":
            product_id = _validate_id(args.get("product_id"), "product_id")
            if "." in product_id:
                raise ValueError("Google Play subscription product_id cannot contain dots (use underscores, e.g. rack_pro).")
            sub_body = dict(args.get("subscription") or {})
            sub_body.setdefault("packageName", pkg)
            sub_body.setdefault("productId", product_id)
            regions_version = str(args.get("regions_version") or DEFAULT_REGIONS_VERSION).strip()
            update_mask = str(args.get("update_mask") or "listings,basePlans,taxAndComplianceSettings").strip()
            allow_missing = bool(args.get("allow_missing", True))
            q: dict[str, Any] = {
                "regionsVersion.version": regions_version,
                "updateMask": update_mask,
                "allowMissing": allow_missing,
            }
            if args.get("latency_tolerance"):
                q["latencyTolerance"] = str(args["latency_tolerance"]).strip()
            data = _api_request(
                "PATCH",
                f"/applications/{pkg_q}/subscriptions/{urllib.parse.quote(product_id, safe='')}",
                query=q,
                body=sub_body,
                token=token,
            )

        elif name in ("activate_base_plan", "deactivate_base_plan"):
            product_id = _validate_id(args.get("product_id"), "product_id")
            base_plan_id = _validate_id(args.get("base_plan_id"), "base_plan_id")
            action = "activate" if name == "activate_base_plan" else "deactivate"
            body = {"latencyTolerance": str(args["latency_tolerance"]).strip()} if args.get("latency_tolerance") else {}
            data = _api_request(
                "POST",
                f"/applications/{pkg_q}/subscriptions/{urllib.parse.quote(product_id, safe='')}"
                f"/basePlans/{urllib.parse.quote(base_plan_id, safe='')}:{action}",
                body=body,
                token=token,
            )

        elif name == "upsert_subscription_offer":
            product_id = _validate_id(args.get("product_id"), "product_id")
            base_plan_id = _validate_id(args.get("base_plan_id"), "base_plan_id")
            offer_id = _validate_id(args.get("offer_id"), "offer_id")
            offer_body = dict(args.get("offer") or {})
            offer_body.setdefault("packageName", pkg)
            offer_body.setdefault("productId", product_id)
            offer_body.setdefault("basePlanId", base_plan_id)
            offer_body.setdefault("offerId", offer_id)
            regions_version = str(args.get("regions_version") or DEFAULT_REGIONS_VERSION).strip()
            update_mask = str(args.get("update_mask") or "phases,targeting,offerTags,regionalConfigs,otherRegionsConfig").strip()
            allow_missing = bool(args.get("allow_missing", True))
            q = {
                "regionsVersion.version": regions_version,
                "updateMask": update_mask,
                "allowMissing": allow_missing,
            }
            if args.get("latency_tolerance"):
                q["latencyTolerance"] = str(args["latency_tolerance"]).strip()
            data = _api_request(
                "PATCH",
                f"/applications/{pkg_q}/subscriptions/{urllib.parse.quote(product_id, safe='')}"
                f"/basePlans/{urllib.parse.quote(base_plan_id, safe='')}"
                f"/offers/{urllib.parse.quote(offer_id, safe='')}",
                query=q,
                body=offer_body,
                token=token,
            )

        elif name in ("activate_subscription_offer", "deactivate_subscription_offer"):
            product_id = _validate_id(args.get("product_id"), "product_id")
            base_plan_id = _validate_id(args.get("base_plan_id"), "base_plan_id")
            offer_id = _validate_id(args.get("offer_id"), "offer_id")
            action = "activate" if name == "activate_subscription_offer" else "deactivate"
            body = {"latencyTolerance": str(args["latency_tolerance"]).strip()} if args.get("latency_tolerance") else {}
            data = _api_request(
                "POST",
                f"/applications/{pkg_q}/subscriptions/{urllib.parse.quote(product_id, safe='')}"
                f"/basePlans/{urllib.parse.quote(base_plan_id, safe='')}"
                f"/offers/{urllib.parse.quote(offer_id, safe='')}:{action}",
                body=body,
                token=token,
            )

        elif name == "acknowledge_subscription_purchase":
            subscription_id = _validate_id(args.get("subscription_id"), "subscription_id")
            purchase_token = str(args.get("purchase_token") or "").strip()
            if not purchase_token:
                raise ValueError("purchase_token is required.")
            secrets.append(purchase_token)
            body = {"developerPayload": str(args["developer_payload"])} if args.get("developer_payload") else {}
            data = _api_request(
                "POST",
                f"/applications/{pkg_q}/purchases/subscriptions/{urllib.parse.quote(subscription_id, safe='')}"
                f"/tokens/{urllib.parse.quote(purchase_token, safe='')}:acknowledge",
                body=body,
                token=token,
            )

        elif name == "update_app_details":
            payload: dict[str, Any] = {}
            for src_key, dst_key in (
                ("default_language", "defaultLanguage"),
                ("contact_email", "contactEmail"),
                ("contact_phone", "contactPhone"),
                ("contact_website", "contactWebsite"),
            ):
                if args.get(src_key) is not None:
                    payload[dst_key] = str(args[src_key]).strip()
            if not payload:
                raise ValueError("Provide at least one detail field to update.")
            edit_id = _open_edit(pkg, token)
            try:
                details_res = _api_request(
                    "PATCH",
                    f"/applications/{pkg_q}/edits/{urllib.parse.quote(edit_id, safe='')}/details",
                    body=payload,
                    token=token,
                )
                commit_res = _commit_edit(
                    pkg,
                    edit_id,
                    token,
                    changes_not_sent_for_review=bool(args.get("changes_not_sent_for_review", False)),
                )
                data = {"package_name": pkg, "details": details_res, "commit": commit_res}
            except Exception:
                _delete_edit_quietly(pkg, edit_id, token)
                raise

        elif name == "update_listing":
            language = _validate_id(args.get("language"), "language")
            payload = {
                "language": language,
                "title": str(args.get("title") or "").strip(),
                "shortDescription": str(args.get("short_description") or "").strip(),
                "fullDescription": str(args.get("full_description") or "").strip(),
            }
            if args.get("video"):
                payload["video"] = str(args["video"]).strip()
            edit_id = _open_edit(pkg, token)
            try:
                listing_res = _api_request(
                    "PUT",
                    f"/applications/{pkg_q}/edits/{urllib.parse.quote(edit_id, safe='')}/listings/{urllib.parse.quote(language, safe='')}",
                    body=payload,
                    token=token,
                )
                commit_res = _commit_edit(
                    pkg,
                    edit_id,
                    token,
                    changes_not_sent_for_review=bool(args.get("changes_not_sent_for_review", False)),
                )
                data = {"package_name": pkg, "listing": listing_res, "commit": commit_res}
            except Exception:
                _delete_edit_quietly(pkg, edit_id, token)
                raise

        else:
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown Google Play tool: {name}"}]}

        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=True)}]}
    except urllib.error.HTTPError as exc:
        detail = _scrub(exc.read().decode("utf-8", errors="replace")[:800], secrets)
        return {"isError": True, "content": [{"type": "text", "text": f"Google Play HTTP {exc.code}: {detail}"}]}
    except Exception as exc:
        return {"isError": True, "content": [{"type": "text", "text": f"Google Play error: {_scrub(str(exc), secrets)}"}]}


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
            res: Any = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "signet-google-play", "version": "0.1.0"},
            }
        elif method == "tools/list":
            res = {"tools": TOOLS}
        elif method == "tools/call":
            res = _handle_call(str(params.get("name") or ""), params.get("arguments") or {})
        else:
            sys.stdout.write(
                json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}) + "\n"
            )
            sys.stdout.flush()
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
