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
  - create_bundle_upload_session
  - commit_bundle_edit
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
import platform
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
ALLOWED_UPLOAD_HOSTS = frozenset({"androidpublisher.googleapis.com"})
PLAY_SCOPE = "https://www.googleapis.com/auth/androidpublisher"
DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token"
DEFAULT_REGIONS_VERSION = "2022/02"

# Regions with strictly fixed Google Play buyer currencies under Android Publisher v3,
# including USD-billed markets such as AR (Argentina expects USD, not ARS).
# Call convert_region_prices for the authoritative currency map across all Play regions.
_KNOWN_REGION_CURRENCIES: dict[str, str] = {
    "AR": "USD",
    "EC": "USD",
    "PA": "USD",
    "SV": "USD",
    "US": "USD",
    "AU": "AUD",
    "BR": "BRL",
    "CA": "CAD",
    "CH": "CHF",
    "DK": "DKK",
    "GB": "GBP",
    "HK": "HKD",
    "IN": "INR",
    "JP": "JPY",
    "KR": "KRW",
    "MX": "MXN",
    "NO": "NOK",
    "NZ": "NZD",
    "PL": "PLN",
    "SE": "SEK",
    "SG": "SGD",
    "TW": "TWD",
    "ZA": "ZAR",
    "AT": "EUR",
    "BE": "EUR",
    "CY": "EUR",
    "DE": "EUR",
    "EE": "EUR",
    "ES": "EUR",
    "FI": "EUR",
    "FR": "EUR",
    "GR": "EUR",
    "IE": "EUR",
    "IT": "EUR",
    "LT": "EUR",
    "LU": "EUR",
    "LV": "EUR",
    "MT": "EUR",
    "NL": "EUR",
    "PT": "EUR",
    "SI": "EUR",
    "SK": "EUR",
}

_ISO_DURATION_RE = re.compile(r"^P(?=\d)(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?$")
_ISO_DAYS_ONLY_RE = re.compile(r"^P(\d+)D$")
_REGIONS_VERSION_RE = re.compile(r"^\d{4}/\d{2}$")
_REGION_CODE_RE = re.compile(r"^[A-Z]{2}$")
_CURRENCY_CODE_RE = re.compile(r"^[A-Z]{3}$")


class _GooglePlayHTTPError(Exception):
    """Structured HTTP error preserving scrubbed detail and optional actionable hint."""

    def __init__(self, code: int, detail: str, hint: str = "") -> None:
        super().__init__(f"Google Play HTTP {code}: {detail}")
        self.code = code
        self.detail = detail
        self.hint = hint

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
            "Convert a base price into all Google Play regional prices and required currencies (e.g. AR->USD) via "
            "pricing:convertRegionPrices. Call before upsert_subscription or upsert_subscription_offer to obtain exact "
            "per-region currencies (convertedRegionPrices), fallback pricing (convertedOtherRegionsPrice: usdPrice/eurPrice), "
            "and matching regionVersion.version."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "currency_code": {
                    "type": "string",
                    "description": (
                        "Google Play-supported 3-letter ISO 4217 base currency (prefer USD, GBP, or EUR; "
                        "unsupported/non-merchant currencies like ARS fail with HTTP 400)."
                    ),
                },
                "units": {
                    "type": "string",
                    "description": (
                        "Whole currency units as a non-negative integer or digit string (e.g. '9'; do not pass decimals "
                        "like '9.99'—put fractional units in nanos). Combined price (units + nanos) must be strictly "
                        "positive and meet Google Play's minimum price floor for currency_code."
                    ),
                },
                "nanos": {
                    "type": "integer",
                    "description": "Fractional currency units in billionths (0–999999999, e.g. 990000000 for .99).",
                },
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
            "Upload a signed Android App Bundle (.aab) readable on the Signet Hub host filesystem to Google Play, "
            "optionally assign it to a track (internal, alpha, beta, production), validate, and commit the edit. "
            "If the signed .aab lives on a remote laptop/workstation rather than the Hub host, use "
            "create_bundle_upload_session + curl PUT + commit_bundle_edit instead."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "aab_path": {"type": "string", "description": "Absolute path to the signed .aab file on the Signet Hub host."},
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
                "changes_not_sent_for_review": {
                    "type": "boolean",
                    "description": (
                        "Optional; omit by default. Only set true if Google Play rejects automatic review for this "
                        "app's review state (e.g. after a rejected release); Google Play rejects "
                        "changesNotSentForReview=true with HTTP 400 when changes are sent for review automatically. "
                        "When omitted, commits without it and retries with changesNotSentForReview=true only if Google "
                        "Play requires staging. To stage a release without rolling out, use status='draft' instead."
                    ),
                },
            },
            "required": ["package_name", "aab_path"],
        },
    },
    {
        "name": "create_bundle_upload_session",
        "description": (
            "Initiate a credential-free Google Play resumable upload session for a signed Android App Bundle (.aab) "
            "built on a remote laptop/workstation. Opens a Play edit and returns edit_id plus a single-upload "
            "upload_url on https://androidpublisher.googleapis.com/upload/androidpublisher/v3/... so the agent can "
            "stream the local .aab directly via curl PUT with zero credentials, then finalize with commit_bundle_edit."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "content_length": {
                    "type": "integer",
                    "description": "Optional exact byte size of the signed .aab file (sent as X-Upload-Content-Length).",
                },
            },
            "required": ["package_name"],
        },
    },
    {
        "name": "commit_bundle_edit",
        "description": (
            "Assign an uploaded bundle inside an open Google Play edit (from create_bundle_upload_session) to a track "
            "and commit the edit."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "edit_id": {"type": "string", "description": "Edit ID returned by create_bundle_upload_session."},
                "version_code": {
                    "type": "integer",
                    "description": "Single uploaded bundle versionCode returned by the resumable PUT response.",
                },
                "version_codes": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "Optional list of uploaded bundle versionCode integers (overrides version_code).",
                },
                "track": {"type": "string", "description": "Optional track to assign (internal, alpha, beta, production)."},
                "status": {"type": "string", "description": "Release status when track is set: draft, inProgress, halted, or completed (default: completed for internal, draft otherwise)."},
                "release_name": {"type": "string", "description": "Human-readable release name (e.g. 0.1.6 (212))."},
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
                "changes_not_sent_for_review": {
                    "type": "boolean",
                    "description": "Optional; omit by default so Google Play auto-review rules apply.",
                },
            },
            "required": ["package_name", "edit_id"],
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
                "changes_not_sent_for_review": {
                    "type": "boolean",
                    "description": (
                        "Optional; omit by default. Only set true if Google Play rejects automatic review for this "
                        "app's review state; Google Play rejects changesNotSentForReview=true with HTTP 400 when "
                        "changes are sent for review automatically. When omitted, commits without it and retries with "
                        "changesNotSentForReview=true only if Google Play requires staging. To stage a release without "
                        "submitting, use status='draft' instead."
                    ),
                },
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
                "changes_not_sent_for_review": {
                    "type": "boolean",
                    "description": (
                        "Optional; omit by default. Google Play rejects changesNotSentForReview=true with HTTP 400 "
                        "when changes are sent for review automatically. When omitted, commits without it and retries "
                        "with changesNotSentForReview=true only if Google Play requires staging."
                    ),
                },
            },
            "required": ["package_name", "track", "google_groups"],
        },
    },
    {
        "name": "upsert_subscription",
        "description": (
            "Create/update a Play subscription (listings, basePlans). Use convert_region_prices for regional currencies "
            "(AR->USD) and matching regions_version (default 2022/02)."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string", "description": "Android applicationId."},
                "product_id": {"type": "string", "description": "Subscription product ID (lowercase alnum/underscores, no dots, e.g. rack_pro)."},
                "subscription": {
                    "type": "object",
                    "description": (
                        "Full Subscription resource payload (listings, basePlans, taxAndComplianceSettings). "
                        "Each basePlan regionalConfigs[].price must use the exact currency Google Play expects for that "
                        "region (notably AR, EC, PA, SV expect USD rather than local currency—call convert_region_prices "
                        "first and copy convertedRegionPrices[region].price verbatim) with strictly positive whole units "
                        "+ nanos. otherRegionsConfig.usdPrice must use USD and eurPrice must use EUR."
                    ),
                },
                "regions_version": {
                    "type": "string",
                    "description": "Regions version in YYYY/MM format (default: 2022/02; match regionVersion.version from convert_region_prices).",
                },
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
        "description": (
            "Create/update a subscription offer (1-2 phases: trial, relativeDiscount, or price < pro-rata base plan; "
            "AR->USD). Regional currencies must match Google Play requirements."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string"},
                "product_id": {"type": "string"},
                "base_plan_id": {"type": "string"},
                "offer_id": {"type": "string", "description": "Offer ID (lowercase alnum/hyphens, e.g. free-trial, referral-10-monthly)."},
                "offer": {
                    "type": "object",
                    "description": (
                        "SubscriptionOffer payload (phases, targeting, offerTags, regionalConfigs, otherRegionsConfig). "
                        "Rules: 1–2 phases; each phase regionalConfig sets exactly one of price (>0, matching Play's "
                        "regional currency e.g. AR->USD), relativeDiscount (strictly 0 < x < 1, e.g. 0.1 for 10% off—preferred "
                        "over fixed regional prices to avoid pro-rata/FX rounding 400s), absoluteDiscount (>0), or free ({}, "
                        "min 3 days). Every paid phase price must be strictly below the base plan's pro-rata price for the "
                        "phase duration (base_plan_price * phase_duration / billing_period) and at/above each region's "
                        "minimum price floor. Phase otherRegionsConfig uses otherRegionsPrices or absoluteDiscounts "
                        "({usdPrice, eurPrice}), relativeDiscount, or free."
                    ),
                },
                "regions_version": {
                    "type": "string",
                    "description": "Regions version in YYYY/MM format (default: 2022/02; match regionVersion.version from convert_region_prices).",
                },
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
        "description": (
            "Update Play app details (language, contact email/phone/website); omits changesNotSentForReview unless required."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "package_name": {"type": "string"},
                "default_language": {"type": "string"},
                "contact_email": {"type": "string"},
                "contact_phone": {"type": "string"},
                "contact_website": {"type": "string"},
                "changes_not_sent_for_review": {
                    "type": "boolean",
                    "description": (
                        "Optional; omit by default. Google Play sends app details changes for review automatically and "
                        "rejects changesNotSentForReview=true with HTTP 400 unless the app's review state specifically "
                        "requires staging (e.g. after a rejected release). When omitted, commits without the parameter "
                        "and retries with changesNotSentForReview=true only if Google Play requires staging."
                    ),
                },
            },
            "required": ["package_name"],
        },
    },
    {
        "name": "update_listing",
        "description": (
            "Create or update a localized Google Play store listing (title, shortDescription, fullDescription, video); "
            "omits changesNotSentForReview unless required."
        ),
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
                "changes_not_sent_for_review": {
                    "type": "boolean",
                    "description": (
                        "Optional; omit by default. Google Play rejects changesNotSentForReview=true with HTTP 400 "
                        "when changes are sent for review automatically. Only pass true when the app's review state "
                        "requires staging; when omitted, retries with changesNotSentForReview=true only if Play requires it."
                    ),
                },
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


def _parse_optional_bool(raw: Any, field: str) -> bool | None:
    if raw is None:
        return None
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no", ""):
            return False
    raise ValueError(f"{field} must be a boolean.")


def _validate_regions_version(raw: Any) -> str:
    val = str(raw if raw is not None and str(raw).strip() else DEFAULT_REGIONS_VERSION).strip()
    if not _REGIONS_VERSION_RE.fullmatch(val):
        raise ValueError(
            f"Invalid regions_version '{val}': expected YYYY/MM format (e.g. {DEFAULT_REGIONS_VERSION}; "
            "match regionVersion.version returned by convert_region_prices)."
        )
    return val


def _validate_iso8601_duration(raw: Any, field: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{field} must be a non-empty ISO 8601 duration string (e.g. P7D, P1M, P1Y).")
    val = raw.strip()
    m = _ISO_DURATION_RE.fullmatch(val)
    if not m or all(int(g or 0) == 0 for g in m.groups()):
        raise ValueError(f"{field} must be a valid positive ISO 8601 duration (e.g. P7D, P1W, P1M, P3M, P1Y), got '{val}'.")
    return val


def _validate_region_code(raw: Any, field: str) -> str:
    if not isinstance(raw, str) or not _REGION_CODE_RE.fullmatch(raw.strip()):
        raise ValueError(f"{field} must be a 2-letter uppercase ISO 3166-1 alpha-2 region code (e.g. US, GB, AR).")
    return raw.strip()


def _parse_money_units(raw: Any, field: str, *, required: bool = False) -> tuple[str, int]:
    if raw is None:
        if required:
            raise ValueError(
                f"{field} is required and must be whole currency units as a non-negative integer or digit string "
                "(e.g. '9'; put fractional units in nanos such as 990000000 for .99)."
            )
        return "0", 0
    if isinstance(raw, bool):
        raise ValueError(f"{field} must be a non-negative whole integer, not a boolean.")
    if isinstance(raw, float):
        raise ValueError(
            f"{field} must be whole currency units (integer or digit string), not a float ({raw}); "
            "put fractional units in nanos (e.g. units='9', nanos=990000000 for 9.99)."
        )
    if isinstance(raw, int):
        if raw < 0:
            raise ValueError(f"{field} must be non-negative (got {raw}).")
        return str(raw), raw
    if isinstance(raw, str):
        s = raw.strip()
        if "." in s:
            raise ValueError(
                f"{field} must be whole currency units, not a decimal ('{s}'); "
                "put fractional units in nanos (e.g. units='9', nanos=990000000 for 9.99)."
            )
        if not re.fullmatch(r"\d+", s):
            raise ValueError(f"{field} must be a non-negative integer string (got '{s}').")
        return s, int(s)
    raise ValueError(f"{field} must be a non-negative integer or digit string.")


def _parse_money_nanos(raw: Any, field: str) -> int:
    if raw is None or raw == "":
        return 0
    if isinstance(raw, bool) or isinstance(raw, float):
        raise ValueError(f"{field} must be an integer between 0 and 999999999.")
    if isinstance(raw, str):
        s = raw.strip()
        if not re.fullmatch(r"\d+", s):
            raise ValueError(f"{field} must be an integer between 0 and 999999999 (got '{s}').")
        val = int(s)
    elif isinstance(raw, int):
        val = raw
    else:
        raise ValueError(f"{field} must be an integer between 0 and 999999999.")
    if not (0 <= val < 1_000_000_000):
        raise ValueError(f"{field} must be between 0 and 999999999 (got {val}).")
    return val


def _validate_money(
    money: Any,
    field: str,
    *,
    require_positive: bool = True,
    zero_hint: str = "",
    expected_currency: str | None = None,
    region_code: str | None = None,
) -> tuple[str, int, int]:
    if not isinstance(money, dict):
        raise ValueError(f"{field} must be a Money object ({{currencyCode, units, nanos}}).")
    raw_currency = money.get("currencyCode")
    if not isinstance(raw_currency, str) or not _CURRENCY_CODE_RE.fullmatch(raw_currency.strip()):
        raise ValueError(f"{field}.currencyCode must be a 3-letter uppercase ISO 4217 code (e.g. USD, GBP, EUR).")
    currency = raw_currency.strip()
    if expected_currency and currency != expected_currency:
        if region_code:
            raise ValueError(
                f"{field}: Google Play region '{region_code}' expects currencyCode '{expected_currency}' "
                f"(got '{currency}'). Call convert_region_prices first and copy "
                f"convertedRegionPrices['{region_code}'].price verbatim."
            )
        raise ValueError(f"{field}.currencyCode must be '{expected_currency}' (got '{currency}').")
    _, units_int = _parse_money_units(money.get("units"), f"{field}.units", required=False)
    nanos_int = _parse_money_nanos(money.get("nanos"), f"{field}.nanos")
    if require_positive and units_int == 0 and nanos_int == 0:
        msg = f"{field} must be strictly positive (units > 0 or nanos > 0)."
        if zero_hint:
            msg = f"{msg} {zero_hint}"
        raise ValueError(msg)
    return currency, units_int, nanos_int


def _validate_relative_discount(raw: Any, field: str) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"{field} must be a number strictly between 0 and 1 (e.g. 0.1 for 10% off).")
    val = float(raw)
    if not (0.0 < val < 1.0):
        if 1.0 <= val <= 100.0:
            raise ValueError(
                f"{field} must be a decimal fraction strictly between 0 and 1 "
                f"(e.g. {val / 100.0:g} for {val:g}% off, not {raw})."
            )
        raise ValueError(f"{field} must be strictly between 0 and 1 (got {raw}).")
    return val


def _validate_subscription_payload(pkg: str, product_id: str, sub_body: dict[str, Any]) -> None:
    if not isinstance(sub_body, dict):
        raise ValueError("subscription must be a JSON object.")
    body_pkg = str(sub_body.get("packageName") or "").strip()
    if body_pkg and body_pkg != pkg:
        raise ValueError(f"subscription.packageName '{body_pkg}' does not match package_name '{pkg}'.")
    body_pid = str(sub_body.get("productId") or "").strip()
    if body_pid and body_pid != product_id:
        raise ValueError(f"subscription.productId '{body_pid}' does not match product_id '{product_id}'.")

    base_plans = sub_body.get("basePlans")
    if base_plans is None:
        return
    if not isinstance(base_plans, list):
        raise ValueError("subscription.basePlans must be a list of base plan objects.")
    seen_bp_ids: set[str] = set()
    for idx, bp in enumerate(base_plans):
        if not isinstance(bp, dict):
            raise ValueError(f"subscription.basePlans[{idx}] must be an object.")
        bp_id = str(bp.get("basePlanId") or "").strip()
        bp_label = f"subscription.basePlans[{idx}]" + (f" ({bp_id})" if bp_id else "")
        if bp_id:
            if bp_id in seen_bp_ids:
                raise ValueError(f"Duplicate basePlanId '{bp_id}' in subscription.basePlans.")
            seen_bp_ids.add(bp_id)

        auto_cfg = bp.get("autoRenewingBasePlanType")
        prepaid_cfg = bp.get("prepaidBasePlanType")
        if auto_cfg is not None and prepaid_cfg is not None:
            raise ValueError(f"{bp_label} cannot set both autoRenewingBasePlanType and prepaidBasePlanType.")
        if auto_cfg is not None:
            if not isinstance(auto_cfg, dict):
                raise ValueError(f"{bp_label}.autoRenewingBasePlanType must be an object.")
            for dur_field in ("billingPeriodDuration", "gracePeriodDuration", "accountHoldDuration"):
                if auto_cfg.get(dur_field) is not None:
                    _validate_iso8601_duration(auto_cfg[dur_field], f"{bp_label}.autoRenewingBasePlanType.{dur_field}")
        if prepaid_cfg is not None:
            if not isinstance(prepaid_cfg, dict):
                raise ValueError(f"{bp_label}.prepaidBasePlanType must be an object.")
            if prepaid_cfg.get("billingPeriodDuration") is not None:
                _validate_iso8601_duration(prepaid_cfg["billingPeriodDuration"], f"{bp_label}.prepaidBasePlanType.billingPeriodDuration")

        reg_configs = bp.get("regionalConfigs")
        if reg_configs is not None:
            if not isinstance(reg_configs, list):
                raise ValueError(f"{bp_label}.regionalConfigs must be a list.")
            seen_regions: set[str] = set()
            for r_idx, rc in enumerate(reg_configs):
                if not isinstance(rc, dict):
                    raise ValueError(f"{bp_label}.regionalConfigs[{r_idx}] must be an object.")
                region = _validate_region_code(rc.get("regionCode"), f"{bp_label}.regionalConfigs[{r_idx}].regionCode")
                if region in seen_regions:
                    raise ValueError(f"Duplicate regionCode '{region}' in {bp_label}.regionalConfigs.")
                seen_regions.add(region)
                if rc.get("price") is not None:
                    _validate_money(
                        rc["price"],
                        f"{bp_label}.regionalConfigs[{r_idx}] ({region}).price",
                        require_positive=True,
                        expected_currency=_KNOWN_REGION_CURRENCIES.get(region),
                        region_code=region,
                    )

        other_cfg = bp.get("otherRegionsConfig")
        if other_cfg is not None:
            if not isinstance(other_cfg, dict):
                raise ValueError(f"{bp_label}.otherRegionsConfig must be an object.")
            if other_cfg.get("usdPrice") is not None:
                _validate_money(
                    other_cfg["usdPrice"],
                    f"{bp_label}.otherRegionsConfig.usdPrice",
                    require_positive=True,
                    expected_currency="USD",
                )
            if other_cfg.get("eurPrice") is not None:
                _validate_money(
                    other_cfg["eurPrice"],
                    f"{bp_label}.otherRegionsConfig.eurPrice",
                    require_positive=True,
                    expected_currency="EUR",
                )


def _validate_offer_payload(
    pkg: str,
    product_id: str,
    base_plan_id: str,
    offer_id: str,
    offer_body: dict[str, Any],
) -> None:
    if not isinstance(offer_body, dict):
        raise ValueError("offer must be a JSON object.")
    for body_key, arg_name, expected in (
        ("packageName", "package_name", pkg),
        ("productId", "product_id", product_id),
        ("basePlanId", "base_plan_id", base_plan_id),
        ("offerId", "offer_id", offer_id),
    ):
        actual = str(offer_body.get(body_key) or "").strip()
        if actual and actual != expected:
            raise ValueError(f"offer.{body_key} '{actual}' does not match {arg_name} '{expected}'.")

    targeting = offer_body.get("targeting")
    if targeting is not None:
        if not isinstance(targeting, dict):
            raise ValueError("offer.targeting must be an object.")
        if targeting.get("acquisitionRule") is not None and targeting.get("upgradeRule") is not None:
            raise ValueError("offer.targeting cannot set both acquisitionRule and upgradeRule (mutually exclusive).")

    offer_available_regions: set[str] = set()
    offer_reg_configs = offer_body.get("regionalConfigs")
    if offer_reg_configs is not None:
        if not isinstance(offer_reg_configs, list):
            raise ValueError("offer.regionalConfigs must be a list.")
        seen_offer_regions: set[str] = set()
        for r_idx, rc in enumerate(offer_reg_configs):
            if not isinstance(rc, dict):
                raise ValueError(f"offer.regionalConfigs[{r_idx}] must be an object.")
            region = _validate_region_code(rc.get("regionCode"), f"offer.regionalConfigs[{r_idx}].regionCode")
            if region in seen_offer_regions:
                raise ValueError(f"Duplicate regionCode '{region}' in offer.regionalConfigs.")
            seen_offer_regions.add(region)
            if rc.get("newSubscriberAvailability") is True:
                offer_available_regions.add(region)

    phases = offer_body.get("phases")
    if phases is None:
        return
    if not isinstance(phases, list):
        raise ValueError("offer.phases must be a list of 1 or 2 SubscriptionOfferPhase objects.")
    if not (1 <= len(phases) <= 2):
        raise ValueError(f"offer.phases must contain 1 or 2 phases (Google Play limit), got {len(phases)}.")

    for p_idx, phase in enumerate(phases):
        p_label = f"offer.phases[{p_idx}]"
        if not isinstance(phase, dict):
            raise ValueError(f"{p_label} must be an object.")
        dur = ""
        if phase.get("duration") is not None:
            dur = _validate_iso8601_duration(phase["duration"], f"{p_label}.duration")
        if phase.get("recurrenceCount") is not None:
            rcount = phase["recurrenceCount"]
            if isinstance(rcount, bool) or not isinstance(rcount, int) or rcount < 1:
                raise ValueError(f"{p_label}.recurrenceCount must be a positive integer >= 1 (got {rcount!r}).")

        phase_reg_configs = phase.get("regionalConfigs")
        all_free = False
        has_any_pricing = False
        if phase_reg_configs is not None:
            if not isinstance(phase_reg_configs, list):
                raise ValueError(f"{p_label}.regionalConfigs must be a list.")
            seen_phase_regions: set[str] = set()
            all_free = len(phase_reg_configs) > 0
            has_any_pricing = len(phase_reg_configs) > 0
            for r_idx, rc in enumerate(phase_reg_configs):
                if not isinstance(rc, dict):
                    raise ValueError(f"{p_label}.regionalConfigs[{r_idx}] must be an object.")
                region = _validate_region_code(rc.get("regionCode"), f"{p_label}.regionalConfigs[{r_idx}].regionCode")
                if region in seen_phase_regions:
                    raise ValueError(f"Duplicate regionCode '{region}' in {p_label}.regionalConfigs.")
                seen_phase_regions.add(region)
                pricing_keys = [
                    k for k in ("price", "relativeDiscount", "absoluteDiscount", "free")
                    if k in rc and rc[k] is not None
                ]
                if len(pricing_keys) == 0:
                    raise ValueError(
                        f"{p_label}.regionalConfigs[{r_idx}] ({region}) must set exactly one of: "
                        "price, relativeDiscount, absoluteDiscount, or free."
                    )
                if len(pricing_keys) > 1:
                    raise ValueError(
                        f"{p_label}.regionalConfigs[{r_idx}] ({region}) sets mutually exclusive pricing fields "
                        f"{pricing_keys}; choose exactly one of price, relativeDiscount, absoluteDiscount, or free."
                    )
                mode = pricing_keys[0]
                if mode == "free":
                    if not isinstance(rc["free"], dict):
                        raise ValueError(f"{p_label}.regionalConfigs[{r_idx}] ({region}).free must be an object ({{}}).")
                elif mode == "relativeDiscount":
                    all_free = False
                    _validate_relative_discount(
                        rc["relativeDiscount"],
                        f"{p_label}.regionalConfigs[{r_idx}] ({region}).relativeDiscount",
                    )
                elif mode == "price":
                    all_free = False
                    _validate_money(
                        rc["price"],
                        f"{p_label}.regionalConfigs[{r_idx}] ({region}).price",
                        require_positive=True,
                        zero_hint="For a free trial phase, use {'free': {}} instead of a 0 price.",
                        expected_currency=_KNOWN_REGION_CURRENCIES.get(region),
                        region_code=region,
                    )
                elif mode == "absoluteDiscount":
                    all_free = False
                    _validate_money(
                        rc["absoluteDiscount"],
                        f"{p_label}.regionalConfigs[{r_idx}] ({region}).absoluteDiscount",
                        require_positive=True,
                        expected_currency=_KNOWN_REGION_CURRENCIES.get(region),
                        region_code=region,
                    )

            if offer_available_regions:
                missing = sorted(offer_available_regions - seen_phase_regions)
                if missing:
                    sample = ", ".join(missing[:10]) + ("..." if len(missing) > 10 else "")
                    raise ValueError(
                        f"{p_label}.regionalConfigs is missing pricing configs for regions enabled in "
                        f"offer.regionalConfigs: [{sample}]."
                    )

        orc = phase.get("otherRegionsConfig")
        if orc is not None:
            if not isinstance(orc, dict):
                raise ValueError(f"{p_label}.otherRegionsConfig must be an object.")
            if "price" in orc and "otherRegionsPrices" not in orc:
                raise ValueError(
                    f"{p_label}.otherRegionsConfig uses 'otherRegionsPrices' ({{'usdPrice': ..., 'eurPrice': ...}}), not 'price'."
                )
            if "absoluteDiscount" in orc and "absoluteDiscounts" not in orc:
                raise ValueError(
                    f"{p_label}.otherRegionsConfig uses 'absoluteDiscounts' ({{'usdPrice': ..., 'eurPrice': ...}}), "
                    "not 'absoluteDiscount'."
                )
            if ("usdPrice" in orc or "eurPrice" in orc) and "otherRegionsPrices" not in orc and "absoluteDiscounts" not in orc:
                raise ValueError(
                    f"{p_label}.otherRegionsConfig must wrap usdPrice/eurPrice inside 'otherRegionsPrices' or "
                    "'absoluteDiscounts' (unlike basePlan.otherRegionsConfig)."
                )
            if orc:
                orc_keys = [
                    k for k in ("otherRegionsPrices", "relativeDiscount", "absoluteDiscounts", "free")
                    if k in orc and orc[k] is not None
                ]
                if len(orc_keys) > 1:
                    raise ValueError(
                        f"{p_label}.otherRegionsConfig sets mutually exclusive pricing fields {orc_keys}; "
                        "choose at most one of otherRegionsPrices, relativeDiscount, absoluteDiscounts, or free."
                    )
                if "relativeDiscount" in orc_keys:
                    all_free = False
                    _validate_relative_discount(orc["relativeDiscount"], f"{p_label}.otherRegionsConfig.relativeDiscount")
                elif "free" in orc_keys:
                    if not isinstance(orc["free"], dict):
                        raise ValueError(f"{p_label}.otherRegionsConfig.free must be an object ({{}}).")
                    if not has_any_pricing:
                        all_free = True
                elif "otherRegionsPrices" in orc_keys or "absoluteDiscounts" in orc_keys:
                    all_free = False
                    k = orc_keys[0]
                    sub = orc[k]
                    if not isinstance(sub, dict):
                        raise ValueError(f"{p_label}.otherRegionsConfig.{k} must be an object ({{usdPrice, eurPrice}}).")
                    if sub.get("usdPrice") is None and sub.get("eurPrice") is None:
                        raise ValueError(f"{p_label}.otherRegionsConfig.{k} must include usdPrice and/or eurPrice.")
                    if sub.get("usdPrice") is not None:
                        _validate_money(
                            sub["usdPrice"],
                            f"{p_label}.otherRegionsConfig.{k}.usdPrice",
                            require_positive=True,
                            expected_currency="USD",
                        )
                    if sub.get("eurPrice") is not None:
                        _validate_money(
                            sub["eurPrice"],
                            f"{p_label}.otherRegionsConfig.{k}.eurPrice",
                            require_positive=True,
                            expected_currency="EUR",
                        )

        if all_free and dur:
            dm = _ISO_DAYS_ONLY_RE.fullmatch(dur)
            if dm and int(dm.group(1)) < 3:
                raise ValueError(
                    f"{p_label}: Google Play free trial duration '{dur}' must be at least 3 days (e.g. P3D or P7D)."
                )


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


def _validate_play_upload_url(url: str) -> str:
    s = str(url or "").strip()
    parsed = urllib.parse.urlparse(s)
    if (
        parsed.scheme != "https"
        or parsed.hostname not in ALLOWED_UPLOAD_HOSTS
        or not parsed.path.startswith("/upload/androidpublisher/v3/")
    ):
        raise RuntimeError(
            f"Unexpected Google Play upload Location URL host/path: {parsed.scheme}://{parsed.netloc}{parsed.path}"
        )
    return s


def _api_request_with_headers(
    method: str,
    path: str,
    *,
    query: dict[str, Any] | None = None,
    body: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
    content_type: str | None = None,
    extra_headers: dict[str, str] | None = None,
    base_url: str = API_BASE,
    timeout: int = 60,
    token: str | None = None,
) -> tuple[int, dict[str, str], Any]:
    if token is None:
        token, _ = _resolve_bearer_token()
    url = path if path.startswith("https://") else base_url + (path if path.startswith("/") else "/" + path)
    if query:
        filtered = {k: ("true" if v is True else "false" if v is False else str(v)) for k, v in query.items() if v is not None and v != ""}
        if filtered:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urllib.parse.urlencode(filtered)}"

    headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
    if extra_headers:
        headers.update(extra_headers)
    data: bytes | None = None
    if raw_body is not None:
        data = raw_body
        headers["Content-Type"] = content_type or "application/octet-stream"
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = content_type or "application/json"

    resp = _HTTP_POOL.request(url, method=method, headers=headers, body=data, timeout=timeout)
    raw_headers = getattr(resp, "headers", None)
    resp_headers = {str(k).lower(): str(v) for k, v in (raw_headers.items() if hasattr(raw_headers, "items") else [])}
    text = resp.body.decode("utf-8", errors="replace").strip()
    parsed: Any = {"ok": True, "status": resp.status} if not text else json.loads(text)
    return resp.status, resp_headers, parsed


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
    _, _, parsed = _api_request_with_headers(
        method,
        path,
        query=query,
        body=body,
        raw_body=raw_body,
        content_type=content_type,
        base_url=base_url,
        timeout=timeout,
        token=token,
    )
    return parsed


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


def _extract_http_error_body(exc: urllib.error.HTTPError) -> str:
    cached = getattr(exc, "_signet_body_text", None)
    if cached is not None:
        return str(cached)
    try:
        raw = exc.read()
    except Exception:
        raw = b""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw or "")
    try:
        setattr(exc, "_signet_body_text", text)
    except Exception:
        pass
    return text


def _is_changes_not_sent_for_review_forbidden_error(detail: str) -> bool:
    low = detail.lower()
    return (
        "changesnotsentforreview" in low
        and "cannot be sent for review automatically" not in low
        and ("must not be set" in low or "sent for review automatically" in low)
    )


def _is_changes_not_sent_for_review_required_error(detail: str) -> bool:
    low = detail.lower()
    return "changesnotsentforreview" in low and (
        "cannot be sent for review automatically" in low
        or "set the query parameter changesnotsentforreview to true" in low
        or "changesnotsentforreview to true" in low
    )


def _build_http_400_hint(tool_name: str, detail: str) -> str:
    if _is_changes_not_sent_for_review_forbidden_error(detail):
        return (
            "Google Play sends changes for review automatically for this app and rejects "
            "changesNotSentForReview=true. Retry without changes_not_sent_for_review "
            "(or for track releases, use status='draft' to stage without submitting for review)."
        )
    if _is_changes_not_sent_for_review_required_error(detail):
        return (
            "This app's Play Console review state requires staging without automatic review. "
            "Retry with changes_not_sent_for_review=true (or omit it to auto-stage), then submit "
            "for review in Google Play Console."
        )

    low = detail.lower()
    if tool_name == "convert_region_prices":
        return (
            "Pass a strictly positive price in a Google Play-supported merchant base currency "
            "(prefer USD, GBP, or EUR) at or above Google Play's minimum price floor (typically >= 0.50 USD "
            "equivalent). Do not convert tiny pro-rata discounted amounts below the floor—use relativeDiscount "
            "on offers instead. Copy the returned convertedRegionPrices (which use USD for regions like AR), "
            "convertedOtherRegionsPrice, and regionVersion.version into subscription/offer payloads."
        )

    if tool_name in ("upsert_subscription", "upsert_subscription_offer"):
        hints: list[str] = []
        currency_hit = (
            any(kw in low for kw in ("currency", "region", "country", "regionsversion"))
            or bool(re.search(r"\b(ars|usd|eur)\b", low))
        )
        prorata_hit = any(
            kw in low
            for kw in (
                "pro-rata",
                "prorata",
                "prorated",
                "offer",
                "phase",
                "discount",
                "base plan",
                "baseplan",
                "minimum",
                "maximum",
                "lower",
                "higher",
                "exceed",
                "price",
            )
        )
        if currency_hit:
            hints.append(
                "Regional currency or regionsVersion mismatch: several Google Play regions (such as AR, EC, PA, SV) "
                "require USD rather than local currency. Call convert_region_prices first, copy "
                "convertedRegionPrices[region].price verbatim into regionalConfigs and convertedOtherRegionsPrice "
                "into otherRegionsConfig, and pass the returned regionVersion.version as regions_version."
            )
        if tool_name == "upsert_subscription_offer" and prorata_hit:
            hints.append(
                "Offer phase pricing constraint: Google Play requires every paid offer phase price to be strictly "
                "below the parent base plan's pro-rata price for the phase duration "
                "(base_plan_price * phase_duration / billing_period) and at or above each region's minimum price floor. "
                "Converted fixed prices can round above the pro-rata cap or below regional floors—prefer "
                "relativeDiscount (strictly 0 < x < 1, e.g. 0.1 for 10% off) for percentage discounts, or "
                "{'free': {}} for free trials (min 3 days)."
            )
        elif tool_name == "upsert_subscription" and prorata_hit and not currency_hit:
            hints.append(
                "Base plan pricing constraint: each regional price must be within Google Play's per-region min/max "
                "bounds and consistent with any existing active offers (lowering a base plan below an active offer's "
                "pro-rata price is rejected until offers are updated first)."
            )
        if not hints:
            if tool_name == "upsert_subscription":
                hints.append(
                    "Verify regional currencies match Google Play's requirements via convert_region_prices "
                    "(notably AR expects USD, not ARS), regions_version matches regionVersion.version, and all "
                    "Money prices use strictly positive whole units + nanos."
                )
            else:
                hints.append(
                    "Verify 1–2 offer phases, mutually exclusive phase pricing (price, relativeDiscount in (0,1), "
                    "absoluteDiscount, or free), exact Google Play regional currencies (e.g. AR expects USD), and "
                    "that paid phase prices stay strictly below the base plan's pro-rata price and above regional floors."
                )
        return " ".join(hints)

    return ""


def _commit_edit(
    package_name: str,
    edit_id: str,
    token: str,
    changes_not_sent_for_review: bool | None = None,
    *,
    auto_omit_if_forbidden: bool = False,
) -> dict[str, Any]:
    pkg = urllib.parse.quote(package_name, safe="")
    eid = urllib.parse.quote(edit_id, safe="")
    _api_request("POST", f"/applications/{pkg}/edits/{eid}:validate", body={}, token=token)
    commit_path = f"/applications/{pkg}/edits/{eid}:commit"
    send_flag = changes_not_sent_for_review is True
    q = {"changesNotSentForReview": True} if send_flag else None
    try:
        return _api_request("POST", commit_path, query=q, body={}, token=token)
    except urllib.error.HTTPError as exc:
        if exc.code != 400:
            raise
        detail = _extract_http_error_body(exc)
        if send_flag and _is_changes_not_sent_for_review_forbidden_error(detail):
            if auto_omit_if_forbidden:
                return _api_request("POST", commit_path, query=None, body={}, token=token)
            raise _GooglePlayHTTPError(
                400,
                detail,
                hint=_build_http_400_hint("commit_edit", detail),
            ) from exc
        if not send_flag and _is_changes_not_sent_for_review_required_error(detail):
            if changes_not_sent_for_review is None:
                return _api_request(
                    "POST",
                    commit_path,
                    query={"changesNotSentForReview": True},
                    body={},
                    token=token,
                )
            raise _GooglePlayHTTPError(
                400,
                detail,
                hint=_build_http_400_hint("commit_edit", detail),
            ) from exc
        raise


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
            show_archived = _parse_optional_bool(args.get("show_archived"), "show_archived") is True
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
            if not _CURRENCY_CODE_RE.fullmatch(currency):
                raise ValueError("currency_code must be a 3-letter ISO 4217 code (e.g. GBP, USD, EUR).")
            units, units_int = _parse_money_units(args.get("units"), "units", required=True)
            nanos = _parse_money_nanos(args.get("nanos"), "nanos")
            if units_int == 0 and nanos == 0:
                raise ValueError(
                    "convert_region_prices requires a strictly positive price (units > 0 or nanos > 0); "
                    "for free offer phases use {'free': {}} instead."
                )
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
                parent = aab_path.parent
                if parent.is_dir():
                    try:
                        existing_aabs = sorted(
                            (p for p in parent.iterdir() if p.is_file() and p.suffix.lower() == ".aab"),
                            key=lambda p: p.stat().st_mtime,
                            reverse=True,
                        )[:10]
                    except OSError:
                        existing_aabs = []
                    if existing_aabs:
                        names = ", ".join(p.name for p in existing_aabs)
                        raise ValueError(
                            f"aab_path must point to an existing .aab file: {aab_path}. "
                            f"Existing .aab files in {parent}: {names}"
                        )
                    raise ValueError(
                        f"aab_path must point to an existing .aab file: {aab_path} "
                        f"(no .aab files found in {parent})."
                    )
                raise ValueError(
                    f"aab_path must point to an existing .aab file on the Signet Hub host ({platform.system()}): {aab_path} "
                    "(parent directory does not exist on this host). If the signed .aab lives on a remote laptop/workstation, "
                    "use create_bundle_upload_session + curl PUT + commit_bundle_edit to upload it directly to Google Play without exposing credentials."
                )
            aab_bytes = aab_path.read_bytes()
            if len(aab_bytes) < 4 or aab_bytes[:2] != b"PK":
                raise ValueError("aab_path does not appear to be a valid ZIP/AAB archive.")
            cnr = _parse_optional_bool(args.get("changes_not_sent_for_review"), "changes_not_sent_for_review")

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
                    changes_not_sent_for_review=cnr,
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

        elif name == "create_bundle_upload_session":
            extra_headers = {"X-Upload-Content-Type": "application/octet-stream"}
            content_length: int | None = None
            if args.get("content_length") is not None:
                content_length = int(args["content_length"])
                if content_length <= 0:
                    raise ValueError("content_length must be a positive integer.")
                extra_headers["X-Upload-Content-Length"] = str(content_length)
            edit_id = _open_edit(pkg, token)
            try:
                http_status, resp_headers, _ = _api_request_with_headers(
                    "POST",
                    f"/applications/{pkg_q}/edits/{urllib.parse.quote(edit_id, safe='')}/bundles",
                    query={"uploadType": "resumable"},
                    body={},
                    content_type="application/json; charset=UTF-8",
                    extra_headers=extra_headers,
                    base_url=UPLOAD_BASE,
                    timeout=60,
                    token=token,
                )
                upload_url = resp_headers.get("location", "").strip()
                if not upload_url:
                    raise RuntimeError(
                        f"Google Play resumable upload init returned HTTP {http_status} without a Location URL."
                    )
                upload_url = _validate_play_upload_url(upload_url)
            except Exception:
                _delete_edit_quietly(pkg, edit_id, token)
                raise
            data = {
                "package_name": pkg,
                "edit_id": edit_id,
                "upload_url": upload_url,
                "content_length": content_length,
                "next_step": (
                    f"1) Stream your local signed .aab directly with: "
                    f"curl -sS -X PUT -H 'Content-Type: application/octet-stream' --upload-file '/abs/path/to/app.aab' '{upload_url}' "
                    "(no OAuth header required; response JSON contains versionCode). "
                    f"2) Finalize by calling commit_bundle_edit(package_name='{pkg}', edit_id='{edit_id}', version_code=<versionCode>, track='internal', ...)."
                ),
            }

        elif name == "commit_bundle_edit":
            edit_id = _validate_id(args.get("edit_id"), "edit_id")
            cnr = _parse_optional_bool(args.get("changes_not_sent_for_review"), "changes_not_sent_for_review")
            track_raw = str(args.get("track") or "").strip()
            track = _validate_id(track_raw, "track") if track_raw else ""
            raw_vcs = args.get("version_codes")
            version_codes: list[int] = []
            if isinstance(raw_vcs, list) and raw_vcs:
                version_codes = [int(v) for v in raw_vcs]
            elif args.get("version_code") is not None:
                version_codes = [int(args["version_code"])]
            release: dict[str, Any] | None = None
            if track:
                if not version_codes:
                    raise ValueError("version_code or version_codes is required when track is set.")
                default_status = "completed" if track == "internal" else "draft"
                status = str(args.get("status") or default_status).strip()
                release = _build_release_object(
                    version_codes=version_codes,
                    status=status,
                    release_name=str(args.get("release_name") or "").strip(),
                    release_notes=args.get("release_notes"),
                    user_fraction=args.get("user_fraction"),
                )
            track_res = None
            if track and release is not None:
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
                changes_not_sent_for_review=cnr,
            )
            data = {
                "package_name": pkg,
                "edit_id": edit_id,
                "track": track_res,
                "commit": commit_res,
            }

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
            cnr = _parse_optional_bool(args.get("changes_not_sent_for_review"), "changes_not_sent_for_review")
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
                    changes_not_sent_for_review=cnr,
                )
                data = {"package_name": pkg, "track": track_res, "commit": commit_res}
            except Exception:
                _delete_edit_quietly(pkg, edit_id, token)
                raise

        elif name == "update_testers":
            track = _validate_id(args.get("track"), "track")
            groups = [str(g).strip() for g in (args.get("google_groups") or []) if str(g).strip()]
            cnr = _parse_optional_bool(args.get("changes_not_sent_for_review"), "changes_not_sent_for_review")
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
                    changes_not_sent_for_review=cnr,
                    auto_omit_if_forbidden=True,
                )
                data = {"package_name": pkg, "track": track, "testers": testers_res, "commit": commit_res}
            except Exception:
                _delete_edit_quietly(pkg, edit_id, token)
                raise

        elif name == "upsert_subscription":
            product_id = _validate_id(args.get("product_id"), "product_id")
            if "." in product_id:
                raise ValueError("Google Play subscription product_id cannot contain dots (use underscores, e.g. rack_pro).")
            raw_sub = args.get("subscription")
            if raw_sub is None:
                sub_body: dict[str, Any] = {}
            elif isinstance(raw_sub, dict):
                sub_body = dict(raw_sub)
            else:
                raise ValueError("subscription must be a JSON object.")
            _validate_subscription_payload(pkg, product_id, sub_body)
            sub_body.setdefault("packageName", pkg)
            sub_body.setdefault("productId", product_id)
            regions_version = _validate_regions_version(args.get("regions_version"))
            update_mask = str(args.get("update_mask") or "listings,basePlans,taxAndComplianceSettings").strip()
            allow_missing_parsed = _parse_optional_bool(args.get("allow_missing"), "allow_missing")
            allow_missing = True if allow_missing_parsed is None else allow_missing_parsed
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
            raw_offer = args.get("offer")
            if raw_offer is None:
                offer_body: dict[str, Any] = {}
            elif isinstance(raw_offer, dict):
                offer_body = dict(raw_offer)
            else:
                raise ValueError("offer must be a JSON object.")
            _validate_offer_payload(pkg, product_id, base_plan_id, offer_id, offer_body)
            offer_body.setdefault("packageName", pkg)
            offer_body.setdefault("productId", product_id)
            offer_body.setdefault("basePlanId", base_plan_id)
            offer_body.setdefault("offerId", offer_id)
            regions_version = _validate_regions_version(args.get("regions_version"))
            update_mask = str(args.get("update_mask") or "phases,targeting,offerTags,regionalConfigs,otherRegionsConfig").strip()
            allow_missing_parsed = _parse_optional_bool(args.get("allow_missing"), "allow_missing")
            allow_missing = True if allow_missing_parsed is None else allow_missing_parsed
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
            cnr = _parse_optional_bool(args.get("changes_not_sent_for_review"), "changes_not_sent_for_review")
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
                    changes_not_sent_for_review=cnr,
                    auto_omit_if_forbidden=True,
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
            cnr = _parse_optional_bool(args.get("changes_not_sent_for_review"), "changes_not_sent_for_review")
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
                    changes_not_sent_for_review=cnr,
                )
                data = {"package_name": pkg, "listing": listing_res, "commit": commit_res}
            except Exception:
                _delete_edit_quietly(pkg, edit_id, token)
                raise

        else:
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown Google Play tool: {name}"}]}

        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=True)}]}
    except _GooglePlayHTTPError as exc:
        detail = _scrub(exc.detail[:800], secrets)
        hint = exc.hint or (_build_http_400_hint(name, detail) if exc.code == 400 else "")
        msg = f"Google Play HTTP {exc.code}: {detail}"
        if hint:
            msg = f"{msg}\nHint: {hint}"
        return {"isError": True, "content": [{"type": "text", "text": msg}]}
    except urllib.error.HTTPError as exc:
        detail = _scrub(_extract_http_error_body(exc)[:800], secrets)
        hint = _build_http_400_hint(name, detail) if exc.code == 400 else ""
        msg = f"Google Play HTTP {exc.code}: {detail}"
        if hint:
            msg = f"{msg}\nHint: {hint}"
        return {"isError": True, "content": [{"type": "text", "text": msg}]}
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
