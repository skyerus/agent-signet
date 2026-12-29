#!/usr/bin/env python3
"""
Zero-dependency Instagram Graph API stdio MCP server hosted inside Agent Signet.

Supports both official Meta Instagram API authentication surfaces strictly inside
the Hub Vault environment (agent sandboxes never see credentials):
  1. Instagram API with Instagram Login (`https://graph.instagram.com`, tokens
     generated via Instagram Login OAuth or Meta App Dashboard "Generate token",
     typically prefixed `IG...`; no Facebook Page required).
  2. Instagram API with Facebook Login for Business (`https://graph.facebook.com`,
     tokens typically prefixed `EAA...`, supporting direct binary `rupload.facebook.com`
     resumable Reel uploads when paired with a linked Facebook Page).

Read-only tools (`readOnlyHint: True`):
  - get_account_profile
  - list_media
  - get_media
  - get_media_insights
  - get_account_insights
  - get_publishing_limit
  - get_container_status
  - list_comments
  - list_comment_replies
  - list_conversations
  - get_conversation_messages

Mutating tools (`readOnlyHint: False`):
  - create_media_container
  - upload_resumable_video
  - publish_media_container
  - publish_reel
  - reply_to_comment
  - create_comment
  - set_comment_visibility
  - delete_comment (destructiveHint: True)
  - send_message
  - send_private_reply
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any

from agent_signet.http_pool import HTTPConnectionPool

_HTTP_POOL = HTTPConnectionPool(max_per_host=4, idle_ttl_seconds=60.0)

DEFAULT_API_VERSION = "v22.0"
INSTAGRAM_GRAPH_BASE = "https://graph.instagram.com"
FACEBOOK_GRAPH_BASE = "https://graph.facebook.com"
ALLOWED_API_BASES = frozenset({INSTAGRAM_GRAPH_BASE, FACEBOOK_GRAPH_BASE})
RUPLOAD_HOST = "rupload.facebook.com"

DEFAULT_PROFILE_FIELDS = (
    "id,user_id,username,name,account_type,biography,website,"
    "followers_count,follows_count,media_count,profile_picture_url"
)
DEFAULT_FACEBOOK_PROFILE_FIELDS = (
    "id,username,name,biography,website,"
    "followers_count,follows_count,media_count,profile_picture_url"
)
DEFAULT_MEDIA_FIELDS = (
    "id,caption,media_type,media_product_type,permalink,timestamp,"
    "thumbnail_url,media_url,like_count,comments_count,shortcode,username"
)
DEFAULT_REEL_METRICS = (
    "views,reach,likes,comments,shares,saved,total_interactions,"
    "ig_reels_avg_watch_time,ig_reels_video_view_total_time"
)
DEFAULT_POST_METRICS = "views,reach,likes,comments,shares,saved,total_interactions"
DEFAULT_STORY_METRICS = "views,reach,replies,shares,total_interactions"
DEFAULT_ACCOUNT_METRICS = "reach,views,accounts_engaged,total_interactions"
DEFAULT_COMMENT_FIELDS = "id,text,username,timestamp,like_count,hidden,from"

_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_VERSION_RE = re.compile(r"^v\d+\.\d+$")
_FIELD_LIST_RE = re.compile(r"^[A-Za-z0-9_,{}\(\)\s.-]+$")
_IDENTITY_CACHE: dict[str, dict[str, str]] = {}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "get_account_profile",
        "description": (
            "Read Instagram Professional account profile details (id, user_id, username, name, "
            "account_type, followers_count, follows_count, media_count, biography, website)."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "ig_user_id": {
                    "type": "string",
                    "description": "Optional Instagram Professional account ID. Omit to auto-resolve from the connected token.",
                },
                "fields": {
                    "type": "string",
                    "description": "Optional comma-separated Graph API fields override.",
                },
            },
        },
    },
    {
        "name": "list_media",
        "description": "List recent Instagram posts and Reels on the connected account with captions, permalinks, timestamps, and counts.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "ig_user_id": {"type": "string", "description": "Optional IG user ID (auto-resolved if omitted)."},
                "limit": {"type": "integer", "description": "Max items per page (1-100, default 25)."},
                "after": {"type": "string", "description": "Pagination cursor from paging.cursors.after."},
                "fields": {"type": "string", "description": "Optional comma-separated media fields."},
            },
        },
    },
    {
        "name": "get_media",
        "description": "Fetch full metadata for a single Instagram media object (Reel, image, carousel, or story) by media_id.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "media_id": {"type": "string", "description": "Instagram media ID."},
                "fields": {"type": "string", "description": "Optional comma-separated fields override."},
            },
            "required": ["media_id"],
        },
    },
    {
        "name": "get_media_insights",
        "description": (
            "Fetch Instagram performance insights for a Reel, feed post, carousel, or story "
            "(views, reach, likes, comments, shares, saved, total_interactions, and for Reels "
            "ig_reels_avg_watch_time / ig_reels_video_view_total_time with automatic seconds conversion)."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "media_id": {"type": "string", "description": "Instagram media ID."},
                "metrics": {
                    "type": "string",
                    "description": (
                        "Optional comma-separated metric list. Defaults automatically based on media_product_type "
                        "(REELS vs FEED vs STORY)."
                    ),
                },
                "media_product_type": {
                    "type": "string",
                    "description": "Optional hint ('REELS', 'FEED', 'STORY') to choose default metrics without an extra lookup.",
                },
            },
            "required": ["media_id"],
        },
    },
    {
        "name": "get_account_insights",
        "description": "Fetch account-level Instagram insights (reach, views, accounts_engaged, total_interactions, follows_and_unfollows, profile_links_taps).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "ig_user_id": {"type": "string", "description": "Optional IG user ID (auto-resolved if omitted)."},
                "metrics": {
                    "type": "string",
                    "description": f"Comma-separated metric names (default: '{DEFAULT_ACCOUNT_METRICS}').",
                },
                "period": {
                    "type": "string",
                    "description": "Aggregation period: 'day', 'week', 'days_28', or 'lifetime' (default 'day').",
                },
                "metric_type": {
                    "type": "string",
                    "description": "Optional metric_type ('total_value' or 'time_series').",
                },
                "timeframe": {
                    "type": "string",
                    "description": "Optional timeframe (e.g. 'last_14_days', 'last_30_days', 'last_90_days').",
                },
                "since": {"type": "string", "description": "Optional start Unix timestamp or YYYY-MM-DD."},
                "until": {"type": "string", "description": "Optional end Unix timestamp or YYYY-MM-DD."},
                "breakdown": {"type": "string", "description": "Optional breakdown dimension (e.g. 'media_product_type')."},
            },
        },
    },
    {
        "name": "get_publishing_limit",
        "description": "Check Instagram's rolling 24-hour API publishing quota usage and cap (content_publishing_limit).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "ig_user_id": {"type": "string", "description": "Optional IG user ID (auto-resolved if omitted)."},
            },
        },
    },
    {
        "name": "get_container_status",
        "description": "Check Instagram media container processing status_code (EXPIRED, ERROR, FINISHED, IN_PROGRESS, PUBLISHED) for an unpublished container.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "container_id": {"type": "string", "description": "Media container creation_id returned by create_media_container."},
            },
            "required": ["container_id"],
        },
    },
    {
        "name": "list_comments",
        "description": "List comments on an Instagram post or Reel (id, text, username, timestamp, like_count, hidden).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "media_id": {"type": "string", "description": "Instagram media ID."},
                "limit": {"type": "integer", "description": "Max comments to return (1-100, default 50)."},
                "after": {"type": "string", "description": "Pagination cursor."},
                "fields": {"type": "string", "description": "Optional comma-separated comment fields."},
            },
            "required": ["media_id"],
        },
    },
    {
        "name": "list_comment_replies",
        "description": "List replies under a specific Instagram comment.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "comment_id": {"type": "string", "description": "Instagram comment ID."},
                "limit": {"type": "integer", "description": "Max replies to return (1-100, default 50)."},
                "after": {"type": "string", "description": "Pagination cursor."},
            },
            "required": ["comment_id"],
        },
    },
    {
        "name": "list_conversations",
        "description": "List Instagram Direct Message conversations on the connected account (requires instagram_business_manage_messages).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "ig_user_id": {"type": "string", "description": "Optional IG user ID (auto-resolved if omitted)."},
                "limit": {"type": "integer", "description": "Max conversations to return (1-50, default 20)."},
                "user_id": {"type": "string", "description": "Optional recipient Instagram-scoped user ID filter."},
            },
        },
    },
    {
        "name": "get_conversation_messages",
        "description": "List messages inside a specific Instagram DM conversation thread.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "conversation_id": {"type": "string", "description": "Instagram conversation ID."},
                "limit": {"type": "integer", "description": "Max messages to return (1-50, default 25)."},
            },
            "required": ["conversation_id"],
        },
    },
    {
        "name": "create_media_container",
        "description": (
            "Create an unpublished Instagram media container (REELS, IMAGE, STORIES, CAROUSEL, or VIDEO). "
            "Instagram Login accounts (graph.instagram.com) require a public HTTPS video_url/image_url; "
            "direct binary Reel uploads (upload_type='resumable' + upload_resumable_video) are only supported "
            "on Facebook Login for Business tokens (graph.facebook.com)."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "ig_user_id": {"type": "string", "description": "Optional IG user ID (auto-resolved if omitted)."},
                "media_type": {
                    "type": "string",
                    "description": "Media type: 'REELS', 'IMAGE', 'STORIES', 'CAROUSEL', or 'VIDEO' (default 'REELS' if video_url/resumable else 'IMAGE').",
                },
                "video_url": {"type": "string", "description": "Public HTTPS URL of the MP4/MOV video (required for REELS/VIDEO on Instagram Login graph.instagram.com accounts)."},
                "image_url": {"type": "string", "description": "Public HTTPS URL of the JPEG image."},
                "caption": {"type": "string", "description": "Post or Reel caption (preserves paragraph breaks)."},
                "cover_url": {"type": "string", "description": "Public HTTPS URL of custom Reel cover JPEG."},
                "thumb_offset": {"type": "integer", "description": "Millisecond offset into video for Reel thumbnail if cover_url is omitted."},
                "share_to_feed": {"type": "boolean", "description": "Show Reel on main profile grid as well as Reels tab (default true for Reels)."},
                "audio_name": {"type": "string", "description": "Optional custom original audio label for a Reel."},
                "collaborators": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional collaborator Instagram usernames (without @).",
                },
                "location_id": {"type": "string", "description": "Optional Facebook Page location ID."},
                "children": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Child container IDs for media_type='CAROUSEL'.",
                },
                "is_carousel_item": {"type": "boolean", "description": "Set true when creating a child container for a carousel."},
                "alt_text": {"type": "string", "description": "Optional alt text for image posts."},
                "upload_type": {"type": "string", "description": "Set 'resumable' (Facebook Login graph.facebook.com tokens only) to initialize a rupload.facebook.com binary upload session."},
                "trial_params": {
                    "type": "object",
                    "description": "Optional Trial Reels object, e.g. {'graduation_strategy': 'MANUAL' or 'SS_PERFORMANCE'}.",
                },
            },
        },
    },
    {
        "name": "upload_resumable_video",
        "description": (
            "Upload a local MP4/MOV video file for an Instagram Reel directly to a Meta rupload.facebook.com "
            "resumable upload URI returned by create_media_container(upload_type='resumable')."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "upload_uri": {"type": "string", "description": "Resumable upload URI on https://rupload.facebook.com/..."},
                "local_video_path": {"type": "string", "description": "Absolute local path to the MP4/MOV file."},
                "offset": {"type": "integer", "description": "Byte offset for chunked/resumed transfer (default 0)."},
            },
            "required": ["upload_uri", "local_video_path"],
        },
    },
    {
        "name": "publish_media_container",
        "description": "Publish a finished Instagram media container (creation_id) live to the account.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "creation_id": {"type": "string", "description": "Container ID with status_code=FINISHED."},
                "ig_user_id": {"type": "string", "description": "Optional IG user ID (auto-resolved if omitted)."},
            },
            "required": ["creation_id"],
        },
    },
    {
        "name": "publish_reel",
        "description": (
            "End-to-end Instagram Reel publisher: creates the REELS container, polls container status until FINISHED, "
            "optionally publishes live via media_publish, and returns the live media ID and permalink. "
            "Requires a public HTTPS `video_url` for all Instagram Login (graph.instagram.com) accounts and remote "
            "agents; `local_video_path` (resumable upload) works ONLY for Facebook Login (graph.facebook.com) "
            "accounts when the file exists on the Hub host itself."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "ig_user_id": {"type": "string", "description": "Optional IG user ID (auto-resolved if omitted)."},
                "video_url": {
                    "type": "string",
                    "description": "Public HTTPS URL to the Reel MP4/MOV (required for Instagram Login graph.instagram.com accounts and remote callers).",
                },
                "local_video_path": {
                    "type": "string",
                    "description": (
                        "Optional absolute MP4/MOV path on the Hub host (Facebook Login graph.facebook.com tokens only; "
                        "not supported on Instagram Login accounts or remote laptop paths — pass video_url instead)."
                    ),
                },
                "caption": {"type": "string", "description": "Exact Reel caption text."},
                "cover_url": {"type": "string", "description": "Optional public HTTPS URL for custom cover image."},
                "thumb_offset": {"type": "integer", "description": "Optional thumbnail offset in milliseconds."},
                "share_to_feed": {"type": "boolean", "description": "Whether to show the Reel on the main profile grid (default true)."},
                "audio_name": {"type": "string", "description": "Optional custom audio title."},
                "collaborators": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional collaborator usernames (without @).",
                },
                "trial_params": {
                    "type": "object",
                    "description": "Optional Trial Reels config ({'graduation_strategy': 'MANUAL'|'SS_PERFORMANCE'}).",
                },
                "publish": {
                    "type": "boolean",
                    "description": "If false, create and wait for container processing without publishing live (default true).",
                },
                "poll_timeout_seconds": {
                    "type": "integer",
                    "description": "Max seconds to wait for Meta video processing (10-300, default 180).",
                },
                "poll_interval_seconds": {
                    "type": "integer",
                    "description": "Seconds between status checks (2-30, default 5).",
                },
            },
        },
    },
    {
        "name": "reply_to_comment",
        "description": "Post a public reply under an Instagram comment.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "comment_id": {"type": "string", "description": "Target Instagram comment ID."},
                "message": {"type": "string", "description": "Reply text."},
            },
            "required": ["comment_id", "message"],
        },
    },
    {
        "name": "create_comment",
        "description": "Post a top-level comment on one of the account's Instagram posts or Reels.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "media_id": {"type": "string", "description": "Instagram media ID."},
                "message": {"type": "string", "description": "Comment text."},
            },
            "required": ["media_id", "message"],
        },
    },
    {
        "name": "set_comment_visibility",
        "description": "Hide or unhide a comment on an Instagram post or Reel.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "comment_id": {"type": "string", "description": "Instagram comment ID."},
                "hide": {"type": "boolean", "description": "True to hide the comment, false to unhide it."},
            },
            "required": ["comment_id", "hide"],
        },
    },
    {
        "name": "delete_comment",
        "description": "Permanently delete a comment on an Instagram post or Reel (irreversible).",
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "comment_id": {"type": "string", "description": "Instagram comment ID to delete."},
            },
            "required": ["comment_id"],
        },
    },
    {
        "name": "send_message",
        "description": "Send an Instagram Direct Message reply to a recipient_id (requires instagram_business_manage_messages).",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "recipient_id": {"type": "string", "description": "Instagram-scoped user ID (IGSID) of the recipient."},
                "text": {"type": "string", "description": "Message text to send."},
                "ig_user_id": {"type": "string", "description": "Optional IG user ID (auto-resolved if omitted)."},
            },
            "required": ["recipient_id", "text"],
        },
    },
    {
        "name": "send_private_reply",
        "description": (
            "Send a private Instagram DM directly in response to a public comment via Meta's Private Replies API "
            "(recipient.comment_id). Allows 1 private reply per comment within 7 days; requires "
            "instagram_business_manage_comments and instagram_business_manage_messages."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "comment_id": {"type": "string", "description": "Instagram comment ID to reply to privately via DM."},
                "text": {"type": "string", "description": "Private DM message text to send to the commenter."},
                "ig_user_id": {"type": "string", "description": "Optional IG user ID (auto-resolved if omitted)."},
            },
            "required": ["comment_id", "text"],
        },
    },
]


def _scrub(text: str, secrets: list[str]) -> str:
    out = str(text)
    for sec in secrets:
        if sec and len(sec) >= 6:
            out = out.replace(sec, "[REDACTED]")
    return out


def _validate_id(val: Any, label: str) -> str:
    s = str(val or "").strip()
    if not s or not _ID_RE.fullmatch(s):
        raise ValueError(f"Invalid {label}: expected non-empty alphanumeric/._- identifier.")
    return s


def _validate_fields(raw: Any, default: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return default
    if not _FIELD_LIST_RE.fullmatch(s):
        raise ValueError("Invalid fields parameter.")
    return s


def _validate_https_url(val: Any, label: str) -> str:
    s = str(val or "").strip()
    parsed = urllib.parse.urlparse(s)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"{label} must be a valid https:// URL.")
    return s


def _parse_credentials_from_env() -> tuple[str, str, str, str]:
    """Return (access_token, explicit_ig_user_id, api_base, api_version) from Hub Vault env."""
    raw_candidates = (
        os.environ.get("INSTAGRAM_ACCESS_TOKEN"),
        os.environ.get("access_token"),
        os.environ.get("ACCESS_TOKEN"),
        os.environ.get("token"),
        os.environ.get("TOKEN"),
        os.environ.get("OAUTH_ACCESS_TOKEN"),
        os.environ.get("api_key"),
    )
    token = ""
    explicit_uid = (
        os.environ.get("INSTAGRAM_USER_ID")
        or os.environ.get("ig_user_id")
        or os.environ.get("user_id")
        or ""
    ).strip()
    explicit_base = (os.environ.get("INSTAGRAM_API_BASE") or os.environ.get("api_base") or "").strip().rstrip("/")
    api_version = (os.environ.get("INSTAGRAM_API_VERSION") or os.environ.get("api_version") or DEFAULT_API_VERSION).strip()

    for cand in raw_candidates:
        c = str(cand or "").strip()
        if not c:
            continue
        if c.startswith("{"):
            try:
                blob = json.loads(c)
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"Invalid JSON Instagram credential blob: {exc}") from exc
            if isinstance(blob, dict):
                token = str(blob.get("access_token") or blob.get("token") or "").strip()
                if not explicit_uid:
                    explicit_uid = str(blob.get("ig_user_id") or blob.get("user_id") or "").strip()
                if not explicit_base and blob.get("api_base"):
                    explicit_base = str(blob["api_base"]).strip().rstrip("/")
                if blob.get("api_version"):
                    api_version = str(blob["api_version"]).strip()
                if token:
                    break
        else:
            token = c
            break

    if not token:
        raise RuntimeError(
            "Instagram credentials missing from Agent Signet Vault environment. "
            "Connect an Instagram account via OAuth2 or paste a Meta long-lived Instagram access token."
        )

    if explicit_base:
        if explicit_base not in ALLOWED_API_BASES:
            raise ValueError(
                f"Unsupported INSTAGRAM_API_BASE '{explicit_base}'. "
                f"Allowed hosts: {', '.join(sorted(ALLOWED_API_BASES))}."
            )
        api_base = explicit_base
    elif token.startswith("EAA"):
        api_base = FACEBOOK_GRAPH_BASE
    else:
        api_base = INSTAGRAM_GRAPH_BASE

    if not _VERSION_RE.fullmatch(api_version):
        raise ValueError(f"Invalid INSTAGRAM_API_VERSION '{api_version}'; expected format like 'v22.0'.")

    return token, explicit_uid, api_base, api_version


def _token_fingerprint(token: str, api_base: str) -> str:
    return hashlib.sha256(f"{api_base}|{token}".encode("utf-8")).hexdigest()[:24]


_TRANSIENT_GRAPH_STATUS_CODES = frozenset({500, 502, 503, 504})
_TRANSIENT_GRAPH_ERROR_CODES = frozenset({1, 2})
_GRAPH_RETRY_BASE_SECONDS = 1.0
_PUBLISH_RETRY_BASE_SECONDS = 2.0


class InstagramAPIError(RuntimeError):
    """Structured Meta / Instagram Graph API error carrying HTTP status and transience metadata."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 0,
        code: Any = None,
        subcode: Any = None,
        is_transient: bool = False,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.subcode = subcode
        self.is_transient = is_transient


def _is_transient_graph_error(status: int, err_obj: dict[str, Any]) -> bool:
    if err_obj.get("is_transient") is True:
        return True
    if status in _TRANSIENT_GRAPH_STATUS_CODES or status >= 500:
        return True
    code = err_obj.get("code")
    subcode = err_obj.get("error_subcode")
    if code in _TRANSIENT_GRAPH_ERROR_CODES and subcode == 99:
        return True
    return False


def _graph_request(
    method: str,
    path: str,
    *,
    token: str,
    api_base: str,
    api_version: str,
    query: dict[str, Any] | None = None,
    form_body: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    timeout: float = 45.0,
    max_retries: int | None = None,
) -> dict[str, Any]:
    method_u = method.upper()
    retries = (2 if method_u == "GET" else 0) if max_retries is None else max(0, int(max_retries))
    clean_path = path if path.startswith("/") else "/" + path
    url = f"{api_base}/{api_version}{clean_path}"
    params: dict[str, str] = {}
    if query:
        for k, v in query.items():
            if v is not None and v != "":
                params[str(k)] = str(v)
    if params:
        url = f"{url}?{urllib.parse.urlencode(params)}"

    headers: dict[str, str] = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "Agent-Signet-Instagram-MCP/0.1",
    }
    body_bytes: bytes | None = None
    if json_body is not None:
        headers["Content-Type"] = "application/json"
        body_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
    elif form_body is not None:
        encoded_fields: dict[str, str] = {}
        for k, v in form_body.items():
            if v is None:
                continue
            if isinstance(v, bool):
                encoded_fields[str(k)] = "true" if v else "false"
            elif isinstance(v, (dict, list)):
                encoded_fields[str(k)] = json.dumps(v, separators=(",", ":"))
            else:
                encoded_fields[str(k)] = str(v)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body_bytes = urllib.parse.urlencode(encoded_fields).encode("utf-8")

    for attempt in range(retries + 1):
        resp = _HTTP_POOL.request(
            url,
            method=method_u,
            headers=headers,
            body=body_bytes,
            timeout=timeout,
            raise_for_status=False,
        )
        raw = resp.body.decode("utf-8", errors="replace").strip()
        try:
            parsed: Any = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"raw": raw[:800]}

        if resp.status >= 400 or (isinstance(parsed, dict) and isinstance(parsed.get("error"), dict)):
            err_obj = parsed.get("error") if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict) else {}
            msg = str(err_obj.get("message") or raw[:600] or f"HTTP {resp.status}")
            code = err_obj.get("code")
            subcode = err_obj.get("error_subcode")
            user_msg = err_obj.get("error_user_msg")
            transient = _is_transient_graph_error(resp.status, err_obj)
            extra = f" (code={code}" + (f", subcode={subcode}" if subcode else "") + ")" if code is not None else ""
            if user_msg and str(user_msg) not in msg:
                msg = f"{msg} — {user_msg}"
            if transient and attempt < retries:
                time.sleep(_GRAPH_RETRY_BASE_SECONDS * (2**attempt))
                continue
            raise InstagramAPIError(
                f"Instagram Graph API HTTP {resp.status}{extra}: {msg}",
                status=resp.status,
                code=code,
                subcode=subcode,
                is_transient=transient,
            )

        return parsed if isinstance(parsed, dict) else {"data": parsed}
    raise InstagramAPIError("Instagram Graph API request failed after retries.", is_transient=True)


def _publish_container_with_retry(
    ig_uid: str,
    creation_id: str,
    *,
    token: str,
    api_base: str,
    api_version: str,
    max_retries: int = 2,
) -> dict[str, Any]:
    """Publish a FINISHED container with idempotent backoff retry on transient Meta 5xx / code=1 errors."""
    last_exc: InstagramAPIError | None = None
    for attempt in range(max_retries + 1):
        try:
            return _graph_request(
                "POST",
                f"/{ig_uid}/media_publish",
                token=token,
                api_base=api_base,
                api_version=api_version,
                form_body={"creation_id": creation_id},
                max_retries=0,
            )
        except InstagramAPIError as exc:
            if not exc.is_transient:
                raise
            last_exc = exc
            # Before retrying media_publish, verify container status so we never double-publish
            # if Meta committed the publish before returning an HTTP 500.
            try:
                st = _graph_request(
                    "GET",
                    f"/{creation_id}",
                    token=token,
                    api_base=api_base,
                    api_version=api_version,
                    query={"fields": "id,status_code,status"},
                    max_retries=1,
                )
                scode = str(st.get("status_code") or "").upper()
                if scode == "PUBLISHED":
                    return {"id": "", "already_published": True, "container_status": scode}
                if scode in {"ERROR", "EXPIRED"}:
                    raise RuntimeError(f"Instagram container {creation_id} failed during publish: {st}") from exc
            except InstagramAPIError:
                pass
            if attempt < max_retries:
                time.sleep(_PUBLISH_RETRY_BASE_SECONDS * (2**attempt))
                continue
            break

    assert last_exc is not None
    raise InstagramAPIError(
        f"{last_exc} [retryable=True; container creation_id={creation_id} was preserved — "
        f"check get_container_status(creation_id='{creation_id}') and retry "
        f"publish_media_container(creation_id='{creation_id}') without re-uploading]",
        status=last_exc.status,
        code=last_exc.code,
        subcode=last_exc.subcode,
        is_transient=True,
    ) from last_exc


def _resolve_ig_user_id(
    explicit_arg: Any,
    *,
    token: str,
    env_uid: str,
    api_base: str,
    api_version: str,
) -> str:
    if explicit_arg:
        return _validate_id(explicit_arg, "ig_user_id")
    if env_uid:
        return _validate_id(env_uid, "INSTAGRAM_USER_ID")

    fp = _token_fingerprint(token, api_base)
    cached = _IDENTITY_CACHE.get(fp)
    if cached and cached.get("ig_user_id"):
        return cached["ig_user_id"]

    if api_base == FACEBOOK_GRAPH_BASE:
        pages = _graph_request(
            "GET",
            "/me/accounts",
            token=token,
            api_base=api_base,
            api_version=api_version,
            query={"fields": "id,name,instagram_business_account{id,username}"},
        )
        found: list[tuple[str, str]] = []
        for page in pages.get("data") or []:
            if not isinstance(page, dict):
                continue
            ig = page.get("instagram_business_account")
            if isinstance(ig, dict) and ig.get("id"):
                found.append((str(ig["id"]), str(ig.get("username") or page.get("name") or "")))
        if not found:
            raise RuntimeError(
                "No linked instagram_business_account found via /me/accounts. "
                "Pass ig_user_id explicitly or set INSTAGRAM_USER_ID in the Vault account."
            )
        if len(found) > 1:
            choices = ", ".join(f"@{u} ({uid})" if u else uid for uid, u in found)
            raise RuntimeError(
                f"Multiple Instagram business accounts are linked to this token ({choices}). "
                "Pass ig_user_id explicitly or set INSTAGRAM_USER_ID on this Signet account."
            )
        resolved_uid, username = found[0]
        _IDENTITY_CACHE[fp] = {"ig_user_id": resolved_uid, "username": username}
        return resolved_uid

    me = _graph_request(
        "GET",
        "/me",
        token=token,
        api_base=api_base,
        api_version=api_version,
        query={"fields": "user_id,id,username"},
    )
    resolved_uid = str(me.get("user_id") or me.get("id") or "").strip()
    if not resolved_uid:
        raise RuntimeError("Could not resolve Instagram user ID from /me.")
    _IDENTITY_CACHE[fp] = {"ig_user_id": resolved_uid, "username": str(me.get("username") or "")}
    return resolved_uid


def _normalize_insights(payload: dict[str, Any]) -> dict[str, Any]:
    """Attach a flat `summary` dict and convert Reels millisecond watch times to seconds."""
    items = payload.get("data") if isinstance(payload.get("data"), list) else []
    summary: dict[str, Any] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        mname = str(item.get("name") or "").strip()
        if not mname:
            continue
        val: Any = None
        if isinstance(item.get("total_value"), dict) and "value" in item["total_value"]:
            val = item["total_value"]["value"]
        elif isinstance(item.get("values"), list) and item["values"]:
            first = item["values"][0]
            if isinstance(first, dict) and "value" in first:
                val = first["value"]
        if val is not None:
            summary[mname] = val
            if mname in ("ig_reels_avg_watch_time", "ig_reels_video_view_total_time") and isinstance(val, (int, float)):
                summary[f"{mname}_seconds"] = round(float(val) / 1000.0, 2)
    out = dict(payload)
    out["summary"] = summary
    return out


def _upload_resumable_file(upload_uri: str, local_video_path: str, *, token: str, offset: int = 0) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(str(upload_uri or "").strip())
    if parsed.scheme != "https" or parsed.hostname != RUPLOAD_HOST:
        raise ValueError(f"upload_uri must be an https://{RUPLOAD_HOST}/... URL returned by Meta.")
    fpath = Path(str(local_video_path or "").strip()).expanduser()
    if not fpath.is_file():
        raise FileNotFoundError(f"Local video file not found: {fpath}")
    file_size = fpath.stat().st_size
    if file_size <= 0:
        raise ValueError(f"Local video file is empty: {fpath}")
    start_offset = max(0, int(offset))
    if start_offset >= file_size:
        raise ValueError(f"offset ({start_offset}) must be smaller than file_size ({file_size}).")

    with fpath.open("rb") as fh:
        if start_offset:
            fh.seek(start_offset)
        payload = fh.read()

    headers = {
        "Authorization": f"OAuth {token}",
        "offset": str(start_offset),
        "file_size": str(file_size),
        "Content-Type": "application/octet-stream",
        "Accept": "application/json",
        "User-Agent": "Agent-Signet-Instagram-MCP/0.1",
    }
    resp = _HTTP_POOL.request(
        upload_uri.strip(),
        method="POST",
        headers=headers,
        body=payload,
        timeout=300.0,
        raise_for_status=False,
    )
    raw = resp.body.decode("utf-8", errors="replace").strip()
    try:
        data: Any = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        data = {"raw": raw[:600]}
    if resp.status >= 400 or (isinstance(data, dict) and data.get("success") is False):
        raise RuntimeError(f"Meta resumable upload HTTP {resp.status}: {raw[:600]}")
    return {
        "uploaded_bytes": len(payload),
        "file_size": file_size,
        "offset": start_offset,
        "response": data,
    }


def _create_container(
    args: dict[str, Any],
    *,
    token: str,
    env_uid: str,
    api_base: str,
    api_version: str,
) -> dict[str, Any]:
    ig_uid = _resolve_ig_user_id(
        args.get("ig_user_id"),
        token=token,
        env_uid=env_uid,
        api_base=api_base,
        api_version=api_version,
    )
    upload_type = str(args.get("upload_type") or "").strip().lower()
    if upload_type and upload_type != "resumable":
        raise ValueError("upload_type only supports 'resumable'.")
    if upload_type == "resumable" and api_base != FACEBOOK_GRAPH_BASE:
        raise ValueError(
            "upload_type='resumable' is only supported on Facebook Login for Business tokens (graph.facebook.com). "
            "This account uses Instagram Login (graph.instagram.com), which requires a public HTTPS 'video_url' "
            "(for example, stage the video via Supabase Storage signed/public URL or another public HTTPS host)."
        )

    has_video = bool(args.get("video_url")) or upload_type == "resumable"
    raw_media_type = str(args.get("media_type") or ("REELS" if has_video else "IMAGE")).strip().upper()
    if raw_media_type not in {"REELS", "IMAGE", "STORIES", "CAROUSEL", "VIDEO"}:
        raise ValueError(f"Unsupported media_type '{raw_media_type}'.")

    form: dict[str, Any] = {}
    if raw_media_type != "IMAGE":
        form["media_type"] = raw_media_type
    if upload_type == "resumable":
        form["upload_type"] = "resumable"
    if args.get("video_url"):
        form["video_url"] = _validate_https_url(args["video_url"], "video_url")
    if args.get("image_url"):
        form["image_url"] = _validate_https_url(args["image_url"], "image_url")
    if args.get("cover_url"):
        form["cover_url"] = _validate_https_url(args["cover_url"], "cover_url")
    if args.get("caption") is not None:
        form["caption"] = str(args["caption"])
    if args.get("thumb_offset") is not None:
        form["thumb_offset"] = int(args["thumb_offset"])
    if args.get("share_to_feed") is not None:
        form["share_to_feed"] = bool(args["share_to_feed"])
    elif raw_media_type == "REELS" and not args.get("is_carousel_item"):
        form["share_to_feed"] = True
    if args.get("audio_name"):
        form["audio_name"] = str(args["audio_name"]).strip()
    if args.get("location_id"):
        form["location_id"] = _validate_id(args["location_id"], "location_id")
    if args.get("is_carousel_item"):
        form["is_carousel_item"] = True
    if args.get("alt_text"):
        form["alt_text"] = str(args["alt_text"])
    if args.get("collaborators"):
        collabs = [str(u).strip().lstrip("@") for u in args["collaborators"] if str(u).strip()]
        if collabs:
            form["collaborators"] = collabs
    if args.get("children"):
        children = [_validate_id(cid, "child container id") for cid in args["children"]]
        form["children"] = ",".join(children)
    if isinstance(args.get("trial_params"), dict) and args["trial_params"]:
        form["trial_params"] = args["trial_params"]

    if raw_media_type == "IMAGE" and not form.get("image_url"):
        raise ValueError("image_url is required for IMAGE containers.")
    if raw_media_type in {"REELS", "VIDEO"} and not form.get("video_url") and upload_type != "resumable":
        raise ValueError("Provide video_url (or upload_type='resumable') for REELS/VIDEO containers.")
    if raw_media_type == "CAROUSEL" and not form.get("children"):
        raise ValueError("children container IDs are required for CAROUSEL containers.")

    created = _graph_request(
        "POST",
        f"/{ig_uid}/media",
        token=token,
        api_base=api_base,
        api_version=api_version,
        form_body=form,
    )
    created["ig_user_id"] = ig_uid
    return created


def _handle_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    secrets: list[str] = []
    try:
        token, env_uid, api_base, api_version = _parse_credentials_from_env()
        secrets.append(token)
        if os.environ.get("client_secret"):
            secrets.append(os.environ["client_secret"])

        if name == "get_account_profile":
            explicit_uid = args.get("ig_user_id")
            if explicit_uid or env_uid or api_base == FACEBOOK_GRAPH_BASE:
                ig_uid = _resolve_ig_user_id(
                    explicit_uid,
                    token=token,
                    env_uid=env_uid,
                    api_base=api_base,
                    api_version=api_version,
                )
                default_fields = (
                    DEFAULT_FACEBOOK_PROFILE_FIELDS if api_base == FACEBOOK_GRAPH_BASE else DEFAULT_PROFILE_FIELDS
                )
                fields = _validate_fields(args.get("fields"), default_fields)
                data = _graph_request(
                    "GET",
                    f"/{ig_uid}",
                    token=token,
                    api_base=api_base,
                    api_version=api_version,
                    query={"fields": fields},
                )
            else:
                fields = _validate_fields(args.get("fields"), DEFAULT_PROFILE_FIELDS)
                data = _graph_request(
                    "GET",
                    "/me",
                    token=token,
                    api_base=api_base,
                    api_version=api_version,
                    query={"fields": fields},
                )
            data["api_base"] = api_base

        elif name == "list_media":
            ig_uid = _resolve_ig_user_id(
                args.get("ig_user_id"),
                token=token,
                env_uid=env_uid,
                api_base=api_base,
                api_version=api_version,
            )
            limit = max(1, min(100, int(args.get("limit", 25))))
            fields = _validate_fields(args.get("fields"), DEFAULT_MEDIA_FIELDS)
            q: dict[str, Any] = {"fields": fields, "limit": limit}
            if args.get("after"):
                q["after"] = str(args["after"]).strip()
            data = _graph_request(
                "GET",
                f"/{ig_uid}/media",
                token=token,
                api_base=api_base,
                api_version=api_version,
                query=q,
            )

        elif name == "get_media":
            media_id = _validate_id(args.get("media_id"), "media_id")
            fields = _validate_fields(args.get("fields"), DEFAULT_MEDIA_FIELDS)
            data = _graph_request(
                "GET",
                f"/{media_id}",
                token=token,
                api_base=api_base,
                api_version=api_version,
                query={"fields": fields},
            )

        elif name == "get_media_insights":
            media_id = _validate_id(args.get("media_id"), "media_id")
            metrics = str(args.get("metrics") or "").strip()
            if not metrics:
                product_type = str(args.get("media_product_type") or "").strip().upper()
                if not product_type:
                    meta = _graph_request(
                        "GET",
                        f"/{media_id}",
                        token=token,
                        api_base=api_base,
                        api_version=api_version,
                        query={"fields": "id,media_type,media_product_type"},
                    )
                    product_type = str(meta.get("media_product_type") or meta.get("media_type") or "").upper()
                if product_type == "REELS":
                    metrics = DEFAULT_REEL_METRICS
                elif product_type == "STORY":
                    metrics = DEFAULT_STORY_METRICS
                else:
                    metrics = DEFAULT_POST_METRICS
            metrics = _validate_fields(metrics, DEFAULT_REEL_METRICS)
            raw_insights = _graph_request(
                "GET",
                f"/{media_id}/insights",
                token=token,
                api_base=api_base,
                api_version=api_version,
                query={"metric": metrics},
            )
            data = _normalize_insights(raw_insights)
            data["media_id"] = media_id

        elif name == "get_account_insights":
            ig_uid = _resolve_ig_user_id(
                args.get("ig_user_id"),
                token=token,
                env_uid=env_uid,
                api_base=api_base,
                api_version=api_version,
            )
            metrics = _validate_fields(args.get("metrics"), DEFAULT_ACCOUNT_METRICS)
            period = str(args.get("period") or "day").strip()
            q = {"metric": metrics, "period": period}
            for opt in ("metric_type", "timeframe", "since", "until", "breakdown"):
                if args.get(opt):
                    q[opt] = str(args[opt]).strip()
            raw_insights = _graph_request(
                "GET",
                f"/{ig_uid}/insights",
                token=token,
                api_base=api_base,
                api_version=api_version,
                query=q,
            )
            data = _normalize_insights(raw_insights)
            data["ig_user_id"] = ig_uid

        elif name == "get_publishing_limit":
            ig_uid = _resolve_ig_user_id(
                args.get("ig_user_id"),
                token=token,
                env_uid=env_uid,
                api_base=api_base,
                api_version=api_version,
            )
            data = _graph_request(
                "GET",
                f"/{ig_uid}/content_publishing_limit",
                token=token,
                api_base=api_base,
                api_version=api_version,
                query={"fields": "config,quota_usage"},
            )
            data["ig_user_id"] = ig_uid

        elif name == "get_container_status":
            container_id = _validate_id(args.get("container_id"), "container_id")
            data = _graph_request(
                "GET",
                f"/{container_id}",
                token=token,
                api_base=api_base,
                api_version=api_version,
                query={"fields": "id,status_code,status"},
            )

        elif name == "list_comments":
            media_id = _validate_id(args.get("media_id"), "media_id")
            limit = max(1, min(100, int(args.get("limit", 50))))
            fields = _validate_fields(args.get("fields"), DEFAULT_COMMENT_FIELDS)
            q = {"fields": fields, "limit": limit}
            if args.get("after"):
                q["after"] = str(args["after"]).strip()
            data = _graph_request(
                "GET",
                f"/{media_id}/comments",
                token=token,
                api_base=api_base,
                api_version=api_version,
                query=q,
            )

        elif name == "list_comment_replies":
            comment_id = _validate_id(args.get("comment_id"), "comment_id")
            limit = max(1, min(100, int(args.get("limit", 50))))
            q = {"fields": DEFAULT_COMMENT_FIELDS, "limit": limit}
            if args.get("after"):
                q["after"] = str(args["after"]).strip()
            data = _graph_request(
                "GET",
                f"/{comment_id}/replies",
                token=token,
                api_base=api_base,
                api_version=api_version,
                query=q,
            )

        elif name == "list_conversations":
            ig_uid = _resolve_ig_user_id(
                args.get("ig_user_id"),
                token=token,
                env_uid=env_uid,
                api_base=api_base,
                api_version=api_version,
            )
            limit = max(1, min(50, int(args.get("limit", 20))))
            q = {"platform": "instagram", "limit": limit}
            if args.get("user_id"):
                q["user_id"] = _validate_id(args["user_id"], "user_id")
            data = _graph_request(
                "GET",
                f"/{ig_uid}/conversations",
                token=token,
                api_base=api_base,
                api_version=api_version,
                query=q,
            )

        elif name == "get_conversation_messages":
            conv_id = _validate_id(args.get("conversation_id"), "conversation_id")
            limit = max(1, min(50, int(args.get("limit", 25))))
            data = _graph_request(
                "GET",
                f"/{conv_id}",
                token=token,
                api_base=api_base,
                api_version=api_version,
                query={"fields": f"messages.limit({limit}){{id,created_time,from,to,message}}"},
            )

        elif name == "create_media_container":
            data = _create_container(
                args,
                token=token,
                env_uid=env_uid,
                api_base=api_base,
                api_version=api_version,
            )

        elif name == "upload_resumable_video":
            data = _upload_resumable_file(
                str(args.get("upload_uri") or ""),
                str(args.get("local_video_path") or ""),
                token=token,
                offset=int(args.get("offset", 0)),
            )

        elif name == "publish_media_container":
            creation_id = _validate_id(args.get("creation_id"), "creation_id")
            ig_uid = _resolve_ig_user_id(
                args.get("ig_user_id"),
                token=token,
                env_uid=env_uid,
                api_base=api_base,
                api_version=api_version,
            )
            published = _publish_container_with_retry(
                ig_uid,
                creation_id,
                token=token,
                api_base=api_base,
                api_version=api_version,
            )
            media_id = str(published.get("id") or "")
            permalink = ""
            if media_id:
                try:
                    info = _graph_request(
                        "GET",
                        f"/{media_id}",
                        token=token,
                        api_base=api_base,
                        api_version=api_version,
                        query={"fields": "id,permalink,shortcode,timestamp"},
                    )
                    permalink = str(info.get("permalink") or "")
                except Exception:
                    permalink = ""
            data = {
                "ig_user_id": ig_uid,
                "creation_id": creation_id,
                "id": media_id,
                "permalink": permalink,
            }
            if published.get("already_published"):
                data["already_published"] = True
                data["status_code"] = published.get("container_status") or "PUBLISHED"

        elif name == "publish_reel":
            video_url = str(args.get("video_url") or "").strip()
            local_video_path = str(args.get("local_video_path") or "").strip()
            if not video_url and not local_video_path:
                raise ValueError(
                    "publish_reel requires 'video_url' (a public HTTPS MP4/MOV URL). "
                    "Only Facebook Login (graph.facebook.com) accounts running on the same host as the file can pass 'local_video_path'."
                )
            if local_video_path and not video_url:
                if api_base != FACEBOOK_GRAPH_BASE:
                    raise ValueError(
                        "local_video_path (resumable upload) is only supported on Facebook Login tokens (graph.facebook.com). "
                        "This account uses Instagram Login (graph.instagram.com), which requires a public HTTPS 'video_url' "
                        "(stage the video to a public HTTPS URL such as Supabase Storage and pass video_url instead)."
                    )
                local_path_obj = Path(local_video_path).expanduser()
                if not local_path_obj.is_file():
                    raise FileNotFoundError(
                        f"local_video_path not found on Agent Signet Hub host: {local_path_obj}. "
                        "Remote callers cannot pass workstation paths; stage the video to a public HTTPS URL and pass 'video_url' instead."
                    )
                if local_path_obj.stat().st_size <= 0:
                    raise ValueError(f"Local video file is empty: {local_path_obj}")
            container_args = dict(args)
            container_args["media_type"] = "REELS"
            if local_video_path and not video_url:
                container_args["upload_type"] = "resumable"
            created = _create_container(
                container_args,
                token=token,
                env_uid=env_uid,
                api_base=api_base,
                api_version=api_version,
            )
            creation_id = _validate_id(created.get("id"), "creation_id")
            ig_uid = str(created["ig_user_id"])

            upload_result: dict[str, Any] | None = None
            if local_video_path and not video_url:
                upload_uri = str(created.get("uri") or "").strip()
                if not upload_uri:
                    raise RuntimeError(
                        "Meta did not return a resumable upload 'uri' for this container. "
                        "Resumable binary uploads require a Facebook Login token on graph.facebook.com; "
                        "for Instagram Login tokens, pass a public HTTPS video_url instead."
                    )
                upload_result = _upload_resumable_file(upload_uri, local_video_path, token=token)

            poll_timeout = max(10, min(300, int(args.get("poll_timeout_seconds", 180))))
            poll_interval = max(2, min(30, int(args.get("poll_interval_seconds", 5))))
            deadline = time.monotonic() + poll_timeout
            last_status: dict[str, Any] = {}
            status_code = ""
            while True:
                try:
                    last_status = _graph_request(
                        "GET",
                        f"/{creation_id}",
                        token=token,
                        api_base=api_base,
                        api_version=api_version,
                        query={"fields": "id,status_code,status"},
                    )
                except InstagramAPIError as exc:
                    if exc.is_transient and time.monotonic() < deadline:
                        time.sleep(poll_interval)
                        continue
                    raise InstagramAPIError(
                        f"{exc} [retryable=True; container creation_id={creation_id} — "
                        f"continue polling with get_container_status(creation_id='{creation_id}') "
                        f"and publish with publish_media_container(creation_id='{creation_id}')]",
                        status=exc.status,
                        code=exc.code,
                        subcode=exc.subcode,
                        is_transient=exc.is_transient,
                    ) from exc
                status_code = str(last_status.get("status_code") or "").upper()
                if status_code in {"FINISHED", "PUBLISHED"}:
                    break
                if status_code in {"ERROR", "EXPIRED"}:
                    raise RuntimeError(f"Instagram container {creation_id} failed processing: {last_status}")
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        f"Timed out after {poll_timeout}s waiting for container {creation_id} "
                        f"(last status_code={status_code or 'unknown'}). "
                        "You can continue polling with get_container_status and publish with publish_media_container."
                    )
                time.sleep(poll_interval)

            should_publish = bool(args.get("publish", True))
            if not should_publish:
                data = {
                    "published": False,
                    "ig_user_id": ig_uid,
                    "creation_id": creation_id,
                    "status_code": status_code,
                    "container": last_status,
                }
                if upload_result is not None:
                    data["upload"] = upload_result
            else:
                if status_code == "PUBLISHED":
                    published = {"id": "", "already_published": True, "container_status": status_code}
                else:
                    published = _publish_container_with_retry(
                        ig_uid,
                        creation_id,
                        token=token,
                        api_base=api_base,
                        api_version=api_version,
                    )
                media_id = str(published.get("id") or "")
                permalink = ""
                if media_id:
                    try:
                        info = _graph_request(
                            "GET",
                            f"/{media_id}",
                            token=token,
                            api_base=api_base,
                            api_version=api_version,
                            query={"fields": "id,permalink,shortcode,timestamp"},
                        )
                        permalink = str(info.get("permalink") or "")
                    except Exception:
                        permalink = ""
                data = {
                    "published": True,
                    "ig_user_id": ig_uid,
                    "creation_id": creation_id,
                    "id": media_id,
                    "permalink": permalink,
                    "status_code": str(published.get("container_status") or status_code),
                }
                if published.get("already_published"):
                    data["already_published"] = True
                if upload_result is not None:
                    data["upload"] = upload_result

        elif name == "reply_to_comment":
            comment_id = _validate_id(args.get("comment_id"), "comment_id")
            message = str(args.get("message") or "").strip()
            if not message:
                raise ValueError("message is required.")
            data = _graph_request(
                "POST",
                f"/{comment_id}/replies",
                token=token,
                api_base=api_base,
                api_version=api_version,
                form_body={"message": message},
            )

        elif name == "create_comment":
            media_id = _validate_id(args.get("media_id"), "media_id")
            message = str(args.get("message") or "").strip()
            if not message:
                raise ValueError("message is required.")
            data = _graph_request(
                "POST",
                f"/{media_id}/comments",
                token=token,
                api_base=api_base,
                api_version=api_version,
                form_body={"message": message},
            )

        elif name == "set_comment_visibility":
            comment_id = _validate_id(args.get("comment_id"), "comment_id")
            if "hide" not in args:
                raise ValueError("hide (boolean) is required.")
            data = _graph_request(
                "POST",
                f"/{comment_id}",
                token=token,
                api_base=api_base,
                api_version=api_version,
                form_body={"hide": bool(args["hide"])},
            )

        elif name == "delete_comment":
            comment_id = _validate_id(args.get("comment_id"), "comment_id")
            data = _graph_request(
                "DELETE",
                f"/{comment_id}",
                token=token,
                api_base=api_base,
                api_version=api_version,
            )

        elif name == "send_message":
            ig_uid = _resolve_ig_user_id(
                args.get("ig_user_id"),
                token=token,
                env_uid=env_uid,
                api_base=api_base,
                api_version=api_version,
            )
            recipient_id = _validate_id(args.get("recipient_id"), "recipient_id")
            text = str(args.get("text") or "").strip()
            if not text:
                raise ValueError("text is required.")
            data = _graph_request(
                "POST",
                f"/{ig_uid}/messages",
                token=token,
                api_base=api_base,
                api_version=api_version,
                json_body={"recipient": {"id": recipient_id}, "message": {"text": text}},
            )

        elif name == "send_private_reply":
            ig_uid = _resolve_ig_user_id(
                args.get("ig_user_id"),
                token=token,
                env_uid=env_uid,
                api_base=api_base,
                api_version=api_version,
            )
            comment_id = _validate_id(args.get("comment_id"), "comment_id")
            text = str(args.get("text") or "").strip()
            if not text:
                raise ValueError("text is required.")
            data = _graph_request(
                "POST",
                f"/{ig_uid}/messages",
                token=token,
                api_base=api_base,
                api_version=api_version,
                json_body={"recipient": {"comment_id": comment_id}, "message": {"text": text}},
            )

        else:
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown Instagram tool: {name}"}]}

        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=True)}]}
    except urllib.error.HTTPError as exc:
        detail = _scrub(exc.read().decode("utf-8", errors="replace")[:800], secrets)
        return {"isError": True, "content": [{"type": "text", "text": f"Instagram HTTP {exc.code}: {detail}"}]}
    except Exception as exc:
        return {"isError": True, "content": [{"type": "text", "text": f"Instagram error: {_scrub(str(exc), secrets)}"}]}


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
                "serverInfo": {"name": "signet-instagram", "version": "0.1.0"},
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
