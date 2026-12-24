#!/usr/bin/env python3
"""
Zero-dependency YouTube Data API v3 + YouTube Analytics API v2 stdio MCP server
hosted inside Agent Signet.

OAuth2 credentials stay strictly inside the Hub Vault environment (agent sandboxes
never see tokens). Large local MP4/MOV video and thumbnail uploads use Google's
Resumable Upload protocol (`create_upload_session` / `create_thumbnail_upload_session`):
  1. Agent calls `create_upload_session(title, description, privacy_status?, publish_at?, ...)`
     (Alignment-Judge-gated).
  2. Hub initiates the resumable upload with the Vault's OAuth token and returns YouTube's
     single-video, credential-free `upload_url` on `https://www.googleapis.com/upload/youtube/v3/...`.
  3. Agent streams the local video file directly via `curl -X PUT --upload-file` with zero
     OAuth credentials exposed and zero intermediary cloud staging.

Read-only tools (`readOnlyHint: True`):
  - get_channel_profile
  - list_videos
  - get_video
  - list_comments
  - list_captions
  - get_channel_analytics
  - get_video_analytics

Mutating tools (`readOnlyHint: False`):
  - create_upload_session
  - create_thumbnail_upload_session
  - create_caption_upload_session
  - update_video
  - create_comment
  - reply_to_comment
  - delete_caption (destructiveHint: True)
  - delete_comment (destructiveHint: True)
  - delete_video (destructiveHint: True)
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
from typing import Any

from agent_signet.http_pool import HTTPConnectionPool

_HTTP_POOL = HTTPConnectionPool(max_per_host=6, idle_ttl_seconds=60.0)

DATA_API_BASE = "https://www.googleapis.com/youtube/v3"
UPLOAD_API_BASE = "https://www.googleapis.com/upload/youtube/v3"
ANALYTICS_API_BASE = "https://youtubeanalytics.googleapis.com/v2"
ALLOWED_API_HOSTS = frozenset({
    "www.googleapis.com",
    "youtube.googleapis.com",
    "youtubeanalytics.googleapis.com",
})
ALLOWED_UPLOAD_HOSTS = frozenset({
    "www.googleapis.com",
    "youtube.googleapis.com",
})

DEFAULT_ANALYTICS_METRICS = (
    "views,estimatedMinutesWatched,averageViewDuration,averageViewPercentage,"
    "likes,comments,shares,subscribersGained,subscribersLost"
)
TRAFFIC_DEVICE_DEFAULT_METRICS = "views,estimatedMinutesWatched"
RETENTION_DEFAULT_METRICS = "audienceWatchRatio,relativeRetentionPerformance"
DEMOGRAPHICS_DEFAULT_METRICS = "viewerPercentage"

_CREATOR_CONTENT_TYPE_ALIASES: dict[str, str] = {
    "shorts": "shorts",
    "short": "shorts",
    "videoondemand": "videoOnDemand",
    "video_on_demand": "videoOnDemand",
    "vod": "videoOnDemand",
    "livestream": "liveStream",
    "live_stream": "liveStream",
    "live": "liveStream",
    "story": "story",
}
_VALID_CREATOR_CONTENT_TYPES = ("shorts", "videoOnDemand", "liveStream", "story")
_TRAFFIC_OR_DEVICE_DIMS = frozenset(
    {
        "insightTrafficSourceType",
        "insightTrafficSourceDetail",
        "insightPlaybackLocationType",
        "deviceType",
        "operatingSystem",
    }
)
_TRAFFIC_OR_DEVICE_UNSUPPORTED_METRICS = frozenset(
    {
        "averageViewDuration",
        "averageViewPercentage",
        "likes",
        "dislikes",
        "comments",
        "shares",
        "subscribersGained",
        "subscribersLost",
        "videosAddedToPlaylists",
        "videosRemovedFromPlaylists",
        "cardClicks",
        "cardImpressions",
        "cardClickRate",
        "cardTeaserClicks",
        "cardTeaserImpressions",
        "annotationImpressions",
        "annotationClicks",
        "audienceWatchRatio",
        "relativeRetentionPerformance",
        "viewerPercentage",
    }
)
_RETENTION_METRICS = frozenset({"audienceWatchRatio", "relativeRetentionPerformance"})
_DEMOGRAPHICS_DIMS = frozenset({"ageGroup", "gender"})
_DEMOGRAPHICS_METRICS = frozenset({"viewerPercentage"})
_UNSUPPORTED_ANALYTICS_METRICS: dict[str, str] = {
    "shortsfeedimpressions": (
        "YouTube Analytics API v2 does not expose Shorts feed or thumbnail impression/CTR metrics "
        "('shortsFeedImpressions' is YouTube Studio-only). Use `metrics='views,engagedViews,estimatedMinutesWatched,"
        "averageViewDuration,averageViewPercentage'` with `filters='creatorContentType==shorts'` "
        "(or `dimensions='insightTrafficSourceType'` for Shorts feed traffic)."
    ),
    "impressions": (
        "YouTube Analytics API v2 does not expose thumbnail impression metrics ('impressions' is YouTube Studio-only). "
        "Use `views,engagedViews,estimatedMinutesWatched` instead."
    ),
    "impressionsclickthroughrate": (
        "YouTube Analytics API v2 does not expose thumbnail CTR ('impressionsClickThroughRate' is YouTube Studio-only). "
        "Use `views,engagedViews,averageViewPercentage` instead."
    ),
    "thumbnailimpressions": (
        "YouTube Analytics API v2 does not expose thumbnail impressions ('thumbnailImpressions' is YouTube Studio-only). "
        "Use `views,engagedViews,estimatedMinutesWatched` instead."
    ),
    "videothumbnailimpressions": (
        "YouTube Analytics API v2 reports.query does not expose 'videoThumbnailImpressions' (YouTube Studio/Reporting only). "
        "Use `views,engagedViews,estimatedMinutesWatched` instead."
    ),
    "videothumbnailimpressionsclickrate": (
        "YouTube Analytics API v2 reports.query does not expose 'videoThumbnailImpressionsClickRate' (YouTube Studio/Reporting only). "
        "Use `views,engagedViews,averageViewPercentage` instead."
    ),
    "shortsviews": (
        "'shortsViews' is not a valid YouTube Analytics API v2 metric. "
        "Use `metrics='views,engagedViews'` with `filters='creatorContentType==shorts'` instead."
    ),
    "shortsfeedviews": (
        "'shortsFeedViews' is not a valid YouTube Analytics API v2 metric. "
        "Use `metrics='views,engagedViews'` with `filters='creatorContentType==shorts'` "
        "(or `dimensions='insightTrafficSourceType'` for Shorts feed traffic) instead."
    ),
    "viewedpercentage": (
        "'viewedPercentage' is not a valid YouTube Analytics API v2 metric name; "
        "use 'averageViewPercentage' instead."
    ),
    "swipedaway": (
        "'swipedAway' is not exposed by YouTube Analytics API v2 (YouTube Studio-only). "
        "Use `views,engagedViews,averageViewDuration,averageViewPercentage` with `filters='creatorContentType==shorts'`."
    ),
    "viewedvsswipedaway": (
        "'viewedVsSwipedAway' is not exposed by YouTube Analytics API v2 (YouTube Studio-only). "
        "Use `views,engagedViews,averageViewDuration,averageViewPercentage` with `filters='creatorContentType==shorts'`."
    ),
    "stayedtowatch": (
        "'stayedToWatch' is not exposed by YouTube Analytics API v2 (YouTube Studio-only). "
        "Use `views,engagedViews,averageViewDuration,averageViewPercentage` with `filters='creatorContentType==shorts'`."
    ),
    "averagepercentageviewed": (
        "'averagePercentageViewed' is not a valid YouTube Analytics API v2 metric name; use 'averageViewPercentage' instead."
    ),
    "watchtime": (
        "'watchTime' is not a valid YouTube Analytics API v2 metric name; use 'estimatedMinutesWatched' instead."
    ),
}

VALID_PRIVACY_STATUSES = frozenset({"private", "unlisted", "public"})
VALID_THUMBNAIL_MIMES = frozenset({"image/jpeg", "image/png"})

_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
_METRICS_RE = re.compile(r"^[A-Za-z0-9_,]+$")
_DIMS_RE = re.compile(r"^[A-Za-z0-9_,]+$")
_SORT_RE = re.compile(r"^[A-Za-z0-9_,-]+$")
_FILTERS_RE = re.compile(r"^[A-Za-z0-9_=,;:@./+-]+$")
_ISO8601_DUR_RE = re.compile(r"^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?$")

_CHANNEL_CACHE: dict[str, dict[str, str]] = {}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "get_channel_profile",
        "description": (
            "Read YouTube channel metadata, statistics (subscribers, views, video count), "
            "uploads playlist ID, and status for the connected channel (or a specific channel_id)."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "channel_id": {
                    "type": "string",
                    "description": "Optional public YouTube channel ID (e.g. 'UC...'). Omit to read the connected channel (mine=true).",
                },
            },
        },
    },
    {
        "name": "list_videos",
        "description": (
            "List recent uploaded videos and Shorts on the connected YouTube channel (or a specific channel_id), "
            "enriched with privacy status, scheduled publishAt, duration, views, likes, comments, and watch/Shorts URLs."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "channel_id": {
                    "type": "string",
                    "description": "Optional YouTube channel ID. Omit to list uploads on the connected channel.",
                },
                "max_results": {
                    "type": "integer",
                    "description": "Maximum videos to return per page (1-50, default 20).",
                },
                "page_token": {
                    "type": "string",
                    "description": "Optional pagination token from nextPageToken.",
                },
            },
        },
    },
    {
        "name": "get_video",
        "description": "Fetch full metadata, privacy/schedule status, duration, and engagement statistics for a single YouTube video or Short.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "video_id": {"type": "string", "description": "YouTube video ID (e.g. 'WrQuXnIM28Y')."},
            },
            "required": ["video_id"],
        },
    },
    {
        "name": "list_comments",
        "description": (
            "List top-level comment threads (and existing replies) on a YouTube video or Short. "
            "Returns comments_disabled=true with an empty comments list if comments are turned off on the video."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "video_id": {"type": "string", "description": "YouTube video ID."},
                "max_results": {"type": "integer", "description": "Maximum comment threads per page (1-100, default 50)."},
                "order": {"type": "string", "description": "Sort order: 'time' (newest first, default) or 'relevance'."},
                "search_terms": {"type": "string", "description": "Optional substring filter for comment text."},
                "page_token": {"type": "string", "description": "Optional pagination token."},
            },
            "required": ["video_id"],
        },
    },
    {
        "name": "get_channel_analytics",
        "description": (
            "Query YouTube Analytics API v2 reports for the connected channel "
            "(channel totals, daily trends, Shorts vs. VOD breakdowns, top videos, traffic sources, devices, demographics). "
            "Valid combinations: "
            "(1) Channel totals or dimensions='day'|'month'|'country'|'creatorContentType'|'day,creatorContentType' "
            "support full default metrics + 'engagedViews' (filter Shorts with filters='creatorContentType==shorts'; "
            "valid values: shorts, videoOnDemand, liveStream, story — uppercase SHORTS is auto-normalized). "
            "(2) Top videos/Shorts: dimensions='video' REQUIRES BOTH sort (e.g. '-views') and max_results (1-200) "
            "unless filtered to video==<id>; combine with filters='creatorContentType==shorts' (do NOT pass dimensions='video,creatorContentType'). "
            "(3) Traffic/device/OS: dimensions='insightTrafficSourceType'|'deviceType'|'operatingSystem' only support "
            "'views,engagedViews,estimatedMinutesWatched' (auto-selected when metrics is omitted; likes/comments/shares/subscribers/avgView* are unsupported). "
            "dimensions='insightTrafficSourceDetail' additionally REQUIRES filters='insightTrafficSourceType==<SOURCE>' (e.g. 'insightTrafficSourceType==YT_SEARCH'). "
            "(4) Demographics: dimensions='ageGroup,gender' only supports metrics='viewerPercentage'. "
            "Note: YouTube Analytics API v2 does NOT expose Shorts feed, stayed-to-watch, or thumbnail impressions/CTR metrics "
            "(e.g. stayedToWatch, shortsFeedImpressions, impressions, impressionsClickThroughRate are Studio-only); use views and engagedViews."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "start_date": {"type": "string", "description": "Start date YYYY-MM-DD (default: 28 days ago UTC). Must be <= end_date."},
                "end_date": {"type": "string", "description": "End date YYYY-MM-DD (default: today UTC)."},
                "metrics": {
                    "type": "string",
                    "description": (
                        "Comma-separated YouTube Analytics v2 metrics. Omit to auto-select safe defaults for the requested dimension: "
                        f"channel/day/video/creatorContentType -> '{DEFAULT_ANALYTICS_METRICS}' (also supports 'engagedViews'); "
                        f"insightTrafficSourceType/deviceType/operatingSystem -> '{TRAFFIC_DEVICE_DEFAULT_METRICS}' (also supports 'engagedViews'); "
                        f"elapsedVideoTimeRatio -> '{RETENTION_DEFAULT_METRICS}'; "
                        f"ageGroup/gender -> '{DEMOGRAPHICS_DEFAULT_METRICS}'."
                    ),
                },
                "dimensions": {
                    "type": "string",
                    "description": (
                        "Optional comma-separated dimensions: 'day', 'month', 'country', 'creatorContentType', 'day,creatorContentType', "
                        "'video' (requires sort + max_results unless filtered by video==<id>; cannot combine with creatorContentType), "
                        "'insightTrafficSourceType', 'deviceType', 'operatingSystem', 'ageGroup,gender', or 'elapsedVideoTimeRatio' (single video==<id> filter required)."
                    ),
                },
                "filters": {
                    "type": "string",
                    "description": (
                        "Optional semicolon-separated Analytics filters, e.g. 'creatorContentType==shorts' "
                        "(valid creatorContentType values: shorts, videoOnDemand, liveStream, story; uppercase SHORTS is auto-normalized), "
                        "'video==WrQuXnIM28Y', 'country==GB', or 'creatorContentType==shorts;country==US'."
                    ),
                },
                "sort": {
                    "type": "string",
                    "description": (
                        "Optional sort column prefixed with '-' for descending (e.g. '-views' or 'day'). "
                        "Must appear in metrics or dimensions. REQUIRED alongside max_results when dimensions='video' without a video==<id> filter."
                    ),
                },
                "max_results": {
                    "type": "integer",
                    "description": "Optional max rows (1-200). REQUIRED alongside sort when dimensions='video' without a video==<id> filter.",
                },
            },
        },
    },
    {
        "name": "get_video_analytics",
        "description": (
            "Fetch YouTube Analytics API v2 retention, traffic source, and engagement metrics for a single video or Short "
            "(auto-filtered to video==<video_id>). "
            "Omit dimensions for full video totals (views, watch minutes, avg view duration/percentage, likes, comments, shares, subscribers). "
            "Use dimensions='day' for daily trend, dimensions='insightTrafficSourceType' (or 'deviceType'/'operatingSystem') "
            "with metrics='views,engagedViews,estimatedMinutesWatched' (auto-selected if omitted; likes/comments/shares/subscribers/avgView* are unsupported), "
            "dimensions='insightTrafficSourceDetail' WITH filters='insightTrafficSourceType==<SOURCE>' (e.g. 'insightTrafficSourceType==YT_SEARCH'), "
            "or dimensions='elapsedVideoTimeRatio' for the audience retention curve (metrics='audienceWatchRatio,relativeRetentionPerformance', auto-selected if omitted). "
            "Note: YouTube Analytics API v2 does NOT expose stayed-to-watch or impressions/CTR metrics "
            "(e.g. stayedToWatch, shortsFeedImpressions, impressions, impressionsClickThroughRate); use views and engagedViews."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "video_id": {"type": "string", "description": "YouTube video ID."},
                "start_date": {"type": "string", "description": "Start date YYYY-MM-DD (default: 90 days ago UTC). Must be <= end_date."},
                "end_date": {"type": "string", "description": "End date YYYY-MM-DD (default: today UTC)."},
                "metrics": {
                    "type": "string",
                    "description": (
                        "Optional comma-separated metric list override. Omit to auto-select dimension-compatible defaults "
                        "(totals/day -> full engagement metrics; insightTrafficSourceType/insightTrafficSourceDetail/deviceType/operatingSystem -> 'views,engagedViews,estimatedMinutesWatched'; "
                        "elapsedVideoTimeRatio -> 'audienceWatchRatio,relativeRetentionPerformance')."
                    ),
                },
                "dimensions": {
                    "type": "string",
                    "description": (
                        "Optional breakdown dimension: 'day', 'insightTrafficSourceType', 'insightTrafficSourceDetail' "
                        "(requires filters='insightTrafficSourceType==...'), 'deviceType', 'operatingSystem', "
                        "'elapsedVideoTimeRatio' (audience retention curve), or 'ageGroup,gender'. Omit for totals."
                    ),
                },
                "filters": {
                    "type": "string",
                    "description": (
                        "Optional additional semicolon-separated filters appended to video==<video_id> "
                        "(REQUIRED as 'insightTrafficSourceType==<SOURCE>', e.g. 'insightTrafficSourceType==YT_SEARCH', "
                        "when dimensions='insightTrafficSourceDetail'; also supports e.g. 'country==US')."
                    ),
                },
                "sort": {"type": "string", "description": "Optional sort column (must appear in metrics or dimensions, e.g. '-views' or 'day')."},
                "max_results": {"type": "integer", "description": "Optional max rows (1-200) when dimensions is set."},
            },
            "required": ["video_id"],
        },
    },
    {
        "name": "create_upload_session",
        "description": (
            "Start a YouTube Data API v3 resumable video/Short upload session. Returns a single-video, "
            "credential-free `upload_url` so the caller can stream any local MP4/MOV file directly via HTTP PUT "
            "(`curl -sS -X PUT -H 'Content-Type: video/mp4' --upload-file <path> <upload_url>`) without exposing OAuth tokens. "
            "When `publish_at` is set, privacy_status is automatically set to 'private' as required by YouTube scheduling."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Video or Short title (required, 1-100 characters)."},
                "description": {"type": "string", "description": "Video description (up to 5000 characters; supports links and #Shorts)."},
                "privacy_status": {
                    "type": "string",
                    "description": "Visibility: 'private' (default), 'unlisted', or 'public'. Forced to 'private' if publish_at is provided.",
                },
                "publish_at": {
                    "type": "string",
                    "description": "Optional ISO-8601 UTC scheduled publish time (e.g. '2026-12-16T19:00:00Z'). Automatically sets privacyStatus='private'.",
                },
                "tags": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional keyword tags.",
                },
                "category_id": {
                    "type": "string",
                    "description": "YouTube category ID (default '28' for Science & Technology; '22' for People & Blogs).",
                },
                "made_for_kids": {
                    "type": "boolean",
                    "description": "selfDeclaredMadeForKids flag (default false).",
                },
                "contains_synthetic_media": {
                    "type": "boolean",
                    "description": "Optional YouTube altered/synthetic content disclosure flag.",
                },
                "default_language": {"type": "string", "description": "Optional BCP-47 title/description language (e.g. 'en')."},
                "default_audio_language": {"type": "string", "description": "Optional BCP-47 spoken audio language (e.g. 'en')."},
                "notify_subscribers": {
                    "type": "boolean",
                    "description": "Optional notifySubscribers query param (default true on YouTube).",
                },
                "mime_type": {
                    "type": "string",
                    "description": "Video MIME type (default 'video/mp4'; e.g. 'video/quicktime').",
                },
                "content_length": {
                    "type": "integer",
                    "description": "Optional exact byte size of the local video file for X-Upload-Content-Length.",
                },
            },
            "required": ["title"],
        },
    },
    {
        "name": "create_thumbnail_upload_session",
        "description": (
            "Start a credential-free resumable upload session to set a custom JPEG or PNG thumbnail "
            "on an existing YouTube video via thumbnails.set."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "video_id": {"type": "string", "description": "YouTube video ID."},
                "mime_type": {"type": "string", "description": "Thumbnail MIME type: 'image/jpeg' (default) or 'image/png'."},
                "content_length": {"type": "integer", "description": "Optional exact byte size of the thumbnail file."},
            },
            "required": ["video_id"],
        },
    },
    {
        "name": "update_video",
        "description": (
            "Safely update metadata and/or privacy/schedule settings on an existing YouTube video. "
            "Fetches the current snippet and status first and merges only the fields you provide so unspecified fields are preserved."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "video_id": {"type": "string", "description": "YouTube video ID."},
                "title": {"type": "string", "description": "Updated title (1-100 characters)."},
                "description": {"type": "string", "description": "Updated description."},
                "tags": {"type": "array", "items": {"type": "string"}, "description": "Updated tags list."},
                "category_id": {"type": "string", "description": "Updated YouTube category ID."},
                "privacy_status": {"type": "string", "description": "Updated visibility: 'private', 'unlisted', or 'public'."},
                "publish_at": {
                    "type": "string",
                    "description": "Optional ISO-8601 UTC scheduled publish time (forces privacyStatus='private'). Pass empty string '' to clear schedule.",
                },
                "made_for_kids": {"type": "boolean", "description": "Updated selfDeclaredMadeForKids value."},
                "contains_synthetic_media": {"type": "boolean", "description": "Updated synthetic media disclosure flag."},
                "default_language": {"type": "string", "description": "Updated BCP-47 language code."},
            },
            "required": ["video_id"],
        },
    },
    {
        "name": "create_comment",
        "description": "Post a top-level comment on a YouTube video or Short via commentThreads.insert.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "video_id": {"type": "string", "description": "Target YouTube video ID."},
                "text": {"type": "string", "description": "Plain comment text to post."},
            },
            "required": ["video_id", "text"],
        },
    },
    {
        "name": "reply_to_comment",
        "description": "Post a reply under an existing YouTube top-level comment thread via comments.insert.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "parent_id": {"type": "string", "description": "Parent top-level comment ID (commentThread id)."},
                "text": {"type": "string", "description": "Reply text."},
            },
            "required": ["parent_id", "text"],
        },
    },
    {
        "name": "list_captions",
        "description": (
            "List caption and subtitle tracks (SRT/VTT/auto-synced/manual) attached to a YouTube video via captions.list."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "video_id": {"type": "string", "description": "YouTube video ID to inspect caption/subtitle tracks for."},
            },
            "required": ["video_id"],
        },
    },
    {
        "name": "create_caption_upload_session",
        "description": (
            "Initiate a credential-free Google Resumable Upload session to attach a caption or subtitle track "
            "(.srt, .vtt, .sbv, .ttml, or plain transcript) to an uploaded YouTube video via captions.insert. "
            "Returns upload_url on https://www.googleapis.com/upload/youtube/v3/... so the agent can stream the local "
            "caption/subtitle file directly via curl PUT with zero OAuth credentials exposed."
        ),
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "video_id": {"type": "string", "description": "Target YouTube video ID."},
                "language": {
                    "type": "string",
                    "description": "BCP-47 language code for the caption/subtitle track (e.g. 'en', 'en-GB', 'en-US').",
                },
                "name": {
                    "type": "string",
                    "description": "Optional track display name (default '' for the primary track in that language; must be unique per language).",
                },
                "is_draft": {
                    "type": "boolean",
                    "description": "If true, upload the caption track as a draft not yet visible to viewers (default false).",
                },
                "sync": {
                    "type": "boolean",
                    "description": "Optional; set true to ask YouTube to automatically synchronize a plain-text transcript.",
                },
                "mime_type": {
                    "type": "string",
                    "description": "Caption/subtitle MIME type (default 'application/octet-stream'; e.g. 'text/vtt', 'application/x-subrip', 'text/plain').",
                },
                "content_length": {
                    "type": "integer",
                    "description": "Optional exact byte size of the local caption/subtitle file (sent as X-Upload-Content-Length).",
                },
            },
            "required": ["video_id", "language"],
        },
    },
    {
        "name": "delete_caption",
        "description": "Permanently delete a caption or subtitle track from a YouTube video by caption_id (irreversible).",
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "caption_id": {"type": "string", "description": "YouTube caption track ID (from list_captions) to delete."},
            },
            "required": ["caption_id"],
        },
    },
    {
        "name": "delete_comment",
        "description": "Permanently delete a YouTube comment by comment_id (irreversible).",
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "comment_id": {"type": "string", "description": "YouTube comment ID to delete."},
            },
            "required": ["comment_id"],
        },
    },
    {
        "name": "delete_video",
        "description": "Permanently delete a YouTube video from the connected channel (irreversible).",
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "video_id": {"type": "string", "description": "YouTube video ID to permanently delete."},
            },
            "required": ["video_id"],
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


def _validate_date(val: Any, fallback: str, label: str) -> str:
    s = str(val or "").strip() or fallback
    if not _DATE_RE.fullmatch(s):
        raise ValueError(f"Invalid {label} '{s}': expected YYYY-MM-DD.")
    return s


def _validate_iso_ts(val: Any, label: str) -> str:
    s = str(val or "").strip()
    if not _ISO_TS_RE.fullmatch(s):
        raise ValueError(f"Invalid {label} '{s}': expected ISO-8601 UTC timestamp like '2026-12-16T19:00:00Z'.")
    return s


def _validate_youtube_upload_url(url: str) -> str:
    s = str(url or "").strip()
    parsed = urllib.parse.urlparse(s)
    if (
        parsed.scheme != "https"
        or parsed.hostname not in ALLOWED_UPLOAD_HOSTS
        or not parsed.path.startswith("/upload/youtube/v3/")
    ):
        raise RuntimeError(f"Unexpected YouTube upload Location URL host/path: {parsed.scheme}://{parsed.netloc}{parsed.path}")
    return s


def _parse_iso8601_duration_seconds(raw: str) -> int | None:
    m = _ISO8601_DUR_RE.fullmatch(str(raw or "").strip())
    if not m:
        return None
    hours = int(m.group(1) or 0)
    minutes = int(m.group(2) or 0)
    seconds = int(m.group(3) or 0)
    return hours * 3600 + minutes * 60 + seconds


def _get_access_token_from_env() -> str:
    candidates = (
        os.environ.get("YOUTUBE_ACCESS_TOKEN"),
        os.environ.get("GOOGLE_ACCESS_TOKEN"),
        os.environ.get("access_token"),
        os.environ.get("ACCESS_TOKEN"),
        os.environ.get("OAUTH_ACCESS_TOKEN"),
        os.environ.get("token"),
        os.environ.get("TOKEN"),
    )
    for cand in candidates:
        c = str(cand or "").strip()
        if not c:
            continue
        if c.startswith("{"):
            try:
                blob = json.loads(c)
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"Invalid JSON YouTube credential blob: {exc}") from exc
            if isinstance(blob, dict):
                tok = str(blob.get("access_token") or blob.get("token") or "").strip()
                if tok:
                    return tok
        else:
            return c
    raise RuntimeError(
        "YouTube OAuth2 access token missing from Agent Signet Vault environment. "
        "Connect a YouTube account via OAuth2 in Agent Signet."
    )


def _token_fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:24]


def _api_request(
    method: str,
    url: str,
    *,
    token: str,
    query: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 45.0,
) -> tuple[int, dict[str, str], Any]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_API_HOSTS:
        raise ValueError(f"Refused request to non-YouTube Google API host: {parsed.netloc}")

    full_url = url
    if query:
        params: dict[str, str] = {}
        for k, v in query.items():
            if v is None or v == "":
                continue
            if isinstance(v, bool):
                params[str(k)] = "true" if v else "false"
            else:
                params[str(k)] = str(v)
        if params:
            sep = "&" if "?" in full_url else "?"
            full_url = f"{full_url}{sep}{urllib.parse.urlencode(params)}"

    headers: dict[str, str] = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "Agent-Signet-YouTube-MCP/0.1",
    }
    if extra_headers:
        headers.update(extra_headers)

    body_bytes: bytes | None = None
    if json_body is not None:
        headers.setdefault("Content-Type", "application/json; charset=UTF-8")
        body_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8")

    resp = _HTTP_POOL.request(
        full_url,
        method=method.upper(),
        headers=headers,
        body=body_bytes,
        timeout=timeout,
        raise_for_status=False,
    )
    resp_headers = {str(k).lower(): str(v) for k, v in (resp.headers.items() if hasattr(resp.headers, "items") else [])}
    raw = resp.body.decode("utf-8", errors="replace").strip()
    parsed_body: Any = {}
    if raw:
        try:
            parsed_body = json.loads(raw)
        except json.JSONDecodeError:
            parsed_body = {"raw": raw[:800]}

    if resp.status >= 400:
        err_msg = raw[:600] or f"HTTP {resp.status}"
        reason = ""
        if isinstance(parsed_body, dict) and isinstance(parsed_body.get("error"), dict):
            err = parsed_body["error"]
            err_msg = str(err.get("message") or err_msg)
            errors_list = err.get("errors")
            if isinstance(errors_list, list) and errors_list and isinstance(errors_list[0], dict):
                r = str(errors_list[0].get("reason") or "").strip()
                if r:
                    reason = f" ({r})"
        raise RuntimeError(f"YouTube API HTTP {resp.status}{reason}: {err_msg}")

    return resp.status, resp_headers, parsed_body


def _get_channel_item(token: str, channel_id: str | None = None) -> dict[str, Any]:
    q: dict[str, Any] = {"part": "snippet,statistics,contentDetails,status"}
    if channel_id:
        q["id"] = _validate_id(channel_id, "channel_id")
    else:
        q["mine"] = True
    _, _, body = _api_request("GET", f"{DATA_API_BASE}/channels", token=token, query=q)
    items = body.get("items") if isinstance(body, dict) else None
    if not isinstance(items, list) or not items:
        target = f"channel_id '{channel_id}'" if channel_id else "the authenticated Google account"
        raise RuntimeError(f"No YouTube channel found for {target}.")
    return items[0]


def _resolve_uploads_playlist_id(token: str, channel_id: str | None = None) -> tuple[str, str]:
    cache_key = f"{_token_fingerprint(token)}:{channel_id or 'mine'}"
    cached = _CHANNEL_CACHE.get(cache_key)
    if cached and cached.get("uploads_playlist_id"):
        return cached["channel_id"], cached["uploads_playlist_id"]
    ch = _get_channel_item(token, channel_id)
    cid = str(ch.get("id") or "")
    uploads = str(((ch.get("contentDetails") or {}).get("relatedPlaylists") or {}).get("uploads") or "").strip()
    if not uploads:
        raise RuntimeError(f"Channel '{cid}' does not expose an uploads playlist ID.")
    _CHANNEL_CACHE[cache_key] = {"channel_id": cid, "uploads_playlist_id": uploads}
    return cid, uploads


def _format_video_summary(item: dict[str, Any]) -> dict[str, Any]:
    vid = str(item.get("id") or "")
    snippet = item.get("snippet") if isinstance(item.get("snippet"), dict) else {}
    status = item.get("status") if isinstance(item.get("status"), dict) else {}
    stats = item.get("statistics") if isinstance(item.get("statistics"), dict) else {}
    cd = item.get("contentDetails") if isinstance(item.get("contentDetails"), dict) else {}
    dur_raw = str(cd.get("duration") or "")
    dur_sec = _parse_iso8601_duration_seconds(dur_raw)
    out: dict[str, Any] = {
        "id": vid,
        "title": snippet.get("title"),
        "description": snippet.get("description"),
        "published_at": snippet.get("publishedAt"),
        "channel_id": snippet.get("channelId"),
        "channel_title": snippet.get("channelTitle"),
        "category_id": snippet.get("categoryId"),
        "tags": snippet.get("tags") or [],
        "privacy_status": status.get("privacyStatus"),
        "publish_at": status.get("publishAt"),
        "upload_status": status.get("uploadStatus"),
        "made_for_kids": status.get("selfDeclaredMadeForKids"),
        "duration": dur_raw,
        "duration_seconds": dur_sec,
        "views": int(stats["viewCount"]) if str(stats.get("viewCount", "")).isdigit() else stats.get("viewCount"),
        "likes": int(stats["likeCount"]) if str(stats.get("likeCount", "")).isdigit() else stats.get("likeCount"),
        "comments": int(stats["commentCount"]) if str(stats.get("commentCount", "")).isdigit() else stats.get("commentCount"),
        "url": f"https://www.youtube.com/watch?v={vid}" if vid else "",
    }
    if vid and dur_sec is not None and dur_sec <= 180:
        out["shorts_url"] = f"https://www.youtube.com/shorts/{vid}"
    return out


def _normalize_analytics_filters(raw_filters: str) -> tuple[str, dict[str, str]]:
    """Validate and normalize semicolon-separated YouTube Analytics v2 filter expressions."""
    flt = str(raw_filters or "").strip()
    if not flt:
        return "", {}
    if not _FILTERS_RE.fullmatch(flt):
        raise ValueError("Invalid filters parameter.")
    normalized_clauses: list[str] = []
    filter_map: dict[str, str] = {}
    for clause in flt.split(";"):
        part = clause.strip()
        if not part:
            continue
        if "==" not in part:
            raise ValueError(
                f"Invalid filter clause '{part}': YouTube Analytics API v2 filters use 'dimension==value' "
                "(semicolon-separated for multiple filters, e.g. 'creatorContentType==shorts;country==GB')."
            )
        key, raw_val = part.split("==", 1)
        key = key.strip()
        raw_val = raw_val.strip()
        if not key or not raw_val:
            raise ValueError(f"Invalid filter clause '{part}': expected non-empty 'dimension==value'.")
        if key == "creatorContentType":
            norm_vals: list[str] = []
            for item in raw_val.split(","):
                tok = item.strip()
                if not tok:
                    continue
                mapped = _CREATOR_CONTENT_TYPE_ALIASES.get(tok.lower())
                if not mapped:
                    raise ValueError(
                        f"Invalid creatorContentType filter value '{tok}'. "
                        f"Valid YouTube Analytics API v2 values are: {', '.join(_VALID_CREATOR_CONTENT_TYPES)} "
                        "(e.g. filters='creatorContentType==shorts')."
                    )
                norm_vals.append(mapped)
            if not norm_vals:
                raise ValueError(
                    "Invalid creatorContentType filter: expected one of "
                    f"{', '.join(_VALID_CREATOR_CONTENT_TYPES)}."
                )
            raw_val = ",".join(norm_vals)
        filter_map[key] = raw_val
        normalized_clauses.append(f"{key}=={raw_val}")
    return ";".join(normalized_clauses), filter_map


def _prepare_analytics_query(name: str, args: dict[str, Any]) -> tuple[dict[str, Any], str, str]:
    """Build and pre-flight validate a YouTube Analytics API v2 reports.query request."""
    today = datetime.datetime.now(datetime.timezone.utc).date()
    default_days = 90 if name == "get_video_analytics" else 28
    default_start = (today - datetime.timedelta(days=default_days)).isoformat()
    start_date = _validate_date(args.get("start_date"), default_start, "start_date")
    end_date = _validate_date(args.get("end_date"), today.isoformat(), "end_date")
    if start_date > end_date:
        raise ValueError(f"Invalid date range: start_date ({start_date}) must be <= end_date ({end_date}).")

    dims = ""
    dim_list: list[str] = []
    if args.get("dimensions"):
        dims = str(args["dimensions"]).strip()
        if not _DIMS_RE.fullmatch(dims):
            raise ValueError("Invalid dimensions parameter.")
        dim_list = [d.strip() for d in dims.split(",") if d.strip()]
        dims = ",".join(dim_list)
    dim_set = set(dim_list)

    filter_str = ""
    filter_map: dict[str, str] = {}
    if name == "get_video_analytics":
        video_id = _validate_id(args.get("video_id"), "video_id")
        filter_str = f"video=={video_id}"
        filter_map = {"video": video_id}
        if args.get("filters"):
            extra_str, extra_map = _normalize_analytics_filters(str(args["filters"]))
            if "video" in extra_map and extra_map["video"] != video_id:
                raise ValueError(
                    f"Conflicting video filter '{extra_map['video']}': `get_video_analytics` is already bound to video_id='{video_id}'."
                )
            extra_clauses = [c for c in extra_str.split(";") if c and not c.startswith("video==")]
            for k, v in extra_map.items():
                if k != "video":
                    filter_map[k] = v
            if extra_clauses:
                filter_str = f"video=={video_id};" + ";".join(extra_clauses)
    elif args.get("filters"):
        filter_str, filter_map = _normalize_analytics_filters(str(args["filters"]))

    raw_metrics = str(args.get("metrics") or "").strip()
    if raw_metrics:
        metrics = raw_metrics
    elif "elapsedVideoTimeRatio" in dim_set:
        metrics = RETENTION_DEFAULT_METRICS
    elif dim_set & _DEMOGRAPHICS_DIMS:
        metrics = DEMOGRAPHICS_DEFAULT_METRICS
    elif dim_set & _TRAFFIC_OR_DEVICE_DIMS:
        metrics = TRAFFIC_DEVICE_DEFAULT_METRICS
    else:
        metrics = DEFAULT_ANALYTICS_METRICS

    if not _METRICS_RE.fullmatch(metrics):
        raise ValueError("Invalid metrics parameter.")
    metric_list = [m.strip() for m in metrics.split(",") if m.strip()]
    if not metric_list:
        raise ValueError("Invalid metrics parameter: at least one metric is required.")
    metrics = ",".join(metric_list)
    metric_set = set(metric_list)

    for m in metric_list:
        unsupported_hint = _UNSUPPORTED_ANALYTICS_METRICS.get(m.lower())
        if unsupported_hint:
            raise ValueError(f"Unsupported YouTube Analytics API v2 metric '{m}': {unsupported_hint}")

    srt = ""
    if args.get("sort"):
        srt = str(args["sort"]).strip()
        if not _SORT_RE.fullmatch(srt):
            raise ValueError("Invalid sort parameter.")

    max_results_val: int | None = None
    if args.get("max_results") is not None:
        max_results_val = max(1, min(200, int(args["max_results"])))

    # Pre-flight YouTube Analytics API v2 compatibility checks
    if "video" in dim_set and "creatorContentType" in dim_set:
        raise ValueError(
            "YouTube Analytics API v2 does not support combining 'video' and 'creatorContentType' in `dimensions`. "
            "Use `dimensions='video'` with `filters='creatorContentType==shorts'` (plus `sort='-views'` and `max_results=20`) instead."
        )
    if "video" in dim_set and "video" not in filter_map:
        if not srt or max_results_val is None:
            raise ValueError(
                "YouTube Analytics API v2 requires BOTH `sort` (e.g. '-views' or '-estimatedMinutesWatched') "
                "and `max_results` (1-200) when `dimensions` includes 'video' without a `video==<id>` filter. "
                "Example: dimensions='video', filters='creatorContentType==shorts', sort='-views', max_results=20."
            )

    if "elapsedVideoTimeRatio" in dim_set:
        if len(dim_set) > 1:
            raise ValueError(
                "YouTube Analytics API v2 requires `dimensions='elapsedVideoTimeRatio'` by itself "
                "(cannot be combined with other dimensions)."
            )
        vid_flt = filter_map.get("video", "")
        if not vid_flt or "," in vid_flt:
            raise ValueError(
                "YouTube Analytics API v2 requires filtering to a single video (`filters='video==<video_id>'`, "
                "or call `get_video_analytics`) when `dimensions='elapsedVideoTimeRatio'`."
            )
        bad_ret = sorted(metric_set - _RETENTION_METRICS)
        if bad_ret:
            raise ValueError(
                f"YouTube Analytics API v2 does not support metric(s) {', '.join(bad_ret)} with `dimensions='elapsedVideoTimeRatio'`. "
                f"Use `metrics='{RETENTION_DEFAULT_METRICS}'` (or omit `metrics`)."
            )

    if dim_set & _DEMOGRAPHICS_DIMS:
        bad_demo = sorted(metric_set - _DEMOGRAPHICS_METRICS)
        if bad_demo:
            raise ValueError(
                f"YouTube Analytics API v2 does not support metric(s) {', '.join(bad_demo)} with `dimensions='{dims}'`. "
                f"Demographics reports only support `metrics='{DEMOGRAPHICS_DEFAULT_METRICS}'`."
            )

    if dim_set & _TRAFFIC_OR_DEVICE_DIMS:
        bad_td = sorted(metric_set & _TRAFFIC_OR_DEVICE_UNSUPPORTED_METRICS)
        if bad_td:
            raise ValueError(
                f"YouTube Analytics API v2 does not support metric(s) {', '.join(bad_td)} with `dimensions='{dims}'`. "
                "Traffic source, playback location, device, and OS reports only support view/watch-time metrics such as "
                "'views,engagedViews,estimatedMinutesWatched' (or 'views,estimatedMinutesWatched')."
            )
        if "insightTrafficSourceDetail" in dim_set and "insightTrafficSourceType" not in filter_map:
            raise ValueError(
                "YouTube Analytics API v2 requires an `insightTrafficSourceType==...` filter "
                "(e.g. filters='insightTrafficSourceType==YT_SEARCH') when `dimensions` includes 'insightTrafficSourceDetail'."
            )

    if srt:
        allowed_sort_cols = metric_set | dim_set
        for sort_tok in srt.split(","):
            col = sort_tok.strip().lstrip("-")
            if col and col not in allowed_sort_cols:
                raise ValueError(
                    f"Invalid sort column '{sort_tok.strip()}': YouTube Analytics API v2 requires every `sort` column "
                    f"to appear in `metrics` or `dimensions` (available: {', '.join(sorted(allowed_sort_cols))})."
                )

    q: dict[str, Any] = {
        "ids": "channel==MINE",
        "startDate": start_date,
        "endDate": end_date,
        "metrics": metrics,
    }
    if dims:
        q["dimensions"] = dims
    if filter_str:
        q["filters"] = filter_str
    if srt:
        q["sort"] = srt
    if max_results_val is not None:
        q["maxResults"] = max_results_val
    return q, start_date, end_date


def _format_analytics_400_hint(tool_name: str, query: dict[str, Any]) -> str:
    """Build a concise self-correcting hint when YouTube Analytics API v2 returns HTTP 400."""
    dims = query.get("dimensions") or "(none)"
    flt = query.get("filters") or "(none)"
    metrics = query.get("metrics") or "(default)"
    return (
        f" [YouTube Analytics v2 query hint for {tool_name} — sent dimensions={dims}, filters={flt}, metrics={metrics}: "
        "Valid combinations include: "
        "(1) Channel/Shorts totals or daily trend: dimensions=''|'day'|'creatorContentType'|'day,creatorContentType' with default metrics (+ engagedViews), "
        "optional filters='creatorContentType==shorts' (values: shorts, videoOnDemand, liveStream, story); "
        "(2) Top videos/Shorts: dimensions='video', sort='-views', max_results=20 (optional filters='creatorContentType==shorts'; do not combine video+creatorContentType in dimensions); "
        "(3) Traffic/device/OS: dimensions='insightTrafficSourceType'|'deviceType'|'operatingSystem' with metrics='views,engagedViews,estimatedMinutesWatched' (no likes/comments/shares/subscribers/avgView*); "
        "(4) Single-video retention curve: get_video_analytics(..., dimensions='elapsedVideoTimeRatio', metrics='audienceWatchRatio,relativeRetentionPerformance'); "
        "(5) Demographics: dimensions='ageGroup,gender', metrics='viewerPercentage'. "
        "Note: impressions/CTR metrics (shortsFeedImpressions, impressions, impressionsClickThroughRate) are unavailable in YouTube Analytics API v2 — use views,engagedViews.]"
    )


def _normalize_analytics(payload: dict[str, Any]) -> dict[str, Any]:
    headers = payload.get("columnHeaders") if isinstance(payload.get("columnHeaders"), list) else []
    col_names = [str(h.get("name") or f"col_{idx}") for idx, h in enumerate(headers) if isinstance(h, dict)]
    rows = payload.get("rows") if isinstance(payload.get("rows"), list) else []
    records: list[dict[str, Any]] = []
    for row in rows:
        if isinstance(row, list):
            rec = {col_names[i]: row[i] for i in range(min(len(col_names), len(row)))}
            records.append(rec)
    out = dict(payload)
    out["records"] = records
    if len(records) == 1:
        out["summary"] = records[0]
    return out


def _handle_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    secrets: list[str] = []
    try:
        token = _get_access_token_from_env()
        secrets.append(token)
        if os.environ.get("client_secret"):
            secrets.append(os.environ["client_secret"])

        if name == "get_channel_profile":
            ch_id = str(args.get("channel_id") or "").strip() or None
            ch = _get_channel_item(token, ch_id)
            snippet = ch.get("snippet") if isinstance(ch.get("snippet"), dict) else {}
            stats = ch.get("statistics") if isinstance(ch.get("statistics"), dict) else {}
            uploads = str(((ch.get("contentDetails") or {}).get("relatedPlaylists") or {}).get("uploads") or "")
            data: Any = {
                "channel_id": ch.get("id"),
                "title": snippet.get("title"),
                "custom_url": snippet.get("customUrl"),
                "description": snippet.get("description"),
                "published_at": snippet.get("publishedAt"),
                "country": snippet.get("country"),
                "uploads_playlist_id": uploads,
                "subscriber_count": int(stats["subscriberCount"]) if str(stats.get("subscriberCount", "")).isdigit() else stats.get("subscriberCount"),
                "video_count": int(stats["videoCount"]) if str(stats.get("videoCount", "")).isdigit() else stats.get("videoCount"),
                "view_count": int(stats["viewCount"]) if str(stats.get("viewCount", "")).isdigit() else stats.get("viewCount"),
                "status": ch.get("status") or {},
            }

        elif name == "list_videos":
            ch_id = str(args.get("channel_id") or "").strip() or None
            resolved_cid, uploads_pl = _resolve_uploads_playlist_id(token, ch_id)
            max_results = max(1, min(50, int(args.get("max_results", 20))))
            pl_query: dict[str, Any] = {
                "part": "snippet,contentDetails",
                "playlistId": uploads_pl,
                "maxResults": max_results,
            }
            if args.get("page_token"):
                pl_query["pageToken"] = str(args["page_token"]).strip()
            try:
                _, _, pl_body = _api_request("GET", f"{DATA_API_BASE}/playlistItems", token=token, query=pl_query)
            except RuntimeError as exc:
                if "HTTP 404" in str(exc) and "playlistNotFound" in str(exc):
                    pl_body = {"items": [], "pageInfo": {"totalResults": 0}}
                else:
                    raise
            pl_items = pl_body.get("items") if isinstance(pl_body, dict) and isinstance(pl_body.get("items"), list) else []
            vids: list[str] = []
            for item in pl_items:
                if not isinstance(item, dict):
                    continue
                vid = str(((item.get("contentDetails") or {}).get("videoId")) or ((item.get("snippet") or {}).get("resourceId") or {}).get("videoId") or "").strip()
                if vid:
                    vids.append(vid)

            videos: list[dict[str, Any]] = []
            if vids:
                _, _, v_body = _api_request(
                    "GET",
                    f"{DATA_API_BASE}/videos",
                    token=token,
                    query={"part": "snippet,status,statistics,contentDetails", "id": ",".join(vids)},
                )
                by_id = {
                    str(v.get("id") or ""): _format_video_summary(v)
                    for v in (v_body.get("items") or [])
                    if isinstance(v, dict) and v.get("id")
                }
                for vid in vids:
                    if vid in by_id:
                        videos.append(by_id[vid])

            data = {
                "channel_id": resolved_cid,
                "uploads_playlist_id": uploads_pl,
                "videos": videos,
                "next_page_token": pl_body.get("nextPageToken") if isinstance(pl_body, dict) else None,
                "total_results": ((pl_body.get("pageInfo") or {}).get("totalResults")) if isinstance(pl_body, dict) else len(videos),
            }

        elif name == "get_video":
            video_id = _validate_id(args.get("video_id"), "video_id")
            _, _, body = _api_request(
                "GET",
                f"{DATA_API_BASE}/videos",
                token=token,
                query={"part": "snippet,status,statistics,contentDetails,liveStreamingDetails", "id": video_id},
            )
            items = body.get("items") if isinstance(body, dict) else None
            if not isinstance(items, list) or not items:
                raise RuntimeError(f"YouTube video '{video_id}' not found.")
            summary = _format_video_summary(items[0])
            summary["raw"] = items[0]
            data = summary

        elif name == "list_comments":
            video_id = _validate_id(args.get("video_id"), "video_id")
            max_results = max(1, min(100, int(args.get("max_results", 50))))
            order = str(args.get("order") or "time").strip().lower()
            if order not in {"time", "relevance"}:
                raise ValueError("order must be 'time' or 'relevance'.")
            q: dict[str, Any] = {
                "part": "snippet,replies",
                "videoId": video_id,
                "maxResults": max_results,
                "order": order,
                "textFormat": "plainText",
            }
            if args.get("search_terms"):
                q["searchTerms"] = str(args["search_terms"]).strip()
            if args.get("page_token"):
                q["pageToken"] = str(args["page_token"]).strip()
            try:
                _, _, body = _api_request("GET", f"{DATA_API_BASE}/commentThreads", token=token, query=q)
            except RuntimeError as exc:
                msg = str(exc)
                if "HTTP 403" in msg and ("commentsDisabled" in msg or "disabled comments" in msg.lower()):
                    data = {
                        "video_id": video_id,
                        "comments": [],
                        "total_returned": 0,
                        "comments_disabled": True,
                        "next_page_token": None,
                        "note": "Comments are disabled on this video.",
                    }
                else:
                    raise
            else:
                threads: list[dict[str, Any]] = []
                for item in (body.get("items") or []) if isinstance(body, dict) else []:
                    if not isinstance(item, dict):
                        continue
                    top_snip = (((item.get("snippet") or {}).get("topLevelComment") or {}).get("snippet")) or {}
                    top_id = str((((item.get("snippet") or {}).get("topLevelComment") or {}).get("id")) or item.get("id") or "")
                    replies_out = []
                    for rep in ((item.get("replies") or {}).get("comments")) or []:
                        if not isinstance(rep, dict):
                            continue
                        rs = rep.get("snippet") or {}
                        replies_out.append({
                            "id": rep.get("id"),
                            "author": rs.get("authorDisplayName"),
                            "text": rs.get("textOriginal") or rs.get("textDisplay"),
                            "like_count": rs.get("likeCount"),
                            "published_at": rs.get("publishedAt"),
                        })
                    threads.append({
                        "thread_id": item.get("id"),
                        "comment_id": top_id,
                        "author": top_snip.get("authorDisplayName"),
                        "author_channel_id": ((top_snip.get("authorChannelId") or {}).get("value")),
                        "text": top_snip.get("textOriginal") or top_snip.get("textDisplay"),
                        "like_count": top_snip.get("likeCount"),
                        "published_at": top_snip.get("publishedAt"),
                        "total_reply_count": (item.get("snippet") or {}).get("totalReplyCount", 0),
                        "replies": replies_out,
                    })
                data = {
                    "video_id": video_id,
                    "comments": threads,
                    "total_returned": len(threads),
                    "comments_disabled": False,
                    "next_page_token": body.get("nextPageToken") if isinstance(body, dict) else None,
                }

        elif name in {"get_channel_analytics", "get_video_analytics"}:
            q, start_date, end_date = _prepare_analytics_query(name, args)
            try:
                _, _, body = _api_request("GET", f"{ANALYTICS_API_BASE}/reports", token=token, query=q)
            except RuntimeError as exc:
                msg = str(exc)
                if "HTTP 400" in msg:
                    raise RuntimeError(msg + _format_analytics_400_hint(name, q)) from exc
                raise
            data = _normalize_analytics(body if isinstance(body, dict) else {})
            data["start_date"] = start_date
            data["end_date"] = end_date
            if name == "get_video_analytics":
                data["video_id"] = args["video_id"].strip()

        elif name == "create_upload_session":
            title = str(args.get("title") or "").strip()
            if not title:
                raise ValueError("title is required.")
            if len(title) > 100:
                raise ValueError(f"title exceeds YouTube's 100-character limit ({len(title)} chars).")
            description = str(args.get("description") or "")
            if len(description) > 5000:
                raise ValueError(f"description exceeds YouTube's 5000-character limit ({len(description)} chars).")

            publish_at = ""
            if args.get("publish_at"):
                publish_at = _validate_iso_ts(args["publish_at"], "publish_at")

            raw_privacy = str(args.get("privacy_status") or "private").strip().lower()
            if raw_privacy not in VALID_PRIVACY_STATUSES:
                raise ValueError("privacy_status must be 'private', 'unlisted', or 'public'.")
            effective_privacy = "private" if publish_at else raw_privacy

            mime_type = str(args.get("mime_type") or "video/mp4").strip()
            if not mime_type or "/" not in mime_type or any(c in mime_type for c in ("\r", "\n", " ")):
                raise ValueError("Invalid mime_type.")

            snippet: dict[str, Any] = {
                "title": title,
                "description": description,
                "categoryId": str(args.get("category_id") or "28").strip(),
            }
            if isinstance(args.get("tags"), list) and args["tags"]:
                snippet["tags"] = [str(t).strip() for t in args["tags"] if str(t).strip()]
            if args.get("default_language"):
                snippet["defaultLanguage"] = str(args["default_language"]).strip()
            if args.get("default_audio_language"):
                snippet["defaultAudioLanguage"] = str(args["default_audio_language"]).strip()

            status_obj: dict[str, Any] = {
                "privacyStatus": effective_privacy,
                "selfDeclaredMadeForKids": bool(args.get("made_for_kids", False)),
            }
            if publish_at:
                status_obj["publishAt"] = publish_at
            if args.get("contains_synthetic_media") is not None:
                status_obj["containsSyntheticMedia"] = bool(args["contains_synthetic_media"])

            q = {"uploadType": "resumable", "part": "snippet,status"}
            if args.get("notify_subscribers") is not None:
                q["notifySubscribers"] = bool(args["notify_subscribers"])

            extra_headers = {"X-Upload-Content-Type": mime_type}
            content_length: int | None = None
            if args.get("content_length") is not None:
                content_length = int(args["content_length"])
                if content_length <= 0:
                    raise ValueError("content_length must be a positive integer.")
                extra_headers["X-Upload-Content-Length"] = str(content_length)

            http_status, resp_headers, _ = _api_request(
                "POST",
                f"{UPLOAD_API_BASE}/videos",
                token=token,
                query=q,
                json_body={"snippet": snippet, "status": status_obj},
                extra_headers=extra_headers,
            )
            upload_url = resp_headers.get("location", "").strip()
            if not upload_url:
                raise RuntimeError(f"YouTube resumable upload init returned HTTP {http_status} without a Location URL.")
            upload_url = _validate_youtube_upload_url(upload_url)
            data = {
                "upload_url": upload_url,
                "title": title,
                "privacy_status": effective_privacy,
                "publish_at": publish_at or None,
                "category_id": snippet["categoryId"],
                "made_for_kids": status_obj["selfDeclaredMadeForKids"],
                "mime_type": mime_type,
                "content_length": content_length,
                "next_step": (
                    f"Stream the local video directly with: "
                    f"curl -sS -X PUT -H 'Content-Type: {mime_type}' --upload-file '/abs/path/to/video.mp4' '{upload_url}' "
                    "(no OAuth header required; response JSON contains the uploaded YouTube video id)."
                ),
            }

        elif name == "create_thumbnail_upload_session":
            video_id = _validate_id(args.get("video_id"), "video_id")
            mime_type = str(args.get("mime_type") or "image/jpeg").strip().lower()
            if mime_type not in VALID_THUMBNAIL_MIMES:
                raise ValueError("mime_type must be 'image/jpeg' or 'image/png'.")
            extra_headers = {"X-Upload-Content-Type": mime_type}
            content_length = None
            if args.get("content_length") is not None:
                content_length = int(args["content_length"])
                if content_length <= 0:
                    raise ValueError("content_length must be a positive integer.")
                extra_headers["X-Upload-Content-Length"] = str(content_length)
            http_status, resp_headers, _ = _api_request(
                "POST",
                f"{UPLOAD_API_BASE}/thumbnails/set",
                token=token,
                query={"videoId": video_id, "uploadType": "resumable"},
                extra_headers=extra_headers,
            )
            upload_url = resp_headers.get("location", "").strip()
            if not upload_url:
                raise RuntimeError(f"YouTube thumbnail upload init returned HTTP {http_status} without a Location URL.")
            upload_url = _validate_youtube_upload_url(upload_url)
            data = {
                "video_id": video_id,
                "upload_url": upload_url,
                "mime_type": mime_type,
                "content_length": content_length,
                "next_step": (
                    f"Stream the thumbnail image directly with: "
                    f"curl -sS -X PUT -H 'Content-Type: {mime_type}' --upload-file '/abs/path/to/cover.jpg' '{upload_url}'"
                ),
            }

        elif name == "update_video":
            video_id = _validate_id(args.get("video_id"), "video_id")
            _, _, existing_body = _api_request(
                "GET",
                f"{DATA_API_BASE}/videos",
                token=token,
                query={"part": "snippet,status", "id": video_id},
            )
            items = existing_body.get("items") if isinstance(existing_body, dict) else None
            if not isinstance(items, list) or not items:
                raise RuntimeError(f"YouTube video '{video_id}' not found.")
            cur = items[0]
            cur_snip = cur.get("snippet") if isinstance(cur.get("snippet"), dict) else {}
            cur_status = cur.get("status") if isinstance(cur.get("status"), dict) else {}

            new_snip: dict[str, Any] = {
                "title": str(cur_snip.get("title") or ""),
                "description": str(cur_snip.get("description") or ""),
                "categoryId": str(cur_snip.get("categoryId") or "28"),
            }
            if cur_snip.get("tags") is not None:
                new_snip["tags"] = list(cur_snip["tags"])
            if cur_snip.get("defaultLanguage"):
                new_snip["defaultLanguage"] = cur_snip["defaultLanguage"]

            if args.get("title") is not None:
                t = str(args["title"]).strip()
                if not t or len(t) > 100:
                    raise ValueError("title must be 1-100 characters.")
                new_snip["title"] = t
            if args.get("description") is not None:
                d = str(args["description"])
                if len(d) > 5000:
                    raise ValueError("description exceeds 5000 characters.")
                new_snip["description"] = d
            if args.get("tags") is not None:
                new_snip["tags"] = [str(x).strip() for x in args["tags"] if str(x).strip()]
            if args.get("category_id") is not None:
                new_snip["categoryId"] = str(args["category_id"]).strip()
            if args.get("default_language") is not None:
                new_snip["defaultLanguage"] = str(args["default_language"]).strip()

            new_status: dict[str, Any] = {
                "privacyStatus": str(cur_status.get("privacyStatus") or "private"),
            }
            if cur_status.get("publishAt"):
                new_status["publishAt"] = cur_status["publishAt"]
            if cur_status.get("selfDeclaredMadeForKids") is not None:
                new_status["selfDeclaredMadeForKids"] = bool(cur_status["selfDeclaredMadeForKids"])
            if cur_status.get("containsSyntheticMedia") is not None:
                new_status["containsSyntheticMedia"] = bool(cur_status["containsSyntheticMedia"])

            if args.get("privacy_status") is not None:
                ps = str(args["privacy_status"]).strip().lower()
                if ps not in VALID_PRIVACY_STATUSES:
                    raise ValueError("privacy_status must be 'private', 'unlisted', or 'public'.")
                new_status["privacyStatus"] = ps
                if ps != "private" and "publish_at" not in args:
                    new_status.pop("publishAt", None)

            if "publish_at" in args:
                raw_pa = str(args.get("publish_at") or "").strip()
                if raw_pa:
                    new_status["publishAt"] = _validate_iso_ts(raw_pa, "publish_at")
                    new_status["privacyStatus"] = "private"
                else:
                    new_status.pop("publishAt", None)

            if args.get("made_for_kids") is not None:
                new_status["selfDeclaredMadeForKids"] = bool(args["made_for_kids"])
            if args.get("contains_synthetic_media") is not None:
                new_status["containsSyntheticMedia"] = bool(args["contains_synthetic_media"])

            _, _, updated = _api_request(
                "PUT",
                f"{DATA_API_BASE}/videos",
                token=token,
                query={"part": "snippet,status"},
                json_body={"id": video_id, "snippet": new_snip, "status": new_status},
            )
            data = _format_video_summary(updated if isinstance(updated, dict) else {"id": video_id})

        elif name == "create_comment":
            video_id = _validate_id(args.get("video_id"), "video_id")
            text = str(args.get("text") or "").strip()
            if not text:
                raise ValueError("text is required.")
            _, _, created = _api_request(
                "POST",
                f"{DATA_API_BASE}/commentThreads",
                token=token,
                query={"part": "snippet"},
                json_body={
                    "snippet": {
                        "videoId": video_id,
                        "topLevelComment": {"snippet": {"textOriginal": text}},
                    }
                },
            )
            data = created

        elif name == "reply_to_comment":
            parent_id = _validate_id(args.get("parent_id"), "parent_id")
            text = str(args.get("text") or "").strip()
            if not text:
                raise ValueError("text is required.")
            _, _, created = _api_request(
                "POST",
                f"{DATA_API_BASE}/comments",
                token=token,
                query={"part": "snippet"},
                json_body={"snippet": {"parentId": parent_id, "textOriginal": text}},
            )
            data = created

        elif name == "list_captions":
            video_id = _validate_id(args.get("video_id"), "video_id")
            _, _, body = _api_request(
                "GET",
                f"{DATA_API_BASE}/captions",
                token=token,
                query={"part": "snippet", "videoId": video_id},
            )
            items = body.get("items") if isinstance(body, dict) and isinstance(body.get("items"), list) else []
            tracks = []
            for item in items:
                snip = item.get("snippet") if isinstance(item.get("snippet"), dict) else {}
                tracks.append(
                    {
                        "id": str(item.get("id") or ""),
                        "video_id": str(snip.get("videoId") or video_id),
                        "language": snip.get("language"),
                        "name": snip.get("name") or "",
                        "track_kind": snip.get("trackKind"),
                        "status": snip.get("status"),
                        "is_draft": snip.get("isDraft"),
                        "is_auto_synced": snip.get("isAutoSynced"),
                        "is_cc": snip.get("isCC"),
                        "last_updated": snip.get("lastUpdated"),
                    }
                )
            data = {"video_id": video_id, "count": len(tracks), "captions": tracks}

        elif name == "create_caption_upload_session":
            video_id = _validate_id(args.get("video_id"), "video_id")
            language = str(args.get("language") or "").strip()
            if not language or not re.fullmatch(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*", language):
                raise ValueError("Invalid language: expected BCP-47 language code like 'en' or 'en-GB'.")
            track_name = str(args.get("name") or "").strip()
            if len(track_name) > 150:
                raise ValueError("name must be 150 characters or fewer.")
            is_draft = bool(args.get("is_draft", False))
            mime_type = str(args.get("mime_type") or "application/octet-stream").strip()
            if not mime_type or "/" not in mime_type or any(c in mime_type for c in ("\r", "\n", " ")):
                raise ValueError("Invalid mime_type.")

            q: dict[str, Any] = {"uploadType": "resumable", "part": "snippet"}
            sync_val = args.get("sync")
            if sync_val is not None:
                q["sync"] = bool(sync_val)

            extra_headers = {"X-Upload-Content-Type": mime_type}
            content_length: int | None = None
            if args.get("content_length") is not None:
                content_length = int(args["content_length"])
                if content_length <= 0:
                    raise ValueError("content_length must be a positive integer.")
                extra_headers["X-Upload-Content-Length"] = str(content_length)

            snippet_payload: dict[str, Any] = {
                "videoId": video_id,
                "language": language,
                "name": track_name,
                "isDraft": is_draft,
            }
            http_status, resp_headers, _ = _api_request(
                "POST",
                f"{UPLOAD_API_BASE}/captions",
                token=token,
                query=q,
                json_body={"snippet": snippet_payload},
                extra_headers=extra_headers,
            )
            upload_url = resp_headers.get("location", "").strip()
            if not upload_url:
                raise RuntimeError(f"YouTube caption upload init returned HTTP {http_status} without a Location URL.")
            upload_url = _validate_youtube_upload_url(upload_url)
            data = {
                "video_id": video_id,
                "language": language,
                "name": track_name,
                "is_draft": is_draft,
                "sync": bool(sync_val) if sync_val is not None else None,
                "upload_url": upload_url,
                "mime_type": mime_type,
                "content_length": content_length,
                "next_step": (
                    f"Stream the local caption/subtitle file directly with: "
                    f"curl -sS -X PUT -H 'Content-Type: {mime_type}' --upload-file '/abs/path/to/captions.srt' '{upload_url}' "
                    "(no OAuth header required; response JSON contains the uploaded caption track id)."
                ),
            }

        elif name == "delete_caption":
            caption_id = _validate_id(args.get("caption_id"), "caption_id")
            _, _, _ = _api_request("DELETE", f"{DATA_API_BASE}/captions", token=token, query={"id": caption_id})
            data = {"deleted": True, "caption_id": caption_id}

        elif name == "delete_comment":
            comment_id = _validate_id(args.get("comment_id"), "comment_id")
            _, _, _ = _api_request("DELETE", f"{DATA_API_BASE}/comments", token=token, query={"id": comment_id})
            data = {"deleted": True, "comment_id": comment_id}

        elif name == "delete_video":
            video_id = _validate_id(args.get("video_id"), "video_id")
            _, _, _ = _api_request("DELETE", f"{DATA_API_BASE}/videos", token=token, query={"id": video_id})
            data = {"deleted": True, "video_id": video_id}

        else:
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown YouTube tool: {name}"}]}

        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=True)}]}
    except urllib.error.HTTPError as exc:
        detail = _scrub(exc.read().decode("utf-8", errors="replace")[:800], secrets)
        return {"isError": True, "content": [{"type": "text", "text": f"YouTube HTTP {exc.code}: {detail}"}]}
    except Exception as exc:
        return {"isError": True, "content": [{"type": "text", "text": f"YouTube error: {_scrub(str(exc), secrets)}"}]}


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
                "serverInfo": {"name": "signet-youtube", "version": "0.1.0"},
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
