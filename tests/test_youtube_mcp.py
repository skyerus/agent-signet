from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agent_signet import server
from agent_signet.oauth_onboarding import (
    OAUTH_PROVIDER_PRESETS,
    list_oauth_client_choices,
    resolve_oauth_client_credentials,
)
from agent_signet.registry import IntegrationRegistry
from agent_signet.servers import youtube_mcp


class _FakeResp:
    def __init__(
        self,
        payload: dict | list | str = "",
        status: int = 200,
        headers: dict[str, str] | None = None,
    ):
        self.status = status
        self.headers = headers or {}
        if isinstance(payload, (dict, list)):
            self.body = json.dumps(payload).encode("utf-8")
        else:
            self.body = payload.encode("utf-8")


class TestYouTubeMCP(unittest.TestCase):
    def setUp(self) -> None:
        youtube_mcp._CHANNEL_CACHE.clear()

    def test_manifest_preset_and_google_oauth_family_reuse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            manifest = IntegrationRegistry(data_dir).get("youtube")
            self.assertIsNotNone(manifest)
            assert manifest is not None
            self.assertEqual(manifest["id"], "youtube")
            self.assertEqual(manifest["category"], "social")
            self.assertEqual(manifest["default_transport"]["args"], ["-m", "agent_signet.servers.youtube_mcp"])
            self.assertIn("https://www.googleapis.com/auth/youtube.upload", manifest["auth"]["scopes"])
            self.assertIn("https://www.googleapis.com/auth/youtube.force-ssl", manifest["auth"]["scopes"])
            self.assertIn("https://www.googleapis.com/auth/yt-analytics.readonly", manifest["auth"]["scopes"])

            self.assertIn("youtube", OAUTH_PROVIDER_PRESETS)
            preset = OAUTH_PROVIDER_PRESETS["youtube"]
            self.assertEqual(preset["env_prefix"], "GOOGLE")
            self.assertTrue(preset["use_pkce"])

            # Verify 'youtube' automatically inherits existing Google OAuth app credentials from Vault
            ctx = server.SignetContext(data_dir)
            try:
                ctx.store.upsert_account(
                    account_id="google-workspace-sable-house",
                    provider="google-workspace",
                    label="Sable House Workspace",
                    auth_type="oauth2",
                    secrets_dict={
                        "access_token": "ya29.ws_tok",
                        "refresh_token": "1//ws_ref",
                        "client_id": "123456789-sablehouse.apps.googleusercontent.com",
                        "client_secret": "GOCSPX-sablehouse-secret",
                        "token_url": "https://oauth2.googleapis.com/token",
                    },
                )
                cid, csec, source = resolve_oauth_client_credentials(ctx, "youtube")
                self.assertEqual(cid, "123456789-sablehouse.apps.googleusercontent.com")
                self.assertEqual(csec, "GOCSPX-sablehouse-secret")
                self.assertEqual(source, "vault_account")

                choices = list_oauth_client_choices(ctx, "youtube")
                self.assertEqual(len(choices), 1)
                self.assertEqual(choices[0]["id"], "vault:google-workspace-sable-house")
            finally:
                ctx.upstreams.shutdown()

    def test_channel_profile_list_videos_and_get_video(self) -> None:
        def fake_request(url, method="GET", headers=None, body=None, timeout=45.0, raise_for_status=False):
            self.assertEqual(headers["Authorization"], "Bearer ya29.YT_SECRET_TEST")
            if "/youtube/v3/channels?" in url:
                return _FakeResp(
                    {
                        "items": [
                            {
                                "id": "UCvipNPWtiyG1J5mCaWEQG0A",
                                "snippet": {
                                    "title": "Sable House Dev",
                                    "customUrl": "@sablehousedev",
                                    "country": "GB",
                                },
                                "statistics": {
                                    "subscriberCount": "42",
                                    "videoCount": "2",
                                    "viewCount": "3150",
                                },
                                "contentDetails": {"relatedPlaylists": {"uploads": "UUvipNPWtiyG1J5mCaWEQG0A"}},
                                "status": {"privacyStatus": "public"},
                            }
                        ]
                    }
                )
            if "/youtube/v3/playlistItems?" in url:
                self.assertIn("playlistId=UUvipNPWtiyG1J5mCaWEQG0A", url)
                return _FakeResp(
                    {
                        "pageInfo": {"totalResults": 2},
                        "items": [
                            {"contentDetails": {"videoId": "WrQuXnIM28Y"}},
                            {"contentDetails": {"videoId": "LongVid9999"}},
                        ],
                    }
                )
            if "/youtube/v3/videos?" in url and "id=WrQuXnIM28Y%2CLongVid9999" in url:
                return _FakeResp(
                    {
                        "items": [
                            {
                                "id": "WrQuXnIM28Y",
                                "snippet": {"title": "I turned my gym app into a 3D gym", "categoryId": "28"},
                                "status": {"privacyStatus": "public", "selfDeclaredMadeForKids": False},
                                "statistics": {"viewCount": "1420", "likeCount": "35", "commentCount": "4"},
                                "contentDetails": {"duration": "PT34S"},
                            },
                            {
                                "id": "LongVid9999",
                                "snippet": {"title": "Deep dive build log", "categoryId": "28"},
                                "status": {"privacyStatus": "private", "publishAt": "2026-12-20T18:00:00Z"},
                                "statistics": {"viewCount": "0", "likeCount": "0", "commentCount": "0"},
                                "contentDetails": {"duration": "PT12M5S"},
                            },
                        ]
                    }
                )
            if "/youtube/v3/videos?" in url and "id=WrQuXnIM28Y" in url:
                return _FakeResp(
                    {
                        "items": [
                            {
                                "id": "WrQuXnIM28Y",
                                "snippet": {"title": "I turned my gym app into a 3D gym", "categoryId": "28"},
                                "status": {"privacyStatus": "public"},
                                "statistics": {"viewCount": "1420", "likeCount": "35", "commentCount": "4"},
                                "contentDetails": {"duration": "PT34S"},
                            }
                        ]
                    }
                )
            raise AssertionError(f"Unexpected request: {method} {url}")

        with mock.patch.dict(os.environ, {"access_token": "ya29.YT_SECRET_TEST"}, clear=True), \
             mock.patch.object(youtube_mcp._HTTP_POOL, "request", side_effect=fake_request):
            prof_res = youtube_mcp._handle_call("get_channel_profile", {})
            self.assertFalse(prof_res.get("isError", False))
            prof = json.loads(prof_res["content"][0]["text"])
            self.assertEqual(prof["channel_id"], "UCvipNPWtiyG1J5mCaWEQG0A")
            self.assertEqual(prof["custom_url"], "@sablehousedev")
            self.assertEqual(prof["subscriber_count"], 42)

            list_res = youtube_mcp._handle_call("list_videos", {"max_results": 10})
            self.assertFalse(list_res.get("isError", False))
            listed = json.loads(list_res["content"][0]["text"])
            self.assertEqual(len(listed["videos"]), 2)
            self.assertEqual(listed["videos"][0]["duration_seconds"], 34)
            self.assertEqual(listed["videos"][0]["shorts_url"], "https://www.youtube.com/shorts/WrQuXnIM28Y")
            self.assertEqual(listed["videos"][1]["duration_seconds"], 725)
            self.assertNotIn("shorts_url", listed["videos"][1])

            vid_res = youtube_mcp._handle_call("get_video", {"video_id": "WrQuXnIM28Y"})
            self.assertFalse(vid_res.get("isError", False))
            vid = json.loads(vid_res["content"][0]["text"])
            self.assertEqual(vid["views"], 1420)

    def test_analytics_normalization(self) -> None:
        def fake_request(url, method="GET", headers=None, body=None, timeout=45.0, raise_for_status=False):
            self.assertTrue(url.startswith("https://youtubeanalytics.googleapis.com/v2/reports?"))
            self.assertIn("ids=channel%3D%3DMINE", url)
            if "filters=video%3D%3DWrQuXnIM28Y" in url:
                return _FakeResp(
                    {
                        "columnHeaders": [
                            {"name": "views"},
                            {"name": "averageViewDuration"},
                            {"name": "averageViewPercentage"},
                        ],
                        "rows": [[1420, 29, 86.4]],
                    }
                )
            return _FakeResp(
                {
                    "columnHeaders": [{"name": "day"}, {"name": "views"}],
                    "rows": [["2026-12-14", 600], ["2026-12-15", 820]],
                }
            )

        with mock.patch.dict(os.environ, {"access_token": "ya29.ANALYTICS_TOK"}, clear=True), \
             mock.patch.object(youtube_mcp._HTTP_POOL, "request", side_effect=fake_request):
            vres = youtube_mcp._handle_call(
                "get_video_analytics",
                {"video_id": "WrQuXnIM28Y", "start_date": "2026-12-01", "end_date": "2026-12-15"},
            )
            self.assertFalse(vres.get("isError", False))
            vdata = json.loads(vres["content"][0]["text"])
            self.assertEqual(vdata["summary"]["views"], 1420)
            self.assertEqual(vdata["summary"]["averageViewPercentage"], 86.4)

            cres = youtube_mcp._handle_call(
                "get_channel_analytics",
                {"start_date": "2026-12-14", "end_date": "2026-12-15", "dimensions": "day", "metrics": "views"},
            )
            self.assertFalse(cres.get("isError", False))
            cdata = json.loads(cres["content"][0]["text"])
            self.assertEqual(len(cdata["records"]), 2)
            self.assertEqual(cdata["records"][1]["views"], 820)

    def test_analytics_preflight_validation_shorts_normalization_smart_defaults_and_400_hints(self) -> None:
        seen_urls: list[str] = []

        def fake_request(url, method="GET", headers=None, body=None, timeout=45.0, raise_for_status=False):
            seen_urls.append(url)
            if "filters=country%3D%3DZZ" in url:
                return _FakeResp(
                    {
                        "error": {
                            "code": 400,
                            "message": "The query is not supported.",
                            "errors": [{"reason": "badRequest"}],
                        }
                    },
                    status=400,
                )
            return _FakeResp({"columnHeaders": [{"name": "views"}], "rows": [[123]]})

        with (
            mock.patch.dict(os.environ, {"access_token": "ya29.ANALYTICS_TEST"}, clear=True),
            mock.patch.object(youtube_mcp._HTTP_POOL, "request", side_effect=fake_request),
        ):
            # 1. Uppercase Shorts/VOD/Live filter values auto-normalize to camelCase required by YouTube Analytics API v2
            res_shorts = youtube_mcp._handle_call(
                "get_channel_analytics",
                {
                    "start_date": "2026-12-01",
                    "end_date": "2026-12-16",
                    "dimensions": "video",
                    "filters": "creatorContentType==SHORTS",
                    "sort": "-views",
                    "max_results": 10,
                },
            )
            self.assertFalse(res_shorts.get("isError", False), res_shorts)
            self.assertIn("filters=creatorContentType%3D%3Dshorts", seen_urls[-1])

            res_vod = youtube_mcp._handle_call(
                "get_channel_analytics",
                {"start_date": "2026-12-01", "end_date": "2026-12-16", "filters": "creatorContentType==VIDEO_ON_DEMAND,LIVE_STREAM"},
            )
            self.assertFalse(res_vod.get("isError", False), res_vod)
            self.assertIn("filters=creatorContentType%3D%3DvideoOnDemand%2CliveStream", seen_urls[-1])

            # 2. Smart dimension-aware defaults when metrics is omitted
            res_traffic = youtube_mcp._handle_call(
                "get_channel_analytics",
                {"start_date": "2026-12-01", "end_date": "2026-12-16", "dimensions": "insightTrafficSourceType"},
            )
            self.assertFalse(res_traffic.get("isError", False), res_traffic)
            self.assertIn("metrics=views%2CestimatedMinutesWatched", seen_urls[-1])

            res_ret = youtube_mcp._handle_call(
                "get_video_analytics",
                {"video_id": "WrQuXnIM28Y", "start_date": "2026-12-01", "end_date": "2026-12-16", "dimensions": "elapsedVideoTimeRatio"},
            )
            self.assertFalse(res_ret.get("isError", False), res_ret)
            self.assertIn("metrics=audienceWatchRatio%2CrelativeRetentionPerformance", seen_urls[-1])

            res_demo = youtube_mcp._handle_call(
                "get_channel_analytics",
                {"start_date": "2026-12-01", "end_date": "2026-12-16", "dimensions": "ageGroup,gender"},
            )
            self.assertFalse(res_demo.get("isError", False), res_demo)
            self.assertIn("metrics=viewerPercentage", seen_urls[-1])

            # 3. Pre-flight rejections catch invalid combinations BEFORE hitting YouTube API
            url_count_before = len(seen_urls)
            invalid_cases = [
                # video dimension without sort + max_results
                ("get_channel_analytics", {"dimensions": "video"}, "requires BOTH `sort`"),
                ("get_channel_analytics", {"dimensions": "video", "sort": "-views"}, "requires BOTH `sort`"),
                ("get_channel_analytics", {"dimensions": "video", "max_results": 10}, "requires BOTH `sort`"),
                # video + creatorContentType combined in dimensions
                (
                    "get_channel_analytics",
                    {"dimensions": "video,creatorContentType", "sort": "-views", "max_results": 10},
                    "filters='creatorContentType==shorts'",
                ),
                # unknown creatorContentType filter value
                ("get_channel_analytics", {"filters": "creatorContentType==reel"}, "Valid YouTube Analytics API v2 values"),
                # insightTrafficSourceType / deviceType with unsupported metrics
                (
                    "get_channel_analytics",
                    {"dimensions": "insightTrafficSourceType", "metrics": "views,likes,averageViewPercentage"},
                    "views,engagedViews,estimatedMinutesWatched",
                ),
                (
                    "get_video_analytics",
                    {"video_id": "WrQuXnIM28Y", "dimensions": "deviceType", "metrics": "views,subscribersGained"},
                    "does not support metric(s) subscribersGained",
                ),
                # elapsedVideoTimeRatio without single video filter or with bad metric
                (
                    "get_channel_analytics",
                    {"dimensions": "elapsedVideoTimeRatio"},
                    "single video",
                ),
                (
                    "get_video_analytics",
                    {"video_id": "WrQuXnIM28Y", "dimensions": "elapsedVideoTimeRatio", "metrics": "views"},
                    "audienceWatchRatio,relativeRetentionPerformance",
                ),
                # ageGroup/gender with bad metric
                (
                    "get_channel_analytics",
                    {"dimensions": "ageGroup,gender", "metrics": "views"},
                    "viewerPercentage",
                ),
                # sort referencing unrequested metric/dimension
                (
                    "get_channel_analytics",
                    {"dimensions": "day", "metrics": "views", "sort": "-likes"},
                    "every `sort` column",
                ),
                # start_date > end_date
                (
                    "get_channel_analytics",
                    {"start_date": "2026-12-20", "end_date": "2026-12-10"},
                    "must be <= end_date",
                ),
                # invalid/Studio-only metrics (shortsFeedImpressions, impressions, CTR, etc.)
                (
                    "get_channel_analytics",
                    {"metrics": "views,shortsFeedImpressions", "filters": "creatorContentType==shorts"},
                    "shortsFeedImpressions",
                ),
                (
                    "get_video_analytics",
                    {"video_id": "WrQuXnIM28Y", "metrics": "views,impressions,impressionsClickThroughRate"},
                    "impressions",
                ),
                (
                    "get_channel_analytics",
                    {"metrics": "views,shortsViews"},
                    "creatorContentType==shorts",
                ),
                (
                    "get_channel_analytics",
                    {"metrics": "views,shortsFeedViews"},
                    "creatorContentType==shorts",
                ),
                (
                    "get_video_analytics",
                    {"video_id": "WrQuXnIM28Y", "metrics": "views,shortsFeedViews"},
                    "views,engagedViews",
                ),
                (
                    "get_channel_analytics",
                    {"metrics": "views,viewedPercentage"},
                    "averageViewPercentage",
                ),
                (
                    "get_channel_analytics",
                    {"metrics": "views,averagePercentageViewed"},
                    "averageViewPercentage",
                ),
                (
                    "get_channel_analytics",
                    {"metrics": "views,watchTime"},
                    "estimatedMinutesWatched",
                ),
                # bare SHORTS filter without dimension==value
                (
                    "get_channel_analytics",
                    {"filters": "SHORTS"},
                    "dimension==value",
                ),
            ]
            for tool_name, targs, expected_hint in invalid_cases:
                bad_res = youtube_mcp._handle_call(tool_name, targs)
                self.assertTrue(bad_res.get("isError"), f"Expected pre-flight error for {tool_name}({targs})")
                self.assertIn(expected_hint, bad_res["content"][0]["text"], f"Missing hint for {tool_name}({targs})")
            self.assertEqual(len(seen_urls), url_count_before, "Pre-flight errors must not issue upstream HTTP calls")

            # Valid metrics like engagedViews and cardImpressions must still pass pre-flight
            res_engaged = youtube_mcp._handle_call(
                "get_channel_analytics",
                {
                    "start_date": "2026-12-01",
                    "end_date": "2026-12-16",
                    "metrics": "views,engagedViews,cardImpressions",
                    "filters": "creatorContentType==SHORTS",
                },
            )
            self.assertFalse(res_engaged.get("isError", False), res_engaged)
            self.assertIn("metrics=views%2CengagedViews%2CcardImpressions", seen_urls[-1])
            self.assertIn("filters=creatorContentType%3D%3Dshorts", seen_urls[-1])

            # get_video_analytics accepts optional `filters` (e.g. insightTrafficSourceType==YT_SEARCH with insightTrafficSourceDetail)
            res_detail = youtube_mcp._handle_call(
                "get_video_analytics",
                {
                    "video_id": "WrQuXnIM28Y",
                    "start_date": "2026-12-01",
                    "end_date": "2026-12-16",
                    "dimensions": "insightTrafficSourceDetail",
                    "filters": "insightTrafficSourceType==YT_SEARCH",
                },
            )
            self.assertFalse(res_detail.get("isError", False), res_detail)
            self.assertIn("dimensions=insightTrafficSourceDetail", seen_urls[-1])
            self.assertIn("filters=video%3D%3DWrQuXnIM28Y%3BinsightTrafficSourceType%3D%3DYT_SEARCH", seen_urls[-1])

            # Duplicate matching video filter deduplicates; conflicting video filter fails pre-flight
            res_dup = youtube_mcp._handle_call(
                "get_video_analytics",
                {
                    "video_id": "WrQuXnIM28Y",
                    "filters": "video==WrQuXnIM28Y;country==US",
                },
            )
            self.assertFalse(res_dup.get("isError", False), res_dup)
            self.assertIn("filters=video%3D%3DWrQuXnIM28Y%3Bcountry%3D%3DUS", seen_urls[-1])

            res_conflict = youtube_mcp._handle_call(
                "get_video_analytics",
                {
                    "video_id": "WrQuXnIM28Y",
                    "filters": "video==OtherVid99",
                },
            )
            self.assertTrue(res_conflict.get("isError"))
            self.assertIn("Conflicting video filter", res_conflict["content"][0]["text"])

            # 4. Upstream HTTP 400 fallback appends actionable YouTube Analytics v2 query hints
            res_400 = youtube_mcp._handle_call(
                "get_channel_analytics",
                {"start_date": "2026-12-01", "end_date": "2026-12-16", "filters": "country==ZZ"},
            )
            self.assertTrue(res_400.get("isError"))
            err_text = res_400["content"][0]["text"]
            self.assertIn("The query is not supported", err_text)
            self.assertIn("creatorContentType==shorts", err_text)
            self.assertIn("insightTrafficSourceType", err_text)
            self.assertIn("elapsedVideoTimeRatio", err_text)

        # 5. Tool schemas clearly document valid combinations
        tools_by_name = {t["name"]: t for t in youtube_mcp.TOOLS}
        ch_desc = tools_by_name["get_channel_analytics"]["description"]
        self.assertIn("creatorContentType==shorts", ch_desc)
        self.assertIn("dimensions='video'", ch_desc)
        self.assertIn("insightTrafficSourceType", ch_desc)
        self.assertIn("insightTrafficSourceDetail", ch_desc)
        self.assertIn("stayedToWatch", ch_desc)
        self.assertIn("shortsFeedImpressions", ch_desc)
        vid_tool = tools_by_name["get_video_analytics"]
        vid_desc = vid_tool["description"]
        self.assertIn("elapsedVideoTimeRatio", vid_desc)
        self.assertIn("insightTrafficSourceType", vid_desc)
        self.assertIn("insightTrafficSourceDetail", vid_desc)
        self.assertIn("stayedToWatch", vid_desc)
        self.assertIn("shortsFeedImpressions", vid_desc)
        self.assertIn("filters", vid_tool["inputSchema"]["properties"])

    def test_list_comments_handles_comments_disabled_gracefully_and_preserves_other_403s(self) -> None:
        def fake_request(url, method="GET", headers=None, body=None, timeout=45.0, raise_for_status=False):
            if "videoId=DisabledVid1" in url:
                return _FakeResp(
                    {
                        "error": {
                            "code": 403,
                            "message": "The video identified by the videoId parameter has disabled comments.",
                            "errors": [
                                {
                                    "message": "The video identified by the videoId parameter has disabled comments.",
                                    "domain": "youtube.commentThread",
                                    "reason": "commentsDisabled",
                                }
                            ],
                        }
                    },
                    status=403,
                )
            if "videoId=QuotaVid1" in url:
                return _FakeResp(
                    {
                        "error": {
                            "code": 403,
                            "message": "The request cannot be completed because you have exceeded your quota.",
                            "errors": [{"reason": "quotaExceeded"}],
                        }
                    },
                    status=403,
                )
            if "videoId=EnabledVid1" in url:
                return _FakeResp(
                    {
                        "items": [
                            {
                                "id": "UgxThread1",
                                "snippet": {
                                    "totalReplyCount": 1,
                                    "topLevelComment": {
                                        "id": "UgxTop1",
                                        "snippet": {
                                            "authorDisplayName": "Alice",
                                            "authorChannelId": {"value": "UC123"},
                                            "textOriginal": "Great build!",
                                            "likeCount": 7,
                                            "publishedAt": "2026-12-17T10:00:00Z",
                                        },
                                    },
                                },
                                "replies": {
                                    "comments": [
                                        {
                                            "id": "UgxRep1",
                                            "snippet": {
                                                "authorDisplayName": "Sable House",
                                                "textOriginal": "Thanks!",
                                                "likeCount": 2,
                                                "publishedAt": "2026-12-17T10:05:00Z",
                                            },
                                        }
                                    ]
                                },
                            }
                        ]
                    }
                )
            raise AssertionError(f"Unexpected request: {method} {url}")

        with (
            mock.patch.dict(os.environ, {"access_token": "ya29.COMMENTS_TOK"}, clear=True),
            mock.patch.object(youtube_mcp._HTTP_POOL, "request", side_effect=fake_request),
        ):
            # 1. commentsDisabled HTTP 403 returns clean structured non-error payload
            res_dis = youtube_mcp._handle_call("list_comments", {"video_id": "DisabledVid1"})
            self.assertFalse(res_dis.get("isError", False), res_dis)
            payload = json.loads(res_dis["content"][0]["text"])
            self.assertEqual(payload["video_id"], "DisabledVid1")
            self.assertEqual(payload["comments"], [])
            self.assertEqual(payload["total_returned"], 0)
            self.assertTrue(payload["comments_disabled"])
            self.assertIsNone(payload["next_page_token"])
            self.assertIn("disabled", payload["note"].lower())

            # 2. Normal video returns comments with total_returned and comments_disabled=False
            res_ok = youtube_mcp._handle_call("list_comments", {"video_id": "EnabledVid1"})
            self.assertFalse(res_ok.get("isError", False), res_ok)
            ok_payload = json.loads(res_ok["content"][0]["text"])
            self.assertEqual(ok_payload["total_returned"], 1)
            self.assertFalse(ok_payload["comments_disabled"])
            self.assertEqual(ok_payload["comments"][0]["text"], "Great build!")
            self.assertEqual(ok_payload["comments"][0]["replies"][0]["text"], "Thanks!")

            # 3. Other HTTP 403 reasons (e.g. quotaExceeded) MUST still fail with isError=True
            res_quota = youtube_mcp._handle_call("list_comments", {"video_id": "QuotaVid1"})
            self.assertTrue(res_quota.get("isError"))
            self.assertIn("quotaExceeded", res_quota["content"][0]["text"])

    def test_resumable_upload_session_scheduling_and_host_validation(self) -> None:
        seen_bodies: list[dict] = []

        def fake_request(url, method="GET", headers=None, body=None, timeout=45.0, raise_for_status=False):
            if "/upload/youtube/v3/videos?" in url:
                parsed = json.loads(body.decode("utf-8"))
                seen_bodies.append(parsed)
                self.assertEqual(headers["X-Upload-Content-Type"], "video/mp4")
                self.assertEqual(headers["X-Upload-Content-Length"], "41865411")
                if parsed["snippet"]["title"] == "Bad Location":
                    return _FakeResp("", status=200, headers={"Location": "https://evil.example.com/upload/youtube/v3/videos"})
                return _FakeResp(
                    "",
                    status=200,
                    headers={"Location": "https://www.googleapis.com/upload/youtube/v3/videos?uploadType=resumable&upload_id=ADPycdTest123"},
                )
            if "/upload/youtube/v3/thumbnails/set?" in url:
                self.assertIn("videoId=WrQuXnIM28Y", url)
                self.assertEqual(headers["X-Upload-Content-Type"], "image/jpeg")
                return _FakeResp(
                    "",
                    status=200,
                    headers={"Location": "https://www.googleapis.com/upload/youtube/v3/thumbnails/set?uploadType=resumable&upload_id=Thumb123"},
                )
            raise AssertionError(f"Unexpected request: {method} {url}")

        with mock.patch.dict(os.environ, {"access_token": "ya29.UPLOAD_TOK"}, clear=True), \
             mock.patch.object(youtube_mcp._HTTP_POOL, "request", side_effect=fake_request):
            # When publish_at is provided, privacyStatus must be forced to 'private' even if caller asked for 'public'
            res = youtube_mcp._handle_call(
                "create_upload_session",
                {
                    "title": "How I ported my iOS app to Android in a weekend #Shorts",
                    "description": "Prompt in description.",
                    "privacy_status": "public",
                    "publish_at": "2026-12-16T19:00:00Z",
                    "tags": ["coding", "android", "ai"],
                    "content_length": 41865411,
                },
            )
            self.assertFalse(res.get("isError", False))
            out = json.loads(res["content"][0]["text"])
            self.assertEqual(out["privacy_status"], "private")
            self.assertEqual(out["publish_at"], "2026-12-16T19:00:00Z")
            self.assertIn("upload_id=ADPycdTest123", out["upload_url"])
            self.assertEqual(seen_bodies[0]["status"]["privacyStatus"], "private")
            self.assertEqual(seen_bodies[0]["status"]["publishAt"], "2026-12-16T19:00:00Z")
            self.assertFalse(seen_bodies[0]["status"]["selfDeclaredMadeForKids"])

            # Reject evil redirect Location host
            bad = youtube_mcp._handle_call(
                "create_upload_session",
                {"title": "Bad Location", "content_length": 41865411},
            )
            self.assertTrue(bad.get("isError"))
            self.assertIn("Unexpected YouTube upload Location URL", bad["content"][0]["text"])

            # Reject title > 100 chars (pass valid content_length so we genuinely test title validation, not KeyError)
            before_bodies = len(seen_bodies)
            too_long = youtube_mcp._handle_call(
                "create_upload_session",
                {"title": "x" * 101, "content_length": 41865411},
            )
            self.assertTrue(too_long.get("isError"))
            self.assertIn("100", too_long["content"][0]["text"])
            self.assertEqual(len(seen_bodies), before_bodies)

            # Thumbnail resumable session
            thumb = youtube_mcp._handle_call(
                "create_thumbnail_upload_session",
                {"video_id": "WrQuXnIM28Y", "mime_type": "image/jpeg"},
            )
            self.assertFalse(thumb.get("isError", False))
            self.assertIn("upload_id=Thumb123", json.loads(thumb["content"][0]["text"])["upload_url"])

    def test_update_video_safe_merge_comments_and_secret_scrubbing(self) -> None:
        put_payloads: list[dict] = []

        def fake_request(url, method="GET", headers=None, body=None, timeout=45.0, raise_for_status=False):
            if method == "GET" and "/youtube/v3/videos?" in url and "id=VidKeep1" in url:
                return _FakeResp(
                    {
                        "items": [
                            {
                                "id": "VidKeep1",
                                "snippet": {
                                    "title": "Original Title",
                                    "description": "Original Desc",
                                    "categoryId": "28",
                                    "tags": ["swift", "kotlin"],
                                },
                                "status": {
                                    "privacyStatus": "private",
                                    "publishAt": "2026-12-18T18:00:00Z",
                                    "selfDeclaredMadeForKids": False,
                                },
                            }
                        ]
                    }
                )
            if method == "PUT" and "/youtube/v3/videos?" in url:
                parsed = json.loads(body.decode("utf-8"))
                put_payloads.append(parsed)
                return _FakeResp(parsed)
            if method == "POST" and "/youtube/v3/commentThreads?" in url:
                parsed = json.loads(body.decode("utf-8"))
                self.assertEqual(parsed["snippet"]["videoId"], "VidKeep1")
                self.assertEqual(parsed["snippet"]["topLevelComment"]["snippet"]["textOriginal"], "Full prompt below!")
                return _FakeResp({"id": "UgxThread1"})
            if method == "POST" and "/youtube/v3/comments?" in url:
                parsed = json.loads(body.decode("utf-8"))
                self.assertEqual(parsed["snippet"]["parentId"], "UgxThread1")
                return _FakeResp({"id": "UgxReply1"})
            if method == "DELETE" and "/youtube/v3/comments?" in url:
                return _FakeResp("", status=204)
            if method == "GET" and "/youtube/v3/videos?" in url and "id=BadTok" in url:
                return _FakeResp(
                    {"error": {"message": "Invalid credential ya29.SUPER_SECRET_YT_TOKEN"}},
                    status=401,
                )
            raise AssertionError(f"Unexpected request: {method} {url}")

        with mock.patch.dict(os.environ, {"access_token": "ya29.SUPER_SECRET_YT_TOKEN"}, clear=True), \
             mock.patch.object(youtube_mcp._HTTP_POOL, "request", side_effect=fake_request):
            upd = youtube_mcp._handle_call(
                "update_video",
                {"video_id": "VidKeep1", "description": "Updated prompt in description", "privacy_status": "public"},
            )
            self.assertFalse(upd.get("isError", False))
            self.assertEqual(put_payloads[0]["snippet"]["title"], "Original Title")
            self.assertEqual(put_payloads[0]["snippet"]["tags"], ["swift", "kotlin"])
            self.assertEqual(put_payloads[0]["snippet"]["description"], "Updated prompt in description")
            self.assertEqual(put_payloads[0]["status"]["privacyStatus"], "public")
            self.assertNotIn("publishAt", put_payloads[0]["status"])

            c1 = youtube_mcp._handle_call("create_comment", {"video_id": "VidKeep1", "text": "Full prompt below!"})
            self.assertFalse(c1.get("isError", False))
            c2 = youtube_mcp._handle_call("reply_to_comment", {"parent_id": "UgxThread1", "text": "Thanks!"})
            self.assertFalse(c2.get("isError", False))
            c3 = youtube_mcp._handle_call("delete_comment", {"comment_id": "UgxReply1"})
            self.assertFalse(c3.get("isError", False))

            err = youtube_mcp._handle_call("get_video", {"video_id": "BadTok"})
            self.assertTrue(err.get("isError"))
            self.assertNotIn("ya29.SUPER_SECRET_YT_TOKEN", err["content"][0]["text"])
            self.assertIn("[REDACTED]", err["content"][0]["text"])

    def test_stdio_jsonrpc_handshake_and_web_ui_preset(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "src")
        proc = subprocess.Popen(
            [sys.executable, "-m", "agent_signet.servers.youtube_mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n")
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n")
            proc.stdin.flush()
            init_resp = json.loads(proc.stdout.readline())
            list_resp = json.loads(proc.stdout.readline())
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "signet-youtube")
            tools_by_name = {t["name"]: t for t in list_resp["result"]["tools"]}
            self.assertTrue(tools_by_name["get_channel_profile"]["annotations"]["readOnlyHint"])
            self.assertTrue(tools_by_name["get_video_analytics"]["annotations"]["readOnlyHint"])
            self.assertFalse(tools_by_name["create_upload_session"]["annotations"]["readOnlyHint"])
            self.assertTrue(tools_by_name["delete_video"]["annotations"]["destructiveHint"])
            self.assertTrue(tools_by_name["delete_comment"]["annotations"]["destructiveHint"])
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()

        from agent_signet.web_ui import DASHBOARD_HTML

        scripts = re.findall(r"<script[^>]*>(.*?)</script>", DASHBOARD_HTML, re.S)
        combined = "\n;\n".join(scripts)
        self.assertIn("'youtube':", combined)
        self.assertIn('value="youtube"', DASHBOARD_HTML)
        node_bin = shutil.which("node")
        if node_bin:
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
                tf.write(combined)
                js_path = tf.name
            try:
                chk = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True, timeout=10)
                self.assertEqual(chk.returncode, 0, f"DASHBOARD_HTML JS syntax error: {chk.stderr}")
            finally:
                Path(js_path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
