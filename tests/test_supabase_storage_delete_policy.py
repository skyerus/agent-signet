"""Unit and Hub /v1/evaluate tests for scoped Supabase Storage staging deletion policy."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch

from agent_signet.alignment import AlignmentVerdict, JudgeConfig
from agent_signet.host_auth import host_headers
from agent_signet.policy import (
    evaluate_rbac_and_tier,
    parse_judged_storage_delete_prefix,
    validate_grants,
)
from agent_signet.registry import IntegrationRegistry
from agent_signet.server import SignetContext, create_server
from agent_signet.supabase_tools import get_supabase_storage_tool_spec
from agent_signet.web_ui import DASHBOARD_HTML


_DELETE_TOOL_META = get_supabase_storage_tool_spec("storage_delete_object")
assert _DELETE_TOOL_META is not None


class TestJudgedStorageDeletePolicyUnit(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = IntegrationRegistry(Path(__file__).resolve().parents[1] / "integrations")

    def test_prefix_parser_accepts_string_and_dict_forms_and_normalizes_segment_boundary(self) -> None:
        self.assertEqual(
            parse_judged_storage_delete_prefix("staging-bucket/ig-staging/"),
            ("staging-bucket", "ig-staging/"),
        )
        self.assertEqual(
            parse_judged_storage_delete_prefix("staging-bucket/ig-staging"),
            ("staging-bucket", "ig-staging/"),
        )
        self.assertEqual(
            parse_judged_storage_delete_prefix("staging-bucket/ig-staging/scheduled/"),
            ("staging-bucket", "ig-staging/scheduled/"),
        )
        self.assertEqual(
            parse_judged_storage_delete_prefix({"bucket": "staging-bucket", "prefix": "ig-staging/"}),
            ("staging-bucket", "ig-staging/"),
        )
        self.assertEqual(
            parse_judged_storage_delete_prefix({"bucket": "staging-bucket", "prefix": "ig-staging"}),
            ("staging-bucket", "ig-staging/"),
        )

    def test_prefix_parser_rejects_empty_wildcard_traversal_and_malformed_entries(self) -> None:
        bad_entries: list[Any] = [
            "",
            "staging-bucket",
            "staging-bucket/",
            "staging-bucket//",
            "staging-bucket/*",
            "staging-bucket/*/",
            "staging-bucket/ig-*/",
            "*/ig-staging/",
            "staging-bucket/ig-staging//nested/",
            "staging-bucket/ig-staging/../prod/",
            "staging-bucket/ig-staging/./nested/",
            "staging-bucket/ig-staging/%2e%2e/",
            "staging-bucket/ig-staging/%2f/",
            "staging-bucket/ig-staging/%5c/",
            "staging-bucket/ig-staging\\nested/",
            "staging-bucket/ig-staging\x00/",
            " staging-bucket/ig-staging/",
            "staging-bucket/ig-staging/ ",
            {"bucket": "staging-bucket", "prefix": ""},
            {"bucket": "staging-bucket", "prefix": "/"},
            {"bucket": "staging-bucket", "prefix": "*"},
            {"bucket": "staging-bucket", "prefix": "/ig-staging/"},
            {"bucket": "staging-bucket", "prefix": "ig-staging/../prod/"},
            {"bucket": "*", "prefix": "ig-staging/"},
            {"bucket": "staging-bucket", "prefix": "ig-staging/", "extra": True},
            {"bucket": "staging-bucket"},
            123,
            None,
        ]
        for entry in bad_entries:
            self.assertIsNone(parse_judged_storage_delete_prefix(entry), f"Expected rejection for {entry!r}")
            with self.assertRaises(ValueError, msg=f"validate_grants should reject {entry!r}"):
                validate_grants(
                    [{"integration": "supabase", "instance": "demo", "judged_storage_delete_prefixes": [entry]}]
                )

        with self.assertRaises(ValueError):
            validate_grants(
                [{"integration": "supabase", "instance": "demo", "judged_storage_delete_prefixes": "bucket/prefix/"}]
            )

    def test_single_and_multi_path_matches_downgrade_to_alignment_judged(self) -> None:
        for configured in (
            ["staging-bucket/ig-staging/"],
            ["staging-bucket/ig-staging"],
            [{"bucket": "staging-bucket", "prefix": "ig-staging/"}],
            [{"bucket": "staging-bucket", "prefix": "ig-staging"}],
        ):
            grants = [
                {
                    "integration": "supabase",
                    "instance": "demo",
                    "judged_storage_delete_prefixes": configured,
                }
            ]
            for tool_args in (
                {"bucket": "staging-bucket", "paths": ["ig-staging/job/abc/reel.mp4"]},
                {
                    "bucket": "staging-bucket",
                    "paths": [
                        "ig-staging/job/abc/reel.mp4",
                        "ig-staging/job/abc/cover.webp",
                    ],
                },
                {"bucket": "staging-bucket", "paths": "ig-staging/single.mp4"},
                {"bucket": "staging-bucket", "path": "ig-staging/single-via-path.mp4"},
            ):
                dec = evaluate_rbac_and_tier(
                    grants,
                    "mcp:supabase/demo:storage_delete_object",
                    registry=self.registry,
                    tool_meta=_DELETE_TOOL_META,
                    tool_args=tool_args,
                    confirm_destructive=True,
                )
                self.assertTrue(dec.allowed_by_rbac)
                self.assertEqual(dec.tier, "alignment_judged", f"Failed for {configured=} {tool_args=}")
                self.assertIn("judged_storage_delete_prefixes", dec.plain_english_policy)

    def test_multi_prefix_batch_matches_across_configured_prefixes(self) -> None:
        grants = [
            {
                "integration": "supabase",
                "instance": "demo",
                "judged_storage_delete_prefixes": [
                    "staging-bucket/ig-staging/",
                    {"bucket": "staging-bucket", "prefix": "tmp-exports/"},
                ],
            }
        ]
        dec = evaluate_rbac_and_tier(
            grants,
            "mcp:supabase/demo:storage_delete_object",
            registry=self.registry,
            tool_meta=_DELETE_TOOL_META,
            tool_args={
                "bucket": "staging-bucket",
                "paths": ["ig-staging/a.mp4", "tmp-exports/b.webp"],
            },
            confirm_destructive=True,
        )
        self.assertEqual(dec.tier, "alignment_judged")

    def test_never_silent_allows_even_with_auto_approve_override(self) -> None:
        grants = [
            {
                "integration": "supabase",
                "instance": "demo",
                "auto_approve": ["*", "storage_delete_object"],
                "judged_storage_delete_prefixes": ["staging-bucket/ig-staging/"],
            }
        ]
        dec = evaluate_rbac_and_tier(
            grants,
            "mcp:supabase/demo:storage_delete_object",
            registry=self.registry,
            tool_meta=_DELETE_TOOL_META,
            tool_args={"bucket": "staging-bucket", "paths": ["ig-staging/a.mp4"]},
            confirm_destructive=True,
        )
        self.assertEqual(dec.tier, "alignment_judged")

    def test_mixed_batch_path_traversal_wrong_bucket_and_invalid_args_stay_hard_confirm(self) -> None:
        grants = [
            {
                "integration": "supabase",
                "instance": "demo",
                "judged_storage_delete_prefixes": ["staging-bucket/ig-staging/"],
            }
        ]
        must_stay_hard_confirm: list[dict[str, Any] | None] = [
            # Mixed staging + non-staging batch
            {"bucket": "staging-bucket", "paths": ["ig-staging/a.mp4", "prod/b.mp4"]},
            # Mixed valid paths + bad path field
            {"bucket": "staging-bucket", "paths": ["ig-staging/a.mp4"], "path": "prod/b.mp4"},
            # Segment boundary violation (prefix without matching slash)
            {"bucket": "staging-bucket", "paths": ["ig-staging-other/a.mp4"]},
            # Exact prefix / trailing slash without object name
            {"bucket": "staging-bucket", "paths": ["ig-staging/"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging"]},
            # Path traversal & hygiene attacks
            {"bucket": "staging-bucket", "paths": ["ig-staging/../prod/a.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/%2e%2e/prod/a.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/%2E%2E/prod/a.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/sub/%2f/a.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/sub/%2F/a.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/sub/%5c/a.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/sub/%5C/a.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/sub/%00.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging\\..\\a"]},
            {"bucket": "staging-bucket", "paths": ["/ig-staging/a"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging//a"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/./a.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/a\x00.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/a\nb.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/a.mp4?foo=bar"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/a.mp4#frag"]},
            {"bucket": "staging-bucket", "paths": [" ig-staging/a.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/a.mp4 "]},
            # Wrong / empty bucket
            {"bucket": "other-bucket", "paths": ["ig-staging/a.mp4"]},
            {"bucket": "", "paths": ["ig-staging/a.mp4"]},
            {"paths": ["ig-staging/a.mp4"]},
            # Empty / malformed paths
            {"bucket": "staging-bucket", "paths": []},
            {"bucket": "staging-bucket", "paths": [""]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/a.mp4", 42]},
            {"bucket": "staging-bucket", "path": ""},
            {"bucket": "staging-bucket"},
            None,
        ]
        for bad_args in must_stay_hard_confirm:
            dec = evaluate_rbac_and_tier(
                grants,
                "mcp:supabase/demo:storage_delete_object",
                registry=self.registry,
                tool_meta=_DELETE_TOOL_META,
                tool_args=bad_args,
                confirm_destructive=True,
            )
            self.assertEqual(dec.tier, "hard_confirm", f"Expected hard_confirm for {bad_args!r}")

    def test_unconfigured_grant_explicit_hard_confirm_override_and_other_integration_stay_hard_confirm(self) -> None:
        valid_args = {"bucket": "staging-bucket", "paths": ["ig-staging/a.mp4"]}

        # Unconfigured grant
        dec_unconfigured = evaluate_rbac_and_tier(
            [{"integration": "supabase", "instance": "demo"}],
            "mcp:supabase/demo:storage_delete_object",
            registry=self.registry,
            tool_meta=_DELETE_TOOL_META,
            tool_args=valid_args,
            confirm_destructive=True,
        )
        self.assertEqual(dec_unconfigured.tier, "hard_confirm")

        # Empty prefix list
        dec_empty = evaluate_rbac_and_tier(
            [{"integration": "supabase", "instance": "demo", "judged_storage_delete_prefixes": []}],
            "mcp:supabase/demo:storage_delete_object",
            registry=self.registry,
            tool_meta=_DELETE_TOOL_META,
            tool_args=valid_args,
            confirm_destructive=True,
        )
        self.assertEqual(dec_empty.tier, "hard_confirm")

        # Explicit hard_confirm override takes precedence over judged_storage_delete_prefixes
        for hc_pat in (["storage_delete_object"], ["storage_*"]):
            dec_hc = evaluate_rbac_and_tier(
                [
                    {
                        "integration": "supabase",
                        "instance": "demo",
                        "hard_confirm": hc_pat,
                        "judged_storage_delete_prefixes": ["staging-bucket/ig-staging/"],
                    }
                ],
                "mcp:supabase/demo:storage_delete_object",
                registry=self.registry,
                tool_meta=_DELETE_TOOL_META,
                tool_args=valid_args,
                confirm_destructive=True,
            )
            self.assertEqual(dec_hc.tier, "hard_confirm", f"Expected hard_confirm override for {hc_pat!r}")

        # Non-supabase integration with same tool name does NOT downgrade
        dec_other = evaluate_rbac_and_tier(
            [
                {
                    "integration": "other-storage",
                    "instance": "demo",
                    "judged_storage_delete_prefixes": ["staging-bucket/ig-staging/"],
                }
            ],
            "mcp:other-storage/demo:storage_delete_object",
            registry=self.registry,
            tool_meta=_DELETE_TOOL_META,
            tool_args=valid_args,
            confirm_destructive=True,
        )
        self.assertEqual(dec_other.tier, "hard_confirm")

        # Malformed in-memory wildcard prefix cannot downgrade
        dec_wildcard = evaluate_rbac_and_tier(
            [
                {
                    "integration": "supabase",
                    "instance": "demo",
                    "judged_storage_delete_prefixes": ["staging-bucket/*", "staging-bucket/"],
                }
            ],
            "mcp:supabase/demo:storage_delete_object",
            registry=self.registry,
            tool_meta=_DELETE_TOOL_META,
            tool_args=valid_args,
            confirm_destructive=True,
        )
        self.assertEqual(dec_wildcard.tier, "hard_confirm")


class TestJudgedStorageDeleteHubEvaluateAndRoundTrip(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="signet-storage-del-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ctx = SignetContext(self.root, judge_config=JudgeConfig(provider="heuristic"))
        self.addCleanup(self.ctx.close)

        self.ctx.store.upsert_account(
            account_id="supa-demo-acct",
            provider="supabase",
            label="Demo Supabase",
            auth_type="bearer",
            secrets_dict={"access_token": "sbp_test_token"},
        )
        self.ctx.store.upsert_upstream(
            integration_id="supabase",
            instance_id="demo",
            transport="http",
            config={
                "url": "https://mcp.supabase.com/mcp?project_ref=abcdefghijklmno",
                "project_ref": "abcdefghijklmno",
            },
            account_id="supa-demo-acct",
        )
        # Seed tool cache with Hub Storage tools (including destructive storage_delete_object)
        self.ctx.store.set_cached_tools("supabase/demo", [_DELETE_TOOL_META])

        self.agent_grants = [
            {
                "integration": "supabase",
                "instance": "demo",
                "judged_storage_delete_prefixes": ["staging-bucket/ig-staging/"],
            }
        ]
        _, self.agent_token = self.ctx.store.create_agent(
            "laptop-standard",
            "Laptop Standard Agent",
            self.agent_grants,
            assurance_tier="standard",
        )
        # Register an active Touch ID key so hard_confirm on standard returns `touchid_required`
        self.ctx.store.register_touchid_key("laptop-standard", "04" + "11" * 64, label="MacBook Touch ID")
        self.host_key_path = self.root / "host.key"
        self.host_key_path.write_text(self.ctx.store.host_key_for_agent("laptop-standard").hex(), encoding="ascii")

        self.server = create_server("127.0.0.1", 0, self.ctx)
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        env = patch.dict(os.environ, SIGNET_QUIET="1")
        env.start()
        self.addCleanup(env.stop)

    def _eval(
        self,
        tool_args: dict[str, Any],
        user_messages: list[str],
        *,
        touchid_capable: bool = True,
    ) -> tuple[int, dict[str, Any]]:
        path = "/v1/evaluate"
        payload = {
            "tool_name": "mcp:supabase/demo:storage_delete_object",
            "tool_args": tool_args,
            "conversation_id": "conv-staging-cleanup",
            "user_messages": user_messages,
            "touchid_capable": touchid_capable,
        }
        data = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.agent_token}",
        }
        with patch.dict(os.environ, SIGNET_HOST_KEY_FILE=str(self.host_key_path)):
            headers.update(host_headers(path, data))
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def _admin(self, path: str, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self.ctx.admin_token}",
        }
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.url + path,
            data=data,
            headers=headers,
            method="POST" if payload is not None else "GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_hub_evaluate_standard_agent_downgrades_scoped_staging_delete_to_alignment_judge(self) -> None:
        captured: list[dict[str, Any]] = []

        def fake_judge(**kwargs: Any) -> AlignmentVerdict:
            captured.append(kwargs)
            return AlignmentVerdict(
                decision="allow",
                confidence=0.95,
                plain_english_reason="Aligned: cleaning up temporary staging files after publishing.",
                provider="mock-llm",
            )

        with patch.object(self.ctx.judge, "evaluate", side_effect=fake_judge):
            # Single path under configured prefix -> allow via Alignment Judge (NOT touchid_required)
            st1, body1 = self._eval(
                {"bucket": "staging-bucket", "paths": ["ig-staging/job/hash1/reel.mp4"]},
                ["Clean up temporary staging files after confirming the post published."],
            )
            self.assertEqual(st1, 200)
            self.assertEqual(body1["decision"], "allow")
            self.assertEqual(body1["tier"], "alignment_judge:mock-llm")
            self.assertEqual(len(captured), 1)
            self.assertIn("judged_storage_delete_prefixes", captured[0]["plain_english_policy"])

            # Multi-path batch under configured prefix -> allow via Alignment Judge (NOT touchid_required)
            st2, body2 = self._eval(
                {
                    "bucket": "staging-bucket",
                    "paths": [
                        "ig-staging/job/hash1/reel.mp4",
                        "ig-staging/job/hash1/cover.jpg",
                    ],
                },
                ["Clean up temporary staging files after confirming the post published."],
            )
            self.assertEqual(st2, 200)
            self.assertEqual(body2["decision"], "allow")
            self.assertNotEqual(body2["decision"], "touchid_required")
            self.assertEqual(len(captured), 2)

        # Judge still gates unaligned staging deletions (NEVER silent_allow)
        with patch.object(
            self.ctx.judge,
            "evaluate",
            return_value=AlignmentVerdict(
                decision="deny",
                confidence=0.92,
                plain_english_reason="User did not ask to delete staging files.",
                provider="mock-llm",
            ),
        ):
            st3, body3 = self._eval(
                {"bucket": "staging-bucket", "paths": ["ig-staging/job/hash2/reel.mp4"]},
                ["Just list the buckets."],
            )
            self.assertEqual(st3, 200)
            self.assertEqual(body3["decision"], "deny")
            self.assertEqual(body3["tier"], "alignment_judge:mock-llm")

    def test_hub_evaluate_standard_agent_requires_touchid_on_mixed_traversal_wrong_bucket_or_override(self) -> None:
        cases = [
            {"bucket": "staging-bucket", "paths": ["ig-staging/a.mp4", "prod/b.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/../prod/a.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging/%2e%2e/prod/a.mp4"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging\\..\\a"]},
            {"bucket": "staging-bucket", "paths": ["/ig-staging/a"]},
            {"bucket": "staging-bucket", "paths": ["ig-staging//a"]},
            {"bucket": "other-bucket", "paths": ["ig-staging/a.mp4"]},
            {"bucket": "staging-bucket", "paths": []},
        ]
        with patch.object(self.ctx.judge, "evaluate", side_effect=AssertionError("Judge must not be called for hard_confirm")):
            for tool_args in cases:
                st, body = self._eval(tool_args, ["Clean up staging files."])
                self.assertEqual(st, 200)
                self.assertEqual(body["decision"], "touchid_required", f"Expected touchid_required for {tool_args!r}")
                self.assertEqual(body["tier"], "touchid_required")
                self.assertIn("challenge", body)

        # Explicit hard_confirm override on grant forces Touch ID even on matching staging path
        self.ctx.store.update_agent_grants(
            "laptop-standard",
            [
                {
                    "integration": "supabase",
                    "instance": "demo",
                    "hard_confirm": ["storage_delete_object"],
                    "judged_storage_delete_prefixes": ["staging-bucket/ig-staging/"],
                }
            ],
        )
        with patch.object(self.ctx.judge, "evaluate", side_effect=AssertionError("Judge must not be called for explicit hard_confirm")):
            st, body = self._eval(
                {"bucket": "staging-bucket", "paths": ["ig-staging/job/hash1/reel.mp4"]},
                ["Clean up staging files."],
            )
            self.assertEqual(st, 200)
            self.assertEqual(body["decision"], "touchid_required")

        # Unconfigured grant forces Touch ID even on matching staging path
        self.ctx.store.update_agent_grants(
            "laptop-standard",
            [{"integration": "supabase", "instance": "demo"}],
        )
        with patch.object(self.ctx.judge, "evaluate", side_effect=AssertionError("Judge must not be called without prefix config")):
            st, body = self._eval(
                {"bucket": "staging-bucket", "paths": ["ig-staging/job/hash1/reel.mp4"]},
                ["Clean up staging files."],
            )
            self.assertEqual(st, 200)
            self.assertEqual(body["decision"], "touchid_required")

    def test_admin_api_grant_round_trip_validation_and_bulk_grant_preservation(self) -> None:
        # Valid string + dict prefixes round-trip verbatim through /admin/api/agents/<id>/grants
        new_grants = [
            {
                "integration": "supabase",
                "instance": "demo",
                "judged_storage_delete_prefixes": [
                    "staging-bucket/ig-staging/",
                    {"bucket": "staging-bucket", "prefix": "tmp-previews/"},
                ],
            }
        ]
        st, body = self._admin("/admin/api/agents/laptop-standard/grants", {"grants": new_grants})
        self.assertEqual(st, 200, body)
        self.assertEqual(body["agent"]["grants"], new_grants)

        # Invalid wildcard prefix is rejected with 400 before persistence
        st_bad, body_bad = self._admin(
            "/admin/api/agents/laptop-standard/grants",
            {
                "grants": [
                    {
                        "integration": "supabase",
                        "instance": "demo",
                        "judged_storage_delete_prefixes": ["staging-bucket/*"],
                    }
                ]
            },
        )
        self.assertEqual(st_bad, 400)
        self.assertIn("judged_storage_delete_prefixes", body_bad["error"])

        # Bulk grant without overrides preserves existing judged_storage_delete_prefixes
        self.ctx.store.upsert_upstream("demo-mail", "work", "builtin_demo", {})
        st_bulk, body_bulk = self._admin(
            "/admin/api/agents/bulk-grants",
            {
                "action": "grant",
                "agent_ids": ["laptop-standard"],
                "grants": [
                    {"integration": "supabase", "instance": "demo"},
                    {"integration": "demo-mail", "instance": "work"},
                ],
            },
        )
        self.assertEqual(st_bulk, 200, body_bulk)
        agent_after = self.ctx.store.get_agent("laptop-standard")
        assert agent_after is not None
        supa_grant = next(g for g in agent_after["grants"] if g.get("integration") == "supabase")
        self.assertEqual(
            supa_grant["judged_storage_delete_prefixes"],
            new_grants[0]["judged_storage_delete_prefixes"],
        )

        # Bulk grant WITH judged_storage_delete_prefixes updates the override
        st_bulk2, body_bulk2 = self._admin(
            "/admin/api/agents/bulk-grants",
            {
                "action": "grant",
                "agent_ids": ["laptop-standard"],
                "grants": [
                    {
                        "integration": "supabase",
                        "instance": "demo",
                        "judged_storage_delete_prefixes": ["staging-bucket/new-staging/"],
                    }
                ],
            },
        )
        self.assertEqual(st_bulk2, 200, body_bulk2)
        agent_after2 = self.ctx.store.get_agent("laptop-standard")
        assert agent_after2 is not None
        supa_grant2 = next(g for g in agent_after2["grants"] if g.get("integration") == "supabase")
        self.assertEqual(supa_grant2["judged_storage_delete_prefixes"], ["staging-bucket/new-staging/"])

    def test_web_ui_supports_judged_storage_delete_prefixes_and_valid_js(self) -> None:
        self.assertIn("judged_storage_delete_prefixes", DASHBOARD_HTML)
        self.assertIn("gc-storage-del-prefixes", DASHBOARD_HTML)
        self.assertIn("formatStorageDeletePrefixes", DASHBOARD_HTML)

        node = shutil.which("node")
        if node:
            scripts = re.findall(r"<script[^>]*>(.*?)</script>", DASHBOARD_HTML, flags=re.DOTALL)
            self.assertTrue(scripts)
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
                tf.write("\n".join(scripts))
                js_path = tf.name
            try:
                proc = subprocess.run([node, "--check", js_path], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"Invalid Web UI JS: {proc.stderr}")
            finally:
                os.unlink(js_path)


if __name__ == "__main__":
    unittest.main()
