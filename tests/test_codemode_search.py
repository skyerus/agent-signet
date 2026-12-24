from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))


def _load_codemode_bridge():
    spec = importlib.util.spec_from_file_location("codemode_bridge_search_test", ROOT / "adapters" / "codemode_bridge.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


codemode_bridge = _load_codemode_bridge()


def _make_tools(integration: str, instance: str, names: list[str], *, desc_prefix: str = "") -> list[dict]:
    out = []
    for name in names:
        out.append(
            {
                "name": f"{integration}__{instance}__{name}",
                "description": f"[{integration}/{instance}] {desc_prefix}{name.replace('_', ' ')}",
                "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
                "annotations": {"readOnlyHint": True},
            }
        )
    return out


class TestCodeModeSearchDiversity(unittest.TestCase):
    def _bridge(self):
        return codemode_bridge.CodeModeBridge("http://127.0.0.1:8787", "test-token")

    def test_hub_outage_fails_one_request_without_closing_stdio(self):
        bridge = self._bridge()
        calls = [
            {"id": i, "method": "tools/call", "params": {"name": "signet_search", "arguments": {"integration": "demo/work"}}}
            for i in (1, 2)
        ]
        request = io.StringIO("".join(json.dumps(call) + "\n" for call in calls))
        response = io.StringIO()
        with (
            mock.patch.object(sys, "stdin", request),
            mock.patch.object(sys, "stdout", response),
            mock.patch.object(
                bridge,
                "fetch_downstream_tools",
                side_effect=[TimeoutError("sensitive upstream details"), _make_tools("demo", "work", ["read"])],
            ) as fetch,
        ):
            self.assertEqual(bridge.serve_stdio(), 0)
        failed, recovered = map(json.loads, response.getvalue().splitlines())
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(failed["id"], 1)
        self.assertTrue(failed["result"]["isError"])
        self.assertIn("TimeoutError", failed["result"]["content"][0]["text"])
        self.assertNotIn("sensitive", response.getvalue())
        self.assertEqual(recovered["id"], 2)
        self.assertIn("demo/work:read", recovered["result"]["content"][0]["text"])

    def test_provider_query_round_robins_across_sibling_accounts_above_cap(self):
        rack_tools = _make_tools("supabase", "rack", [f"tool_{i:02d}" for i in range(25)])
        sable_tools = _make_tools("supabase", "sable-house", [f"tool_{i:02d}" for i in range(25)])
        other_tools = _make_tools("github", "personal", ["list_repos", "get_me"])
        all_tools = rack_tools + sable_tools + other_tools

        bridge = self._bridge()
        with (
            mock.patch.object(bridge, "fetch_peers", return_value=[]),
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=all_tools),
        ):
            res = bridge.handle_search({"query": "supabase"})

        text = res["content"][0]["text"]
        lines = text.splitlines()
        self.assertTrue(lines[0].startswith("[Showing 20 of 50 matching tools across 2 accounts:"), lines[0])
        self.assertIn("supabase/rack (10/25)", lines[0])
        self.assertIn("supabase/sable-house (10/25)", lines[0])

        tool_lines = lines[1:]
        self.assertEqual(len(tool_lines), 20)
        rack_hits = [ln for ln in tool_lines if "signet.call('supabase/rack:" in ln]
        sable_hits = [ln for ln in tool_lines if "signet.call('supabase/sable-house:" in ln]
        self.assertEqual(len(rack_hits), 10)
        self.assertEqual(len(sable_hits), 10)
        # Alternates starting with first tool from each account
        self.assertIn("supabase/rack:tool_00", tool_lines[0])
        self.assertIn("supabase/sable-house:tool_00", tool_lines[1])

        # Narrowing to a specific account still returns only that account
        with (
            mock.patch.object(bridge, "fetch_peers", return_value=[]),
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=all_tools),
        ):
            narrowed = bridge.handle_search({"query": "supabase/sable"})
        narrowed_lines = narrowed["content"][0]["text"].splitlines()
        self.assertIn("Showing 20 of 25 matching tools across 1 account: supabase/sable-house (20/25)", narrowed_lines[0])
        self.assertTrue(all("signet.call('supabase/sable-house:" in ln for ln in narrowed_lines[1:]))

    def test_integration_filter_empty_query_diversifies_accounts(self):
        rack_tools = _make_tools("supabase", "rack", [f"tool_{i:02d}" for i in range(25)])
        sable_tools = _make_tools("supabase", "sable-house", [f"tool_{i:02d}" for i in range(25)])

        bridge = self._bridge()
        with (
            mock.patch.object(bridge, "fetch_peers", return_value=[]),
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=rack_tools + sable_tools),
        ):
            res = bridge.handle_search({"query": "", "integration": "supabase"})

        lines = res["content"][0]["text"].splitlines()
        self.assertIn("supabase/rack (10/25)", lines[0])
        self.assertIn("supabase/sable-house (10/25)", lines[0])
        self.assertEqual(len(lines[1:]), 20)

    def test_more_matching_accounts_than_limit_lists_every_account_in_header(self):
        tools = []
        for idx in range(5):
            tools.extend(_make_tools("google-workspace", f"acct-{idx}", [f"op_{j}" for j in range(4)]))

        bridge = self._bridge()
        with (
            mock.patch.object(bridge, "fetch_peers", return_value=[]),
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=tools),
        ):
            res = bridge.handle_search({"query": "google-workspace", "limit": 3})

        lines = res["content"][0]["text"].splitlines()
        header = lines[0]
        self.assertIn("Showing 3 of 20 matching tools across 5 accounts:", header)
        for idx in range(3):
            self.assertIn(f"google-workspace/acct-{idx} (1/4)", header)
        for idx in range(3, 5):
            self.assertIn(f"google-workspace/acct-{idx} (0/4)", header)
        self.assertEqual(len(lines[1:]), 3)

    def test_uneven_account_sizes_fill_full_limit(self):
        small = _make_tools("freeagent", "personal", ["list_invoices", "get_company"])
        large = _make_tools("freeagent", "sable-house", [f"op_{i:02d}" for i in range(25)])

        bridge = self._bridge()
        with (
            mock.patch.object(bridge, "fetch_peers", return_value=[]),
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=small + large),
        ):
            res = bridge.handle_search({"query": "freeagent", "limit": 20})

        lines = res["content"][0]["text"].splitlines()
        self.assertIn("freeagent/personal (2/2)", lines[0])
        self.assertIn("freeagent/sable-house (18/25)", lines[0])
        tool_lines = lines[1:]
        self.assertEqual(len(tool_lines), 20)
        self.assertEqual(sum("freeagent/personal:" in ln for ln in tool_lines), 2)
        self.assertEqual(sum("freeagent/sable-house:" in ln for ln in tool_lines), 18)

    def test_multi_token_query_prioritizes_all_token_matches_across_sibling_accounts(self):
        rack_tools = _make_tools("supabase", "rack", [f"op_{i:02d}" for i in range(24)] + ["list_tables"])
        sable_tools = _make_tools("supabase", "sable-house", [f"op_{i:02d}" for i in range(24)] + ["list_tables"])
        gh_tools = _make_tools("github", "personal", [f"list_item_{i:02d}" for i in range(10)])

        bridge = self._bridge()
        with (
            mock.patch.object(bridge, "fetch_peers", return_value=[]),
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=rack_tools + sable_tools + gh_tools),
        ):
            res = bridge.handle_search({"query": "supabase list_tables", "limit": 20})

        lines = res["content"][0]["text"].splitlines()
        tool_lines = lines[1:]
        self.assertEqual(len(tool_lines), 20)
        # Highest-scoring exact multi-token matches from BOTH sibling accounts appear first
        self.assertIn("supabase/rack:list_tables", tool_lines[0])
        self.assertIn("supabase/sable-house:list_tables", tool_lines[1])
        # Remaining 18 slots stay within supabase/* (tier (1,1)) rather than github/personal (tier (1,0))
        self.assertEqual(sum("supabase/rack:" in ln for ln in tool_lines), 10)
        self.assertEqual(sum("supabase/sable-house:" in ln for ln in tool_lines), 10)

    def test_non_truncated_results_omit_truncation_header(self):
        rack_tools = _make_tools("supabase", "rack", ["list_tables", "execute_sql"])
        sable_tools = _make_tools("supabase", "sable-house", ["list_tables", "execute_sql"])

        bridge = self._bridge()
        with (
            mock.patch.object(bridge, "fetch_peers", return_value=[]),
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=rack_tools + sable_tools),
        ):
            res = bridge.handle_search({"query": "supabase", "limit": 20})

        lines = res["content"][0]["text"].splitlines()
        self.assertEqual(len(lines), 4)
        self.assertFalse(lines[0].startswith("[Showing "))
        self.assertIn("supabase/rack:list_tables", lines[0])
        self.assertIn("supabase/sable-house:list_tables", lines[1])

    def test_peers_and_truncated_peer_tools_both_diversify_and_summarize(self):
        peers = [
            {"id": "macbook", "scope": "peer/macbook", "name": "MacBook", "status": "online", "callable": True, "traits": ["xcode"]},
            {"id": "studio", "scope": "peer/studio", "name": "Mac Studio", "status": "online", "callable": True, "traits": ["xcode"]},
        ]
        tools = _make_tools("peer", "macbook", [f"cmd_{i:02d}" for i in range(15)]) + _make_tools(
            "peer", "studio", [f"cmd_{i:02d}" for i in range(15)]
        )

        bridge = self._bridge()
        with (
            mock.patch.object(bridge, "fetch_peers", return_value=peers),
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=tools),
        ):
            res = bridge.handle_search({"query": "xcode", "limit": 10})

        lines = res["content"][0]["text"].splitlines()
        self.assertIn("Showing 2 peers and 8 of 30 matching tools across 2 accounts:", lines[0])
        self.assertIn("peer/macbook (4/15)", lines[0])
        self.assertIn("peer/studio (4/15)", lines[0])
        self.assertTrue(lines[1].startswith("[peer] peer/macbook"))
        self.assertTrue(lines[2].startswith("[peer] peer/studio"))
        tool_lines = lines[3:]
        self.assertEqual(len(tool_lines), 8)
        self.assertEqual(sum("peer/macbook:" in ln for ln in tool_lines), 4)
        self.assertEqual(sum("peer/studio:" in ln for ln in tool_lines), 4)

    def test_instagram_discovery_aliases_wildcards_toc_metadata_and_stale_cache_refresh(self):
        from agent_signet.servers import instagram_mcp
        from agent_signet.supabase_tools import SUPABASE_STORAGE_TOOL_SPECS

        ig_rack = [
            {
                "name": f"instagram__rack__{t['name']}",
                "description": f"[mcp:instagram/rack:{t['name']}] {t['description']}",
                "inputSchema": t["inputSchema"],
                "annotations": t["annotations"],
            }
            for t in instagram_mcp.TOOLS
        ]
        ig_dev = [
            {
                "name": f"instagram__dev__{t['name']}",
                "description": f"[mcp:instagram/dev:{t['name']}] {t['description']}",
                "inputSchema": t["inputSchema"],
                "annotations": t["annotations"],
            }
            for t in instagram_mcp.TOOLS
        ]
        sb_storage = [
            {
                "name": f"supabase__sable-house__{t['name']}",
                "description": f"[mcp:supabase/sable-house:{t['name']}] {t['description']}",
                "inputSchema": t["inputSchema"],
                "annotations": t["annotations"],
            }
            for t in SUPABASE_STORAGE_TOOL_SPECS
        ]
        gh_tools = _make_tools("github", "personal", ["list_repos", "get_me"])
        all_tools = gh_tools + sb_storage + ig_rack + ig_dev

        bridge = self._bridge()
        # Populate /v1/toc metadata so handle/account descriptions & manifest display_name/category are indexed
        with mock.patch.object(
            bridge,
            "_get",
            return_value={
                "accounts": [
                    {
                        "scope": "instagram/rack",
                        "description": "RACK (@joinrack.app)",
                        "display_name": "Instagram Graph API",
                        "category": "social",
                    },
                    {
                        "scope": "instagram/dev",
                        "description": "Sable House Dev (@sable.devs)",
                        "display_name": "Instagram Graph API",
                        "category": "social",
                    },
                    {
                        "scope": "supabase/sable-house",
                        "description": "Supabase (Sable House)",
                        "display_name": "Supabase",
                        "category": "databases",
                    },
                ],
                "peers": [],
            },
        ):
            bridge.build_meta_tools()

        with (
            mock.patch.object(bridge, "fetch_peers", return_value=[]),
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=all_tools),
            mock.patch.object(bridge, "_emit_telemetry"),
        ):
            # 1. Searching "instagram" returns tools across both Instagram accounts
            res_ig = bridge.handle_search({"query": "instagram"})
            txt_ig = res_ig["content"][0]["text"]
            self.assertIn("instagram/rack:", txt_ig)
            self.assertIn("instagram/dev:", txt_ig)

            # 2. Alias query "ig" prioritizes instagram/* over incidental "signed" substring in storage_create_signed_url
            res_alias = bridge.handle_search({"query": "ig", "limit": 6})
            alias_lines = res_alias["content"][0]["text"].splitlines()[1:]
            self.assertEqual(len(alias_lines), 6)
            self.assertTrue(all("instagram/" in ln for ln in alias_lines), alias_lines)

            # 3. Wildcard & alias integration filters ("instagram/*", "ig", "ig/rack", "insta")
            for integ in ("instagram/*", "ig", "insta", "ig/rack"):
                r = bridge.handle_search({"query": "", "integration": integ})
                self.assertIn("instagram/rack:", r["content"][0]["text"], f"Missed integration={integ!r}")
            r_rack_only = bridge.handle_search({"query": "", "integration": "ig/rack"})
            self.assertNotIn("instagram/dev:", r_rack_only["content"][0]["text"])

            # 4. Handle / TOC metadata discovery ("sable.devs", "joinrack.app", "social")
            r_handle = bridge.handle_search({"query": "sable.devs"})
            self.assertIn("instagram/dev:", r_handle["content"][0]["text"])
            self.assertNotIn("instagram/rack:", r_handle["content"][0]["text"])

            # 5. Supabase Storage queries from Patterns Digest Issue #5 all hit and rank upload tools first
            for q in ("storage", "storage_create_upload_session", "storage bucket object url upload"):
                r_sb = bridge.handle_search({"query": q, "integration": "supabase/sable-house"})
                sb_txt = r_sb["content"][0]["text"]
                self.assertIn("supabase/sable-house:storage_create_upload_session", sb_txt, f"Missed {q!r}")
                if q != "storage_create_upload_session":
                    self.assertIn("supabase/sable-house:storage_upload_object", sb_txt, f"Missed upload tool for {q!r}")
                    self.assertIn("supabase/sable-house:storage_get_public_url", sb_txt, f"Missed public url for {q!r}")
                    self.assertIn("supabase/sable-house:storage_create_signed_url", sb_txt, f"Missed signed url for {q!r}")
            top_upload_lines = bridge.handle_search(
                {"query": "storage bucket object url upload", "integration": "supabase/sable-house"}
            )["content"][0]["text"].splitlines()
            self.assertIn("storage_create_upload_session", top_upload_lines[0])
            self.assertIn("storage_upload_object", top_upload_lines[1])

        # 6. Stale local bridge cache auto-refreshes once on 0-hit search (e.g. newly granted instagram)
        bridge2 = self._bridge()
        with (
            mock.patch.object(bridge2, "fetch_peers", return_value=[]),
            mock.patch.object(
                bridge2,
                "_post",
                side_effect=[
                    {"jsonrpc": "2.0", "id": 1, "result": {"tools": gh_tools}},
                    {"jsonrpc": "2.0", "id": 2, "result": {"tools": gh_tools + ig_rack}},
                ],
            ) as mock_post,
            mock.patch.object(bridge2, "_emit_telemetry"),
        ):
            # Populate cache before instagram was granted
            first = bridge2.handle_search({"query": "github"})
            self.assertIn("github/personal:list_repos", first["content"][0]["text"])
            self.assertEqual(mock_post.call_count, 1)
            # Now search "instagram" without refresh=True: cached tools miss -> auto-refreshes live once!
            second = bridge2.handle_search({"query": "instagram"})
            self.assertEqual(mock_post.call_count, 2)
            self.assertIn("instagram/rack:get_account_profile", second["content"][0]["text"])

    def test_hub_e2e_instagram_and_broken_supabase_storage_discovery(self):
        import os
        import tempfile
        import threading
        from agent_signet.alignment import JudgeConfig
        from agent_signet.server import SignetContext, create_server

        with tempfile.TemporaryDirectory(prefix="signet-search-e2e-") as td:
            ctx = SignetContext(Path(td), judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(ctx.close)
            ctx.store.upsert_upstream(
                "instagram",
                "rack",
                "stdio",
                {
                    "command": sys.executable,
                    "args": ["-m", "agent_signet.servers.instagram_mcp"],
                    "env": {"PYTHONPATH": str(ROOT / "src")},
                },
                description="RACK (@joinrack.app)",
            )
            ctx.store.upsert_upstream(
                "supabase",
                "sable-house",
                "stdio",
                {
                    "command": "/nonexistent/mcp-server-supabase",
                    "args": ["--project-ref=zmuxlmkyyluctcxsafdn"],
                },
                description="Supabase (Sable House / zmuxlmkyyluctcxsafdn)",
            )
            _, tok = ctx.store.create_agent(
                "laptop-codex",
                "Laptop Codex",
                [
                    {"integration": "instagram", "instance": "rack"},
                    {"integration": "supabase", "instance": "sable-house"},
                ],
            )
            srv = create_server("127.0.0.1", 0, ctx)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)
            hub_url = f"http://127.0.0.1:{srv.server_address[1]}"

            bridge = codemode_bridge.CodeModeBridge(hub_url, tok)
            self.addCleanup(bridge.close)
            with mock.patch.dict(os.environ, {"SIGNET_DISABLE_TELEMETRY": "1"}, clear=False):
                meta = bridge.build_meta_tools()
                self.assertIn("instagram/rack", meta[0]["description"])
                self.assertIn("supabase/sable-house", meta[0]["description"])

                ig_res = bridge.handle_search({"query": "instagram"})
                self.assertIn("instagram/rack:get_account_profile", ig_res["content"][0]["text"])
                self.assertIn("instagram/rack:publish_reel", ig_res["content"][0]["text"])

                ig_wc = bridge.handle_search({"query": "", "integration": "instagram/*"})
                self.assertIn("instagram/rack:get_media_insights", ig_wc["content"][0]["text"])

                ig_handle = bridge.handle_search({"query": "joinrack.app"})
                self.assertIn("instagram/rack:get_account_profile", ig_handle["content"][0]["text"])

                for q in ("storage", "storage_create_upload_session", "storage bucket object url upload"):
                    sb_res = bridge.handle_search({"query": q, "integration": "supabase/sable-house"})
                    self.assertIn("supabase/sable-house:storage_create_upload_session", sb_res["content"][0]["text"])

    def test_wildcard_and_empty_queries_list_supabase_accounts_without_search_miss(self):
        rack_tools = _make_tools("supabase", "rack", ["list_tables", "execute_sql", "storage_list_buckets"])
        sable_tools = _make_tools("supabase", "sable-house", ["list_tables", "apply_migration", "storage_list_objects"])
        all_tools = rack_tools + sable_tools

        bridge = self._bridge()
        telemetry_events: list[dict] = []

        def fake_fetch(force: bool = False, upstream_filter: str = ""):
            norm = bridge._normalize_integration_filter(upstream_filter)
            if not norm:
                return all_tools
            return [
                t
                for t in all_tools
                if norm in f"{bridge._parse_wire(t['name'])[0]}/{bridge._parse_wire(t['name'])[1]}".lower()
            ]

        with (
            mock.patch.object(bridge, "fetch_peers", return_value=[]),
            mock.patch.object(bridge, "fetch_downstream_tools", side_effect=fake_fetch),
            mock.patch.object(bridge, "_emit_telemetry", side_effect=telemetry_events.append),
        ):
            # Wildcard '*', whitespace/empty, '**', '*:*', 'all', and glob-suffixed integration filters
            for q in ("*", " * ", "", "   ", "**", ".*", ".+", "*:*", "*/*", "?", "all"):
                res_rack = bridge.handle_search({"query": q, "integration": "supabase/rack"})
                txt_rack = res_rack["content"][0]["text"]
                self.assertIn("supabase/rack:list_tables", txt_rack, f"Missed rack for query={q!r}")
                self.assertIn("supabase/rack:execute_sql", txt_rack, f"Missed rack for query={q!r}")
                self.assertNotIn("supabase/sable-house:", txt_rack, f"Leaked sable-house for query={q!r}")

                res_sable = bridge.handle_search({"query": q, "integration": "supabase/sable-house"})
                txt_sable = res_sable["content"][0]["text"]
                self.assertIn("supabase/sable-house:list_tables", txt_sable, f"Missed sable-house for query={q!r}")
                self.assertIn("supabase/sable-house:apply_migration", txt_sable, f"Missed sable-house for query={q!r}")
                self.assertNotIn("supabase/rack:", txt_sable, f"Leaked rack for query={q!r}")

            # Omitted query key with integration filter lists all tools for that integration
            res_omitted = bridge.handle_search({"integration": "supabase/rack"})
            self.assertIn("supabase/rack:storage_list_buckets", res_omitted["content"][0]["text"])

            # Glob-style integration filters and glob-style query tokens
            for args, expected in (
                ({"query": "*", "integration": "supabase/rack:*"}, "supabase/rack:list_tables"),
                ({"query": "*", "integration": "supabase/sable-house/*"}, "supabase/sable-house:apply_migration"),
                ({"query": "*", "integration": "supabase/*"}, "supabase/rack:list_tables"),
                ({"query": "*", "integration": "*"}, "supabase/sable-house:storage_list_objects"),
                ({"query": "supabase/rack:*"}, "supabase/rack:execute_sql"),
                ({"query": "list_*", "integration": "supabase/rack"}, "supabase/rack:list_tables"),
                ({"query": "*storage*", "integration": "supabase/sable-house"}, "supabase/sable-house:storage_list_objects"),
            ):
                res = bridge.handle_search(args)
                self.assertIn(expected, res["content"][0]["text"], f"Missed {expected} for {args!r}")

            # Prefix glob narrows instead of acting as unbounded wildcard
            res_list = bridge.handle_search({"query": "list_*", "integration": "supabase/rack"})
            self.assertIn("supabase/rack:list_tables", res_list["content"][0]["text"])
            self.assertNotIn("supabase/rack:execute_sql", res_list["content"][0]["text"])

        self.assertEqual([ev for ev in telemetry_events if ev.get("event_type") == "search_miss"], [])

    def test_hub_tools_list_normalizes_wildcard_upstream_and_forwards_refresh(self):
        import tempfile
        import threading
        from agent_signet.alignment import JudgeConfig
        from agent_signet.server import SignetContext, create_server

        with tempfile.TemporaryDirectory(prefix="signet-search-wild-") as td, mock.patch.dict(os.environ, {"SIGNET_QUIET": "1"}):
            ctx = SignetContext(Path(td), judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(ctx.close)
            ctx.store.upsert_upstream("demo-mail", "work", "builtin_demo", {})
            _, token = ctx.store.create_agent("search-agent", "Search Agent", [{"integration": "*", "instance": "*"}])
            srv = create_server("127.0.0.1", 0, ctx)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)

            bridge = codemode_bridge.CodeModeBridge(f"http://127.0.0.1:{srv.server_address[1]}", token)
            self.addCleanup(bridge.close)
            with mock.patch.object(bridge, "_emit_telemetry"):
                res_star = bridge.handle_search({"query": "*", "integration": "demo-mail/work:*"})
                self.assertIn("demo-mail/work:list_messages", res_star["content"][0]["text"])

                # Direct Hub /mcp tools/list with wildcard upstream filter and refresh flag
                with mock.patch.object(ctx.upstreams, "list_tools", wraps=ctx.upstreams.list_tools) as spy:
                    rpc_res = bridge._post(
                        "/mcp",
                        {"jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {"upstream": "demo-mail/*", "refresh": True}},
                    )
                names = [t["name"] for t in rpc_res["result"]["tools"]]
                self.assertIn("demo-mail__work__list_messages", names)
                self.assertTrue(spy.call_args.kwargs.get("force"))

    def test_github_get_repository_search_aliases_hit_repo_inspection_tools(self):
        gh_copilot_tools = [
            {
                "name": "github__personal__create_pull_request",
                "description": "[github/personal] Create a new pull request in a GitHub repository.",
                "inputSchema": {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}}},
                "annotations": {"readOnlyHint": False},
            },
            {
                "name": "github__personal__delete_file",
                "description": "[github/personal] Delete a file from a GitHub repository",
                "inputSchema": {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}}},
                "annotations": {"readOnlyHint": False},
            },
            {
                "name": "github__personal__get_file_contents",
                "description": "[github/personal] Get the contents of a file or directory from a GitHub repository",
                "inputSchema": {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}}},
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "github__personal__get_latest_release",
                "description": "[github/personal] Get the latest release in a GitHub repository",
                "inputSchema": {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}}},
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "github__personal__list_branches",
                "description": "[github/personal] List branches in a GitHub repository",
                "inputSchema": {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}}},
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "github__personal__list_commits",
                "description": "[github/personal] Get list of commits of a branch in a GitHub repository.",
                "inputSchema": {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}}},
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "github__personal__list_releases",
                "description": "[github/personal] List releases in a GitHub repository",
                "inputSchema": {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}}},
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "github__personal__list_repository_collaborators",
                "description": "[github/personal] List collaborators of a GitHub repository.",
                "inputSchema": {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}}},
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "github__personal__list_tags",
                "description": "[github/personal] List git tags in a GitHub repository",
                "inputSchema": {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}}},
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "github__personal__search_repositories",
                "description": "[github/personal] Find GitHub repositories by name, description, readme, topics, or other metadata.",
                "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
                "annotations": {"readOnlyHint": True},
            },
        ]
        other_tools = _make_tools("supabase", "rack", ["list_tables", "execute_sql"])
        all_tools = gh_copilot_tools + other_tools

        bridge = self._bridge()
        telemetry_events: list[dict] = []
        with (
            mock.patch.object(bridge, "fetch_peers", return_value=[]),
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=all_tools),
            mock.patch.object(bridge, "_emit_telemetry", side_effect=telemetry_events.append),
        ):
            for q, integ in (
                ("get_repository", "github/personal"),
                ("get_repo", "github/personal"),
                ("get repository", "github/personal"),
                ("list_repositories", "github/personal"),
                ("repo_info", "github/personal"),
                ("repository", "github/personal"),
                ("get_repository", ""),
                ("github get_repository", ""),
            ):
                res = bridge.handle_search({"query": q, "integration": integ})
                txt = res["content"][0]["text"]
                self.assertIn("github/personal:search_repositories", txt, f"Missed search_repositories for q={q!r}, integ={integ!r}")
                if q in ("get_repository", "get_repo", "github get_repository"):
                    lines = txt.splitlines()
                    self.assertIn("github/personal:search_repositories", lines[0], f"Expected search_repositories #1 for {q!r}: {lines}")
                    self.assertIn("github/personal:get_file_contents", txt)
                    self.assertIn("github/personal:list_branches", txt)
                    if q in ("get_repository", "get_repo"):
                        self.assertNotIn("delete_file", txt)

            # Exact literal `get_repository` tool still outranks alias hits if an upstream provides it
            with_literal = all_tools + _make_tools("github", "personal", ["get_repository"])
            with mock.patch.object(bridge, "fetch_downstream_tools", return_value=with_literal):
                res_lit = bridge.handle_search({"query": "get_repository", "integration": "github/personal"})
                first_line = res_lit["content"][0]["text"].splitlines()[0]
                self.assertIn("github/personal:get_repository", first_line)

        self.assertEqual([ev for ev in telemetry_events if ev.get("event_type") == "search_miss"], [])

    def test_netlify_site_aliases_resolve_project_services_reader(self) -> None:
        netlify_tools = [
            {
                "name": "netlify__sable-house__netlify-coding-rules",
                "description": "[netlify/sable-house] ALWAYS call when writing serverless or Netlify code.",
                "inputSchema": {"type": "object", "properties": {}},
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "netlify__sable-house__netlify-project-services-reader",
                "description": "[netlify/sable-house] Select and run one of the following Netlify read operations (read-only) get-project, get-projects, get-forms-for-project",
                "inputSchema": {"type": "object", "properties": {"selectSchema": {"type": "object"}}},
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "netlify__sable-house__netlify-deploy-services-reader",
                "description": "[netlify/sable-house] Select and run one of the following Netlify read operations (read-only) get-deploy, get-deploy-for-site",
                "inputSchema": {"type": "object", "properties": {"selectSchema": {"type": "object"}}},
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "netlify__sable-house__netlify-deploy-services-updater",
                "description": "[netlify/sable-house] Select and run one of the following Netlify write operations deploy-site",
                "inputSchema": {"type": "object", "properties": {"selectSchema": {"type": "object"}}},
                "annotations": {"readOnlyHint": False},
            },
        ]
        bridge = self._bridge()
        telemetry_events: list[dict] = []
        with (
            mock.patch.object(bridge, "fetch_peers", return_value=[]),
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=netlify_tools),
            mock.patch.object(bridge, "_emit_telemetry", side_effect=telemetry_events.append),
        ):
            for q in ("list_sites", "list sites", "get_sites", "get_site", "sites"):
                res = bridge.handle_search({"query": q, "integration": "netlify/sable-house"})
                txt = res["content"][0]["text"]
                self.assertIn("netlify/sable-house:netlify-project-services-reader", txt, f"Missed for q={q!r}: {txt}")
                if q in ("list_sites", "list sites", "get_sites"):
                    self.assertIn("netlify-project-services-reader", txt.splitlines()[0])

        self.assertEqual([ev for ev in telemetry_events if ev.get("event_type") == "search_miss"], [])

    def test_unknown_integration_filter_returns_did_you_mean_suggestions(self) -> None:
        bridge = self._bridge()
        toc_payload = {
            "accounts": [
                {"scope": "porkbun/sable-house", "description": "Porkbun DNS & domains"},
                {"scope": "netlify/sable-house", "description": "Netlify hosting"},
                {"scope": "youtube/sable-house", "description": "YouTube channel"},
            ],
            "peers": [
                {"scope": "peer/skye-laptop", "name": "Skye MacBook", "status": "online"},
            ],
        }
        with (
            mock.patch.object(bridge, "_get", return_value=toc_payload),
            mock.patch.object(bridge, "fetch_peers", return_value=toc_payload["peers"]),
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=[]),
            mock.patch.object(bridge, "_emit_telemetry"),
        ):
            # Missing hyphen in instance name -> suggests exact connected scope
            res = bridge.handle_search({"query": "list_domains", "integration": "porkbun/sablehouse"})
            txt = res["content"][0]["text"]
            self.assertIn("not a connected account", txt)
            self.assertIn("Did you mean: porkbun/sable-house", txt)

            # Completely unrelated account -> lists connected accounts
            res_other = bridge.handle_search({"query": "foo", "integration": "stripe/billing"})
            txt_other = res_other["content"][0]["text"]
            self.assertIn("not a connected account", txt_other)
            self.assertIn("porkbun/sable-house", txt_other)


if __name__ == "__main__":
    unittest.main()
