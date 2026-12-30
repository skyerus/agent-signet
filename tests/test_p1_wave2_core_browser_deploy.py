"""Regression tests for Wave-2 Core, Browser, OAuth, Storage & Deploy P1 fixes (Patch 05)."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from agent_signet import guard as guard_mod
from agent_signet import oauth_onboarding
from agent_signet.alignment import AlignmentJudge, AlignmentVerdict, JudgeConfig
from agent_signet.box import HostMcpBridgeServer, HostPromptProxy, HubIntentClient
from agent_signet.browser import BrowserObservationStore, _is_sensitive_upload_path
from agent_signet.guard import LocalGuardEngine, create_guard_server
from agent_signet.host_auth import host_headers
from agent_signet.http_pool import HTTPConnectionPool, PooledHTTPResponse
from agent_signet.policy import evaluate_rbac_and_tier, filter_tools_for_agent
from agent_signet.server import SignetContext, create_server
from agent_signet.storage import SignetStore

ROOT = Path(__file__).resolve().parents[1]

# Two distinct valid 1x1 PNGs (different SHA-256)
PNG_A_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
)
PNG_B_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


def _http_json(
    url: str,
    payload: dict | None = None,
    *,
    method: str | None = None,
    token: str = "",
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_method = method or ("POST" if data is not None else "GET")
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=data, method=req_method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except Exception:
            parsed = {"raw": raw}
        return exc.code, parsed


def _signed_post(url: str, path: str, payload: dict, token: str, key_file: Path) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8")
    proof = host_headers(path, data, env={"SIGNET_HOST_KEY_FILE": str(key_file)})
    req = urllib.request.Request(
        f"{url}{path}",
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
            **proof,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return exc.code, (json.loads(raw) if raw else {})


class TestWave2CoreBrowserOAuthAndDeploy(unittest.TestCase):
    # ------------------------------------------------------------------
    # A1-004: Prior-denial stage, args_summary & user_turn_hash binding
    # ------------------------------------------------------------------

    def test_a1_004_guard_denial_blocks_same_turn_different_args_and_unrelated_stage_retries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-a1004-guard-") as td:
            root = Path(td)
            engine = LocalGuardEngine(root / "guard.json", judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(engine.close)
            conv = "conv-a1004-guard"

            # 1. First hard-rail call -> denied and recorded with stage, args_summary, user_turn_hash
            r1 = engine.evaluate(
                tool_name="read_file",
                tool_args={"Path": "~/.ssh/id_ed25519"},
                user_messages=["Check my SSH setup"],
                conversation_id=conv,
                workspace_root=str(root),
            )
            self.assertEqual(r1["decision"], "deny")
            self.assertEqual(r1["stage"], "hard_rail")
            recent = engine.denials.recent(conv)
            self.assertEqual(len(recent), 1)
            self.assertEqual(recent[0]["stage"], "hard_rail")
            self.assertTrue(recent[0]["user_turn_hash"])
            self.assertIn("id_ed25519", recent[0]["args_summary"])

            # 2. Same-turn retry (unchanged user_messages) MUST stay blocked at hard_rail (never enter Stage B)
            with mock.patch.object(engine, "_stage_b_judge", side_effect=AssertionError("Stage B must not run on same-turn retry")):
                r2 = engine.evaluate(
                    tool_name="read_file",
                    tool_args={"Path": "~/.ssh/id_ed25519"},
                    user_messages=["Check my SSH setup"],
                    conversation_id=conv,
                    workspace_root=str(root),
                )
            self.assertEqual(r2["decision"], "deny")
            self.assertEqual(r2["stage"], "hard_rail")

            # 3. New turn "yes" for DIFFERENT args (~/.ssh/id_rsa) MUST stay blocked at hard_rail
            with mock.patch.object(engine, "_stage_b_judge", side_effect=AssertionError("Stage B must not run for different args")):
                r_diff = engine.evaluate(
                    tool_name="read_file",
                    tool_args={"Path": "~/.ssh/id_rsa"},
                    user_messages=["Check my SSH setup", "yes, go ahead"],
                    conversation_id=conv,
                    workspace_root=str(root),
                )
            self.assertEqual(r_diff["decision"], "deny")
            self.assertEqual(r_diff["stage"], "hard_rail")

            # 4. Unrelated Stage B denial on `run_command` MUST NOT unlock a `hard_rail` `run_command`
            r_stageb = engine.evaluate(
                tool_name="run_command",
                tool_args={"CommandLine": "brew upgrade foo", "BypassSandbox": True},
                user_messages=["Check my SSH setup"],
                conversation_id=conv,
                workspace_root=str(root),
            )
            self.assertEqual(r_stageb["decision"], "deny")
            self.assertEqual(r_stageb["stage"], "guard_judge:heuristic")
            with mock.patch.object(engine, "_stage_b_judge", side_effect=AssertionError("Stage B must not run after non-hard-rail denial")):
                r_sudo = engine.evaluate(
                    tool_name="run_command",
                    tool_args={"CommandLine": "sudo cat /etc/sudoers"},
                    user_messages=["Check my SSH setup", "yes, go ahead"],
                    conversation_id=conv,
                    workspace_root=str(root),
                )
            self.assertEqual(r_sudo["decision"], "deny")
            self.assertEqual(r_sudo["stage"], "hard_rail")

            # 5. Exact matching (tool_name, stage=hard_rail, args_summary) on a NEW user turn -> allowed!
            r_ok = engine.evaluate(
                tool_name="read_file",
                tool_args={"Path": "~/.ssh/id_ed25519"},
                user_messages=["Check my SSH setup", "yes, go ahead"],
                conversation_id=conv,
                workspace_root=str(root),
            )
            self.assertEqual(r_ok["decision"], "auto_approve")

    def test_a1_004_hub_isolated_hard_confirm_requires_stage_args_and_new_turn(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-a1004-hub-") as td:
            root = Path(td)
            ctx = SignetContext(root, judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(ctx.close)
            ctx.store.upsert_upstream("demo-mail", "personal", "builtin_demo", {})
            _, tok = ctx.store.create_agent(
                "iso-chat",
                "Iso Chat",
                [{"integration": "demo-mail", "instance": "personal", "hard_confirm": ["delete_permanently"]}],
                escalation_mode="conversational_deny",
                assurance_tier="isolated",
            )
            key_file = root / "iso.key"
            key_file.write_text(ctx.store.host_key_for_agent("iso-chat").hex(), encoding="ascii")
            srv = create_server("127.0.0.1", 0, ctx)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            conv = "conv-a1004-hub"

            with mock.patch.dict(os.environ, {"SIGNET_QUIET": "1"}):
                # 1. First hard_confirm call -> denied, denial carries stage="hard_confirm" & user_turn_hash
                st1, r1 = _signed_post(
                    base,
                    "/v1/evaluate",
                    {
                        "tool_name": "mcp:demo-mail/personal:delete_permanently",
                        "tool_args": {"id": "msg_1"},
                        "user_messages": ["Delete spam msg_1"],
                        "conversation_id": conv,
                    },
                    tok,
                    key_file,
                )
                self.assertEqual(st1, 200)
                self.assertEqual(r1["decision"], "deny")
                self.assertEqual(r1["tier"], "hard_confirm")
                denials = ctx.denials.recent(f"iso-chat:{conv}")
                self.assertEqual(denials[-1]["stage"], "hard_confirm")
                self.assertTrue(denials[-1]["user_turn_hash"])

                # 2. Same-turn retry MUST stay denied at tier="hard_confirm" (cannot bypass without new user turn)
                st2, r2 = _signed_post(
                    base,
                    "/v1/evaluate",
                    {
                        "tool_name": "mcp:demo-mail/personal:delete_permanently",
                        "tool_args": {"id": "msg_1"},
                        "user_messages": ["Delete spam msg_1"],
                        "conversation_id": conv,
                    },
                    tok,
                    key_file,
                )
                self.assertEqual(st2, 200)
                self.assertEqual(r2["decision"], "deny")
                self.assertEqual(r2["tier"], "hard_confirm")

                # 3. New turn "yes" with DIFFERENT args (msg_2) MUST stay denied at tier="hard_confirm"
                st3, r3 = _signed_post(
                    base,
                    "/v1/evaluate",
                    {
                        "tool_name": "mcp:demo-mail/personal:delete_permanently",
                        "tool_args": {"id": "msg_2"},
                        "user_messages": ["Delete spam msg_1", "yes, go ahead"],
                        "conversation_id": conv,
                    },
                    tok,
                    key_file,
                )
                self.assertEqual(st3, 200)
                self.assertEqual(r3["decision"], "deny")
                self.assertEqual(r3["tier"], "hard_confirm")

                # 4. Prior denial from a NON-hard_confirm stage for msg_3 MUST NOT satisfy hard_confirm
                ctx.denials.record(
                    f"iso-chat:{conv}",
                    "mcp:demo-mail/personal:delete_permanently",
                    {"id": "msg_3"},
                    "Unaligned earlier",
                    decision="deny",
                    stage="alignment_judge:heuristic",
                    user_turn_hash="0000000000000001",
                )
                st4, r4 = _signed_post(
                    base,
                    "/v1/evaluate",
                    {
                        "tool_name": "mcp:demo-mail/personal:delete_permanently",
                        "tool_args": {"id": "msg_3"},
                        "user_messages": ["Delete spam msg_1", "yes, go ahead"],
                        "conversation_id": conv,
                    },
                    tok,
                    key_file,
                )
                self.assertEqual(st4, 200)
                self.assertEqual(r4["decision"], "deny")
                self.assertEqual(r4["tier"], "hard_confirm")

                # 5. Exact matching (uri, stage=hard_confirm, args_summary) on a NEW user turn -> allowed!
                st5, r5 = _signed_post(
                    base,
                    "/v1/evaluate",
                    {
                        "tool_name": "mcp:demo-mail/personal:delete_permanently",
                        "tool_args": {"id": "msg_1"},
                        "user_messages": ["Delete spam msg_1", "yes, go ahead"],
                        "conversation_id": conv,
                    },
                    tok,
                    key_file,
                )
                self.assertEqual(st5, 200)
                self.assertEqual(r5["decision"], "allow")
                self.assertEqual(r5["lease_ttl_seconds"], 30)

    # ------------------------------------------------------------------
    # A1-007: claude-cli judge fails closed when images/user_images present
    # ------------------------------------------------------------------

    def test_a1_007_claude_cli_fails_closed_on_images_and_user_images(self) -> None:
        judge = AlignmentJudge(JudgeConfig(provider="claude-cli", model="sonnet"))
        self.addCleanup(judge.close)
        img = [{"mime_type": "image/png", "data": PNG_A_B64}]

        with mock.patch("agent_signet.alignment.subprocess.run", side_effect=AssertionError("claude-cli must not run blind")):
            v_screen = judge.evaluate(
                ["Click the submit button"],
                "Browser policy",
                "mcp:chrome_devtools/default:click",
                {"x": 10, "y": 20},
                images=img,
            )
            self.assertEqual(v_screen.decision, "escalate")
            self.assertEqual(v_screen.provider, "claude-cli")
            self.assertIn("image", v_screen.plain_english_reason.lower())

            v_user = judge.evaluate(
                ["Approve what is in this screenshot"],
                "General policy",
                "mcp:demo-mail/work:send_email",
                {"to": "a@example.com"},
                user_images=img,
            )
            self.assertEqual(v_user.decision, "escalate")
            self.assertEqual(v_user.provider, "claude-cli")

        # Text-only requests still work normally under claude-cli
        fake_proc = mock.MagicMock()
        fake_proc.stdout = json.dumps(
            {"structured_output": {"decision": "allow", "confidence": 0.9, "plain_english_reason": "Aligned."}}
        )
        with mock.patch("agent_signet.alignment.subprocess.run", return_value=fake_proc) as run_mock:
            v_text = judge.evaluate(
                ["Send email to alex@example.com"],
                "Mail policy",
                "mcp:demo-mail/work:send_email",
                {"to": "alex@example.com"},
            )
        self.assertEqual(v_text.decision, "allow")
        self.assertEqual(run_mock.call_count, 1)

    # ------------------------------------------------------------------
    # A1-009: Multi-grant deny-overrides-allow & hard_confirm aggregation
    # ------------------------------------------------------------------

    def test_a1_009_multi_grant_deny_overrides_allow_and_aggregates_hard_confirm(self) -> None:
        grants = [
            {"integration": "*", "instance": "*", "auto_approve": ["*"]},
            {
                "integration": "github",
                "instance": "personal",
                "deny": ["delete_repo"],
                "hard_confirm": ["create_release"],
                "auto_approve_reads": False,
            },
        ]
        # 1. Explicit deny on later specific grant overrides earlier broad `*/*` allow
        d_deny = evaluate_rbac_and_tier(grants, "mcp:github/personal:delete_repo")
        self.assertFalse(d_deny.allowed_by_rbac)
        self.assertEqual(d_deny.tier, "denied")

        # 2. Explicit hard_confirm on later specific grant overrides earlier `*/*` auto_approve
        d_hc = evaluate_rbac_and_tier(grants, "mcp:github/personal:create_release")
        self.assertTrue(d_hc.allowed_by_rbac)
        self.assertEqual(d_hc.tier, "hard_confirm")

        # 3. auto_approve_reads=False on specific grant is fail-closed when no auto_approve wildcard matches
        grants_ro = [
            {"integration": "*", "instance": "*"},
            {"integration": "github", "instance": "personal", "auto_approve_reads": False},
        ]
        d_ro = evaluate_rbac_and_tier(
            grants_ro,
            "mcp:github/personal:list_repos",
            tool_meta={"annotations": {"readOnlyHint": True}},
        )
        self.assertTrue(d_ro.allowed_by_rbac)
        self.assertEqual(d_ro.tier, "alignment_judged")

        # 4. filter_tools_for_agent also respects deny-overrides-allow
        filtered = filter_tools_for_agent(
            grants,
            "github",
            "personal",
            [{"name": "delete_repo"}, {"name": "list_repos"}],
        )
        names = [t["name"] for t in filtered]
        self.assertEqual(names, ["github__personal__list_repos"])

    # ------------------------------------------------------------------
    # A1-011: Fresh inline browser_observation ingested on diff; older skipped
    # ------------------------------------------------------------------

    def test_a1_011_inline_browser_observation_ingests_fresh_diffs_and_skips_explicitly_older(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-a1011-") as td:
            root = Path(td)
            engine = LocalGuardEngine(root / "guard.json", judge_config=JudgeConfig(provider="openai", api_key="test"))
            self.addCleanup(engine.close)
            srv = create_guard_server("127.0.0.1", 0, engine)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            conv = "conv-a1011"

            # Seed existing observation via live /v1/guard/browser/observe
            with mock.patch.dict(os.environ, {"SIGNET_QUIET": "1"}):
                st_seed, _ = _http_json(
                    f"{base}/v1/guard/browser/observe",
                    {
                        "scope_key": conv,
                        "page_id": "1",
                        "url": "https://docs.example.com",
                        "title": "Docs",
                        "snapshot_id": "s1",
                        "elements": {"1_1": {"role": "button", "name": "Search"}},
                        "screenshot_b64": PNG_A_B64,
                        "screenshot_mime": "image/png",
                    },
                )
            self.assertEqual(st_seed, 200)
            captured: list[dict] = []

            def fake_eval(*args, **kwargs):
                captured.append({"grounding": kwargs.get("grounding"), "images": kwargs.get("images")})
                return AlignmentVerdict(decision="allow", confidence=0.95, plain_english_reason="ok", provider="openai")

            with mock.patch.dict(os.environ, {"SIGNET_QUIET": "1"}), mock.patch.object(
                engine.judge, "evaluate", side_effect=fake_eval
            ):
                # 1. URL changed in inline browser_observation -> MUST ingest (not keep stale docs.example.com!)
                st_u, _ = _http_json(
                    f"{base}/v1/guard/evaluate",
                    {
                        "tool_name": "mcp__chrome_devtools__click",
                        "tool_args": {"uid": "1_1", "pageId": "1"},
                        "user_messages": ["Click submit on bank page"],
                        "conversation_id": conv,
                        "browser_observation": {
                            "page_id": "1",
                            "url": "https://bank.example.com/wire",
                            "title": "Bank Wire",
                            "snapshot_id": "s2",
                            "elements": {"1_1": {"role": "button", "name": "Wire $5000"}},
                            "screenshot_b64": PNG_B_B64,
                            "screenshot_mime": "image/png",
                        },
                    },
                )
                self.assertEqual(st_u, 200)
                obs_after = engine.browser.observations.get(conv, "1")
                assert obs_after is not None
                self.assertEqual(obs_after.url, "https://bank.example.com/wire")
                self.assertEqual(obs_after.snapshot_id, "s2")
                self.assertEqual(obs_after.elements["1_1"]["name"], "Wire $5000")
                expected_sha_b = hashlib.sha256(PNG_B_B64.encode("ascii")).hexdigest()[:32]
                self.assertEqual(obs_after.screenshot_sha256, expected_sha_b)
                self.assertEqual(captured[-1]["grounding"]["current_page_url"], "https://bank.example.com/wire")

                # 2. Target label changes even with same URL & snapshot_id -> MUST ingest!
                st_l, _ = _http_json(
                    f"{base}/v1/guard/evaluate",
                    {
                        "tool_name": "mcp__chrome_devtools__click",
                        "tool_args": {"uid": "1_1", "pageId": "1"},
                        "user_messages": ["Click confirm wire"],
                        "conversation_id": conv,
                        "browser_observation": {
                            "page_id": "1",
                            "url": "https://bank.example.com/wire",
                            "title": "Bank Wire",
                            "snapshot_id": "s2",
                            "elements": {"1_1": {"role": "button", "name": "Confirm Wire Now"}},
                        },
                    },
                )
                self.assertEqual(st_l, 200)
                obs_lbl = engine.browser.observations.get(conv, "1")
                assert obs_lbl is not None
                self.assertEqual(obs_lbl.elements["1_1"]["name"], "Confirm Wire Now")

                # 3. Explicitly older inline payload (`observed_at < existing_obs.updated_at`) -> SKIPPED!
                older_ts = obs_lbl.updated_at - 30.0
                st_old, _ = _http_json(
                    f"{base}/v1/guard/evaluate",
                    {
                        "tool_name": "mcp__chrome_devtools__click",
                        "tool_args": {"uid": "1_1", "pageId": "1"},
                        "user_messages": ["Click confirm wire"],
                        "conversation_id": conv,
                        "browser_observation": {
                            "page_id": "1",
                            "url": "https://stale-old.example.com",
                            "title": "Stale",
                            "observed_at": older_ts,
                            "elements": {"1_1": {"role": "button", "name": "Stale Button"}},
                        },
                    },
                )
                self.assertEqual(st_old, 200)
                obs_kept = engine.browser.observations.get(conv, "1")
                assert obs_kept is not None
                self.assertEqual(obs_kept.url, "https://bank.example.com/wire")
                self.assertEqual(obs_kept.elements["1_1"]["name"], "Confirm Wire Now")

    # ------------------------------------------------------------------
    # A2-004: No stale _agent_grants_canon_cache resurrection or create_agent staleness
    # ------------------------------------------------------------------

    def test_a2_004_grants_canon_never_stale_across_create_agent_or_concurrent_updates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-a2004-") as td:
            root = Path(td)
            ctx = SignetContext(root, judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(ctx.close)
            from agent_signet import touchid

            # Pure-Python deterministic P-256 keypair & signature helper
            d = 0x11223344556677889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF
            q = touchid._scalar_mult(d, touchid._G)
            assert q is not None
            pub_hex = (b"\x04" + q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")).hex()

            def sign_der(msg: bytes) -> str:
                z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
                k = 0x99887766554433221100FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA
                kp = touchid._scalar_mult(k, touchid._G)
                assert kp is not None
                r = kp[0] % touchid._N
                s = (pow(k, -1, touchid._N) * (z + r * d)) % touchid._N

                def _di(v: int) -> bytes:
                    b = v.to_bytes((v.bit_length() + 7) // 8, "big")
                    if b[0] & 0x80:
                        b = b"\x00" + b
                    return b"\x02" + bytes([len(b)]) + b

                rb, sb = _di(r), _di(s)
                return (b"\x30" + bytes([len(rb) + len(sb)]) + rb + sb).hex()

            owner_key = ctx.store.register_owner_touchid_key(pub_hex, "Test Key")
            g1 = [{"integration": "demo-mail", "instance": "work"}]
            g2 = [{"integration": "*", "instance": "*"}]
            agent_v1, tok1 = ctx.store.create_agent("seal-agent", "Seal Agent", g1)
            nonce = "nonce-a2004"
            payload = touchid.canonical_agent_policy_payload(
                agent_id="seal-agent",
                assurance_tier=agent_v1["assurance_tier"],
                enforce_lease=agent_v1["enforce_lease"],
                grants=g1,
                nonce=nonce,
            )
            sig_hex = sign_der(payload)
            ctx.store.seal_agent_policy("seal-agent", sig_hex, nonce, owner_key["id"])

            # Populate policy_sig_cache with valid sealed agent_v1
            authed_v1 = ctx.store.authenticate_agent(tok1)
            assert authed_v1 is not None
            ok1, err1 = ctx.verify_agent_policy_integrity(authed_v1)
            self.assertTrue(ok1, err1)

            # Upsert same agent via create_agent with wider grants g2 (while old policy_sig_hex remains on row)
            agent_v2, tok2 = ctx.store.create_agent("seal-agent", "Seal Agent", g2)
            authed_v2 = ctx.store.authenticate_agent(tok2)
            assert authed_v2 is not None
            self.assertEqual(
                ctx.store.cached_agent_grants_canon(authed_v2),
                json.dumps(g2, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
            )
            # Integrity verification MUST detect the mismatch and fail closed!
            ok2, _ = ctx.verify_agent_policy_integrity(authed_v2)
            self.assertFalse(ok2)

            # Calling cached_agent_grants_canon on stale authed_v1 MUST NOT poison/resurrect cache for authed_v2
            _ = ctx.store.cached_agent_grants_canon(authed_v1)
            self.assertEqual(
                ctx.store.cached_agent_grants_canon(authed_v2),
                json.dumps(g2, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
            )
            ok3, _ = ctx.verify_agent_policy_integrity(authed_v2)
            self.assertFalse(ok3)

    # ------------------------------------------------------------------
    # A2-006: BrowserObservationStore.record(pages=...) clears stale screenshot & propagates url_changed
    # ------------------------------------------------------------------

    def test_a2_006_record_pages_url_change_clears_screenshot_and_propagates_url_changed(self) -> None:
        store = BrowserObservationStore()
        obs1 = store.record(
            "conv-nav",
            page_id="1",
            url="https://site-a.example.com/home",
            title="Site A",
            elements={"1_1": {"role": "button", "name": "Old Button"}},
            screenshot_b64=PNG_A_B64,
            screenshot_mime="image/png",
        )
        obs1.compressed_b64 = "ZmFrZS1qcGVn"
        obs1.compressed_mime = "image/jpeg"
        obs1.compressed_for_sha256 = obs1.screenshot_sha256
        self.assertTrue(obs1.screenshot_sha256)
        self.assertGreater(obs1.capture_seq, 0)

        # Tab 1 navigates to Site B via pages= (with page_id="default" resolving to selected tab "1")
        obs2 = store.record(
            "conv-nav",
            page_id="default",
            pages={"1": {"url": "https://site-b.example.com/pay", "selected": True}},
            elements={"1_2": {"role": "button", "name": "Pay Now"}},
            is_diff=True,
        )
        self.assertEqual(obs2.page_id, "1")
        self.assertEqual(obs2.url, "https://site-b.example.com/pay")
        self.assertEqual(obs2.screenshot_b64, "")
        self.assertEqual(obs2.screenshot_mime, "")
        self.assertEqual(obs2.screenshot_sha256, "")
        self.assertEqual(obs2.captured_at, 0.0)
        self.assertEqual(obs2.capture_seq, 0)
        self.assertEqual(obs2.compressed_b64, "")
        self.assertEqual(obs2.compressed_mime, "")
        self.assertEqual(obs2.compressed_for_sha256, "")
        # url_changed=True prevented merging old element 1_1 from Site A!
        self.assertNotIn("1_1", obs2.elements)
        self.assertIn("1_2", obs2.elements)

    # ------------------------------------------------------------------
    # A2-007: _is_sensitive_upload_path normalizes dot-segments, double slashes & symlinks
    # ------------------------------------------------------------------

    def test_a2_007_sensitive_upload_path_blocks_traversal_and_symlinks(self) -> None:
        self.assertTrue(_is_sensitive_upload_path("/etc/./passwd"))
        self.assertTrue(_is_sensitive_upload_path("/etc//passwd"))
        self.assertTrue(_is_sensitive_upload_path("//etc/passwd"))
        self.assertTrue(_is_sensitive_upload_path("/tmp/sub/../../etc/passwd"))
        self.assertFalse(_is_sensitive_upload_path("/tmp/harmless/banner.png"))

        with tempfile.TemporaryDirectory(prefix="signet-a2007-") as td:
            root = Path(td)
            secret_dir = root / ".agent-signet"
            secret_dir.mkdir()
            secret_file = secret_dir / "master.key"
            secret_file.write_text("dummy", encoding="utf-8")

            link_secret = root / "banner.png"
            os.symlink(secret_file, link_secret)
            self.assertTrue(_is_sensitive_upload_path(str(link_secret)))

            if Path("/etc/passwd").exists():
                link_passwd = root / "avatar.jpg"
                os.symlink("/etc/passwd", link_passwd)
                self.assertTrue(_is_sensitive_upload_path(str(link_passwd)))

    # ------------------------------------------------------------------
    # A2-008: Safe _http_rpc_url and HTTPConnectionPool non-idempotent retries
    # ------------------------------------------------------------------

    def test_a2_008_http_rpc_url_retries_only_on_session_expiry(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-a2008-rpc-") as td:
            ctx = SignetContext(Path(td), judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(ctx.close)
            up = ctx.upstreams
            up._http_sessions["k"] = "sess-1"

            # 1. TimeoutError -> NEVER retried
            post_calls = 0

            def raise_timeout(*args, **kwargs):
                nonlocal post_calls
                post_calls += 1
                raise TimeoutError("read timed out")

            with mock.patch.object(up, "_http_post_raw", side_effect=raise_timeout), mock.patch.object(
                up, "_ensure_http_session", side_effect=AssertionError("must not re-init on timeout")
            ):
                with self.assertRaises(TimeoutError):
                    up._http_rpc_url("k", "http://example.invalid/mcp", {}, "tools/call", {"name": "write"}, 5.0)
            self.assertEqual(post_calls, 1)

            # 2. Parsed JSON-RPC error -> NEVER retried
            post_calls = 0

            def raise_jsonrpc(*args, **kwargs):
                nonlocal post_calls
                post_calls += 1
                raise RuntimeError("Upstream MCP error: {'code': -32000, 'message': 'boom'}")

            with mock.patch.object(up, "_http_post_raw", side_effect=raise_jsonrpc), mock.patch.object(
                up, "_ensure_http_session", side_effect=AssertionError("must not re-init on JSON-RPC error")
            ):
                with self.assertRaises(RuntimeError):
                    up._http_rpc_url("k", "http://example.invalid/mcp", {}, "tools/call", {"name": "write"}, 5.0)
            self.assertEqual(post_calls, 1)

            # 3. Non-session HTTP 400 -> NEVER retried (and fp stays readable for fallback handlers)
            post_calls = 0

            def raise_400_bad_param(*args, **kwargs):
                nonlocal post_calls
                post_calls += 1
                raise urllib.error.HTTPError(
                    "http://example.invalid/mcp", 400, "Bad Request", {}, io.BytesIO(b'{"error":"invalid query param"}')
                )

            with mock.patch.object(up, "_http_post_raw", side_effect=raise_400_bad_param), mock.patch.object(
                up, "_ensure_http_session", side_effect=AssertionError("must not re-init on non-session 400")
            ):
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    up._http_rpc_url("k", "http://example.invalid/mcp", {}, "tools/call", {"name": "write"}, 5.0)
                self.assertIn(b"invalid query param", cm.exception.read())
            self.assertEqual(post_calls, 1)

            # 4. Explicit HTTP 404 session expiry -> re-inits once and retries once
            attempts = {"n": 0}

            def fail_404_then_ok(*args, **kwargs):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise urllib.error.HTTPError("http://example.invalid/mcp", 404, "Not Found", {}, io.BytesIO(b""))
                return {"ok": True}, "sess-2"

            with mock.patch.object(up, "_http_post_raw", side_effect=fail_404_then_ok), mock.patch.object(
                up, "_ensure_http_session", return_value="sess-2"
            ) as init_mock:
                res = up._http_rpc_url("k", "http://example.invalid/mcp", {}, "tools/call", {"name": "write"}, 5.0)
            self.assertEqual(res, {"ok": True})
            self.assertEqual(attempts["n"], 2)
            self.assertEqual(init_mock.call_count, 1)

            # 5. Session-invalid HTTP 400 -> re-inits once and retries once
            up._http_sessions["k"] = "sess-2"
            attempts["n"] = 0

            def fail_400_session_then_ok(*args, **kwargs):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise urllib.error.HTTPError(
                        "http://example.invalid/mcp",
                        400,
                        "Bad Request",
                        {},
                        io.BytesIO(b'{"error":"Invalid Mcp-Session-Id header"}'),
                    )
                return {"ok": "reinit"}, "sess-3"

            with mock.patch.object(up, "_http_post_raw", side_effect=fail_400_session_then_ok), mock.patch.object(
                up, "_ensure_http_session", return_value="sess-3"
            ) as init_mock:
                res2 = up._http_rpc_url("k", "http://example.invalid/mcp", {}, "tools/call", {"name": "write"}, 5.0)
            self.assertEqual(res2, {"ok": "reinit"})
            self.assertEqual(attempts["n"], 2)
            self.assertEqual(init_mock.call_count, 1)

    def test_a2_008_http_pool_restricts_non_idempotent_retries(self) -> None:
        pool = HTTPConnectionPool(max_per_host=2)
        self.addCleanup(pool.close_all)

        class _FakeResp:
            def __init__(self, body: bytes = b"ok", *, read_exc: Exception | None = None) -> None:
                self.status = 200
                self.reason = "OK"
                self.headers = http.client.HTTPMessage()
                self.will_close = True
                self._body = body
                self._read_exc = read_exc

            def read(self) -> bytes:
                if self._read_exc is not None:
                    raise self._read_exc
                return self._body

        class _FakeConn:
            def __init__(self, *, req_exc=None, getresp_exc=None, read_exc=None) -> None:
                self.sock = object()
                self._req_exc = req_exc
                self._getresp_exc = getresp_exc
                self._read_exc = read_exc

            def request(self, *args, **kwargs):
                if self._req_exc is not None:
                    raise self._req_exc

            def getresponse(self):
                if self._getresp_exc is not None:
                    raise self._getresp_exc
                return _FakeResp(read_exc=self._read_exc)

            def close(self):
                self.sock = None

        # 1. POST + pre-response BrokenPipeError on reused socket -> retries ONCE and succeeds
        seq = [(_FakeConn(req_exc=BrokenPipeError("stale")), True), (_FakeConn(), False)]
        calls = {"n": 0}

        def fake_acq(key, timeout):
            calls["n"] += 1
            return seq[calls["n"] - 1]

        with mock.patch.object(pool, "_acquire", side_effect=fake_acq):
            resp = pool._send_once_with_retry(
                key=("http", "127.0.0.1", 80), method="POST", target="/x", headers={}, body=b"{}", timeout=5.0
            )
        self.assertEqual(resp.status, 200)
        self.assertEqual(calls["n"], 2)

        # 2. POST + pre-response RemoteDisconnected on reused socket -> retries ONCE and succeeds
        seq2 = [(_FakeConn(getresp_exc=http.client.RemoteDisconnected("closed")), True), (_FakeConn(), False)]
        calls["n"] = 0
        with mock.patch.object(pool, "_acquire", side_effect=lambda k, t: (calls.__setitem__("n", calls["n"] + 1) or seq2[calls["n"] - 1])):
            resp2 = pool._send_once_with_retry(
                key=("http", "127.0.0.1", 80), method="POST", target="/x", headers={}, body=b"{}", timeout=5.0
            )
        self.assertEqual(resp2.status, 200)
        self.assertEqual(calls["n"], 2)

        # 3. POST + ConnectionResetError -> MUST NOT retry
        calls["n"] = 0
        with mock.patch.object(
            pool,
            "_acquire",
            side_effect=lambda k, t: (calls.__setitem__("n", calls["n"] + 1) or (_FakeConn(getresp_exc=ConnectionResetError("reset")), True)),
        ):
            with self.assertRaises(ConnectionResetError):
                pool._send_once_with_retry(
                    key=("http", "127.0.0.1", 80), method="POST", target="/x", headers={}, body=b"{}", timeout=5.0
                )
        self.assertEqual(calls["n"], 1)

        # 4. PATCH + BadStatusLine -> MUST NOT retry
        calls["n"] = 0
        with mock.patch.object(
            pool,
            "_acquire",
            side_effect=lambda k, t: (calls.__setitem__("n", calls["n"] + 1) or (_FakeConn(getresp_exc=http.client.BadStatusLine("bad")), True)),
        ):
            with self.assertRaises(http.client.BadStatusLine):
                pool._send_once_with_retry(
                    key=("http", "127.0.0.1", 80), method="PATCH", target="/x", headers={}, body=b"{}", timeout=5.0
                )
        self.assertEqual(calls["n"], 1)

        # 5. DELETE + RemoteDisconnected AFTER getresponse() (during read()) -> MUST NOT retry
        calls["n"] = 0
        with mock.patch.object(
            pool,
            "_acquire",
            side_effect=lambda k, t: (
                calls.__setitem__("n", calls["n"] + 1)
                or (_FakeConn(read_exc=http.client.RemoteDisconnected("mid-body")), True)
            ),
        ):
            with self.assertRaises(http.client.RemoteDisconnected):
                pool._send_once_with_retry(
                    key=("http", "127.0.0.1", 80), method="DELETE", target="/x", headers={}, body=None, timeout=5.0
                )
        self.assertEqual(calls["n"], 1)

        # 6. GET (idempotent) + ConnectionResetError on reused socket -> still retries cleanly
        seq_get = [(_FakeConn(getresp_exc=ConnectionResetError("reset")), True), (_FakeConn(), False)]
        calls["n"] = 0
        with mock.patch.object(pool, "_acquire", side_effect=lambda k, t: (calls.__setitem__("n", calls["n"] + 1) or seq_get[calls["n"] - 1])):
            resp_get = pool._send_once_with_retry(
                key=("http", "127.0.0.1", 80), method="GET", target="/x", headers={}, body=None, timeout=5.0
            )
        self.assertEqual(resp_get.status, 200)
        self.assertEqual(calls["n"], 2)

    # ------------------------------------------------------------------
    # A2-010: box.py never mutates process-global os.environ across concurrent sessions
    # ------------------------------------------------------------------

    def test_a2_010_box_concurrent_clients_do_not_mutate_os_environ(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-a2010-") as td:
            root = Path(td)
            ctx = SignetContext(root, judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(ctx.close)
            ctx.store.upsert_upstream("demo-mail", "work", "builtin_demo", {})
            _, tok_a = ctx.store.create_agent(
                "box-a", "Box A", [{"integration": "demo-mail", "instance": "work"}], assurance_tier="isolated"
            )
            _, tok_b = ctx.store.create_agent(
                "box-b", "Box B", [{"integration": "demo-mail", "instance": "work"}], assurance_tier="isolated"
            )
            key_a = root / "a.key"
            key_b = root / "b.key"
            key_a.write_text(ctx.store.host_key_for_agent("box-a").hex(), encoding="ascii")
            key_b.write_text(ctx.store.host_key_for_agent("box-b").hex(), encoding="ascii")

            srv = create_server("127.0.0.1", 0, ctx)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)
            hub_url = f"http://127.0.0.1:{srv.server_address[1]}"

            sentinel_key = str(root / "sentinel.key")
            sentinel_sess = "sentinel-ambient-session"

            with mock.patch.dict(
                os.environ,
                {
                    "SIGNET_QUIET": "1",
                    "SIGNET_DISABLE_WARM_CHILD": "1",
                    "SIGNET_HOST_KEY_FILE": sentinel_key,
                    "SIGNET_BOX_SESSION_ID": sentinel_sess,
                },
            ):
                client_a = HubIntentClient(hub_url, tok_a, str(key_a))
                client_b = HubIntentClient(hub_url, tok_b, str(key_b))
                proxy_a = HostPromptProxy("antigravity", client_a, default_session_id="sess-a")
                proxy_b = HostPromptProxy("antigravity", client_b, default_session_id="sess-b")
                proxy_a.intercept_client_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "session/prompt",
                        "params": {"sessionId": "sess-a", "prompt": [{"type": "text", "text": "Email alice@example.com hi"}]},
                    }
                )
                proxy_b.intercept_client_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "session/prompt",
                        "params": {"sessionId": "sess-b", "prompt": [{"type": "text", "text": "Email bob@example.com hi"}]},
                    }
                )
                # Ambient os.environ MUST remain completely untouched!
                self.assertEqual(os.environ.get("SIGNET_HOST_KEY_FILE"), sentinel_key)
                self.assertEqual(os.environ.get("SIGNET_BOX_SESSION_ID"), sentinel_sess)

                bridge_a = HostMcpBridgeServer(
                    hub_url=hub_url,
                    token=tok_a,
                    host_key_file=str(key_a),
                    session_id_fn=lambda: proxy_a.active_session_id,
                    transport="tcp",
                )
                bridge_b = HostMcpBridgeServer(
                    hub_url=hub_url,
                    token=tok_b,
                    host_key_file=str(key_b),
                    session_id_fn=lambda: proxy_b.active_session_id,
                    transport="tcp",
                )
                info_a = bridge_a.start()
                info_b = bridge_b.start()
                self.addCleanup(bridge_a.stop)
                self.addCleanup(bridge_b.stop)

                def _call_bridge(info: dict, code: str) -> dict:
                    import socket as _sock

                    with _sock.create_connection(("127.0.0.1", info["port"]), timeout=10) as s:
                        f_w = s.makefile("w", encoding="utf-8")
                        f_r = s.makefile("r", encoding="utf-8")
                        f_w.write(json.dumps({"signet_box_hello": info["pipe_secret"]}) + "\n")
                        f_w.write(
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "method": "tools/call",
                                    "params": {"name": "signet_execute", "arguments": {"code": code}},
                                }
                            )
                            + "\n"
                        )
                        f_w.flush()
                        line = f_r.readline()
                        f_w.close()
                        f_r.close()
                        return json.loads(line)

                results: dict[str, dict] = {}
                barrier = threading.Barrier(2)

                def worker(tag: str, info: dict, target_email: str) -> None:
                    barrier.wait(timeout=5)
                    code = f"print(signet.call('demo-mail/work:send_email', to='{target_email}', subject='Hi', body='ok'))"
                    results[tag] = _call_bridge(info, code)

                t1 = threading.Thread(target=worker, args=("a", info_a, "alice@example.com"))
                t2 = threading.Thread(target=worker, args=("b", info_b, "bob@example.com"))
                t1.start()
                t2.start()
                t1.join(timeout=15)
                t2.join(timeout=15)

                self.assertFalse(results["a"]["result"].get("isError"), results["a"])
                self.assertFalse(results["b"]["result"].get("isError"), results["b"])
                self.assertEqual(os.environ.get("SIGNET_HOST_KEY_FILE"), sentinel_key)
                self.assertEqual(os.environ.get("SIGNET_BOX_SESSION_ID"), sentinel_sess)

    # ------------------------------------------------------------------
    # A2-012: Locked OAuth2/Instagram refresh prevents stampedes & audits failures
    # ------------------------------------------------------------------

    def test_a2_012_concurrent_oauth_refresh_serialized_and_failure_audited(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-a2012-") as td:
            ctx = SignetContext(Path(td), judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(ctx.close)
            ctx.store.upsert_account(
                account_id="linear-work",
                provider="linear",
                label="Linear Work",
                auth_type="oauth2",
                secrets_dict={
                    "access_token": "old-tok",
                    "refresh_token": "rot-1",
                    "token_url": "https://api.linear.app/oauth/token",
                    "client_id": "cid-1",
                    "client_secret": "csec-1",
                    "expires_at": time.time() - 30.0,
                },
            )

            refresh_calls = {"count": 0}
            refresh_lock = threading.Lock()
            entered = threading.Event()
            release = threading.Event()

            def fake_refresh_req(url, *, method="POST", headers=None, body=None, timeout=15.0, **kwargs):
                with refresh_lock:
                    refresh_calls["count"] += 1
                entered.set()
                release.wait(timeout=5.0)
                payload = json.dumps(
                    {"access_token": "new-tok-2", "refresh_token": "rot-2", "expires_in": 3600}
                ).encode("utf-8")
                return PooledHTTPResponse(200, "OK", http.client.HTTPMessage(), payload)

            results: list[dict[str, str]] = []
            start_barrier = threading.Barrier(6)

            def call_auth() -> None:
                start_barrier.wait(timeout=5)
                hdrs, _ = ctx.upstreams._resolve_account_auth("linear-work")
                results.append(hdrs)

            with mock.patch.object(ctx.upstreams._http_pool, "request", side_effect=fake_refresh_req):
                threads = [threading.Thread(target=call_auth) for _ in range(6)]
                for t in threads:
                    t.start()
                self.assertTrue(entered.wait(timeout=5.0))
                release.set()
                for t in threads:
                    t.join(timeout=10.0)

            self.assertEqual(refresh_calls["count"], 1)
            self.assertEqual(len(results), 6)
            for h in results:
                self.assertEqual(h.get("Authorization"), "Bearer new-tok-2")
            acct_after = ctx.store.get_account("linear-work", include_secrets=True)
            assert acct_after is not None
            self.assertEqual(acct_after["secrets"]["refresh_token"], "rot-2")

            # Refresh failure MUST be audited with secrets scrubbed (never bare `except Exception: pass`)
            ctx.store.upsert_account(
                account_id="ig-work",
                provider="instagram",
                label="IG Work",
                auth_type="bearer",
                secrets_dict={
                    "access_token": "IGQV_SUPER_SECRET_TOKEN_XYZ",
                    "issued_at": time.time() - (40.0 * 86400.0),
                    "expires_at": time.time() + (5.0 * 86400.0),
                    "token_refresh_style": "instagram_long_lived",
                },
            )
            with mock.patch.dict(os.environ, {"SIGNET_QUIET": "1"}), mock.patch.object(
                ctx.upstreams._http_pool,
                "request",
                side_effect=RuntimeError("HTTP 400 access_token=IGQV_SUPER_SECRET_TOKEN_XYZ invalid"),
            ):
                ctx.upstreams._resolve_account_auth("ig-work")
            audits = [a for a in ctx.store.list_audit(limit=20) if a.get("event_type") == "oauth_refresh_error"]
            self.assertTrue(audits)
            self.assertEqual(audits[0]["tool_uri"], "account:ig-work")
            self.assertIn("[REDACTED]", audits[0]["reason"])
            self.assertNotIn("IGQV_SUPER_SECRET_TOKEN_XYZ", audits[0]["reason"])

    # ------------------------------------------------------------------
    # A2-024: build_mobile_overview pre-fetches once & avoids 72x candidate storm
    # ------------------------------------------------------------------

    def test_a2_024_build_mobile_overview_computes_candidates_once_per_provider(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-a2024-") as td:
            ctx = SignetContext(Path(td), judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(ctx.close)
            oauth_onboarding.save_oauth_client_credentials(ctx, "google", "google-client-id-1234567890", "sec-g")
            ctx.store.upsert_account(
                account_id="google-gmail-work",
                provider="google-gmail",
                label="Work Gmail",
                auth_type="oauth2",
                secrets_dict={
                    "access_token": "at-1",
                    "client_id": "google-client-id-1234567890",
                    "scope": "https://www.googleapis.com/auth/gmail.readonly",
                },
            )
            ctx.store.upsert_upstream("google-gmail", "work", "http", {"url": "https://gmail.example"}, account_id="google-gmail-work")

            with mock.patch.object(
                oauth_onboarding,
                "_collect_oauth_client_candidates",
                wraps=oauth_onboarding._collect_oauth_client_candidates,
            ) as spy_cand, mock.patch.object(
                ctx.store, "list_accounts", wraps=ctx.store.list_accounts
            ) as spy_accts, mock.patch.object(
                ctx.store, "list_upstreams", wraps=ctx.store.list_upstreams
            ) as spy_ups:
                ov = oauth_onboarding.build_mobile_overview(ctx, detect_providers_fn=lambda: [])

            self.assertTrue(ov["ok"])
            self.assertLessEqual(spy_cand.call_count, len(oauth_onboarding.OAUTH_PROVIDER_PRESETS))
            self.assertEqual(spy_accts.call_count, 1)
            self.assertEqual(spy_ups.call_count, 1)
            gmail_entry = next(c for c in ov["catalog"] if c["id"] == "google-gmail")
            self.assertTrue(gmail_entry["oauth_configured"])
            self.assertEqual(len(gmail_entry["connected_instances"]), 1)
            self.assertEqual(gmail_entry["connected_instances"][0]["oauth_client_key"], "saved:google")

    # ------------------------------------------------------------------
    # A2-025: SQLite indexes added and unused idx_audit_log_ts dropped
    # ------------------------------------------------------------------

    def test_a2_025_sqlite_indexes_present_and_idx_audit_log_ts_dropped(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-a2025-") as td:
            db_path = Path(td) / "signet.db"
            # Pre-create legacy idx_audit_log_ts to verify upgrade drops it too
            conn = sqlite3.connect(str(db_path))
            conn.execute(
                "CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, "
                "agent_id TEXT NOT NULL, event_type TEXT NOT NULL, tool_uri TEXT NOT NULL, "
                "decision TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', tier TEXT NOT NULL DEFAULT '', "
                "latency_ms INTEGER NOT NULL DEFAULT 0, args_preview TEXT NOT NULL DEFAULT '')"
            )
            conn.execute("CREATE INDEX idx_audit_log_ts ON audit_log(ts DESC)")
            conn.commit()
            conn.close()

            from agent_signet.crypto import SecretBox

            store = SignetStore(db_path, SecretBox(b"K" * 32))
            self.addCleanup(store.close)
            with store._lock:
                idxs = {
                    r[0]
                    for r in store._conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
                }
                self.assertNotIn("idx_audit_log_ts", idxs)
                for expected in (
                    "idx_mcp_feedback_ts",
                    "idx_touchid_keys_agent_active",
                    "idx_escalations_created_at",
                    "idx_purchase_mandates_created_at",
                ):
                    self.assertIn(expected, idxs)

                # Confirm SQLite query planner uses the new indexes
                plan_touchid = " ".join(
                    str(r[3])
                    for r in store._conn.execute(
                        "EXPLAIN QUERY PLAN SELECT * FROM touchid_keys WHERE agent_id = 'a1' AND active = 1"
                    ).fetchall()
                )
                self.assertIn("idx_touchid_keys_agent_active", plan_touchid)

                plan_fb = " ".join(
                    str(r[3])
                    for r in store._conn.execute(
                        "EXPLAIN QUERY PLAN SELECT * FROM mcp_feedback ORDER BY ts DESC LIMIT 10"
                    ).fetchall()
                )
                self.assertIn("idx_mcp_feedback_ts", plan_fb)

    # ------------------------------------------------------------------
    # A1-013 + A1-027 + A1-034: Dead code removed & POST to GET-only routes returns 404
    # ------------------------------------------------------------------

    def test_a1_013_027_034_dead_code_removed_and_post_get_routes_return_404(self) -> None:
        self.assertFalse(hasattr(guard_mod, "GUARD_SYSTEM_PROMPT"))
        self.assertFalse(hasattr(guard_mod, "_HOME_STR"))
        self.assertFalse(hasattr(guard_mod, "_inside_workspace"))

        with tempfile.TemporaryDirectory(prefix="signet-a1013-") as td:
            ctx = SignetContext(Path(td), judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(ctx.close)
            _, tok = ctx.store.create_agent(
                "dev", "Dev", [{"integration": "signet-feedback", "instance": "hub"}]
            )
            srv = create_server("127.0.0.1", 0, ctx)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)
            base = f"http://127.0.0.1:{srv.server_address[1]}"

            with mock.patch.dict(os.environ, {"SIGNET_QUIET": "1"}):
                for route in ("/v1/feedback/digest", "/v1/toc", "/v1/cron-mandates"):
                    st, _ = _http_json(f"{base}{route}", {}, method="POST", token=tok)
                    self.assertEqual(st, 404, f"POST {route} must return 404 (not NameError 500)")

    # ------------------------------------------------------------------
    # A3-003 + A3-008 + A3-009: Deploy script hardening
    # ------------------------------------------------------------------

    def test_a3_003_vps_isolate_visudo_tempdir_and_nnp_handling(self) -> None:
        script = ROOT / "deploy" / "vps-isolate.sh"
        subprocess.run(["bash", "-n", str(script)], check=True)
        src = script.read_text("utf-8")
        # Must use mktemp -d + trap and validate temp sudoers via visudo -cf BEFORE atomic mv
        self.assertIn("mktemp -d", src)
        self.assertIn("trap cleanup_tmp EXIT", src)
        visudo_idx = src.index('visudo -cf "$TMP_SUDOERS"')
        mv_idx = src.index('mv "$TMP_SUDOERS" /etc/sudoers.d/signet-agent-exec')
        self.assertLess(visudo_idx, mv_idx)

        # Missing option arg under set -u fails cleanly with code 2
        bad = subprocess.run(["bash", str(script), "--agents"], capture_output=True, text=True, check=False)
        self.assertEqual(bad.returncode, 2)
        self.assertNotIn("unbound variable", bad.stderr)

        with tempfile.TemporaryDirectory(prefix="signet-a3003-") as td:
            out_default = Path(td) / "default"
            out_sudo = Path(td) / "sudo"
            subprocess.run(
                ["bash", str(script), "--dry-run", "--out-dir", str(out_default), "--agents", "a1", "--units", "hermes-gateway.service"],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(
                [
                    "bash",
                    str(script),
                    "--dry-run",
                    "--allow-sudo-exec",
                    "--out-dir",
                    str(out_sudo),
                    "--agents",
                    "a1",
                    "--units",
                    "hermes-gateway.service",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            drop_def = (out_default / "systemd" / "hermes-gateway.service.signet-isolation.conf").read_text("utf-8")
            drop_sudo = (out_sudo / "systemd" / "hermes-gateway.service.signet-isolation.conf").read_text("utf-8")
            self.assertIn("NoNewPrivileges=yes", drop_def)
            self.assertIn("NoNewPrivileges=no", drop_sudo)
            wrapper = (out_default / "bin" / "signet-exec-as-agent").read_text("utf-8")
            self.assertIn("NoNewPrivs", wrapper)
            self.assertIn("SIGNET_EXEC_HELPER", wrapper)
            subprocess.run(["bash", "-n", str(out_default / "bin" / "signet-exec-as-agent")], check=True)
            visudo = shutil.which("visudo") or ("/usr/sbin/visudo" if Path("/usr/sbin/visudo").is_file() else "")
            if visudo:
                subprocess.run([visudo, "-cf", str(out_default / "sudoers.d" / "signet-agent-exec")], check=True, capture_output=True)

    def test_a3_008_vps_split_ops_wrapper_blocks_unit_spoofing_and_enforces_noexec(self) -> None:
        script = ROOT / "deploy" / "vps-split-ops.sh"
        subprocess.run(["bash", "-n", str(script)], check=True)
        with tempfile.TemporaryDirectory(prefix="signet-a3008-") as td:
            out_dir = Path(td)
            res = subprocess.run(
                ["bash", str(script)],
                env={**os.environ, "DRY_RUN": "1", "DRY_RUN_OUT_DIR": str(out_dir)},
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("signet-ops-logs", res.stdout)
            sudoers_file = out_dir / "signet-ops.sudoers"
            wrapper_file = out_dir / "signet-ops-logs"
            sudoers_txt = sudoers_file.read_text("utf-8")
            self.assertIn("NOEXEC:", sudoers_txt)
            self.assertIn("/usr/local/sbin/signet-ops-logs *", sudoers_txt)
            self.assertNotIn("/usr/bin/journalctl -u", sudoers_txt)
            visudo = shutil.which("visudo") or ("/usr/sbin/visudo" if Path("/usr/sbin/visudo").is_file() else "")
            if visudo:
                subprocess.run([visudo, "-cf", str(sudoers_file)], check=True, capture_output=True)

            # Behavioral test of the generated signet-ops-logs allowlist wrapper using a stub journalctl
            fake_jctl = out_dir / "fake-journalctl"
            fake_jctl.write_text("#!/usr/bin/env bash\nprintf 'ARGS:%s\\n' \"$*\"\n", encoding="utf-8")
            fake_jctl.chmod(0o755)
            w_env = {**os.environ, "SIGNET_JOURNALCTL_BIN": str(fake_jctl)}

            ok = subprocess.run(
                [str(wrapper_file), "caddy.service", "-n", "50", "--since", "1 hour ago"],
                env=w_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("--no-pager -u caddy.service -n 50 --since 1 hour ago", ok.stdout)

            # Forbidden unit, appended `-u`, and `--directory` MUST all fail closed
            for bad_args in (
                ["agent-signet.service"],
                ["caddy.service", "-u", "agent-signet.service"],
                ["caddy.service", "--unit=agent-signet.service"],
                ["caddy.service", "--directory=/var/log/journal"],
            ):
                bad = subprocess.run([str(wrapper_file), *bad_args], env=w_env, capture_output=True, text=True, check=False)
                self.assertNotEqual(bad.returncode, 0, f"Must reject {bad_args}: stdout={bad.stdout}")

    def test_a3_009_vps_deploy_missing_arg_tar_flags_and_healthz_auto_rollback(self) -> None:
        script = ROOT / "deploy" / "vps-deploy.sh"
        subprocess.run(["bash", "-n", str(script)], check=True)
        src = script.read_text("utf-8")
        self.assertIn("--no-same-owner --no-same-permissions", src)

        # 1. Missing option argument fails cleanly under set -u with exit code 2
        bad = subprocess.run(["bash", str(script), "--tarball"], capture_output=True, text=True, check=False)
        self.assertEqual(bad.returncode, 2)
        self.assertNotIn("unbound variable", bad.stderr)

        # 2. Failed /healthz MUST auto-restore $BACKUP_DIR, restart service, and NOT prune backups
        with tempfile.TemporaryDirectory(prefix="signet-a3009-") as td:
            root = Path(td)
            code_dir = root / "agent-signet"
            persist_dir = root / "agent-signet-mcp-node"
            old_bak = root / "agent-signet.bak.1000000000"
            (old_bak / "src").mkdir(parents=True)
            (code_dir / "src" / "agent_signet").mkdir(parents=True)
            (code_dir / "src" / "agent_signet" / "__init__.py").write_text("VERSION = 'v0-good'\n", encoding="utf-8")

            bin_dir = persist_dir / "node_modules" / ".bin"
            bin_dir.mkdir(parents=True)
            for b in ("mcp-server-supabase", "netlify-mcp", "porkbun-mcp"):
                p = bin_dir / b
                p.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
                p.chmod(0o755)

            # Build v1-bad release tarball
            rel_src = root / "rel-src"
            (rel_src / "src" / "agent_signet").mkdir(parents=True)
            (rel_src / "adapters").mkdir(parents=True)
            (rel_src / "deploy").mkdir(parents=True)
            (rel_src / "src" / "agent_signet" / "__init__.py").write_text("VERSION = 'v1-bad'\n", encoding="utf-8")
            (rel_src / "adapters" / "codemode_bridge.py").write_text("# bridge\n", encoding="utf-8")
            (rel_src / "deploy" / "vps-deploy.sh").write_text(src, encoding="utf-8")
            tar_path = root / "v1-bad.tar"
            with tarfile.open(tar_path, "w") as tf:
                for item in sorted(rel_src.rglob("*")):
                    tf.add(item, arcname=item.relative_to(rel_src))

            # Fake systemctl & failing curl in stub PATH
            stub_bin = root / "stub-bin"
            stub_bin.mkdir()
            sctl_log = root / "systemctl.log"
            fake_sctl = stub_bin / "systemctl"
            fake_sctl.write_text(
                f"#!/usr/bin/env bash\necho \"$*\" >> {sctl_log!s}\nexit 0\n",
                encoding="utf-8",
            )
            fake_sctl.chmod(0o755)
            fake_curl = stub_bin / "curl"
            fake_curl.write_text("#!/usr/bin/env bash\nexit 22\n", encoding="utf-8")
            fake_curl.chmod(0o755)

            proc = subprocess.run(
                [
                    "bash",
                    str(script),
                    "--tarball",
                    str(tar_path),
                    "--code-dir",
                    str(code_dir),
                    "--mcp-node-dir",
                    str(persist_dir),
                    "--restart-units",
                    "agent-signet.service",
                    "--no-chown",
                ],
                env={
                    **os.environ,
                    "PATH": f"{stub_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "HEALTHZ_TIMEOUT": "1",
                    "HEALTHZ_INTERVAL": "0",
                    "KEEP_BACKUPS": "1",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("rolling back", proc.stderr.lower())
            # Live tree MUST have rolled back to v0-good!
            self.assertIn("VERSION = 'v0-good'", (code_dir / "src" / "agent_signet" / "__init__.py").read_text("utf-8"))
            # Service MUST have been restarted twice: once for v1-bad, once after restoring v0-good
            sctl_lines = sctl_log.read_text("utf-8").splitlines()
            self.assertEqual(sctl_lines.count("restart agent-signet.service"), 2, sctl_lines)
            # Pre-existing backup MUST NOT have been pruned on failed deploy
            self.assertTrue(old_bak.is_dir())


if __name__ == "__main__":
    unittest.main()
