"""End-to-end tests for Agent Signet mobile/web OAuth2 PKCE onboarding endpoints."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from agent_signet.server import SignetContext, create_server


def _admin_req(base_url: str, token: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST" if payload is not None else "GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class TestOAuthOnboarding(unittest.TestCase):
    def test_mobile_oauth_onboarding_flow_encrypts_vault_and_grants_agent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            self._run_mobile_oauth_onboarding_flow(Path(tmp_dir))

    def _run_mobile_oauth_onboarding_flow(self, tmp_path: Path) -> None:
        captured_token_forms: list[dict[str, list[str]]] = []

        class FakeOAuthProviderHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length).decode("utf-8")
                captured_token_forms.append(urllib.parse.parse_qs(raw))
                body = json.dumps(
                    {
                        "access_token": "gho_super_secret_token_never_returned",
                        "refresh_token": "ghr_super_secret_refresh",
                        "expires_in": 3600,
                        "scope": "repo read:user",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        fake_provider = HTTPServer(("127.0.0.1", 0), FakeOAuthProviderHandler)
        provider_port = fake_provider.server_address[1]
        provider_thread = threading.Thread(target=fake_provider.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        provider_thread.start()

        ctx = SignetContext(data_dir=tmp_path)
        ctx.store.create_agent(agent_id="hermes", name="Hermes", grants=[])
        server = create_server("127.0.0.1", 0, ctx)
        hub_port = server.server_address[1]
        hub_thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        hub_thread.start()
        base_url = f"http://127.0.0.1:{hub_port}"

        try:
            # 1. Provider catalog starts unconfigured for github
            st, body = _admin_req(base_url, ctx.admin_token, "/admin/api/oauth/providers")
            self.assertEqual(st, 200)
            self.assertTrue(body["ok"])
            gh = next(p for p in body["providers"] if p["id"] == "github")
            self.assertFalse(gh["configured"])
            self.assertEqual(gh["connected_instances"], [])

            # 2. Save reusable OAuth client credentials (encrypted at rest)
            st, body = _admin_req(
                base_url,
                ctx.admin_token,
                "/admin/api/oauth/clients",
                {
                    "integration_id": "github",
                    "client_id": "Ov23liTestClientId",
                    "client_secret": "super_secret_client_secret",
                },
            )
            self.assertEqual(st, 200)
            self.assertTrue(body["ok"])
            self.assertTrue(body["client"]["has_client_secret"])

            st, body = _admin_req(base_url, ctx.admin_token, "/admin/api/oauth/providers")
            gh = next(p for p in body["providers"] if p["id"] == "github")
            self.assertTrue(gh["configured"])
            self.assertEqual(gh["credential_source"], "saved_client")

            # 3. Start mobile OAuth PKCE flow using custom URL scheme redirect_uri
            st, start_res = _admin_req(
                base_url,
                ctx.admin_token,
                "/admin/api/oauth/start",
                {
                    "integration_id": "github",
                    "instance_id": "personal",
                    "redirect_uri": "riptide://signet/oauth/callback",
                    "token_url": f"http://127.0.0.1:{provider_port}/login/oauth/access_token",
                    "grant_agent_id": "hermes",
                },
            )
            self.assertEqual(st, 200)
            self.assertTrue(start_res["ok"])
            self.assertEqual(start_res["integration_id"], "github")
            self.assertEqual(start_res["instance_id"], "personal")
            self.assertEqual(start_res["redirect_uri"], "riptide://signet/oauth/callback")
            self.assertIn("code_challenge=", start_res["authorize_url"])
            self.assertIn("client_id=Ov23liTestClientId", start_res["authorize_url"])
            self.assertNotIn("super_secret", json.dumps(start_res))

            # 4. Complete flow server-side with authorization code
            st, comp_res = _admin_req(
                base_url,
                ctx.admin_token,
                "/admin/api/oauth/complete",
                {
                    "state": start_res["state"],
                    "code": "auth_code_12345",
                },
            )
            self.assertEqual(st, 200)
            self.assertTrue(comp_res["ok"])
            self.assertEqual(comp_res["upstream_id"], "github/personal")
            self.assertEqual(comp_res["granted_agents"], ["hermes"])
            # Raw tokens MUST NEVER be returned to mobile client
            self.assertNotIn("gho_super_secret", json.dumps(comp_res))
            self.assertNotIn("ghr_super_secret", json.dumps(comp_res))

            # Verify provider received PKCE code_verifier & client_secret server-side
            self.assertEqual(len(captured_token_forms), 1)
            form = captured_token_forms[0]
            self.assertEqual(form["code"], ["auth_code_12345"])
            self.assertEqual(form["client_id"], ["Ov23liTestClientId"])
            self.assertEqual(form["client_secret"], ["super_secret_client_secret"])
            self.assertEqual(form["redirect_uri"], ["riptide://signet/oauth/callback"])
            self.assertTrue(form["code_verifier"][0])

            # Verify encrypted Vault secrets, registered upstream, and RBAC grant
            acct_row = ctx.store.get_account("github-personal", include_secrets=True)
            self.assertIsNotNone(acct_row)
            vault_sec = acct_row["secrets"]
            self.assertEqual(vault_sec["access_token"], "gho_super_secret_token_never_returned")
            self.assertEqual(vault_sec["refresh_token"], "ghr_super_secret_refresh")

            st, prov_after = _admin_req(base_url, ctx.admin_token, "/admin/api/oauth/providers")
            gh_after = next(p for p in prov_after["providers"] if p["id"] == "github")
            self.assertEqual(len(gh_after["connected_instances"]), 1)
            self.assertEqual(gh_after["connected_instances"][0]["upstream_id"], "github/personal")

            hermes = ctx.store.get_agent("hermes")
            self.assertIn({"integration": "github", "instance": "personal"}, hermes["grants"] or [])

            # 5. Replaying state fails closed (single-use)
            st, replay = _admin_req(
                base_url,
                ctx.admin_token,
                "/admin/api/oauth/complete",
                {"state": start_res["state"], "code": "auth_code_12345"},
            )
            self.assertEqual(st, 404)
            self.assertFalse(replay["ok"])
        finally:
            server.shutdown()
            server.server_close()
            fake_provider.shutdown()
            fake_provider.server_close()

    def test_mobile_overview_direct_connect_and_disconnect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ctx = SignetContext(data_dir=Path(tmp_dir))
            ctx.store.create_agent(agent_id="hermes", name="Hermes", grants=[])
            server = create_server("127.0.0.1", 0, ctx)
            hub_port = server.server_address[1]
            hub_thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            hub_thread.start()
            base_url = f"http://127.0.0.1:{hub_port}"

            try:
                # 1. Overview returns catalog, agents, judge, and health
                st, ov = _admin_req(base_url, ctx.admin_token, "/admin/api/mobile/overview")
                self.assertEqual(st, 200)
                self.assertTrue(ov["ok"])
                catalog_ids = {item["id"] for item in ov["catalog"]}
                self.assertIn("github", catalog_ids)
                self.assertIn("elevenlabs", catalog_ids)
                self.assertEqual(len(ov["agents"]), 1)
                self.assertIn("judge", ov)

                # 2. Direct API-key connection (ElevenLabs) encrypts into Vault and grants Hermes
                st, conn = _admin_req(
                    base_url,
                    ctx.admin_token,
                    "/admin/api/connections",
                    {
                        "integration_id": "elevenlabs",
                        "instance_id": "studio",
                        "token": "sk_eleven_super_secret_123",
                        "grant_agent_id": "*",
                    },
                )
                self.assertEqual(st, 200)
                self.assertTrue(conn["ok"])
                self.assertEqual(conn["upstream_id"], "elevenlabs/studio")
                self.assertNotIn("sk_eleven_super_secret", json.dumps(conn))

                acct = ctx.store.get_account("elevenlabs-studio", include_secrets=True)
                self.assertIsNotNone(acct)
                self.assertEqual(acct["secrets"]["api_key"], "sk_eleven_super_secret_123")
                self.assertEqual(acct["secrets"]["ELEVENLABS_API_KEY"], "sk_eleven_super_secret_123")

                hermes = ctx.store.get_agent("hermes")
                self.assertIn({"integration": "elevenlabs", "instance": "studio"}, hermes["grants"] or [])

                # 3. Custom remote HTTP MCP server with Bearer token
                st, custom = _admin_req(
                    base_url,
                    ctx.admin_token,
                    "/admin/api/connections",
                    {
                        "integration_id": "stripe-mcp",
                        "instance_id": "prod",
                        "label": "Stripe Production",
                        "auth_type": "bearer",
                        "token": "rk_live_secret_999",
                        "url": "https://mcp.stripe.com/v1",
                        "grant_agent_id": "hermes",
                    },
                )
                self.assertEqual(st, 200)
                self.assertTrue(custom["ok"])
                self.assertEqual(custom["upstream_id"], "stripe-mcp/prod")
                self.assertNotIn("rk_live_secret", json.dumps(custom))

                # 4. Overview reflects both new upstreams + granted OAuth scopes without leaking secrets
                ctx.store.upsert_account(
                    account_id="google-workspace-personal",
                    provider="google-workspace",
                    label="Skye Workspace",
                    auth_type="oauth2",
                    secrets_dict={
                        "access_token": "ya29.super-secret",
                        "scope": (
                            "https://www.googleapis.com/auth/drive "
                            "https://www.googleapis.com/auth/calendar "
                            "https://www.googleapis.com/auth/documents"
                        ),
                    },
                )
                ctx.store.upsert_upstream(
                    integration_id="google-workspace",
                    instance_id="personal",
                    transport="stdio",
                    config={"command": "python3", "args": ["-m", "agent_signet.servers.google_workspace_mcp"]},
                    account_id="google-workspace-personal",
                    description="Skye Workspace",
                )
                st, ov2 = _admin_req(base_url, ctx.admin_token, "/admin/api/mobile/overview")
                self.assertEqual(st, 200)
                self.assertNotIn("ya29.super-secret", json.dumps(ov2))
                up_by_id = {u["upstream_id"]: u for u in ov2["upstreams"]}
                self.assertIn("elevenlabs/studio", up_by_id)
                self.assertIn("stripe-mcp/prod", up_by_id)
                self.assertEqual(
                    up_by_id["google-workspace/personal"]["scopes"],
                    [
                        "https://www.googleapis.com/auth/drive",
                        "https://www.googleapis.com/auth/calendar",
                        "https://www.googleapis.com/auth/documents",
                    ],
                )

                # 5. Disconnect removes upstream and orphaned Vault account cleanly
                st, disc = _admin_req(
                    base_url,
                    ctx.admin_token,
                    "/admin/api/connections/disconnect",
                    {"upstream_id": "stripe-mcp/prod"},
                )
                self.assertEqual(st, 200)
                self.assertTrue(disc["ok"])
                self.assertTrue(disc["deleted_upstream"])
                self.assertTrue(disc["deleted_account"])
                self.assertIsNone(ctx.store.get_account("stripe-mcp-prod"))
            finally:
                server.shutdown()
                server.server_close()

    def test_google_colab_manifest_preset_and_timeout_hydration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ctx = SignetContext(data_dir=Path(tmp_dir))
            ctx.store.upsert_account(
                account_id="google-workspace-sable-house",
                provider="google-workspace",
                label="Sable Workspace",
                auth_type="oauth2",
                secrets_dict={
                    "access_token": "ya29.ws-token",
                    "client_id": "12345.apps.googleusercontent.com",
                    "client_secret": "GOCSPX-secret",
                },
            )
            server = create_server("127.0.0.1", 0, ctx)
            hub_port = server.server_address[1]
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            base_url = f"http://127.0.0.1:{hub_port}"
            try:
                manifest = ctx.registry.get("google-colab")
                self.assertIsNotNone(manifest)
                self.assertEqual(manifest["default_transport"]["url"], "https://colaboratory.googleapis.com/mcp")
                self.assertEqual(manifest["default_transport"]["timeout"], 180)
                self.assertIn("https://www.googleapis.com/auth/colaboratory", manifest["auth"]["default_scopes"])

                st, body = _admin_req(base_url, ctx.admin_token, "/admin/api/oauth/providers")
                self.assertEqual(st, 200)
                colab = next(p for p in body["providers"] if p["id"] == "google-colab")
                self.assertTrue(colab["configured"])
                self.assertEqual(colab["credential_source"], "vault_account")

                st, up_res = _admin_req(
                    base_url,
                    ctx.admin_token,
                    "/admin/api/upstreams",
                    {
                        "integration_id": "google-colab",
                        "instance_id": "sable-house",
                        "account_id": "google-workspace-sable-house",
                    },
                )
                self.assertEqual(st, 200)
                up = up_res["upstream"]
                self.assertEqual(up["transport"], "http")
                self.assertEqual(up["config"]["url"], "https://colaboratory.googleapis.com/mcp")
                self.assertEqual(up["config"]["timeout"], 180)
            finally:
                server.shutdown()
                server.server_close()

    def test_oauth_client_choices_instance_match_and_explicit_selection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ctx = SignetContext(data_dir=Path(tmp_dir))
            ctx.store.upsert_account(
                account_id="google-workspace-personal",
                provider="google-workspace",
                label="Skye Personal Workspace",
                auth_type="oauth2",
                secrets_dict={
                    "access_token": "ya29.personal",
                    "client_id": "111111111111-personal.apps.googleusercontent.com",
                    "client_secret": "GOCSPX-personal-secret",
                },
            )
            ctx.store.upsert_account(
                account_id="google-workspace-sable-house",
                provider="google-workspace",
                label="Sable House Workspace",
                auth_type="oauth2",
                secrets_dict={
                    "access_token": "ya29.sable",
                    "client_id": "222222222222-sablehouse.apps.googleusercontent.com",
                    "client_secret": "GOCSPX-sable-secret",
                },
            )
            server = create_server("127.0.0.1", 0, ctx)
            hub_port = server.server_address[1]
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            base_url = f"http://127.0.0.1:{hub_port}"
            try:
                st, provs = _admin_req(base_url, ctx.admin_token, "/admin/api/oauth/providers")
                self.assertEqual(st, 200)
                self.assertNotIn("GOCSPX-personal-secret", json.dumps(provs))
                self.assertNotIn("GOCSPX-sable-secret", json.dumps(provs))
                colab = next(p for p in provs["providers"] if p["id"] == "google-colab")
                choice_ids = [c["id"] for c in colab["available_clients"]]
                self.assertEqual(
                    choice_ids,
                    ["vault:google-workspace-personal", "vault:google-workspace-sable-house"],
                )

                st, ov = _admin_req(base_url, ctx.admin_token, "/admin/api/mobile/overview")
                self.assertEqual(st, 200)
                self.assertNotIn("GOCSPX-sable-secret", json.dumps(ov))
                cat_colab = next(c for c in ov["catalog"] if c["id"] == "google-colab")
                self.assertEqual(len(cat_colab["available_clients"]), 2)

                # Auto-match instance_id="sable-house" -> selects sable-house OAuth client
                st, start_auto = _admin_req(
                    base_url,
                    ctx.admin_token,
                    "/admin/api/oauth/start",
                    {
                        "integration_id": "google-colab",
                        "instance_id": "sable-house",
                        "redirect_uri": "https://connect.sablehouse.studio/signet/oauth/callback",
                    },
                )
                self.assertEqual(st, 200)
                self.assertIn("222222222222-sablehouse.apps.googleusercontent.com", start_auto["authorize_url"])

                # Explicit oauth_client_key overrides default even for a custom instance slug
                st, start_explicit = _admin_req(
                    base_url,
                    ctx.admin_token,
                    "/admin/api/oauth/start",
                    {
                        "integration_id": "google-colab",
                        "instance_id": "gpu-lab",
                        "oauth_client_key": "vault:google-workspace-sable-house",
                        "redirect_uri": "https://connect.sablehouse.studio/signet/oauth/callback",
                    },
                )
                self.assertEqual(st, 200)
                self.assertIn("222222222222-sablehouse.apps.googleusercontent.com", start_explicit["authorize_url"])

                # Unknown oauth_client_key fails closed with 400
                st, start_bad = _admin_req(
                    base_url,
                    ctx.admin_token,
                    "/admin/api/oauth/start",
                    {
                        "integration_id": "google-colab",
                        "instance_id": "gpu-lab",
                        "oauth_client_key": "vault:nonexistent",
                        "redirect_uri": "https://connect.sablehouse.studio/signet/oauth/callback",
                    },
                )
                self.assertEqual(st, 400)
                self.assertFalse(start_bad["ok"])
            finally:
                server.shutdown()
                server.server_close()

    def test_google_provider_accounts_appear_in_choices_and_reconnect_preserves_upstream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            captured_token_forms: list[dict[str, list[str]]] = []

            class FakeGoogleTokenHandler(BaseHTTPRequestHandler):
                def do_POST(self) -> None:  # noqa: N802
                    length = int(self.headers.get("Content-Length") or "0")
                    raw = self.rfile.read(length).decode("utf-8")
                    captured_token_forms.append(urllib.parse.parse_qs(raw))
                    # Simulate Google omitting refresh_token on re-consent
                    body = json.dumps(
                        {
                            "access_token": "ya29.fresh_joinrack_token",
                            "expires_in": 3600,
                            "scope": (
                                "https://www.googleapis.com/auth/gmail.modify "
                                "https://www.googleapis.com/auth/gmail.send "
                                "https://www.googleapis.com/auth/gmail.settings.basic"
                            ),
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, format: str, *args: object) -> None:
                    return

            fake_google = HTTPServer(("127.0.0.1", 0), FakeGoogleTokenHandler)
            google_port = fake_google.server_address[1]
            threading.Thread(target=fake_google.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

            ctx = SignetContext(data_dir=Path(tmp_dir))
            # Seed a legacy provider="google" Gmail account + stdio upstream (mirrors live gmail-joinrack setup)
            ctx.store.upsert_account(
                account_id="gmail-joinrack",
                provider="google",
                label="Rack Gmail (joinrack)",
                auth_type="oauth2",
                secrets_dict={
                    "access_token": "ya29.old_token",
                    "refresh_token": "1//kept_refresh_token",
                    "client_id": "851512610473-joinrack.apps.googleusercontent.com",
                    "client_secret": "GOCSPX-joinrack-secret",
                    "scopes": "https://www.googleapis.com/auth/gmail.readonly",
                },
            )
            ctx.store.upsert_upstream(
                integration_id="google-gmail",
                instance_id="joinrack",
                transport="stdio",
                config={
                    "command": "/usr/bin/python3",
                    "args": ["-m", "agent_signet.servers.gmail_mcp"],
                    "env": {"PYTHONPATH": "/opt/agent-signet/src"},
                },
                account_id="gmail-joinrack",
                description="Gmail (joinrack@gmail.com)",
            )
            # Also seed a different saved google client to ensure joinrack still surfaces & matches itself
            ctx.store.set_setting(
                "oauth_clients",
                {
                    "google": {
                        "integration_id": "google",
                        "client_id": "131244746050-saved.apps.googleusercontent.com",
                        "has_client_secret": False,
                    }
                },
            )

            server = create_server("127.0.0.1", 0, ctx)
            hub_port = server.server_address[1]
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            base_url = f"http://127.0.0.1:{hub_port}"

            try:
                st, ov = _admin_req(base_url, ctx.admin_token, "/admin/api/mobile/overview")
                self.assertEqual(st, 200)
                self.assertNotIn("GOCSPX-joinrack-secret", json.dumps(ov))
                gmail = next(c for c in ov["catalog"] if c["id"] == "google-gmail")
                client_by_id = {c["id"]: c for c in gmail["available_clients"]}
                self.assertIn("vault:gmail-joinrack", client_by_id)
                self.assertEqual(client_by_id["vault:gmail-joinrack"]["instance_hint"], "joinrack")
                self.assertEqual(client_by_id["vault:gmail-joinrack"]["label"], "Rack Gmail (joinrack)")
                self.assertEqual(
                    gmail["connected_instances"][0]["oauth_client_key"],
                    "vault:gmail-joinrack",
                )

                # Starting OAuth for instance_id="joinrack" without explicit account_id or oauth_client_key
                # reuses gmail-joinrack and its exact OAuth client credentials.
                st, started = _admin_req(
                    base_url,
                    ctx.admin_token,
                    "/admin/api/oauth/start",
                    {
                        "integration_id": "google-gmail",
                        "instance_id": "joinrack",
                        "redirect_uri": "https://riptide.sablehouse.studio/signet/oauth/callback",
                        "token_url": f"http://127.0.0.1:{google_port}/token",
                    },
                )
                self.assertEqual(st, 200)
                self.assertEqual(started["account_id"], "gmail-joinrack")
                self.assertIn("851512610473-joinrack.apps.googleusercontent.com", started["authorize_url"])

                st, done = _admin_req(
                    base_url,
                    ctx.admin_token,
                    "/admin/api/oauth/complete",
                    {"state": started["state"], "code": "google_code_xyz"},
                )
                self.assertEqual(st, 200)
                self.assertEqual(done["account_id"], "gmail-joinrack")
                self.assertEqual(done["upstream_id"], "google-gmail/joinrack")
                self.assertEqual(
                    captured_token_forms[0]["client_id"],
                    ["851512610473-joinrack.apps.googleusercontent.com"],
                )
                self.assertEqual(captured_token_forms[0]["client_secret"], ["GOCSPX-joinrack-secret"])

                # No orphan google-gmail-joinrack account was created
                self.assertIsNone(ctx.store.get_account("google-gmail-joinrack"))

                # Existing account updated in-place, preserving refresh_token fallback and clearing stale plural scopes
                acct = ctx.store.get_account("gmail-joinrack", include_secrets=True)
                self.assertIsNotNone(acct)
                self.assertEqual(acct["label"], "Rack Gmail (joinrack)")
                self.assertEqual(acct["secrets"]["access_token"], "ya29.fresh_joinrack_token")
                self.assertEqual(acct["secrets"]["refresh_token"], "1//kept_refresh_token")
                self.assertNotIn("scopes", acct["secrets"])
                self.assertIn("gmail.send", acct["secrets"]["scope"])

                # Existing stdio upstream transport, config, and description preserved intact
                up = ctx.store.get_upstream("google-gmail/joinrack")
                self.assertIsNotNone(up)
                self.assertEqual(up["transport"], "stdio")
                self.assertEqual(up["config"]["command"], "/usr/bin/python3")
                self.assertEqual(up["config"]["args"], ["-m", "agent_signet.servers.gmail_mcp"])
                self.assertEqual(up["config"]["env"], {"PYTHONPATH": "/opt/agent-signet/src"})
                self.assertEqual(up["description"], "Gmail (joinrack@gmail.com)")
            finally:
                server.shutdown()
                server.server_close()
                fake_google.shutdown()
                fake_google.server_close()

    def test_x1_013_mobile_overview_includes_judge_reason_ts_and_correct_revoked_polarity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ctx = SignetContext(data_dir=Path(tmp_dir))
            ctx.store.create_agent(agent_id="active-agent", name="Active Agent", grants=[])
            ctx.store.create_agent(agent_id="revoked-agent", name="Revoked Agent", grants=[])
            self.assertTrue(ctx.store.revoke_agent("revoked-agent"))

            esc = ctx.store.create_escalation(
                agent_id="active-agent",
                tool_uri="mcp:google-gmail/personal:send_email",
                tool_args={"to": "alex@example.com", "subject": "Launch"},
                user_summary="Send launch announcement",
                judge_reason="Recipient alex@example.com requires explicit owner confirmation.",
            )
            ctx.store.record_audit(
                agent_id="active-agent",
                event_type="evaluate",
                tool_uri="mcp:google-gmail/personal:send_email",
                decision="deny",
                reason="Missing explicit recipient confirmation.",
                tier="alignment_judge:heuristic",
                latency_ms=12,
                tool_args={"to": "alex@example.com"},
            )

            server = create_server("127.0.0.1", 0, ctx)
            hub_port = server.server_address[1]
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            base_url = f"http://127.0.0.1:{hub_port}"
            try:
                st, ov = _admin_req(base_url, ctx.admin_token, "/admin/api/mobile/overview")
                self.assertEqual(st, 200)
                self.assertTrue(ov["ok"])

                # 1. Agent active/revoked status polarity matches truth
                agents_by_id = {a["id"]: a for a in ov["agents"]}
                self.assertTrue(agents_by_id["active-agent"]["active"])
                self.assertFalse(agents_by_id["active-agent"]["revoked"])
                self.assertFalse(agents_by_id["revoked-agent"]["active"])
                self.assertTrue(agents_by_id["revoked-agent"]["revoked"])

                # 2. Escalation includes judge_reason, reason alias, ts/created_at, user_summary, tool_args
                self.assertEqual(len(ov["escalations"]), 1)
                got_esc = ov["escalations"][0]
                self.assertEqual(got_esc["id"], esc["id"])
                self.assertEqual(got_esc["judge_reason"], "Recipient alex@example.com requires explicit owner confirmation.")
                self.assertEqual(got_esc["reason"], got_esc["judge_reason"])
                self.assertEqual(got_esc["user_summary"], "Send launch announcement")
                self.assertEqual(got_esc["tool_args"], {"to": "alex@example.com", "subject": "Launch"})
                self.assertGreater(got_esc["ts"], 0.0)
                self.assertEqual(got_esc["created_at"], got_esc["ts"])

                # 3. Audit entries include non-zero ts/created_at/timestamp and judge_reason/reason
                self.assertGreaterEqual(len(ov["audit"]), 1)
                got_audit = ov["audit"][0]
                self.assertGreater(got_audit["ts"], 0.0)
                self.assertEqual(got_audit["created_at"], got_audit["ts"])
                self.assertEqual(got_audit["timestamp"], got_audit["ts"])
                self.assertEqual(got_audit["reason"], "Missing explicit recipient confirmation.")
                self.assertEqual(got_audit["judge_reason"], "Missing explicit recipient confirmation.")
            finally:
                server.shutdown()
                server.server_close()
                ctx.close()


if __name__ == "__main__":
    unittest.main()
