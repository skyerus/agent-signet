"""End-to-end tests for Agent Signet mobile/web OAuth2 PKCE onboarding endpoints."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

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


def test_mobile_oauth_onboarding_flow_encrypts_vault_and_grants_agent(tmp_path: Path) -> None:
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
    provider_thread = threading.Thread(target=fake_provider.serve_forever, daemon=True)
    provider_thread.start()

    ctx = SignetContext(data_dir=tmp_path)
    ctx.store.create_agent(agent_id="hermes", name="Hermes", grants=[])
    server = create_server("127.0.0.1", 0, ctx)
    hub_port = server.server_address[1]
    hub_thread = threading.Thread(target=server.serve_forever, daemon=True)
    hub_thread.start()
    base_url = f"http://127.0.0.1:{hub_port}"

    try:
        # 1. Provider catalog starts unconfigured for github
        st, body = _admin_req(base_url, ctx.admin_token, "/admin/api/oauth/providers")
        assert st == 200 and body["ok"] is True
        gh = next(p for p in body["providers"] if p["id"] == "github")
        assert gh["configured"] is False
        assert gh["connected_instances"] == []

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
        assert st == 200 and body["ok"] is True
        assert body["client"]["has_client_secret"] is True

        st, body = _admin_req(base_url, ctx.admin_token, "/admin/api/oauth/providers")
        gh = next(p for p in body["providers"] if p["id"] == "github")
        assert gh["configured"] is True
        assert gh["credential_source"] == "saved_client"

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
        assert st == 200 and start_res["ok"] is True
        assert start_res["integration_id"] == "github"
        assert start_res["instance_id"] == "personal"
        assert start_res["redirect_uri"] == "riptide://signet/oauth/callback"
        assert "code_challenge=" in start_res["authorize_url"]
        assert "client_id=Ov23liTestClientId" in start_res["authorize_url"]
        assert "super_secret" not in json.dumps(start_res)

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
        assert st == 200 and comp_res["ok"] is True
        assert comp_res["upstream_id"] == "github/personal"
        assert comp_res["granted_agents"] == ["hermes"]
        # Raw tokens MUST NEVER be returned to mobile client
        assert "gho_super_secret" not in json.dumps(comp_res)
        assert "ghr_super_secret" not in json.dumps(comp_res)

        # Verify provider received PKCE code_verifier & client_secret server-side
        assert len(captured_token_forms) == 1
        form = captured_token_forms[0]
        assert form["code"] == ["auth_code_12345"]
        assert form["client_id"] == ["Ov23liTestClientId"]
        assert form["client_secret"] == ["super_secret_client_secret"]
        assert form["redirect_uri"] == ["riptide://signet/oauth/callback"]
        assert form["code_verifier"][0]

        # Verify encrypted Vault secrets, registered upstream, and RBAC grant
        acct_row = ctx.store.get_account("github-personal", include_secrets=True)
        assert acct_row is not None
        vault_sec = acct_row["secrets"]
        assert vault_sec["access_token"] == "gho_super_secret_token_never_returned"
        assert vault_sec["refresh_token"] == "ghr_super_secret_refresh"

        st, prov_after = _admin_req(base_url, ctx.admin_token, "/admin/api/oauth/providers")
        gh_after = next(p for p in prov_after["providers"] if p["id"] == "github")
        assert len(gh_after["connected_instances"]) == 1
        assert gh_after["connected_instances"][0]["upstream_id"] == "github/personal"

        hermes = ctx.store.get_agent("hermes")
        assert {"integration": "github", "instance": "personal"} in (hermes["grants"] or [])

        # 5. Replaying state fails closed (single-use)
        st, replay = _admin_req(
            base_url,
            ctx.admin_token,
            "/admin/api/oauth/complete",
            {"state": start_res["state"], "code": "auth_code_12345"},
        )
        assert st == 404 and replay["ok"] is False
    finally:
        server.shutdown()
        server.server_close()
        fake_provider.shutdown()
        fake_provider.server_close()
