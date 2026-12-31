"""CLI for running and managing Agent Signet (daemon, live judge switching, integration ontology, hooks)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

from .alignment import JudgeConfig, detect_available_providers
from .guard import LocalGuardEngine, create_guard_server
from .server import SignetContext, create_server, load_or_create_admin_token
from .token_store import (
    DEFAULT_ACCOUNT,
    DEFAULT_SERVICE,
    delete_token,
    detect_backend,
    load_token,
    parse_keychain_uri,
    resolve_agent_token,
    store_token,
)


DEFAULT_DATA_DIR = Path(os.environ.get("SIGNET_DATA_DIR", str(Path.home() / ".agent-signet")))


def _raise_nofile_limit(target: int = 4096) -> None:
    """Best-effort raise of soft RLIMIT_NOFILE (macOS launchd defaults to 256 FDs)."""
    try:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        desired = target if hard == resource.RLIM_INFINITY else min(target, hard)
        if soft < desired:
            resource.setrlimit(resource.RLIMIT_NOFILE, (desired, hard))
    except Exception:
        pass


def _cmd_serve(args: argparse.Namespace) -> int:
    _raise_nofile_limit()
    data_dir = Path(args.data_dir).expanduser()
    explicit_judge = None
    if args.judge_provider:
        explicit_judge = JudgeConfig.from_parts(provider=args.judge_provider, model=args.judge_model or "")
    ctx = SignetContext(data_dir=data_dir, judge_config=explicit_judge)
    if args.seed_demo and not ctx.store.get_upstream("demo-mail/default"):
        ctx.store.upsert_upstream(
            integration_id="demo-mail",
            instance_id="default",
            transport="builtin_demo",
            config={},
            description="Built-in safe fixture mail + calendar MCP integration for E2E verification.",
        )
    server = create_server(args.host, args.port, ctx)
    print(f"Agent Signet listening on http://{args.host}:{args.port}", flush=True)
    print(f"Data directory: {data_dir}", flush=True)
    print(f"Alignment judge: {ctx.judge.config.provider} ({ctx.judge.config.model or 'default'})", flush=True)
    print(f"Integrations loaded: {len(ctx.registry.list_all())} (user dir: {ctx.registry.user_dir})", flush=True)
    print(f"Admin token file: {data_dir / 'admin.token'}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        ctx.close()
    return 0


def _admin_http(hub_url: str, data_dir: Path, path: str, payload: dict | None = None) -> dict:
    token = os.environ.get("SIGNET_ADMIN_TOKEN", "").strip()
    if not token:
        token = (data_dir / "admin.token").read_text("utf-8").strip()
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        hub_url.rstrip("/") + path,
        data=data,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST" if payload is not None else "GET",
    )
    with urllib.request.urlopen(req, timeout=35) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _cmd_judge(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser()
    if args.judge_cmd == "show":
        try:
            res = _admin_http(args.hub_url, data_dir, "/admin/api/judge")
            print(json.dumps(res, indent=2))
        except Exception:
            ctx = SignetContext(data_dir)
            try:
                print(json.dumps({"judge": ctx.judge.config.to_public_dict(), "available_providers": detect_available_providers()}, indent=2))
            finally:
                ctx.close()
        return 0

    if args.judge_cmd == "set":
        payload = {"provider": args.provider, "model": args.model or ""}
        try:
            res = _admin_http(args.hub_url, data_dir, "/admin/api/judge", payload)
            print(json.dumps({"hot_swapped": True, **res}, indent=2))
        except Exception:
            ctx = SignetContext(data_dir)
            try:
                cfg = ctx.set_judge_config(provider=args.provider, model=args.model or "")
                print(json.dumps({"hot_swapped": False, "saved_to_db": True, "judge": cfg.to_public_dict()}, indent=2))
            finally:
                ctx.close()
        return 0

    if args.judge_cmd == "test":
        res = _admin_http(args.hub_url, data_dir, "/admin/api/judge/test", {})
        print(json.dumps(res, indent=2))
        return 0
    return 1


def _cmd_integrations(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser()
    ctx = SignetContext(data_dir)
    try:
        if args.int_cmd == "list":
            print(json.dumps({"integrations": ctx.registry.list_all(), "user_dir": str(ctx.registry.user_dir)}, indent=2))
            return 0
        if args.int_cmd == "add":
            manifest = json.loads(Path(args.file).read_text("utf-8"))
            saved = ctx.registry.save_user_manifest(manifest)
            print(json.dumps({"saved": saved}, indent=2))
            return 0
    finally:
        ctx.close()
    return 1


def _cmd_peers(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser()
    hub_url = args.hub_url.rstrip("/")

    if args.peers_cmd == "list":
        try:
            res = _admin_http(hub_url, data_dir, "/admin/api/peers")
            print(json.dumps(res, indent=2))
        except Exception:
            ctx = SignetContext(data_dir)
            try:
                print(json.dumps({"peers": ctx.store.list_peers()}, indent=2))
            finally:
                ctx.close()
        return 0

    if args.peers_cmd == "register":
        auth_token = ""
        if args.auth_token_file:
            auth_token = Path(args.auth_token_file).expanduser().read_text("utf-8").strip()
        elif args.auth_token:
            auth_token = args.auth_token.strip()
        traits = [t.strip() for t in (args.traits or "").split(",") if t.strip()]
        cfg = json.loads(args.config_json) if args.config_json else {}
        if getattr(args, "timeout", None) is not None:
            cfg["timeout"] = float(args.timeout)
        meta = json.loads(args.metadata_json) if args.metadata_json else {}
        payload: dict = {
            "id": args.id,
            "name": args.name or args.id,
            "description": args.description or "",
            "traits": traits,
            "host_os": args.host_os or "",
            "harness": args.harness or "",
            "transport": args.transport,
            "endpoint_url": args.endpoint or "",
            "health_url": args.health_url or "",
            "account_id": args.account_id,
            "config": cfg,
            "metadata": meta,
            "owner_agent_id": args.owner_agent or "",
            "ttl_seconds": args.ttl,
            "enabled": not args.disabled,
            "mark_seen": bool(args.mark_seen),
        }
        if auth_token:
            payload["auth_token"] = auth_token
        try:
            res = _admin_http(hub_url, data_dir, "/admin/api/peers", payload)
            print(json.dumps(res, indent=2))
        except Exception:
            ctx = SignetContext(data_dir)
            try:
                acct_id = payload.get("account_id")
                if auth_token:
                    acct_id = acct_id or f"peer-{args.id.strip().lower()}"
                    ctx.store.upsert_account(
                        account_id=acct_id,
                        provider="peer",
                        label=payload["name"],
                        auth_type="bearer",
                        secrets_dict={"token": auth_token, "access_token": auth_token},
                        metadata={"peer_id": args.id.strip().lower()},
                    )
                peer = ctx.store.upsert_peer(
                    peer_id=payload["id"],
                    name=payload["name"],
                    description=payload["description"],
                    traits=payload["traits"],
                    host_os=payload["host_os"],
                    harness=payload["harness"],
                    transport=payload["transport"],
                    endpoint_url=payload["endpoint_url"],
                    health_url=payload["health_url"],
                    account_id=acct_id,
                    config=payload["config"],
                    metadata=payload["metadata"],
                    owner_agent_id=payload["owner_agent_id"],
                    ttl_seconds=payload["ttl_seconds"],
                    enabled=payload["enabled"],
                    mark_seen=payload["mark_seen"],
                )
                print(json.dumps({"peer": peer}, indent=2))
            finally:
                ctx.close()
        return 0

    if args.peers_cmd == "heartbeat":
        payload: dict = {}
        if args.id:
            payload["peer_id"] = args.id
        if args.traits is not None:
            payload["traits"] = [t.strip() for t in args.traits.split(",") if t.strip()]
        if args.metadata_json:
            payload["metadata"] = json.loads(args.metadata_json)
        if args.description is not None:
            payload["description"] = args.description

        agent_tok = ""
        if args.keychain:
            agent_tok = load_token(args.keychain) or ""
        elif args.token_file:
            agent_tok = Path(args.token_file).expanduser().read_text("utf-8").strip()
        elif os.environ.get("SIGNET_TOKEN"):
            agent_tok = os.environ["SIGNET_TOKEN"].strip()

        def _beat_once() -> dict:
            if agent_tok:
                req = urllib.request.Request(
                    hub_url + "/v1/network/heartbeat",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {agent_tok}"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            if not args.id:
                raise ValueError("--id is required for admin heartbeat.")
            return _admin_http(hub_url, data_dir, f"/admin/api/peers/{urllib.parse.quote(args.id, safe='')}/heartbeat", payload)

        interval = float(args.interval or 0)
        if interval <= 0:
            print(json.dumps(_beat_once(), indent=2))
            return 0
        try:
            while True:
                try:
                    res = _beat_once()
                    peer_obj = res.get("peer") or {}
                    print(f"[heartbeat] {peer_obj.get('scope') or args.id}: {peer_obj.get('status')}", flush=True)
                except Exception as exc:
                    print(f"[heartbeat] error: {exc}", file=sys.stderr, flush=True)
                time.sleep(interval)
        except KeyboardInterrupt:
            return 0

    if args.peers_cmd == "probe":
        res = _admin_http(hub_url, data_dir, f"/admin/api/peers/{urllib.parse.quote(args.id, safe='')}/probe", {})
        print(json.dumps(res, indent=2))
        return 0

    if args.peers_cmd == "toggle":
        res = _admin_http(
            hub_url,
            data_dir,
            f"/admin/api/peers/{urllib.parse.quote(args.id, safe='')}/toggle",
            {"enabled": bool(args.enable)},
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.peers_cmd == "access":
        res = _admin_http(
            hub_url,
            data_dir,
            f"/admin/api/peers/{urllib.parse.quote(args.id, safe='')}/access",
            {"agent_id": args.agent, "allow": bool(args.allow)},
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.peers_cmd == "remove":
        try:
            res = _admin_http(hub_url, data_dir, f"/admin/api/peers/{urllib.parse.quote(args.id, safe='')}/delete", {})
            print(json.dumps(res, indent=2))
        except Exception:
            ctx = SignetContext(data_dir)
            try:
                print(json.dumps({"deleted": ctx.store.delete_peer(args.id)}, indent=2))
            finally:
                ctx.close()
        return 0

    return 1


def _cmd_add_account(args: argparse.Namespace) -> int:
    ctx = SignetContext(Path(args.data_dir).expanduser())
    try:
        acct = ctx.store.upsert_account(
            account_id=args.id,
            provider=args.provider,
            label=args.label or args.id,
            auth_type=args.auth_type,
            secrets_dict=json.loads(args.secrets_json),
        )
        print(json.dumps(acct, indent=2))
    finally:
        ctx.close()
    return 0


def _cmd_add_upstream(args: argparse.Namespace) -> int:
    ctx = SignetContext(Path(args.data_dir).expanduser())
    try:
        manifest = ctx.registry.get(args.integration)
        default_t = (manifest or {}).get("default_transport") or {}
        transport = args.transport or str(default_t.get("type") or "http")
        if args.config_json:
            cfg = json.loads(args.config_json)
        elif transport == "stdio" and default_t.get("command"):
            cfg = {"command": default_t["command"], "args": list(default_t.get("args") or [])}
        elif default_t.get("url"):
            cfg = {"url": default_t["url"]}
            if default_t.get("timeout") is not None:
                cfg["timeout"] = default_t["timeout"]
            if isinstance(default_t.get("headers"), dict) and default_t["headers"]:
                cfg["headers"] = dict(default_t["headers"])
        else:
            cfg = {}
        up = ctx.store.upsert_upstream(
            integration_id=args.integration,
            instance_id=args.instance,
            transport=transport,
            config=cfg,
            account_id=args.account_id,
            description=args.description or str((manifest or {}).get("description") or ""),
        )
        print(json.dumps(up, indent=2))
    finally:
        ctx.close()
    return 0


def _cmd_create_agent(args: argparse.Namespace) -> int:
    ctx = SignetContext(Path(args.data_dir).expanduser())
    try:
        agent, token = ctx.store.create_agent(
            agent_id=args.id,
            name=args.name or args.id,
            grants=json.loads(args.grants_json),
            description=args.description or "",
            escalation_mode=args.escalation_mode,
            enforce_lease=not args.no_enforce_lease,
            assurance_tier=args.assurance_tier,
        )
        if args.store_keychain is not None:
            kc_account = args.store_keychain or args.id
            backend = store_token(kc_account, token)
            print(
                json.dumps(
                    {
                        "agent": agent,
                        "token_stored": {"backend": backend, "service": DEFAULT_SERVICE, "account": kc_account},
                    },
                    indent=2,
                )
            )
        else:
            print(json.dumps({"agent": agent, "token": token}, indent=2))
    finally:
        ctx.close()
    return 0


def _cmd_set_assurance_tier(args: argparse.Namespace) -> int:
    ctx = SignetContext(Path(args.data_dir).expanduser())
    try:
        updated = ctx.store.update_agent_assurance_tier(args.id, args.tier)
        if not updated:
            print(json.dumps({"error": f"Agent not found: {args.id}"}, indent=2), file=sys.stderr)
            return 1
        print(json.dumps({"agent": updated}, indent=2))
        return 0
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1
    finally:
        ctx.close()


def _cmd_export_host_key(args: argparse.Namespace) -> int:
    ctx = SignetContext(Path(args.data_dir).expanduser())
    try:
        key = ctx.store.host_key_for_agent(args.id)
        # Never print the key or replace a file (including symlinks).
        fd = os.open(Path(args.out).expanduser(), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as out:
            out.write(key.hex() + "\n")
        return 0
    except (OSError, ValueError) as exc:
        print(f"Could not export the host key. {exc}", file=sys.stderr)
        return 1
    finally:
        ctx.close()


def _cmd_pair(args: argparse.Namespace) -> int:
    """Create a single-use, time-bounded pairing code for an agent to claim its host signing key."""
    ttl_seconds = int(round(float(args.ttl_hours) * 3600))
    data_dir = Path(args.data_dir).expanduser()
    hub_url = (args.hub_url or "http://127.0.0.1:8787").rstrip("/")
    claim: dict | None = None
    try:
        res = _admin_http(
            hub_url,
            data_dir,
            f"/admin/api/agents/{urllib.parse.quote(args.id, safe='')}/pair-host-key",
            {"ttl_seconds": ttl_seconds},
        )
        claim = res.get("claim")
    except Exception:
        ctx = SignetContext(data_dir)
        try:
            claim = ctx.store.create_host_key_claim(args.id, ttl_seconds=ttl_seconds)
        except ValueError as exc:
            print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
            return 1
        finally:
            ctx.close()
    if not isinstance(claim, dict):
        print(json.dumps({"error": "Failed to create pairing claim."}, indent=2), file=sys.stderr)
        return 1
    code = str(claim["code"])
    agent_id = str(claim["agent_id"])
    out = {
        **claim,
        "command_posix": (
            f"python3 -m agent_signet claim-host-key --code {code} --keychain {agent_id} --hub-url {hub_url} --connect"
        ),
        "command_windows": (
            f"python -m agent_signet claim-host-key --code {code} --keychain {agent_id} --hub-url {hub_url} --connect"
        ),
    }
    print(json.dumps(out, indent=2))
    return 0


def _write_private_key_file(path: Path, key_hex: str) -> None:
    import subprocess

    target = path.expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(target.parent, 0o700)
        except OSError:
            pass
    if target.is_symlink():
        raise OSError(f"Refusing to overwrite symlink at {target}")
    tmp_path = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp_path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(key_hex.strip() + "\n")
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    if os.name != "nt":
        os.chmod(target, 0o600)
    else:
        user = os.environ.get("USERNAME") or ""
        if user:
            subprocess.run(
                ["icacls", str(target), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
                capture_output=True,
                check=False,
            )


def _cmd_claim_host_key(args: argparse.Namespace) -> int:
    """Claim this agent's host signing key using a single-use pairing code and existing agent token."""
    hub_url = (args.hub_url or os.environ.get("SIGNET_URL") or "http://127.0.0.1:8787").rstrip("/")
    kc_account = (args.keychain or "").strip()
    tok_file = ""
    token = ""
    if kc_account:
        token = resolve_agent_token({**os.environ, "SIGNET_TOKEN_KEYCHAIN": kc_account})
    elif args.token_file:
        uri_acct = parse_keychain_uri(args.token_file)
        if uri_acct is not None:
            kc_account = uri_acct
            token = resolve_agent_token({**os.environ, "SIGNET_TOKEN_KEYCHAIN": kc_account})
        else:
            tok_file = str(Path(args.token_file).expanduser())
            token = Path(tok_file).read_text("utf-8").strip()
    else:
        token = resolve_agent_token()
    if not token:
        print("claim-host-key requires an existing agent bearer token (--keychain, --token-file, or SIGNET_TOKEN).", file=sys.stderr)
        return 1

    payload = json.dumps({"code": args.code.strip()}).encode("utf-8")
    req = urllib.request.Request(
        hub_url + "/v1/host-key/claim",
        data=payload,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace").strip()
        print(f"Host key claim failed ({exc.code}): {detail}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Could not reach Agent Signet Hub at {hub_url}: {exc}", file=sys.stderr)
        return 1

    agent_id = str(body.get("agent_id") or kc_account or "agent").strip()
    key_hex = str(body.get("host_key_hex") or "").strip()
    if not key_hex:
        print("Hub returned an empty host key.", file=sys.stderr)
        return 1

    out_path = Path(args.out).expanduser() if args.out else (Path.home() / ".agent-signet" / "host-keys" / f"{agent_id}.key")
    _write_private_key_file(out_path, key_hex)

    result: dict = {
        "claimed": True,
        "agent_id": agent_id,
        "assurance_tier": body.get("assurance_tier") or "",
        "host_key_file": str(out_path),
    }
    if args.connect:
        conn_ns = argparse.Namespace(
            harness=args.harness,
            token_file=tok_file,
            keychain=kc_account,
            hub_url=hub_url,
            guard_url=args.guard_url,
            host_key_file=str(out_path),
            touchid_bin=args.touchid_bin,
            touchid_tag=args.touchid_tag,
            gemini_dir=[],
            escalation_mode=args.escalation_mode,
            direct=False,
        )
        rc = _cmd_connect(conn_ns)
        if rc != 0:
            return rc
        result["connected"] = True
    print(json.dumps(result, indent=2))
    return 0


def _admin_http_with_owner_touchid(
    hub_url: str,
    data_dir: Path,
    path: str,
    payload: dict,
    *,
    touchid_bin: str = "",
    touchid_tag: str = "",
) -> dict:
    """POST to an admin endpoint; on HTTP 428 `owner_touchid_required`, sign via native Touch ID and retry once."""
    import subprocess

    token = os.environ.get("SIGNET_ADMIN_TOKEN", "").strip()
    if not token:
        token = (data_dir / "admin.token").read_text("utf-8").strip()

    def _do(body_dict: dict) -> tuple[int, dict]:
        data = json.dumps(body_dict).encode("utf-8")
        req = urllib.request.Request(
            hub_url.rstrip("/") + path,
            data=data,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=35) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                return exc.code, json.loads(raw)
            except Exception:
                return exc.code, {"error": raw}

    status, body = _do(payload)
    if status == 428 and body.get("decision") == "owner_touchid_required":
        tbin = (touchid_bin or os.environ.get("SIGNET_TOUCHID_BIN") or str(Path.home() / ".local" / "bin" / "signet-touchid")).strip()
        ttag = (touchid_tag or os.environ.get("SIGNET_TOUCHID_TAG") or "io.agent-signet.touchid.laptop").strip()
        if not tbin or not Path(tbin).is_file():
            raise RuntimeError(f"Owner Touch ID approval required, but signet-touchid binary not found at '{tbin}'.")
        ch = body.get("challenge") or {}
        cid = str(ch.get("challenge_id") or "")
        to_sign = str(ch.get("payload_to_sign") or "")
        reason = str(ch.get("reason") or body.get("reason") or "Approve Agent Signet admin policy change")
        from .touchid import resolve_touchid_timeout

        touchid_timeout = resolve_touchid_timeout()
        try:
            proc = subprocess.run(
                [tbin, "sign", "--tag", ttag, "--reason", reason],
                input=to_sign,
                text=True,
                capture_output=True,
                timeout=touchid_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"Owner Touch ID confirmation prompt timed out after {int(touchid_timeout)}s without a tap. "
                "The approval challenge expired — retry the command when ready to approve via Touch ID."
            ) from exc
        if proc.returncode != 0:
            raise RuntimeError(f"Owner Touch ID approval cancelled or failed: {proc.stderr.strip()}")
        signed = json.loads(proc.stdout)
        retry_payload = {
            **payload,
            "owner_challenge_id": cid,
            "owner_signature_hex": str(signed.get("signature_hex") or ""),
        }
        status, body = _do(retry_payload)
    if status >= 400:
        raise RuntimeError(f"Hub admin error ({status}): {json.dumps(body)}")
    return body


def _cmd_owner_key(args: argparse.Namespace) -> int:
    import subprocess

    data_dir = Path(args.data_dir).expanduser()
    hub_url = (args.hub_url or "http://127.0.0.1:8787").rstrip("/")
    if args.owner_cmd == "status":
        try:
            res = _admin_http(hub_url, data_dir, "/admin/api/owner-keys")
            print(json.dumps(res, indent=2))
            return 0
        except Exception:
            ctx = SignetContext(data_dir)
            try:
                keys = ctx.store.list_owner_touchid_keys(active_only=False)
                print(json.dumps({"owner_policy_lock_active": any(k["active"] for k in keys), "keys": keys}, indent=2))
                return 0
            finally:
                ctx.close()

    if args.owner_cmd == "enroll":
        pubkey_hex = (args.pubkey_hex or "").strip()
        if not pubkey_hex:
            tbin = (args.touchid_bin or os.environ.get("SIGNET_TOUCHID_BIN") or str(Path.home() / ".local" / "bin" / "signet-touchid")).strip()
            ttag = (args.touchid_tag or os.environ.get("SIGNET_TOUCHID_TAG") or "io.agent-signet.touchid.laptop").strip()
            if not Path(tbin).is_file():
                print(f"Pass --pubkey-hex or install signet-touchid at '{tbin}'.", file=sys.stderr)
                return 1
            out = subprocess.check_output([tbin, "init", "--tag", ttag], text=True)
            pubkey_hex = str(json.loads(out)["pubkey_hex"])
        res = _admin_http_with_owner_touchid(
            hub_url,
            data_dir,
            "/admin/api/owner-keys",
            {"pubkey_hex": pubkey_hex, "label": args.label or "Owner Touch ID"},
            touchid_bin=args.touchid_bin,
            touchid_tag=args.touchid_tag,
        )
        print(json.dumps(res, indent=2))
        return 0
    return 1


def _cmd_admin_policy(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser()
    hub_url = (args.hub_url or "http://127.0.0.1:8787").rstrip("/")
    if args.policy_cmd == "list-cron-mandates":
        token = load_or_create_admin_token(data_dir / "admin.token")
        qs = f"?agent_id={urllib.parse.quote(args.agent, safe='')}" if getattr(args, "agent", "") else ""
        req = urllib.request.Request(
            f"{hub_url}/admin/api/cron-mandates{qs}",
            headers={"Authorization": f"Bearer {token}"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        print(json.dumps(res, indent=2))
        return 0
    if args.policy_cmd == "set-cron-mandate":
        aid = urllib.parse.quote(args.agent, safe="")
        expires_at = None
        if getattr(args, "expires_in_days", None):
            expires_at = int(time.time()) + int(args.expires_in_days) * 86400
        payload: dict[str, Any] = {
            "job_id": args.job_id,
            "name": args.name or args.job_id,
            "instruction": args.instruction,
            "allowed_tools": list(args.allowed_tool or []),
            "max_writes_per_run": int(args.max_writes),
            "enabled": not bool(getattr(args, "disabled", False)),
        }
        if expires_at is not None:
            payload["expires_at"] = expires_at
        res = _admin_http_with_owner_touchid(
            hub_url,
            data_dir,
            f"/admin/api/agents/{aid}/cron-mandates",
            payload,
            touchid_bin=args.touchid_bin,
            touchid_tag=args.touchid_tag,
        )
        print(json.dumps(res, indent=2))
        return 0
    if args.policy_cmd == "delete-cron-mandate":
        mid = urllib.parse.quote(args.mandate_id, safe="")
        res = _admin_http_with_owner_touchid(
            hub_url,
            data_dir,
            f"/admin/api/cron-mandates/{mid}/delete",
            {},
            touchid_bin=args.touchid_bin,
            touchid_tag=args.touchid_tag,
        )
        print(json.dumps(res, indent=2))
        return 0
    aid = urllib.parse.quote(args.id, safe="")
    if args.policy_cmd == "seal":
        res = _admin_http_with_owner_touchid(
            hub_url,
            data_dir,
            f"/admin/api/agents/{aid}/seal-policy",
            {},
            touchid_bin=args.touchid_bin,
            touchid_tag=args.touchid_tag,
        )
    elif args.policy_cmd == "set-tier":
        res = _admin_http_with_owner_touchid(
            hub_url,
            data_dir,
            f"/admin/api/agents/{aid}/assurance-tier",
            {"assurance_tier": args.tier},
            touchid_bin=args.touchid_bin,
            touchid_tag=args.touchid_tag,
        )
    elif args.policy_cmd == "set-grants":
        res = _admin_http_with_owner_touchid(
            hub_url,
            data_dir,
            f"/admin/api/agents/{aid}/grants",
            {"grants": json.loads(args.grants_json)},
            touchid_bin=args.touchid_bin,
            touchid_tag=args.touchid_tag,
        )
    else:
        return 1
    print(json.dumps(res, indent=2))
    return 0


def _cmd_rotate_token(args: argparse.Namespace) -> int:
    ctx = SignetContext(Path(args.data_dir).expanduser())
    try:
        rotated = ctx.store.rotate_agent_token(args.id)
        if not rotated:
            print(json.dumps({"error": f"Agent not found: {args.id}"}, indent=2), file=sys.stderr)
            return 1
        agent, token = rotated
        if args.store_keychain is not None:
            kc_account = args.store_keychain or args.id
            backend = store_token(kc_account, token)
            print(
                json.dumps(
                    {
                        "agent": agent,
                        "rotated": True,
                        "token_stored": {"backend": backend, "service": DEFAULT_SERVICE, "account": kc_account},
                    },
                    indent=2,
                )
            )
        else:
            print(json.dumps({"agent": agent, "rotated": True, "token": token}, indent=2))
    finally:
        ctx.close()
    return 0


def _cmd_token(args: argparse.Namespace) -> int:
    account = (args.account or DEFAULT_ACCOUNT).strip()
    if args.token_cmd == "status":
        backend = detect_backend()
        present = bool(load_token(account)) if backend != "none" else False
        print(
            json.dumps(
                {
                    "backend": backend,
                    "service": DEFAULT_SERVICE,
                    "account": account,
                    "stored": present,
                },
                indent=2,
            )
        )
        return 0

    if args.token_cmd == "store":
        src_path: Path | None = None
        if args.from_file:
            src_path = Path(args.from_file).expanduser()
            if not src_path.is_file():
                print(f"Token file not found: {src_path}", file=sys.stderr)
                return 1
            raw = src_path.read_text("utf-8").strip()
        else:
            raw = sys.stdin.read().strip()
        if not raw:
            print("No token provided (pass --from-file <path> or pipe token via stdin).", file=sys.stderr)
            return 1
        backend = store_token(account, raw)
        deleted_source = False
        if args.delete_source and src_path is not None:
            src_path.unlink()
            deleted_source = True
        print(
            json.dumps(
                {
                    "stored": True,
                    "backend": backend,
                    "service": DEFAULT_SERVICE,
                    "account": account,
                    "deleted_source": deleted_source,
                },
                indent=2,
            )
        )
        return 0

    if args.token_cmd == "delete":
        deleted = delete_token(account)
        print(json.dumps({"deleted": deleted, "backend": detect_backend(), "service": DEFAULT_SERVICE, "account": account}, indent=2))
        return 0

    return 1


def _cmd_guard(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser()
    cfg_path = data_dir / "guard.json"
    if args.guard_cmd == "serve":
        _raise_nofile_limit()
        explicit_judge = None
        if args.judge_provider:
            explicit_judge = JudgeConfig.from_parts(provider=args.judge_provider, model=args.judge_model or "")
        env = dict(os.environ)
        if getattr(args, "keychain", ""):
            env["SIGNET_TOKEN_KEYCHAIN"] = args.keychain
        elif getattr(args, "token_file", ""):
            env["SIGNET_TOKEN_FILE"] = args.token_file
        hub_tok = ""
        if getattr(args, "keychain", "") or getattr(args, "token_file", ""):
            hub_tok = resolve_agent_token(env)
        engine = LocalGuardEngine(
            config_path=cfg_path,
            judge_config=explicit_judge,
            hub_url=getattr(args, "hub_url", "") or "",
            hub_token=hub_tok,
        )
        server = create_guard_server(args.host, args.port, engine)
        print(f"Agent Signet Local Guard listening on http://{args.host}:{args.port}", flush=True)
        print(f"Guard config: {cfg_path}", flush=True)
        print(f"Local judge: {engine.judge.config.provider} ({engine.judge.config.model or 'default'})", flush=True)
        print(f"Hub telemetry forwarding: {'enabled' if engine.telemetry.hub_forwarding_enabled else 'local-only'}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
            engine.close()
        return 0

    guard_url = args.guard_url.rstrip("/")
    if args.guard_cmd == "status":
        with urllib.request.urlopen(guard_url + "/healthz", timeout=10) as resp:
            print(resp.read().decode("utf-8"))
        return 0

    if args.guard_cmd == "judge-show":
        try:
            with urllib.request.urlopen(guard_url + "/v1/guard/judge", timeout=10) as resp:
                print(json.dumps(json.loads(resp.read().decode("utf-8")), indent=2))
        except Exception:
            eng = LocalGuardEngine(config_path=cfg_path)
            print(json.dumps({"judge": eng.judge.config.to_public_dict(), "available_providers": detect_available_providers()}, indent=2))
        return 0

    if args.guard_cmd == "judge-set":
        payload = {"provider": args.provider, "model": args.model or ""}
        try:
            req = urllib.request.Request(
                guard_url + "/v1/guard/judge",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                print(json.dumps({"hot_swapped": True, **json.loads(resp.read().decode("utf-8"))}, indent=2))
        except Exception:
            eng = LocalGuardEngine(config_path=cfg_path)
            updated = eng.set_judge_config(provider=args.provider, model=args.model or "")
            print(json.dumps({"hot_swapped": False, "saved_to_file": True, "judge": updated.to_public_dict()}, indent=2))
        return 0

    if args.guard_cmd == "mcp-list":
        eng = LocalGuardEngine(config_path=cfg_path)
        print(json.dumps({"config_path": str(cfg_path), "allowed_mcp_servers": eng.get_allowed_mcp_servers()}, indent=2))
        return 0

    if args.guard_cmd == "allow-mcp":
        eng = LocalGuardEngine(config_path=cfg_path)
        try:
            servers = eng.allow_mcp_server(args.server)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps({"config_path": str(cfg_path), "allowed_mcp_servers": servers}, indent=2))
        return 0

    if args.guard_cmd == "disallow-mcp":
        eng = LocalGuardEngine(config_path=cfg_path)
        servers = eng.disallow_mcp_server(args.server)
        print(json.dumps({"config_path": str(cfg_path), "allowed_mcp_servers": servers}, indent=2))
        return 0

    if args.guard_cmd == "telemetry":
        limit = max(1, min(int(args.limit or 50), 500))
        try:
            with urllib.request.urlopen(f"{guard_url}/v1/guard/telemetry?limit={limit}", timeout=10) as resp:
                print(json.dumps(json.loads(resp.read().decode("utf-8")), indent=2))
        except Exception:
            eng = LocalGuardEngine(config_path=cfg_path)
            print(
                json.dumps(
                    {
                        "events": eng.telemetry.list_recent(limit=limit),
                        "summary": eng.telemetry.summary(),
                        "source": str(cfg_path.with_name("guard_telemetry.jsonl")),
                    },
                    indent=2,
                )
            )
        return 0

    return 1


def _load_local_guard_events(data_dir: Path, guard_url: str, limit: int = 100) -> list[dict[str, Any]]:
    url = guard_url.rstrip("/")
    try:
        with urllib.request.urlopen(f"{url}/v1/guard/telemetry?limit={limit}", timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data.get("events"), list):
                return list(data["events"])
    except Exception:
        pass
    try:
        eng = LocalGuardEngine(config_path=data_dir / "guard.json")
        return eng.telemetry.list_recent(limit=limit)
    except Exception:
        return []


def _cmd_feedback(args: argparse.Namespace) -> int:
    from .feedback import build_patterns_digest, summarize_telemetry

    data_dir = Path(args.data_dir).expanduser()
    hub_url = args.hub_url.rstrip("/")

    if args.feedback_cmd == "list":
        status = args.status or "open"
        limit = max(1, min(int(args.limit or 50), 500))
        try:
            qs = urllib.parse.urlencode({"status": status, "limit": str(limit)})
            res = _admin_http(hub_url, data_dir, f"/admin/api/feedback?{qs}")
            print(json.dumps(res, indent=2))
        except Exception:
            ctx = SignetContext(data_dir)
            try:
                items = ctx.store.list_feedback(status=status, limit=limit)
                recent_tel = ctx.store.list_telemetry(limit=150)
                print(
                    json.dumps(
                        {
                            "items": items,
                            "open_count": ctx.store.count_open_feedback(),
                            "telemetry_summary": summarize_telemetry(recent_tel),
                            "recent_telemetry": recent_tel[:50],
                        },
                        indent=2,
                    )
                )
            finally:
                ctx.close()
        return 0

    if args.feedback_cmd == "resolve":
        payload = {"status": args.status or "resolved", "resolution_note": args.note or ""}
        fb_id = urllib.parse.quote(str(args.id), safe="")
        try:
            res = _admin_http(hub_url, data_dir, f"/admin/api/feedback/{fb_id}/resolve", payload)
            print(json.dumps(res, indent=2))
        except Exception:
            ctx = SignetContext(data_dir)
            try:
                updated = ctx.store.resolve_feedback(args.id, status=payload["status"], resolution_note=payload["resolution_note"])
                if updated is None:
                    print(json.dumps({"error": "Feedback entry not found"}, indent=2), file=sys.stderr)
                    return 1
                print(json.dumps({"ok": True, "feedback": updated}, indent=2))
            finally:
                ctx.close()
        return 0

    if args.feedback_cmd == "digest":
        days = max(1, min(int(args.days or 14), 90))
        use_llm = not bool(args.no_llm)
        guard_events: list[dict[str, Any]] = []
        if args.include_guard:
            guard_events = _load_local_guard_events(data_dir, args.guard_url)
        payload = {"days": days, "use_llm": use_llm, "guard_events": guard_events}
        try:
            res = _admin_http(hub_url, data_dir, "/admin/api/feedback/digest", payload)
            print(json.dumps(res, indent=2))
        except Exception:
            ctx = SignetContext(data_dir)
            try:
                since_ts = time.time() - (days * 86400.0)
                fb_rows = ctx.store.list_feedback(status="all", limit=200, since_ts=since_ts)
                tel_rows = ctx.store.list_telemetry(limit=500, since_ts=since_ts)
                audit_rows = [r for r in ctx.store.list_audit(limit=250) if float(r.get("ts") or 0) >= since_ts]
                digest = build_patterns_digest(
                    feedback_rows=fb_rows,
                    telemetry_rows=tel_rows,
                    audit_rows=audit_rows,
                    guard_events=guard_events,
                    judge=ctx.judge,
                    use_llm=use_llm,
                    days=days,
                )
                print(json.dumps({"digest": digest}, indent=2))
            finally:
                ctx.close()
        return 0

    return 1


def _format_hook_command(argv: list[str], *, platform_name: str | None = None) -> str:
    """Format a shell command string safely across Windows (cmd/PowerShell) and POSIX shells."""
    import shlex
    import subprocess

    plat = platform_name or sys.platform
    if plat == "win32":
        return subprocess.list2cmdline(argv)
    return shlex.join(argv)


def _build_pretool_hook_command(
    py_bin: str,
    hook_script: Path,
    *,
    hub_url: str,
    harness: str,
    guard_url: str = "",
    keychain: str = "",
    token_file: str = "",
    server: str = "",
    escalation_mode: str = "",
    host_key_file: str = "",
    platform_name: str | None = None,
) -> str:
    argv = [py_bin, str(hook_script), "--hub-url", hub_url]
    if guard_url:
        argv.extend(["--guard-url", guard_url])
    if keychain:
        argv.extend(["--keychain", keychain])
    elif token_file:
        argv.extend(["--token-file", token_file])
    if server:
        argv.extend(["--server", server])
    if harness:
        argv.extend(["--harness", harness])
    if escalation_mode:
        argv.extend(["--escalation-mode", escalation_mode])
    if host_key_file:
        argv.extend(["--host-key-file", host_key_file])
    return _format_hook_command(argv, platform_name=platform_name)


def _build_intent_hook_command(
    py_bin: str,
    intent_script: Path,
    *,
    hub_url: str,
    guard_url: str = "",
    keychain: str = "",
    token_file: str = "",
    host_key_file: str = "",
    platform_name: str | None = None,
) -> str:
    argv = [py_bin, str(intent_script), "--hub-url", hub_url]
    if guard_url:
        argv.extend(["--guard-url", guard_url])
    if keychain:
        argv.extend(["--keychain", keychain])
    elif token_file:
        argv.extend(["--token-file", token_file])
    if host_key_file:
        argv.extend(["--host-key-file", host_key_file])
    return _format_hook_command(argv, platform_name=platform_name)


def _other_intent_hooks(hooks_section: dict, event_name: str) -> list:
    """Replace only Signet's intent_hook.py entries for `event_name`, preserving all other hooks."""
    others = []
    for group in hooks_section.get(event_name) or []:
        if not isinstance(group, dict):
            others.append(group)
            continue
        keep = [
            hook for hook in group.get("hooks", [])
            if "intent_hook.py" not in str(hook.get("command", ""))
        ]
        if keep:
            others.append({**group, "hooks": keep})
    return others


def _upsert_codex_signet_mcp_env(config_path: Path, updates: dict[str, str]) -> bool:
    """Update key=value entries inside `[mcp_servers.agent-signet.env]` in Codex `config.toml`."""
    clean_updates = {k: v for k, v in updates.items() if v}
    if not clean_updates or not config_path.is_file():
        return False
    lines = config_path.read_text("utf-8").splitlines()
    sec_header = "[mcp_servers.agent-signet.env]"
    start = None
    for idx, line in enumerate(lines):
        if line.strip() == sec_header:
            start = idx
            break
    if start is None:
        return False
    end = len(lines)
    for idx in range(start + 1, len(lines)):
        stripped = lines[idx].strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            end = idx
            break

    section = lines[start + 1 : end]
    remaining = dict(clean_updates)
    new_section: list[str] = []
    for line in section:
        stripped = line.strip()
        matched_key = None
        for key in list(remaining):
            if stripped.startswith(f"{key} ") or stripped.startswith(f"{key}="):
                matched_key = key
                break
        if matched_key is not None:
            val = remaining.pop(matched_key)
            new_section.append(f"{matched_key} = {json.dumps(val)}")
        else:
            new_section.append(line)

    insert_at = len(new_section)
    while insert_at > 0 and not new_section[insert_at - 1].strip():
        insert_at -= 1
    additions = [f"{key} = {json.dumps(val)}" for key, val in remaining.items()]
    new_section = new_section[:insert_at] + additions + new_section[insert_at:]

    out_lines = lines[: start + 1] + new_section + lines[end:]
    config_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    return True


def _build_posttool_hook_command(
    py_bin: str,
    post_hook_script: Path,
    *,
    guard_url: str,
    platform_name: str | None = None,
) -> str:
    argv = [py_bin, str(post_hook_script), "--guard-url", guard_url]
    return _format_hook_command(argv, platform_name=platform_name)


def _other_pretool_hooks(settings: dict) -> list:
    """Replace only Signet's generated hook. Preserve other guards, even on the same matcher."""
    others = []
    for group in settings.get("PreToolUse") or []:
        if group.get("matcher") not in ("mcp__agent-signet__.*", "^mcp__agent[-_]signet__.*$"):
            others.append(group)
            continue
        keep = [
            hook for hook in group.get("hooks", [])
            if not (
                "pretool_hook.py" in hook.get("command", "")
                and ("--server agent-signet" in hook["command"] or "SIGNET_SERVER=agent-signet " in hook["command"])
            )
        ]
        if keep:
            others.append({**group, "hooks": keep})
    return others


def _cmd_box(args: argparse.Namespace) -> int:
    import subprocess

    from .box import (
        HostMcpBridgeServer,
        HostPromptProxy,
        HubIntentClient,
        build_docker_command,
        is_version_probe,
        prepare_container_mcp_config,
        run_proxy_loop,
    )

    if is_version_probe(args.harness_args):
        inner_bin = "agy" if args.harness == "antigravity" else "codex"
        proc = subprocess.run(["docker", "run", "--rm", args.image, inner_bin, "--version"])
        return int(proc.returncode)

    hub_url = (args.hub_url or os.environ.get("SIGNET_URL") or "http://127.0.0.1:8787").rstrip("/")
    token = ""
    if args.keychain:
        token = resolve_agent_token({**os.environ, "SIGNET_TOKEN_KEYCHAIN": args.keychain})
    elif args.token_file:
        token = Path(args.token_file).expanduser().read_text("utf-8").strip()
    else:
        token = resolve_agent_token()
    if not token:
        print("agent-signet box requires SIGNET_TOKEN, --keychain, or --token-file", file=sys.stderr)
        return 1

    host_key_file = (args.host_key_file or os.environ.get("SIGNET_HOST_KEY_FILE") or "").strip()
    if not host_key_file or not Path(host_key_file).expanduser().is_file():
        print("agent-signet box requires --host-key-file or SIGNET_HOST_KEY_FILE on the host", file=sys.stderr)
        return 1

    workspace = Path(args.workspace or os.getcwd()).expanduser().resolve()
    state_dir = Path(args.state_dir or (Path(args.data_dir).expanduser() / "box-state" / args.harness)).expanduser().resolve()
    prepare_container_mcp_config(state_dir, args.harness)

    intent_client = HubIntentClient(hub_url=hub_url, token=token, host_key_file=str(Path(host_key_file).expanduser()))
    proxy = HostPromptProxy(args.harness, intent_client)
    bridge_srv = HostMcpBridgeServer(
        hub_url=hub_url,
        token=token,
        host_key_file=str(Path(host_key_file).expanduser()),
        session_id_fn=lambda: proxy.active_session_id,
        transport="tcp",
        tcp_bind_host="127.0.0.1",
        tcp_port=0,
    )
    info = bridge_srv.start()
    try:
        docker_cmd = build_docker_command(
            image=args.image,
            harness=args.harness,
            workspace=workspace,
            state_dir=state_dir,
            mcp_host="host.docker.internal",
            mcp_port=int(info["port"]),
            pipe_secret=str(info["pipe_secret"]),
            extra_args=args.harness_args or [],
        )
        return run_proxy_loop(docker_cmd, proxy=proxy, cwd=str(workspace))
    finally:
        bridge_srv.stop()


def _cmd_connect(args: argparse.Namespace) -> int:
    """Auto-discover and wire Agent Signet (Code Mode MCP + PreToolUse/plugin hooks) into installed harnesses."""
    import shutil
    import time

    repo_root = Path(__file__).resolve().parents[2]
    bridge_script = repo_root / "adapters" / ("mcp_stdio_bridge.py" if args.direct else "codemode_bridge.py")
    hook_script = repo_root / "adapters" / "pretool_hook.py"
    intent_hook_script = repo_root / "adapters" / "intent_hook.py"
    post_hook_script = repo_root / "adapters" / "posttool_hook.py"
    hermes_plugin = repo_root / "adapters" / "hermes"
    py_bin = sys.executable or ("python" if sys.platform == "win32" else "python3")
    hub_url = args.hub_url.rstrip("/")
    guard_url = (args.guard_url or "").rstrip("/")
    host_key_file = str(Path(args.host_key_file).expanduser()) if getattr(args, "host_key_file", "") else ""
    touchid_bin = str(Path(args.touchid_bin).expanduser()) if getattr(args, "touchid_bin", "") else ""
    touchid_tag = (getattr(args, "touchid_tag", "") or "").strip()
    kc_account = (args.keychain or "").strip()
    tok_file = ""
    if not kc_account and args.token_file:
        uri_acct = parse_keychain_uri(args.token_file)
        if uri_acct is not None:
            kc_account = uri_acct
        else:
            tok_file = str(Path(args.token_file).expanduser())
    if not kc_account and not tok_file:
        print("Either --keychain <account> or --token-file <path> is required.", file=sys.stderr)
        return 1
    tok_env_key = "SIGNET_TOKEN_KEYCHAIN" if kc_account else "SIGNET_TOKEN_FILE"
    tok_env_val = kc_account if kc_account else tok_file
    home = Path.home()
    wired: list[str] = []

    def wire_antigravity(gdir: Path) -> None:
        cfg_dir = gdir / "config"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        mcp_path = cfg_dir / "mcp_config.json"
        mcp_cfg = json.loads(mcp_path.read_text("utf-8")) if (mcp_path.is_file() and mcp_path.stat().st_size > 0) else {}
        servers = dict(mcp_cfg.get("mcpServers") or {})
        existing_env = dict((servers.get("agent-signet") or {}).get("env") or {})
        mcp_env = {
            **existing_env,
            "SIGNET_URL": hub_url,
            tok_env_key: tok_env_val,
            "SIGNET_ESCALATION_MODE": args.escalation_mode,
        }
        if host_key_file:
            mcp_env["SIGNET_HOST_KEY_FILE"] = host_key_file
        if touchid_bin:
            mcp_env["SIGNET_TOUCHID_BIN"] = touchid_bin
        if touchid_tag:
            mcp_env["SIGNET_TOUCHID_TAG"] = touchid_tag
        servers["agent-signet"] = {
            "command": py_bin,
            "args": [str(bridge_script)],
            "disabled": False,
            "env": mcp_env,
        }
        mcp_cfg["mcpServers"] = servers
        mcp_path.write_text(json.dumps(mcp_cfg, indent=2) + "\n", encoding="utf-8")

        hooks_path = cfg_dir / "hooks.json"
        if hooks_path.is_file() and hooks_path.stat().st_size > 0:
            shutil.copy2(hooks_path, hooks_path.with_name(f"hooks.json.bak.{int(time.time())}"))
            hooks_cfg = json.loads(hooks_path.read_text("utf-8"))
        else:
            hooks_cfg = {}

        matcher = (
            "call_mcp_tool|mcp_.*|run_command|write_file|edit_file|read_file|write_to_file|replace_file_content|multi_replace_file_content|read_url.*|browser_.*|execute_url.*"
            if guard_url
            else "call_mcp_tool|mcp_agent-signet_.*|mcp__agent-signet(?:[_-][0-9a-f]{6,16})?__.*|mcp_riptide_hermes_browser_.*|mcp__riptide_hermes_browser(?:[_-][0-9a-f]{6,16})?__.*|mcp_cua_driver_.*|mcp__cua_driver(?:[_-][0-9a-f]{6,16})?__.*|computer_use|chrome_input|cua_observe|cua_browser|cua_desktop|request_purchase_approval|execute_approved_purchase"
        )
        hook_entry: dict[str, Any] = {
            "PreToolUse": [
                {
                    "matcher": matcher,
                    "hooks": [
                        {
                            "type": "command",
                            "command": _build_pretool_hook_command(
                                py_bin,
                                hook_script,
                                hub_url=hub_url,
                                guard_url=guard_url,
                                keychain=kc_account,
                                token_file=tok_file,
                                server="agent-signet",
                                harness="antigravity",
                                escalation_mode=args.escalation_mode,
                                host_key_file=host_key_file,
                            ),
                            "timeout": 45,
                        }
                    ],
                }
            ]
        }
        if host_key_file or guard_url:
            intent_cmd = _build_intent_hook_command(
                py_bin,
                intent_hook_script,
                hub_url=hub_url,
                guard_url=guard_url,
                keychain=kc_account if host_key_file else "",
                token_file=tok_file if host_key_file else "",
                host_key_file=host_key_file,
            )
            hook_entry["PreInvocation"] = [
                {"type": "command", "command": intent_cmd, "timeout": 10}
            ]
            if host_key_file:
                hook_entry["Stop"] = [
                    {"type": "command", "command": intent_cmd, "timeout": 10}
                ]
        if guard_url:
            hook_entry["PostToolUse"] = [
                {
                    "matcher": "call_mcp_tool|mcp_chrome_devtools_.*|mcp__chrome_devtools(?:[_-][0-9a-f]{6,16})?__.*|mcp_chrome-devtools_.*|mcp__chrome-devtools(?:[_-][0-9a-f]{6,16})?__.*|mcp_cua_driver_.*|mcp__cua_driver(?:[_-][0-9a-f]{6,16})?__.*|mcp_cua-driver_.*|mcp__cua-driver(?:[_-][0-9a-f]{6,16})?__.*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": _build_posttool_hook_command(
                                py_bin,
                                post_hook_script,
                                guard_url=guard_url,
                            ),
                            "timeout": 5,
                        }
                    ],
                }
            ]
        hooks_cfg["agent-signet-guard"] = hook_entry
        hooks_path.write_text(json.dumps(hooks_cfg, indent=2) + "\n", encoding="utf-8")
        wired.append(f"antigravity:{gdir}")

    targets = [args.harness] if args.harness != "auto" else ["antigravity", "codex", "claude"]
    if "antigravity" in targets:
        gdirs = [Path(d).expanduser() for d in (args.gemini_dir or [])]
        if not gdirs:
            default_gdir = home / ".gemini"
            if default_gdir.is_dir():
                gdirs.append(default_gdir)
            extra_dirs = (os.environ.get("SIGNET_EXTRA_GEMINI_DIRS") or "").strip()
            for raw in extra_dirs.split(os.pathsep):
                if raw.strip():
                    cand = Path(raw.strip()).expanduser()
                    if cand.is_dir() and cand not in gdirs:
                        gdirs.append(cand)
            t3_agy_root = home / ".t3" / "userdata" / "providers" / "antigravity"
            if t3_agy_root.is_dir():
                for child in sorted(t3_agy_root.iterdir()):
                    if child.is_dir() and (child / "config").is_dir():
                        gdirs.append(child)
        seen_hooks: set[Path] = set()
        for gd in gdirs:
            resolved_hooks = (gd / "config" / "hooks.json").resolve()
            if resolved_hooks in seen_hooks:
                continue
            seen_hooks.add(resolved_hooks)
            wire_antigravity(gd)

    if "codex" in targets and (home / ".codex").is_dir():
        hooks_path = home / ".codex" / "hooks.json"
        hooks_cfg = json.loads(hooks_path.read_text("utf-8")) if hooks_path.is_file() else {}
        hooks_section = dict(hooks_cfg.get("hooks") or {})
        hooks_section["PreToolUse"] = _other_pretool_hooks(hooks_section) + [
            {
                "matcher": "^mcp__agent[-_]signet__.*$",
                "hooks": [
                    {
                        "type": "command",
                        "command": _build_pretool_hook_command(
                            py_bin,
                            hook_script,
                            hub_url=hub_url,
                            keychain=kc_account,
                            token_file=tok_file,
                            server="agent-signet",
                            harness="codex",
                            escalation_mode=args.escalation_mode,
                            host_key_file=host_key_file,
                        ),
                        "onFailure": "block",
                        "timeout": 45,
                    }
                ],
            }
        ]
        if host_key_file or guard_url:
            intent_cmd = _build_intent_hook_command(
                py_bin,
                intent_hook_script,
                hub_url=hub_url,
                guard_url=guard_url,
                keychain=kc_account if host_key_file else "",
                token_file=tok_file if host_key_file else "",
                host_key_file=host_key_file,
            )
            hooks_section["UserPromptSubmit"] = _other_intent_hooks(hooks_section, "UserPromptSubmit") + [
                {"hooks": [{"type": "command", "command": intent_cmd, "timeout": 10}]}
            ]
            if host_key_file:
                hooks_section["Stop"] = _other_intent_hooks(hooks_section, "Stop") + [
                    {"hooks": [{"type": "command", "command": intent_cmd, "timeout": 10}]}
                ]
        hooks_cfg["hooks"] = hooks_section
        hooks_path.write_text(json.dumps(hooks_cfg, indent=2) + "\n", encoding="utf-8")
        _upsert_codex_signet_mcp_env(
            home / ".codex" / "config.toml",
            {
                "SIGNET_HOST_KEY_FILE": host_key_file,
                "SIGNET_TOUCHID_BIN": touchid_bin,
                "SIGNET_TOUCHID_TAG": touchid_tag,
            },
        )
        wired.append(f"codex:{home / '.codex'}")

    if "claude" in targets and (home / ".claude").is_dir():
        settings_path = home / ".claude" / "settings.json"
        scfg = json.loads(settings_path.read_text("utf-8")) if settings_path.is_file() else {}
        h = dict(scfg.get("hooks") or {})
        h["PreToolUse"] = _other_pretool_hooks(h) + [
            {
                "matcher": "^mcp__agent[-_]signet__.*$",
                "hooks": [
                    {
                        "type": "command",
                        "command": _build_pretool_hook_command(
                            py_bin,
                            hook_script,
                            hub_url=hub_url,
                            keychain=kc_account,
                            token_file=tok_file,
                            server="agent-signet",
                            harness="claude",
                            escalation_mode=args.escalation_mode,
                        ),
                        "timeout": 45,
                    }
                ],
            }
        ]
        scfg["hooks"] = h
        settings_path.write_text(json.dumps(scfg, indent=2) + "\n", encoding="utf-8")
        wired.append(f"claude:{home / '.claude'}")

    if "hermes" in targets and (home / ".hermes").is_dir():
        plug = home / ".hermes" / "plugins" / "agent-signet-guard"
        plug.parent.mkdir(parents=True, exist_ok=True)
        if plug.is_symlink():
            plug.unlink()
        if not plug.exists():
            plug.symlink_to(hermes_plugin)
        wired.append(f"hermes:{home / '.hermes'}")

    print(json.dumps({"wired": wired, "mode": "direct" if args.direct else "codemode", "hub_url": hub_url}, indent=2))
    return 0


def _cmd_init_hook(args: argparse.Namespace) -> int:
    hook_script = Path(__file__).resolve().parents[2] / "adapters" / "pretool_hook.py"
    hub_url = args.hub_url.rstrip("/")
    harness = args.harness
    py_bin = "python" if sys.platform == "win32" else "python3"

    if harness == "claude":
        snippet = {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "mcp__.*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": _build_pretool_hook_command(py_bin, hook_script, hub_url=hub_url, harness="claude"),
                                "timeout": 200,
                            }
                        ],
                    }
                ]
            }
        }
        print("# Add to ~/.claude/settings.json (and set SIGNET_TOKEN in your env):")
        print(json.dumps(snippet, indent=2))
        return 0

    if harness == "codex":
        snippet = {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "mcp__.*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": _build_pretool_hook_command(py_bin, hook_script, hub_url=hub_url, harness="codex"),
                                "onFailure": "block",
                                "timeout": 200,
                            }
                        ],
                    }
                ]
            }
        }
        print("# Add to ~/.codex/hooks.json (then trust once via /hooks, and set SIGNET_TOKEN):")
        print(json.dumps(snippet, indent=2))
        return 0

    if harness == "antigravity":
        snippet = {
            "agent_signet_guard": {
                "PreToolUse": [
                    {
                        "matcher": "call_mcp_tool|mcp_.*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": _build_pretool_hook_command(py_bin, hook_script, hub_url=hub_url, harness="antigravity"),
                                "timeout": 200,
                            }
                        ],
                    }
                ]
            }
        }
        print("# Add to ~/.gemini/config/hooks.json (and set SIGNET_TOKEN):")
        print(json.dumps(snippet, indent=2))
        return 0

    if harness == "hermes":
        plugin_dir = Path(__file__).resolve().parents[2] / "adapters" / "hermes"
        print(f"# Copy or symlink {plugin_dir} into ~/.hermes/plugins/agent-signet-guard")
        print(f"# Set SIGNET_URL={hub_url} and SIGNET_TOKEN=<token> in Hermes environment.")
        return 0

    if harness == "openclaw":
        plugin_dir = Path(__file__).resolve().parents[2] / "adapters" / "openclaw"
        print(f"# Register {plugin_dir} as an OpenClaw plugin with hooks.allowConversationAccess: true")
        print(f"# Set SIGNET_URL={hub_url} and SIGNET_TOKEN=<token>.")
        return 0

    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-signet", description="Agent Signet — Self-hosted Personal Agent Hub")
    parser.add_argument("--data-dir", default=str(DEFAULT_DATA_DIR))
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the Agent Signet HTTP/MCP daemon")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8787)
    p_serve.add_argument("--judge-provider", default="", help="agy-cli | codex-cli | claude-cli | ollama | openai | anthropic | gemini | heuristic")
    p_serve.add_argument("--judge-model", default="")
    p_serve.add_argument("--seed-demo", action="store_true")
    p_serve.set_defaults(func=_cmd_serve)

    p_judge = sub.add_parser("judge", help="Inspect, hot-swap, or live-test the Alignment Judge")
    p_judge.add_argument("--hub-url", default="http://127.0.0.1:8787")
    j_sub = p_judge.add_subparsers(dest="judge_cmd", required=True)
    j_sub.add_parser("show", help="Show active judge and available providers")
    p_jset = j_sub.add_parser("set", help="Hot-swap judge harness/provider and model without restart")
    p_jset.add_argument("--provider", required=True)
    p_jset.add_argument("--model", default="")
    j_sub.add_parser("test", help="Run a live evaluation smoke check against the active judge")
    p_judge.set_defaults(func=_cmd_judge)

    p_int = sub.add_parser("integrations", help="Manage the extensible Integration Ontology")
    i_sub = p_int.add_subparsers(dest="int_cmd", required=True)
    i_sub.add_parser("list", help="List built-in and user-defined integration manifests")
    p_iadd = i_sub.add_parser("add", help="Install a custom JSON integration manifest into the local user dir")
    p_iadd.add_argument("file", help="Path to integration manifest JSON file")
    p_int.set_defaults(func=_cmd_integrations)

    p_peers = sub.add_parser("peers", help="Register, inspect, probe, and manage Agent Network peers")
    p_peers.add_argument("--hub-url", default="http://127.0.0.1:8787")
    pr_sub = p_peers.add_subparsers(dest="peers_cmd", required=True)
    pr_sub.add_parser("list", help="List registered network peers and online status")
    p_preg = pr_sub.add_parser("register", help="Register or update a network peer (mcp:peer/<id>)")
    p_preg.add_argument("--id", required=True, help="Peer slug (e.g. macbook, vps-hermes, gpu-box)")
    p_preg.add_argument("--name", default="", help="Human-readable label (e.g. 'MacBook Pro')")
    p_preg.add_argument("--description", default="", help="What this peer is for and when agents should use it")
    p_preg.add_argument("--traits", default="", help="Comma-separated capability traits (e.g. macos,xcode,ios-sim)")
    p_preg.add_argument("--host-os", default="", help="Host OS label (macos, linux, windows)")
    p_preg.add_argument("--harness", default="", help="Agent harness (t3-code, hermes, antigravity, codex, openclaw)")
    p_preg.add_argument("--transport", default="none", choices=["none", "http", "peer_rpc", "stdio"])
    p_preg.add_argument("--endpoint", default="", help="HTTP MCP or peer_rpc endpoint URL")
    p_preg.add_argument("--health-url", default="", help="Optional HTTP health endpoint URL")
    p_preg.add_argument("--account-id", default=None, help="Existing Vault account ID for peer auth")
    p_preg.add_argument("--auth-token-file", default="", help="Read bearer token from file and encrypt in Vault")
    p_preg.add_argument("--auth-token", default="", help="Bearer token to encrypt in Vault")
    p_preg.add_argument("--config-json", default="", help="Optional extra JSON transport config (e.g. stdio command/args)")
    p_preg.add_argument("--timeout", type=float, default=None, help="Optional per-peer RPC timeout in seconds (stored in config.timeout)")
    p_preg.add_argument("--metadata-json", default="", help="Optional public JSON metadata (projects, tailnet host, notes)")
    p_preg.add_argument("--owner-agent", default="", help="Signet agent ID allowed to send heartbeats for this peer")
    p_preg.add_argument("--ttl", type=int, default=180, help="Heartbeat freshness TTL in seconds (0 = static always-online)")
    p_preg.add_argument("--disabled", action="store_true", help="Register peer initially disabled")
    p_preg.add_argument("--mark-seen", action="store_true", help="Mark peer as seen immediately")
    p_phb = pr_sub.add_parser("heartbeat", help="Send one-shot or periodic liveness heartbeat for a peer")
    p_phb.add_argument("--id", default="", help="Peer ID (optional if agent token owns exactly one peer)")
    p_phb.add_argument("--traits", default=None, help="Optional updated comma-separated traits")
    p_phb.add_argument("--description", default=None, help="Optional updated description")
    p_phb.add_argument("--metadata-json", default="", help="Optional JSON metadata patch")
    p_phb.add_argument("--interval", type=float, default=0, help="Repeat every N seconds (0 = one-shot)")
    p_phb.add_argument("--token-file", default="", help="Agent bearer token file for /v1/network/heartbeat")
    p_phb.add_argument("--keychain", default="", help="Agent Keychain account for /v1/network/heartbeat")
    p_pprobe = pr_sub.add_parser("probe", help="Live-probe a peer's health endpoint and tool list")
    p_pprobe.add_argument("--id", required=True)
    p_ptog = pr_sub.add_parser("toggle", help="Enable or disable a network peer")
    p_ptog.add_argument("--id", required=True)
    tog_grp = p_ptog.add_mutually_exclusive_group(required=True)
    tog_grp.add_argument("--enable", action="store_true")
    tog_grp.add_argument("--disable", dest="enable", action="store_false")
    p_pacc = pr_sub.add_parser("access", help="Grant or revoke an agent's access to a peer")
    p_pacc.add_argument("--id", required=True, help="Peer ID")
    p_pacc.add_argument("--agent", required=True, help="Calling agent ID")
    acc_grp = p_pacc.add_mutually_exclusive_group(required=True)
    acc_grp.add_argument("--allow", action="store_true")
    acc_grp.add_argument("--deny", dest="allow", action="store_false")
    p_prem = pr_sub.add_parser("remove", help="Delete a registered network peer")
    p_prem.add_argument("--id", required=True)
    p_peers.set_defaults(func=_cmd_peers)

    p_acct = sub.add_parser("add-account", help="Store encrypted credentials in the Signet vault")
    p_acct.add_argument("--id", required=True)
    p_acct.add_argument("--provider", required=True)
    p_acct.add_argument("--label", default="")
    p_acct.add_argument("--auth-type", required=True, choices=["oauth2", "bearer", "api_key", "env"])
    p_acct.add_argument("--secrets-json", required=True)
    p_acct.set_defaults(func=_cmd_add_account)

    p_up = sub.add_parser("add-upstream", help="Register an integration instance (mcp:<integration>/<instance>)")
    p_up.add_argument("--integration", required=True, help="Integration manifest ID (e.g. google-gmail, github, demo-mail)")
    p_up.add_argument("--instance", default="default", help="Account/instance slug (e.g. personal, work)")
    p_up.add_argument("--transport", default="", choices=["", "builtin_demo", "http", "stdio"])
    p_up.add_argument("--config-json", default="")
    p_up.add_argument("--account-id", default=None)
    p_up.add_argument("--description", default="")
    p_up.set_defaults(func=_cmd_add_upstream)

    p_ag = sub.add_parser("create-agent", help="Create an agent with ontology grants and mint its token")
    p_ag.add_argument("--id", required=True)
    p_ag.add_argument("--name", default="")
    p_ag.add_argument("--description", default="")
    p_ag.add_argument("--grants-json", required=True)
    p_ag.add_argument("--escalation-mode", default="conversational_deny", choices=["conversational_deny", "harness_ask", "hub_hold"])
    p_ag.add_argument(
        "--assurance-tier",
        default="isolated",
        choices=["unverified", "standard", "isolated", "sandboxed_workstation", "isolated_host"],
        metavar="{unverified,standard,isolated}",
    )
    p_ag.add_argument("--no-enforce-lease", action="store_true")
    p_ag.add_argument("--store-keychain", nargs="?", const="", default=None, metavar="ACCOUNT", help="Store token in OS Keychain/DPAPI (default account: agent id) instead of printing it")
    p_ag.set_defaults(func=_cmd_create_agent)

    p_tier = sub.add_parser("set-assurance-tier", help="Set an agent's Hub protection tier (unverified | standard | isolated)")
    p_tier.add_argument("--id", required=True)
    p_tier.add_argument(
        "--tier",
        required=True,
        choices=["unverified", "standard", "isolated", "sandboxed_workstation", "isolated_host"],
        metavar="{unverified,standard,isolated}",
    )
    p_tier.set_defaults(func=_cmd_set_assurance_tier)

    p_host = sub.add_parser("export-host-key", help="Export a signing key for an isolated trusted host only")
    p_host.add_argument("--id", required=True)
    p_host.add_argument("--out", required=True, help="New private file outside agent access")
    p_host.set_defaults(func=_cmd_export_host_key)

    p_pair = sub.add_parser("pair", help="Generate a single-use pairing code so an existing agent can claim its host signing key")
    p_pair.add_argument("--id", required=True, help="Agent ID (e.g. eric-win)")
    p_pair.add_argument("--ttl-hours", type=float, default=0.25, help="Expiry in hours (default 0.25 = 15 min; max 168 = 7 days)")
    p_pair.add_argument("--hub-url", default="http://127.0.0.1:8787")
    p_pair.set_defaults(func=_cmd_pair)

    p_claim = sub.add_parser("claim-host-key", help="Claim this workstation's host signing key using a single-use pairing code")
    p_claim.add_argument("--code", required=True, help="Single-use pairing code from `agent-signet pair`")
    p_claim.add_argument("--hub-url", default="http://127.0.0.1:8787")
    p_claim.add_argument("--keychain", default="", metavar="ACCOUNT", help="Existing OS Keychain/DPAPI account holding this agent's bearer token")
    p_claim.add_argument("--token-file", default="", help="Path to existing agent bearer token file (or keychain:<account>)")
    p_claim.add_argument("--out", default="", help="Destination path for host key file (default: ~/.agent-signet/host-keys/<agent-id>.key)")
    p_claim.add_argument("--connect", action="store_true", help="Automatically wire local harness hooks + MCP config after saving the key")
    p_claim.add_argument("--harness", default="auto", choices=["auto", "antigravity", "codex", "claude", "hermes"])
    p_claim.add_argument("--guard-url", default="")
    p_claim.add_argument("--touchid-bin", default="")
    p_claim.add_argument("--touchid-tag", default="")
    p_claim.add_argument("--escalation-mode", default="conversational_deny", choices=["conversational_deny", "harness_ask", "hub_hold"])
    p_claim.set_defaults(func=_cmd_claim_host_key)

    p_own = sub.add_parser("owner-key", help="Manage Owner Touch ID keys that lock Hub policy & grants against tampering")
    p_own.add_argument("--hub-url", default="http://127.0.0.1:8787")
    p_own.add_argument("--touchid-bin", default="")
    p_own.add_argument("--touchid-tag", default="")
    o_sub = p_own.add_subparsers(dest="owner_cmd", required=True)
    o_sub.add_parser("status", help="Show enrolled Owner Touch ID keys and policy-lock status")
    p_oenr = o_sub.add_parser("enroll", help="Enroll an Owner Secure Enclave P-256 public key on the Hub")
    p_oenr.add_argument("--pubkey-hex", default="", help="Uncompressed P-256 pubkey hex (if omitted, reads from signet-touchid init)")
    p_oenr.add_argument("--label", default="Owner Touch ID")
    p_own.set_defaults(func=_cmd_owner_key)

    p_apol = sub.add_parser("admin-policy", help="Perform Touch ID-signed Hub policy mutations (grants, tiers, policy sealing)")
    p_apol.add_argument("--hub-url", default="http://127.0.0.1:8787")
    p_apol.add_argument("--touchid-bin", default="")
    p_apol.add_argument("--touchid-tag", default="")
    ap_sub = p_apol.add_subparsers(dest="policy_cmd", required=True)
    p_aseal = ap_sub.add_parser("seal", help="Cryptographically seal an agent's current policy row with Owner Touch ID")
    p_aseal.add_argument("--id", required=True)
    p_atier = ap_sub.add_parser("set-tier", help="Set an agent's protection tier with Owner Touch ID approval + seal")
    p_atier.add_argument("--id", required=True)
    p_atier.add_argument("--tier", required=True, choices=["unverified", "standard", "isolated", "sandboxed_workstation", "isolated_host"], metavar="{unverified,standard,isolated}")
    p_agr = ap_sub.add_parser("set-grants", help="Replace an agent's grants JSON with Owner Touch ID approval + seal")
    p_agr.add_argument("--id", required=True)
    p_agr.add_argument("--grants-json", required=True)
    p_cl = ap_sub.add_parser("list-cron-mandates", help="List Owner-Sealed Standing Cron Mandates")
    p_cl.add_argument("--agent", default="")
    p_cs = ap_sub.add_parser("set-cron-mandate", help="Create or update an Owner-Sealed Standing Cron Mandate with Touch ID")
    p_cs.add_argument("--agent", required=True)
    p_cs.add_argument("--job-id", required=True)
    p_cs.add_argument("--name", default="")
    p_cs.add_argument("--instruction", required=True)
    p_cs.add_argument("--allowed-tool", action="append", required=True, help="Concrete tool or integration:tool pattern (repeatable)")
    p_cs.add_argument("--max-writes", type=int, default=25)
    p_cs.add_argument("--expires-in-days", type=int, default=0)
    p_cs.add_argument("--disabled", action="store_true")
    p_cd = ap_sub.add_parser("delete-cron-mandate", help="Revoke an Owner-Sealed Standing Cron Mandate with Touch ID")
    p_cd.add_argument("--mandate-id", required=True)
    p_apol.set_defaults(func=_cmd_admin_policy)

    p_rot = sub.add_parser("rotate-token", help="Rotate an existing agent's bearer token (revoking the prior token immediately)")
    p_rot.add_argument("--id", required=True)
    p_rot.add_argument("--store-keychain", nargs="?", const="", default=None, metavar="ACCOUNT", help="Store rotated token directly in OS Keychain/DPAPI (default account: agent id)")
    p_rot.set_defaults(func=_cmd_rotate_token)

    p_tok = sub.add_parser("token", help="Store, check, or delete agent tokens in OS Keychain (macOS), DPAPI (Windows), or libsecret (Linux)")
    t_sub = p_tok.add_subparsers(dest="token_cmd", required=True)
    p_tstore = t_sub.add_parser("store", help="Store an agent token in the OS credential store")
    p_tstore.add_argument("--account", default=DEFAULT_ACCOUNT, help="Credential store account label (e.g. agent id)")
    p_tstore.add_argument("--from-file", default="", help="Read token from an existing plaintext file (otherwise reads stdin)")
    p_tstore.add_argument("--delete-source", action="store_true", help="Delete the --from-file plaintext token after storing safely")
    p_tstat = t_sub.add_parser("status", help="Show active OS credential store backend and whether an account token is stored")
    p_tstat.add_argument("--account", default=DEFAULT_ACCOUNT)
    p_tdel = t_sub.add_parser("delete", help="Remove a stored agent token from the OS credential store")
    p_tdel.add_argument("--account", default=DEFAULT_ACCOUNT)
    p_tok.set_defaults(func=_cmd_token)

    p_guard = sub.add_parser("guard", help="Run or manage the Codex-style local guardian daemon")
    p_guard.add_argument("--guard-url", default="http://127.0.0.1:8788")
    g_sub = p_guard.add_subparsers(dest="guard_cmd", required=True)
    p_gserve = g_sub.add_parser("serve", help="Run the local guardian HTTP daemon on 127.0.0.1:8788")
    p_gserve.add_argument("--host", default="127.0.0.1")
    p_gserve.add_argument("--port", type=int, default=8788)
    p_gserve.add_argument("--judge-provider", default="")
    p_gserve.add_argument("--judge-model", default="")
    p_gserve.add_argument("--hub-url", default="", help="Optional Signet Hub URL for async Local Guard telemetry forwarding")
    p_gserve.add_argument("--keychain", default="", help="OS Keychain/DPAPI account name for Hub telemetry forwarding")
    p_gserve.add_argument("--token-file", default="", help="0600 agent token file for Hub telemetry forwarding")
    g_sub.add_parser("status", help="Check running local guard daemon health")
    g_sub.add_parser("judge-show", help="Show active local guard judge and available providers")
    p_gjset = g_sub.add_parser("judge-set", help="Hot-swap local guard judge provider/model")
    p_gjset.add_argument("--provider", required=True)
    p_gjset.add_argument("--model", default="")
    g_sub.add_parser("mcp-list", help="List user-whitelisted local MCP servers in guard.json")
    p_gmallow = g_sub.add_parser("allow-mcp", help="Whitelist a trusted local MCP server for <1ms Stage A auto-approval")
    p_gmallow.add_argument("server", help="MCP server name (e.g. pique-world)")
    p_gmdis = g_sub.add_parser("disallow-mcp", help="Remove an MCP server from guard.json allowlist")
    p_gmdis.add_argument("server", help="MCP server name to remove")
    p_gtel = g_sub.add_parser("telemetry", help="Show recent Local Guard blocks/denials telemetry")
    p_gtel.add_argument("--limit", type=int, default=50)
    p_guard.set_defaults(func=_cmd_guard)

    p_fb = sub.add_parser("feedback", help="Inspect agent-reported MCP feedback and run local Patterns digests")
    p_fb.add_argument("--hub-url", default="http://127.0.0.1:8787")
    fb_sub = p_fb.add_subparsers(dest="feedback_cmd", required=True)
    p_fblist = fb_sub.add_parser("list", help="List agent feedback entries and recent search-miss/error stats")
    p_fblist.add_argument("--status", default="open", choices=["open", "all", "resolved", "dismissed"])
    p_fblist.add_argument("--limit", type=int, default=50)
    p_fbres = fb_sub.add_parser("resolve", help="Mark a feedback entry resolved, dismissed, or open")
    p_fbres.add_argument("id", help="Feedback ID (e.g. fb_...)")
    p_fbres.add_argument("--status", default="resolved", choices=["resolved", "dismissed", "open"])
    p_fbres.add_argument("--note", default="", help="Optional resolution note")
    p_fbdig = fb_sub.add_parser("digest", help="Cluster feedback, search misses, and errors into actionable MCP fixes")
    p_fbdig.add_argument("--days", type=int, default=14, help="Lookback window in days (default 14)")
    p_fbdig.add_argument("--no-llm", action="store_true", help="Use deterministic clustering without calling the judge LLM")
    p_fbdig.add_argument("--include-guard", action="store_true", help="Merge Local Guard friction events from --guard-url / local file")
    p_fbdig.add_argument("--guard-url", default="http://127.0.0.1:8788")
    p_fb.set_defaults(func=_cmd_feedback)

    p_box = sub.add_parser("box", help="Run an isolated dangerous-mode harness container behind the Host Prompt Proxy & MCP Bridge")
    p_box.add_argument("--harness", required=True, choices=["antigravity", "codex"])
    p_box.add_argument("--image", default="agent-signet-box:latest")
    p_box.add_argument("--workspace", default="")
    p_box.add_argument("--state-dir", default="")
    p_box.add_argument("--hub-url", default="http://127.0.0.1:8787")
    p_box.add_argument("--keychain", default="")
    p_box.add_argument("--token-file", default="")
    p_box.add_argument("--host-key-file", default="")
    p_box.add_argument("harness_args", nargs=argparse.REMAINDER, help="Extra arguments forwarded to agy acp or codex app-server inside the container")
    p_box.set_defaults(func=_cmd_box)

    p_conn = sub.add_parser("connect", help="Auto-discover and wire Agent Signet MCP + hooks into local harnesses")
    p_conn.add_argument("--harness", default="auto", choices=["auto", "antigravity", "codex", "claude", "hermes"])
    p_conn.add_argument("--token-file", default="", help="Path to 0600 agent bearer token file (or keychain:<account>)")
    p_conn.add_argument("--keychain", default="", metavar="ACCOUNT", help="Read agent token from OS Keychain/DPAPI under ACCOUNT (no plaintext file on disk)")
    p_conn.add_argument("--hub-url", default="http://127.0.0.1:8787")
    p_conn.add_argument("--guard-url", default="", help="Optional Local Guard URL (e.g. http://127.0.0.1:8788)")
    p_conn.add_argument("--host-key-file", default="", help="Path to 0600 host HMAC signing key file (enables signed intent ledger hooks)")
    p_conn.add_argument("--touchid-bin", default="", help="Path to native signet-touchid binary for out-of-band hard-confirm approval")
    p_conn.add_argument("--touchid-tag", default="", help="Secure Enclave key tag passed to signet-touchid (e.g. io.agent-signet.touchid.laptop)")
    p_conn.add_argument("--gemini-dir", action="append", default=[], help="Extra Antigravity --gemini-dir path(s) to wire")
    p_conn.add_argument("--escalation-mode", default="conversational_deny", choices=["conversational_deny", "harness_ask", "hub_hold"])
    p_conn.add_argument("--direct", action="store_true", help="Wire Direct MCP instead of Code Mode (default: Code Mode)")
    p_conn.set_defaults(func=_cmd_connect)

    p_hook = sub.add_parser("init-hook", help="Print harness hook configuration snippet")
    p_hook.add_argument("harness", choices=["claude", "codex", "antigravity", "hermes", "openclaw"])
    p_hook.add_argument("--hub-url", default="http://127.0.0.1:8787")
    p_hook.set_defaults(func=_cmd_init_hook)

    parsed = parser.parse_args(argv)
    return int(parsed.func(parsed))


if __name__ == "__main__":
    raise SystemExit(main())
