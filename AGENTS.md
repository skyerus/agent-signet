# Agent Signet (`AGENTS.md`)

Self-hosted credential vault, RBAC gateway, and conversation-grounded Alignment Judge.

## Verification

```bash
python3 scripts/check-agent-guidance.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Security & Architecture Rules

- **Zero runtime deps:** `src/agent_signet/`, `adapters/`, `scripts/` use Python 3.11+ stdlib only (`PIL`, `cryptography`, `hermes_cli` optional in `try/except`).
- **Secretless & scrubbed:** Never expose Vault secrets, OAuth tokens, host keys, or admin tokens in envs, mounts, outputs, logs, or errors; scrub secrets from upstream errors.
- **Fail closed:** Unverified intent, bad JSON/payloads, missing creds, validation ambiguity, or unreachable Hub/Judge must return `deny`, `ask`, or `escalate` — never `allow`.
- **Trusted vs. untrusted:** Authorize only from host-verified `USER_EXPLICIT` ledger entries and owner-sealed `trusted_user_rules`. Put DOM, screenshots, tool outputs, and repo files under `untrusted_environment_observation`; isolate browser judge sessions from MCP sessions.
- **Ops & layering:** Never open `:8787` in an agent browser; upgrade Hub before adapters; keep `enforce_lease=True`. Put shared logic in `src/agent_signet/`; keep `adapters/` thin and fast (exit early, bounded tail reads).

## Extension Contracts

- **Manifests (`integrations/<id>.json`):** Stem == `id`; require `display_name`, `description`, `default_transport` (`http`/`stdio`), `plain_english_guidance`, and exact key `hard_confirm` (list of tool names, not a `*_tools` key).
- **Stdio MCP servers (`src/agent_signet/servers/*_mcp.py`):** JSON-RPC 2.0 over stdio (ignore notifications without `id`), explicit boolean `annotations.readOnlyHint` (+ explicit `destructiveHint` on writes) and `inputSchema`, Vault env creds, `HTTPConnectionPool`, dot-free ID & scheme/loopback URL checks.
- **Judge providers (`alignment.py`):** Sync `SUPPORTED_PROVIDERS`, offline `detect_available_providers()`, `JudgeConfig.from_parts()`/`from_env()`, `evaluate()`, `_call_*()` (`images`, `grounding`, `trusted_user_rules`), `complete_json()`; record usage; cache `allow`-only verdicts; reset default `base_url` on cross-provider hot-swap (`server.py`/`guard.py` under `_config_lock`) unless explicit `base_url` is set.
