<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
  <img alt="Agent Signet" src="assets/logo-dark.svg" width="242">
</picture>

[![CI](https://github.com/skyerus/agent-signet/actions/workflows/ci.yml/badge.svg)](https://github.com/skyerus/agent-signet/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-363638?style=flat-square&labelColor=141415)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-363638?style=flat-square&labelColor=141415)
![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-363638?style=flat-square&labelColor=141415)

**Self-hosted credential vault and conversation-grounded alignment judge for AI agents.**

Connect your accounts once, keep every agent sandbox secretless, and judge every write against what you actually said. Works across Antigravity, Codex, Claude Code, Hermes, OpenClaw, and T3 Code.

[Demo](https://youtu.be/YfYD4s726bM) · [Quickstart](#quickstart) · [Pillars](#the-three-pillars) · [Architecture](#architecture) · [Control Plane](#web-control-plane) · [Tests](#running-tests)

<a href="https://youtu.be/YfYD4s726bM">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <img alt="Watch the 42-second Agent Signet demo" src="assets/demo-video.png">
  </picture>
</a>

---

## Why Agent Signet

Running multiple coding and autonomous agents across laptops, containers, and remote servers creates three recurring failure modes:

| Failure mode | Problem | What Agent Signet does |
|---|---|---|
| **Lock-in** | Hosted connectors tie Gmail, Calendar, and GitHub to a single model vendor and client. | One self-hosted Hub serves every harness you run. |
| **Credential sprawl** | Repeating OAuth per harness leaves plaintext tokens inside sandboxes that execute code and bloats every turn with hundreds of MCP tool schemas. | An encrypted Vault holds all credentials, and Code Mode exposes **3 tools** instead of 150+ schemas. |
| **Approval fatigue** | Static rules (*"always prompt on `send_email`"*) interrupt you even after you typed *"email Alex about Friday"*. Custom LLM proxies break on consumer subscriptions. | A subscription-native Alignment Judge evaluates each write against verified user messages. |

---

## The three pillars

### 01 · Encrypted vault, account RBAC, and Code Mode

- **Secretless sandboxes.** Connect Gmail, GitHub, FreeAgent, Supabase, Netlify, Porkbun, Search Console, Analytics, or any custom MCP server once. The Hub handles OAuth2 auto-refresh (HTTP Basic, form body, and RFC 9728 discovery), `env_map` injection for npm/uvx MCP servers, and Hub-only `0600` `secret_files`.
- **OS-native agent token storage.** Agent-to-Hub bearer tokens live in macOS Keychain (`security`), Windows DPAPI (`CryptProtectData`), desktop Linux `secret-tool`, or Linux `systemd-creds` (`LoadCredentialEncrypted=` / `$CREDENTIALS_DIRECTORY` in-memory tmpfs) with zero plaintext token files on disk, plus instant rotation (`agent-signet rotate-token` / `POST /admin/api/agents/<id>/rotate`).
- **Binary per-account RBAC.** Grant `{"integration": "google-gmail", "instance": "work"}` and the agent sees only that account's tools. `personal` stays invisible, and ungranted accounts fail closed.
- **3-tool Code Mode** (`adapters/codemode_bridge.py`) exposes `signet_search`, `signet_execute`, and `signet_feedback` in place of raw upstream schemas. `tools/list` reads a SQLite-backed `GET /v1/toc` without waiting on slow upstreams. Multi-step reads execute in an AST-guarded, secretless Python sandbox, and each mutating `signet.call(...)` inside it is judged with its concrete runtime arguments. Optional `intent` telemetry and `signet_feedback` feed a local **Patterns digest** (`agent-signet feedback digest`) without sending payloads to third-party tracing clouds (and are strictly isolated from the Alignment Judge).

### 02 · Alignment judge, 30-second leases, and `conversational_deny`

- **Authenticated user intent.** The Hub requires a [trusted host](#verifying-user-intent) to sign the conversation evidence before a write can go to the alignment judge. An agent token alone cannot vouch for a user request.
- **Single-use 30-second leases.** Approvals mint a lease bound to the exact agent, tool URI, and arguments. Replays or modified arguments fail.
- **`conversational_deny` by default.** Instead of a blind approval modal, the Hub blocks ambiguous writes and returns a structured reason instructing the agent to confirm the account, tool, and parameters in chat. When you reply *"yes"*, the judge matches that confirmation to its prior denial and lets the retry pass. `harness_ask` and `hub_hold` (Web Control Plane queue) remain configurable per agent.
- **Subscription-native and hot-swappable.** Supports `agy-cli` (persistent warm `agy acp` worker with stateful per-conversation and surface-isolated browser session pools), `codex-cli`, `claude-cli`, `ollama`, and `openai` / `anthropic` / `gemini` API keys. Switch live without restarting.

### 03 · Multimodal browser and computer-use judge

- **Grounded in trusted runtime state.** For `chrome_devtools` and `cua-driver` (`trycua/cua`), `adapters/posttool_hook.py` resolves element `uid` / `element_token` / `ref` to `{role, name}` and window or page URL directly from the MCP server's own snapshot output (`take_snapshot`, `list_pages`, `get_window_state`, `get_browser_state`), never trusting agent self-reports.
- **Pixel-level grounding.** For coordinate-based computer-use actions (`click`, `drag`, `chrome_input`, `cua_desktop`), the trusted driver pushes a fresh screenshot. On coordinate clicks or drags, `BrowserJudgeEngine` draws a high-contrast crosshair and a 2.5x zoom crop at `[x, y]`, sends it to the multimodal judge, and mints a single-use lease bound to exact args and `capture_sha256`.
- **Three-tier policy.** Observations pass at 0 ms. Sensitive file uploads, cookie/storage exfiltration, clipboard access, and ungrounded batch scripts (`run_script`, `run_steps`) hit hard rails. State-changing actions route to the grounded judge (~2 s), treating page DOM, accessibility trees, and pixels as untrusted.

---

## Two tiers, one judge engine

Run everything on a single workstation, or host the Hub on a Linux server so both interactive and headless agents share one encrypted Vault.

| | **Signet Hub** (`agent-signet serve`) | **Local Guard** (`agent-signet guard`, optional) |
|---|---|---|
| **Bind address** | `127.0.0.1:8787` | `127.0.0.1:8788` |
| **Runs on** | Localhost or any Linux server (`systemd` / container) | Developer workstation (`LaunchAgent` or background daemon) |
| **Protects** | External accounts over MCP: Vault, RBAC, Code Mode, 30 s leases | Remote shell commands (`ssh`, `scp`, `rsync`) and local browser tools |
| **Fast path** | `/v1/toc` account ToC; read-only tools pass silently | Stage A: deterministic, ~0-100 ms, zero LLM |
| **Judged calls** | Every mutating account call | Stage B: boundary-crossing calls only |
| **Escalation** | `conversational_deny` (default), `harness_ask`, `hub_hold` | Conversational deny, user confirmation in chat, retry via prior-denial memory |

> [!NOTE]
> With `SIGNET_GUARD_REMOTE_ONLY=1`, ordinary local development commands pass through at 0 ms to your harness's native sandbox and permission rules. The Local Guard only invokes the judge for remote host commands (`ssh`, `scp`, `sftp`, remote `rsync`, plus any custom regex in `SIGNET_REMOTE_CMD_PATTERN`) and browser or computer-use tools.

---

## Architecture

![Agent Signet architecture diagram showing interactive harnesses routing remote shell and browser calls to the optional Local Guard on port 8788, account calls through the Code Mode bridge to the Signet Hub on port 8787 (localhost or remote server), headless agents connecting with 0600 tokens, and the Hub managing the encrypted Vault, RBAC, Code Mode, leases, and upstream accounts behind one shared Alignment Judge engine.](assets/architecture.svg)

### Integration ontology: `mcp:<integration>/<instance>:<tool>`

```text
mcp:google-gmail/personal:send_email
mcp:google-gmail/work:list_messages
mcp:github/acme:create_pull_request
mcp:freeagent/company:list_invoices
mcp:supabase/staging:list_tables
```

Built-in capability manifests live in `integrations/` (covering Google Workspace/Gmail/Calendar/Drive/Colab/Analytics/Search Console/Play/Veo, YouTube, Instagram, ElevenLabs, GitHub, FreeAgent, Supabase, Netlify, Porkbun, Sentry, Slack, Linear, Xcode, Peer, and `demo-mail`). Add private manifests in `~/.agent-signet/integrations/<id>.json` or via `agent-signet integrations add ./my-app.json`. Built-in zero-dependency stdio MCP servers live in `src/agent_signet/servers/` (**Google Workspace**, **Gmail**, **Google Play**, **YouTube**, **Instagram**, **FreeAgent**, **Google Veo 3.1**, **ElevenLabs TTS**, and Seatbelt-wrapped **Xcode**).

---

## Web Control Plane

Open **`http://localhost:8787/`** in your **personal browser** (never in an agent-controlled browser) and connect with your mode-`0600` `admin.token`. On a shared computer, choose **Hub → Disconnect** when you finish.

**Approvals** opens first. For an agent configured with `hub_hold`, review the agent, tool, parameters and reason. **Approve** or **Deny** applies to that request only. **Request details** shows the request ID and exact arguments.

- **Activity** shows recent decisions. Expand an entry for the reason, event type, tier and latency.
- **Agents** lets you review account access, edit grants, switch protection tiers (`unverified` / `standard` / `isolated`), enroll an **Owner Touch ID Passkey** (`+ Enroll Touch ID Passkey`), seal policies against direct SQLite tampering (`policy_sig_hex`), and revoke tokens.
- **Add account** connects OAuth2 PKCE or API-key accounts to the encrypted vault.
- **Hub** includes the overview, integrations, network, **Feedback** (agent-reported MCP friction + local Patterns digest), browser sessions and alignment judge. Switch providers or test a judge without restarting the hub.
- **Agent network peers (`mcp:peer/<id>`).** Register remote workstations, VMs, or specialist agents with capability traits (`macos`, `xcode`, `ios-sim`, `gpu`), live heartbeat status, and one-click per-agent access toggles. Authorized agents discover online peers by trait through `signet_search` or `signet.peers()` and invoke `peer_rpc` / HTTP MCP bridges through Signet's existing RBAC and Alignment Judge.

```bash
agent-signet peers register \
  --id macbook --name "MacBook Pro" \
  --traits macos,xcode,ios-sim --host-os macos --harness t3-code \
  --transport peer_rpc --endpoint http://127.0.0.1:8791/rpc \
  --health-url http://127.0.0.1:8791/health --auth-token-file ~/.t3-bridge.token \
  --owner-agent laptop-agent --mark-seen

agent-signet peers access --id macbook --agent vps-agent --allow
```

---

## Quickstart

**1. Install.** Requires Python 3.11+ with zero external runtime dependencies.

```bash
pip install --no-build-isolation --no-deps -e .
```

**2. Start the Hub locally.**

```bash
# Loopback-only by default; Web Control Plane at http://127.0.0.1:8787/
agent-signet serve --host 127.0.0.1 --port 8787 --seed-demo
```

**3. Create a scoped agent and wire your harnesses.**

```bash
agent-signet create-agent \
  --id dev-agent \
  --name "Developer Agent" \
  --grants-json '[{"integration": "github", "instance": "personal"}, {"integration": "google-gmail", "instance": "work"}]' \
  --store-keychain

# Auto-discover installed harnesses using the OS Keychain / DPAPI token (zero plaintext token files on disk):
agent-signet connect \
  --harness auto \
  --keychain dev-agent \
  --hub-url http://127.0.0.1:8787
```

On macOS this stores the agent token in Keychain (`security`), on Windows in user-bound DPAPI (`CryptProtectData`), on desktop Linux in `secret-tool`, and on headless Linux servers in `systemd-creds` (`LoadCredentialEncrypted=` / `$CREDENTIALS_DIRECTORY`, with a mode-`0600` `--token-file` fallback where systemd credentials aren't available). Rotate an agent token anytime with `agent-signet rotate-token --id dev-agent --store-keychain`.

### Verifying user intent

**Upgrade the Hub first, then the adapters.** Keep lease enforcement enabled. Existing agent tokens still allow permitted reads. Without authenticated intent, the Hub denies writes by default and records `unverified_intent` in the audit log.

Agent Signet authenticates conversations via an **append-only, SHA-256-chained Conversation Ledger** (`/v1/intent/append`, `/v1/intent/close-turn`, `/v1/intent/link-subagent`) and per-agent **protection tiers** (`unverified` → `standard` → `isolated`):

- **`unverified` (reads only):** No host signing key provisioned; permitted reads pass, and all automatic writes route to `hub_hold` or fail closed.
- **`standard` (workstation — host-signed intent + hardware confirmation on high-impact actions):** Routine aligned writes run automatically against the signed ledger; `hard_confirm` and MCP `destructiveHint: true` actions require out-of-band confirmation — either via **macOS Touch ID / Secure Enclave** (`tools/touchid-signer/build.sh` + `/v1/touchid/verify` pure-Python P-256 verification) or `hub_hold` in the Web Control Plane.
- **`isolated` (strongest — OS/container boundary between agent and host signing key):**
  - **Local Mac/Linux (`agent-signet box`):** Run unmodified `agy acp` or `codex app-server` in full dangerous mode inside an isolated Docker container (`deploy/box/Dockerfile`) behind the host-side **Prompt Proxy** and **Host MCP Bridge** (`src/agent_signet/box.py`, `adapters/box_mcp_shim.py`). Zero Signet tokens or host keys enter the container; every human prompt is signed on the host before crossing into the container, and turns close on completion.
  - **Linux VPS (`deploy/vps-isolate.sh`):** Split services across `signet-host` (holds `systemd-creds` tokens and host keys via `SIGNET_HOST_KEY_CREDENTIAL` in `$CREDENTIALS_DIRECTORY`, owns gateway ingress) and unprivileged `agent-exec` (workspace shell execution via `bwrap`).
  - **Native iOS builds (`integrations/xcode-local.json`):** Containerized agents call `agent_signet.servers.xcode_mcp` on the host, which runs bare-metal `xcodebuild` and `xcrun simctl` inside macOS Seatbelt with zero compile overhead while blocking `~/.ssh`, Keychain, harness configs, and `127.0.0.1`.

Run these commands on the Hub as its operator to configure an agent's tier and pair a workstation host key (single-use, time-bounded, double-locked with the agent's existing bearer token):

```bash
# On the Hub: set protection tier and mint a single-use pairing code (e.g. 48h TTL)
agent-signet set-assurance-tier --id dev-agent --tier standard
agent-signet pair --id dev-agent --ttl-hours 48 --hub-url http://127.0.0.1:8787

# On the workstation (macOS/Linux/Windows): claim host key (0600 / user-only ACL) and wire hooks automatically
python3 -m agent_signet claim-host-key \
  --code sgp_... \
  --keychain dev-agent \
  --hub-url http://127.0.0.1:8787 \
  --connect

# Or export directly for isolated hosts / systemd-creds
agent-signet export-host-key --id dev-agent --out /secure/handoff/dev-agent.key
```

Deliver the key through a secret store (`SIGNET_HOST_KEY_FILE` or Linux `SIGNET_HOST_KEY_CREDENTIAL` in `$CREDENTIALS_DIRECTORY`). Keep it out of agent shells, workspaces, containers, and tool arguments. Rotating the agent token invalidates the host key.

#### Hardening workstations and remote Hub servers

- **macOS Touch ID for `hard_confirm` & destructive writes (`standard` tier):**
  ```bash
  ./tools/touchid-signer/build.sh ~/.local/bin/signet-touchid
  ~/.local/bin/signet-touchid init --tag io.agent-signet.touchid.laptop
  # Register the printed pubkey_hex via POST /admin/api/agents/<id>/touchid-keys, then wire hooks + Touch ID:
  agent-signet connect --harness auto --keychain dev-agent \
    --host-key-file ~/.agent-signet/host-keys/dev-agent.key \
    --touchid-bin ~/.local/bin/signet-touchid --touchid-tag io.agent-signet.touchid.laptop
  ```
- **Owner Policy Lock (CLI & Browser):** Enroll your browser Passkey at `http://localhost:8787` (**+ Enroll Touch ID Passkey**) or via `agent-signet owner-key enroll`, then make CLI policy edits with `agent-signet admin-policy (seal|set-tier|set-grants)`.
- **Containerized `isolated` workstations (`agent-signet box`):** Build `deploy/box/Dockerfile` (`docker build -t agent-signet-box:latest -f deploy/box/Dockerfile .`) and launch drop-in `agent-signet box --harness antigravity|codex --keychain <id> --host-key-file <key> -- ...` sessions. Pair with `python3 -m agent_signet.servers.xcode_mcp` (`integrations/xcode-local.json`) for Seatbelt-wrapped bare-metal Xcode/Simulator builds.
- **VPS control plane split (`ops@vps` + hardware-gated `root` SSH):** Keep Signet (`/opt/agent-signet`, `/var/lib/agent-signet`, `/etc/credstore.encrypted`, `agent-signet.service`) root-only while giving agents an unprivileged `ops` account for non-Signet app services via `OPS_SSH_PUBKEY="..." bash deploy/vps-split-ops.sh`. On macOS, store your `root` SSH key in the Apple Silicon Secure Enclave with [Secretive](https://github.com/maxgoedjen/secretive) (`brew install --cask secretive`) so every `root` SSH login requires a physical Touch ID tap.

#### Automatic judging in T3 Code, Antigravity, and Codex

With a protected host or `agent-signet box`, the configured judge compares each proposed write against the complete append-only conversation ledger (including mid-turn steering and corrections; subagent sessions inherit their root human conversation and can never forge new human prompts).

- **Codex:** `UserPromptSubmit` (`adapters/intent_hook.py`) records initial and mid-turn prompts; `PreToolUse` injects a single-use `_signet_ticket` via `updatedInput`. If Code Mode bypasses `PreToolUse`, `codex_intent.py` verifies the active session and rejects non-interactive `exec` and `subAgent` sources.
- **Antigravity:** `PreInvocation` (`adapters/intent_hook.py`) records `USER_EXPLICIT` prompts and links child subagents; `PreToolUse` injects a single-use `_signet_ticket` via `overwrite` (supporting both eager `mcp_agent-signet_signet_execute` and lazy `call_mcp_tool`).

Run `SIGNET_TEST_CODEX=1 PYTHONPATH=src python3 -m unittest discover -s tests -p test_host_auth.py` to exercise the installed Codex client.

**4. Switch judges without a restart.**

```bash
agent-signet judge show
agent-signet judge set --provider claude-cli
agent-signet judge set --provider ollama --model qwen3:4b
agent-signet judge test
```

**5. Optional: run Local Guard or host the Hub remotely.**

```bash
# Workstation Local Guard daemon (macOS LaunchAgent + hooks using Keychain)
SIGNET_TOKEN_KEYCHAIN=dev-agent ./deploy/install-mac-guard.sh

# Or run directly on Linux/macOS
agent-signet guard serve --host 127.0.0.1 --port 8788

# On a Linux VPS: deploy a git-archive release while preserving persistent mcp-node binaries
git archive --format=tar origin/main | ssh root@your-server.example.com '/opt/agent-signet/deploy/vps-deploy.sh --tar-stdin'

# On a Linux VPS: migrate Hermes profile tokens to systemd LoadCredentialEncrypted=
./deploy/install-linux-systemd-creds.sh

# Optional: forward a remote systemd-hosted Hub over SSH
SIGNET_SSH_HOST=user@your-server.example.com ./deploy/ssh-tunnel.sh
```

---

## Deployment templates (`deploy/`)

| File | Purpose |
|---|---|
| [Deploying Signet from chat](deploy/release.md) | Independent release controller guide: checks production changes against your conversation, verifies the exact commit, and rolls back a failed startup ([`release.py`](deploy/release.py), [`activate-signet.py`](deploy/activate-signet.py), [`publish_verified.py`](deploy/publish_verified.py)). |
| [`agent-signet.service`](deploy/agent-signet.service) | Generic `systemd` unit for self-hosting the Hub on `127.0.0.1:8787`. |
| [`box/Dockerfile`](deploy/box/Dockerfile) | ARM64/x64 container image with `agy` and `codex` CLIs plus zero-secret `box_mcp_shim.py` for `agent-signet box`. |
| [`install-linux-systemd-creds.sh`](deploy/install-linux-systemd-creds.sh) | Migrates VPS Hermes profile tokens into `systemd-creds` (`LoadCredentialEncrypted=`) and removes plaintext `signet.token` files. |
| [`install-mac-guard.sh`](deploy/install-mac-guard.sh) | Generic macOS LaunchAgent installer (`127.0.0.1:8788`), harness hooks, and baseline Layer 1 permission rails. |
| [`ssh-tunnel.sh`](deploy/ssh-tunnel.sh) | Parameterized SSH local-forward helper (`SIGNET_SSH_HOST`) for connecting to a remotely hosted Hub. |
| [`vps-deploy.sh`](deploy/vps-deploy.sh) | Atomic VPS Hub code-tree deployer that relocates/preserves `mcp-node` (`/opt/agent-signet-mcp-node` symlinked into `/opt/agent-signet/mcp-node`), verifies `mcp-server-supabase`, `netlify-mcp`, and `porkbun-mcp` before and after swap, restarts services, and checks `/healthz`. |
| [`vps-isolate.sh`](deploy/vps-isolate.sh) | Two-user Linux isolation (`signet-host` + `agent-exec` + `bwrap`) for `isolated`-tier VPS agents. |
| [`vps-split-ops.sh`](deploy/vps-split-ops.sh) | Splits general VPS app ops (`ops` user + scoped `sudoers`) away from root-only Agent Signet control plane directories and service. |

---

## Running tests

The zero-dependency unit and end-to-end test suite covers the Hub, Vault, RBAC, Conversation Ledger, protection tiers, host-key pairing, Touch ID / WebAuthn Passkey policy sealing, `agent-signet box`, Seatbelt Xcode MCP, leases, Code Mode, Local Guard, browser judge, OS Keychain/DPAPI and `systemd-creds`, built-in stdio MCP servers, repo invariants, and Web Control Plane. See [AGENTS.md](AGENTS.md) and [CONTRIBUTING.md](CONTRIBUTING.md) for contributor invariants:

```bash
python3 scripts/check-agent-guidance.py
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

Apache-2.0 · Self-hosted · Your credentials stay with you.
