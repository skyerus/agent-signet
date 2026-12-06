# Contributing to Agent Signet

Thank you for your interest in contributing to **Agent Signet**!

## Core Principles

1. **Zero external runtime dependencies in core:** The Hub, Local Guard, hooks, and Code Mode bridge run on Python 3.11+ standard library only (`pillow` is strictly optional for crosshair + zoom crop overlays in `browser.py`).
2. **Secretless agents & fail-closed security:** Agents must never see raw OAuth tokens, API keys, or vault files. Any unverified or unreachable alignment check must fail closed (`ask` or `deny`), never silently `allow`.
3. **Strict separation of trusted vs. untrusted inputs:** Only human-authored `USER_EXPLICIT` messages establish intent. Webpage screenshots, DOM snapshots, and tool outputs must always be treated as untrusted observations.
4. **Harness-agnostic contracts:** Shared policy, leases, and judging live in `src/agent_signet/`; harness-specific wiring belongs in thin adapters under `adapters/`.

## Running Tests Locally

```bash
# Core zero-dependency test suite
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Adding a Built-In Integration Manifest

Add a JSON manifest under `integrations/<integration-id>.json` (following existing files like `integrations/github.json`) with:
- `id`, `display_name`, `description`
- `default_transport` (`http` or `stdio`)
- `plain_english_guidance` describing what reads vs. writes mean for the Alignment Judge
- Optional `hard_confirm_tools` for irreversible actions

## Adding a Judge Provider or Harness Adapter

- **Judge providers** live in `src/agent_signet/alignment.py` (`SUPPORTED_PROVIDERS` + `AlignmentJudge._call_*`). Support optional `images` and `grounding` parameters cleanly.
- **Harness adapters** live in `adapters/` (`pretool_hook.py`, `posttool_hook.py`, `codemode_bridge.py`, `hermes/`, `openclaw/`). Keep hooks fast and zero-dependency.
