# Contributing to Agent Signet

Read [AGENTS.md](AGENTS.md) before making changes — it defines the security invariants, layering boundaries, and extension contracts for integration manifests, stdio MCP servers, and Alignment Judge providers.

## Local Verification

Structural invariants (zero runtime deps, core-to-adapter layering, manifest schema & `hard_confirm` keys, MCP server `readOnlyHint` annotations, judge provider parity, adapter read-only subsets, and doc links) are enforced by `scripts/check-agent-guidance.py` and `tests/test_repo_invariants.py`:

```bash
python3 scripts/check-agent-guidance.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -v
```
