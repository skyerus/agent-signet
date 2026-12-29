"""Advance the controller's private CI ref after a successful main push. Run as the publisher."""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys

REPO = "skyerus/agent-signet"


def github(route):
    conn = http.client.HTTPSConnection("api.github.com", timeout=10)
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "signet-release-publisher"}
    if token := os.environ.get("SIGNET_CI_TOKEN"):
        headers["Authorization"] = "Bearer " + token
    try:
        conn.request("GET", f"/repos/{REPO}/actions/{route}", headers=headers)
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"CI lookup failed ({response.status})")
        return json.loads(response.read(4_000_000))
    finally:
        conn.close()


def verified(sha):
    runs = github(f"workflows/ci.yml/runs?branch=main&event=push&head_sha={sha}&per_page=1")
    if not runs["workflow_runs"]:
        return False
    run = runs["workflow_runs"][0]
    if (run["head_sha"] != sha or run["event"] != "push" or run["head_branch"] != "main"
            or run["repository"]["full_name"] != REPO or run["path"] != ".github/workflows/ci.yml"
            or run["status"] != "completed" or run["conclusion"] != "success"):
        return False
    result = github(f"runs/{int(run['id'])}/attempts/{int(run['run_attempt'])}/jobs?per_page=100")
    jobs = result["jobs"]
    return (
        len(jobs) == result["total_count"]
        and {j["name"].split(" / ")[0] for j in jobs} == {"guardrails", "python-tests"}
        and all(j["head_sha"] == sha and j["conclusion"] == "success" for j in jobs)
    )


def publish(repo: Path):
    def git(*args):
        return subprocess.run(
            ["/usr/bin/git", "--git-dir", str(repo), *args], cwd=repo, check=True, capture_output=True,
            env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"},
            timeout=60, text=True,
        ).stdout.strip()

    # A failed refresh must not leave a previous approval active.
    git("update-ref", "-d", "refs/signet/verified")
    # Fetch just main. A remote cannot publish the controller-local acceptance ref.
    git("fetch", "--no-tags", "--no-recurse-submodules", f"https://github.com/{REPO}.git",
        "refs/heads/main:refs/heads/main")
    sha = git("rev-parse", "refs/heads/main")
    if not re.fullmatch("[0-9a-f]{40}", sha) or not verified(sha):
        raise SystemExit("No verified main release")
    git("update-ref", "refs/signet/verified", sha)
    print(sha)


if __name__ == "__main__":
    publish(Path(sys.argv[1]).resolve(strict=True))
