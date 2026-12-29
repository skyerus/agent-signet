# Deploying a Signet update from chat

| What you ask for | What happens |
| --- | --- |
| “Review the new rule about instructions in emails.” | The current Hub keeps running. |
| “Deploy that rule to production now.” | The installed judge reviews the change to the Hub’s own judge. If approved, the controller starts the updated Hub and checks its health. |
| “Replace the controller that approves deployments.” | The Hub deployment stops. This requires a separate update to the controller. |

The Codex deployment tool takes only the full current and proposed commit IDs. The protected harness supplies the last 12 human messages from the active conversation. The controller accepts one signed request per turn. A decision expires with its request after 60 seconds. A rejected request needs a new user turn.

The judge reviews additions, edits and removals across the Hub’s Python code and JSON integration manifests, including access policy, authentication and alignment rules. The controller checks the whole deployable diff. If it cannot fit the change into one review, it stops.

The release judge runs from a separate installation. Updating the Hub’s `alignment.py` leaves the copy that reviews deployments untouched. The Hub never receives `release.py` or `release_intent.py`. Keep controller, signing bridge and CI changes in separate releases. Tests, assets and the two top-level guides stay out of the deployed files.

## First installation

Install this controller through a separate, trusted admin route. Give the agent a workspace where it can build and test changes. Keep the original transcript, signing host, release credentials, judge and VPS admin access outside that workspace and its shell permissions. A shell with root access to the deployment machine can replace the controller. Establish a recovery login before moving any existing admin access.

1. **Pin the controller.** From an independently reviewed revision, copy `src/agent_signet`, `deploy/` and `adapters/release_bridge.py` with their directory structure under `/opt/signet-controller` on their respective hosts. Keep that installation read-only to the services. Never import these files from the version being deployed. Run Python with `-I -B` and a trusted working directory.
2. **Prepare the release account.** Give a dedicated unprivileged account `/srv/signet` and its private directory `/srv/signet/private` (mode 0700). Use a separate bare repository at `/srv/signet/mirror.git`. Only a trusted CI publisher may update its refs. Have the publisher run `python3 -I -B /opt/signet-controller/deploy/publish_verified.py /srv/signet/mirror.git` after CI completes on main. It fetches main, checks both jobs on that exact push and updates `refs/signet/verified`. A failed refresh removes the previous approval. Keep both refs outside agent and build-job control. A missing or outdated ref blocks deployment.
3. **Pair the protected hosts.** Provision a fresh 32-byte random key encoded as 64 hex characters at `/opt/signet-controller/release.key` on the Codex host and `/srv/signet/private/release.key` on the controller. Each copy must belong to the corresponding account with mode 0600. Keep this key separate from the Hub credentials. The agent must have no access to the key, the bridge process or the transport.
4. **Prepare the existing version.** Run the following once as the release account. Use the full commit ID of the reviewed baseline.

```sh
/usr/bin/python3 -I -B /opt/signet-controller/deploy/release.py bootstrap /srv/signet "$BASE"
```

## Connect the services

- **Hub** — Run the service as `signet-hub` with `NoNewPrivileges=yes`, `WorkingDirectory=/srv/signet/current`, `PYTHONPATH=/srv/signet/current/src` and `PYTHONDONTWRITEBYTECODE=1`. Keep writable Hub data separate. The Hub needs read access to the selected release only. Keep the existing unit and release available for recovery.
- **Activation** — Install `deploy/activate-signet.py` root-owned at `/usr/local/sbin/activate-signet`. The executable `/srv/signet/activate` must run that fixed helper with either `--check` or no arguments. Grant the release account only those two invocations. Verify the check against the baseline before enabling automatic deployment.
- **Judge** — Pin the approved provider and model in `/srv/signet/private/judge.json` and give the judge its own matching settings file. The executable `/srv/signet/judge` must forward stdin and stdout to this fixed command as a separate unprivileged judge user with its own provider login and no access to deployment credentials.

```sh
/usr/bin/python3 -I -B /opt/signet-controller/deploy/release.py judge /etc/signet-judge.json
```

- **Transport** — Install `/opt/signet-controller/transport` on the protected Codex host. Use a private channel such as a pinned SSH connection with a restricted key, no forwarding and the following forced command on the controller.

```sh
/usr/bin/python3 -I -B /opt/signet-controller/deploy/release.py apply /srv/signet
```

- **Codex** — Register `signet-release` as a private stdio MCP server on the isolated harness. Start `/opt/signet-controller/adapters/release_bridge.py` using Python 3.11+ with `-I -B` and the protected `CODEX_HOME`. The tool is `deploy_signet`. Configure a tool timeout of at least 120 seconds.

## Verification and recovery

Run the fixture from the repository root with `SIGNET_TEST_CODEX=1 PYTHONPATH=src python3 -m unittest discover -s tests -p test_release.py`. It uses a disposable release key, repository and test judge. Check an allowed and a denied request against the configured provider in staging before enabling production.

Inspect `/srv/signet/private/audit.db` for the revision pair, diff hash, judge, status and failure category. The audit omits conversation text. A failed startup triggers a switch back and a restart of the previous version. If the status remains `switching` or `recovery required`, further deployments stop. An operator must verify the selected revision, restore service and record the recovery in the audit before resuming. Filesystem rollback cannot undo external effects or data migrations.
