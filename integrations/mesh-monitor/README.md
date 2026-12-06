# DSG Mesh Monitor Adapter — evaluation kit 0.1.0

External, read-only monitoring for `codehubbers/mesh`. Runs independently of the Mesh packet path and uses the existing Spacetime executable adapter interface. No Mesh credential, private key, source modification, or production access is required for public GitHub reads. This package is an evaluation candidate, not a deployed monitoring service or proof of protocol security.

## Quick start (Python 3.11+, Linux/macOS)

From this directory:

```sh
python3 -m unittest discover -s tests -v
python3 monitor.py --config config.example.json --fixture
python3 monitor.py --config config.example.json
```

First monitor command uses synthetic CI data plus the supplied five original model/evidence pairs. Second makes a public GitHub GET for the **pinned** draft commit. The `mesh-verification` check name is an example, not a confirmed Mesh CI job. Set `required_checks` to the actual agreed check names and GitHub App slugs. The current draft SHA has no observed check runs as recorded in the prior GitHub inspection; missing or incomplete check results are BLOCK. This version monitors a fixed commit, not the moving PR head. For a new revision update the pinned SHA and corresponding reviewed model/evidence set together. Do not reuse evidence for another SHA.

The output is a JSON report. CLI exit codes: PASS=0, FAIL=1, BLOCK=2. PASS means only the configured CI checks and supplied report consistency checks passed (plus solver replay if required). It does not establish runtime health, implementation equivalence or protocol/cryptographic security. The weakened examples are expected to FAIL, so matching those expectations is a successful evidence-consistency check, not an alert condition.

## Notifications

FAIL/BLOCK queues a JSON alert under `outbox/`. No external delivery occurs by default or in fixture mode. To enable live delivery, configure an HTTPS webhook URL in the **operator environment** `DSG_MESH_ALERT_WEBHOOK` (do not commit it). Receiver must accept the adapter's generic JSON schema; Discord-specific format requires an external relay or separate formatter. GitHub API hosts are not permitted as webhook targets. Webhook tests use mocked transport. HTTP 2xx means accepted by endpoint, not guaranteed end-user delivery. Sequential duplicate alerts are suppressed after a successful POST; concurrent invocations/crash recovery are not exactly-once. Use a single scheduler worker and receiver-side deduplication by `alert_id`. Failed delivery leaves the local alert queued for retry on the next identical observation. Monitor the scheduler itself independently.

## Optional independent solver replay

Install the reviewed DSG Standalone Verifier source separately, under its applicable license, at commit `c3b4104289d9e039b0a15bca4842868af4f2707f`:
https://github.com/tdealer01-crypto/tdealer01-crypto-dsg-control-plane/tree/c3b4104289d9e039b0a15bca4842868af4f2707f/plugins/dsg-local-verification

Follow its README for Python/Z3 installation. Copy `config.example.json` to `config.json`, set `require_solver_replay` to `true`, and `verifier_command` to a list such as `["/absolute/path/to/.venv/bin/dsg-verify"]`. The command is trusted local operator configuration, never taken from route payloads. Monitor invokes `check MODEL --output REPORT` without a shell and compares status, query hashes and per-property results to the original reviewed report. Missing solver/command, invalid output or timeout is BLOCK. The operator must establish executable provenance. This package does not bundle Z3, and real replay through that external executable has not been verified in this build.

## Spacetime integration (optional)

Read source at https://github.com/tdealer01-crypto/DSG-Spacetime-Source/blob/09d6872d1c8926f939edac4e86ab86abd0591416/src/dsg_spacetime/mcp_stdio.py . The reviewed interface calls a fixed executable without a shell and accepts a JSON object on stdin, returning a JSON object on stdout. No core modification is needed.

1. Obtain separate written permission for running proprietary Spacetime and a valid entitlement covering `route.mesh.status.read` for deployment `mesh-monitor-evaluation`. No commercial entitlement or signing key is supplied.
2. Copy `spacetime-deployment.example.json` and substitute absolute paths to Python, monitor.py, and your reviewed config file. The example route is limited to one monitor capability. Remove `DSG_MESH_ALERT_WEBHOOK` from env_allowlist if only local alerting is desired.
3. Start the authorized Spacetime installation using its documented `serve-mcp` or `serve-mcp-http` CLI and config, entitlement and evidence paths. Bind a plan covering `route.mesh.status.read`, then execute with payload `{}`. The monitoring route rejects arbitrary payload parameters and fixture mode.
4. Inspect `result.status` (PASS/FAIL/BLOCK), `result.notification`, `result.report_sha256`, and the Spacetime evidence receipt. Spacetime ALLOW means route execution permitted, **not** that monitor returned PASS. Domain FAIL/BLOCK deliberately return JSON with process exit 0 in route mode so the runtime can retain the report hash. Direct CLI mode uses the verdict exit codes above.

The source contract was inspected but a full licensed Spacetime MCP execution and persisted ledger replay have not been run in this build. Public source visibility is not an open-source license for Spacetime. Separate evaluation rights must be agreed before running it. The original review package is included only as model/evidence fixtures; do not represent its self-consistent hashes as signatures or independent proof of authenticity. No permission is granted here to redistribute proprietary Spacetime core.

## Test and scope limits

- 25 regression tests, rerun at packaging; see `TEST-RESULTS.txt`.
- Synthetic CI check fixtures; mocked external webhook transport, no real notification sent.
- Tests validate fail-closed handling, pinned SHA, evidence/model integrity, missing data, and CLI JSON contract. No live Mesh runtime exists in the reviewed design repo; no telemetry adapter has been implemented.
- Live network access may be unavailable; fail closed rather than treating missing data as healthy. Schedule outside the Mesh runtime; this kit is one-shot, not a daemon.
- No repo changes, permission grants, deployed service, or external notification are performed by packaging this kit.
