# DSG Cluster Verification Monitor — R1 draft

A separate read-only evaluation adapter extending PR #5. Existing Mesh files and core runtime are not changed. Reuses PR #5 digest, aggregation and atomic JSON persistence. No cluster commands, credentials, external webhooks, live Microsoft API, or production access.

## Install and evaluate locally (Linux, Python 3.11+)

This draft is not a release or an authorization to run proprietary Spacetime. Obtain evaluation permission for this adapter before distributing or running it externally. The standalone verifier is separately Apache-2.0 licensed.

Clone the reviewed standalone verifier at commit `c3b4104289d9e039b0a15bca4842868af4f2707f` and follow its README, using a trusted system Z3 or the documented pinned dependency. Set PYTHONPATH to the absolute checkout directory `plugins/dsg-local-verification`. From this directory:

```sh
python3 -m unittest -v test_cluster_monitor.py
python3 cluster_monitor.py --snapshot snapshot.example.json --request 'Take 2 nodes offline; keep at least 6 active nodes; reserve 50 GiB; keep at least 100 GiB free.' --output report.json --outbox outbox
python3 cluster_monitor.py --snapshot snapshot.example.json --request 'Maximize offline up to 5 nodes; keep at least 6 active nodes; reserve 50 GiB; keep at least 100 GiB free.' --candidate 2 --output optimized.json --outbox outbox
```

The first command tests the adapter. The second verifies feasibility of a fixed plan. The third verifies feasibility and proves no better feasible integer count exists under the supplied abstract model. Candidate 2 is a manually supplied example, NOT an AIMO run. Without a candidate, optimization is BLOCK. The parser accepts only the two documented controlled-English templates; arbitrary language and ambiguous input are BLOCK. It does not establish semantic equivalence for unrestricted natural language.

Snapshot data must be labeled fixture or operator_export. No actual ClusterTriage export schema or telemetry source is validated. Counts are abstract; real Windows quorum includes additional votes, witness and other constraints. No assertion of safety for actual maintenance follows from model PASS. Real inputs must be reviewed by the cluster operator. The report includes models, Z3 results/counterexamples, input hashes, and local alerts on FAIL/BLOCK. Hashes are consistency checks, not signatures.

## Remaining acceptance gates

- Exact-head test execution using reviewed PR #5 and pinned verifier; existing PR #5 evidence cannot certify this new adapter.
- AIMO: private source remains private; connect an approved solver route and verify candidate provenance and independent optimality. No endpoint, credential or entitlement is bundled.
- Confirm ClusterTriage export contract and formal invariants with its maintainer; test a disposable environment. No claim of real Windows quorum verification.
- Recheck Mesh regression; grant separate external evaluation permission, then package the exact tested SHA. No production deployment or external notification.

Historical baseline: https://github.com/tdealer01-crypto/DSG-Spacetime-Source/pull/5#issuecomment-7455811891
