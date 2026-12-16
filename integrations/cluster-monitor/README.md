# DSG Cluster Verification Monitor — R2 integration candidate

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

## Optional PQC evidence (R2)

R2 adds ordinary Python/JSON files; no CMR, PNG, GPU, private runtime or network access is needed. Existing CLI without the optional argument remains R1-compatible. Use the same pinned Z3 dependency (`z3-solver==4.13.3.0`) and standalone verifier. From this directory:

```sh
python3 -m unittest discover -p 'test_*.py' -v
python3 pqc_policy.py
python3 cluster_monitor.py --snapshot snapshot.example.json --request 'Take 2 nodes offline; keep at least 6 active nodes; reserve 50 GiB; keep at least 100 GiB free.' --pqc-evidence pqc.example.json --output report.json --outbox outbox
```

With PQC input the report is v2, retaining the cluster verdict and adding the PQC verdict, per-predicate counterexamples, supplied-input and report hashes. FAIL dominates BLOCK, then UNKNOWN, then PASS. Exit codes 0 PASS, 1 FAIL, 2 BLOCK/UNKNOWN. No encryption changes, probe or remote execution. A PASS is limited to supplied facts and selected predicates, not authenticated traffic or full CNSA compliance. The sample is synthetic. Twenty-five prior policy fixtures (22 synthetic and three derived from published summary) are copied as ordinary files; they are not NIST ACVP vectors or raw M10 data. Reference: [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [NSA CNSA](https://www.nsa.gov/Resources/CNSA-Suite/), [M10 lab summary](https://clustertriage.com/en/blog/preparing-m10-encryption-quantum-readiness/). No actual M10 export mapping, Windows quorum or protocol implementation validated. Only requested predicates are assessed; a partial list does not prove overall readiness. External evaluation rights remain as above.

## R3: independent NIST sample-vector verification

Optional QA only, separate from the Cluster Monitor policy verdict. Uses pinned NIST ACVP-Server v1.1.0.35 commit 65370b861b96efd30dfe0daae607bde26a78a5c8 and five internalProjection.json Git blobs, kyber-py 1.2.0 and dilithium-py 1.4.0 reference implementations. No CMR dependency. From a trusted checkout install the pinned QA dependencies with `python3 -m pip install -r requirements-acvp.txt`, obtain the five files at `gen-val/json-files` of the exact NIST commit, then run `python3 acvp_verify.py --vectors /path/to/json-files --output acvp-report.json`. All input blobs are checked before each suite is used. Report includes file digests, per-vector identities and verdicts, coverage, reference implementation versions and digest. Only the pinned historical sample revision is covered, not newer tr1, full validation, side-channel security, Windows or actual M10 data. No production use of these reference implementations. M10 raw evidence remains unavailable.

## R4: public Spacetime runtime integration QA

Run the full public runtime pytest suite plus existing standalone verifier, cluster/mesh regressions and pinned NIST sample vectors. The added pytest cases use the actual public Spacetime Composer, signed disposable QA entitlement, fixed executable adapters, file mutation and restore, independent byte/hash readback, persisted JSONL evidence reopen and tamper rejection. The M10 assessment route consumes explicit fixtures only. No external Windows cluster or production authentication, live Workroom, commercial trust root, arbitrary file operations, or live M10 collector is tested. The QA entitlement is synthetic and applies only to the temporary test deployment. Actual file rollback does not prove rollback of cluster configuration, external sessions or traffic. No CMR dependency.
