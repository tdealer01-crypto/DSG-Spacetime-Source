# DSG Cluster Verification Monitor — R4 QA integration candidate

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

- Historical R4 exact-head AWS QA recorded 134/134 regression and integration tests plus 360/360 NIST reference sample-vector tests (494/494). The historical run did not retain full artifacts; a new evidence-bearing run is tracked separately.
- AIMO: private source remains private; connect an approved solver route and verify candidate provenance and independent optimality. No endpoint, credential or entitlement is bundled.
- Confirm ClusterTriage export contract and formal invariants with its maintainer; test a disposable environment. No claim of real Windows quorum verification.
- Mesh regression passed in historical R4; separate external evaluation permission is still required for reproduction. No production deployment or external notification.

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

## R4 evidence-bearing reproduction

Historical R4 source `52973a8c2fed3af43130516e2c15e0609f50bad6`, AWS build `dsg-one-standalone-ci:39757b8a-4463-4a5c-a1c4-7eb0fc22b18f`: 134/134 formal/policy/runtime QA (22 standalone, 49 cluster, 25 mesh, 38 runtime) and 360/360 NIST sample vectors (180 ML-KEM, 180 ML-DSA), total 494/494 as recorded internally. Original complete artifacts were not retained. New evidence bundles are distinct executions, not reconstruction of the historical ledger. This is **not a production release**.

After separate evaluation permission, check out the exact evidence-bearing source SHA recorded in the published manifest, then from repository root (Linux, Python 3.11+, Git, curl):

```sh
bash integrations/cluster-monitor/reproduce-r4.sh /tmp/new-r4-evidence
python3 integrations/cluster-monitor/verify_bundle.py /tmp/new-r4-evidence
```

Reproduction pins the standalone verifier commit, z3-solver 4.13.3.0, kyber-py 1.2.0, dilithium-py 1.4.0 and the five NIST blobs; other resolved dependencies and environment are recorded. A fresh ledger/plan has fresh timestamps and hashes. ACVP report may be byte-identical. The archive verifier uses only Python standard library, checks every allowlisted artifact, six execution records, plan/decision/result linkage, file-state hashes and vector counts. It is an internal consistency check, not an independent AWS attestation or cryptographic certification; a manifest can be replaced with a fabricated internally consistent bundle. External reviewer must independently reproduce and review the code and measurement sources.

M10 raw data, live Windows cryptographic implementation correctness, Windows cluster/session/traffic restoration, ACVP certification and CNSA compliance remain unverified. No production credentials, private trust roots, lab access or collector installation are included. Source-visible proprietary license, separate evaluation permission required.

### Published evidence bundle — 16 December 2026

[New execution evidence bundle](evidence/r4-2026-12-16-a8a23b9e/README.md), tested source `63e2138c4e2e865b154fdc098312a25613756a06`, build `dsg-one-standalone-ci:a8a23b9e-904b-4537-ae06-607f78cd4ddc`. The original R4 historical artifacts are not recovered. New execution: 134/134 regression and integration; 360/360 pinned NIST sample vectors. The bundle includes manifest, ACVP report, evidence JSONL, trace, three file states and suite results. Public bytes are subject to separate post-publication readback verification; this is not a claim of external reviewer reproduction.

### Public readback verification — PASS

A separate AWS Singapore build `dsg-one-standalone-ci:80c4bd56-630b-4a23-8cb7-21d48a00a743` downloaded all eight files without authentication from immutable archive commit `0279511377ccda7ae08a9320db3746dcaf8e2076`, checked the seven artifact hashes, validated six evidence records and passed three tamper/wrong-source negative controls. Manifest SHA-256: `97426bd8d890d8b5666a01aea38ba69772c9b0423b4f14c29fb8e34442277ca5`. See [readback receipt](evidence/r4-2026-12-16-a8a23b9e/public-readback.json). This is a DSG-operated check of public availability and internal consistency, not external reviewer attestation or proof of the historical CI run. The archive commit is distinct from the tested source commit. External reproduction remains pending.
