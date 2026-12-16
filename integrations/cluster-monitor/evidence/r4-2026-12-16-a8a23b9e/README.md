# R4 QA evidence bundle — new execution, 16 December 2026

Tested source: 63e2138c4e2e865b154fdc098312a25613756a06
AWS CodeBuild: dsg-one-standalone-ci:a8a23b9e-904b-4537-ae06-607f78cd4ddc
Completed: 2026-12-16 10:35:48 UTC.

134/134 formal/policy/runtime QA; 360/360 NIST reference sample-vector cases; 494/494 total. These files were captured from the new build via allowlisted byte-preserving log chunks and matched its manifest before publication. They are not recovered artifacts from the historical R4 run. No private keys or production credentials are included. The AWS logs are not publicly accessible; the bundle is not a signed AWS attestation.

From the exact tested source checkout, after obtaining evaluation permission where required, run:

```sh
python3 integrations/cluster-monitor/verify_bundle.py /path/to/downloaded/bundle --source 63e2138c4e2e865b154fdc098312a25613756a06
```

Verify SHA-256 against manifest.json, inspect per-vector rows and trace, and use reproduce-r4.sh for a fresh execution. New ledger hashes differ by run. M10 raw data and Windows operational validation are not included. No ACVP certification or CNSA compliance claim.

Public download/readback was verified in separate DSG-operated AWS CI build `dsg-one-standalone-ci:80c4bd56-630b-4a23-8cb7-21d48a00a743`; see [receipt](public-readback.json). The immutable eight-file archive is [here](https://github.com/tdealer01-crypto/DSG-Spacetime-Source/tree/0279511377ccda7ae08a9320db3746dcaf8e2076/integrations/cluster-monitor/evidence/r4-2026-12-16-a8a23b9e/). Independent external reproduction is pending.
