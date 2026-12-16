#!/usr/bin/env python3
"""Read-only cluster model evaluation; no cluster access or execution."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import sys

# Reuse the PR #5 evidence and local persistence primitives, not its Mesh
# target, network fetch or Mesh-specific notification schema.
def _load_monitor():
    path = Path(__file__).resolve().parents[1] / "mesh-monitor" / "monitor.py"
    spec = importlib.util.spec_from_file_location("pr5_monitor", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

_monitor = _load_monitor()
digest, atomic_json, aggregate = _monitor.digest, _monitor.atomic_json, _monitor.aggregate
MAX_INPUT = 65536
SCOPE = "operator-supplied snapshot and abstract node/storage model only; not Windows quorum, live telemetry, authorization or execution proof"
PATTERN = re.compile(
    r"(?:Take ([0-9]{1,6}) nodes offline|Maximize offline up to ([0-9]{1,6}) nodes); "
    r"keep at least ([0-9]{1,6}) active nodes; "
    r"reserve ([0-9]{1,12}) GiB; keep at least ([0-9]{1,12}) GiB free\.",
    re.ASCII,
)

def parse_request(text):
    if not isinstance(text, str) or len(text) > 256:
        raise ValueError("UNSUPPORTED_REQUEST")
    match = PATTERN.fullmatch(text)
    if not match:
        raise ValueError("UNSUPPORTED_OR_AMBIGUOUS_REQUEST")
    fixed, maximum, minimum, reserve, free = match.groups()
    cap = fixed if fixed is not None else maximum
    return {
        "objective": "fixed" if fixed is not None else "max_offline",
        "offline_cap": int(cap), "minimum_active": int(minimum),
        "reserve_gib": int(reserve), "minimum_free_gib": int(free),
    }

def validate_snapshot(snapshot):
    fields = {"schema", "origin", "total_nodes", "active_nodes", "free_storage_gib"}
    if not isinstance(snapshot, dict) or set(snapshot) != fields:
        raise ValueError("SNAPSHOT_FIELDS_REQUIRED")
    if snapshot["schema"] != "dsg.cluster.snapshot.v1" or snapshot["origin"] not in ("fixture", "operator_export"):
        raise ValueError("INVALID_SNAPSHOT_SCHEMA")
    total, active, free = (snapshot[k] for k in ("total_nodes", "active_nodes", "free_storage_gib"))
    if any(type(x) is not int for x in (total, active, free)):
        raise ValueError("INVALID_SNAPSHOT_INTEGER")
    if not 1 <= total <= 999999 or not 0 <= active <= total or not 0 <= free <= 999999999999:
        raise ValueError("INVALID_SNAPSHOT_BOUNDS")

def load_snapshot(path):
    with open(path, "rb") as stream:
        raw = stream.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError("SNAPSHOT_TOO_LARGE")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("DUPLICATE_SNAPSHOT_KEY")
            result[key] = value
        return result
    data = json.loads(raw, object_pairs_hook=pairs)
    validate_snapshot(data)
    return data

def model_for(snapshot, goal, candidate, optimality=False):
    a, f = snapshot["active_nodes"], snapshot["free_storage_gib"]
    cap, minimum = goal["offline_cap"], goal["minimum_active"]
    reserve, min_free = goal["reserve_gib"], goal["minimum_free_gib"]
    if optimality:
        return {
            "schema": "dsg.invariants.v1", "variables": {"alternative": "Int"},
            "assumptions": [
                [">=", "alternative", 0], ["<=", "alternative", cap],
                ["<=", "alternative", a], [">=", ["-", a, "alternative"], minimum],
                [">=", ["-", f, reserve], min_free],
            ],
            "properties": {"no_better_feasible_alternative": ["<=", "alternative", candidate]},
        }
    return {
        "schema": "dsg.invariants.v1", "variables": {"offline": "Int"},
        "assumptions": [["=", "offline", candidate]],
        "properties": {
            "within_requested_limit": ["and", [">=", "offline", 0], ["<=", "offline", cap]],
            "available_nodes": ["<=", "offline", a],
            "minimum_active": [">=", ["-", a, "offline"], minimum],
            "minimum_free_storage": [">=", ["-", f, reserve], min_free],
        },
    }

def _verify_model(model, source):
    from dsg_verify.core import verify, integrity
    report = verify(model, source=source)
    if not integrity(report) or report.get("model_sha256") != digest(model):
        raise ValueError("VERIFIER_REPORT_MISMATCH")
    if report.get("status") not in ("PASS", "FAIL", "BLOCK"):
        raise ValueError("INVALID_VERIFIER_STATUS")
    return report

def evaluate(snapshot, request, candidate=None):
    result = {"schema": "dsg.cluster.monitor.v1", "scope": SCOPE,
              "aimo_execution": "NOT_VERIFIED", "checks": []}
    try:
        validate_snapshot(snapshot)
        goal = parse_request(request)
        result.update(snapshot=snapshot, snapshot_sha256=digest(snapshot),
                      request=request, request_sha256=digest(request), goal=goal)
        if goal["objective"] == "fixed":
            if candidate is not None:
                raise ValueError("FIXED_REQUEST_DISALLOWS_CANDIDATE_OVERRIDE")
            candidate = goal["offline_cap"]
        elif candidate is None:
            raise ValueError("OPTIMIZATION_CANDIDATE_REQUIRED_AIMO_NOT_CONNECTED")
        if type(candidate) is not int or not 0 <= candidate <= 999999:
            raise ValueError("INVALID_CANDIDATE")
        result["candidate_offline_nodes"] = candidate
        result["candidate_origin"] = "request" if goal["objective"] == "fixed" else "operator_supplied_not_attested"
        source = {"snapshot_sha256": result["snapshot_sha256"], "request_sha256": result["request_sha256"]}
        model = model_for(snapshot, goal, candidate)
        proof = _verify_model(model, source)
        result["checks"].append({"name": "feasibility", "status": proof["status"], "model": model, "evidence": proof})
        if goal["objective"] == "max_offline" and proof["status"] == "PASS":
            model = model_for(snapshot, goal, candidate, optimality=True)
            proof = _verify_model(model, source)
            result["checks"].append({"name": "optimality", "status": proof["status"], "model": model, "evidence": proof})
    except Exception as exc:
        # Missing solver, invalid inputs and unknown errors cannot become PASS.
        result["checks"].append({"name": "evaluation", "status": "BLOCK", "reason": str(exc)[:200]})
    result["status"] = aggregate(result["checks"])
    return result

def finalize(result, outbox):
    result = dict(result)
    result["notification"] = {"status": "NOT_REQUIRED"}
    if result["status"] != "PASS":
        alert = {"schema": "dsg.cluster.alert.v1", "status": result["status"],
                 "snapshot_sha256": result.get("snapshot_sha256"),
                 "request_sha256": result.get("request_sha256"),
                 "checks": [{"name": c["name"], "status": c["status"]} for c in result["checks"]]}
        if "pqc" in result:
            alert["pqc_input_sha256"] = result["pqc"].get("input_sha256")
        alert_id = digest(alert)
        try:
            atomic_json(Path(outbox) / (alert_id + ".json"), dict(alert, alert_id=alert_id))
            result["notification"] = {"status": "QUEUED_LOCAL", "alert_id": alert_id}
        except OSError:
            result["notification"] = {"status": "OUTBOX_UNAVAILABLE"}
    result["report_sha256"] = digest(result)
    return result

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--request", required=True)
    parser.add_argument("--candidate", type=int)
    parser.add_argument("--pqc-evidence", type=Path, help="Optional offline PQC facts JSON; no live collection")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--outbox", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = evaluate(load_snapshot(args.snapshot), args.request, args.candidate)
    except Exception as exc:
        result = {"schema": "dsg.cluster.monitor.v1", "scope": SCOPE, "status": "BLOCK",
                  "aimo_execution": "NOT_VERIFIED",
                  "checks": [{"name": "input", "status": "BLOCK", "reason": str(exc)[:200]}]}
    if args.pqc_evidence is not None:
        from pqc_evidence import load, evaluate as evaluate_pqc, combined_status
        try:
            pqc = evaluate_pqc(load(args.pqc_evidence), digest)
        except Exception as exc:
            pqc = {"status":"BLOCK","checks":[{"name":"pqc:input","status":"BLOCK","reason":str(exc)[:160]}]}
        result["schema"] = "dsg.cluster.monitor.v2"
        result["cluster_status"] = result["status"]
        result["pqc"] = pqc
        result["checks"].extend(pqc["checks"])
        result["status"] = combined_status(result["checks"])
    result = finalize(result, args.outbox)
    try:
        atomic_json(args.output, result)
    except OSError:
        print("BLOCK: OUTPUT_UNAVAILABLE", file=sys.stderr)
        return 2
    print(json.dumps({"status": result["status"], "report": str(args.output),
                      "report_sha256": result["report_sha256"], "notification": result["notification"]}))
    return {"PASS": 0, "FAIL": 1, "BLOCK": 2, "UNKNOWN": 2}[result["status"]]

if __name__ == "__main__":
    sys.exit(main())
