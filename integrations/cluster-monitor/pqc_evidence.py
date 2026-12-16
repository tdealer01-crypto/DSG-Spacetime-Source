"""Read-only PQC policy evidence adapter; supplied facts are not attested measurements."""
import json
from pathlib import Path

SCHEMA = "dsg.cluster.pqc.v1"
FIELDS = {
    "kem_parameter": {"parameter": int},
    "dsa_parameter": {"parameter": int},
    "pqc_observed": {"supported": bool, "configured": bool, "negotiated_pqc": bool},
    "wire_encrypted": {"configured": int, "encrypted": int, "plain": int},
    "reported_consistency": {"reported_signed": bool, "observed_signed": bool},
    "session_fresh": {"renewed_after_change": bool},
    "rollback": {"restored_config": bool, "remeasured": bool},
}

def load(path):
    def unique(pairs):
        d = {}
        for key, value in pairs:
            if key in d:
                raise ValueError("DUPLICATE_PQC_KEY")
            d[key] = value
        return d
    with open(path, "rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("PQC_INPUT_TOO_LARGE")
    return json.loads(raw, object_pairs_hook=unique)

def combined_status(checks):
    values = {c["status"] for c in checks}
    if "FAIL" in values: return "FAIL"
    if "BLOCK" in values or not values or values-{"PASS","UNKNOWN","FAIL","BLOCK"}: return "BLOCK"
    if "UNKNOWN" in values: return "UNKNOWN"
    return "PASS"

def evaluate(document, digest):
    try:
        if not isinstance(document, dict) or set(document) != {"schema", "origin", "checks"}:
            raise ValueError("PQC_DOCUMENT_FIELDS")
        if document["schema"] != SCHEMA or document["origin"] not in ("fixture","published_summary_fixture","operator_export"):
            raise ValueError("PQC_DOCUMENT_SCHEMA")
        checks = document["checks"]
        if not isinstance(checks,list) or not 1 <= len(checks) <= 64:
            raise ValueError("PQC_CHECK_COUNT")
        seen = set()
        for check in checks:
            if not isinstance(check,dict) or set(check) != {"id","rule","facts"}:
                raise ValueError("PQC_CHECK_FIELDS")
            name,rule,facts=check["id"],check["rule"],check["facts"]
            if not isinstance(name,str) or not 1 <= len(name) <= 80 or not name.isascii() or not all(c.isalnum() or c in "_-" for c in name) or name in seen:
                raise ValueError("PQC_CHECK_ID")
            seen.add(name)
            if not isinstance(rule,str) or rule not in FIELDS or not isinstance(facts,dict) or set(facts)-FIELDS[rule].keys():
                raise ValueError("PQC_FACT_FIELDS")
            for key,val in facts.items():
                if type(val) is not FIELDS[rule][key] or (type(val) is int and not 0 <= val <= 10**15):
                    raise ValueError("PQC_FACT_TYPE_OR_BOUNDS")
            if "configured" in facts and rule=="wire_encrypted" and facts["configured"] not in (0,1,2):
                raise ValueError("PQC_STORAGE_LEVEL")
        from pqc_policy import evaluate as policy
        rows = [{"name":"pqc:"+c["id"],"rule":c["rule"],"facts":c["facts"],**policy(c["rule"],c["facts"])} for c in checks]
        return {"schema":SCHEMA,"scope":"supplied facts and selected predicates only; not authenticated telemetry, M10, ACVP or CNSA compliance","origin":document["origin"],"input_sha256":digest(document),"checks":rows,"status":combined_status(rows)}
    except Exception as exc:
        return {"schema":SCHEMA,"scope":"supplied facts only","status":"BLOCK","checks":[{"name":"pqc:input","status":"BLOCK","reason":str(exc)[:160]}]}
