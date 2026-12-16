"""Offline, standard-library verification of a published QA evidence bundle.
Checks internal consistency and recorded test outputs, not AWS attestation or live M10.
"""
import argparse, hashlib, json, re
from datetime import datetime
from pathlib import Path
from collections import Counter

FILES={"acvp-report.json","evidence.jsonl","trace.json","original.json","changed.json","restored.json","suite-results.json"}
NIST="65370b861b96efd30dfe0daae607bde26a78a5c8"
VERIFIER="c3b4104289d9e039b0a15bca4842868af4f2707f"
PINS={"ML-KEM-keyGen-FIPS203":"4c338175910d59bfcd33dbe8687d9c772e3947a3","ML-KEM-encapDecap-FIPS203":"7b93e2782989f4b6052a1056cb642a5272453ca5","ML-DSA-keyGen-FIPS204":"1fcb409227f9288d3873fc56c96a69449dc4559f","ML-DSA-sigGen-FIPS204":"4088355c10ecea81456b91400bc1fa2380d57ea6","ML-DSA-sigVer-FIPS204":"f8af6142f52568dcb69f99039a771780a7f48e1d"}
def require(condition, reason):
    if not condition: raise ValueError(reason)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def digest(obj,ascii=False): return sha(json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=ascii).encode())
def load(path): return json.loads(path.read_bytes())
def verify(root,expected_source=None):
    manifest=load(root/"manifest.json")
    require(manifest["schema"]=="dsg.cluster.r4.qa.bundle.v1","SCHEMA")
    require(re.fullmatch("[0-9a-f]{40}",manifest["source_sha"]) is not None,"SOURCE_SHA")
    if expected_source: require(manifest["source_sha"]==expected_source,"WRONG_SOURCE")
    require(set(manifest["files"])==FILES,"FILE_SET")
    for name,meta in manifest["files"].items():
        raw=(root/name).read_bytes()
        require(len(raw)==meta["bytes"] and sha(raw)==meta["sha256"],"FILE_HASH "+name)
    suites=load(root/"suite-results.json")
    require(suites["source_sha"]==manifest["source_sha"] and suites["build_id"]==manifest["build_id"],"RUN_BINDING")
    require(suites["standalone_verifier"]==VERIFIER and suites["versions"]["z3-solver"]=="4.13.3.0","VERIFIER_PIN")
    require(suites["counts"]=={"standalone":22,"cluster":49,"mesh":25,"runtime":38},"REGRESSION_COUNTS")
    acvp=load(root/"acvp-report.json")
    require(acvp["nist_commit"]==NIST and acvp["implementations"]=={"kyber-py":"1.2.0","dilithium-py":"1.4.0"},"ACVP_PINS")
    require({f["name"]:f["git_blob"] for f in acvp["files"]}==PINS and len(acvp["files"])==5,"VECTOR_PINS")
    rows=acvp["rows"]
    require(len(rows)==360 and len({(r["file"],r["tgId"],r["tcId"]) for r in rows})==360,"VECTOR_IDS")
    require(all(r["status"]=="PASS" for r in rows) and acvp["total"]==acvp["matched"]==360 and acvp["status"]=="PASS","VECTOR_RESULT")
    expected={}
    for p in ("ML-KEM-512","ML-KEM-768","ML-KEM-1024"):
        for o,n in (("keyGen",25),("encap",25),("decap",10)): expected[p+"/"+o]=n
    for p in ("ML-DSA-44","ML-DSA-65","ML-DSA-87"):
        for o,n in (("keyGen",25),("sigGen",20),("sigVer",15)): expected[p+"/"+o]=n
    require(dict(Counter(r["parameter"]+"/"+r["operation"] for r in rows))==expected,"VECTOR_COVERAGE")
    require(acvp["summary"]=={k:{"PASS":n,"FAIL":0} for k,n in expected.items()} and acvp["coverage_complete"] is True,"VECTOR_SUMMARY")
    require(sum(r.get("expected_valid") is True for r in rows)==9 and sum(r.get("expected_valid") is False for r in rows)==36,"SIGVER_CONTROLS")
    ledger=[json.loads(line) for line in (root/"evidence.jsonl").read_text().splitlines()]
    trace=load(root/"trace.json"); ops=trace["operations"]; plan=trace["plan"]; ph=digest(plan)
    order=["qa.snapshot","qa.mutate","qa.read","qa.assess","qa.restore","qa.read"]
    require(len(ledger)==len(ops)==6 and [r["route_id"] for r in ledger]==order,"LEDGER_ORDER")
    previous=None
    for i,(record,op) in enumerate(zip(ledger,ops)):
        body={k:v for k,v in record.items() if k!="evidence_hash"}
        body["timestamp"]=datetime.fromisoformat(body["timestamp"]).isoformat()
        require(record["index"]==i and record["previous_hash"]==previous and digest(body)==record["evidence_hash"],"CHAIN "+str(i))
        require(op["evidence"]==record,"TRACE_RECORD")
        req=op["request"]; dec=op["decision"]
        require(req["plan_hash"]==ph and req["plan_id"]==plan["plan_id"]==record["plan_id"] and req["route_id"]==record["route_id"] and req["route_id"] in plan["route_ids"] and req["agent"] in plan["participants"] and req["agent"]["agent_id"]==record["agent_id"],"PLAN_BINDING")
        db={"verdict":dec["verdict"],"reason":dec["reason"],"plan_id":req["plan_id"],"route_id":req["route_id"],"agent_id":req["agent"]["agent_id"],"request_hash":digest({k:v for k,v in req.items() if k!="payload"})}
        require(dec["verdict"]=="ALLOW" and dec["plan_id"]==record["plan_id"] and dec["route_id"]==record["route_id"] and digest(db)==dec["decision_hash"]==record["decision_hash"],"DECISION_BINDING")
        require(digest(req["payload"])==record["request_hash"] and digest(op["result"])==record["result_hash"],"RESULT_BINDING")
        previous=record["evidence_hash"]
    a,b,c=[(root/name).read_bytes() for name in ("original.json","changed.json","restored.json")]
    require(a==c and a!=b,"FILE_ROLLBACK")
    ah,bh=sha(a),sha(b); results=[o["result"] for o in ops]
    require(all(x["status"]=="PASS" for x in results),"ROUTE_STATUS")
    require(results[0]["snapshot_sha256"]==ah and results[1]["before_sha256"]==ah and results[1]["after_sha256"]==bh and results[2]["sha256"]==bh and results[4]["before_sha256"]==bh and results[4]["restored_sha256"]==ah and results[4]["snapshot_sha256"]==ah and results[5]["sha256"]==ah,"FILE_HASH_BINDING")
    assessment=results[3]
    require(assessment["origin"]==assessment["pqc"]["origin"]=="fixture" and digest({k:v for k,v in assessment.items() if k!="report_sha256"},ascii=True)==assessment["report_sha256"],"FIXTURE_ASSESSMENT")
    return {"status":"PASS","source_sha":manifest["source_sha"],"build_id":manifest["build_id"],"files_verified":len(FILES),"recorded_regression_cases":sum(suites["counts"].values()),"recorded_acvp_cases":len(rows),"ledger_records":len(ledger),"ledger_tip":previous,"original_sha256":ah,"changed_sha256":bh,"restored_sha256":sha(c),"scope":"bundle integrity and internal consistency only; not independent historical CI attestation, execution reproduction or M10 operational validation"}
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__); p.add_argument("bundle",type=Path); p.add_argument("--source")
    a=p.parse_args(); print(json.dumps(verify(a.bundle,a.source),sort_keys=True))
