"""Execute actual public Spacetime runtime and subprocess routes in disposable AWS QA."""
import base64
from datetime import datetime,timedelta,timezone
import hashlib
import json
import os
from pathlib import Path
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dsg_spacetime.mcp_stdio import load_runtime,StdioMcpServer
from dsg_spacetime.runtime import Entitlement,_canonical,_hash

ROOT=Path(__file__).resolve().parents[1]/"integrations"/"cluster-monitor"
OPS=("snapshot","mutate","restore","read","assess")
ORIGINAL=b'{"storage_level":0,"scope":"qa-fixture"}\n'
AGENT={"agent_id":"qa-agent","principal":"qa:fixture"}

def sha(b): return hashlib.sha256(b).hexdigest()

def call(server,name,args):
    return server.handle({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}})["result"]["structuredContent"]

def setup(tmp_path,licensed=OPS):
    (tmp_path/"qa-state.json").write_bytes(ORIGINAL)
    (tmp_path/"snapshot.json").write_bytes((ROOT/"snapshot.example.json").read_bytes())
    (tmp_path/"pqc.json").write_bytes((ROOT/"pqc.example.json").read_bytes())
    config={"deployment_id":"cluster-r4-qa","nodes":[{"node_id":"qa.ai","provider":"qa","public_label":"QA planner","capabilities":["plan"]},{"node_id":"qa.target","provider":"qa","public_label":"QA local files","capabilities":["qa."+o for o in OPS]}],"routes":[]}
    for o in OPS:
        config["routes"].append({"route":{"route_id":"qa."+o,"source_node":"qa.ai","target_node":"qa.target","capability":"qa."+o,"risk":"low"},"adapter":{"command":[sys.executable,str(ROOT/"qa_spacetime_adapter.py"),str(tmp_path),o],"timeout_seconds":30,"env_allowlist":["PYTHONPATH"]}})
    (tmp_path/"deployment.json").write_text(json.dumps(config))
    key=Ed25519PrivateKey.generate(); now=datetime.now(timezone.utc)
    entitlement=Entitlement(entitlement_id="qa-r4-only",customer_id="qa-fixture",deployment_id=config["deployment_id"],allowed_routes=tuple("qa."+o for o in licensed),not_before=now-timedelta(minutes=1),expires_at=now+timedelta(minutes=10),signature_b64="")
    entitlement=entitlement.model_copy(update={"signature_b64":base64.b64encode(key.sign(_canonical(entitlement.unsigned_payload()))).decode()})
    (tmp_path/"entitlement.json").write_text(entitlement.model_dump_json())
    kwargs={"config_path":str(tmp_path/"deployment.json"),"entitlement_path":str(tmp_path/"entitlement.json"),"evidence_path":str(tmp_path/"evidence.jsonl"),"public_key_b64":base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode()}
    runtime,composer,ledger=load_runtime(**kwargs)
    server=StdioMcpServer(runtime,composer,ledger)
    bound=call(server,"spacetime_compose",{"plan_id":"cluster-r4-qa-plan","intent":"read-only M10 fixture evaluation and disposable QA file rollback","participants":[AGENT],"routes":[{"source_node":"qa.ai","target_node":"qa.target","capability":"qa."+o} for o in OPS]})
    assert bound["verdict"]=="BOUND"
    return server,kwargs,bound["plan_hash"]

def execute(server,plan_hash,op,payload=None,agent=AGENT):
    return call(server,"spacetime_execute",{"plan_id":"cluster-r4-qa-plan","plan_hash":plan_hash,"route_id":"qa."+op,"agent":agent,"payload":{} if payload is None else payload})

def allowed(server,h,op,trace=None):
    r=execute(server,h,op)
    assert r["decision"]["verdict"]=="ALLOW",r
    assert r["evidence"]["result_hash"]==_hash(r["result"])
    if trace is not None:
        trace.append({"request":{"plan_id":"cluster-r4-qa-plan","plan_hash":h,"route_id":"qa."+op,"agent":AGENT,"payload":{},"approval_id":None},**r})
    return r["result"]

def test_actual_file_rollback_and_m10_route(tmp_path):
    server,kwargs,h=setup(tmp_path)
    target=tmp_path/"qa-state.json"
    trace=[]
    original_bytes=target.read_bytes()
    baseline=sha(original_bytes)
    assert allowed(server,h,"snapshot",trace)["snapshot_sha256"]==baseline
    changed=allowed(server,h,"mutate",trace)
    assert changed["after_sha256"]!=baseline and sha(target.read_bytes())==changed["after_sha256"]
    changed_bytes=target.read_bytes()
    assert allowed(server,h,"read",trace)["storage_level"]==2
    assessment=allowed(server,h,"assess",trace)
    assert assessment["status"]=="PASS" and assessment["pqc"]["origin"]=="fixture"
    restored=allowed(server,h,"restore",trace)
    assert restored["restored_sha256"]==baseline
    read=allowed(server,h,"read",trace)
    assert read["sha256"]==baseline and read["storage_level"]==0
    assert target.read_bytes()==ORIGINAL
    assert call(server,"spacetime_verify_evidence",{})=={"valid":True,"records":6}
    r,c,e=load_runtime(**kwargs)
    assert call(StdioMcpServer(r,c,e),"spacetime_verify_evidence",{})=={"valid":True,"records":6}
    print("DSG_R4_ROLLBACK_RECEIPT "+json.dumps({"scope":"actual disposable AWS QA file only; synthetic entitlement; offline M10 fixtures","plan_hash":h,"before_sha256":baseline,"changed_sha256":changed["after_sha256"],"restored_sha256":read["sha256"],"assessment_sha256":assessment["report_sha256"],"records":6,"ledger_sha256":sha((tmp_path/"evidence.jsonl").read_bytes()),"ledger_tip":e.records[-1].evidence_hash},sort_keys=True))
    export=os.environ.get("DSG_QA_EVIDENCE_DIR")
    if export:
        out=Path(export)
        out.mkdir(parents=True,exist_ok=True)
        payloads={"evidence.jsonl":(tmp_path/"evidence.jsonl").read_bytes(),
                  "trace.json":json.dumps({"plan":server.runtime.plans["cluster-r4-qa-plan"].model_dump(mode="json"),"operations":trace},sort_keys=True,separators=(",",":")).encode(),
                  "original.json":original_bytes,"changed.json":changed_bytes,"restored.json":target.read_bytes()}
        for name,raw in payloads.items():
            with (out/name).open("xb") as f: f.write(raw)


def test_bad_plan_no_mutation(tmp_path):
    server,_,h=setup(tmp_path)
    allowed(server,h,"snapshot")
    r=execute(server,"wrong","mutate")
    assert r["decision"]["verdict"]=="BLOCK" and r["evidence"] is None
    assert (tmp_path/"qa-state.json").read_bytes()==ORIGINAL

def test_payload_override_denied(tmp_path):
    server,_,h=setup(tmp_path)
    allowed(server,h,"snapshot")
    r=execute(server,h,"mutate",{"path":"elsewhere"})
    assert r["decision"]["verdict"]=="BLOCK" and r["evidence"] is None
    assert (tmp_path/"qa-state.json").read_bytes()==ORIGINAL

def test_unbound_agent_denied(tmp_path):
    server,_,h=setup(tmp_path)
    r=execute(server,h,"snapshot",agent={"agent_id":"other","principal":"qa:other"})
    assert r["decision"]["verdict"]=="BLOCK" and not (tmp_path/"qa-original.bin").exists()

def test_restore_without_snapshot_denied(tmp_path):
    server,_,h=setup(tmp_path)
    r=execute(server,h,"restore")
    assert r["decision"]["verdict"]=="BLOCK" and (tmp_path/"qa-state.json").read_bytes()==ORIGINAL

def test_tampered_ledger_rejected_on_reopen(tmp_path):
    server,kwargs,h=setup(tmp_path)
    allowed(server,h,"snapshot")
    path=tmp_path/"evidence.jsonl"
    row=json.loads(path.read_text()); row["result_hash"]="0"*64
    path.write_text(json.dumps(row)+"\n")
    with pytest.raises(RuntimeError,match="EVIDENCE_CHAIN_INVALID_AT_STARTUP"):
        load_runtime(**kwargs)

@pytest.mark.parametrize("facts,expected",[({"configured":2},"UNKNOWN"),({"encrypted":3,"plain":1},"FAIL")])
def test_assessment_nonpass_through_route(tmp_path,facts,expected):
    server,_,h=setup(tmp_path)
    (tmp_path/"pqc.json").write_text(json.dumps({"schema":"dsg.cluster.pqc.v1","origin":"fixture","checks":[{"id":"wire","rule":"wire_encrypted","facts":facts}]}))
    result=allowed(server,h,"assess")
    assert result["status"]==expected
