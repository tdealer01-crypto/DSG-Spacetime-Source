"""QA-only executable adapter for disposable test-file rollback and offline policy.
Not a Windows collector, production repair tool, or general file API.
"""
import hashlib
import json
import os
from pathlib import Path
import sys

def sha(raw): return hashlib.sha256(raw).hexdigest()

def write(path, raw):
    stage=path.with_suffix(".stage")
    with stage.open("xb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    os.replace(stage,path)

def run(root, operation, payload):
    if payload != {}: raise ValueError("PAYLOAD_NOT_ALLOWED")
    target=root/"qa-state.json"
    snap=root/"qa-original.bin"
    if operation=="snapshot":
        raw=target.read_bytes()
        with snap.open("xb") as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
        return {"status":"PASS","snapshot_sha256":sha(raw)}
    if operation=="mutate":
        original=snap.read_bytes()
        if target.read_bytes()!=original: raise ValueError("PRECONDITION")
        changed=b'{"storage_level":2,"scope":"qa-fixture"}\n'
        if changed==original: raise ValueError("NO_CHANGE")
        write(target,changed)
        return {"status":"PASS","before_sha256":sha(original),"after_sha256":sha(target.read_bytes())}
    if operation=="restore":
        original=snap.read_bytes()
        before=target.read_bytes()
        if before==original: raise ValueError("NO_CHANGED_STATE")
        write(target,original)
        after=target.read_bytes()
        return {"status":"PASS" if after==original else "FAIL","before_sha256":sha(before),"restored_sha256":sha(after),"snapshot_sha256":sha(original)}
    if operation=="read":
        raw=target.read_bytes()
        return {"status":"PASS","sha256":sha(raw),"storage_level":json.loads(raw)["storage_level"]}
    if operation=="assess":
        import cluster_monitor as m
        import pqc_evidence as q
        snapshot=m.load_snapshot(root/"snapshot.json")
        goal="Take 2 nodes offline; keep at least 6 active nodes; reserve 50 GiB; keep at least 100 GiB free."
        cluster=m.evaluate(snapshot,goal)
        pqc=q.evaluate(q.load(root/"pqc.json"),m.digest)
        result={"schema":"dsg.cluster.qa.assessment.v1","origin":"fixture","cluster":cluster,"pqc":pqc,"status":q.combined_status(cluster["checks"]+pqc["checks"])}
        result["report_sha256"]=m.digest(result)
        return result
    raise ValueError("OPERATION_NOT_ALLOWED")

if __name__=="__main__":
    if len(sys.argv)!=3: raise SystemExit(2)
    root=Path(sys.argv[1]).resolve(strict=True)
    if not root.is_dir(): raise SystemExit(2)
    print(json.dumps(run(root,sys.argv[2],json.load(sys.stdin)),sort_keys=True))
