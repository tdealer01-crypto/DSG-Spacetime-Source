"""Build allowlisted QA artifact manifest and optionally emit byte-preserving log transport."""
import argparse, base64, hashlib, importlib.metadata, json, os, platform, re, subprocess
from pathlib import Path
from verify_bundle import FILES,verify,VERIFIER
def main():
    p=argparse.ArgumentParser(); p.add_argument("bundle",type=Path); p.add_argument("--logs",type=Path,required=True); p.add_argument("--emit",action="store_true"); a=p.parse_args()
    root=a.bundle
    source=subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()
    expected=os.getenv("CODEBUILD_RESOLVED_SOURCE_VERSION",source)
    if expected!=source: raise ValueError("SOURCE_MISMATCH")
    build=os.getenv("CODEBUILD_BUILD_ID","local-reproduction")
    counts={}
    for key in ("standalone","cluster","mesh","runtime"):
        s=(a.logs/(key+".log")).read_text()
        m=re.search(r"Ran (\d+) tests",s) if key!="runtime" else re.search(r"(\d+) passed in ",s)
        if not m or (key!="runtime" and not re.search(r"^OK$",s,re.M)): raise ValueError("SUITE_RESULT "+key)
        counts[key]=int(m[1])
    suites={"source_sha":source,"build_id":build,"standalone_verifier":VERIFIER,"counts":counts,"versions":{k:importlib.metadata.version(k) for k in ("z3-solver","kyber-py","dilithium-py","pytest","pydantic","cryptography")},"python":platform.python_version(),"architecture":platform.machine()}
    (root/"suite-results.json").write_text(json.dumps(suites,sort_keys=True,separators=(",",":")))
    files={}
    for name in sorted(FILES):
        raw=(root/name).read_bytes()
        files[name]={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
    manifest={"schema":"dsg.cluster.r4.qa.bundle.v1","source_sha":source,"build_id":build,"files":files,"scope":"new QA reproduction; not historical R4 artifact recovery"}
    (root/"manifest.json").write_text(json.dumps(manifest,sort_keys=True,separators=(",",":")))
    print("DSG_BUNDLE_VERIFY "+json.dumps(verify(root,source),sort_keys=True))
    if a.emit:
        for name in sorted(FILES|{"manifest.json"}):
            data=base64.b64encode((root/name).read_bytes()).decode()
            chunks=[data[i:i+3000] for i in range(0,len(data),3000)]
            for i,chunk in enumerate(chunks): print("DSG_QA_ARTIFACT "+json.dumps({"name":name,"index":i,"total":len(chunks),"base64":chunk},separators=(",",":")))
if __name__=="__main__": main()
