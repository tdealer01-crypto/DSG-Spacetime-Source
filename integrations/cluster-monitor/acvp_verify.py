"""Offline known-answer tests for pinned NIST public sample vectors.
Reference Python implementations only; no production cryptography or certification.
"""
import argparse
import hashlib
import importlib.metadata
import json
from pathlib import Path
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

NIST_SHA = "65370b861b96efd30dfe0daae607bde26a78a5c8"
VECTORS = {
    "ML-KEM-keyGen-FIPS203": "4c338175910d59bfcd33dbe8687d9c772e3947a3",
    "ML-KEM-encapDecap-FIPS203": "7b93e2782989f4b6052a1056cb642a5272453ca5",
    "ML-DSA-keyGen-FIPS204": "1fcb409227f9288d3873fc56c96a69449dc4559f",
    "ML-DSA-sigGen-FIPS204": "4088355c10ecea81456b91400bc1fa2380d57ea6",
    "ML-DSA-sigVer-FIPS204": "f8af6142f52568dcb69f99039a771780a7f48e1d",
}
VERSIONS = {"kyber-py":"1.2.0","dilithium-py":"1.4.0"}
KEM = dict(zip(("ML-KEM-512","ML-KEM-768","ML-KEM-1024"),(ML_KEM_512,ML_KEM_768,ML_KEM_1024)))
DSA = dict(zip(("ML-DSA-44","ML-DSA-65","ML-DSA-87"),(ML_DSA_44,ML_DSA_65,ML_DSA_87)))

def run(root):
    for package,version in VERSIONS.items():
        if importlib.metadata.version(package)!=version: raise ValueError("IMPLEMENTATION_VERSION_MISMATCH")
    rows=[]; files=[]; seen=set()
    for name,pin in VECTORS.items():
        raw=(root/name/"internalProjection.json").read_bytes()
        if hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=pin:
            raise ValueError("NIST_VECTOR_BLOB_MISMATCH "+name)
        data=json.loads(raw)
        groups=data["testGroups"]
        if not groups: raise ValueError("EMPTY_GROUPS")
        files.append({"name":name,"git_blob":pin,"sha256":hashlib.sha256(raw).hexdigest(),"groups":len(groups)})
        for g in groups:
            param=g["parameterSet"]
            alg=(KEM if name.startswith("ML-KEM") else DSA)[param]
            tests=g["tests"]
            if not tests: raise ValueError("EMPTY_TESTS")
            for t in tests:
                identity=(name,g["tgId"],t["tcId"])
                if identity in seen: raise ValueError("DUPLICATE_VECTOR_ID")
                seen.add(identity)
                def hx(k): return bytes.fromhex(t[k])
                try:
                    if name=="ML-KEM-keyGen-FIPS203":
                        op="keyGen"; ok=alg._keygen_internal(hx("d"),hx("z"))==(hx("ek"),hx("dk"))
                    elif name=="ML-KEM-encapDecap-FIPS203":
                        if "m" in t:
                            op="encap"; ok=alg._encaps_internal(hx("ek"),hx("m"))==(hx("k"),hx("c"))
                        else:
                            op="decap"; dk=bytes.fromhex(t.get("dk",g.get("dk","")))
                            ok=alg.decaps(dk,hx("c"))==hx("k")
                    elif name=="ML-DSA-keyGen-FIPS204":
                        op="keyGen"; ok=alg._keygen_internal(hx("seed"))==(hx("pk"),hx("sk"))
                    elif name=="ML-DSA-sigGen-FIPS204":
                        op="sigGen"
                        deterministic=g["deterministic"]
                        if type(deterministic) is not bool: raise ValueError("INVALID_DETERMINISTIC_FLAG")
                        if deterministic:
                            if "rnd" in t: raise ValueError("UNEXPECTED_RANDOMNESS")
                            rnd=bytes(32)
                        else:
                            rnd=hx("rnd")
                            if len(rnd)!=32: raise ValueError("INVALID_RANDOMNESS_LENGTH")
                        ok=alg._sign_internal(hx("sk"),hx("message"),rnd)==hx("signature")
                    else:
                        op="sigVer"; pk=bytes.fromhex(t.get("pk",g.get("pk","")))
                        if type(t["testPassed"]) is not bool: raise ValueError("INVALID_EXPECTED_BOOLEAN")
                        ok=alg._verify_internal(pk,hx("message"),hx("signature"))==t["testPassed"]
                    row={"file":name,"tgId":g["tgId"],"tcId":t["tcId"],"parameter":param,"operation":op,"status":"PASS" if ok else "FAIL"}
                    if op=="sigVer": row["expected_valid"]=t["testPassed"]
                except Exception as exc:
                    row={"file":name,"tgId":g["tgId"],"tcId":t["tcId"],"parameter":param,"operation":"error","status":"FAIL","error_type":type(exc).__name__}
                rows.append(row)
    summary={}
    for r in rows:
        key=r["parameter"]+"/"+r["operation"]
        counts=summary.setdefault(key,{"PASS":0,"FAIL":0})
        counts[r["status"]]+=1
    required={p+"/"+o for p in KEM for o in ("keyGen","encap","decap")}|{p+"/"+o for p in DSA for o in ("keyGen","sigGen","sigVer")}
    complete=required<=summary.keys()
    negative=sum(r.get("expected_valid") is False for r in rows)
    positive=sum(r.get("expected_valid") is True for r in rows)
    matched=sum(r["status"]=="PASS" for r in rows)
    return {"schema":"dsg.cluster.acvp.sample.v1","scope":"pinned NIST public sample KATs on reference Python implementations; not ACVP certification or M10 evidence","nist_commit":NIST_SHA,"implementations":VERSIONS,"files":files,"summary":summary,"total":len(rows),"matched":matched,"sigver_expected_valid":positive,"sigver_expected_invalid":negative,"coverage_complete":complete,"status":"PASS" if rows and matched==len(rows) and complete and positive and negative else "FAIL","rows":rows}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vectors",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    report=run(args.vectors)
    raw=json.dumps(report,sort_keys=True,separators=(",",":")).encode()
    args.output.write_bytes(raw)
    print("DSG_ACVP_RECEIPT "+json.dumps({**{k:v for k,v in report.items() if k!="rows"},"report_sha256":hashlib.sha256(raw).hexdigest()},sort_keys=True))
    for row in report["rows"]:
        if row["status"]!="PASS": print("DSG_ACVP_CASE_FAILURE "+json.dumps(row))
    return 0 if report["status"]=="PASS" else 1

if __name__=="__main__":
    raise SystemExit(main())
