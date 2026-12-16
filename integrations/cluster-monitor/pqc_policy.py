"""Scoped M10 evidence-policy model; not a cryptographic algorithm or live cluster test."""
import json
import hashlib
from z3 import Solver, Int, Bool, Not, And, Or, sat, unsat

def evaluate(rule, facts):
    s=Solver()
    def integer(name, lo=0):
        x=Int(name); s.add(x>=lo)
        if name in facts:
            if type(facts[name]) is not int or facts[name]<lo: raise ValueError(name)
            s.add(x==facts[name])
        return x
    def boolean(name):
        x=Bool(name)
        if name in facts:
            if type(facts[name]) is not bool: raise ValueError(name)
            s.add(x==facts[name])
        return x
    try:
        if rule in ("kem_parameter","dsa_parameter"):
            p=integer("parameter")
            wanted=1024 if rule=="kem_parameter" else 87
            prop=p==wanted
        elif rule=="pqc_observed":
            prop=boolean("negotiated_pqc")
        elif rule=="wire_encrypted":
            enc=integer("encrypted"); plain=integer("plain")
            if "encrypted" not in facts or "plain" not in facts or facts["encrypted"]+facts["plain"]==0:
                return {"status":"UNKNOWN","reason":"NO_NONEMPTY_WIRE_SAMPLE"}
            prop=And(enc>0,plain==0)
        elif rule=="reported_consistency":
            prop=boolean("reported_signed")==boolean("observed_signed")
        elif rule=="session_fresh":
            prop=boolean("renewed_after_change")
        elif rule=="rollback":
            prop=And(boolean("restored_config"),boolean("remeasured"))
        else: raise ValueError("unknown rule")
        if s.check()!=sat: return {"status":"BLOCK","reason":"INVALID_OR_UNSAT_FACTS"}
        s.push(); s.add(Not(prop)); a=s.check()
        counterexample={str(d):str(s.model()[d]) for d in s.model().decls()} if a==sat else None
        s.pop(); s.push(); s.add(prop); b=s.check(); s.pop()
        if a==unsat: return {"status":"PASS"}
        if b==unsat: return {"status":"FAIL","counterexample":counterexample}
        return {"status":"UNKNOWN","reason":"NOT_ENTAILED_BY_FACTS"}
    except (ValueError,TypeError,KeyError):
        return {"status":"BLOCK","reason":"INVALID_INPUT"}

def sha(data):
    return hashlib.sha256(data).hexdigest()

if __name__=="__main__":
    from pathlib import Path
    import sys
    cases=json.loads(Path(__file__).with_name("cases.json").read_text())
    rows=[]
    for c in cases:
        actual=evaluate(c["rule"],c["facts"])
        rows.append(dict(id=c["id"],origin=c["origin"],expected=c["expected"],actual=actual,match=actual["status"]==c["expected"]))
    report=dict(scope="offline policy fixtures only; not raw M10, ACVP, Windows or CNSA compliance",total=len(rows),matched=sum(r["match"] for r in rows),rows=rows)
    print(json.dumps(report,sort_keys=True))
    sys.exit(0 if report["matched"]==report["total"] else 1)
