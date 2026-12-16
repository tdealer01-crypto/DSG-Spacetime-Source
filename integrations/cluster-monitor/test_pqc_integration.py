import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import cluster_monitor as monitor
import pqc_policy
import pqc_evidence as pqc
from test_cluster_monitor import SNAPSHOT, FIXED

class OriginalPolicyCases(unittest.TestCase):
    pass

def make_test(case):
    def test(self):
        self.assertEqual(pqc_policy.evaluate(case["rule"],case["facts"])["status"],case["expected"])
    return test

for case in json.loads(Path(__file__).with_name("cases.json").read_text()):
    setattr(OriginalPolicyCases,"test_"+case["id"],make_test(case))

class IntegratedTests(unittest.TestCase):
    def run_case(self, checks, request=FIXED, raw=None):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"snapshot.json").write_text(json.dumps(SNAPSHOT))
            document={"schema":pqc.SCHEMA,"origin":"fixture","checks":checks}
            (root/"pqc.json").write_text(json.dumps(document) if raw is None else raw)
            rc=monitor.main(["--snapshot",str(root/"snapshot.json"),"--request",request,"--pqc-evidence",str(root/"pqc.json"),"--output",str(root/"report.json"),"--outbox",str(root/"outbox")])
            report=json.loads((root/"report.json").read_text())
            self.assertEqual(report["report_sha256"],monitor.digest({k:v for k,v in report.items() if k!="report_sha256"}))
            return rc,report
    def case(self,facts):
        return [{"id":"wire","rule":"wire_encrypted","facts":facts}]
    def test_combined_pass(self):
        rc,r=self.run_case(self.case({"encrypted":10,"plain":0}))
        self.assertEqual((rc,r["cluster_status"],r["pqc"]["status"],r["status"]),(0,"PASS","PASS","PASS"))
    def test_pqc_fail(self):
        rc,r=self.run_case(self.case({"encrypted":9,"plain":1}))
        self.assertEqual((rc,r["status"]),(1,"FAIL"))
        self.assertEqual(r["notification"]["status"],"QUEUED_LOCAL")
    def test_unknown_never_pass(self):
        rc,r=self.run_case(self.case({"configured":2}))
        self.assertEqual((rc,r["status"]),(2,"UNKNOWN"))
    def test_cluster_fail_pqc_pass(self):
        rc,r=self.run_case(self.case({"encrypted":10,"plain":0}),FIXED.replace("Take 2","Take 3"))
        self.assertEqual((rc,r["cluster_status"],r["pqc"]["status"],r["status"]),(1,"FAIL","PASS","FAIL"))
    def test_duplicate_json_block(self):
        rc,r=self.run_case([],raw='{"schema":"dsg.cluster.pqc.v1","schema":"dsg.cluster.pqc.v1"}')
        self.assertEqual((rc,r["status"]),(2,"BLOCK"))
    def test_bad_fact_block(self):
        rc,r=self.run_case(self.case({"encrypted":True,"plain":0}))
        self.assertEqual((rc,r["status"]),(2,"BLOCK"))
    def test_replay(self):
        checks=self.case({"encrypted":10,"plain":0})
        self.assertEqual(self.run_case(checks)[1],self.run_case(checks)[1])
    def test_empty_checks_block(self):
        rc,r=self.run_case([])
        self.assertEqual((rc,r["status"]),(2,"BLOCK"))
    def test_solver_unavailable_block(self):
        with patch.object(pqc_policy,"evaluate",side_effect=ImportError("solver unavailable")):
            rc,r=self.run_case(self.case({"encrypted":10,"plain":0}))
        self.assertEqual((rc,r["status"]),(2,"BLOCK"))
