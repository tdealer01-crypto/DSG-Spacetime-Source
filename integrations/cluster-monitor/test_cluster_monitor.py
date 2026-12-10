import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import cluster_monitor as m

SNAPSHOT = {"schema": "dsg.cluster.snapshot.v1", "origin": "fixture",
            "total_nodes": 8, "active_nodes": 8, "free_storage_gib": 200}
FIXED = "Take 2 nodes offline; keep at least 6 active nodes; reserve 50 GiB; keep at least 100 GiB free."
OPT = "Maximize offline up to 5 nodes; keep at least 6 active nodes; reserve 50 GiB; keep at least 100 GiB free."

class ClusterTests(unittest.TestCase):
    def test_feasible(self):
        self.assertEqual(m.evaluate(SNAPSHOT, FIXED)["status"], "PASS")

    def test_node_failure(self):
        r = m.evaluate(SNAPSHOT, FIXED.replace("Take 2", "Take 3"))
        self.assertEqual(r["status"], "FAIL")
        self.assertTrue(any(p["counterexample"] for p in r["checks"][0]["evidence"]["results"] if p["status"] == "FAIL"))

    def test_storage_failure(self):
        self.assertEqual(m.evaluate(SNAPSHOT, FIXED.replace("reserve 50", "reserve 150"))["status"], "FAIL")

    def test_ambiguous(self):
        self.assertEqual(m.evaluate(SNAPSHOT, "Keep the cluster safe")["status"], "BLOCK")
        self.assertEqual(m.evaluate(SNAPSHOT, FIXED.replace("nodes offline", "nodes"))["status"], "BLOCK")
        self.assertEqual(m.evaluate(SNAPSHOT, OPT.replace("nodes;", "nodes offline;"), 2)["status"], "BLOCK")

    def test_missing_and_boolean_data(self):
        bad = dict(SNAPSHOT)
        del bad["active_nodes"]
        self.assertEqual(m.evaluate(bad, FIXED)["status"], "BLOCK")
        self.assertEqual(m.evaluate(dict(SNAPSHOT, active_nodes=True), FIXED)["status"], "BLOCK")

    def test_invalid_snapshot_bounds(self):
        self.assertEqual(m.evaluate(dict(SNAPSHOT, active_nodes=9), FIXED)["status"], "BLOCK")

    def test_no_aimo_candidate(self):
        r = m.evaluate(SNAPSHOT, OPT)
        self.assertEqual(r["status"], "BLOCK")
        self.assertEqual(r["aimo_execution"], "NOT_VERIFIED")

    def test_optimal_external_candidate(self):
        r = m.evaluate(SNAPSHOT, OPT, 2)
        self.assertEqual(r["status"], "PASS")
        self.assertEqual(r["checks"][1]["name"], "optimality")
        self.assertEqual(r["aimo_execution"], "NOT_VERIFIED")

    def test_suboptimal_candidate(self):
        r = m.evaluate(SNAPSHOT, OPT, 1)
        self.assertEqual(r["status"], "FAIL")
        self.assertEqual(r["checks"][1]["status"], "FAIL")

    def test_infeasible_candidate(self):
        r = m.evaluate(SNAPSHOT, OPT, 3)
        self.assertEqual(r["status"], "FAIL")
        self.assertEqual(len(r["checks"]), 1)

    def test_fixed_override(self):
        self.assertEqual(m.evaluate(SNAPSHOT, FIXED, 1)["status"], "BLOCK")

    def test_missing_solver(self):
        with patch.object(m, "_verify_model", side_effect=ImportError("missing solver")):
            self.assertEqual(m.evaluate(SNAPSHOT, FIXED)["status"], "BLOCK")

    def test_duplicate_snapshot_keys(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "snapshot.json"
            path.write_text('{"active_nodes":1,"active_nodes":2}')
            with self.assertRaises(ValueError):
                m.load_snapshot(path)

    def test_local_alert_and_report_hash(self):
        with tempfile.TemporaryDirectory() as d:
            r = m.finalize(m.evaluate(SNAPSHOT, FIXED.replace("Take 2", "Take 3")), d)
            self.assertEqual(r["notification"]["status"], "QUEUED_LOCAL")
            self.assertEqual(len(list(Path(d).glob("*.json"))), 1)
            self.assertEqual(r["report_sha256"], m.digest({k:v for k,v in r.items() if k != "report_sha256"}))

    def test_cli_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            snapshot = root / "snapshot.json"
            snapshot.write_text(json.dumps(SNAPSHOT))
            out = root / "report.json"
            rc = m.main(["--snapshot", str(snapshot), "--request", FIXED, "--output", str(out), "--outbox", str(root / "alerts")])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.read_text())["status"], "PASS")

if __name__ == "__main__":
    unittest.main()
