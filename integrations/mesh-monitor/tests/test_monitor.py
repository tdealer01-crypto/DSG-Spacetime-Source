import json, os, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import Mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import monitor as m
BASE=Path(__file__).resolve().parents[1]
SHA='54a5701b98a21c2726f4db52814a689f54398991'

class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); shutil.copytree(BASE/'fixtures',self.root/'fixtures')
        self.cfg=m.read_json(BASE/'config.example.json'); self.path=self.root/'config.json'
        self.save()
    def save(self): self.path.write_text(json.dumps(self.cfg))
    def run_fixture(self, name='pass', **kwargs):
        self.cfg['fixture_checks']=f'fixtures/checks-{name}.json'; self.save()
        return m.run(self.path, fixture=True, **kwargs)
    def test_fixture_pass(self):
        r=self.run_fixture(); self.assertEqual(r['status'],'PASS'); self.assertEqual(r['notification']['status'],'NOT_REQUIRED'); self.assertEqual(r['report_sha256'],m.digest({k:v for k,v in r.items() if k!='report_sha256'}))
    def test_expected_weakened_fail_is_not_alarm(self):
        r=self.run_fixture(); self.assertEqual(r['checks'][1]['status'],'PASS'); self.assertEqual(sum(x['reported']=='FAIL' for x in r['checks'][1]['checks']),4)
    def test_ci_failure_queues_alert(self):
        r=self.run_fixture('fail'); self.assertEqual(r['status'],'FAIL'); self.assertEqual(r['notification']['status'],'QUEUED_LOCAL'); self.assertTrue((self.root/'outbox'/f"{r['notification']['alert_id']}.json").is_file())
    def test_no_checks_blocks(self): self.assertEqual(self.run_fixture('missing')['status'],'BLOCK')
    def test_hash_tamper(self):
        p=self.root/'fixtures/evidence/guarded.json'; r=m.read_json(p); r['status']='FAIL'; p.write_text(json.dumps(r)); self.assertEqual(self.run_fixture()['checks'][1]['status'],'FAIL')
    def test_model_tamper(self):
        p=self.root/'fixtures/models/guarded.json'; r=m.read_json(p); r['assumptions'].append(True); p.write_text(json.dumps(r)); self.assertEqual(self.run_fixture()['checks'][1]['status'],'FAIL')
    def test_wrong_source(self):
        p=self.root/'fixtures/evidence/guarded.json'; r=m.read_json(p); r['source']['mesh_proposal_head']='0'*40; r.pop('evidence_sha256'); r['evidence_sha256']=m.digest(r); p.write_text(json.dumps(r)); self.assertEqual(self.run_fixture()['checks'][1]['status'],'BLOCK')
    def test_missing_report(self):
        (self.root/'fixtures/evidence/guarded.json').unlink(); self.assertEqual(self.run_fixture()['status'],'BLOCK')
    def test_bad_check_sha(self):
        snap=m.read_json(BASE/'fixtures/checks-pass.json'); snap['check_runs'][0]['head_sha']='0'*40; self.assertEqual(m.ci_check(snap,SHA,self.cfg['required_checks'])['status'],'BLOCK')
    def test_incomplete_pagination(self):
        snap=m.read_json(BASE/'fixtures/checks-pass.json'); snap['total_count']=101; self.assertEqual(m.ci_check(snap,SHA,self.cfg['required_checks'])['status'],'BLOCK')
    def test_pending(self):
        snap=m.read_json(BASE/'fixtures/checks-pass.json'); snap['check_runs'][0]['status']='in_progress'; self.assertEqual(m.ci_check(snap,SHA,self.cfg['required_checks'])['status'],'BLOCK')
    def test_ambiguous_check(self):
        snap=m.read_json(BASE/'fixtures/checks-pass.json'); snap['check_runs']*=2; snap['total_count']=2; self.assertEqual(m.ci_check(snap,SHA,self.cfg['required_checks'])['status'],'BLOCK')
    def test_fixture_never_sends(self):
        send=Mock(); r=self.run_fixture('fail',send=send,webhook='https://example.invalid/hook'); send.assert_not_called(); self.assertEqual(r['notification']['status'],'QUEUED_LOCAL')
    def test_live_uses_fixed_read_endpoint(self):
        fetch=Mock(return_value=m.read_json(BASE/'fixtures/checks-missing.json')); r=m.run(self.path,fetch=fetch); fetch.assert_called_once_with(f'https://api.github.com/repos/codehubbers/mesh/commits/{SHA}/check-runs?per_page=100'); self.assertEqual(r['status'],'BLOCK')
    def test_webhook_send_and_deduplicate(self):
        fetch=Mock(return_value=m.read_json(BASE/'fixtures/checks-fail.json')); send=Mock(return_value=204)
        a=m.run(self.path,fetch=fetch,send=send,webhook='https://example.invalid/hook'); b=m.run(self.path,fetch=fetch,send=send,webhook='https://example.invalid/hook')
        self.assertEqual(a['notification']['status'],'HTTP_ACCEPTED'); self.assertEqual(b['notification']['status'],'ALREADY_SENT'); send.assert_called_once(); self.assertEqual(send.call_args.kwargs['method'],'POST')
    def test_webhook_failure_retains_alert(self):
        fetch=Mock(return_value=m.read_json(BASE/'fixtures/checks-fail.json')); send=Mock(side_effect=OSError())
        r=m.run(self.path,fetch=fetch,send=send,webhook='https://example.invalid/hook'); self.assertEqual(r['notification']['status'],'DELIVERY_FAILED'); self.assertEqual(len(list((self.root/'outbox').glob('*.json'))),1)
    def test_invalid_webhook(self):
        fetch=Mock(return_value=m.read_json(BASE/'fixtures/checks-fail.json')); send=Mock(); r=m.run(self.path,fetch=fetch,send=send,webhook='http://example.invalid/hook'); send.assert_not_called(); self.assertEqual(r['notification']['status'],'DELIVERY_FAILED')
    def test_network_failure_blocks(self):
        r=m.run(self.path,fetch=Mock(side_effect=OSError())); self.assertEqual(r['checks'][0]['reason'],'CHECK_SOURCE_UNAVAILABLE')
    def test_required_replay_without_verifier_blocks(self):
        self.cfg['require_solver_replay']=True; self.save(); self.assertEqual(self.run_fixture()['status'],'BLOCK')
    def test_replay_missing_executable_blocks(self):
        self.cfg.update(require_solver_replay=True,verifier_command=['/no/such/verifier']); self.assertEqual(self.run_fixture()['checks'][2]['status'],'BLOCK')
    def test_route_denies_payload_overrides(self):
        p=subprocess.run([sys.executable,str(BASE/'monitor.py'),'--route','--config',str(self.path)], input='{"repository":"other/repo"}',text=True,capture_output=True,check=True); self.assertEqual(json.loads(p.stdout)['status'],'BLOCK')
    def test_route_denies_fixture(self):
        p=subprocess.run([sys.executable,str(BASE/'monitor.py'),'--route','--fixture','--config',str(self.path)], input='{}',text=True,capture_output=True,check=True); self.assertEqual(json.loads(p.stdout)['status'],'BLOCK')
    def test_cli_exit_codes(self):
        for name,expected in [('pass',0),('fail',1),('missing',2)]:
            self.cfg['fixture_checks']=f'fixtures/checks-{name}.json'; self.save(); p=subprocess.run([sys.executable,str(BASE/'monitor.py'),'--fixture','--config',str(self.path)],text=True,capture_output=True); self.assertEqual(p.returncode,expected); self.assertIn('status',json.loads(p.stdout))
    def test_no_mesh_write_method(self):
        with self.assertRaises(ValueError): m.request_json('https://example.invalid/data')
    def test_config_target_fixed(self):
        self.cfg['repository']='other/repo'; self.save(); self.assertRaises(ValueError,m.run,self.path,True)

if __name__=='__main__': unittest.main()
