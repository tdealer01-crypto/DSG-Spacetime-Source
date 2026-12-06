"""Real public Spacetime + external monitor, isolated test entitlement and CI transport."""
import base64
import hashlib
import json
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dsg_spacetime import AgentIdentity, Entitlement
from dsg_spacetime.mcp_stdio import StdioMcpServer, load_runtime
from dsg_spacetime.runtime import _canonical, _hash

KIT = Path(__file__).resolve().parents[1] / 'integrations' / 'mesh-monitor'
ROUTE = 'route.mesh.status.read'

# Test-only HTTP response. Actual adapter runs in a separate process via the
# unmodified ExecutableAdapter, with its real CLI and input/output contract.
WRAPPER = '''import io, json, runpy, sys, urllib.request
from pathlib import Path
from unittest.mock import patch
fixture, monitor, config = sys.argv[1:]
class Response(io.BytesIO):
    status = 200
class Opener:
    def open(self, req, timeout):
        assert req.get_method() == 'GET'
        assert req.full_url.startswith('https://api.github.com/repos/codehubbers/mesh/commits/')
        return Response(Path(fixture).read_bytes())
sys.argv = [monitor, '--route', '--config', config]
with patch.object(urllib.request, 'build_opener', return_value=Opener()):
    runpy.run_path(monitor, run_name='__main__')
'''


def make_server(tmp_path, fixture, *, licensed=True):
    root = tmp_path / 'kit'
    shutil.copytree(KIT, root, ignore=shutil.ignore_patterns('__pycache__', 'outbox'))
    config = json.loads((root / 'spacetime-deployment.example.json').read_text())
    wrapper = tmp_path / 'transport.py'
    wrapper.write_text(WRAPPER)
    adapter = config['routes'][0]['adapter']
    adapter['command'] = [sys.executable, str(wrapper), str(root / 'fixtures' / fixture),
                          str(root / 'monitor.py'), str(root / 'config.example.json')]
    adapter['env_allowlist'] = []  # Never deliver an external notification in tests.
    config_path = tmp_path / 'deployment.json'
    config_path.write_text(json.dumps(config))
    key = Ed25519PrivateKey.generate()
    now = datetime.now(timezone.utc)
    entitlement = Entitlement(entitlement_id='local-integration-test', customer_id='test-only',
        deployment_id=config['deployment_id'], allowed_routes=(ROUTE if licensed else 'route.other',),
        not_before=now-timedelta(minutes=1), expires_at=now+timedelta(minutes=10), signature_b64='')
    entitlement = entitlement.model_copy(update={'signature_b64':base64.b64encode(key.sign(_canonical(entitlement.unsigned_payload()))).decode()})
    entitlement_path = tmp_path / 'entitlement.json'
    entitlement_path.write_text(entitlement.model_dump_json())
    public_key = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    kwargs = dict(config_path=str(config_path), entitlement_path=str(entitlement_path),
                  evidence_path=str(tmp_path / 'evidence.jsonl'), public_key_b64=public_key)
    runtime, composer, chain = load_runtime(**kwargs)
    return root, StdioMcpServer(runtime, composer, chain), kwargs


def call(server, tool, args):
    result = server.handle({'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':tool,'arguments':args}})
    return result['result']['structuredContent']


def bind(server):
    agent = AgentIdentity(agent_id='test-agent', principal='test:mesh-monitor').model_dump()
    proposal = {'plan_id':'mesh-test-plan','intent':'Read-only CI status','participants':[agent],
        'routes':[{'source_node':'node.monitor','target_node':'node.mesh-monitor','capability':'mesh.status.read'}]}
    bound = call(server,'spacetime_compose',proposal)
    assert bound['verdict'] == 'BOUND'
    return {'plan_id':proposal['plan_id'],'plan_hash':bound['plan_hash'],'route_id':ROUTE,'agent':agent,'payload':{}}


@pytest.mark.parametrize('fixture,expected', [('checks-pass.json','PASS'),('checks-fail.json','FAIL'),('checks-missing.json','BLOCK')])
def test_real_spacetime_route_and_durable_evidence(tmp_path, fixture, expected):
    root, server, kwargs = make_server(tmp_path, fixture)
    request = bind(server)
    result = call(server,'spacetime_execute',request)
    assert result['decision']['verdict'] == 'ALLOW'
    report = result['result']
    assert report['status'] == expected
    assert report['mode'] == 'live'  # mocked HTTP transport, real route mode
    report_hash = report.pop('report_sha256')
    assert report_hash == hashlib.sha256(json.dumps(report,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()).hexdigest()
    report['report_sha256'] = report_hash
    assert result['evidence']['result_hash'] == _hash(report)
    assert report['notification']['status'] == ('NOT_REQUIRED' if expected == 'PASS' else 'QUEUED_LOCAL')
    alerts = list((root/'outbox').glob('*.json'))
    assert len(alerts) == (0 if expected == 'PASS' else 1)
    if alerts:
        assert json.loads(alerts[0].read_text())['status'] == expected
    assert call(server,'spacetime_verify_evidence',{}) == {'valid':True,'records':1}
    runtime, composer, ledger = load_runtime(**kwargs)
    assert call(StdioMcpServer(runtime,composer,ledger),'spacetime_verify_evidence',{}) == {'valid':True,'records':1}


def test_wrong_plan_hash_denies_before_adapter(tmp_path):
    root, server, _ = make_server(tmp_path, 'checks-fail.json')
    request = bind(server)
    request['plan_hash'] = 'wrong'
    result = call(server,'spacetime_execute',request)
    assert result['decision']['verdict'] == 'BLOCK'
    assert result['result'] is None and result['evidence'] is None
    assert not (root/'outbox').exists()
    assert call(server,'spacetime_verify_evidence',{}) == {'valid':True,'records':0}


def test_unlicensed_route_denies_before_adapter(tmp_path):
    root, server, _ = make_server(tmp_path, 'checks-fail.json', licensed=False)
    # Bind directly: Composer may reject an unlicensed proposal in future.
    from dsg_spacetime import Plan
    agent = AgentIdentity(agent_id='test-agent', principal='test:mesh-monitor')
    plan = Plan(plan_id='test-plan',intent='Read status',participants=(agent,),route_ids=(ROUTE,))
    plan_hash = server.runtime.bind_plan(plan)
    result = call(server,'spacetime_execute',{'plan_id':plan.plan_id,'plan_hash':plan_hash,'route_id':ROUTE,'agent':agent.model_dump(),'payload':{}})
    assert result['decision']['verdict'] == 'BLOCK'
    assert result['result'] is None and result['evidence'] is None
    assert not (root/'outbox').exists()


def test_route_payload_cannot_override_target(tmp_path):
    root, server, _ = make_server(tmp_path, 'checks-pass.json')
    request = bind(server)
    request['payload'] = {'repository':'not-allowed'}
    result = call(server,'spacetime_execute',request)
    assert result['decision']['verdict'] == 'ALLOW'
    assert result['result']['status'] == 'BLOCK'
    assert result['result']['reason'] == 'INVALID_CONFIGURATION_OR_PAYLOAD'
    assert result['evidence'] is not None
    assert not (root/'outbox').exists()
