#!/usr/bin/env python3
"""External read-only monitor; no Mesh runtime or repository writes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import subprocess
import tempfile
import urllib.request
from urllib.parse import urlsplit
from datetime import datetime, timezone

SHA = re.compile(r'[a-f0-9]{40}\Z')
HEX = re.compile(r'[a-f0-9]{64}\Z')
LIMIT = 2_000_000
REPO = 'codehubbers/mesh'
VERIFIER = 'c3b4104289d9e039b0a15bca4842868af4f2707f'
PROPERTIES = {'allocation_is_bounded', 'allocation_requires_cookie', 'budget_preserved'}
CASES = {'guarded': 'PASS', 'ack_not_counted': 'FAIL', 'retry_not_counted': 'FAIL',
         'cookie_gate_missing': 'FAIL', 'allocation_cap_missing': 'FAIL'}

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
        ensure_ascii=True, allow_nan=False).encode()).hexdigest()

def read_json(path):
    with open(path, 'rb') as f:
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError('INPUT_TOO_LARGE')
    return json.loads(data)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def request_json(url, method='GET', body=None):
    if urlsplit(url).scheme != 'https':
        raise ValueError('HTTPS_REQUIRED')
    headers = {'Accept': 'application/json', 'User-Agent': 'DSG-Mesh-Monitor/0.1'}
    if method == 'GET':
        if urlsplit(url).netloc != 'api.github.com':
            raise ValueError('GITHUB_HOST_REQUIRED')
        headers['X-GitHub-Api-Version'] = '2022-11-28'
    else:
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=8) as response:
        data = response.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError('RESPONSE_TOO_LARGE')
        return json.loads(data) if method == 'GET' else response.status

def check(name, status, reason, **extra):
    return dict(name=name, status=status, reason=reason, **extra)

def ci_check(snapshot, sha, required):
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get('check_runs'), list):
        return check('ci', 'BLOCK', 'INVALID_CHECK_RUN_RESPONSE')
    runs = snapshot['check_runs']
    if type(snapshot.get('total_count')) is not int or snapshot['total_count'] != len(runs) or len(runs) > 100:
        return check('ci', 'BLOCK', 'INCOMPLETE_CHECK_RUN_RESPONSE')
    if any(not isinstance(r, dict) or r.get('head_sha') != sha for r in runs):
        return check('ci', 'BLOCK', 'CHECK_RUN_SHA_MISMATCH')
    states = []
    for item in required:
        matches = [r for r in runs if r.get('name') == item['name'] and isinstance(r.get('app'), dict)
                   and r['app'].get('slug') == item['app']]
        if len(matches) != 1:
            states.append(check(item['name'], 'BLOCK', 'MISSING_OR_AMBIGUOUS_CHECK'))
            continue
        r = matches[0]
        if r.get('status') != 'completed':
            states.append(check(item['name'], 'BLOCK', 'CHECK_NOT_COMPLETE'))
        elif r.get('conclusion') == 'success':
            states.append(check(item['name'], 'PASS', 'CHECK_SUCCEEDED'))
        elif r.get('conclusion') in {'failure', 'timed_out', 'cancelled', 'action_required', 'startup_failure'}:
            states.append(check(item['name'], 'FAIL', 'CHECK_FAILED'))
        else:
            states.append(check(item['name'], 'BLOCK', 'CHECK_NOT_SUCCESSFUL'))
    status = aggregate(states)
    return check('ci', status, 'REQUIRED_CHECKS_'+status, checks=states, observed_count=len(runs))

def aggregate(items):
    values = {i['status'] for i in items}
    return 'FAIL' if 'FAIL' in values else 'BLOCK' if 'BLOCK' in values or not items else 'PASS'

def evidence_check(root, sha):
    checks = []
    for name, expected in CASES.items():
        try:
            model = read_json(root/'models'/f'{name}.json')
            report = read_json(root/'evidence'/f'{name}.json')
            if not isinstance(report, dict) or report.get('schema') != 'dsg.invariant-evidence.v1':
                raise ValueError('INVALID_REPORT')
            if report.get('evidence_sha256') != digest({k:v for k,v in report.items() if k != 'evidence_sha256'}):
                checks.append(check(name, 'FAIL', 'EVIDENCE_HASH_MISMATCH')); continue
            if report.get('model_sha256') != digest(model):
                checks.append(check(name, 'FAIL', 'MODEL_HASH_MISMATCH')); continue
            source = report.get('source') or {}
            if source.get('mesh_proposal_head') != sha or source.get('verifier_git_commit') != VERIFIER:
                checks.append(check(name, 'BLOCK', 'SOURCE_BINDING_MISMATCH')); continue
            if model.get('schema') != 'dsg.invariants.v1' or set(model.get('properties', {})) != PROPERTIES:
                raise ValueError('MODEL_PROPERTY_SET_MISMATCH')
            results = report.get('results', [])
            if len(results) != len(PROPERTIES) or {r.get('id') for r in results} != PROPERTIES:
                raise ValueError('REPORT_PROPERTY_SET_MISMATCH')
            if report.get('assumptions_result') != 'sat':
                raise ValueError('ASSUMPTIONS_NOT_SAT')
            if any(r.get('status') not in {'PASS','FAIL'} or r.get('solver_result') != {'PASS':'unsat','FAIL':'sat'}[r['status']]
                   or not HEX.fullmatch(str(r.get('query_sha256',''))) for r in results):
                raise ValueError('INVALID_SOLVER_RESULT')
            actual = aggregate(results)
            if actual != report.get('status') or actual != expected:
                checks.append(check(name, 'FAIL', 'UNEXPECTED_MODEL_VERDICT')); continue
            checks.append(check(name, 'PASS', 'EXPECTED_REPORTED_VERDICT', reported=actual))
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            checks.append(check(name, 'BLOCK', 'MISSING_OR_INVALID_EVIDENCE'))
    status = aggregate(checks)
    return check('model_evidence', status, 'REPORT_CONSISTENCY_'+status, checks=checks,
                 scope='hash and source consistency only; no independent solver replay or authenticity proof')

def replay_check(root, command, sha):
    """Run a separately installed, reviewed verifier; never execute model content."""
    if command is None:
        return check('solver_replay', 'BLOCK', 'VERIFIER_NOT_CONFIGURED')
    if (not isinstance(command, list) or not command or
        not all(isinstance(x, str) and x for x in command) or not Path(command[0]).is_absolute()):
        return check('solver_replay', 'BLOCK', 'INVALID_VERIFIER_COMMAND')
    checks = []
    for name, expected in CASES.items():
        try:
            model = root/'models'/f'{name}.json'
            old = read_json(root/'evidence'/f'{name}.json')
            if (old.get('model_sha256') != digest(read_json(model)) or
                (old.get('source') or {}).get('mesh_proposal_head') != sha):
                raise ValueError('UNBOUND_MODEL')
            with tempfile.TemporaryDirectory() as d:
                output = Path(d)/'result.json'
                proc = subprocess.run([*command, 'check', str(model), '--output', str(output)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20, check=False,
                    env={'PATH': os.environ.get('PATH', ''), 'LANG': 'C.UTF-8'})
                if proc.returncode not in (0, 1):
                    raise ValueError('VERIFIER_BLOCKED')
                new = read_json(output)
                if (new.get('evidence_sha256') != digest({k:v for k,v in new.items() if k != 'evidence_sha256'}) or
                    new.get('model_sha256') != old['model_sha256'] or new.get('assumptions_result') != 'sat'):
                    raise ValueError('INVALID_REPLAY_REPORT')
                def verdicts(r):
                    return sorted((x['id'], x['status'], x['solver_result'], x['query_sha256']) for x in r['results'])
                passed = (new.get('status') == expected and proc.returncode == {'PASS':0,'FAIL':1}[expected]
                          and verdicts(new) == verdicts(old))
                checks.append(check(name, 'PASS' if passed else 'FAIL',
                    'REPLAY_MATCH' if passed else 'REPLAY_MISMATCH'))
        except (OSError, ValueError, TypeError, AttributeError, KeyError, subprocess.SubprocessError):
            checks.append(check(name, 'BLOCK', 'REPLAY_UNAVAILABLE_OR_INVALID'))
    status = aggregate(checks)
    return check('solver_replay', status, 'REPLAY_'+status, checks=checks,
                 scope='local configured verifier replay; operator must verify executable provenance')

def atomic_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False, encoding='utf-8') as f:
        temp = Path(f.name)
        try:
            json.dump(obj, f, sort_keys=True, indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)

def notify(result, outbox, send=request_json, webhook=None):
    if result['status'] == 'PASS':
        return {'status':'NOT_REQUIRED'}
    alert = {'schema':'dsg.mesh.alert.v1','repository':REPO,'source_sha':result['source_sha'],
             'mode':result['mode'],'status':result['status'], 'checks':result['checks']}
    alert_id = digest(alert)
    alert['alert_id'] = alert_id
    atomic_json(outbox/f'{alert_id}.json', alert)
    if not webhook:
        return {'status':'QUEUED_LOCAL', 'alert_id':alert_id}
    if result['mode'] != 'live':
        return {'status':'QUEUED_LOCAL', 'alert_id':alert_id, 'reason':'FIXTURE_NO_EXTERNAL_SEND'}
    marker = outbox/f'{alert_id}.delivered.json'
    if marker.exists():
        return {'status':'ALREADY_SENT', 'alert_id':alert_id}
    try:
        url = urlsplit(webhook)
        if (url.scheme != 'https' or not url.hostname or url.username or url.password or url.fragment
            or url.hostname == 'github.com' or url.hostname.endswith('.github.com')):
            raise ValueError('INVALID_WEBHOOK')
        status = send(webhook, method='POST', body=json.dumps(alert).encode())
        if not 200 <= status < 300:
            raise ValueError('WEBHOOK_NOT_ACCEPTED')
        atomic_json(marker, {'alert_id':alert_id, 'http_status':status})
        return {'status':'HTTP_ACCEPTED', 'alert_id':alert_id, 'http_status':status}
    except Exception:
        return {'status':'DELIVERY_FAILED', 'alert_id':alert_id}

def run(config_path, fixture=False, fetch=request_json, send=request_json, webhook=None):
    config = read_json(config_path)
    if config.get('repository') != REPO or not SHA.fullmatch(str(config.get('source_sha',''))):
        raise ValueError('INVALID_FIXED_TARGET')
    sha = config['source_sha']
    required = config.get('required_checks')
    if not isinstance(required, list) or not required or any(not isinstance(x,dict) or set(x)!={'name','app'} or not all(isinstance(v,str) and v for v in x.values()) for x in required):
        raise ValueError('REQUIRED_CHECKS_MUST_BE_CONFIGURED')
    root = Path(config_path).resolve().parent
    mode = 'fixture' if fixture else 'live'
    try:
        snapshot = read_json(root/config['fixture_checks']) if fixture else fetch(f'https://api.github.com/repos/{REPO}/commits/{sha}/check-runs?per_page=100')
        ci = ci_check(snapshot, sha, required)
    except Exception:
        ci = check('ci','BLOCK','CHECK_SOURCE_UNAVAILABLE')
    checks = [ci, evidence_check(root/config['review_dir'], sha)]
    if config.get('require_solver_replay', False):
        checks.append(replay_check(root/config['review_dir'], config.get('verifier_command'), sha))
    result = {'schema':'dsg.mesh.monitor.v1','repository':REPO,'mode':mode,'source_sha':sha,
              'observed_at':datetime.now(timezone.utc).isoformat(),'checks':checks,'status':aggregate(checks),
              'scope':'external CI status and model report consistency; solver replay only when configured; not runtime or protocol security proof'}
    try:
        result['notification'] = notify(result, root/config['outbox'], send, webhook)
    except OSError:
        result['notification'] = {'status':'DELIVERY_FAILED','reason':'OUTBOX_UNAVAILABLE'}
    if result['notification']['status'] == 'DELIVERY_FAILED' and result['status'] == 'PASS':
        result['status'] = 'BLOCK'
    result['report_sha256'] = digest(result)
    return result

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--fixture', action='store_true')
    parser.add_argument('--route', action='store_true', help='Spacetime executable adapter contract')
    args = parser.parse_args()
    try:
        if args.route and args.fixture:
            raise ValueError('FIXTURE_NOT_ALLOWED_IN_ROUTE')
        if args.route:
            raw = sys.stdin.buffer.read(4097)
            if len(raw)>4096 or json.loads(raw) != {}:
                raise ValueError('ONLY_EMPTY_ROUTE_PAYLOAD_ALLOWED')
        result = run(args.config, args.fixture, webhook=os.getenv('DSG_MESH_ALERT_WEBHOOK'))
    except Exception:
        result = {'schema':'dsg.mesh.monitor.v1','status':'BLOCK','reason':'INVALID_CONFIGURATION_OR_PAYLOAD'}
        result['report_sha256'] = digest(result)
    print(json.dumps(result, sort_keys=True))
    # Spacetime treats nonzero adapter exits as execution errors. Domain verdict stays in JSON.
    return 0 if args.route else {'PASS':0,'FAIL':1,'BLOCK':2}[result['status']]

if __name__ == '__main__':
    sys.exit(main())
