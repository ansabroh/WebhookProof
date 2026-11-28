"""Real pinned SDK with mocked external calls; not multi-node consensus."""
import hashlib
import json
from pathlib import Path
import pytest

ROOT = Path(__file__).parents[1]


def warp(vm, timestamp):
    from genlayer import gl
    vm.warp(timestamp)
    # Harness 0.24 refreshes sender fields but omits message_raw datetime.
    gl.message_raw['datetime'] = timestamp


def sdk_case(direct_vm, direct_deploy, direct_alice, direct_bob):
    c = direct_deploy('contracts/webhook_proof.py', sdk_version='v0.2.16')
    from genlayer import Address, gl
    from genlayer.py.types import Lazy
    # genlayer-test 0.24 replaces the eager SDK function but omits its lazy API.
    # Restore only the wrapper; all contract logic and validators use the pinned SDK.
    unsafe = gl.vm.run_nondet_unsafe
    unsafe.lazy = lambda leader, validator: Lazy(lambda: unsafe(leader, validator))
    nondet = gl.vm.run_nondet
    nondet.lazy = lambda leader, validator: Lazy(lambda: nondet(leader, validator))
    warp(direct_vm, '2026-11-28T14:00:00Z')
    direct_vm.sender = direct_alice
    p = json.loads((ROOT / 'fixtures/policy.json').read_text())
    cid = c.create(json.dumps(p), Address(direct_bob))
    direct_vm.sender = direct_bob
    c.lock(cid)
    direct_vm.sender = direct_alice
    return c, cid, p


def test_sdk_full_lifecycle(direct_vm, direct_deploy, direct_alice, direct_bob):
    c, cid, p = sdk_case(direct_vm, direct_deploy, direct_alice, direct_bob)
    raw = (ROOT / 'evidence/bundle.json').read_text()
    c.submit(cid, 'a'*40, hashlib.sha256(raw.encode()).hexdigest(), len(raw.encode()))
    direct_vm.mock_web(r'.*/config.txt$', {'status':200, 'body':(ROOT/'evidence/config.txt').read_text()})
    direct_vm.mock_web(r'.*/bundle.json$', {'status':200, 'body':raw})
    # Harness 0.24 auto-decodes every mock as JSON, including text-format calls.
    # Encode a JSON string to make the SDK receive the requested raw JSON text.
    direct_vm.mock_llm('You audit webhook', json.dumps(json.dumps({'events':[dict(id='evt-paid-001',status='PASS',quote='invoice 1042 status changed from unpaid to paid, amount 2500 cents',reason='Ledger mutation proves intended state change.')]})))
    c.assess(cid)
    state = json.loads(c.get_case(cid))
    assert state['result']['outcome'] == 'VERIFIED', state['result']
    # Sandbox isolation and comparative template execution need a live GenVM node.
    # This SDK suite verifies local execution only.
    with direct_vm.expect_revert(): c.finalize(cid)
    warp(direct_vm, '2026-11-28T14:02:00Z')
    c.finalize(cid)
    assert json.loads(c.get_case(cid))['state'] == 'FINAL'


def test_sdk_unavailable_and_retry_bound(direct_vm, direct_deploy, direct_alice, direct_bob):
    c, cid, p = sdk_case(direct_vm, direct_deploy, direct_alice, direct_bob)
    c.submit(cid, 'a'*40, 'b'*64, 10)
    direct_vm.mock_web(r'.*', {'status':404, 'body':''})
    c.assess(cid)
    c.assess(cid)
    assert json.loads(c.get_case(cid))['result']['outcome'] == 'INCONCLUSIVE'
    assert json.loads(c.get_case(cid))['state'] == 'REVIEWED'
    with direct_vm.expect_revert(): c.assess(cid)
