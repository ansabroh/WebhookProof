import copy
import json
import sys
import types
from pathlib import Path
import pytest
from loader import load
sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
from make_fixtures import generate

OWNER = '0x' + '1' * 40
REVIEWER = '0x' + '2' * 40
OTHER = '0x' + '3' * 40

@pytest.fixture
def env():
    w = load()
    p, config, bundles = generate()
    clock = [1795900000]
    w.now = lambda: clock[0]
    c = w.WebhookProof()
    c.cases, c.receipts = {}, {}
    return w, c, p, config, bundles, clock


def setup_case(env):
    w, c, p, _, _, _ = env
    w.gl.message.sender_address = OWNER
    cid = c.create(w.canonical(p), REVIEWER)
    w.gl.message.sender_address = REVIEWER
    c.lock(cid)
    w.gl.message.sender_address = OWNER
    return cid


def pin_and_mock(env, cid, name='verified', model_status='PASS'):
    w, c, p, config, bundles, _ = env
    raw = (w.canonical(bundles[name]) + '\n').encode()
    c.submit(cid, 'a' * 40, __import__('hashlib').sha256(raw).hexdigest(), len(raw))
    def get(url):
        body = config.encode() if url.endswith('/config.txt') else raw
        return types.SimpleNamespace(status=200, body=body)
    w.gl.nondet.web.get = get
    quote = bundles[name]['records'][0]['record']['processing_evidence'][:100] if bundles[name]['records'] else ''
    w.gl.nondet.exec_prompt = lambda *a, **kw: w.canonical({'events': [dict(id='evt-paid-001', status=model_status, quote=quote, reason='Grounded outcome review')]})


def test_complete_workflow_and_receipt_chain(env):
    w, c, _, _, _, clock = env
    cid = setup_case(env)
    pin_and_mock(env, cid)
    c.assess(cid)
    state = json.loads(c.get_case(cid))
    assert state['result']['outcome'] == 'VERIFIED'
    with pytest.raises(ValueError):
        c.finalize(cid)
    clock[0] += 60
    w.gl.message.sender_address = OTHER
    c.finalize(cid)
    state = json.loads(c.get_case(cid))
    assert state['state'] == 'FINAL'
    previous = '0' * 64
    for i in range(1, state['receipt_count'] + 1):
        r = json.loads(c.get_receipt(cid, i))
        saved = r.pop('hash')
        assert r['previous'] == previous
        assert w.digest(w.canonical(r)) == saved
        previous = saved
    assert previous == state['head']
    with pytest.raises(ValueError):
        c.assess(cid)


@pytest.mark.parametrize('kind,status,outcome', [('duplicate','PASS','FAILED'), ('late','PASS','FAILED'), ('semantic-failure','FAIL','FAILED'), ('ambiguous','UNKNOWN','INCONCLUSIVE'), ('tampered','PASS','INCONCLUSIVE'), ('missing','PASS','INCONCLUSIVE')])
def test_signed_and_ambiguous_evidence(env, kind, status, outcome):
    w, c, *_ = env
    cid = setup_case(env)
    pin_and_mock(env, cid, kind, status)
    c.assess(cid)
    assert json.loads(c.get_case(cid))['result']['outcome'] == outcome


@pytest.mark.parametrize('states,expected', [(['PASS'],'VERIFIED'), (['FAIL'],'FAILED'), (['PASS','FAIL'],'PARTIAL'), (['PASS','UNKNOWN'],'INCONCLUSIVE'), (['FAIL','UNKNOWN'],'INCONCLUSIVE')])
def test_aggregation(env, states, expected):
    assert env[0].aggregate([dict(status=s) for s in states]) == expected


def test_authorization_and_lock_immutability(env):
    w, c, p, *_ = env
    cid = c.create(w.canonical(p), REVIEWER)
    with pytest.raises(ValueError): c.lock(cid)
    with pytest.raises(ValueError): c.submit(cid, 'a'*40, 'b'*64, 10)
    w.gl.message.sender_address = REVIEWER
    c.lock(cid)
    with pytest.raises(ValueError): c.lock(cid)
    with pytest.raises(ValueError): c.submit(cid, 'a'*40, 'b'*64, 10)
    w.gl.message.sender_address = OWNER
    with pytest.raises(ValueError): c.create(w.canonical(p), OWNER)


def test_challenge_preserves_history_and_round_cap(env):
    w, c, _, config, _, clock = env
    cid = setup_case(env)
    pin_and_mock(env, cid)
    c.assess(cid)
    original = c.get_receipt(cid, 4)
    for round_number in (2, 3):
        old = json.loads(c.get_case(cid))['evidence']
        new_hash = ('c' if round_number == 2 else 'd') * 64
        c.challenge(cid, 'b'*40, new_hash, 10, 'New authenticated evidence supplied')
        assert c.get_receipt(cid, 4) == original
        # Missing evidence is bounded and cannot become VERIFIED.
        w.gl.nondet.web.get = lambda _: types.SimpleNamespace(status=404, body=b'')
        c.assess(cid)
        c.assess(cid)
        assert json.loads(c.get_case(cid))['state'] == 'REVIEWED'
    with pytest.raises(ValueError): c.challenge(cid, 'a'*40, 'e'*64, 10, 'Third challenge prohibited')
    clock[0] += 60
    c.finalize(cid)
    assert json.loads(c.get_case(cid))['result']['outcome'] == 'INCONCLUSIVE'


@pytest.mark.parametrize('mutation', ['event-id', 'payload', 'timestamp', 'signature'])
def test_signature_binds_entire_record(env, mutation):
    w, _, p, _, bundles, _ = env
    item = copy.deepcopy(bundles['verified']['records'][0])
    assert w.signature_valid(item['record'], item['signature'], p['issuer_n'])
    if mutation == 'event-id': item['record']['event_id'] += 'x'
    if mutation == 'payload': item['record']['payload_sha256'] = '0'*64
    if mutation == 'timestamp': item['record']['created_at'] += 1
    if mutation == 'signature': item['signature'] = '0' * len(item['signature'])
    assert not w.signature_valid(item['record'], item['signature'], p['issuer_n'])


@pytest.mark.parametrize('raw', ['{"x":1,"x":2}', '{"x":NaN}', 'x'*48001])
def test_bad_json(env, raw):
    with pytest.raises(ValueError): env[0].parse(raw)


@pytest.mark.parametrize('field,value', [('repository','owner/repo/../../x'),('repository','owner/repo?x'),('config_commit','main'),('max_retries',True),('issuer_n','f'*510),('events',[]),('challenge_seconds',0)])
def test_bad_policy(env, field, value):
    w, _, p, *_ = env
    p[field] = value
    with pytest.raises(ValueError): w.policy_check(p)


def test_ungrounded_model_answer_fails_closed(env):
    w, c, *_ = env
    cid = setup_case(env)
    pin_and_mock(env, cid)
    w.gl.nondet.exec_prompt = lambda *a, **kw: w.canonical({'events': [dict(id='evt-paid-001', status='PASS', quote='invented proof not in source', reason='fake')]})
    c.assess(cid)
    assert json.loads(c.get_case(cid))['result']['outcome'] == 'INCONCLUSIVE'


def test_wrong_evidence_digest_and_config(env):
    w, c, *_ = env
    cid = setup_case(env)
    pin_and_mock(env, cid)
    w.gl.nondet.web.get = lambda _: types.SimpleNamespace(status=200, body=b'altered')
    c.assess(cid)
    assert json.loads(c.get_case(cid))['result']['outcome'] == 'INCONCLUSIVE'


def test_cross_policy_replay_and_duplicate_ids(env):
    w, _, p, _, bundles, _ = env
    b = copy.deepcopy(bundles['verified'])
    with pytest.raises(ValueError): w.bundle_check(w.canonical(b), p, 'e'*64)
    b['records'] *= 2
    with pytest.raises(ValueError): w.bundle_check(w.canonical(b), p, b['policy_hash'])


def test_retrieval_and_model_are_separate_consensus_steps(env):
    w, c, *_ = env
    cid = setup_case(env)
    pin_and_mock(env, cid)
    calls = []
    w.gl.eq_principle.strict_eq = lambda f: (calls.append('bytes'), f())[1]
    def comparative(f, principle):
        calls.append('business')
        assert 'exactly the same status' in principle
        a, b = json.loads(f()), json.loads(f())
        assert a['events'][0]['status'] == b['events'][0]['status']
        return w.canonical(a)
    w.gl.eq_principle.prompt_comparative = comparative
    c.assess(cid)
    assert calls == ['bytes', 'business']


@pytest.mark.parametrize('mutation,reason', [
    ('payload','PAYLOAD_MISMATCH'), ('outside','OUTSIDE_WINDOW'),
    ('attempt-id','DUPLICATE_ATTEMPT_ID'), ('order','TIME_ORDER'),
    ('retries','RETRY_LIMIT'), ('processing','PROCESSING_DEADLINE'),
    ('no-delivery','DELIVERY_DEADLINE'),
])
def test_mechanical_guards_after_authentication(env, mutation, reason):
    w, _, p, _, bundles, _ = env
    b = copy.deepcopy(bundles['verified'])
    r = b['records'][0]['record']
    # Isolate deterministic guards; cryptographic tamper detection is tested separately.
    w.signature_valid = lambda *args: True
    if mutation == 'payload': r['payload_sha256'] = 'f'*64
    if mutation == 'outside': r['created_at'] = p['window_start'] - 1
    if mutation == 'attempt-id': r['attempts'][1]['id'] = r['attempts'][0]['id']
    if mutation == 'order': r['attempts'][1]['at'] = r['created_at'] - 1
    if mutation == 'retries': r['attempts'] = r['attempts'] * 2
    if mutation == 'processing': r['processed_at'] += p['processing_seconds'] + 1
    if mutation == 'no-delivery': r['attempts'][1]['status'] = 500
    events, tasks = w.bundle_check(w.canonical(b), p, b['policy_hash'])
    assert events[0]['status'] == 'FAIL' and reason in events[0]['reason']
    assert tasks == []


def test_prompt_injection_never_overrides_mechanical_failure(env):
    w, c, _, _, bundles, _ = env
    cid = setup_case(env)
    pin_and_mock(env, cid, 'duplicate')
    def model(*args, **kwargs):
        pytest.fail('Mechanical failure must not invoke the model')
    w.gl.nondet.exec_prompt = model
    c.assess(cid)
    assert json.loads(c.get_case(cid))['result']['outcome'] == 'FAILED'


def test_review_rejects_missing_unknown_and_repeated_ids(env):
    w = env[0]
    tasks = [dict(id='e1', processing_evidence='a signed persisted invoice mutation')]
    for events in ([], [dict(id='e2', status='PASS', quote='a signed persisted', reason='mismatch')], [dict(id='e1', status='VERIFIED', quote='a signed persisted', reason='bad status')]):
        with pytest.raises(ValueError): w.review_check(w.canonical(dict(events=events)), tasks)


def test_unauthorized_and_expired_challenges(env):
    w, c, _, _, _, clock = env
    cid = setup_case(env)
    pin_and_mock(env, cid)
    c.assess(cid)
    w.gl.message.sender_address = OTHER
    with pytest.raises(ValueError): c.challenge(cid, 'c'*40, 'c'*64, 10, 'Not an authorized party')
    w.gl.message.sender_address = OWNER
    current_hash = json.loads(c.get_case(cid))['evidence']['sha256']
    with pytest.raises(ValueError): c.challenge(cid, 'c'*40, current_hash, 10, 'Reusing the same evidence')
    clock[0] += 60
    with pytest.raises(ValueError): c.challenge(cid, 'c'*40, 'c'*64, 10, 'Challenge after the deadline')
