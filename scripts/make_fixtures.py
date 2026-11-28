"""Generate synthetic signed evidence. Private fixture key is discarded immediately."""
import json
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from loader import load
w = load()


def generate(config_commit='0' * 40):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    config = 'integration: billing-ledger\nhandler: payment_received\nretry_limit: 2\ndeduplicate_by: event_id\nbusiness_effect: invoice marked paid once\n'
    p = dict(version=1, integration_id='billing-ledger', run_id='fixture-20261128', repository='ansabroh/WebhookProof', config_commit=config_commit, config_sha256=w.digest(config), issuer_n=format(key.public_key().public_numbers().n, 'x'), events=[dict(id='evt-paid-001', payload_sha256=w.digest('invoice-1042:paid:2500'), intended_outcome='Invoice 1042 must be marked paid for 2500 cents exactly once in the billing ledger.')], window_start=1795824000, window_end=1795827600, delivery_seconds=60, processing_seconds=120, max_retries=2, retry_gap_seconds=30, challenge_seconds=60)
    ph = w.digest(w.canonical(p))
    def bundle(kind):
        r = dict(policy_hash=ph, event_id='evt-paid-001', payload_sha256=p['events'][0]['payload_sha256'], created_at=1795824010, attempts=[dict(id='att-1', at=1795824011, status=503), dict(id='att-2', at=1795824020, status=200)], processed_at=1795824030, applied_count=1, processing_evidence='Billing ledger commit: invoice 1042 status changed from unpaid to paid, amount 2500 cents; one ledger mutation persisted. Duplicate retry suppressed without a second mutation.')
        if kind == 'duplicate':
            r['applied_count'] = 2
        if kind == 'late':
            r['attempts'][1]['at'] = 1795824100
            r['processed_at'] = 1795824110
        if kind == 'semantic-failure':
            r['processing_evidence'] = 'Billing ledger: invoice 1042 remains unpaid. Handler acknowledged the request but failed to persist the payment because the database transaction rolled back.'
        if kind == 'ambiguous':
            r['processing_evidence'] = 'HTTP 200 returned and event queued for later processing. No database outcome recorded.'
        signed = key.sign((w.DOMAIN + '\n' + w.canonical(r)).encode(), padding.PKCS1v15(), hashes.SHA256()).hex()
        if kind == 'tampered':
            r['processing_evidence'] += ' forged addition'
        records = [] if kind == 'missing' else [dict(record=r, signature=signed)]
        return dict(version=1, policy_hash=ph, config=config, records=records)
    return p, config, {k: bundle(k) for k in ('verified', 'duplicate', 'late', 'semantic-failure', 'ambiguous', 'tampered', 'missing')}


if __name__ == '__main__':
    p, config, bundles = generate(sys.argv[1] if len(sys.argv) > 1 else '0' * 40)
    (ROOT / 'fixtures/policy.json').write_text(w.canonical(p) + '\n')
    (ROOT / 'evidence').mkdir(exist_ok=True)
    (ROOT / 'evidence/config.txt').write_text(config)
    for name, b in bundles.items():
        (ROOT / f'fixtures/{name}.json').write_text(w.canonical(b) + '\n')
    (ROOT / 'evidence/bundle.json').write_text(w.canonical(bundles['verified']) + '\n')
    print('Synthetic fixtures generated; signing key discarded.')
