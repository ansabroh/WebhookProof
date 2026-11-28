"""Verify an exported ordered receipt array: python scripts/verify_receipts.py receipts.json"""
import hashlib
import json
import sys
from pathlib import Path

receipts = json.loads(Path(sys.argv[1]).read_text())
if not receipts:
    raise ValueError('Empty receipt array')
previous = '0' * 64
identity = None
for sequence, original in enumerate(receipts, 1):
    receipt = dict(original)
    claimed = receipt.pop('hash')
    current = (receipt['domain'], receipt['chain_id'], receipt['contract'], receipt['case_id'])
    if identity is None:
        identity = current
    if identity != current or receipt['sequence'] != sequence or receipt['previous'] != previous:
        raise ValueError('Identity, sequence or chain mismatch')
    canonical = json.dumps(receipt, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    if hashlib.sha256(canonical.encode()).hexdigest() != claimed:
        raise ValueError('Receipt hash mismatch')
    previous = claimed
print(f'Verified {len(receipts)} receipts; head={previous}')
