"""Offline collector: python scripts/sign_record.py record.json /secure/issuer.pem > signed.json"""
import json
import sys
from pathlib import Path
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

record = json.loads(Path(sys.argv[1]).read_text())
private = load_pem_private_key(Path(sys.argv[2]).read_bytes(), password=None)
if not isinstance(private, rsa.RSAPrivateKey) or private.key_size not in (2048, 3072, 4096) or private.public_key().public_numbers().e != 65537:
    raise ValueError('Requires RSA 2048/3072/4096 with exponent 65537')
message = 'WebhookProof/v1\n' + json.dumps(record, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
sig = private.sign(message.encode(), padding.PKCS1v15(), hashes.SHA256()).hex()
print(json.dumps({'record': record, 'signature': sig}, sort_keys=True, separators=(',', ':')))
