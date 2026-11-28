# Evidence protocol v1

## Fixed artifact paths

Policy `repository` is `owner/repo`. `config_commit` is a full Git SHA containing `evidence/config.txt`. `config_sha256` hashes the exact UTF-8 file content, including any final newline. The configuration is fetched separately during assessment and bounded to 6,000 bytes.

The submission commit contains `evidence/bundle.json`. The submission locks its SHA-256 and exact byte count, at most 48,000 bytes. Git commit pinning provides version identity, not publisher authenticity. Use public, redacted evidence only.

## Policy

See [the complete fixture](../fixtures/policy.json). Lock an integration ID, unique run ID, full repository/commit, configuration hash, RSA issuer modulus, 1–12 explicit event requirements (ID, payload hash, intended outcome), observation window (at most seven days), delivery and processing deadlines, retry limit (0–8), retry gap bound and challenge window (60 seconds to seven days).

The policy hash is SHA-256 of `json.dumps(policy,sort_keys=True,separators=(",",":"),ensure_ascii=True)` UTF-8 bytes. Policy text contains no floating-point fields. The same canonicalization is mandatory for all signatures/hashes.

## Bundle

```json
{"version":1,"policy_hash":"<64 hex>","config":"<exact config text>","records":[{"record":{"policy_hash":"<64 hex>","event_id":"evt-paid-001","payload_sha256":"<64 hex>","created_at":1795824010,"attempts":[{"id":"attempt-1","at":1795824020,"status":200}],"processed_at":1795824030,"applied_count":1,"processing_evidence":"Invoice 1042 was marked paid for 2500 cents; exactly one mutation persisted."},"signature":"<fixed-length lowercase signature hex>"}]}
```

Integers are Unix seconds or explicit counts/status codes. Payload hash commits the exact payload bytes agreed by the parties; the payload itself need not be public. Record signatures authenticate delivery, retry and processing statements together.

Signature message: UTF-8 bytes of `WebhookProof/v1\n` followed by the canonical record JSON. Algorithm: RSASSA-PKCS1-v1_5 SHA-256, exponent 65537. Public modulus is lowercase hex of length 512, 768 or 1024. Signature is lowercase hex of exactly the modulus byte length. The offline [signing script](../scripts/sign_record.py) accepts an existing private PEM file and never uploads it.

A private collector should validate native vendor signatures (such as HMAC), event IDs and database changes, then issue the public-key attestation. The IC checks the public-key attestation, not an HMAC secret. Do not label self-issued evidence as vendor-authenticated.

## Fixtures

`verified`, `duplicate`, `late`, `semantic-failure`, `ambiguous`, `tampered`, and `missing` provide realistic synthetic cases. `scripts/make_fixtures.py <config-commit>` generates them with an ephemeral key that is discarded. Regenerating changes the issuer key, policy hash and all signatures. Do not overwrite existing deployed-case fixtures; produce a new case.

## Receipts

Receipts bind `WebhookProof/v1`, chain ID, contract address, case ID, sequence, action, actor, transaction timestamp, previous hash and detail. Hash the canonical receipt without its `hash` field. ASSESS and FINALIZE include a canonical decision SHA-256; challenge receipts preserve every evidence pin and reason. `scripts/verify_receipts.py` validates an exported ordered JSON receipt array offline.
