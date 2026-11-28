# WebhookProof

**Event delivery and processing verification on GenLayer.**

WebhookProof is a standalone Intelligent Contract for bounded, retrospective webhook audits. Two parties lock the expected event IDs, payload hashes, configuration snapshot, issuer public key, response deadlines, retry limits and intended business outcomes. Authenticated records establish delivery mechanics; independent GenLayer validators interpret whether processing evidence demonstrates the intended business change.

It produces **VERIFIED**, **PARTIAL**, **FAILED** or **INCONCLUSIVE**, with hash-linked receipts. An HTTP 200 alone cannot prove business completion.

## Contract workflow

1. `create(policy_json, reviewer)` — creator commits immutable requirements for a completed observation window. Reviewer must be a different nonzero address.
2. `lock(case_id)` — reviewer accepts the exact policy, including the trusted evidence issuer key.
3. `submit(case_id, commit, sha256, byte_length)` — creator pins a public evidence bundle to a full Git commit, SHA-256 and exact UTF-8 byte count.
4. `assess(case_id)` — anyone triggers integrity retrieval, deterministic checks and independent semantic consensus. An inconclusive assessment can be retried once; each round has at most two recorded attempts.
5. `challenge(...)` — either party can submit new evidence within the review window. At most two challenges; previous evidence and decisions stay in receipts.
6. `finalize(case_id)` — anyone finalizes after the transaction-time challenge deadline. Final state cannot be changed.

`get_case` and `get_receipt` expose the policy, decisions, evidence pins and append-only history. Read the [ABI](docs/abi.json) for exact arguments.

## What is verified

- SHA-256 and exact byte length of the commit-pinned bundle; SHA-256 of a separately commit-pinned configuration snapshot.
- RSA PKCS#1 v1.5 / SHA-256 signatures over complete canonical event records, using a locked 2048–4096-bit issuer modulus and exponent 65537.
- Expected event IDs and payload hashes; event observation window; attempt identity and chronology; delivery deadline; maximum retries and maximum retry gaps.
- Exactly one applied business mutation and processing within the deadline after first successful delivery.
- Semantic correspondence between each intended business outcome and its signed processing evidence. Validators independently repeat the task; decisions require source-grounded quotations.

The signer is an agreed evidence collector, not automatically the original webhook vendor. An adapter must verify provider-native signatures privately before issuing these attestations. **Never publish HMAC secrets or production credentials.** Signatures authenticate the collector's statements; they do not prove the collector is honest or the logs exhaustive.

## Outcomes

| Outcome | Rule |
| --- | --- |
| VERIFIED | Every expected event passes authenticated mechanical and business checks. |
| PARTIAL | All expected events are decidable; at least one passes and at least one fails. |
| FAILED | Every expected event has an authenticated deterministic or business failure. |
| INCONCLUSIVE | Any expected event has missing, unauthenticated or ambiguous evidence, retrieval/integrity fails, or the model response is invalid. |

## Run checks

```sh
python -m pip install -r requirements-dev.txt
pytest tests/test_contract.py -q
pytest tests/test_sdk.py -q
genvm-lint check contracts/webhook_proof.py
genvm-lint typecheck contracts/webhook_proof.py
genvm-lint schema contracts/webhook_proof.py --output docs/abi.json
```

The deterministic harness tests failure handling and state transitions. The SDK suite uses the real pinned SDK with mocked web/LLM responses; neither suite establishes live multi-validator consensus. Deployment and live evidence are tracked separately in [DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Evidence and security

- [Evidence protocol and signing](docs/EVIDENCE.md)
- [Security model](SECURITY.md)
- [Deployment and reviewer steps](docs/DEPLOYMENT.md)
- [Submission notes](docs/SUBMISSION.md)
- [Validation results](docs/VALIDATION.md)

All included event records are **synthetic test fixtures**. No operational reliability, universal exactly-once execution, legal compliance or complete logging is guaranteed. The audit covers only the explicitly locked event set and trusts the agreed evidence issuer. Evidence and reasons are public on-chain.

MIT License.
