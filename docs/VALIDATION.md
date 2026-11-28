# Validation — 2026-11-28

| Check | Result |
| --- | --- |
| Deterministic/adversarial harness | 42 tests passed |
| Pinned GenLayer SDK, mocked web/LLM | 2 tests passed |
| GenVM AST lint | Passed |
| GenVM semantic validation | Passed; 8 public methods (6 writes, 2 views) |
| SDK type checking | Passed; no type errors |
| ABI extraction | `docs/abi.json` generated |
| Live deployment | Not submitted; connected-wallet authorization required |
| Live multi-validator business consensus | Not run |

## Coverage

Cryptographically signed good, tampered, duplicate-application, late, ambiguous, business-failure and missing records; fail-closed invalid model output; policy and cross-policy binding; duplicate JSON keys; invalid fields/types and repository pins; payload mismatch, chronology, retry count/gap, delivery and processing deadline checks; permissions, reviewer lock, challenge expiry/round cap, bounded inconclusive reassessments, final-state immutability and receipt chain verification.

The 42-test harness isolates core logic and stubs GenLayer boundaries. Mechanical arithmetic tests explicitly stub signature validity to reach individual guards; separate tests use real cryptography to verify signature binding and tamper detection. The SDK tests load the pinned runner's actual SDK using `genlayer-test==0.24.0` and SDK release `v0.2.16`, exercise its storage and message context, and mock HTTP/LLM responses.

The direct harness omits `.lazy` wrappers when replacing SDK nondeterministic functions; `tests/test_sdk.py` restores those wrappers for local tests. Its mock LLM handler automatically JSON-decodes strings even for text mode, so the test supplies a JSON-encoded string to preserve the requested raw-text interface. The helper also synchronizes the raw transaction datetime because that harness version refreshes only sender fields on warp. These compatibility shims are confined to tests. Sandbox isolation and comparative prompt template execution are not implemented by this direct harness and are **not** claimed as validated. Real multi-validator execution remains a deployment check.

## Reproduce

```sh
python -m pip install -r requirements-dev.txt
python -m pytest tests/test_contract.py tests/test_sdk.py -q
genvm-lint check contracts/webhook_proof.py
genvm-lint typecheck contracts/webhook_proof.py
genvm-lint schema contracts/webhook_proof.py --output docs/abi.json
```

The fixtures are synthetic and their signing key was discarded. Running fixture generation again changes policy identity and signatures. Do not regenerate them to reproduce this checked-in test suite.

## Official implementation references

- https://docs.genlayer.com/developers/intelligent-contracts/equivalence-principle
- https://docs.genlayer.com/developers/intelligent-contracts/features/transaction-context
- https://docs.genlayer.com/developers/intelligent-contracts/first-intelligent-contract
- https://docs.genlayer.com/api-references/genlayer-linter
- https://docs.genlayer.com/api-references/genlayer-test/direct

The contract uses independent comparative semantic evaluation, exact artifact retrieval consensus, and state writes only after the agreed result returns. Clock reads parse the transaction message timestamp; they do not use host wall time.
