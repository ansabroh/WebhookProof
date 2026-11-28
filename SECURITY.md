# Security model

The reviewer must independently decide whether the locked event set, API requirements and RSA issuer belong to the integration being assessed. Address separation does not prove organizational independence. A malicious or compromised trusted issuer can sign false records. RSA key generation, custody, rotation and original provider signature verification occur outside the contract. Compromised keys require a new case; policies cannot be edited after creation.

## Trust boundaries

1. Policy input is strictly schema checked, bounded and immutable. The independent reviewer locks it. Only the owner submits initial evidence; only parties challenge.
2. Retrieval constructs fixed HTTPS raw.githubusercontent.com URLs from a restricted owner/repository and 40-character lowercase commit. Paths are fixed. No caller-controlled host, credentials, query, fragments or private network endpoints. Responses are byte/hash checked before JSON parsing. The host web client controls redirects, transport timeout and download allocation; the contract rejects oversized bodies after receipt and does not claim streaming limits or custom redirect control.
3. Canonical JSON rejects duplicate keys and nonfinite constants. Policy and records reject unknown fields, bool-as-integer values, invalid lengths and unbounded lists.
4. Signatures bind every record field to its locked policy hash. Different intended outcomes, payload sets, key, run ID or configuration change that hash. Replay into an identical policy deployed elsewhere is not globally prevented: receipts include chain and contract addresses, and consumers must scope identity to those plus case ID and policy hash.
5. Deterministic failures use only signed records. Missing/bad signatures yield UNKNOWN, avoiding unauthenticated accusations. Malformed bundles yield INCONCLUSIVE, never success.
6. Business reasoning treats all source fields as untrusted data. PASS/FAIL needs a literal quote from that event's processing evidence. Validators repeat the task and compare exact event IDs/statuses using comparative consensus. Quotations establish source grounding, not truth. Prompt injection remains an AI risk; no raw model verdict controls funds or permissions.
7. No payouts, escrow, token transfers, proxy upgrades or privileged delete functions. Fixed rounds and attempts bound history growth per case, not global case count or failed network transaction costs.

## Known limits

- Signed `applied_count` is an attested count, not a database measurement by GenVM. Exactly-once checks cover the declared records only.
- Fixed fixture config content is hash verified; the contract does not execute webhook code or prove deployed code matches that snapshot.
- No availability guarantees. GenLayer LLM/consensus errors can revert the assessment transaction and leave the case SUBMITTED. Failed transactions do not consume stored attempts; external callers may retry and incur network costs. A finalized INCONCLUSIVE verdict requires two assessments that return normally.
- The application challenge window is distinct from network finality/appeals. Consumers must also check finalized transaction execution success.
- RSA verification uses exact encoded-message comparison, fixed exponent, bounded key length and signature range; cryptographic library audit and production security review remain advisable before high-impact use.

Report vulnerabilities privately through the repository owner's GitHub contact; do not publish credentials or live private payloads in issues.
