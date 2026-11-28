# Intelligent Contract submission

**Title:** WebhookProof — Event Delivery and Processing Verification

**Notes / Description:**

WebhookProof is a standalone GenLayer Intelligent Contract for retrospective webhook audits. Parties lock expected events, payload hashes, configuration, issuer key, deadlines, retry limits and business outcomes. Commit-pinned, SHA-256/byte-bound records receive deterministic RSA signature, event-ID, retry, timing and duplicate-processing checks. Independent validators assess business evidence with comparative consensus and source-grounded quotations. Outcomes are VERIFIED, PARTIAL, FAILED or INCONCLUSIVE. Bounded reassessments, two evidence challenges and hash-linked receipts preserve the audit trail. Public-key attestations avoid exposing webhook HMAC secrets. Results depend on the agreed evidence issuer and declared event set; they do not guarantee operational reliability.

**Repository:** https://github.com/ansabroh/WebhookProof

**Source:** `contracts/webhook_proof.py`

**Evidence protocol:** `docs/EVIDENCE.md`

**Tests:** `tests/test_contract.py`, `tests/test_sdk.py`

**Deployment:** Pending explicit connected-wallet authorization. No live contract or explorer proof exists yet. Add verified deployment and full lifecycle transaction evidence before claiming live network validation.

Do not submit an invented explorer link or count a local mock as network consensus. No contribution form has been submitted by this workflow.
