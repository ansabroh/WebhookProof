# Deployment

## Current status — 2026-11-28

Source has been imported as `webhook_proof.py` into GenLayer Studio. **No contract deployment has been submitted or verified.** Automatic approval review rejected the deployment control because the connected wallet may incur fees and deployment was not explicitly authorized. There is no contract address or explorer link to report yet.

Do not present this repository as a live deployment or the fixtures as real operational results. Local tests and schema checks are separate from multi-validator execution.

## Deployment after authorization

1. Open https://studio.genlayer.com/contracts and select `webhook_proof.py`. The source must exactly match `contracts/webhook_proof.py` and its pinned runner header. No constructor arguments.
2. Confirm the intended network and connected built-in wallet. Inspect the estimated fee before approving deployment.
3. Wait for finalized execution SUCCESS, then record the actual contract address, network/chain ID, transaction hash, source SHA-256 and exact explorer URLs in `deployment.json`. Do not infer success from the existence of an address.
4. Call `create` with `fixtures/policy.json` and a distinct reviewer wallet; capture the returned case ID. The included observation period has ended. Lock from the reviewer, then switch back to the creator for submit.
5. Submit the full commit containing `evidence/bundle.json`, its SHA-256 and exact byte length. The configuration commit is already pinned in the policy. `scripts/pin_evidence.py <full-evidence-commit>` prints the correct submission fields.
6. Call `assess`. Wait for finalized execution SUCCESS and inspect `get_case`. A first INCONCLUSIVE remains SUBMITTED and can be assessed once more. Do not relabel a consensus/LLM error as an application result.
7. Exercise a new-evidence challenge from a party before `finalize_at`, assess the new round, then finalize after the challenge deadline. Record receipts and verify their hash chain using `scripts/verify_receipts.py`.
8. Save all transaction statuses and exact explorer URLs. Public claims must distinguish synthetic signed test evidence, real consensus execution, and real production records.

## No hidden deployment credentials

This repository contains no private key, HMAC secret, wallet seed, RPC token or signed deployment transaction. Use the Studio built-in wallet. The synthetic fixture issuer private key was discarded and cannot sign new production evidence.
