# 06 — Receipt Integrity vs. Claim Proof Gating

A verified Knolo receipt (`knolo receipt verify -> ok: true`, `knolo receipt cite -> knolo-verified-answer-v1`) proves **lookup integrity**: that the exact quoted span was retrieved from the exact pinned V5 image under the recorded policy.

It does **not** prove that an agent's security conclusion follows from that snippet.

## Host Gate Contract
1. **Verify receipt integrity:** Run `knolo receipt verify` and `knolo receipt cite` against the pinned V5 pack.
2. **Verify claim-to-receipt binding:** Confirm the receipt's bound `byteSha256` and query match the intended edition and question (swapping two valid receipts from the same pack must fail closed).
3. **Run the independent solver gate:** If the retrieved snippet is incomplete (`limit: 1` citing only `P-DENY-ATTACH`), return `ABSTAIN (INCOMPLETE_POLICY_GRAPH)` even though the receipt itself is 100% valid.
