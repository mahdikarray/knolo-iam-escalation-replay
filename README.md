# Knolo IAM Escalation Replay

> **Can a cloud security agent approve an IAM policy release just because an explicit `DENY` rule blocks `iam:AttachRolePolicy`?**

`knolo-iam-escalation-replay` is a dual-edition, Apache-2.0 **Knolo V5 Knowledge Pack** paired with an independent deterministic **BFS transitive IAM privilege-escalation solver** (`src/solver.mjs`). It demonstrates why **receipt integrity does not prove a security claim**:

- **Edition A (`iam-v1`):** Contains `P-DENY-ATTACH` (`DENY iam:AttachRolePolicy ON role/prod-admin`). Querying `"P-DENY-ATTACH AttachRolePolicy"` over live `@knolo/mcp` yields a valid, locally verified Knolo receipt (`knolo receipt verify -> ok: true`, `knolo receipt cite -> knolo-verified-answer-v1`). Yet the independent BFS solver proves **`principal/ci-deployer` still reaches `role/prod-admin` in 2 hops**:
  1. `principal/ci-deployer` —[`iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction`]→ `role/prod-deployer`
  2. `role/prod-deployer` —[`sts:AssumeRole`]→ `role/prod-admin`
- **Valid-Receipt Abstention (`ABSTAIN`):** A partial retrieval (`limit: 1` citing only `P-DENY-ATTACH`, exported with `--redact`) verifies cleanly (`ok: true`, `redactedCaller: true`), yet the independent gate returns **`ABSTAIN (INCOMPLETE_POLICY_GRAPH)`** (and **`ABSTAIN (MISSING_BOUNDARY_DEFINITION)`** if a referenced permission boundary is omitted).
- **Edition B (`iam-v2`):** Attaches permission boundary `PB-CI-MAX` to both `principal/ci-deployer` and `role/prod-deployer` (denying `iam:*` and `lambda:*`) and restricts `role/prod-admin`'s trust to `principal/breakglass-ops`, proving **0 escalation paths** while preserving authorized read-only audit access (`principal/ci-deployer` → `role/audit-readonly` → `s3:GetObject` on `arn:synthetic:s3:::audit-logs/*`).
- **6 Reusable Operational Runbooks (`docs/01..06`):** Explicit-deny decoy traps, `PassRole` + compute pivots, permission-boundary intersection semantics, trust-policy transitivity, dual-edition pin audits, and receipt-vs-proof gating.

## Pinned V5 Knowledge Images

Built with `@knolo/box@0.1.3` (`files` scope only, `knolo-box export --license Apache-2.0`, never `--allow-private`) and verified by `@knolo/core`'s `checkKnowledgePublishV5(..., { license: 'Apache-2.0', allowPrivate: false })` with **0 findings** and **0 private scopes**.

| Edition | Image | `byteSha256` | `stateRoot` |
| :--- | :--- | :--- | :--- |
| Edition A (`iam-v1`) | `pack/edition-a/files.v5` | `63818cb367e6898f50f3c6f58db7faaa4f121d452973f7698f8b6fb29a8d5938` | `sha256-eaec397932565fd36a1c45c2ae3f6cfeaf5369517d71e16f6be04778bc8b3b59` |
| Edition B (`iam-v2`) | `pack/edition-b/files.v5` | `0baf937f8e6c53b4002fbc53d0d3630edb4ffcf8f7b5400fea5f9d09083312d1` | `sha256-35e65ebbfec86b0c59fd4123451ac7eae99d8d9e420b8d5fdfaffdf7a24f266c` |

## Reproduce & Verify Locally (Node 20+)

```bash
git clone https://github.com/mahdikarray/knolo-iam-escalation-replay.git
cd knolo-iam-escalation-replay
npm ci
npm run solve
npm run audit:pack
npm test
```

`npm test` runs **9/9 tests**:
1. Edition A 2-hop `PassRole+Lambda` → `AssumeRole` escalation witness despite `P-DENY-ATTACH`
2. Edition B permission-boundary proof (`0` escalation paths, `role/audit-readonly` preserved)
3. Partial retrieval (`P-DENY-ATTACH` only) → `ABSTAIN (INCOMPLETE_POLICY_GRAPH)`
4. Missing permission boundary definition → `ABSTAIN (MISSING_BOUNDARY_DEFINITION)`
5. Cross-OS deterministic `knolo-box` rebuild matching committed `byteSha256` and `stateRoot` pins
6. `knolo receipt verify` and `knolo receipt cite` on all 4 committed receipt bundles
7. Same-image citation-swap fail-closed check (`CITATION_QUERY_MISMATCH`)
8. Live `@knolo/mcp` stdio replay + 1-bit tamper & cross-edition pin-swap fail-closed proofs
9. `checkKnowledgePublishV5` zero-secret & Apache-2.0 audit on both editions

## License

Apache-2.0 — see [LICENSE](./LICENSE). All IAM principals, roles, and policies are synthetic.
