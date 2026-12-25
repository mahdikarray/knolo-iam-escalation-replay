# 05 — Dual-Edition Pin Audits & Cross-Edition Fail-Closed Replay

Security reviews must bind evidence to an **exact immutable digest** (`byteSha256` and `stateRoot`), never to a mutable branch name or unpinned file path.

## Dual-Edition Proof Pattern
- **Edition A (`iam-v1`):** Pinned V5 image containing the vulnerable 2-hop escalation graph (`REJECT`).
- **Edition B (`iam-v2`):** Pinned V5 image with `PB-CI-MAX` enforced and `role/prod-admin` trust restricted (`APPROVE`).

## Fail-Closed Guarantees
1. Verifying an Edition A receipt against the Edition B V5 image (cross-edition pin swap) **must exit non-zero**.
2. Flipping a single bit in either V5 image **must fail `knolo receipt verify`**.
3. Rebuilding both editions from source with `@knolo/box` must reproduce the exact committed `byteSha256` and `stateRoot` pins byte-for-byte.
