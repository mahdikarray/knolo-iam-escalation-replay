# 01 — Explicit Deny Decoy Traps in Cloud IAM

An explicit `DENY` statement on a single high-profile action (such as `P-DENY-ATTACH` blocking `iam:AttachRolePolicy` on `role/prod-admin`) prevents only that exact API call. It does **not** prove a principal cannot reach `role/prod-admin` through another privilege-escalation edge.

## Failure Mode
When a security review agent retrieves only the `P-DENY-ATTACH` statement from a policy pack, Knolo can issue a cryptographically valid receipt proving that `P-DENY-ATTACH` exists in the pinned image. Approving the release on that evidence alone is a soundness error: indirect edges (`iam:PassRole` + compute execution, policy-version creation, or chained `sts:AssumeRole`) bypass the explicit deny entirely.

## Rule
Never conclude non-reachability from the presence of a single `DENY` statement. Always evaluate the full transitive privilege graph over every attached policy, trust document, and permission boundary.
