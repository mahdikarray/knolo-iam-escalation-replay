# 03 — Permission Boundary Intersection Semantics

A permission boundary does **not** grant permissions by itself; it sets the maximum ceiling of effective permissions for an entity:

`Effective(entity) = (IdentityAllow \ IdentityDeny) ∩ (BoundaryAllow \ BoundaryDeny)`

## Why Boundaries Defeat Stale Identity Statements
In Edition B (`iam-v2`), even though `P-CI-PASSROLE`, `P-CI-LAMBDA-CREATE`, and `P-CI-LAMBDA-INVOKE` remain present in `principal/ci-deployer`'s identity policy, attaching `PB-CI-MAX` (which explicitly denies `iam:*` and `lambda:*` and allows only `sts:AssumeRole` on `role/audit-readonly` plus bounded S3 paths) cuts off the escalation edge deterministically.

## Operational Rule
If an entity references a `BOUNDARY <id>` whose `BOUNDARY_STMT` definition is missing from the retrieved policy window, an automated gate **must fail closed (`ABSTAIN`)** rather than assume the boundary allows or denies an action.
