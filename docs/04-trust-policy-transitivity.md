# 04 — Trust Policy Transitivity

An `sts:AssumeRole` identity allowance is necessary but not sufficient for role assumption: the target role's trust policy (`TRUST role/X ALLOWS ...`) must also trust the caller.

## Multi-Hop Risk
Even when `role/prod-admin` does not directly trust `principal/ci-deployer`, trusting an intermediate role `role/prod-deployer` creates a 2-hop escalation path as soon as `ci-deployer` can pivot into `role/prod-deployer`.

## Verification Check
Run breadth-first search (BFS) from every untrusted or CI principal over the union of `DIRECT_ASSUME`, `DIRECT_ATTACH_ADMIN`, `PASSROLE_LAMBDA_PIVOT`, and `POLICY_VERSION_PIVOT` edges. Report both the shortest witness chain and whether required benign paths (such as `role/audit-readonly` -> `s3:GetObject` on `arn:synthetic:s3:::audit-logs/*`) remain intact.
