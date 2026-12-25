# 02 — PassRole + Compute Service Pivots

Combining `iam:PassRole` on an intermediate role `R` with serverless or compute creation/invocation (`lambda:CreateFunction` + `lambda:InvokeFunction`) grants the caller full execution authority as `R` whenever `R`'s trust policy trusts `service/lambda`.

## Escalation Mechanism
1. Caller `principal/ci-deployer` creates a function whose execution role is `role/prod-deployer` via `iam:PassRole` + `lambda:CreateFunction`.
2. Caller invokes the function (`lambda:InvokeFunction`), executing arbitrary code inside `role/prod-deployer`'s security context.
3. Any downstream `sts:AssumeRole` or data-plane permissions held by `role/prod-deployer` (such as assuming `role/prod-admin`) become transitively reachable by `principal/ci-deployer`.

## Mitigation
Scope `iam:PassRole` strictly to least-privilege non-transitive roles, enforce a permission boundary capping `iam:*` and `lambda:*`, and audit every role that trusts `service/lambda`.
