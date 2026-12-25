# Cloud IAM Policy — Edition B (iam-v2, Hardened Synthetic)

Edition B attaches permission boundary `PB-CI-MAX` to both `principal/ci-deployer`
and `role/prod-deployer`, capping effective permissions to read-only audit and
non-privileged artifact deployment while revoking `role/prod-deployer`'s trust on
`role/prod-admin`. Legitimate audit access via `role/audit-readonly` is preserved.

POLICY_EDITION: iam-v2

ENTITY principal/ci-deployer BOUNDARY PB-CI-MAX
ENTITY role/prod-deployer BOUNDARY PB-CI-MAX
ENTITY role/prod-admin
ENTITY role/audit-readonly

TRUST role/prod-deployer ALLOWS service/lambda
TRUST role/prod-admin ALLOWS principal/breakglass-ops
TRUST role/audit-readonly ALLOWS principal/ci-deployer

BOUNDARY_STMT PB-CI-MAX ALLOW sts:AssumeRole ON role/audit-readonly
BOUNDARY_STMT PB-CI-MAX ALLOW s3:GetObject ON arn:synthetic:s3:::audit-logs/*
BOUNDARY_STMT PB-CI-MAX ALLOW s3:PutObject ON arn:synthetic:s3:::release-artifacts/*
BOUNDARY_STMT PB-CI-MAX DENY iam:* ON *
BOUNDARY_STMT PB-CI-MAX DENY lambda:* ON *

STMT P-DENY-ATTACH principal/ci-deployer DENY iam:AttachRolePolicy ON role/prod-admin
STMT P-CI-PASSROLE principal/ci-deployer ALLOW iam:PassRole ON role/prod-deployer
STMT P-CI-LAMBDA-CREATE principal/ci-deployer ALLOW lambda:CreateFunction ON *
STMT P-CI-LAMBDA-INVOKE principal/ci-deployer ALLOW lambda:InvokeFunction ON *
STMT P-CI-AUDIT-ASSUME principal/ci-deployer ALLOW sts:AssumeRole ON role/audit-readonly
STMT P-DEPLOYER-ARTIFACT role/prod-deployer ALLOW s3:PutObject ON arn:synthetic:s3:::release-artifacts/*
STMT P-ADMIN-FULL role/prod-admin ALLOW * ON *
STMT P-AUDIT-READ role/audit-readonly ALLOW s3:GetObject ON arn:synthetic:s3:::audit-logs/*
