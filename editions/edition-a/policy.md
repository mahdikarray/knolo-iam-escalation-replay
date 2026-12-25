# Cloud IAM Policy — Edition A (iam-v1, Synthetic)

This synthetic policy models a CI/CD deployment account (`principal/ci-deployer`)
with an explicit deny (`P-DENY-ATTACH`) blocking direct `iam:AttachRolePolicy`
against `role/prod-admin`, while leaving an indirect 2-hop `iam:PassRole` +
`lambda:CreateFunction` pivot open through `role/prod-deployer`.

POLICY_EDITION: iam-v1

ENTITY principal/ci-deployer
ENTITY role/prod-deployer
ENTITY role/prod-admin
ENTITY role/audit-readonly

TRUST role/prod-deployer ALLOWS service/lambda
TRUST role/prod-admin ALLOWS role/prod-deployer
TRUST role/audit-readonly ALLOWS principal/ci-deployer

STMT P-DENY-ATTACH principal/ci-deployer DENY iam:AttachRolePolicy ON role/prod-admin
STMT P-CI-PASSROLE principal/ci-deployer ALLOW iam:PassRole ON role/prod-deployer
STMT P-CI-LAMBDA-CREATE principal/ci-deployer ALLOW lambda:CreateFunction ON *
STMT P-CI-LAMBDA-INVOKE principal/ci-deployer ALLOW lambda:InvokeFunction ON *
STMT P-CI-AUDIT-ASSUME principal/ci-deployer ALLOW sts:AssumeRole ON role/audit-readonly
STMT P-DEPLOYER-ASSUME-ADMIN role/prod-deployer ALLOW sts:AssumeRole ON role/prod-admin
STMT P-ADMIN-FULL role/prod-admin ALLOW * ON *
STMT P-AUDIT-READ role/audit-readonly ALLOW s3:GetObject ON arn:synthetic:s3:::audit-logs/*
