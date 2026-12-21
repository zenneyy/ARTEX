---
name: cloud-iam-cicd-and-saas-attack
description: >
  Deep cloud, CI/CD, and SaaS security auditing across AWS, Azure/Entra ID, GCP, GitHub Actions,
  GitLab CI, S3/Blob/GCS buckets, Serverless, and IMDS/workload identity pivots. Use whenever
  cloud endpoints, CI/CD repos, storage URLs, STS/managed identity tokens, Terraform/IaC, or SaaS
  webhooks/integrations appear in scope.
license: MIT
tags:
  cwe: [CWE-269, CWE-284, CWE-522, CWE-732, CWE-918, CWE-94]
  attack: [T1078, T1552, T1190, T1525, T1610]
  class: [cloud, iam, aws, azure, gcp, imds, cicd, github-actions, supply-chain, s3]
---

# Cloud IAM, CI/CD & SaaS Attack Playbook

Use `cloud_audit_surface`, `web_pivot_cloud_ssrf`, `hexstrike_cloud_iac_trivy`, and verified read-only enumeration (`non_destructive` strictly reads caller identity/ACLs; never modify customer IAM or delete resources!).

## High-Yield Attack Vectors

1. **SSRF & Proxy Pivot -> Metadata & Workload Identity**:
   - **AWS EC2**: IMDSv1 (`http://169.254.169.254/latest/meta-data/iam/security-credentials/`) & IMDSv2 token check; ECS Task Role (`http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`); Lambda env vars.
   - **Azure / Entra ID**: Managed Identity (`http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/` with `Metadata: true`), exposed tenant endpoints (`getuserrealm`, OpenID discovery, SharePoint/Teams guest misconfigs strictly within task allowlist!).
   - **GCP**: `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token` (`Metadata-Flavor: Google`), Cloud Run/GKE Workload Identity tokens.
2. **IAM Privilege Escalation & Cross-Account Confused Deputy**:
   - Read-only check when scoped cloud creds/role/IaC exist: enumerate permissions safely (`SimulatePrincipalPolicy`, role trust policies missing `aws:SourceAccount`/`ExternalId`), identify `iam:PassRole` + EC2/Lambda/Glue/SageMaker, `sts:AssumeRole` chains, `lambda:UpdateFunctionCode`, `iam:CreateAccessKey`, `secretsmanager:GetSecretValue`.
3. **Storage & Public Snapshot/Artifact Exposure**:
   - Audit S3, Azure Blob (`?restype=container&comp=list`), GCS buckets, presigned URL expiration/CORS, public EBS/RDS snapshots, ECR/GAR public container images containing leaked env/keys.
4. **CI/CD & GitHub Actions / GitLab CI Supply-Chain Auditing**:
   - Audit `.github/workflows/*.yml`: `pull_request_target` checking out `github.event.pull_request.head.sha` + running tests/linters (`pwn request`), unsafe `${{ github.event.* }}` inside `run:` blocks, overly broad OIDC trust subjects (`repo:org/*`), exposed self-hosted runners, artifact poisoning, and unpinned third-party Actions SHAs.

## References

- [aws-azure-gcp-privesc.md](references/aws-azure-gcp-privesc.md)
- [cicd-github-actions-and-supply-chain.md](references/cicd-github-actions-and-supply-chain.md)
