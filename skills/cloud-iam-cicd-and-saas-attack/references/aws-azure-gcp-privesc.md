# AWS, Azure/Entra ID & GCP Escalation Playbook

## 1. Metadata & SSRF Cloud Pivots (Non-Destructive Proof)

Prove access safely by retrieving **role name / project ID / identity principal** (never exfiltrate or retain production secrets outside redacted evidence hashes):
- **AWS IMDSv1**: `GET http://169.254.169.254/latest/meta-data/iam/security-credentials/` -> role name -> verify token expiry & run non-mutating `aws sts get-caller-identity` ONLY inside authorized cloud test scope.
- **AWS IMDSv2**: If `PUT` + header `X-aws-ec2-metadata-token-ttl-seconds: 21600` works via HTTP smuggling / curl-like SSRF / redirect / headless Chromium XHR, obtain session token -> request `/latest/meta-data/iam/security-credentials/<role>`.
- **AWS ECS Fargate**: `http://169.254.170.2/v2/credentials/<uuid>` or env `$AWS_CONTAINER_CREDENTIALS_FULL_URI`.
- **GCP Metadata**: Test HTTP smuggling / custom header SSRF (`Metadata-Flavor: Google`) AND legacy `X-Forwarded-For` / OpenShift / proxy routes.
- **Azure IMDS**: Requires `Metadata: true` header; also check App Service/Function `IDENTITY_ENDPOINT` + `IDENTITY_HEADER` (`X-IDENTITY-HEADER`) when local SSRF/env read is reachable.
- **Alibaba / Oracle / DigitalOcean**: `http://100.100.100.200/latest/meta-data/` (Alibaba), `http://192.0.0.192/latest/` (OCI v1) / `169.254.169.254/opc/v2/` (`Authorization: Bearer Oracle`).

## 2. IAM Privilege Escalation Paths (Audit & Minimal Verification)

Inspect Terraform (`*.tf`), CloudFormation, Serverless (`serverless.yml`), or read-only `aws iam get-role-policy` / `get-policy-version`:
- **Direct escalation pairs**:
  - `iam:CreatePolicyVersion` / `iam:SetDefaultPolicyVersion`
  - `iam:AttachUserPolicy` / `AttachRolePolicy` / `PutRolePolicy` / `AddUserToGroup`
  - `iam:PassRole` + (`ec2:RunInstances`, `lambda:CreateFunction` + `lambda:InvokeFunction`, `glue:CreateDevEndpoint`, `cloudformation:CreateStack`, `ecs:RegisterTaskDefinition`)
  - `sts:AssumeRole` on overly permissive trust policies (`"AWS": "*"` or missing `sts:ExternalId` confused deputy!)
- **Azure / Entra ID**: Check `Application.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`, Key Vault soft-delete/RBAC vs access policies, SAS token scope/signedPermissions (`sp=rwdlacup`), and anonymous Storage Container listing.
- **GCP**: Check `iam.serviceAccounts.actAs` + Compute/CloudRun/CloudBuild/DeploymentManager, `iam.serviceAccounts.getAccessToken`, `iam.serviceAccountKeys.create`, default Compute Engine Editor SA (`*-compute@developer.gserviceaccount.com`), and public Firebase/GCS buckets.

## 3. SaaS & Multi-Tenant Federation Checks

- Cognito Identity Pools (`us-east-1:...`) leaked in SPA JS / APK strings: test `GetId` + `GetCredentialsForIdentity` for unauthenticated IAM role assumptions!
- S3 presigned POST/PUT policy conditions (missing `content-length-range` or filename `starts-with` restriction -> arbitrary path/SVG overwrite!).
