# CI/CD, GitHub Actions & Supply-Chain Auditing

## 1. GitHub Actions Workflow Audit Checklist

When analyzing `.github/workflows/*.yml` or target repo CI:
1. **Pwn Request (`pull_request_target` / `workflow_run`)**:
   - Triggered with write token + repo secrets from untrusted fork PR!
   - Flag ANY `actions/checkout` passing `ref: ${{ github.event.pull_request.head.sha }}` or `${{ github.event.pull_request.head.ref }}` followed by `npm install`, `pytest`, `make`, `go test`, custom script, or PR binary execution.
2. **Script Injection via Untrusted Contexts**:
   - Flag direct `${{ ... }}` interpolation inside `run:` shell commands or `actions/github-script` for:
     - `github.event.issue.title` / `.body`
     - `github.event.pull_request.title` / `.body` / `.head.ref` / `.head.label`
     - `github.event.comment.body`, `github.event.review.body`, `github.event.commits[*].message`
     - `github.event.workflow_run.head_branch`
   - Safe alternative MUST pass via intermediate `env:` variables.
3. **OIDC Trust Policy Misconfiguration**:
   - Check AWS/GCP/Azure federated trust policies for missing repo/branch/environment constraints (e.g., `StringLike: { "token.actions.githubusercontent.com:sub": "repo:org/*" }` lets ANY repo/fork workflow or compromised low-tier repo assume production cloud role!).
4. **Artifact Poisoning & Cache Poisoning**:
   - `workflow_run` downloading untrusted PR artifacts (`actions/download-artifact`) and feeding them directly to build/sign/deploy scripts or untrusted branch GitHub Actions cache overwrite.
5. **Unpinned Actions & Self-Hosted Runners**:
   - Third-party actions pinned by mutable branch (`@main`/`@v1`) instead of full 40-char commit SHA.
   - Public repos running workflows on self-hosted runners (shared filesystem, cloud instance IAM role accessible to fork PRs!).

## 2. Package Registry & Dependency Confusion

- Inspect `package.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `pom.xml`, `build.gradle`, and build logs/sourcemaps for internal unscoped/scoped package names (`@corp/...` or private registry prefixes).
- Check non-destructively (read-only registry query — **never register or hijack packages without explicit written program rule!**) whether private package names exist on public npmjs/PyPI/RubyGems/Docker Hub and report unclaimed exposure / missing lockfile scoping.
