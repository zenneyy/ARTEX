# Kubernetes RBAC, Kubelet & Control-Plane Pivots

## 1. High-Impact RBAC Permissions Matrix

| Permission / Resource | Direct Escalation Path | Non-Destructive Proof |
|---|---|---|
| `pods` (`create`) in privileged/unrestricted namespace | Schedule pod with `hostPath: /` + `privileged: true` or specific high-priv `serviceAccountName` | Inspect `Namespace` PodSecurity labels (`pod-security.kubernetes.io/enforce`) + dry-run/RBAC `SubjectAccessReview` |
| `pods/exec` or `pods/attach` | Exec into higher-privilege sibling pod (Ingress, cert-manager, core-dns, Vault agent) and read its SA token | `k8s_surface_audit` / read-only `can-i create pods/exec` + enumerate target pod spec |
| `secrets` (`get`/`list`/`watch`) cluster-wide or in `kube-system` | Read SA tokens, TLS keys, registry pull secrets, DB creds | Enumerate count/metadata and verify `SubjectAccessReview` allowed without reading/storing sensitive customer secret values |
| `serviceaccounts/token` (`create`) | Mint short-lived TokenRequest JWT for cluster-admin SA in permitted namespace | Confirm `can-i create serviceaccounts/token` + target SA RoleBindings |
| `impersonate` (`users`, `groups`, `serviceaccounts`) | Add `Impersonate-User: system:admin` / `Impersonate-Group: system:masters` header on API calls | Execute `SelfSubjectAccessReview` using `--as=...` read-only check! |
| `bind` / `escalate` on `clusterroles` | Bind `cluster-admin` or patch own Role beyond current permissions | Inspect RoleBinding + verify verb in `auth can-i --list` |
| `mutatingwebhookconfigurations` (`create`/`update`) | Intercept pod creation/secrets cluster-wide | Inspect RBAC grant + webhook rules |

## 2. Kubelet (10250 / 10255) & Helm / Ingress Misconfigs

- **10255**: Unauthenticated HTTP read-only `/pods` leaks pod env vars, args, secret mounts, image digests, internal IPs.
- **10250**: When `--anonymous-auth=true` and `--authorization-mode=AlwaysAllow`, `/runningpods/` and `/run/` allow arbitrary pod command execution.
- **Ingress-NGINX Snippets & Annotations**: Check for unvalidated annotation injection (`nginx.ingress.kubernetes.io/configuration-snippet`, `auth-url`, CVE-2025-1974 / admission webhook SSRF/RCE vectors matched via `target_version_recon`).
- **NodePort / ClusterIP DNS & CoreDNS**: Check NetworkPolicy isolation between untrusted app namespaces and `kube-system` / Redis / internal dashboards.
