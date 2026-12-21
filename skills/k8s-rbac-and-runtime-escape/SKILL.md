---
name: k8s-rbac-and-runtime-escape
description: >
  Deep Kubernetes & container security methodology: RBAC privilege escalation (impersonate,
  bind, escalate, pods/exec, daemonsets, webhooks), Kubelet API (10250/10255), etcd & API
  server exposure, container capabilities & socket breakout analysis, and non-destructive runtime
  verification. Pairs with `k8s_surface_audit` and `hexstrike_cloud_iac_trivy`.
license: MIT
tags:
  cwe: [CWE-269, CWE-250, CWE-284, CWE-306, CWE-732]
  attack: [T1610, T1611, T1613, T1552]
  class: [kubernetes, k8s, rbac, container-escape, kubelet, etcd, runtime]
---

# Kubernetes RBAC & Container Runtime Escape Playbook

Use `k8s_surface_audit` first to map namespaces, ServiceAccounts, ClusterRoles/Roles, NetworkPolicies, PodSecurityAdmissions, and exposed Kubelet/API/etcd endpoints. Strictly enforce non-destructive verification unless `maximum_destructive` is explicitly enabled and in scope!

## Deep Audit Priorities

1. **API Server, Kubelet & etcd Exposure**:
   - Check anonymous API server endpoints (`/version`, `/api/v1/pods`, `/metrics`, `/readyz?verbose`), Kubelet read-only `10255/pods` and authenticated `10250/runningpods` / `/exec` when misconfigured (`--anonymous-auth=true`), and unauthenticated etcd (`2379/v3/...`) inside authorized VPC/cluster ranges.
2. **RBAC Escalation Graph**:
   - Map `kubectl auth can-i --list` or ClusterRole/RoleBinding YAMLs for high-risk verbs:
     - `create` on `pods`, `deployments`, `daemonsets`, `cronjobs`, `mutatingwebhookconfigurations`
     - `get`/`list`/`watch` on `secrets` or `serviceaccounts/token`
     - `create` on `pods/exec`, `pods/attach`, `pods/portforward`
     - `impersonate` on `users`/`groups`/`serviceaccounts`
     - `bind` or `escalate` on `roles`/`clusterroles`
3. **Workload Security Context & Container Breakout Surface**:
   - Check `privileged: true`, `hostPID: true`, `hostNetwork: true`, `hostIPC: true`, dangerous Linux capabilities (`CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`, `CAP_NET_RAW`, `CAP_BPF`), writable `hostPath` mounts (`/`, `/etc`, `/var/log`, `/var/run/docker.sock`, `/run/containerd/containerd.sock`), and stale `automountServiceAccountToken: true`.
4. **Cloud Workload Identity Chaining**:
   - Chain compromised Pod ServiceAccount / node IAM role -> cloud IMDS / EKS IRSA / GKE Workload Identity / Azure Workload Identity!

## References

- [k8s-rbac-and-etcd-pivots.md](references/k8s-rbac-and-etcd-pivots.md)
- [container-runtime-and-escape-checks.md](references/container-runtime-and-escape-checks.md)
