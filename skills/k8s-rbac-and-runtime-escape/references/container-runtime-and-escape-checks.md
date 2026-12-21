# Container Runtime & Escape Assessment (Safe Verification)

## 1. Read-Only Runtime Posture Inspection

When authorized inside a container or reviewing Pod/DaemonSet/Docker Compose manifests (`k8s_surface_audit` / `docker-compose.yml`), inspect safely **without triggering kernel panics, crashing PID 1, or modifying host config**:

1. **Capabilities & Seccomp**:
   - Check `/proc/self/status` fields `CapEff`, `CapPrm`, `Seccomp`, `NoNewPrivs`.
   - Flag `CAP_SYS_ADMIN` (mount/cgroups `release_agent`), `CAP_SYS_PTRACE` (with `hostPID: true` allows process injection into host processes), `CAP_DAC_READ_SEARCH` (`open_by_handle_at` arbitrary host file read), `CAP_SYS_MODULE` (kernel module load), `CAP_BPF` / `CAP_PERFMON`.
2. **Mounted Host Sockets & Paths**:
   - Check `/proc/mounts` and `ls -la` for `/var/run/docker.sock`, `/run/containerd/containerd.sock`, `/run/crio/crio.sock`, writable `/host`, `/etc`, `/proc/sys/kernel/core_pattern`, `/sys/fs/cgroup`.
   - **Non-destructive proof for mounted `docker.sock` / `containerd.sock`**: Send a **read-only** API query (`GET /_ping` / `GET /version` / `GET /containers/json` via `curl --unix-socket /var/run/docker.sock`) — NEVER spawn privileged backdoor containers or modify host files unless `maximum_destructive` PoV is explicitly configured & authorized!
3. **Node / Cloud Credentials Inside Pods**:
   - Check whether `169.254.169.254` or cloud metadata proxy is reachable from application pods (`AWS_WEB_IDENTITY_TOKEN_FILE`, `/var/run/secrets/kubernetes.io/serviceaccount/token`) without NetworkPolicy egress blocks.
4. **BuildKit / Rootless & User-Namespace Hardening**:
   - Verify non-root UID, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, dropped `ALL` capabilities, and Seccomp `RuntimeDefault`.
