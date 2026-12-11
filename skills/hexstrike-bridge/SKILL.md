---
name: hexstrike-bridge
description: Hardened HexStrike CLI adapter workflow inside ARTEX sandbox — exposes katana/gau/arjun/feroxbuster web discovery, dalfox/nikto/wpscan active scanning, enum4linux-ng/ldapsearch/smbmap/rpcclient AD & network auditing, trivy/checkov/prowler cloud & IaC posture scanning, and radare2/binwalk/checksec/Ghidra binary forensics with strict scope, proxy, and unavailable-fallback guarantees. Call when external CLI scanners or HexStrike-style multi-tool workflows are needed.
tags:
  class: [hexstrike, recon, web, cloud, ad, binary-forensics]
---

# Skill: hexstrike-bridge

## Architecture & Security Guarantees
ARTEX integrates net-new external security scanners from the HexStrike toolchain strictly through native Go sandboxed adapters (`agent/tools_hexstrike.go`) — **never** by running an unfiltered `shell=True` or `0.0.0.0`-bound remote server:

1. **Scope & SSRF Enforcement**: All network targets pass through `preflightProgramHTTP`, `authorizeWebTarget`, and `verifyProxiedTargetIPs` before process launch, honoring `ProgramProfile` (`excluded`, `dry_run`, egress allow/deny, `allowed_scanners`, `time_window`, `max_rps`, `max_concurrent`).
2. **Dry-Run & Argument Hygiene**: Active scanners (`hexstrike_active_web`) refuse execution when `dry_run` is active. Extra arguments pass `sanitizeCLIExtraArgs`, blocking shell metacharacters and `--eval`/`--exec`/`--os-cmd`.
3. **Path Confinement**: Local targets (`target_path` / `binary_path`) pass `guard.PathPolicy` confinement before invocation.
4. **Loopback Proxy & OPSEC**: Network CLI runs receive `buildCLIProxyEnv()` (`HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE`) and per-target OPSEC `User-Agent` headers. WAF `403`/`429` blocks record `FailWAFBlock`, rotate egress/identity, and retry safely.
5. **Graceful Cross-OS Fallback**: If an external CLI binary is missing (`exec.LookPath` failure), tools record `FailMissingDep` and return `status: "unavailable"` with native ARTEX replacement tools so engagements never stall.

## ARTEX Tool Mapping
- `hexstrike_status`: Inspect local availability of external CLI binaries and optionally probe loopback MCP (`127.0.0.1:8888`).
- `hexstrike_web_surface`: `katana`, `gau`, `arjun`, `feroxbuster` -> feeds in-scope URLs into `CRSRuntime` & `AssetStore`.
- `hexstrike_active_web`: `dalfox`, `nikto`, `wpscan` -> bounded active scan with WAF/429 adaptation & CLI ingestion.
- `hexstrike_network_ad_audit`: `enum4linux-ng`, `ldapsearch`, `smbmap`, `rpcclient` -> read-only SMB/LDAP/RPC enumeration.
- `hexstrike_cloud_iac_trivy`: `trivy`, `checkov`, `prowler` -> IaC/container/cloud posture findings -> `PrimitiveGraph`.
- `hexstrike_binary_forensics`: `radare2`, `r2`, `binwalk`, `checksec`, `analyzeHeadless` -> firmware & ELF/PE mitigation analysis.
