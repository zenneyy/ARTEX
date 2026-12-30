---
name: hexstrike-bridge
description: Hardened HexStrike CLI adapter workflow inside ARTEX sandbox — exposes katana/gau/arjun/feroxbuster web discovery, dalfox/nikto/wpscan active scanning, enum4linux-ng/ldapsearch/smbmap/rpcclient AD & network auditing, trivy/checkov/prowler cloud & IaC posture scanning, and radare2/binwalk/checksec/Ghidra binary forensics with strict scope, proxy, and unavailable-fallback guarantees. Call when external CLI scanners or HexStrike-style multi-tool workflows are needed.
mcps: hexstrike
tags:
  cwe: [CWE-200, CWE-119, CWE-89, CWE-79, CWE-284]
  attack: [T1595, T1190, T1046]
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
- `hexstrike_status`: Inspect local availability of all ~70+ external CLI binaries across 9 domain groups and optionally probe configured bridge endpoint (`HEXSTRIKE_BRIDGE_URL`, e.g. `http://127.0.0.1:8888`).
- `hexstrike_web_surface`: `katana`, `gau`, `arjun`, `feroxbuster`, `ffuf`, `httpx`, `gobuster`, `dirb`, `dirsearch`, `waybackurls`, `paramspider`, `x8`, `hakrawler`, `wafw00f`, `whatweb` -> feeds in-scope URLs into `CRSRuntime` & `AssetStore`.
- `hexstrike_subdomain_osint`: `subfinder`, `amass`, `assetfinder`, `findomain`, `fierce`, `dnsenum`, `dnsrecon`, `theHarvester`, `sherlock`, `trufflehog`, `gitleaks`.
- `hexstrike_pipeline_transform`: Pure-Go deterministic `anew`, `qsreplace`, `uro` URL/line stream transforms with zero subshell injection.
- `hexstrike_active_web`: `dalfox`, `nikto`, `wpscan`, `nuclei`, `sqlmap`, `commix`, `jaeles`, `dotdotpwn`, `xsser`, `wfuzz`, `zaproxy`/`zap-cli`, `hashpump`, `joomscan`, `droopescan`, `tplmap`/`sstimap`, plus native Go `file_upload_probe`.
- `hexstrike_network_fast_scan`: `nmap`, `nmap_advanced`, `rustscan`, `masscan`, `autorecon`, `nbtscan`, `arp-scan`.
- `hexstrike_network_ad_audit`: `enum4linux-ng`, `ldapsearch`, `smbmap`, `rpcclient`, `netexec`/`nxc`, `crackmapexec`, `impacket-*`, `bloodhound-python`, `kerbrute`, plus lab-gated `responder`/`evil-winrm`.
- `hexstrike_cred_audit`: `PathPolicy`-confined `john`/`hashcat` plus `AllowPrivateLab`-gated `hydra`/`medusa`/`patator`.
- `hexstrike_cloud_iac_trivy`: `trivy`, `checkov`, `prowler`, `kubescape`, `scout`, `cloudmapper`, `kube-hunter`, `kube-bench`, `docker-bench-security`, `terrascan`, `clair`, `falco`, plus lab-gated `pacu`.
- `hexstrike_binary_forensics`: `radare2`, `r2`, `binwalk`, `checksec`, `analyzeHeadless`, `gdb`/`gdb-peda`, `ROPgadget`, `ropper`, `one_gadget`, `libc-database`, `pwninit`, `xxd`, `strings`, `objdump`, `readelf`, `nm`, `volatility3`/`vol`, `foremost`, `steghide`, `zsteg`, `outguess`, `exiftool`, `tshark`, plus pure-Go `crypto_rsa_xor`.
- `hexstrike_c2_msf`: Strictly `AllowPrivateLab && !DryRun` gated `msfconsole` & `msfvenom`.
- `hexstrike_remote_bridge`: Scoped bridge proxy (`HEXSTRIKE_BRIDGE_URL`, default loopback) blocking dangerous raw OS/file/python routes and simulated stubs.

## `ExploitationMode` Stratified Depth & Live CRS Handoff
- **`dry_run`**: Strictly read-only/passive tools (`hexstrike_status`, `hexstrike_subdomain_osint`, passive `hexstrike_binary_forensics` / `hexstrike_cloud_iac_trivy` inspection); `hexstrike_active_web` and `hexstrike_c2_msf` remain blocked.
- **`non_destructive`**: Full surface discovery (`hexstrike_web_surface`, `hexstrike_network_fast_scan`, `hexstrike_cloud_iac_trivy`, `hexstrike_binary_forensics`, non-destructive `hexstrike_active_web` probes) feeding discovered endpoints/binaries/findings directly into `CRSRuntime`, `api_ingest_surface` -> `api_fuzz_start_daemon`, `cpg_*` -> `forge_concolic_solve_path` -> `build_synthesize_viable_harness` -> `fuzz_*` -> `debugger_triage_binary` -> `forge_*`, and `forge_verify_chain_pov`.
- **`maximum_destructive`**: Full authorized depth across `hexstrike_active_web`, `hexstrike_network_ad_audit`, `hexstrike_cred_audit` (under `AllowPrivateLab`), and `hexstrike_c2_msf` (under `AllowPrivateLab`), coupled with `post_exploit_handoff`, `forge_verify_chain_pov`, and `remediation_verify_dual_criteria` strictly within `task_scope` and `PathPolicy`.
