---
name: browser-extension-audit
description: "Multi-browser WebExtension security auditing (Chrome/Chromium MV2 & MV3, Edge, Firefox .xpi): CRX/XPI unpacking, manifest permission blast-radius, Tree-Sitter cross-context source-to-sink tainting, live Playwright persistent-context + CDP and Firefox GeckoDriver dynamic attacker harnesses, IPC fuzzing, and cross-plane chaining."
tags:
  cwe: [CWE-79, CWE-94, CWE-346, CWE-284, CWE-601, CWE-78]
  attack: [T1176, T1185, T1059.007]
  class: [browser-extension, webextension, uxss, ipc, playwright, firefox]
---

# Browser Extension Security Auditing (Chrome / Chromium / Edge / Firefox)

Use this skill whenever the engagement includes a browser extension (`.crx`, `.xpi`, `.zip`, unpacked `manifest.json` directory, Chrome Web Store URL, Edge Add-ons URL, Firefox AMO URL, or custom extension download URL) or a hybrid Web App + Browser Extension attack surface.

## 1. Execution & Tool Chain (Zero Hardcoding)

1. **Discover Available Browser Engines**:
   - Call `ext_browser_matrix` to detect live runtime capabilities (`chromium` Playwright unbranded with `--headless=new`, `msedge`, `chrome`, `firefox` + `geckodriver` + `selenium`, or custom `ARTEX_*_BIN` engines). Never assume a single browser binary or fixed extension path.
2. **Acquire, Unpack & Statically Map the Extension (`ext_acquire_and_audit`)**:
   - Provide either a local `.crx`/`.xpi`/`.zip`/directory (`source`) or a direct/store URL (`source_url`).
   - Inspect returned `manifest_summary`, `entry_surfaces` (content scripts + `world: "MAIN"` vs `"ISOLATED"`, background Service Worker / background page, popup/options/side_panel/devtools, `web_accessible_resources`, `externally_connectable`, `native_messaging_hosts`), `ast_findings` (exact source-to-sink flows), `backend_endpoints`, and `bundled_libraries` (automatically synced into **Dual Graph** + **Patch Intelligence SBOM**).
3. **Dynamic Multi-Browser Runtime & Attacker Harness (`ext_dynamic_probe`)**:
   - **Chromium & Edge**: Uses unbranded Playwright `launch_persistent_context` with `--headless=new --disable-extensions-except=<dir> --load-extension=<dir>` (never `chromium_headless_shell` and avoiding Chrome >= 137's removed `--load-extension`), exposing live MV3 Service Workers (`chrome-extension://<id>/...`), CDP `Runtime.evaluate`, storage inspection, and MITM proxy chaining.
   - **Firefox**: Uses `geckodriver` + `selenium` with `install_addon(path, temporary=True)` (`xpinstall.signatures.required=false`) to audit `moz-extension://<uuid>/...` and cross-browser differentials (`engines: ["chromium", "firefox"]` or `"all_available"`).
   - Author context-specific attacker HTML/JS (`attacker_html`, `attacker_script`, or `ipc_messages`) derived strictly from the extension's actual `manifest.json` and JS AST listeners — never fire canned payloads blindly.
4. **Closed-Loop IPC / Origin / CSP Fuzzing (`ext_craft_ipc_fuzz`)**:
   - Target real `window.addEventListener("message")`, `runtime.onMessage`, `runtime.onMessageExternal`, `web_accessible_resources` query/hash parameters, and `externally_connectable` origins.
   - Observe exact rejections (`FailCSPOrSinkBlocked`, `FailProtocolOrAppReject`, origin/sender validation errors, or schema rejections), adapt via `payload_craft_adaptive` + `bypass_probe_oracle`, and re-execute until either a verified cross-context security boundary break is proven or the guard is confirmed solid.
5. **Interactive Extension Auth / OAuth / CAPTCHA Gates**:
   - If an extension requires interactive OAuth sign-in, popup unlock, or CAPTCHA clearance before privileged code paths are reachable, call `request_human_browser_clearance` (or open the task's **Computer Use** browser, which auto-loads unpacked task extensions) so the operator completes authentication manually before resuming this worker.

## 2. High-Value Extension Vulnerability Classes & Cross-Plane Chains

- **Untrusted Web Page → Content Script → Background Service Worker UXSS / Arbitrary Fetch / Cookie Exfiltration**:
  - Weak `event.origin` validation (`includes`, `indexOf`, unanchored regex, `endsWith("trusted.com")` matched by `eviltrusted.com`, `origin === "null"` via sandboxed iframe).
  - Content script running in `world: "MAIN"` or reading untrusted DOM attributes/CustomEvents and forwarding to privileged `chrome.runtime.sendMessage` / `browser.runtime.sendMessage`.
  - Background handler passing attacker-controlled URL/code/tabId into `chrome.scripting.executeScript`, `chrome.tabs.executeScript`, `chrome.tabs.create({url: "javascript:..."})`, `chrome.cookies.getAll`, or authenticated `fetch` with `credentials: "include"`.
- **`web_accessible_resources` (WAR) Attacks**:
  - Exposed HTML pages accepting query/hash parameters flowing into `innerHTML` / `location.href` / `eval` inside `chrome-extension://<id>/` (full extension-origin XSS inheriting all `host_permissions` and `cookies`!).
  - Missing `use_dynamic_url: true` allowing extension fingerprinting or clickjacking/iframe framing.
- **Native Messaging Host Escalation**:
  - `nativeMessaging` permission + `chrome.runtime.sendNativeMessage` forwarding unsanitized fields to a local binary/script (command injection, arbitrary file read/write, local RCE). Queue discovered native host binaries for `worker_static_research` / `worker_exploit_architect`.
- **OAuth / `chrome.identity` / Storage Leakage**:
  - Sensitive tokens stored in `localStorage` on shared content origins or leaked via open redirects on `chromiumapp.org` / custom redirect URIs.
- **Cross-Plane Chaining (`worker_chaining`)**:
  - Chain a low/medium web bug (e.g., subdomain XSS, open redirect, or permissive `externally_connectable` match) into extension privilege escalation -> cross-origin cookie/JWT theft -> backend API/admin takeover verified via `forge_verify_chain_pov`.

## 3. Verification Discipline

- Never claim UXSS, token theft, or privilege escalation from static AST sinks alone.
- Prove execution dynamically inside `ext_dynamic_probe` / `ext_craft_ipc_fuzz` (showing concrete `window.__artex_ext_hit`, verified `chrome-extension://` / `moz-extension://` execution, exfiltrated canary cookie/storage value, or cross-origin response differential) and record verified primitives before calling `report_finding`.
