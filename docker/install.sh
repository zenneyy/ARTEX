#!/usr/bin/env bash
# docker/install.sh - Automated Provisioning Script for Ubuntu/Debian Containers & Hosts
# Equips the environment with full capabilities for ARTEX Cyber Reasoning System (Phases 1-14).
set -euo pipefail

INFO='\033[36m[*]\033[0m'
OK='\033[32m[+]\033[0m'
WARN='\033[33m[!]\033[0m'
ERR='\033[31m[x]\033[0m'

echo "=========================================================="
echo "  ARTEX CRS Environment Provisioning (Ubuntu/Debian Docker)"
echo "=========================================================="

# Ensure running on Debian/Ubuntu
if [ ! -f /etc/debian_version ]; then
    echo -e "${WARN} Warning: Non-Debian/Ubuntu system detected. Package managers may differ."
fi

# 1. Update APT repositories
echo -e "${INFO} Updating package indices..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y

# 2. Install base system utilities and networking recon tools
echo -e "${INFO} Installing system tools and network reconnaissance utilities..."
apt-get install -y --no-install-recommends \
    ca-certificates curl wget vim git jq unzip ripgrep procps \
    dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap

# 3. Install compilers, debuggers, Java JDK, Maven, and build-system toolchains (Phases 6, 7, 8, 9, 10, 18)
echo -e "${INFO} Installing C/C++ toolchains, Clang/LLVM, Java JDK, Maven, Make, CMake, Patch, and GDB/LLDB..."
apt-get install -y --no-install-recommends \
    build-essential gcc g++ clang llvm make cmake patch pkg-config \
    default-jdk maven \
    gdb lldb python3 python3-pip python3-dev python-is-python3

# 4. Install Node.js 24.x LTS via signed APT keyring if not already present (matches web/package.json --experimental-strip-types)
if ! command -v node >/dev/null 2>&1 || [ "$(node -v | cut -d'.' -f1 | tr -d 'v')" -lt 24 ]; then
    echo -e "${INFO} Installing Node.js 24.x LTS..."
    mkdir -p /etc/apt/keyrings
    curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg
    echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_24.x nodistro main" > /etc/apt/sources.list.d/nodesource.list
    apt-get update -y
    apt-get install -y --no-install-recommends nodejs
fi

# 5. Clean APT caches to minimize layer footprint
apt-get clean
rm -rf /var/lib/apt/lists/*

# 6. Install Python CRS libraries (Phases 2, 8, 10, 11, 12, 14, 15)
echo -e "${INFO} Installing Python dependencies (Z3, NetworkX, Tree-Sitter, Capstone, Playwright, HTTP stack)..."
PIP_ARGS=(--no-cache-dir)
if python3 -m pip help install 2>/dev/null | grep -q -- '--break-system-packages'; then
    PIP_ARGS+=(--break-system-packages)
fi
python3 -m pip install "${PIP_ARGS[@]}" --upgrade pip setuptools wheel
python3 -m pip install "${PIP_ARGS[@]}" \
    networkx==3.7 \
    capstone==5.0.9 \
    playwright==1.65.3 \
    requests==2.34.2 \
    aiohttp==3.14.5 \
    urllib3==2.8.0 \
    tree-sitter==0.27.0 \
    tree-sitter-c==0.24.2 \
    tree-sitter-cpp==0.23.4 \
    tree-sitter-go==0.25.0 \
    tree-sitter-python==0.25.0 \
    tree-sitter-java==0.23.5 \
    tree-sitter-javascript==0.25.0 \
    tree-sitter-typescript==0.23.2 \
    tree-sitter-php==0.24.1 \
    tree-sitter-rust==0.24.0 \
    h2==4.2.0
python3 -m pip install "${PIP_ARGS[@]}" z3-solver || echo -e "${WARN} Note: z3-solver install failed; skipping."

# Optional: try installing angr for concolic execution if architecture supports wheels
python3 -m pip install "${PIP_ARGS[@]}" angr || echo -e "${WARN} Note: angr binary wheels not precompiled for this architecture; skipping."

# Optional: install Jazzer JVM fuzzer runtime if absent (SHA-256 verified)
JAZZER_SHA256="75fb506054d97db7b4f24a202003c7ba85db383ad59fd3a8b3f025975f78bab4"
if ! command -v jazzer >/dev/null 2>&1; then
    echo -e "${INFO} Installing Jazzer JVM fuzzing runtime into /opt/jazzer..."
    mkdir -p /opt/jazzer
    if curl -fsSL -L https://github.com/CodeIntelligenceTesting/jazzer/releases/download/v0.22.1/jazzer-linux.tar.gz -o /tmp/jazzer.tar.gz \
       && echo "${JAZZER_SHA256}  /tmp/jazzer.tar.gz" | sha256sum -c -; then
        tar -xzf /tmp/jazzer.tar.gz -C /opt/jazzer || true
        chmod +x /opt/jazzer/jazzer 2>/dev/null || true
        ln -sf /opt/jazzer/jazzer /usr/local/bin/jazzer 2>/dev/null || true
    else
        echo -e "${WARN} Jazzer release download or SHA-256 verification failed; skipping."
    fi
    rm -f /tmp/jazzer.tar.gz
fi

# 7. Install Playwright browser, Selenium/Firefox extension testing stack, and shared libs
echo -e "${INFO} Installing Playwright Node tools and Chromium browser with system dependencies..."
npm install -g @playwright/mcp@0.0.86 @playwright/cli@0.1.25 playwright@1.65.2
python3 -m playwright install --with-deps chromium
python3 -m pip install "${PIP_ARGS[@]}" selenium==4.28.1 || true
if command -v apt-get >/dev/null 2>&1; then
    apt-get update && (apt-get install -y --no-install-recommends firefox-esr || apt-get install -y --no-install-recommends firefox || true)
    apt-get clean
    rm -rf /var/lib/apt/lists/*
fi

# 8. Configure permissions on compiler wrappers and skills
echo -e "${INFO} Configuring executable permissions on CRS compiler wrappers and skill scripts..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"

mkdir -p .artex_build fuzz_workspace data/tasks data/uploads data/drafts data/sessions data/android_pulled data/rules data/nuclei-templates data/playwright_sessions

chmod +x skills/build-engine/scripts/artex-cc 2>/dev/null || true
chmod +x skills/build-engine/scripts/artex-cxx 2>/dev/null || true
chmod +x skills/build-engine/scripts/compiler_wrapper.py 2>/dev/null || true
find skills/ -type f -name "*.py" -exec chmod +x {} + 2>/dev/null || true

# 9. Health & Verification Self-Test
echo ""
echo "=========================================================="
echo "  Verifying Subsystem Health & Tooling"
echo "=========================================================="
echo -e "${OK} Python:      $(python3 --version)"
echo -e "${OK} GCC:         $(gcc --version | head -n1)"
echo -e "${OK} Clang:       $(clang --version | head -n1)"
echo -e "${OK} GDB:         $(gdb --version | head -n1)"
echo -e "${OK} Node:        $(node --version)"

# Python library imports check
python3 -c "
import networkx
import z3
import capstone
import playwright
import requests
import aiohttp
try:
    import tree_sitter
    print('  [+] Tree-Sitter native grammar engine: LOADED')
except ImportError:
    print('  [!] Tree-Sitter native bindings not pre-compiled; pure semantic AST fallback enabled.')
print('  [+] Python CRS libraries (Z3, NetworkX, Capstone, Playwright, AioHTTP): VERIFIED')
"

echo ""
echo -e "${OK} ARTEX CRS container environment is fully provisioned and ready."
echo "=========================================================="
