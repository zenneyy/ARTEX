# syntax=docker/dockerfile:1
#
# ARTEX Production & Cyber Reasoning System (CRS) Container (Multi-Stage Build)
# Stage 1 compiles the Next.js static UI; Stage 2 embeds UI into the Linux Go binary;
# Stage 3 packages the isolated runtime (Python 3.12, Playwright, sanitizers, bubblewrap).

FROM node:24-bookworm-slim AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN NEXT_EXPORT=1 npm run build:static

FROM golang:1.26-bookworm AS go-tools-builder
ARG TARGETARCH
ENV GOTOOLCHAIN=auto CGO_ENABLED=0 GOOS=linux GOPATH=/tmp/gopath
RUN mkdir -p /out/go-bin /tmp/gopath; \
    export GOARCH="${TARGETARCH:-amd64}"; \
    unset GOBIN; \
    for mod in \
      "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" \
      "github.com/projectdiscovery/httpx/cmd/httpx@latest" \
      "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest" \
      "github.com/projectdiscovery/katana/cmd/katana@latest" \
      "github.com/projectdiscovery/dnsx/cmd/dnsx@latest" \
      "github.com/projectdiscovery/tlsx/cmd/tlsx@latest" \
      "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest" \
      "github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest" \
      "github.com/projectdiscovery/notify/v2/cmd/notify@latest" \
      "github.com/lc/gau/v2/cmd/gau@latest" \
      "github.com/ffuf/ffuf/v2@latest" \
      "github.com/OJ/gobuster/v3@latest" \
      "github.com/tomnomnom/waybackurls@latest" \
      "github.com/tomnomnom/assetfinder@latest" \
      "github.com/hakluke/hakrawler@latest" \
      "github.com/hahwul/dalfox/v2@latest" \
      "github.com/jaeles-project/jaeles@latest" \
      "github.com/quay/clair/v4/cmd/clair@latest" \
      "github.com/ropnop/kerbrute@latest" \
      "github.com/jpillora/chisel@latest" \
      "github.com/nicocha30/ligolo-ng/cmd/proxy@latest" \
      "github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest"; do \
      go install -trimpath -ldflags="-s -w" "$mod" || echo "Note: go install skipped $mod"; \
    done; \
    for dir in "/tmp/gopath/bin/linux_${GOARCH}" "/tmp/gopath/bin"; do \
      [ -d "$dir" ] || continue; \
      for bin in "$dir"/*; do \
        [ -f "$bin" ] && [ -x "$bin" ] && cp -f "$bin" /out/go-bin/; \
      done; \
    done; \
    if [ -f /out/go-bin/proxy ] && [ ! -f /out/go-bin/ligolo-proxy ]; then \
      mv /out/go-bin/proxy /out/go-bin/ligolo-proxy; \
    fi

FROM golang:1.26-bookworm AS go-builder
ARG TARGETARCH
ARG ARTEX_BUILD_VERSION=dev
ENV GOTOOLCHAIN=auto CGO_ENABLED=0 GOOS=linux
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN rm -rf server/webui/dist && mkdir -p server/webui/dist
COPY --from=web-builder /src/web/out/ ./server/webui/dist/
RUN GOARCH="${TARGETARCH:-amd64}" go build \
      -tags embedui \
      -trimpath \
      -ldflags "-s -w -buildid= -X main.version=${ARTEX_BUILD_VERSION}" \
      -o /out/artex \
      ./cmd/artex

# Independent stage for delta Go tools (killwxapkg, notify, ligolo-proxy) so existing
# web-builder / go-tools-builder / base tool layers remain 100% cache-hit.
FROM golang:1.26-bookworm AS go-extra-tools
ARG TARGETARCH
ENV GOTOOLCHAIN=auto CGO_ENABLED=0 GOOS=linux GOPATH=/tmp/gopath-extra
RUN set -e; \
    mkdir -p /out/go-extra-bin "$GOPATH"; \
    export GOARCH="${TARGETARCH:-amd64}"; \
    unset GOBIN; \
    go install -trimpath -ldflags="-s -w" "github.com/projectdiscovery/notify/v2/cmd/notify@latest" || echo "Note: go install skipped notify"; \
    go install -trimpath -ldflags="-s -w" "github.com/nicocha30/ligolo-ng/cmd/proxy@latest" || echo "Note: go install skipped ligolo-ng"; \
    for dir in "$GOPATH/bin/linux_${GOARCH}" "$GOPATH/bin"; do \
      [ -d "$dir" ] || continue; \
      for bin in "$dir"/*; do \
        [ -f "$bin" ] && [ -x "$bin" ] && cp -f "$bin" /out/go-extra-bin/; \
      done; \
    done; \
    if [ -f /out/go-extra-bin/proxy ] && [ ! -f /out/go-extra-bin/ligolo-proxy ]; then \
      mv /out/go-extra-bin/proxy /out/go-extra-bin/ligolo-proxy; \
    fi; \
    (git clone --depth 1 --branch v2.4.1 https://github.com/Ackites/KillWxapkg.git /tmp/killwxapkg-src \
      && cd /tmp/killwxapkg-src \
      && go build -trimpath -ldflags="-s -w" -o /out/go-extra-bin/killwxapkg . \
      && rm -rf /tmp/killwxapkg-src) || echo "Note: skipped killwxapkg"; \
    rm -rf "$GOPATH" /root/.cache/go-build

FROM python:3.12-slim-bookworm
ARG TARGETARCH
ARG ARTEX_INSTALL_HEAVY_TOOLS=1
ARG ARTEX_GH_TOKEN=""

# 1. System packages: core utilities + recon + C/C++ compilers, debuggers, Java JDK & Maven, bubblewrap sandbox
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates tzdata gnupg bubblewrap ripgrep curl wget vim git jq unzip xz-utils \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap tcpdump \
      socat proxychains4 openssh-client awscli imagemagick poppler-utils \
      build-essential gcc g++ clang lld llvm make cmake patch pkg-config \
      gdb lldb python3-dev python-is-python3 default-jdk maven \
      ruby-full ruby-dev libpcap-dev libxml2-dev libxslt1-dev zlib1g-dev libssl-dev \
      libcurl4-openssl-dev libreadline-dev default-libmysqlclient-dev \
      libffi-dev libsasl2-dev libldap2-dev autoconf automake libtool \
      libnet-ssleay-perl libjson-perl \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      wireshark-common tshark 2>/dev/null || true; \
    for pkg in \
      masscan hashcat nbtscan arp-scan dirb hydra john medusa \
      binwalk checksec xxd libimage-exiftool-perl foremost steghide outguess \
      smbclient ldap-utils dnsenum dnsrecon fierce \
      libswitch-perl libwww-perl libtimedate-perl \
      testssl.sh sshuttle apktool aapt adb ffmpeg; do \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$pkg" \
        || echo "Note: apt skipped $pkg"; \
    done \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_24.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# 2. Python dependencies for CRS engine (pinned versions for reproducible supply chain) + uv for isolated MCP/CLI tools
RUN pip install --no-cache-dir \
      uv \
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
      h2==4.2.0 \
    && if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
         pip install --no-cache-dir --only-binary=:all: z3-solver==4.15.4.0; \
       else \
         pip install --no-cache-dir --only-binary=:all: z3-solver==5.4.1.0; \
       fi \
    && (pip install --no-cache-dir "angr[unicorn]==10.0.8" || echo "Note: angr wheels unavailable for ${TARGETARCH}; skipping")

# 2a. Go CLI security scanners (from go-tools-builder) + isolated Python/GitHub/Ruby security tools for HexStrike & HostTools
COPY --from=go-tools-builder /out/go-bin/ /usr/local/bin/
RUN mkdir -p /opt/uv-tools; \
    export UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin; \
    for tool_pkg in \
      sqlmap \
      arjun \
      dirsearch \
      wafw00f \
      zapcli \
      droopescan \
      volatility3 \
      commix \
      semgrep \
      pwntools \
      ROPgadget \
      ropper \
      checkov \
      prowler \
      kube-hunter \
      pacu \
      scoutsuite \
      sherlock-project \
      smbmap \
      certipy-ad \
      bloodhound \
      impacket \
      frida-tools \
      objection \
      mitmproxy \
      "git+https://github.com/laramies/theHarvester.git" \
      "git+https://github.com/Tib3rius/AutoRecon.git" \
      "git+https://github.com/epsylon/xsser.git" \
      "git+https://github.com/Pennyw0rth/NetExec.git" \
      "git+https://github.com/cddmp/enum4linux-ng.git" \
      "git+https://github.com/devanshbatham/ParamSpider.git"; do \
      uv tool install --python python3 "$tool_pkg" || echo "Note: uv tool install skipped $tool_pkg"; \
    done; \
    EX_DIR=$(/opt/uv-tools/impacket/bin/python3 -c 'import impacket,os;print(os.path.join(os.path.dirname(impacket.__file__),"examples"))' 2>/dev/null || true); \
    if [ -n "$EX_DIR" ] && [ -d "$EX_DIR" ]; then \
      for imp_ex in "$EX_DIR"/*.py; do \
        [ -f "$imp_ex" ] || continue; \
        b=$(basename "$imp_ex" .py); \
        printf '#!/bin/sh\nexec /opt/uv-tools/impacket/bin/python3 "%s" "$@"\n' "$imp_ex" > "/usr/local/bin/impacket-$b"; \
        chmod +x "/usr/local/bin/impacket-$b"; \
      done; \
    fi; \
    for imp_bin in /opt/uv-tools/impacket/bin/*.py; do \
      [ -f "$imp_bin" ] || continue; \
      b=$(basename "$imp_bin" .py); \
      [ -e "/usr/local/bin/impacket-$b" ] || ln -sf "$imp_bin" "/usr/local/bin/impacket-$b"; \
    done; \
    [ -x /usr/local/bin/scoutsuite ] && [ ! -e /usr/local/bin/scout ] && ln -sf /usr/local/bin/scoutsuite /usr/local/bin/scout || true; \
    [ -x /usr/local/bin/vol ] && [ ! -e /usr/local/bin/volatility ] && ln -sf /usr/local/bin/vol /usr/local/bin/volatility || true; \
    chmod -R a+rX /opt/uv-tools /usr/local/bin

# Multi-arch GitHub security binaries (trivy, gitleaks, trufflehog, feroxbuster, kubescape, amass, terrascan, kube-bench) + scripts (nikto, Responder, jwt_tool, checksec, jadx) + Ruby gems
RUN set -e; \
    ARCH="${TARGETARCH:-amd64}"; \
    case "$ARCH" in \
      amd64) ARCH2=x86_64; ARCH_GO=amd64; ARCH_TRIVY=64bit; ARCH_GL=x64 ;; \
      arm64) ARCH2=aarch64; ARCH_GO=arm64; ARCH_TRIVY=ARM64; ARCH_GL=arm64 ;; \
      *) ARCH2=x86_64; ARCH_GO=amd64; ARCH_TRIVY=64bit; ARCH_GL=x64 ;; \
    esac; \
    fetch_gh_latest() { \
      repo="$1"; pattern="$2"; out="$3"; \
      if [ -n "${ARTEX_GH_TOKEN}" ]; then \
        api_json=$(curl -fsSL --retry 2 -H "Authorization: Bearer ${ARTEX_GH_TOKEN}" "https://api.github.com/repos/${repo}/releases/latest" || true); \
      else \
        api_json=$(curl -fsSL --retry 2 "https://api.github.com/repos/${repo}/releases/latest" || true); \
      fi; \
      url=$(printf '%s' "$api_json" | python3 -c 'import json,re,sys; pat=sys.argv[1]; raw=sys.stdin.read().strip(); data=json.loads(raw) if raw else {}; urls=[a.get("browser_download_url","") for a in data.get("assets",[]) if re.search(pat, a.get("name",""))]; print(urls[0] if urls else "")' "$pattern" || true); \
      [ -n "$url" ] && curl -fsSL --retry 2 -L -o "$out" "$url" || return 1; \
      chk_url=$(printf '%s' "$api_json" | python3 -c 'import json,os,re,sys; fname=os.path.basename(sys.argv[1]); raw=sys.stdin.read().strip(); data=json.loads(raw) if raw else {}; assets=data.get("assets",[]); hits=[a.get("browser_download_url","") for a in assets if a.get("name","") in (fname+".sha256", fname+".sha256sum") or re.search(r"(?i)^(checksums|sha256sums?)(\.txt)?$", a.get("name",""))]; print(hits[0] if hits else "")' "$url" || true); \
      if [ -n "$chk_url" ]; then \
        chk_file="${out}.chk"; \
        if curl -fsSL --retry 2 -L -o "$chk_file" "$chk_url"; then \
          bname=$(basename "$url"); \
          want_sha=$(grep -F "$bname" "$chk_file" | awk '{print $1}' | head -n1 || true); \
          [ -z "$want_sha" ] && want_sha=$(awk 'NF>=1 && $1 ~ /^[0-9a-fA-F]{64}$/ {print $1; exit}' "$chk_file" || true); \
          if [ -n "$want_sha" ]; then \
            echo "${want_sha}  ${out}" | sha256sum -c - || { rm -f "$out" "$chk_file"; return 1; }; \
          fi; \
          rm -f "$chk_file"; \
        fi; \
      fi; \
    }; \
    mkdir -p /tmp/ghdl; \
    (fetch_gh_latest "aquasecurity/trivy" "Linux-${ARCH_TRIVY}\\.tar\\.gz$" /tmp/ghdl/trivy.tgz && tar -xzf /tmp/ghdl/trivy.tgz -C /tmp/ghdl trivy && install -m 0755 /tmp/ghdl/trivy /usr/local/bin/trivy) || echo "Note: skipped trivy"; \
    (fetch_gh_latest "gitleaks/gitleaks" "linux_${ARCH_GL}\\.tar\\.gz$" /tmp/ghdl/gitleaks.tgz && tar -xzf /tmp/ghdl/gitleaks.tgz -C /tmp/ghdl gitleaks && install -m 0755 /tmp/ghdl/gitleaks /usr/local/bin/gitleaks) || echo "Note: skipped gitleaks"; \
    (fetch_gh_latest "trufflesecurity/trufflehog" "linux_${ARCH_GO}\\.tar\\.gz$" /tmp/ghdl/thog.tgz && tar -xzf /tmp/ghdl/thog.tgz -C /tmp/ghdl trufflehog && install -m 0755 /tmp/ghdl/trufflehog /usr/local/bin/trufflehog) || echo "Note: skipped trufflehog"; \
    (fetch_gh_latest "epi052/feroxbuster" "^${ARCH2}-linux-feroxbuster\\.(zip|tar\\.gz)$" /tmp/ghdl/ferox && { tar -xzf /tmp/ghdl/ferox -C /tmp/ghdl feroxbuster 2>/dev/null || unzip -q -o /tmp/ghdl/ferox feroxbuster -d /tmp/ghdl; } && install -m 0755 /tmp/ghdl/feroxbuster /usr/local/bin/feroxbuster) || echo "Note: skipped feroxbuster"; \
    (fetch_gh_latest "kubescape/kubescape" "^kubescape_.*_linux_${ARCH_GO}$" /tmp/ghdl/kubescape && install -m 0755 /tmp/ghdl/kubescape /usr/local/bin/kubescape) || echo "Note: skipped kubescape"; \
    (fetch_gh_latest "tenable/terrascan" "Linux_${ARCH2}\\.tar\\.gz$" /tmp/ghdl/terra.tgz && tar -xzf /tmp/ghdl/terra.tgz -C /tmp/ghdl terrascan && install -m 0755 /tmp/ghdl/terrascan /usr/local/bin/terrascan) || echo "Note: skipped terrascan"; \
    (fetch_gh_latest "aquasecurity/kube-bench" "linux_${ARCH_GO}\\.tar\\.gz$" /tmp/ghdl/kb.tgz && tar -xzf /tmp/ghdl/kb.tgz -C /tmp/ghdl kube-bench && install -m 0755 /tmp/ghdl/kube-bench /usr/local/bin/kube-bench) || echo "Note: skipped kube-bench"; \
    (fetch_gh_latest "owasp-amass/amass" "amass_[lL]inux_${ARCH_GO}\\.(zip|tar\\.gz)$" /tmp/ghdl/amass && mkdir -p /tmp/ghdl/amass_d && { unzip -q -o /tmp/ghdl/amass -d /tmp/ghdl/amass_d 2>/dev/null || tar -xzf /tmp/ghdl/amass -C /tmp/ghdl/amass_d; } && find /tmp/ghdl/amass_d -name amass -type f -exec install -m 0755 {} /usr/local/bin/amass \;) || echo "Note: skipped amass"; \
    (fetch_gh_latest "Findomain/Findomain" "findomain-(linux|aarch64)\\.zip$|findomain-linux-${ARCH_GO}\\.zip$" /tmp/ghdl/findomain.zip && unzip -q -o /tmp/ghdl/findomain.zip -d /tmp/ghdl && install -m 0755 /tmp/ghdl/findomain /usr/local/bin/findomain) || echo "Note: skipped findomain"; \
    (fetch_gh_latest "Sh1Yo/x8" "${ARCH2}.*linux-x8\\.(gz|tar\\.gz|zip)$" /tmp/ghdl/x8pkg && mkdir -p /tmp/ghdl/x8d && { gzip -dc /tmp/ghdl/x8pkg > /tmp/ghdl/x8d/x8 2>/dev/null || tar -xzf /tmp/ghdl/x8pkg -C /tmp/ghdl/x8d 2>/dev/null || unzip -q -o /tmp/ghdl/x8pkg -d /tmp/ghdl/x8d; } && find /tmp/ghdl/x8d -name x8 -type f -exec install -m 0755 {} /usr/local/bin/x8 \;) || echo "Note: skipped x8"; \
    (fetch_gh_latest "Bee-San/RustScan" "^${ARCH2}-linux-rustscan(\\.tar\\.gz)?\\.zip$" /tmp/ghdl/rscan.zip && mkdir -p /tmp/ghdl/rsd && unzip -q -o /tmp/ghdl/rscan.zip -d /tmp/ghdl/rsd && for tz in /tmp/ghdl/rsd/*.tar.gz; do [ -f "$tz" ] && tar -xzf "$tz" -C /tmp/ghdl/rsd; done && find /tmp/ghdl/rsd -name rustscan -type f -exec install -m 0755 {} /usr/local/bin/rustscan \;) || echo "Note: skipped rustscan"; \
    (fetch_gh_latest "radareorg/radare2" "^radare2_[0-9].*_${ARCH_GO}\\.deb$" /tmp/ghdl/radare2.deb && (dpkg -i /tmp/ghdl/radare2.deb || (apt-get update && apt-get install -f -y --no-install-recommends))) || echo "Note: skipped radare2"; \
    (fetch_gh_latest "io12/pwninit" "^pwninit$" /tmp/ghdl/pwninit && install -m 0755 /tmp/ghdl/pwninit /usr/local/bin/pwninit) || echo "Note: skipped pwninit"; \
    (fetch_gh_latest "skylot/jadx" "jadx-.*\\.zip$" /tmp/ghdl/jadx.zip && mkdir -p /opt/jadx && unzip -q -o /tmp/ghdl/jadx.zip -d /opt/jadx && ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx) || echo "Note: skipped jadx"; \
    (git clone --depth 1 https://github.com/urbanadventurer/WhatWeb.git /opt/WhatWeb && chmod +x /opt/WhatWeb/whatweb && ln -sf /opt/WhatWeb/whatweb /usr/local/bin/whatweb) || echo "Note: skipped whatweb"; \
    (command -v dirb >/dev/null 2>&1 || { git clone --depth 1 https://github.com/v0re/dirb.git /tmp/ghdl/dirb && cd /tmp/ghdl/dirb && chmod +x configure && ./configure --prefix=/usr/local && make && make install && mkdir -p /usr/share/dirb && cp -rn /tmp/ghdl/dirb/wordlists /usr/share/dirb/; }) || echo "Note: skipped dirb"; \
    (git clone --depth 1 https://github.com/miekrr/HashPump.git /tmp/ghdl/hashpump && cd /tmp/ghdl/hashpump && g++ -O2 -Wno-deprecated-declarations *.cpp -lcrypto -o /usr/local/bin/hashpump) || echo "Note: skipped hashpump"; \
    (git clone --depth 1 https://github.com/vladko312/SSTImap.git /opt/SSTImap && uv venv /opt/SSTImap-venv --python python3 && uv pip install --python /opt/SSTImap-venv/bin/python3 -r /opt/SSTImap/requirements.txt && printf '#!/bin/sh\nexec /opt/SSTImap-venv/bin/python3 /opt/SSTImap/sstimap.py "$@"\n' > /usr/local/bin/sstimap && chmod +x /usr/local/bin/sstimap) || echo "Note: skipped sstimap"; \
    (git clone --depth 1 https://github.com/xmendez/wfuzz.git /opt/wfuzz && uv venv /opt/wfuzz-venv --python python3 && uv pip install --python /opt/wfuzz-venv/bin/python3 pycurl six chardet "pyparsing>=2.4,<3.1" "setuptools<71" && printf '#!/bin/sh\nPYTHONPATH=/opt/wfuzz/src exec /opt/wfuzz-venv/bin/python3 -m wfuzz "$@"\n' > /usr/local/bin/wfuzz && chmod +x /usr/local/bin/wfuzz) || echo "Note: skipped wfuzz"; \
    (git clone --depth 1 https://github.com/lanjelot/patator.git /opt/patator && uv venv /opt/patator-venv --python python3 && uv pip install --python /opt/patator-venv/bin/python3 paramiko pycurl impacket pycryptodomex dnspython IPy ajpy pysnmp && printf '#!/bin/sh\nPYTHONPATH=/opt/patator/src exec /opt/patator-venv/bin/python3 /opt/patator/src/patator/patator.py "$@"\n' > /usr/local/bin/patator && chmod +x /usr/local/bin/patator) || echo "Note: skipped patator"; \
    (FALCO_TAG=$(curl -fsSL "https://api.github.com/repos/falcosecurity/falco/releases/latest" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("tag_name","").lstrip("v"))') && [ -n "$FALCO_TAG" ] && curl -fsSL -L -o /tmp/ghdl/falco.tgz "https://download.falco.org/packages/bin/${ARCH2}/falco-${FALCO_TAG}-${ARCH2}.tar.gz" && mkdir -p /tmp/ghdl/falco_d && tar -xzf /tmp/ghdl/falco.tgz -C /tmp/ghdl/falco_d && find /tmp/ghdl/falco_d -type f -name falco -exec install -m 0755 {} /usr/local/bin/falco \; && (find /tmp/ghdl/falco_d -type f -name falcoctl -exec install -m 0755 {} /usr/local/bin/falcoctl \; || true)) || echo "Note: skipped falco"; \
    (git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto && chmod +x /opt/nikto/program/nikto.pl && ln -sf /opt/nikto/program/nikto.pl /usr/local/bin/nikto) || echo "Note: skipped nikto"; \
    (git clone --depth 1 https://github.com/wireghoul/dotdotpwn.git /opt/dotdotpwn && chmod +x /opt/dotdotpwn/dotdotpwn.pl && ln -sf /opt/dotdotpwn/dotdotpwn.pl /usr/local/bin/dotdotpwn) || echo "Note: skipped dotdotpwn"; \
    (git clone --depth 1 https://github.com/OWASP/joomscan.git /opt/joomscan && chmod +x /opt/joomscan/joomscan.pl && ln -sf /opt/joomscan/joomscan.pl /usr/local/bin/joomscan) || echo "Note: skipped joomscan"; \
    (git clone --depth 1 https://github.com/CiscoCXSecurity/enum4linux.git /opt/enum4linux && chmod +x /opt/enum4linux/enum4linux.pl && ln -sf /opt/enum4linux/enum4linux.pl /usr/local/bin/enum4linux) || echo "Note: skipped enum4linux"; \
    (git clone --depth 1 https://github.com/docker/docker-bench-security.git /opt/docker-bench-security && chmod +x /opt/docker-bench-security/docker-bench-security.sh && printf '#!/bin/sh\ncd /opt/docker-bench-security && exec sh /opt/docker-bench-security/docker-bench-security.sh "$@"\n' > /usr/local/bin/docker-bench-security && chmod +x /usr/local/bin/docker-bench-security) || echo "Note: skipped docker-bench-security"; \
    (git clone --depth 1 https://github.com/duo-labs/cloudmapper.git /opt/cloudmapper && uv venv /opt/cloudmapper-venv --python python3 && ([ -f /opt/cloudmapper/requirements.txt ] && uv pip install --python /opt/cloudmapper-venv/bin/python3 -r /opt/cloudmapper/requirements.txt || true) && printf '#!/bin/sh\nexec /opt/cloudmapper-venv/bin/python3 /opt/cloudmapper/cloudmapper.py "$@"\n' > /usr/local/bin/cloudmapper && chmod +x /usr/local/bin/cloudmapper) || echo "Note: skipped cloudmapper"; \
    (git clone --depth 1 https://github.com/lgandx/Responder.git /opt/Responder && uv venv /opt/Responder-venv --python python3 && ([ -f /opt/Responder/requirements.txt ] && uv pip install --python /opt/Responder-venv/bin/python3 -r /opt/Responder/requirements.txt || true) && chmod +x /opt/Responder/Responder.py && printf '#!/bin/sh\nexec /opt/Responder-venv/bin/python3 /opt/Responder/Responder.py "$@"\n' > /usr/local/bin/responder && chmod +x /usr/local/bin/responder) || echo "Note: skipped Responder"; \
    (git clone --depth 1 https://github.com/ticarpi/jwt_tool.git /opt/jwt_tool && chmod +x /opt/jwt_tool/jwt_tool.py && printf '#!/bin/sh\nexec python3 /opt/jwt_tool/jwt_tool.py "$@"\n' > /usr/local/bin/jwt_tool && chmod +x /usr/local/bin/jwt_tool) || echo "Note: skipped jwt_tool"; \
    (command -v checksec >/dev/null 2>&1 || { curl -fsSL -o /usr/local/bin/checksec https://raw.githubusercontent.com/slimm609/checksec.sh/main/checksec && chmod +x /usr/local/bin/checksec; }) || echo "Note: skipped checksec"; \
    [ -x /usr/local/bin/zapcli ] && [ ! -e /usr/local/bin/zap-cli ] && ln -sf /usr/local/bin/zapcli /usr/local/bin/zap-cli || true; \
    for gem_pkg in wpscan evil-winrm one_gadget zsteg; do \
      gem install "$gem_pkg" --no-document || echo "Note: gem skipped $gem_pkg"; \
    done; \
    if [ "${ARTEX_INSTALL_HEAVY_TOOLS}" = "1" ]; then \
      (curl -fsSL -o /tmp/ghdl/msfinstall https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb && chmod +x /tmp/ghdl/msfinstall && DEBIAN_FRONTEND=noninteractive /tmp/ghdl/msfinstall) || echo "Note: skipped metasploit"; \
      (fetch_gh_latest "NationalSecurityAgency/ghidra" "ghidra_.*\\.zip$" /tmp/ghdl/ghidra.zip && mkdir -p /opt/ghidra-wrap && unzip -q -o /tmp/ghdl/ghidra.zip -d /opt/ghidra-wrap && GHIDRA_AH=$(find /opt/ghidra-wrap -maxdepth 3 -name analyzeHeadless -type f | head -n 1) && [ -n "$GHIDRA_AH" ] && chmod +x "$GHIDRA_AH" && printf '#!/bin/sh\nexec "%s" "$@"\n' "$GHIDRA_AH" > /usr/local/bin/analyzeHeadless && chmod +x /usr/local/bin/analyzeHeadless) || echo "Note: skipped ghidra"; \
    fi; \
    chmod -R a+rX /opt /usr/local/bin; \
    rm -rf /tmp/ghdl /root/.cache /root/.gem/cache /var/lib/apt/lists/*

# 2b. Optional Jazzer JVM standalone fuzzer runtime for Java/Spring harness verification (SHA-256 verified)
ENV JAZZER_SHA256=75fb506054d97db7b4f24a202003c7ba85db383ad59fd3a8b3f025975f78bab4
RUN mkdir -p /opt/jazzer \
    && (curl -fsSL -L https://github.com/CodeIntelligenceTesting/jazzer/releases/download/v0.22.1/jazzer-linux.tar.gz -o /tmp/jazzer.tar.gz \
        && echo "${JAZZER_SHA256}  /tmp/jazzer.tar.gz" | sha256sum -c - \
        && tar -xzf /tmp/jazzer.tar.gz -C /opt/jazzer \
        && chmod +x /opt/jazzer/jazzer 2>/dev/null || true \
        && ln -sf /opt/jazzer/jazzer /usr/local/bin/jazzer 2>/dev/null || true \
        && rm -f /tmp/jazzer.tar.gz) || echo "Note: Jazzer download skipped"

# 3. Node & Playwright browser installation (pinned versions + shared read-only path for non-root UIDs)
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
RUN npm install -g @playwright/mcp@0.0.86 @playwright/cli@0.1.25 playwright@1.65.2 \
    && playwright-cli --help \
    && mkdir -p /opt/ms-playwright \
    && python3 -m playwright install --with-deps chromium \
    && chmod -R a+rX /opt/ms-playwright \
    && rm -rf /var/lib/apt/lists/*

# 3b. Cache-preserving delta layer for remaining HostTools medical-exam items (62/92 -> 91/92;
#     SecLists is host-mounted read-only via docker-compose.yml at 0 MB image cost).
#     Placed AFTER Playwright so existing ~18 GB tool layers stay 100% CACHED.
ARG ARTEX_INSTALL_EXTRA_TOOLS=1
ARG ARTEX_INSTALL_HEAVY_EXTRAS=1
COPY --from=go-extra-tools /out/go-extra-bin/ /tmp/go-extra-bin/
RUN set -e; \
    if [ "${ARTEX_INSTALL_EXTRA_TOOLS}" != "1" ]; then \
      rm -rf /tmp/go-extra-bin; \
      exit 0; \
    fi; \
    ARCH="${TARGETARCH:-amd64}"; \
    case "$ARCH" in \
      amd64) ARCH_GO=amd64 ;; \
      arm64) ARCH_GO=arm64 ;; \
      *) ARCH_GO=amd64 ;; \
    esac; \
    fetch_gh_latest_extra() { \
      repo="$1"; pattern="$2"; out="$3"; \
      if [ -n "${ARTEX_GH_TOKEN}" ]; then \
        api_json=$(curl -fsSL --retry 2 -H "Authorization: Bearer ${ARTEX_GH_TOKEN}" "https://api.github.com/repos/${repo}/releases/latest" || true); \
      else \
        api_json=$(curl -fsSL --retry 2 "https://api.github.com/repos/${repo}/releases/latest" || true); \
      fi; \
      url=$(printf '%s' "$api_json" | python3 -c 'import json,re,sys; pat=sys.argv[1]; raw=sys.stdin.read().strip(); data=json.loads(raw) if raw else {}; urls=[a.get("browser_download_url","") for a in data.get("assets",[]) if re.search(pat, a.get("name",""))]; print(urls[0] if urls else "")' "$pattern" || true); \
      [ -n "$url" ] && curl -fsSL --retry 2 -L -o "$out" "$url" || return 1; \
      chk_url=$(printf '%s' "$api_json" | python3 -c 'import json,os,re,sys; fname=os.path.basename(sys.argv[1]); raw=sys.stdin.read().strip(); data=json.loads(raw) if raw else {}; assets=data.get("assets",[]); hits=[a.get("browser_download_url","") for a in assets if a.get("name","") in (fname+".sha256", fname+".sha256sum") or re.search(r"(?i)^(checksums|sha256sums?)(\.txt)?$", a.get("name",""))]; print(hits[0] if hits else "")' "$url" || true); \
      if [ -n "$chk_url" ]; then \
        chk_file="${out}.chk"; \
        if curl -fsSL --retry 2 -L -o "$chk_file" "$chk_url"; then \
          bname=$(basename "$url"); \
          want_sha=$(grep -F "$bname" "$chk_file" | awk '{print $1}' | head -n1 || true); \
          [ -z "$want_sha" ] && want_sha=$(awk 'NF>=1 && $1 ~ /^[0-9a-fA-F]{64}$/ {print $1; exit}' "$chk_file" || true); \
          if [ -n "$want_sha" ]; then \
            echo "${want_sha}  ${out}" | sha256sum -c - || { rm -f "$out" "$chk_file"; return 1; }; \
          fi; \
          rm -f "$chk_file"; \
        fi; \
      fi; \
    }; \
    mkdir -p /tmp/extradl /opt/winpeas /opt/ysoserial.net; \
    for b in notify ligolo-proxy killwxapkg; do \
      if [ -f "/tmp/go-extra-bin/$b" ] && ! command -v "$b" >/dev/null 2>&1; then \
        install -m 0755 "/tmp/go-extra-bin/$b" "/usr/local/bin/$b"; \
      fi; \
    done; \
    rm -rf /tmp/go-extra-bin; \
    if [ -x /usr/local/bin/ligolo-proxy ] && [ ! -e /usr/local/bin/ligolo-ng ]; then \
      ln -sf /usr/local/bin/ligolo-proxy /usr/local/bin/ligolo-ng; \
    fi; \
    if ! command -v notify >/dev/null 2>&1; then \
      (fetch_gh_latest_extra "projectdiscovery/notify" "^notify_.*_linux_${ARCH_GO}\\.zip$" /tmp/extradl/notify.zip \
        && unzip -q -o /tmp/extradl/notify.zip -d /tmp/extradl/notify_d \
        && find /tmp/extradl/notify_d -type f -name notify -exec install -m 0755 {} /usr/local/bin/notify \;) || echo "Note: skipped notify"; \
    fi; \
    if ! command -v kubectl >/dev/null 2>&1; then \
      (KVER=$(curl -fsSL --retry 2 https://dl.k8s.io/release/stable.txt) \
        && curl -fsSL --retry 2 -L -o /tmp/extradl/kubectl "https://dl.k8s.io/release/${KVER}/bin/linux/${ARCH_GO}/kubectl" \
        && KSHA=$(curl -fsSL --retry 2 "https://dl.k8s.io/release/${KVER}/bin/linux/${ARCH_GO}/kubectl.sha256") \
        && echo "${KSHA}  /tmp/extradl/kubectl" | sha256sum -c - \
        && install -m 0755 /tmp/extradl/kubectl /usr/local/bin/kubectl) || echo "Note: skipped kubectl"; \
    fi; \
    export UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin; \
    for tool_pkg in ldapdomaindump adidnsdump; do \
      command -v "$tool_pkg" >/dev/null 2>&1 || uv tool install --python python3 "$tool_pkg" || echo "Note: uv tool install skipped $tool_pkg"; \
    done; \
    pip install --no-cache-dir \
      gmqtt \
      paho-mqtt \
      pika \
      amqpstorm \
      confluent-kafka \
      kombu \
      pymongo \
      pymysql \
      psycopg2-binary \
      redis \
      zeep \
      python-gitlab \
      netmiko \
      napalm \
      splunk-sdk || echo "Note: one or more middleware pip packages skipped"; \
    if [ ! -f /opt/ysoserial.jar ]; then \
      (curl -fsSL --retry 2 -L -o /opt/ysoserial.jar "https://github.com/frohoff/ysoserial/releases/latest/download/ysoserial-all.jar" \
        || fetch_gh_latest_extra "frohoff/ysoserial" "ysoserial-all\\.jar$" /opt/ysoserial.jar) || echo "Note: skipped ysoserial"; \
    fi; \
    if [ -z "$(ls -A /opt/ysoserial.net 2>/dev/null || true)" ]; then \
      (fetch_gh_latest_extra "pwntester/ysoserial.net" "\\.zip$" /tmp/extradl/ysnet.zip \
        && unzip -q -o /tmp/extradl/ysnet.zip -d /opt/ysoserial.net) || echo "Note: skipped ysoserial.net"; \
    fi; \
    if ! command -v pspy64 >/dev/null 2>&1; then \
      curl -fsSL --retry 2 -L -o /usr/local/bin/pspy64 "https://github.com/DominicBreuker/pspy/releases/latest/download/pspy64" \
        && chmod 0755 /usr/local/bin/pspy64 || echo "Note: skipped pspy64"; \
    fi; \
    if ! command -v linpeas >/dev/null 2>&1; then \
      curl -fsSL --retry 2 -L -o /usr/local/bin/linpeas "https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas_linux_${ARCH_GO}" \
        && chmod 0755 /usr/local/bin/linpeas || echo "Note: skipped linpeas"; \
    fi; \
    if [ ! -f /opt/winpeas/winPEASx64.exe ]; then \
      curl -fsSL --retry 2 -L -o /opt/winpeas/winPEASx64.exe "https://github.com/peass-ng/PEASS-ng/releases/latest/download/winPEASx64.exe" \
        && chmod 0755 /opt/winpeas/winPEASx64.exe || echo "Note: skipped winpeas"; \
    fi; \
    if ! command -v wedecode >/dev/null 2>&1; then \
      (npm install -g wedecode@0.10.6 && npm cache clean --force) || echo "Note: skipped wedecode"; \
    fi; \
    if [ "${ARTEX_INSTALL_HEAVY_EXTRAS}" = "1" ]; then \
      if ! command -v searchsploit >/dev/null 2>&1; then \
        (rm -rf /opt/exploitdb \
          && git clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git /opt/exploitdb \
          && if [ -f /opt/exploitdb/.searchsploit_rc ]; then sed -i 's|/usr/share/exploitdb|/opt/exploitdb|g' /opt/exploitdb/.searchsploit_rc; fi \
          && printf '#!/bin/sh\nexec /opt/exploitdb/searchsploit "$@"\n' > /usr/local/bin/searchsploit \
          && chmod 0755 /opt/exploitdb/searchsploit /usr/local/bin/searchsploit) || echo "Note: skipped searchsploit"; \
      fi; \
      if ! command -v libreoffice >/dev/null 2>&1; then \
        (apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
          libreoffice-writer libreoffice-calc libreoffice-impress \
          && rm -rf /var/lib/apt/lists/*) || echo "Note: skipped libreoffice"; \
      fi; \
    fi; \
    chmod -R a+rX /opt/winpeas /opt/ysoserial.net /opt/uv-tools /usr/local/bin; \
    [ -f /opt/ysoserial.jar ] && chmod a+r /opt/ysoserial.jar || true; \
    [ -d /opt/exploitdb ] && chmod -R a+rX /opt/exploitdb || true; \
    rm -rf /tmp/extradl /root/.cache /root/.npm /var/lib/apt/lists/*

# 3c. Multi-browser extension security engines (Firefox ESR + GeckoDriver + Selenium; optional Microsoft Edge / Chrome)
#     Placed as a cache-preserving delta layer AFTER heavy toolchains so existing layers stay cached.
ARG ARTEX_INSTALL_FIREFOX=1
ARG ARTEX_INSTALL_EDGE=0
ARG ARTEX_INSTALL_CHROME=0
RUN set -e; \
    ARCH="${TARGETARCH:-amd64}"; \
    pip3 install --no-cache-dir --break-system-packages selenium==4.28.1 || true; \
    if [ "${ARTEX_INSTALL_FIREFOX}" = "1" ]; then \
      (apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends firefox-esr \
        && rm -rf /var/lib/apt/lists/*) || echo "Note: skipped firefox-esr"; \
      GD_ARCH="linux64"; \
      [ "$ARCH" = "arm64" ] && GD_ARCH="linux-aarch64"; \
      (curl -fsSL -L "https://github.com/mozilla/geckodriver/releases/download/v0.35.0/geckodriver-v0.35.0-${GD_ARCH}.tar.gz" -o /tmp/geckodriver.tar.gz \
        && tar -xzf /tmp/geckodriver.tar.gz -C /usr/local/bin \
        && chmod 0755 /usr/local/bin/geckodriver \
        && rm -f /tmp/geckodriver.tar.gz) || echo "Note: skipped geckodriver"; \
    fi; \
    if [ "${ARTEX_INSTALL_EDGE}" = "1" ] && [ "$ARCH" = "amd64" ]; then \
      (curl -fsSL https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor -o /etc/apt/keyrings/microsoft.gpg \
        && echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/microsoft.gpg] https://packages.microsoft.com/repos/edge stable main" > /etc/apt/sources.list.d/microsoft-edge.list \
        && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends microsoft-edge-stable \
        && rm -rf /var/lib/apt/lists/*) || echo "Note: skipped microsoft-edge-stable"; \
    fi; \
    if [ "${ARTEX_INSTALL_CHROME}" = "1" ] && [ "$ARCH" = "amd64" ]; then \
      (curl -fsSL https://dl.google.com/linux/linux_signing_key.pub | gpg --dearmor -o /etc/apt/keyrings/google-chrome.gpg \
        && echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/google-chrome.gpg] http://dl.google.com/linux/chrome/deb/ stable main" > /etc/apt/sources.list.d/google-chrome.list \
        && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends google-chrome-stable \
        && rm -rf /var/lib/apt/lists/*) || echo "Note: skipped google-chrome-stable"; \
    fi; \
    (npm install -g web-ext@8.3.0 && npm cache clean --force) || true; \
    chmod -R a+rX /opt/ms-playwright /usr/local/bin 2>/dev/null || true

# Dedicated non-root control (UID/GID 1000) & isolated execution runner (UID/GID 1001) + shared IPC group (GID 1002)
# Container image updates go through `./update.sh` or image pulls; `/app` stays root-owned read-only.
RUN groupadd -g 1000 artex \
    && groupadd -g 1001 artex-runner \
    && groupadd -g 1002 artex-ipc \
    && useradd -u 1000 -g 1000 -G 1002 -d /home/artex -s /bin/sh -m artex \
    && useradd -u 1001 -g 1001 -G 1002 -d /app/data/tasks -s /bin/sh -M artex-runner \
    && mkdir -p /home/artex/.cache \
    && chown -R 1000:1002 /home/artex \
    && chmod 2770 /home/artex /home/artex/.cache \
    && printf '[core]\n\thooksPath = /dev/null\n\tfsmonitor = false\n\tsymlinks = false\n[protocol "file"]\n\tallow = never\n[submodule]\n\trecurse = false\n' > /etc/gitconfig \
    && chmod 644 /etc/gitconfig

WORKDIR /app

# Ensure workspace, isolated secret dir, IPC socket dir, and build output directories exist.
# setgid (2770) on shared IPC/workspace dirs guarantees files/sockets inherit artex-ipc (GID 1002).
RUN mkdir -p /app/.artex_build /app/fuzz_workspace /app/data/tasks /app/data/uploads /app/data/drafts /app/data/sessions /app/data/android_pulled /app/data/rules /app/data/nuclei-templates /app/data/payloadsallthethings /app/data/playwright_sessions /app/bin /var/lib/artex-secrets /run/artex \
    && chown 1000:1000 /var/lib/artex-secrets \
    && chown 1000:1002 /app/data \
    && chown 0:1002 /run/artex /app/data/tasks /app/data/uploads /app/data/drafts /app/data/sessions /app/data/android_pulled /app/data/rules /app/data/nuclei-templates /app/data/payloadsallthethings /app/data/playwright_sessions /app/.artex_build /app/fuzz_workspace \
    && chmod 0700 /var/lib/artex-secrets \
    && chmod 0770 /app/data \
    && chmod 2770 /run/artex /app/data/tasks /app/data/uploads /app/data/drafts /app/data/sessions /app/data/android_pulled /app/data/rules /app/data/nuclei-templates /app/data/payloadsallthethings /app/data/playwright_sessions /app/.artex_build /app/fuzz_workspace

# Optional build-time shallow clone (--depth 1) of PayloadsAllTheThings.
# Default 0 keeps container builds fast and lets runtime / Payload Lab Sync click clone directly into patt_corpus volume.
ARG ARTEX_PRELOAD_PATT=0
RUN if [ "$ARTEX_PRELOAD_PATT" = "1" ]; then \
        git clone --depth 1 --quiet https://github.com/swisskyrepo/PayloadsAllTheThings.git /app/data/payloadsallthethings \
        && chown -R 0:1002 /app/data/payloadsallthethings \
        && chmod -R 2770 /app/data/payloadsallthethings; \
    fi

# Built cleanly in Stage 2 with fresh embedded Next.js UI
COPY --from=go-builder /out/artex /app/artex

# Companion binaries (e.g. rscan XSS/DOM-XSS engine)
COPY bin/ /app/bin/

# 守护启动脚本
COPY start.sh /app/start.sh
RUN chmod 0755 /app/artex /app/start.sh && chmod 0755 /app/bin/rscan 2>/dev/null || true

# Skills directory & compiler wrapper permissions
COPY skills/ /app/skills/
RUN chmod 0755 /app/skills/build-engine/scripts/artex-cc \
               /app/skills/build-engine/scripts/artex-cxx \
               /app/skills/build-engine/scripts/compiler_wrapper.py 2>/dev/null || true

ENV PYTHONUNBUFFERED=1 \
    HOME=/home/artex \
    XDG_CACHE_HOME=/home/artex/.cache \
    TMPDIR=/tmp \
    ARTEX_SECRET_DIR=/var/lib/artex-secrets \
    JAZZER_HOME=/opt/jazzer \
    JAZZER_JAR=/opt/jazzer/jazzer_standalone.jar

USER artex

# Isolated secret dir + tasks workspace + SARIF build output persistence
VOLUME ["/var/lib/artex-secrets", "/app/data", "/app/.artex_build"]
EXPOSE 8787
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", "127.0.0.1:8787", "-proxy", "127.0.0.1:8788"]
