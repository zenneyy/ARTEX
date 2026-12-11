# syntax=docker/dockerfile:1
#
# ARTEX Production & Cyber Reasoning System (CRS) Container (Multi-Stage Build)
# Stage 1 compiles the Next.js static UI; Stage 2 embeds UI into the Linux Go binary;
# Stage 3 packages the isolated runtime (Python 3.12, Playwright, sanitizers, bubblewrap).

FROM node:22-bookworm-slim AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN NEXT_EXPORT=1 npm run build:static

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

FROM python:3.12-slim-bookworm
ARG TARGETARCH

# 1. System packages: core utilities + recon + C/C++ compilers, debuggers, Java JDK & Maven, bubblewrap sandbox
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates gnupg bubblewrap ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
      build-essential gcc g++ clang llvm make cmake patch pkg-config \
      gdb lldb python3-dev python-is-python3 default-jdk maven \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_20.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# 2. Python dependencies for CRS engine (pinned versions for reproducible supply chain)
RUN pip install --no-cache-dir \
      networkx==3.7 \
      z3-solver==5.4.1.0 \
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
    && (pip install --no-cache-dir angr==10.0.8 || echo "Note: angr wheels unavailable for ${TARGETARCH}; skipping")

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

# 4. Dedicated non-root control (UID/GID 1000) & isolated execution runner (UID/GID 1001) + shared IPC group (GID 1002)
RUN groupadd -g 1000 artex \
    && groupadd -g 1001 artex-runner \
    && groupadd -g 1002 artex-ipc \
    && useradd -u 1000 -g 1000 -G 1002 -d /app -s /bin/sh -M artex \
    && useradd -u 1001 -g 1001 -G 1002 -d /app/data/tasks -s /bin/sh -M artex-runner \
    && printf '[core]\n\thooksPath = /dev/null\n\tfsmonitor = false\n\tsymlinks = false\n[protocol "file"]\n\tallow = never\n[submodule]\n\trecurse = false\n' > /etc/gitconfig \
    && chmod 644 /etc/gitconfig

WORKDIR /app

# Ensure workspace, isolated secret dir, IPC socket dir, and build output directories exist.
# setgid (2770) on shared IPC/workspace dirs guarantees files/sockets inherit artex-ipc (GID 1002).
RUN mkdir -p /app/.artex_build /app/fuzz_workspace /app/data/tasks /app/bin /var/lib/artex-secrets /run/artex \
    && chown 1000:1000 /var/lib/artex-secrets \
    && chown 1000:1002 /app/data \
    && chown 0:1002 /run/artex /app/data/tasks /app/.artex_build /app/fuzz_workspace \
    && chmod 0700 /var/lib/artex-secrets \
    && chmod 0770 /app/data \
    && chmod 2770 /run/artex /app/data/tasks /app/.artex_build /app/fuzz_workspace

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
    HOME=/tmp \
    ARTEX_SECRET_DIR=/var/lib/artex-secrets \
    JAZZER_HOME=/opt/jazzer \
    JAZZER_JAR=/opt/jazzer/jazzer_standalone.jar

USER artex

# Isolated secret dir + tasks workspace + SARIF build output persistence
VOLUME ["/var/lib/artex-secrets", "/app/data", "/app/.artex_build"]
EXPOSE 8787
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", "127.0.0.1:8787", "-proxy", "127.0.0.1:8788"]
