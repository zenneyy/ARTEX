#!/usr/bin/env bash
# ARTEX 1-command updater:
#   ./update.sh             # Default: git pull + cached Docker build + recreate + prune dangling layers
#   ./update.sh --pull      # Pull prebuilt GHCR/custom image (ghcr.io/zenneyy/artex) + recreate
#   ./update.sh --no-cache  # Force clean Docker rebuild (only when explicitly needed)
#   ./update.sh --local     # Rebuild bare-metal binary with embedded Next.js UI
#   ./update.sh --menu      # Interactive selector
#
# DB migrations run automatically on startup (idempotent schema.sql).
# Persistent data (pgdata volume, ./data, ./skills, ./.artex_build) is untouched.
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }

MODE="build"
NO_CACHE=0
SKIP_PULL_GIT=0
for arg in "$@"; do
  case "$arg" in
    --build)    MODE="build" ;;
    --pull)     MODE="pull" ;;
    --local)    MODE="local" ;;
    --no-cache) MODE="build"; NO_CACHE=1 ;;
    --skip-git) SKIP_PULL_GIT=1 ;;
    --menu)     MODE="menu" ;;
    -h|--help)
      sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) die "Unknown flag: $arg (use --help)" ;;
  esac
done

sync_repo(){
  [ "$SKIP_PULL_GIT" = "1" ] && return
  [ -d .git ] && command -v git >/dev/null 2>&1 || { warn "Not a git working copy; skipping git pull"; return; }
  info "Pulling latest code (git pull --ff-only)..."
  if ! git pull --ff-only; then
    warn "git pull could not fast-forward (local edits or diverged branch); continuing with current working tree"
  fi
}

check_seclists(){
  local dir="${ARTEX_SECLISTS_DIR:-/usr/share/seclists}"
  if [ ! -d "${dir}/Discovery" ]; then
    warn "Host SecLists not found at ${dir}/Discovery (0 MB Docker mount ready). On Kali run: sudo apt-get install -y seclists"
  fi
}

ensure_dirs(){
  mkdir -p data/tasks data/nuclei-templates data/playwright_sessions .artex_build skills
  chmod -R a+rX skills 2>/dev/null || true
  if [ -d data/nuclei-templates ]; then
    local nt_uid
    nt_uid="$(stat -c '%u' data/nuclei-templates 2>/dev/null || echo '')"
    if [ -n "$nt_uid" ] && [ "$nt_uid" != "1001" ]; then
      if [ "$(id -u)" = "0" ]; then
        chown -R 1001:1002 data/nuclei-templates
        find data/nuclei-templates -type d -exec chmod 2770 {} +
      else
        warn "data/nuclei-templates is owned by UID ${nt_uid} (expected 1001 for artex-runner git pull). Run: sudo chown -R 1001:1002 data/nuclei-templates && sudo find data/nuclei-templates -type d -exec chmod 2770 {} +"
      fi
    fi
  fi
}

build_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "docker / docker compose not found; run ./install.sh first"
  [ -f .env ] || die ".env not found; run ./install.sh first"

  ensure_dirs
  check_seclists

  if [ "$NO_CACHE" = "1" ]; then
    warn "Running FULL uncached build (--no-cache)..."
    docker compose build --no-cache artex
  else
    info "Building artex using Docker layer cache (reuses ~18 GB tool layers)..."
    docker compose build artex
  fi

  info "Recreating artex + artex-runner (DB and volumes stay untouched)..."
  docker compose up -d --pull never --force-recreate artex artex-runner

  info "Pruning dangling old layers to keep disk usage minimal..."
  docker image prune -f >/dev/null 2>&1 || true

  ok "Update complete -> http://127.0.0.1:8787 (hard-refresh browser: Ctrl+Shift+R)"
  docker compose ps
  docker system df
}

pull_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "docker / docker compose not found; run ./install.sh first"
  [ -f .env ] || die ".env not found; run ./install.sh first"

  ensure_dirs
  check_seclists

  if [ -z "${ARTEX_IMAGE:-}" ] && ! grep -q '^ARTEX_IMAGE=' .env; then
    export ARTEX_IMAGE="ghcr.io/zenneyy/artex"
  fi
  info "Pulling prebuilt image (${ARTEX_IMAGE:-from .env}:${ARTEX_TAG:-latest})..."
  docker compose pull artex artex-runner
  info "Recreating artex + artex-runner..."
  docker compose up -d --pull never --force-recreate artex artex-runner
  docker image prune -f >/dev/null 2>&1 || true
  ok "Update complete -> http://127.0.0.1:8787 (hard-refresh browser: Ctrl+Shift+R)"
  docker compose ps
}

update_local(){
  command -v go >/dev/null 2>&1 || die "Go (>=1.26) not found: https://go.dev/dl/"
  [ -f config.json ] || warn "config.json not found; use ./install.sh for first-time setup"
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info "Rebuilding static frontend..."
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "Rebuilding single embedded binary..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
  else
    warn "npm not found; building backend without embedded UI"
    CGO_ENABLED=0 go build -o artex ./cmd/artex
  fi
  ok "Build complete -> ./artex (restart running process to apply)"
}

if [ "$MODE" = "menu" ]; then
  echo "=============================="
  echo "  ARTEX Update"
  echo "  1) Docker cached build (recommended)"
  echo "  2) Docker pull from GHCR (ghcr.io/zenneyy/artex)"
  echo "  3) Local Go binary rebuild"
  echo "=============================="
  case "$(ask 'Select' 1)" in
    1) MODE="build" ;;
    2) MODE="pull" ;;
    3) MODE="local" ;;
    *) die "Invalid choice" ;;
  esac
fi

sync_repo
case "$MODE" in
  build) build_docker ;;
  pull)  pull_docker ;;
  local) update_local ;;
esac
