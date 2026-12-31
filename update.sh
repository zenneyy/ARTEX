#!/usr/bin/env bash
# ARTEX 1-command updater (preserves DB, secrets, PATT corpus, and local task data):
#   ./update.sh             # Default: git pull + cached Docker build + recreate + prune
#   ./update.sh --pull      # Pull prebuilt GHCR image (ghcr.io/zenneyy/artex) + recreate
#   ./update.sh --android   # Also start/update isolated artex-adb sidecar (--profile android)
#   ./update.sh --no-cache  # Force clean Docker rebuild
#   ./update.sh --local     # Rebuild bare-metal binary with embedded Next.js UI
#   ./update.sh --menu      # Interactive selecto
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
ENABLE_ANDROID=0
IMAGE_TAG=""

for ((idx=1; idx<=$#; idx++)); do
  arg="${!idx}"
  case "$arg" in
    --build)    MODE="build" ;;
    --pull)     MODE="pull" ;;
    --local)    MODE="local" ;;
    --no-cache) MODE="build"; NO_CACHE=1 ;;
    --skip-git) SKIP_PULL_GIT=1 ;;
    --android)  ENABLE_ANDROID=1 ;;
    --tag)
      next=$((idx+1))
      [ "$next" -le "$#" ] || die "--tag requires a value"
      IMAGE_TAG="${!next}"
      idx=$next ;;
    --menu)     MODE="menu" ;;
    -h|--help)
      sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) die "Unknown flag: $arg (use --help)" ;;
  esac
done

run_root(){
  if [ "$(id -u)" = "0" ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    "$@"
  fi
}

upsert_env(){
  local key="$1" val="$2" escaped_val
  if grep -q "^${key}=" .env; then
    escaped_val="${val//\\/\\\\}"
    escaped_val="${escaped_val//&/\\&}"
    escaped_val="${escaped_val//|/\\|}"
    sed -i.bak "s|^${key}=.*|${key}=${escaped_val}|" .env && rm -f .env.bak
  else
    printf '%s=%s\n' "$key" "$val" >> .env
  fi
}

env_val(){
  grep -E "^${1}=" .env 2>/dev/null | head -n1 | cut -d= -f2- || true
}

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
  mkdir -p data/tasks data/uploads data/drafts data/sessions data/android_pulled data/rules data/nuclei-templates data/playwright_sessions .artex_build skills
  chmod -R a+rX skills 2>/dev/null || true
  local dir_uid
  dir_uid="$(stat -c '%u' data/tasks 2>/dev/null || echo '')"
  if [ -n "$dir_uid" ] && [ "$dir_uid" != "1000" ]; then
    run_root chown -R 1000:1002 data .artex_build 2>/dev/null \
      || warn "data/tasks owned by UID ${dir_uid}; run: sudo chown -R 1000:1002 data .artex_build && sudo chmod -R 2770 data/tasks data/uploads data/drafts data/sessions data/android_pulled data/rules data/playwright_sessions .artex_build"
  fi
  run_root chmod 0770 data 2>/dev/null || true
  run_root chmod -R 2770 data/tasks data/uploads data/drafts data/sessions data/android_pulled data/rules data/playwright_sessions .artex_build 2>/dev/null || true
  if [ -d data/nuclei-templates ]; then
    local nt_uid
    nt_uid="$(stat -c '%u' data/nuclei-templates 2>/dev/null || echo '')"
    if [ -n "$nt_uid" ] && [ "$nt_uid" != "1001" ]; then
      run_root chown -R 1001:1002 data/nuclei-templates 2>/dev/null || true
      run_root chmod -R 2770 data/nuclei-templates 2>/dev/null || true
    fi
  fi
}

detect_compose_args(){
  COMPOSE_ARGS=()
  COMPOSE_SERVICES=(artex artex-runner)
  if [ "$ENABLE_ANDROID" = "1" ] \
    || [ "$(env_val ARTEX_ANDROID_BRIDGE)" = "1" ] \
    || docker ps -a --filter "label=com.docker.compose.service=artex-adb" --filter "label=com.docker.compose.project.working_dir=$(pwd)" --format '{{.Names}}' 2>/dev/null | grep -q .; then
    ENABLE_ANDROID=1
    upsert_env ARTEX_ANDROID_BRIDGE "1"
    [ -z "$(env_val ARTEX_ANDROID_DEVICE_MODE)" ] && upsert_env ARTEX_ANDROID_DEVICE_MODE "auto"
    if [ -z "$(env_val ARTEX_ANDROID_ADB_SOCKET)" ] || [ "$(env_val ARTEX_ANDROID_ADB_SOCKET)" = "tcp:127.0.0.1:5037" ]; then
      upsert_env ARTEX_ANDROID_ADB_SOCKET "tcp:host.docker.internal:5037"
    fi
    if [ -z "$(env_val ARTEX_ANDROID_FRIDA_ADDR)" ] || [ "$(env_val ARTEX_ANDROID_FRIDA_ADDR)" = "127.0.0.1:27042" ]; then
      upsert_env ARTEX_ANDROID_FRIDA_ADDR "host.docker.internal:27042"
    fi
    if [ -z "$(env_val ARTEX_ADB_BIND_IP)" ]; then
      local gw_ip
      gw_ip="$(docker network inspect bridge --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}' 2>/dev/null | head -n1 || true)"
      upsert_env ARTEX_ADB_BIND_IP "${gw_ip:-172.17.0.1}"
    fi
    COMPOSE_ARGS=(--profile android)
    COMPOSE_SERVICES=(artex artex-runner artex-adb)
  fi
}

prepare_android_bridge_if_needed(){
  if [ "$ENABLE_ANDROID" = "1" ]; then
    docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} stop artex-adb >/dev/null 2>&1 || true
    if command -v adb >/dev/null 2>&1; then
      adb kill-server 2>/dev/null || true
    fi
    if command -v pgrep >/dev/null 2>&1 && pgrep -x adb >/dev/null 2>&1; then
      run_root pkill -x adb 2>/dev/null || true
    fi
  fi
}

wait_for_health(){
  local bind_ip url i
  bind_ip="$(env_val ARTEX_BIND_IP)"
  [ -z "$bind_ip" ] || [ "$bind_ip" = "0.0.0.0" ] && bind_ip="127.0.0.1"
  url="http://${bind_ip}:8787/api/health"
  for i in $(seq 1 25); do
    if curl -fsS --max-time 2 "$url" >/dev/null 2>&1; then
      ok "ARTEX healthcheck OK -> ${url%/api/health}"
      return 0
    fi
    sleep 2
  done
  warn "Healthcheck did not return within 50s; inspect: docker compose logs --tail=40 artex"
}

build_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "docker / docker compose not found; run ./install.sh first"
  [ -f .env ] || die ".env not found; run ./install.sh first"

  ensure_dirs
  check_seclists
  detect_compose_args
  prepare_android_bridge_if_needed

  if [ "$NO_CACHE" = "1" ]; then
    warn "Running FULL uncached build (--no-cache)..."
    docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} build --no-cache artex
  else
    info "Building artex using Docker layer cache (reuses tool layers)..."
    docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} build artex
  fi

  info "Recreating ${COMPOSE_SERVICES[*]} (pgdata, artex_secrets, patt_corpus preserved)..."
  docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} up -d --pull never --force-recreate "${COMPOSE_SERVICES[@]}"

  info "Pruning dangling old layers..."
  docker image prune -f >/dev/null 2>&1 || true

  wait_for_health
  docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} ps
}

pull_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "docker / docker compose not found; run ./install.sh first"
  [ -f .env ] || die ".env not found; run ./install.sh first"

  ensure_dirs
  check_seclists
  detect_compose_args
  prepare_android_bridge_if_needed

  if [ -z "$(env_val ARTEX_IMAGE)" ]; then
    upsert_env ARTEX_IMAGE "ghcr.io/zenneyy/artex"
  fi
  if [ -n "$IMAGE_TAG" ]; then
    upsert_env ARTEX_TAG "$IMAGE_TAG"
  elif [ -z "$(env_val ARTEX_TAG)" ]; then
    upsert_env ARTEX_TAG "latest"
  fi

  info "Pulling prebuilt image ($(env_val ARTEX_IMAGE):$(env_val ARTEX_TAG))..."
  docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} pull "${COMPOSE_SERVICES[@]}"
  info "Recreating ${COMPOSE_SERVICES[*]} (pgdata, artex_secrets, patt_corpus preserved)..."
  docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} up -d --pull never --force-recreate "${COMPOSE_SERVICES[@]}"
  docker image prune -f >/dev/null 2>&1 || true

  wait_for_health
  docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} ps
}

update_local(){
  command -v go >/dev/null 2>&1 || die "Go (>=1.26) not found: https://go.dev/dl/"
  [ -f config.json ] || warn "config.json not found; use ./install.sh for first-time setup"
  ok "Go: $(go version)"

  local build_ver="${ARTEX_BUILD_VERSION:-}"
  if [ -z "$build_ver" ]; then
    if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
      build_ver="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
    else
      build_ver="dev"
    fi
  fi
  build_ver="${build_ver#v}"

  if command -v npm >/dev/null 2>&1; then
    info "Rebuilding static frontend..."
    ( cd web && npm ci && NEXT_EXPORT=1 npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "Rebuilding single embedded binary (version=${build_ver})..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags "-s -w -X main.version=${build_ver}" -o artex ./cmd/artex
  else
    warn "npm not found; building backend without embedded UI"
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${build_ver}" -o artex ./cmd/artex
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
