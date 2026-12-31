#!/usr/bin/env bash
# ARTEX 1-command installer & clean scratch launcher:
#   ./install.sh                         # Interactive menu (Docker pull / Docker build / Local Go)
#   ./install.sh --pull                  # Non-interactive GHCR pull + start (keeps existing volumes)
#   ./install.sh --wipe --pull           # Clean scratch reset (wipe volumes/data + pull GHCR + start + print setup token)
#   ./install.sh --wipe --pull --android # Clean scratch reset + Android ADB/USB/AVD bridge (--profile android)
#   ./install.sh --build [--android]     # Local Docker build + start
#   ./install.sh --local                 # Bare-metal Go + PostgreSQL build & run
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }
rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }
hex32(){ head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

MODE=""
USE_PULL=0
WIPE=0
ENABLE_ANDROID=0
IMAGE_TAG=""
IMAGE_REPO="${ARTEX_IMAGE:-ghcr.io/zenneyy/artex}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --pull)    MODE="docker"; USE_PULL=1; shift ;;
    --build)   MODE="docker"; USE_PULL=0; shift ;;
    --docker)  MODE="docker"; shift ;;
    --local)   MODE="local"; shift ;;
    --wipe|--from-scratch) WIPE=1; [ -z "$MODE" ] && MODE="docker"; shift ;;
    --android) ENABLE_ANDROID=1; [ -z "$MODE" ] && MODE="docker"; shift ;;
    --tag)
      [ "$#" -ge 2 ] || die "--tag requires a value (e.g. latest or v0.3.22)"
      IMAGE_TAG="$2"; shift 2 ;;
    --image)
      [ "$#" -ge 2 ] || die "--image requires a repository value"
      IMAGE_REPO="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) die "Unknown flag: $1 (use --help)" ;;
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
  touch .env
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
  local key="$1"
  grep -E "^${key}=" .env 2>/dev/null | head -n1 | cut -d= -f2- || true
}

ensure_docker(){
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok "Detected docker & docker compose"; return
  fi
  warn "docker / docker compose not found"
  if [ "$(uname -s)" = "Linux" ]; then
    local do_inst="y"
    if [ -t 0 ] && [ -z "$MODE" ]; then
      do_inst="$(ask 'Install Docker Engine + Compose plugin automatically? (y/n)' y)"
    fi
    case "$do_inst" in
      [Yy]|[Yy][Ee][Ss])
        [ -r /etc/os-release ] || die "Cannot detect Linux distro; install Docker manually"
        # shellcheck disable=SC1091
        . /etc/os-release
        if [ "${ID:-}" = "ubuntu" ] || [ "${ID:-}" = "debian" ] || [ "${ID:-}" = "kali" ]; then
          local codename="${VERSION_CODENAME:-bookworm}"
          local repo_os="$ID"
          [ "$ID" = "kali" ] && { repo_os="debian"; codename="bookworm"; }
          run_root apt-get update
          run_root apt-get install -y ca-certificates curl gnupg
          run_root install -m 0755 -d /etc/apt/keyrings
          curl -fsSL "https://download.docker.com/linux/${repo_os}/gpg" | run_root gpg --dearmor -o /etc/apt/keyrings/docker.gpg
          run_root chmod a+r /etc/apt/keyrings/docker.gpg
          echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/${repo_os} ${codename} stable" | run_root tee /etc/apt/sources.list.d/docker.list >/dev/null
          run_root apt-get update
          run_root apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
          run_root usermod -aG docker "$USER" || true
          ok "Docker installed"
        else
          die "Install Docker manually for ${ID:-Linux}: https://docs.docker.com/engine/install/"
        fi
        ;;
      *)
        die "Docker is required for container mode"
        ;;
    esac
  else
    die "Install Docker Desktop first: https://www.docker.com/products/docker-desktop/"
  fi
}

ensure_seclists(){
  local sl_dir="${ARTEX_SECLISTS_DIR:-/usr/share/seclists}"
  if [ -d "${sl_dir}/Discovery" ]; then
    ok "Detected SecLists at ${sl_dir}"
    return
  fi
  if command -v apt-get >/dev/null 2>&1; then
    info "Installing seclists for read-only /usr/share/seclists mount..."
    run_root apt-get update && run_root apt-get install -y seclists || warn "Could not install seclists via apt-get; continuing"
  else
    warn "SecLists not found at ${sl_dir}/Discovery (optional host mount)"
  fi
}

ensure_shared_dirs(){
  mkdir -p data/tasks data/uploads data/drafts data/sessions data/android_pulled data/rules data/nuclei-templates data/playwright_sessions .artex_build skills
  run_root chown -R 1000:1002 data .artex_build || warn "Unable to chown data/.artex_build to 1000:1002"
  # artex-runner (UID 1001, GID 1002) executes git clone/pull inside data/nuclei-templates; owning
  # it by 1001:1002 keeps older builds happy too while GID 1002 + 2770 lets artex (1000) read/clean.
  run_root chown -R 1001:1002 data/nuclei-templates || true
  run_root chmod 0770 data || true
  run_root chmod -R 2770 data/tasks data/uploads data/drafts data/sessions data/android_pulled data/rules data/nuclei-templates data/playwright_sessions .artex_build || true
  chmod -R a+rX skills 2>/dev/null || true
}

prepare_env(){
  if [ ! -f .env ]; then
    [ -f .env.example ] && cp .env.example .env || touch .env
    chmod 600 .env
  fi

  local cur_pw cur_tok
  cur_pw="$(env_val POSTGRES_PASSWORD)"
  cur_tok="$(env_val ARTEX_RUNNER_TOKEN)"
  if [ -z "$cur_pw" ] || [ "$cur_pw" = "change-me-please" ]; then
    upsert_env POSTGRES_PASSWORD "$(rand)"
  fi
  if [ -z "$cur_tok" ] || [ "$cur_tok" = "change-me-runner-token" ]; then
    upsert_env ARTEX_RUNNER_TOKEN "$(hex32)"
  fi

  if [ "$USE_PULL" = "1" ]; then
    upsert_env ARTEX_IMAGE "$IMAGE_REPO"
    upsert_env ARTEX_TAG "${IMAGE_TAG:-latest}"
  elif [ -n "$IMAGE_TAG" ]; then
    upsert_env ARTEX_TAG "$IMAGE_TAG"
  fi

  if [ "$ENABLE_ANDROID" = "1" ]; then
    upsert_env ARTEX_ANDROID_BRIDGE "1"
    upsert_env ARTEX_ANDROID_DEVICE_MODE "auto"
    upsert_env ARTEX_ANDROID_ADB_SOCKET "tcp:host.docker.internal:5037"
    upsert_env ARTEX_ANDROID_FRIDA_ADDR "host.docker.internal:27042"
    if [ -z "$(env_val ARTEX_ADB_BIND_IP)" ]; then
      local gw_ip
      gw_ip="$(docker network inspect bridge --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}' 2>/dev/null | head -n1 || true)"
      upsert_env ARTEX_ADB_BIND_IP "${gw_ip:-172.17.0.1}"
    fi
    [ -z "$(env_val ARTEX_PROXY_BIND_IP)" ] && upsert_env ARTEX_PROXY_BIND_IP "127.0.0.1"
  fi
  chmod 600 .env
}

wipe_stack(){
  warn "Wiping existing containers, volumes (DB, secrets, IPC, PATT corpus), and local data/.artex_build..."
  docker compose --profile android down -v --remove-orphans 2>/dev/null || docker compose down -v --remove-orphans 2>/dev/null || true
  for vol in artex_pgdata artex_artex_secrets artex_runner_ipc artex_patt_corpus pgdata artex_secrets runner_ipc patt_corpus; do
    docker volume rm "$vol" 2>/dev/null || true
  done
  run_root rm -rf data .artex_build 2>/dev/null || rm -rf data .artex_build
}

wait_for_health_and_token(){
  local bind_ip port url i
  bind_ip="$(env_val ARTEX_BIND_IP)"
  [ -z "$bind_ip" ] || [ "$bind_ip" = "0.0.0.0" ] && bind_ip="127.0.0.1"
  url="http://${bind_ip}:8787/api/health"
  info "Waiting for ARTEX control plane (${url})..."
  for i in $(seq 1 30); do
    if curl -fsS --max-time 2 "$url" >/dev/null 2>&1; then
      ok "ARTEX healthcheck OK"
      break
    fi
    sleep 2
  done
  docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} ps
  info "One-time admin setup token (empty if admin already initialized):"
  docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} exec -T artex cat /var/lib/artex-secrets/setup.token 2>/dev/null \
    || echo "  (Admin already initialized or still finishing startup; run: docker compose exec artex cat /var/lib/artex-secrets/setup.token)"
  echo ""
  ok "Web UI -> ${url%/api/health}"
  info "Click 'Sync / Connect' in /system/payload-lab for PayloadsAllTheThings, and /system/settings for Android AVD / Rooted Physical Device."
}

install_docker(){
  ensure_docker
  if [ "$WIPE" = "1" ]; then
    wipe_stack
  fi
  ensure_seclists
  prepare_env
  ensure_shared_dirs

  COMPOSE_ARGS=()
  if [ "$ENABLE_ANDROID" = "1" ]; then
    COMPOSE_ARGS=(--profile android)
    docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} stop artex-adb >/dev/null 2>&1 || true
    if command -v adb >/dev/null 2>&1; then
      info "Stopping any host adb daemon so isolated artex-adb sidecar owns :5037..."
      adb kill-server 2>/dev/null || true
    fi
    if command -v pgrep >/dev/null 2>&1 && pgrep -x adb >/dev/null 2>&1; then
      run_root pkill -x adb 2>/dev/null || true
    fi
  fi

  if [ "$USE_PULL" = "1" ]; then
    info "Pulling prebuilt images from GHCR ($(env_val ARTEX_IMAGE):$(env_val ARTEX_TAG))..."
    docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} pull
    docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} up -d --pull never --force-recreate
  else
    info "Building ARTEX Docker image locally and starting stack..."
    docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} build artex
    docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} up -d --force-recreate
  fi

  wait_for_health_and_token
}

install_local(){
  echo "Database mode:"
  echo "  1) Connect existing PostgreSQL"
  echo "  2) Start local PostgreSQL container via Docker"
  case "$(ask 'Choice' 1)" in
    2)
      ensure_docker
      local pw; pw="$(ask 'Postgres password (Enter = random)' "$(rand)")"
      docker run -d --name artex-pg -p 127.0.0.1:5432:5432 \
        -e POSTGRES_USER=artex -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=artex \
        -v artex-pg:/var/lib/postgresql/data postgres:16-alpine
      DB_HOST=127.0.0.1; DB_PORT=5432; DB_USER=artex; DB_PASS="$pw"; DB_NAME=artex; DB_SSL=disable ;;
    *)
      DB_HOST="$(ask 'DB host' 127.0.0.1)"
      DB_PORT="$(ask 'DB port' 5432)"
      DB_USER="$(ask 'DB user' artex)"
      DB_PASS="$(ask 'DB password' '')"
      DB_NAME="$(ask 'DB name' artex)"
      DB_SSL="$(ask 'sslmode (disable/require)' disable)" ;;
  esac

  if command -v python3 >/dev/null 2>&1; then
    python3 - "$DB_HOST" "$DB_PORT" "$DB_USER" "$DB_PASS" "$DB_NAME" "$DB_SSL" <<'PY' > config.json
import json, sys
cfg = {
    "database": {
        "host": sys.argv[1],
        "port": int(sys.argv[2]),
        "user": sys.argv[3],
        "password": sys.argv[4],
        "dbname": sys.argv[5],
        "sslmode": sys.argv[6],
    }
}
json.dump(cfg, sys.stdout, indent=2, ensure_ascii=False)
sys.stdout.write("\n")
PY
  else
    local esc_pass="${DB_PASS//\\/\\\\}"
    esc_pass="${esc_pass//\"/\\\"}"
    cat > config.json <<JSON
{
  "database": {
    "host": "${DB_HOST}",
    "port": ${DB_PORT},
    "user": "${DB_USER}",
    "password": "${esc_pass}",
    "dbname": "${DB_NAME}",
    "sslmode": "${DB_SSL}"
  }
}
JSON
  fi
  chmod 600 config.json
  ok "Wrote config.json (0600)"

  command -v go >/dev/null 2>&1 || die "Go (>=1.26) required: https://go.dev/dl/"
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
    info "Building static frontend..."
    ( cd web && npm ci && NEXT_EXPORT=1 npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "Compiling single binary with embedded UI (version=${build_ver})..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags "-s -w -X main.version=${build_ver}" -o artex ./cmd/artex
  else
    warn "npm missing; building backend without embedded UI"
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${build_ver}" -o artex ./cmd/artex
  fi
  ok "Build complete -> ./artex"
  ./artex
}

if [ -z "$MODE" ]; then
  echo "=============================="
  echo "  ARTEX Installer"
  echo "  1) Docker pull from GHCR (recommended)"
  echo "  2) Docker pull + wipe clean from scratch"
  echo "  3) Docker build locally"
  echo "  4) Bare-metal Go build & run"
  echo "=============================="
  case "$(ask 'Select' 1)" in
    1) MODE="docker"; USE_PULL=1 ;;
    2) MODE="docker"; USE_PULL=1; WIPE=1 ;;
    3) MODE="docker"; USE_PULL=0 ;;
    4) MODE="local" ;;
    *) die "Invalid selection" ;;
  esac
  if [ "$MODE" = "docker" ] && [ -t 0 ]; then
    case "$(ask 'Enable Kali Android AVD/USB ADB sidecar (--profile android)? (y/n)' y)" in
      [Yy]|[Yy][Ee][Ss]) ENABLE_ANDROID=1 ;;
    esac
  fi
fi

case "$MODE" in
  docker) install_docker ;;
  local)  install_local ;;
esac
