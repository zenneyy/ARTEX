#!/usr/bin/env bash
# egress-guard 任务范围联动：把 Pojun 的任务范围（PostgreSQL task_scope 表）同步成
# egress-guard 的白名单清单，并对运行中的 guard 做 SIGUSR1 热重载。
#
# 数据来源（Pojun 唯一存储 = PostgreSQL，本脚本通过 compose 进 postgres 容器读库）：
#   task_scope（kind ∈ root_domain/subdomain → scope-domains.txt；
#               kind ∈ ip/cidr            → scope-cidrs.txt）
#   + kind=company 的任务范围 → 该公司名下资产（assets.root_domain/domain/ip）折算进两份清单
#   只取未删除/未归档任务：tasks.deleted_at IS NULL AND archived_at IS NULL
#   且状态 ∈ created/running/paused/timeout（timeout 保留是因为任务可被复活续跑；
#   done/failed 的旧范围不进入白名单，缩小放行面）。
# 重载：向 egress-guard 容器 PID 1（tini，转发给 entrypoint）发 SIGUSR1，
#   entrypoint.sh 收到后重建 dnsmasq 配置 + 重灌 ipset 并重启 dnsmasq（见其头部注释）；
#   失败时回退 `docker compose restart egress-guard`。
#
# 用法（在仓库根目录、Linux 宿主上）：
#   ./scripts/egress_guard_sync.sh                 # 同步并热重载（有变化才重载）
#   ./scripts/egress_guard_sync.sh --no-reload     # 只写清单不重载（调试）
#   ./scripts/egress_guard_sync.sh --help
# 自动联动：配合 crontab/systemd timer 周期执行（如每 5 分钟），新任务范围在下一个
# 周期自动生效——见 docs/egress-guard-部署与运维.md「白名单更新流程」。
# 仅 Linux/Docker：Windows/macOS Docker Desktop 不支持 egress-guard（host 网络模式）。
#
# 环境变量（可选）：
#   POJUN_DB_NAME  数据库名（默认取 .env 的 POSTGRES_DB，再默认 pojun）
#   COMPOSE_FILE   追加 compose 文件（默认 docker-compose.yml + docker-compose.egress-guard.yml）
set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

LISTS_DIR="$ROOT/egress-guard/lists"
DOMAINS_FILE="$LISTS_DIR/scope-domains.txt"
CIDRS_FILE="$LISTS_DIR/scope-cidrs.txt"
NO_RELOAD=0
COMPOSE_FILES=(-f docker-compose.yml -f docker-compose.egress-guard.yml)

info() { printf '\033[36m[信息]\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m[完成]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[注意]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[失败]\033[0m %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

while [ $# -gt 0 ]; do
  case "$1" in
    --no-reload) NO_RELOAD=1; shift ;;
    --lists-dir) LISTS_DIR="${2:-}"; DOMAINS_FILE="$LISTS_DIR/scope-domains.txt"; CIDRS_FILE="$LISTS_DIR/scope-cidrs.txt"; shift 2 ;;
    -h|--help) usage ;;
    *) die "未知参数：$1（用 --help 查看用法）" ;;
  esac
done

command -v docker >/dev/null 2>&1 || die "docker 不在 PATH"

# 数据库名：环境变量 > .env 的 POSTGRES_DB > artex
DB_USER="${ARTEX_DB_USER:-${POSTGRES_USER:-artex}}"
DB_NAME="${ARTEX_DB_NAME:-${POJUN_DB_NAME:-}}"
if [ -z "$DB_NAME" ] && [ -f .env ]; then
  DB_NAME="$(sed -n 's/^POSTGRES_DB=//p' .env | head -1 | tr -d '"' | tr -d "'")"
  ENV_USER="$(sed -n 's/^POSTGRES_USER=//p' .env | head -1 | tr -d '"' | tr -d "'")"
  [ -n "$ENV_USER" ] && DB_USER="$ENV_USER"
fi
DB_NAME="${DB_NAME:-artex}"

COMPOSE=(docker compose "${COMPOSE_FILES[@]}")
[ -n "${COMPOSE_FILE:-}" ] && COMPOSE=(docker compose "${COMPOSE_FILES[@]}" -f "$COMPOSE_FILE")

PSQL=("${COMPOSE[@]}" exec -T postgres psql -U "$DB_USER" -d "$DB_NAME" -tA -F $'\t' -X)
# -X 不读 .psqlrc；-t 无表头；-A 无对齐；-F 制表符分隔。

# ---------- 1. 读任务范围（域名类） ----------
SQL_DOMAINS="
SELECT DISTINCT lower(btrim(ts.domain))
FROM task_scope ts
JOIN tasks t ON t.id = ts.task_id
WHERE t.deleted_at IS NULL
  AND t.archived_at IS NULL
  AND t.status IN ('created','running','paused','timeout')
  AND ts.kind IN ('root_domain','subdomain')
  AND ts.domain IS NOT NULL AND btrim(ts.domain) <> ''
UNION
SELECT DISTINCT lower(btrim(COALESCE(a.root_domain, a.domain)))
FROM task_scope ts
JOIN tasks t ON t.id = ts.task_id AND t.deleted_at IS NULL AND t.archived_at IS NULL
  AND t.status IN ('created','running','paused','timeout')
JOIN assets a ON ts.kind = 'company' AND ts.company_id = a.company_id
WHERE COALESCE(a.root_domain, a.domain) IS NOT NULL AND btrim(COALESCE(a.root_domain, a.domain)) <> ''
ORDER BY 1;"

# ---------- 2. 读任务范围（IP/CIDR 类，含 IPv4 + IPv6） ----------
SQL_CIDRS="
SELECT DISTINCT host(ts.net) || '/' || masklen(ts.net)
FROM task_scope ts
JOIN tasks t ON t.id = ts.task_id
WHERE t.deleted_at IS NULL
  AND t.archived_at IS NULL
  AND t.status IN ('created','running','paused','timeout')
  AND ts.kind IN ('ip','cidr')
UNION
SELECT DISTINCT CASE
  WHEN position('/' in btrim(a.ip)) > 0 THEN btrim(a.ip)
  WHEN btrim(a.ip) ~ ':' THEN btrim(a.ip) || '/128'
  ELSE btrim(a.ip) || '/32'
END
FROM task_scope ts
JOIN tasks t ON t.id = ts.task_id AND t.deleted_at IS NULL AND t.archived_at IS NULL
  AND t.status IN ('created','running','paused','timeout')
JOIN assets a ON ts.kind = 'company' AND ts.company_id = a.company_id
WHERE a.ip IS NOT NULL AND btrim(a.ip) <> ''
ORDER BY 1;"

mkdir -p "$LISTS_DIR"

DOMAINS_TMP="$(mktemp)"
CIDRS_TMP="$(mktemp)"
PSQL_ERR_TMP="$(mktemp)"
trap 'rm -f "$DOMAINS_TMP" "$CIDRS_TMP" "$PSQL_ERR_TMP"' EXIT

run_query() {
  local sql="$1"
  "${PSQL[@]}" -c "$sql" 2>"$PSQL_ERR_TMP" || {
    warn "psql 查询失败（$DB_NAME）："; sed 's/^/    /' "$PSQL_ERR_TMP" >&2 || true
    die "读取任务范围失败：确认 compose 服务 postgres 已启动、数据库名正确（POJUN_DB_NAME=$DB_NAME）"
  }
}

# 生成清单（带表头注释；read_list 会剥掉注释行）
{
  echo "# 评估范围：目标域名后缀（由 scripts/egress_guard_sync.sh 自动生成，勿手工编辑）"
  echo "# 来源：PostgreSQL task_scope（kind=root_domain/subdomain）+ company 范围关联资产"
  echo "# 生成时间：$(date '+%F %T %Z')"
  run_query "$SQL_DOMAINS" | grep -E '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$' || true
} > "$DOMAINS_TMP"

{
  echo "# 评估范围：目标 IP/CIDR（由 scripts/egress_guard_sync.sh 自动生成，勿手工编辑）"
  echo "# 来源：PostgreSQL task_scope（kind=ip/cidr）+ company 范围关联资产 IP（IPv4 + IPv6）"
  echo "# 生成时间：$(date '+%F %T %Z')"
  run_query "$SQL_CIDRS" | grep -E '^([0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}|[0-9a-fA-F:]+:+[0-9a-fA-F:]*/[0-9]{1,3})$' || true
} > "$CIDRS_TMP"

changed=0
for pair in "$DOMAINS_TMP:$DOMAINS_FILE" "$CIDRS_TMP:$CIDRS_FILE"; do
  tmp="${pair%%:*}"; dst="${pair#*:}"
  if [ ! -f "$dst" ] || ! cmp -s "$tmp" "$dst"; then
    mv -f "$tmp" "$dst"
    ok "已更新 $(basename "$dst")（$(grep -cv '^#' "$dst" || true) 条）"
    changed=1
  else
    info "无变化：$(basename "$dst")"
  fi
done

if [ "$changed" -eq 0 ]; then
  ok "任务范围与白名单清单一致，无需重载"
  exit 0
fi

if [ "$NO_RELOAD" -eq 1 ]; then
  warn "--no-reload：清单已写，未触发 guard 重载"
  exit 0
fi

# ---------- 3. SIGUSR1 热重载（失败回退整容器重启） ----------
if "${COMPOSE[@]}" exec -T egress-guard kill -USR1 1 >/dev/null 2>&1; then
  ok "已向 egress-guard 发送 SIGUSR1（热重载白名单）"
else
  warn "热重载信号发送失败，回退整容器重启"
  "${COMPOSE[@]}" restart egress-guard >/dev/null
  ok "已重启 egress-guard（重载白名单）"
fi
