#!/usr/bin/env bash
# sync-rea-skills.sh —— 从 morluto/rea 上游按 pin 版本同步「技能层集成」的原文镜像。
#
# 设计（见 docs/rea技能集成.md）：
#   - 只同步上游 .agents/skills/reverse-engineer-anything/references/ 下被选中的文件，
#     复制到本地 skills/rea-*/references/upstream/ 作为「上游原文镜像」，附出处头注。
#   - 手写的 SKILL.md 与 references/*.zh.md（中文翻译）永不触碰。
#   - 幂等：pin 与上游内容都不变时，重复运行不产生任何文件改动、不重写版本文件。
#   - 版本记录：skills/rea-version.json 只在内容实际变化时重写（fetched_at 取变化时刻）。
#   - 可重试：拉取/检出失败按 REA_RETRIES 次退避重试；部分文件失败不影响其余文件。
#
# 用法：
#   scripts/sync-rea-skills.sh                 # 按当前 pin（版本文件或内置默认）同步
#   scripts/sync-rea-skills.sh --pin <commit>  # 更新到指定 commit/tag
#   scripts/sync-rea-skills.sh --check         # 只检查是否有更新，有则退出码 2
#
# 环境变量：
#   REA_REPO      上游仓库（默认 https://github.com/morluto/rea.git）
#   REA_PIN       上游 pin（commit/tag；默认读 skills/rea-version.json，再退回内置默认）
#   REA_CACHE_DIR 缓存目录（默认 $POJUN_CACHE_DIR/rea-upstream 或 ~/.cache/pojun/rea-upstream）
#   REA_RETRIES   拉取重试次数（默认 3）
#   REA_GIT_PROXY git 代理（如 http://127.0.0.1:7897）：默认配置与直连都失败时启用
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SKILLS_DIR="$REPO_ROOT/skills"
VERSION_FILE="$SKILLS_DIR/rea-version.json"

REA_REPO_DEFAULT="https://github.com/morluto/rea.git"
REA_PIN_DEFAULT="eac728f39d5daa45654ba29363b13fe45a383973"
REA_SKILL_PATH=".agents/skills/reverse-engineer-anything"

REA_REPO="${REA_REPO:-$REA_REPO_DEFAULT}"
REA_RETRIES="${REA_RETRIES:-3}"
ARTEX_CACHE_DIR="${ARTEX_CACHE_DIR:-${POJUN_CACHE_DIR:-${HOME:-/tmp}/.cache/artex}}"
REA_CACHE_DIR="${REA_CACHE_DIR:-$ARTEX_CACHE_DIR/rea-upstream}"

# 网络卡死时快速失败（10 秒内速度 <1KB/s 即中断），让代理阶梯尽快换下一档。
export GIT_HTTP_LOW_SPEED_LIMIT="${GIT_HTTP_LOW_SPEED_LIMIT:-1000}"
export GIT_HTTP_LOW_SPEED_TIME="${GIT_HTTP_LOW_SPEED_TIME:-10}"

# 计算 git blob sha1（纯 bash，不依赖 git 发现仓库——
# Windows 下 git worktree 的 .git 文件里是 C:/ 风格 gitdir，MSYS git 在 bash 里读不了）。
git_blob_sha1() {
  local file="$1" size
  size="$(wc -c < "$file" | tr -d ' ')"
  if command -v sha1sum >/dev/null 2>&1; then
    { printf 'blob %s\0' "$size"; cat "$file"; } | sha1sum | cut -d' ' -f1
  else
    { printf 'blob %s\0' "$size"; cat "$file"; } | shasum -a 1 | cut -d' ' -f1
  fi
}

# 选中的映射：上游 references 文件 → 本地镜像路径（相对仓库根，用 / 分隔）。
# 只搬与三条技能线强相关的文件；environments/desktop-build/connection-and-recovery
# 是 rea MCP/AgentEnv 独有形态，不搬（理由见 docs/rea技能集成.md）。
read -r -d '' MAPPINGS <<'EOF' || true
native-and-artifacts.md|skills/rea-binary-reversing/references/upstream/native-and-artifacts.md
runtime-observation.md|skills/rea-app-behavior-analysis/references/upstream/runtime-observation.md
android-applications.md|skills/rea-app-behavior-analysis/references/upstream/android-applications.md
javascript-applications.md|skills/rea-app-behavior-analysis/references/upstream/javascript-applications.md
evidence-workflows.md|skills/rea-vuln-verification/references/upstream/evidence-workflows.md
EOF

CHECK_ONLY=0
PIN_OVERRIDE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --pin)  PIN_OVERRIDE="$2"; shift 2 ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help)
      sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "未知参数: $1（用法见脚本头部注释）" >&2; exit 1 ;;
  esac
done

# ---------- 决定 pin ----------
resolve_pin() {
  if [ -n "$PIN_OVERRIDE" ]; then
    echo "$PIN_OVERRIDE"; return 0
  fi
  if [ -n "${REA_PIN:-}" ]; then
    echo "$REA_PIN"; return 0
  fi
  if [ -f "$VERSION_FILE" ]; then
    # 版本文件是单行 JSON，pin 字段取引号内第一段十六进制值即可（不回退 python/jq）。
    local pin
    pin="$(sed -n 's/.*"pin": *"\([0-9a-fA-F]\{7,\}\)".*/\1/p' "$VERSION_FILE" | head -1)"
    if [ -n "$pin" ]; then echo "$pin"; return 0; fi
  fi
  echo "$REA_PIN_DEFAULT"
}

REA_PIN="$(resolve_pin)"
CACHE_REPO="$REA_CACHE_DIR/checkouts/$REA_PIN"

echo "[sync-rea-skills] 仓库: $REA_REPO"
echo "[sync-rea-skills] pin:   $REA_PIN"
echo "[sync-rea-skills] 缓存:  $CACHE_REPO"

# ---------- 拉取上游（带重试与退避，代理阶梯：默认配置 → 直连 → REA_GIT_PROXY） ----------
# 阶梯存在的原因：不同宿主环境差别很大——Linux 服务器常走默认配置；本机代理抖动时
# 需直连（git -c http.proxy=）；Windows 下 git bash 的 HOME 不读用户全局代理时需显式代理。
git_proxy_ladder() {
  local action="$1"
  if [ "$action" = clone ]; then
    rm -rf "$CACHE_REPO"
    mkdir -p "$CACHE_REPO"
    git clone -q --filter=blob:none --no-checkout "$REA_REPO" "$CACHE_REPO" 2>/dev/null && return 0
    rm -rf "$CACHE_REPO"
    mkdir -p "$CACHE_REPO"
    http_proxy= https_proxy= git clone -q --filter=blob:none --no-checkout "$REA_REPO" "$CACHE_REPO" 2>/dev/null && return 0
    if [ -n "${REA_GIT_PROXY:-}" ]; then
      rm -rf "$CACHE_REPO"
      mkdir -p "$CACHE_REPO"
      http_proxy="$REA_GIT_PROXY" https_proxy="$REA_GIT_PROXY" \
        git clone -q --filter=blob:none --no-checkout "$REA_REPO" "$CACHE_REPO" 2>/dev/null && return 0
    fi
  else
    git -C "$CACHE_REPO" fetch -q --depth 1 origin "$REA_PIN" 2>/dev/null && return 0
    http_proxy= https_proxy= git -C "$CACHE_REPO" fetch -q --depth 1 origin "$REA_PIN" 2>/dev/null && return 0
    if [ -n "${REA_GIT_PROXY:-}" ]; then
      http_proxy="$REA_GIT_PROXY" https_proxy="$REA_GIT_PROXY" \
        git -C "$CACHE_REPO" fetch -q --depth 1 origin "$REA_PIN" 2>/dev/null && return 0
    fi
  fi
  return 1
}

# 检出指定路径（blobless 仓库按需取 blob，同样走代理阶梯）。
git_checkout_ladder() {
  local ref="$1"
  git -C "$CACHE_REPO" checkout -q "$ref" -- "$REA_SKILL_PATH" 2>/dev/null && return 0
  http_proxy= https_proxy= git -C "$CACHE_REPO" checkout -q "$ref" -- "$REA_SKILL_PATH" 2>/dev/null && return 0
  if [ -n "${REA_GIT_PROXY:-}" ]; then
    http_proxy="$REA_GIT_PROXY" https_proxy="$REA_GIT_PROXY" \
      git -C "$CACHE_REPO" checkout -q "$ref" -- "$REA_SKILL_PATH" 2>/dev/null && return 0
  fi
  return 1
}

fetch_upstream() {
  local attempts=0 delay
  while :; do
    if [ -d "$CACHE_REPO/.git" ] && git -C "$CACHE_REPO" cat-file -e "$REA_PIN^{commit}" 2>/dev/null; then
      if git_checkout_ladder "$REA_PIN"; then
        return 0
      fi
      echo "[sync-rea-skills] 检出失败，重新拉取…" >&2
    fi
    if git_proxy_ladder clone && git_proxy_ladder fetch && git_checkout_ladder FETCH_HEAD; then
      return 0
    fi
    attempts=$((attempts + 1))
    if [ "$attempts" -ge "$REA_RETRIES" ]; then
      echo "[sync-rea-skills] 拉取失败，已重试 $attempts 次：$REA_REPO @ $REA_PIN" >&2
      echo "[sync-rea-skills] 提示：网络受限时设置 REA_GIT_PROXY（如 http://127.0.0.1:7897）后重试" >&2
      return 1
    fi
    delay=$((attempts * attempts * 5))
    echo "[sync-rea-skills] 第 $attempts 次失败，${delay}s 后重试…" >&2
    sleep "$delay"
  done
}

fetch_upstream || {
  echo "[sync-rea-skills] 上游拉取失败，退出（可重跑，缓存会复用已成功部分）" >&2
  exit 1
}

# ---------- 转换 + diff + 更新 ----------
changed=0
updated_files=""
files_json=""

upstream_file() { echo "$CACHE_REPO/$REA_SKILL_PATH/references/$1"; }

while IFS= read -r entry; do
  [ -n "$entry" ] || continue
  name="${entry%%|*}"
  local_path="${entry#*|}"
  src="$(upstream_file "$name")"
  if [ ! -f "$src" ]; then
    echo "[sync-rea-skills] 上游缺少 $REA_SKILL_PATH/references/$name，跳过" >&2
    continue
  fi
  blob_sha="$(git_blob_sha1 "$src")"
  dst="$REPO_ROOT/$local_path"
  tmp="$dst.tmp-sync"

  mkdir -p "$(dirname "$dst")"
  {
    cat <<EOF
<!--
  由 scripts/sync-rea-skills.sh 生成的上游原文镜像（勿手改，下次同步会覆盖）。
  来源: https://github.com/morluto/rea (MIT License)
  上游技能: ${REA_SKILL_PATH}/references/${name}
  上游提交: ${REA_PIN}
  上游 blob sha1: ${blob_sha}
-->

EOF
    cat "$src"
  } > "$tmp"

  if [ -f "$dst" ] && cmp -s "$tmp" "$dst"; then
    rm -f "$tmp"
    echo "[sync-rea-skills] 未变化  $local_path"
  else
    if [ "$CHECK_ONLY" -eq 1 ]; then
      rm -f "$tmp"
      echo "[sync-rea-skills] 待更新  $local_path"
    else
      mv -f "$tmp" "$dst"
      echo "[sync-rea-skills] 已更新  $local_path（blob $blob_sha）"
    fi
    changed=$((changed + 1))
    updated_files="$updated_files $local_path"
  fi
  files_json="${files_json}    { \"local\": \"$local_path\", \"upstream\": \"${REA_SKILL_PATH}/references/${name}\", \"blob_sha1\": \"$blob_sha\" },"
done <<< "$MAPPINGS"

if [ "$CHECK_ONLY" -eq 1 ]; then
  if [ "$changed" -gt 0 ]; then
    echo "[sync-rea-skills] --check：发现 $changed 个文件待更新"
    exit 2
  fi
  echo "[sync-rea-skills] --check：全部为最新，无更新"
  exit 0
fi

# ---------- 版本记录（仅在实际变化或文件缺失时重写，保证幂等） ----------
write_version_file() {
  local fetched_at
  fetched_at="$(date -u +"%Y-%m-%dT%H:%M:%S+00:00")"
  files_json="${files_json%,}"
  cat > "$VERSION_FILE" <<EOF
{
  "source": "https://github.com/morluto/rea",
  "license": "MIT",
  "upstream_skill": "${REA_SKILL_PATH}",
  "pin": "${REA_PIN}",
  "fetched_at": "${fetched_at}",
  "note": "由 scripts/sync-rea-skills.sh 维护：pin 不变且上游未变时内容稳定（幂等）；更新 pin 后重跑脚本即可刷新镜像与本文件。",
  "files": [
${files_json}
  ]
}
EOF
  echo "[sync-rea-skills] 版本记录已更新: skills/rea-version.json"
}

if [ "$changed" -gt 0 ]; then
  write_version_file
else
  if [ ! -f "$VERSION_FILE" ]; then
    write_version_file
  else
    echo "[sync-rea-skills] 无变化，版本记录保持不变（幂等）"
  fi
fi

echo "[sync-rea-skills] 完成：更新 $changed 个文件。手写 SKILL.md 与 *.zh.md 未被触碰。"
