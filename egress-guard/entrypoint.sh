#!/usr/bin/env bash
# egress-guard entrypoint（Pojun 移植版，源：BaaRai-ARTEX egress-guard）。
#   EGRESS_MODE           monitor (default: log only) | enforce (log + reject) | off (DNS only)
#   ARTEX_SUBNET          the guarded docker network subnet (must match docker-compose.egress-guard.yml)
#   ARTEX_GATEWAY         bridge gateway IP; dnsmasq listens here (pojun 的 dns 也指向它)
#   ARTEX_SUBNET6         optional IPv6 subnet; when set, enforce also drops its egress
#   EGRESS_FILTER_GATEWAY 1 = in enforce, also drop non-DNS traffic from the subnet to the
#                         host/gateway (closes the host-proxy bypass). Off by default because
#                         it edits the host INPUT chain. See README "Known gaps".
#   UPSTREAM_DNS          comma-separated upstream resolvers; empty = host /etc/resolv.conf
#   IPSET_TIMEOUT         seconds a resolved IP stays allowed after its last lookup (default 21600)
#
# 与源仓库的差异（本移植版）：
#   1. 新增 SIGUSR1 热重载：重建 dnsmasq 配置 + 刷掉并重灌 artex_allow/artex_scope 后重启
#      dnsmasq，无需整容器重启。脚本 scripts/egress_guard_sync.sh 在任务范围变化后发
#      `kill -USR1 $(cat /run/egress-guard/dnsmasq.pid)` 即触发本路径。
#   2. 启动成功后把 dnsmasq PID 写入 /run/egress-guard/dnsmasq.pid（供同步脚本与
#      docker-compose.egress-guard.yml 的 healthcheck 使用）。
#   3. 变量名保留上游 ARTEX_* 命名（与上游自检脚本/test shim 兼容），在 compose 文件里
#      以注释说明其含义。
#
# Fail-closed (enforce): a blanket deny for the subnet's egress is installed BEFORE the allowlist
# is built and removed only after setup completes. If any setup step fails, the ERR trap leaves
# that deny in place and exits non-zero, so Docker restarts the guard while traffic stays blocked.
# The operator then sees the POJUN container lose outbound connectivity (except DNS) until the
# guard comes up cleanly. In monitor/off mode a setup failure is non-fatal by design (log only).
set -Eeuo pipefail   # -E so the ERR trap fires for failures inside functions (apply_rules)

MODE="${EGRESS_MODE:-monitor}"
SUBNET="${ARTEX_SUBNET:?ARTEX_SUBNET required}"
GW="${ARTEX_GATEWAY:?ARTEX_GATEWAY required}"
SUBNET6="${ARTEX_SUBNET6:-}"
GW6="${ARTEX_GATEWAY6:-}"
FILTER_GW="${EGRESS_FILTER_GATEWAY:-0}"
TIMEOUT="${IPSET_TIMEOUT:-21600}"
V6_IPSET_OK=0
LISTS=/etc/egress-guard
LOGDIR=/var/log/egress
CONF=/run/egress-guard/dnsmasq.conf
PIDFILE=/run/egress-guard/dnsmasq.pid
IPT=iptables
command -v iptables-nft >/dev/null 2>&1 && IPT=iptables-nft
[ -n "${IPTABLES_BIN:-}" ] && IPT="$IPTABLES_BIN"
IP6T=ip6tables
command -v ip6tables-nft >/dev/null 2>&1 && IP6T=ip6tables-nft
[ -n "${IP6TABLES_BIN:-}" ] && IP6T="$IP6TABLES_BIN"

BOOT_CMT="artex-egress-bootstrap-deny"
V6_CMT="artex-egress-v6-deny"

log() { echo "[egress-guard] $*"; }

case "$MODE" in monitor|enforce|off) ;; *) log "invalid EGRESS_MODE=$MODE"; exit 1;; esac

# Read a list file: strip comments/blank lines, lowercase, drop leading dots/wildcards.
read_list() { [ -f "$1" ] || return 0; sed -e 's/#.*//' -e 's/[[:space:]]//g' "$1" | tr 'A-Z' 'a-z' | sed -e 's/^\*\.//' -e 's/^\.//' | grep -v '^$' || true; }

ensure_docker_user() {
  # DOCKER-USER exists whenever dockerd runs; create it only for standalone tests.
  $IPT -L DOCKER-USER -n >/dev/null 2>&1 || { $IPT -N DOCKER-USER; $IPT -I FORWARD -j DOCKER-USER; }
  if [ -n "$SUBNET6" ] && command -v "$IP6T" >/dev/null 2>&1; then
    $IP6T -L DOCKER-USER -n >/dev/null 2>&1 || { $IP6T -N DOCKER-USER; $IP6T -I FORWARD -j DOCKER-USER; }
  fi
}

bootstrap_deny() {
  # enforce only: block the subnet's egress up-front so a partial setup fails closed.
  [ "$MODE" = enforce ] || return 0
  $IPT -I DOCKER-USER 1 -s "$SUBNET" ! -d "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP
  if [ -n "$SUBNET6" ] && command -v "$IP6T" >/dev/null 2>&1; then
    $IP6T -I DOCKER-USER 1 -s "$SUBNET6" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null \
      || log "WARN: ip6tables unavailable; IPv6 egress NOT filtered"
  elif command -v "$IP6T" >/dev/null 2>&1; then
    log "WARN: ARTEX_SUBNET6 unset; IPv6 egress is NOT filtered (keep the guarded network IPv4-only)"
  fi
}

remove_bootstrap_deny() {
  [ "$MODE" = enforce ] || return 0
  while $IPT -C DOCKER-USER -s "$SUBNET" ! -d "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null; do
    $IPT -D DOCKER-USER -s "$SUBNET" ! -d "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP
  done
  [ -n "$SUBNET6" ] && command -v "$IP6T" >/dev/null 2>&1 && \
    while $IP6T -C DOCKER-USER -s "$SUBNET6" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null; do
      $IP6T -D DOCKER-USER -s "$SUBNET6" -m comment --comment "$BOOT_CMT" -j DROP
    done
  return 0
}

cleanup_rules() {
  # Leave any bootstrap deny untouched here: cleanup runs on stop (on_term), where removing it
  # is correct, and on startup before setup, where re-adding happens in bootstrap_deny.
  remove_bootstrap_deny
  # filter table: detach and delete our chain and control-port reject rule
  while $IPT -C DOCKER-USER -s "$SUBNET" ! -d "$SUBNET" -j ARTEX-EGRESS 2>/dev/null; do
    $IPT -D DOCKER-USER -s "$SUBNET" ! -d "$SUBNET" -j ARTEX-EGRESS
  done
  while $IPT -C DOCKER-USER -s "$SUBNET" -d "$SUBNET" -p tcp --dport "${ARTEX_CONTROL_PORT:-8787}" -j REJECT --reject-with tcp-reset 2>/dev/null; do
    $IPT -D DOCKER-USER -s "$SUBNET" -d "$SUBNET" -p tcp --dport "${ARTEX_CONTROL_PORT:-8787}" -j REJECT --reject-with tcp-reset
  done
  $IPT -F ARTEX-EGRESS 2>/dev/null || true
  $IPT -X ARTEX-EGRESS 2>/dev/null || true
  # optional host INPUT filter for the gateway
  while $IPT -C INPUT -s "$SUBNET" -d "$GW" -j ARTEX-EGRESS-HOST 2>/dev/null; do
    $IPT -D INPUT -s "$SUBNET" -d "$GW" -j ARTEX-EGRESS-HOST
  done
  $IPT -F ARTEX-EGRESS-HOST 2>/dev/null || true
  $IPT -X ARTEX-EGRESS-HOST 2>/dev/null || true
  # nat table: DNS redirect
  while $IPT -t nat -C PREROUTING -s "$SUBNET" -j ARTEX-DNS 2>/dev/null; do
    $IPT -t nat -D PREROUTING -s "$SUBNET" -j ARTEX-DNS
  done
  $IPT -t nat -F ARTEX-DNS 2>/dev/null || true
  $IPT -t nat -X ARTEX-DNS 2>/dev/null || true
  # IPv6 filter/nat cleanup
  if [ -n "$SUBNET6" ] && command -v "$IP6T" >/dev/null 2>&1; then
    while $IP6T -C DOCKER-USER -s "$SUBNET6" -m comment --comment "$V6_CMT" -j DROP 2>/dev/null; do
      $IP6T -D DOCKER-USER -s "$SUBNET6" -m comment --comment "$V6_CMT" -j DROP
    done
    while $IP6T -C DOCKER-USER -s "$SUBNET6" ! -d "$SUBNET6" -j ARTEX-EGRESS 2>/dev/null; do
      $IP6T -D DOCKER-USER -s "$SUBNET6" ! -d "$SUBNET6" -j ARTEX-EGRESS
    done
    while $IP6T -C DOCKER-USER -s "$SUBNET6" -d "$SUBNET6" -p tcp --dport "${ARTEX_CONTROL_PORT:-8787}" -j REJECT --reject-with tcp-reset 2>/dev/null; do
      $IP6T -D DOCKER-USER -s "$SUBNET6" -d "$SUBNET6" -p tcp --dport "${ARTEX_CONTROL_PORT:-8787}" -j REJECT --reject-with tcp-reset
    done
    $IP6T -F ARTEX-EGRESS 2>/dev/null || true
    $IP6T -X ARTEX-EGRESS 2>/dev/null || true
    while $IP6T -t nat -C PREROUTING -s "$SUBNET6" -j ARTEX-DNS 2>/dev/null; do
      $IP6T -t nat -D PREROUTING -s "$SUBNET6" -j ARTEX-DNS
    done
    $IP6T -t nat -F ARTEX-DNS 2>/dev/null || true
    $IP6T -t nat -X ARTEX-DNS 2>/dev/null || true
  fi
}

populate_scope_sets() {
  local v4set="$1" v6set="$2"
  local n4=0 n6=0 cidr
  while read -r cidr; do
    if [[ "$cidr" == *:* ]]; then
      if [ "$V6_IPSET_OK" = 1 ]; then
        ipset add "$v6set" "$cidr" -exist && n6=$((n6+1))
      fi
    else
      ipset add "$v4set" "$cidr" -exist && n4=$((n4+1))
    fi
  done < <(read_list "$LISTS/scope-cidrs.txt")
  log "scope CIDRs loaded: ipv4=$n4 ipv6=$n6"
}

apply_rules() {
  ipset create artex_allow hash:ip timeout "$TIMEOUT" -exist
  ipset flush artex_allow   # drop IPs allowed in a previous run: a host removed from the
                            # lists must not stay reachable until the ipset timeout expires.
  ipset create artex_scope hash:net -exist
  ipset flush artex_scope
  if ipset create artex_allow6 hash:ip family inet6 timeout "$TIMEOUT" -exist 2>/dev/null \
     && ipset create artex_scope6 hash:net family inet6 -exist 2>/dev/null; then
    ipset flush artex_allow6 2>/dev/null || true
    ipset flush artex_scope6 2>/dev/null || true
    V6_IPSET_OK=1
  else
    V6_IPSET_OK=0
  fi
  populate_scope_sets artex_scope artex_scope6

  [ "$MODE" = off ] && { log "mode off: no firewall rules"; return; }

  # Redirect every DNS query leaving the guarded network to dnsmasq, so tools with
  # hard-coded resolvers (dnsx, bbot, dig @8.8.8.8) still populate the allowlist.
  $IPT -t nat -N ARTEX-DNS
  $IPT -t nat -A ARTEX-DNS -d "$GW" -j RETURN
  $IPT -t nat -A ARTEX-DNS -p udp --dport 53 -j DNAT --to-destination "$GW:53"
  $IPT -t nat -A ARTEX-DNS -p tcp --dport 53 -j DNAT --to-destination "$GW:53"
  $IPT -t nat -I PREROUTING 1 -s "$SUBNET" -j ARTEX-DNS

  if [ -n "$SUBNET6" ] && command -v "$IP6T" >/dev/null 2>&1; then
    if $IP6T -t nat -N ARTEX-DNS 2>/dev/null || $IP6T -t nat -F ARTEX-DNS 2>/dev/null; then
      if [ -n "$GW6" ]; then
        $IP6T -t nat -A ARTEX-DNS -d "$GW6" -j RETURN 2>/dev/null || true
        $IP6T -t nat -A ARTEX-DNS -p udp --dport 53 -j DNAT --to-destination "[$GW6]:53" 2>/dev/null || true
        $IP6T -t nat -A ARTEX-DNS -p tcp --dport 53 -j DNAT --to-destination "[$GW6]:53" 2>/dev/null || true
      else
        $IP6T -t nat -A ARTEX-DNS -p udp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || true
        $IP6T -t nat -A ARTEX-DNS -p tcp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || true
      fi
      $IP6T -t nat -I PREROUTING 1 -s "$SUBNET6" -j ARTEX-DNS 2>/dev/null || true
    else
      log "WARN: ip6tables nat table unavailable; IPv6 ARTEX-DNS redirect skipped"
    fi
  fi

  $IPT -N ARTEX-EGRESS
  $IPT -A ARTEX-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  $IPT -A ARTEX-EGRESS -m set --match-set artex_allow dst -j RETURN
  $IPT -A ARTEX-EGRESS -m set --match-set artex_scope dst -j RETURN
  $IPT -A ARTEX-EGRESS -m limit --limit 30/min --limit-burst 60 -j LOG --log-prefix "ARTEX-EGRESS-$MODE " --log-level 4
  if [ "$MODE" = enforce ]; then
    $IPT -A ARTEX-EGRESS -p tcp -j REJECT --reject-with tcp-reset
    $IPT -A ARTEX-EGRESS -j REJECT --reject-with icmp-port-unreachable
  else
    $IPT -A ARTEX-EGRESS -j RETURN
  fi
  $IPT -I DOCKER-USER 1 -s "$SUBNET" ! -d "$SUBNET" -j ARTEX-EGRESS
  # Prevent execution-plane containers on the egress bridge from probing control-plane HTTP API (:8787).
  if [ "$MODE" = enforce ] && [ "${ARTEX_ALLOW_EGRESS_CONTROL_PORT:-0}" != 1 ]; then
    $IPT -I DOCKER-USER 1 -s "$SUBNET" -d "$SUBNET" -p tcp --dport "${ARTEX_CONTROL_PORT:-8787}" -j REJECT --reject-with tcp-reset
  fi

  # Optional: close the host-proxy bypass. Traffic from the container to the host/gateway goes
  # through the host INPUT chain, not DOCKER-USER (FORWARD), so a proxy bound on the gateway is
  # otherwise reachable. Off by default because it edits the host INPUT chain.
  if [ "$MODE" = enforce ] && [ "$FILTER_GW" = 1 ]; then
    $IPT -N ARTEX-EGRESS-HOST 2>/dev/null || $IPT -F ARTEX-EGRESS-HOST
    $IPT -A ARTEX-EGRESS-HOST -p udp --dport 53 -j RETURN
    $IPT -A ARTEX-EGRESS-HOST -p tcp --dport 53 -j RETURN
    $IPT -A ARTEX-EGRESS-HOST -j REJECT --reject-with icmp-port-unreachable
    $IPT -I INPUT 1 -s "$SUBNET" -d "$GW" -j ARTEX-EGRESS-HOST
    log "gateway filter on: only DNS to $GW allowed from the subnet"
  fi

  if [ "$MODE" = enforce ] && [ -n "$SUBNET6" ] && command -v "$IP6T" >/dev/null 2>&1; then
    if [ -n "$GW6" ] && [ "$V6_IPSET_OK" = 1 ]; then
      $IP6T -N ARTEX-EGRESS 2>/dev/null || $IP6T -F ARTEX-EGRESS
      $IP6T -A ARTEX-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
      $IP6T -A ARTEX-EGRESS -m set --match-set artex_allow6 dst -j RETURN
      $IP6T -A ARTEX-EGRESS -m set --match-set artex_scope6 dst -j RETURN
      $IP6T -A ARTEX-EGRESS -m limit --limit 30/min --limit-burst 60 -j LOG --log-prefix "ARTEX-EGRESS-$MODE " --log-level 4
      $IP6T -A ARTEX-EGRESS -j DROP
      $IP6T -I DOCKER-USER 1 -s "$SUBNET6" ! -d "$SUBNET6" -j ARTEX-EGRESS
      if [ "${ARTEX_ALLOW_EGRESS_CONTROL_PORT:-0}" != 1 ]; then
        $IP6T -I DOCKER-USER 1 -s "$SUBNET6" -d "$SUBNET6" -p tcp --dport "${ARTEX_CONTROL_PORT:-8787}" -j REJECT --reject-with tcp-reset 2>/dev/null || true
      fi
      log "IPv6 egress allowlist installed (subnet6=$SUBNET6, gw6=$GW6)"
    else
      $IP6T -I DOCKER-USER 1 -s "$SUBNET6" -m comment --comment "$V6_CMT" -j DROP
      log "IPv6 egress deny installed (subnet6=$SUBNET6)"
    fi
  fi

  log "firewall rules applied (mode=$MODE, subnet=$SUBNET)"
}

write_dnsmasq_conf() {
  local target_conf="${1:-$CONF}"
  mkdir -p "$(dirname "$target_conf")" "$LOGDIR"
  {
    echo "listen-address=$GW"
    [ -n "$GW6" ] && echo "listen-address=$GW6"
    echo "bind-dynamic"
    echo "except-interface=lo"
    echo "no-hosts"
    echo "cache-size=10000"
    echo "log-queries=extra"
    echo "log-facility=$LOGDIR/dnsmasq.log"
    if [ -n "${UPSTREAM_DNS:-}" ]; then
      echo "no-resolv"
      IFS=',' read -ra ups <<< "$UPSTREAM_DNS"
      for u in "${ups[@]}"; do echo "server=$u"; done
    fi
  } > "$target_conf"
  local n=0 set_spec="artex_allow"
  [ "$V6_IPSET_OK" = 1 ] && set_spec="artex_allow,artex_allow6"
  while read -r d; do echo "ipset=/$d/$set_spec" >> "$target_conf"; n=$((n+1)); done < <(read_list "$LISTS/base-domains.txt"; read_list "$LISTS/scope-domains.txt")
  log "allowed domain suffixes: $n (target=$target_conf)"
}

start_dnsmasq() {
  # (Re)start dnsmasq from the (re)generated config; keep the pidfile fresh for
  # scripts/egress_guard_sync.sh (USR1 reload) and the compose healthcheck.
  mkdir -p "$(dirname "$PIDFILE")"
  dnsmasq -k -C "$CONF" &
  DNSMASQ_PID=$!
  echo "$DNSMASQ_PID" > "$PIDFILE"
  log "dnsmasq listening on $GW:53 (pid $DNSMASQ_PID)"
}

# Zero-drop atomic SIGUSR1 reload:
#   1) Render candidate config to $CONF.tmp and validate with dnsmasq --test
#   2) Create & populate staging ipsets (artex_allow_next / artex_scope_next + v6)
#   3) Atomically ipset swap staging -> active, then destroy staging sets
#   4) Atomic mv $CONF.tmp -> $CONF and signal dnsmasq (HUP)
# On any failure, log a non-fatal alert and preserve active config/rules/process.
reload_guard() {
  log "SIGUSR1 received: atomic reload starting"
  local tmp_conf="${CONF}.tmp"

  if ! write_dnsmasq_conf "$tmp_conf"; then
    log "ALERT: reload aborted (failed to render $tmp_conf); keeping active config"
    rm -f "$tmp_conf"
    return 0
  fi

  if ! dnsmasq --test -C "$tmp_conf" >/dev/null 2>&1; then
    log "ALERT: reload aborted (dnsmasq --test failed for $tmp_conf); keeping active config"
    rm -f "$tmp_conf"
    return 0
  fi

  if ipset create artex_allow_next hash:ip timeout "$TIMEOUT" -exist 2>/dev/null \
     && ipset flush artex_allow_next 2>/dev/null \
     && ipset create artex_scope_next hash:net -exist 2>/dev/null \
     && ipset flush artex_scope_next 2>/dev/null; then
    if [ "$V6_IPSET_OK" = 1 ]; then
      ipset create artex_allow6_next hash:ip family inet6 timeout "$TIMEOUT" -exist 2>/dev/null || true
      ipset flush artex_allow6_next 2>/dev/null || true
      ipset create artex_scope6_next hash:net family inet6 -exist 2>/dev/null || true
      ipset flush artex_scope6_next 2>/dev/null || true
    fi

    populate_scope_sets artex_scope_next artex_scope6_next

    if ! ipset swap artex_allow_next artex_allow 2>/dev/null \
       || ! ipset swap artex_scope_next artex_scope 2>/dev/null; then
      log "ALERT: ipset swap failed during reload; keeping active rules"
      ipset destroy artex_allow_next 2>/dev/null || true
      ipset destroy artex_scope_next 2>/dev/null || true
      ipset destroy artex_allow6_next 2>/dev/null || true
      ipset destroy artex_scope6_next 2>/dev/null || true
      rm -f "$tmp_conf"
      return 0
    fi
    ipset destroy artex_allow_next 2>/dev/null || true
    ipset destroy artex_scope_next 2>/dev/null || true

    if [ "$V6_IPSET_OK" = 1 ]; then
      ipset swap artex_allow6_next artex_allow6 2>/dev/null || true
      ipset swap artex_scope6_next artex_scope6 2>/dev/null || true
      ipset destroy artex_allow6_next 2>/dev/null || true
      ipset destroy artex_scope6_next 2>/dev/null || true
    fi
  else
    log "ALERT: failed to stage *_next ipsets during reload; keeping active rules"
    rm -f "$tmp_conf"
    return 0
  fi

  if ! mv -f "$tmp_conf" "$CONF"; then
    log "ALERT: atomic mv $tmp_conf -> $CONF failed"
    rm -f "$tmp_conf"
    return 0
  fi

  if [ -n "${DNSMASQ_PID:-}" ] && kill -0 "$DNSMASQ_PID" 2>/dev/null; then
    if ! kill -HUP "$DNSMASQ_PID" 2>/dev/null; then
      log "WARN: kill -HUP failed; restarting dnsmasq"
      start_dnsmasq
    fi
  else
    start_dnsmasq
  fi
  log "reload complete (zero-drop ipset swap + atomic config + HUP)"
}

on_term() { log "stopping"; [ -n "${DNSMASQ_PID:-}" ] && kill "$DNSMASQ_PID" 2>/dev/null || true; cleanup_rules; exit 0; }
trap on_term TERM INT
trap reload_guard USR1

# Setup is fail-closed in enforce: install the blanket deny first, and keep it if anything below
# throws. The ERR trap fires under `set -e` before the shell exits.
on_setup_err() { local rc=$?; log "FATAL: setup failed (rc=$rc); fail-closed deny left in place, exiting for restart"; exit "$rc"; }
trap on_setup_err ERR

cleanup_rules
ensure_docker_user
bootstrap_deny
apply_rules
write_dnsmasq_conf
dnsmasq --test -C "$CONF"
remove_bootstrap_deny
trap - ERR   # setup done; a later dnsmasq exit is handled below, not as a fatal setup error.
start_dnsmasq

while :; do
  wait "$DNSMASQ_PID"
  code=$?
  # SIGUSR1 interrupts wait (code > 128) and reload_guard has already restarted
  # dnsmasq with a new PID; continue the wait loop.
  if [ "$code" -gt 128 ]; then
    log "signal received (rc=$code), continuing"
    continue
  fi
  break
done
# dnsmasq died unexpectedly: leave rules in place (fail closed) and let docker restart us.
log "dnsmasq exited; rules left in place"
exit 1
