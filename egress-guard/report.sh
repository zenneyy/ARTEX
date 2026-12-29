#!/usr/bin/env bash
# Calibration report for egress-guard（Pojun 移植版）。
#   1) 防火墙标记过（将要/已经拦截）的目的地，反查 DNS 名字
#   2) POJUN 容器解析过、但不在白名单内的域名
# 用法: egress-guard/report.sh [since]   （默认 since: "24 hours ago"；journalctl 语法）
# 读取内核日志需要 adm/systemd-journal 组或 sudo。
# 说明：容器内 dnsmasq 日志落在宿主机 egress-guard/logs/dnsmasq.log（compose 挂载），
#       本脚本在宿主机上以仓库根为工作目录运行即可读到。
set -euo pipefail
cd "$(dirname "$0")"
SINCE="${1:-24 hours ago}"
LOG=logs/dnsmasq.log

suffixes() { sed -e 's/#.*//' -e 's/[[:space:]]//g' lists/base-domains.txt lists/scope-domains.txt | tr 'A-Z' 'a-z' | sed -e 's/^\*\.//' -e 's/^\.//' | grep -v '^$' || true; }

declare -A ip2name
if [ -f "$LOG" ]; then
  while IFS=$'\t' read -r ip name; do
    [ -n "$ip" ] && ip2name["$ip"]="$name"
  done < <(awk '
    / reply / {
      qid = ($2 ~ /^[0-9]+$/ ? $2 : "default")
      for (i = 1; i <= NF; i++) {
        if ($i == "reply") {
          rname = $(i+1)
          val = $NF
          if (val == "<CNAME>") {
            if (!(qid in cname_origin)) {
              cname_origin[qid] = rname
            }
          } else if (val ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ || (val ~ /^[0-9a-fA-F:]+$/ && val ~ /:/)) {
            disp = (qid in cname_origin && cname_origin[qid] != rname) ? (cname_origin[qid] " (via " rname ")") : rname
            printf "%s\t%s\n", val, disp
            delete cname_origin[qid]
          }
          break
        }
      }
    }' "$LOG")
fi

echo "=== 1) Connections flagged by the firewall (since: $SINCE) ==="
if journalctl -k --since "$SINCE" -q --no-pager -g 'ARTEX-EGRESS-' >/dev/null 2>&1; then
  journalctl -k --since "$SINCE" -q --no-pager -g 'ARTEX-EGRESS-' \
    | grep -oE 'ARTEX-EGRESS-[a-z]+ .*DST=[0-9a-fA-F:.]+.*PROTO=[A-Z]+( .*DPT=[0-9]+)?' \
    | sed -E 's/^ARTEX-EGRESS-([a-z]+) .*DST=([0-9a-fA-F:.]+).*PROTO=([A-Z]+)( .*DPT=([0-9]+))?.*/\1 \2 \3 \5/' \
    | sort | uniq -c | sort -rn \
    | while read -r cnt mode ip proto port; do printf '%6s  %-8s %-39s %-5s %-6s %s\n' "$cnt" "$mode" "$ip" "$proto" "${port:--}" "${ip2name[$ip]:-(no DNS: direct IP)}"; done
else
  echo "(cannot read kernel log: run with sudo or add your user to the adm group)"
fi

echo
echo "=== 2) Resolved names outside the allowlist (candidates to allow or investigate) ==="
if [ -f "$LOG" ]; then
  mapfile -t sfx < <(suffixes)
  awk '/ query\[(A|AAAA)\] / {for(i=1;i<=NF;i++) if($i ~ /^query\[/){print tolower($(i+1))}}' "$LOG" | sort | uniq -c | sort -rn \
    | while read -r cnt name; do
        ok=0; for s in "${sfx[@]}"; do [[ "$name" == "$s" || "$name" == *".$s" ]] && { ok=1; break; }; done
        [ $ok -eq 0 ] && printf '%6s  %s\n' "$cnt" "$name"
      done
else
  echo "(no $LOG yet)"
fi
