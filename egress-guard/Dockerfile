# egress-guard：基于 DNS 的出站白名单（Pojun 移植版，源：BaaRai-ARTEX egress-guard）。
# 运行在宿主机网络命名空间（network_mode: host，见 docker-compose.egress-guard.yml），
# 持 NET_ADMIN 管理宿主机 DOCKER-USER 链 + ipset：只有「评估目标 + 常用工具站」
# 解析出的 IP 能出网，其余目的地全部掐断（enforce 模式）。
# 与源仓库差异：本镜像新增 SIGUSR1 热重载（entrypoint.sh），由
# scripts/egress_guard_sync.sh 在任务范围变化后触发，无需整容器重启。
# 仅 Linux + Docker 生效（Windows/macOS Docker Desktop 的 host 网络模型不支持）。
# 基础镜像与源仓库一致（alpine 3.20 系列，digest 固定保证可复现）。
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
RUN apk add --no-cache dnsmasq iptables ipset iproute2 bash tini
COPY entrypoint.sh /usr/local/bin/egress-guard
RUN chmod +x /usr/local/bin/egress-guard
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/egress-guard"]
