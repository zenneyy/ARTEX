"use client";

import * as React from "react";

import { CheckCircle2Icon, LockIcon, PlayIcon, RefreshCwIcon, ShieldCheckIcon, XCircleIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { BurpSettings, BurpTestResult } from "@/lib/types";

const isMaskedSecret = (v: string): boolean => {
  const s = v.trim();
  return s.startsWith("****") || s.startsWith("__masked__") || s.startsWith("••••");
};

export function BurpCard() {
  const [cfg, setCfg] = React.useState<BurpSettings | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [testRes, setTestRes] = React.useState<BurpTestResult | null>(null);

  const [enabled, setEnabled] = React.useState(false);
  const [host, setHost] = React.useState("");
  const [restUrl, setRestUrl] = React.useState("");
  const [proxyUrl, setProxyUrl] = React.useState("");
  const [mcpUrl, setMcpUrl] = React.useState("");
  const [apiKey, setApiKey] = React.useState("");
  const [autoChain, setAutoChain] = React.useState(false);
  const [insecureTls, setInsecureTls] = React.useState(false);
  const [caCert, setCaCert] = React.useState("");

  const applyDTO = React.useCallback((d: BurpSettings) => {
    setCfg(d);
    setEnabled(!!d.enabled);
    setHost(d.host ?? "");
    setRestUrl(d.rest_url ?? "");
    setProxyUrl(d.proxy_url ?? "");
    setMcpUrl(d.mcp_url ?? "");
    setApiKey(d.api_key ?? "");
    setAutoChain(!!d.auto_chain);
    setInsecureTls(!!d.insecure_tls);
    setCaCert("");
  }, []);

  const load = React.useCallback(() => {
    setLoading(true);
    api
      .burpSettings()
      .then(applyDTO)
      .catch((e) => toast.error(`读取 Burp Suite Pro 配置失败：${(e as Error).message}`))
      .finally(() => setLoading(false));
  }, [applyDTO]);

  React.useEffect(() => {
    load();
  }, [load]);

  async function save() {
    setSaving(true);
    try {
      const payload: Parameters<typeof api.saveBurpSettings>[0] = {
        enabled,
        host: host.trim(),
        rest_url: restUrl.trim(),
        proxy_url: proxyUrl.trim(),
        mcp_url: mcpUrl.trim(),
        auto_chain: autoChain,
        insecure_tls: insecureTls,
      };
      if (!isMaskedSecret(apiKey)) {
        payload.api_key = apiKey.trim();
      }
      if (caCert.trim()) {
        payload.ca_cert = caCert.trim();
      }
      const next = await api.saveBurpSettings(payload);
      applyDTO(next);
      toast.success("已保存 Burp Suite Pro 配置（REST / MCP / Proxy 立即生效）");
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function testChannels() {
    setTesting(true);
    try {
      const res = await api.testBurpSettings({
        host: host.trim(),
        rest_url: restUrl.trim(),
        proxy_url: proxyUrl.trim(),
        mcp_url: mcpUrl.trim(),
        api_key: isMaskedSecret(apiKey) ? "" : apiKey.trim(),
        insecure_tls: insecureTls,
      });
      setTestRes(res);
      if (res.ok) {
        toast.success("至少一个 Burp 通道连通成功");
      } else {
        toast.error(res.summary || "三个 Burp 通道均未连通");
      }
    } catch (e) {
      toast.error(`测试失败：${(e as Error).message}`);
    } finally {
      setTesting(false);
    }
  }

  const channelEntries: { key: "rest_api" | "official_mcp" | "proxy"; label: string }[] = [
    { key: "rest_api", label: "REST API (:1337)" },
    { key: "official_mcp", label: "Official MCP (:9876)" },
    { key: "proxy", label: "MITM Proxy (:8080)" },
  ];

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheckIcon className="size-4 text-orange-500" />
              Burp Suite Pro 三通道联动与 Vault 凭据
            </CardTitle>
            <CardDescription>
              统一管理宿主机 Burp Pro REST API (:1337)、Official MCP (:9876) 与 Proxy (:8080) 级联出口；API Key 经 Vault
              加密持久化。
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {cfg?.has_api_key ? (
              <Badge variant="secondary" className="gap-1">
                <LockIcon className="size-3" /> Vault 已加密 Key
              </Badge>
            ) : null}
            {cfg?.proxy_chained ? <Badge variant="default">已级联代理</Badge> : null}
            <Button size="sm" variant="outline" onClick={load} disabled={loading}>
              <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-6">
          <div className="flex items-center gap-2">
            <Switch id="burp-enabled" checked={enabled} onCheckedChange={setEnabled} />
            <Label htmlFor="burp-enabled" className="cursor-pointer text-sm font-normal">
              启用全局 Burp Pro 联动与双向作用域同步
            </Label>
          </div>
          <div className="flex items-center gap-2">
            <Switch id="burp-auto-chain" checked={autoChain} onCheckedChange={setAutoChain} />
            <Label htmlFor="burp-auto-chain" className="cursor-pointer text-sm font-normal">
              自动将 ARTEX MITM (:8788) 级联至 Burp Proxy（支持浏览器实时录制）
            </Label>
          </div>
          <div className="flex items-center gap-2">
            <Switch id="burp-insecure-tls" checked={insecureTls} onCheckedChange={setInsecureTls} />
            <Label htmlFor="burp-insecure-tls" className="cursor-pointer text-sm font-normal">
              跳过 Burp 上游自签 TLS 校验
            </Label>
          </div>
        </div>

        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
          <div className="grid gap-1.5">
            <Label htmlFor="burp-host" className="text-xs">
              宿主机 Host（默认 127.0.0.1 / host.docker.internal）
            </Label>
            <Input
              id="burp-host"
              className="font-mono text-xs"
              placeholder="127.0.0.1"
              value={host}
              onChange={(e) => setHost(e.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="burp-rest-url" className="text-xs">
              REST API URL
            </Label>
            <Input
              id="burp-rest-url"
              className="font-mono text-xs"
              placeholder={cfg?.effective_rest_url || "http://127.0.0.1:1337"}
              value={restUrl}
              onChange={(e) => setRestUrl(e.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="burp-mcp-url" className="text-xs">
              Official Burp MCP URL (/sse 或 /mcp)
            </Label>
            <Input
              id="burp-mcp-url"
              className="font-mono text-xs"
              placeholder={cfg?.effective_mcp_url || "http://127.0.0.1:9876/sse"}
              value={mcpUrl}
              onChange={(e) => setMcpUrl(e.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="burp-proxy-url" className="text-xs">
              Burp Proxy URL
            </Label>
            <Input
              id="burp-proxy-url"
              className="font-mono text-xs"
              placeholder={cfg?.effective_proxy_url || "http://127.0.0.1:8080"}
              value={proxyUrl}
              onChange={(e) => setProxyUrl(e.target.value)}
            />
          </div>
          <div className="grid gap-1.5 md:col-span-2">
            <Label htmlFor="burp-api-key" className="text-xs">
              REST / MCP API Key（留 **** / __masked__ 保留 Vault 原密钥；清空则移除）
            </Label>
            <Input
              id="burp-api-key"
              type="password"
              className="font-mono text-xs"
              placeholder="填入 Burp REST/MCP API Key"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
          </div>
        </div>

        <div className="grid gap-1.5">
          <Label htmlFor="burp-ca-cert" className="text-xs">
            上游 Burp CA 证书 PEM（可选，
            {cfg?.ca_cert_set ? "当前已保存 CA 证书，粘贴新 PEM 可覆盖" : "级联 HTTPS 代理时可导入 Burp PortSwigger CA"}
            ）
          </Label>
          <Textarea
            id="burp-ca-cert"
            rows={2}
            className="font-mono text-xs"
            placeholder={
              cfg?.ca_cert_set
                ? "已配置上游 Burp CA PEM（留空保持不变）"
                : "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"
            }
            value={caCert}
            onChange={(e) => setCaCert(e.target.value)}
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" onClick={() => void save()} disabled={saving || loading}>
            {saving ? "保存中…" : "保存 Burp 配置"}
          </Button>
          <Button size="sm" variant="outline" onClick={() => void testChannels()} disabled={testing || loading}>
            <PlayIcon className={testing ? "mr-1.5 size-3.5 animate-pulse" : "mr-1.5 size-3.5"} />
            {testing ? "探测三通道…" : "测试三通道连通性"}
          </Button>
        </div>

        {testRes ? (
          <div className="grid gap-2 rounded-md border bg-muted/30 p-3 md:grid-cols-3">
            {channelEntries.map(({ key, label }) => {
              const ch = testRes.channels?.[key];
              const ok = !!ch?.ok;
              return (
                <div key={key} className="rounded border bg-background p-2 text-xs">
                  <div className="flex items-center justify-between gap-1 font-medium">
                    <span>{label}</span>
                    {ok ? (
                      <Badge variant="secondary" className="gap-1 text-[10px]">
                        <CheckCircle2Icon className="size-3 text-emerald-500" />
                        {ch?.latency_ms ?? 0}ms
                      </Badge>
                    ) : (
                      <Badge variant="destructive" className="gap-1 text-[10px]">
                        <XCircleIcon className="size-3" /> 不可达
                      </Badge>
                    )}
                  </div>
                  <div className="mt-1 truncate font-mono text-[11px] text-muted-foreground" title={ch?.url}>
                    {ch?.url || "—"}
                  </div>
                  <div className="mt-0.5 truncate text-[11px] text-muted-foreground" title={ch?.detail}>
                    {ch?.detail || "—"}
                  </div>
                </div>
              );
            })}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
