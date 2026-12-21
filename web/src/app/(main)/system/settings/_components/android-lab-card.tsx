"use client";

import * as React from "react";
import Link from "next/link";
import { CheckCircle2Icon, ExternalLinkIcon, RefreshCwIcon, RotateCcwIcon, SmartphoneIcon, WifiIcon, XCircleIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { AndroidLabConfig, AndroidLabTestResult } from "@/lib/types";

export function AndroidLabCard() {
  const [cfg, setCfg] = React.useState<AndroidLabConfig>({
    enabled: false,
    adb_socket: "tcp:host.docker.internal:5037",
    serial: "emulator-5554",
    frida_addr: "host.docker.internal:27042",
    frida_port: 27042,
    proxy_mode: "artex",
    proxy_url: "",
    snapshot_name: "clean_rooted_base",
    auto_reset_snapshot: false,
    allow_device_install: true,
  });
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [busyAction, setBusyAction] = React.useState("");
  const [probe, setProbe] = React.useState<AndroidLabTestResult | null>(null);

  React.useEffect(() => {
    let alive = true;
    void api
      .androidLabSettings()
      .then((res) => {
        if (!alive || !res?.config) return;
        setCfg(res.config);
      })
      .catch(() => {
        /* ignore during initial load */
      });
    return () => {
      alive = false;
    };
  }, []);

  async function onSave() {
    setSaving(true);
    try {
      const res = await api.updateAndroidLabSettings(cfg);
      setCfg(res.config);
      toast.success("Android AVD 靶机配置已保存");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "保存失败");
    } finally {
      setSaving(false);
    }
  }

  async function onTest() {
    setTesting(true);
    try {
      const res = await api.testAndroidLab({
        adb_socket: cfg.adb_socket,
        serial: cfg.serial,
        frida_addr: cfg.frida_addr,
        frida_port: cfg.frida_port,
      });
      setProbe(res);
      if (res.ok) {
        toast.success(`AVD 已连通：${res.model || res.serial} (API ${res.api_level || "?"})`);
      } else {
        toast.error(res.error || "未能连接到 Android AVD");
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "检测失败");
    } finally {
      setTesting(false);
    }
  }

  async function onQuickSnapshotLoad() {
    setBusyAction("snap");
    try {
      await api.androidLabSnapshot({ action: "load", name: cfg.snapshot_name || "clean_rooted_base" });
      toast.success(`已恢复干净快照：${cfg.snapshot_name || "clean_rooted_base"}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "快照恢复失败");
    } finally {
      setBusyAction("");
    }
  }

  async function onQuickApplyProxy() {
    setBusyAction("proxy");
    try {
      const r = await api.androidLabProxy({ action: "apply" });
      toast.success(`AVD 全局代理已切至 ${r.proxy}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "代理配置失败");
    } finally {
      setBusyAction("");
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <SmartphoneIcon className="size-4 text-emerald-500" />
              Android AVD 深度测试靶机（Google AOSP x86_64 + Magisk + libndk_translation）
            </CardTitle>
            <CardDescription className="text-xs">
              连接宿主 AOSP x86_64 AVD（推荐 google_apis_playstore + rootAVD + Frida + 快照），支持 Play Store 自动拉包、实时屏幕观摩与接管控制。
            </CardDescription>
          </div>
          <div className="flex items-center gap-3">
            <Link href="/function/android-lab" className="inline-flex items-center gap-1 text-primary text-xs hover:underline">
              打开 Android 靶机台 <ExternalLinkIcon className="size-3" />
            </Link>
            <label className="flex items-center gap-2 text-xs">
              <Switch checked={cfg.enabled} onCheckedChange={(v) => setCfg((p) => ({ ...p, enabled: v }))} />
              <span>启用</span>
            </label>
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="space-y-1">
            <Label className="text-xs">ADB Server Socket（推荐 Docker 桥接）</Label>
            <Input
              className="h-8 font-mono text-xs"
              placeholder="tcp:host.docker.internal:5037"
              value={cfg.adb_socket}
              onChange={(e) => setCfg((p) => ({ ...p, adb_socket: e.target.value }))}
            />
          </div>
          <div className="space-y-1">
            <Label className="text-xs">设备 Serial / TCP 地址</Label>
            <Input
              className="h-8 font-mono text-xs"
              placeholder="emulator-5554"
              value={cfg.serial}
              onChange={(e) => setCfg((p) => ({ ...p, serial: e.target.value }))}
            />
          </div>
          <div className="space-y-1">
            <Label className="text-xs">Frida Server 地址（留空走 adb forward）</Label>
            <Input
              className="h-8 font-mono text-xs"
              placeholder="host.docker.internal:27042"
              value={cfg.frida_addr}
              onChange={(e) => setCfg((p) => ({ ...p, frida_addr: e.target.value }))}
            />
          </div>
          <div className="space-y-1">
            <Label className="text-xs">MITM 流量代理路由</Label>
            <Select
              value={cfg.proxy_mode}
              onValueChange={(v) => setCfg((p) => ({ ...p, proxy_mode: v as AndroidLabConfig["proxy_mode"] }))}
            >
              <SelectTrigger className="h-8 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="artex">ARTEX 流量代理 (:8788)</SelectItem>
                <SelectItem value="burp">Burp Suite 代理 (:8080)</SelectItem>
                <SelectItem value="custom">自定义代理 URL</SelectItem>
                <SelectItem value="off">关闭全局代理</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1">
            <Label className="text-xs">干净基线快照名</Label>
            <Input
              className="h-8 font-mono text-xs"
              placeholder="clean_rooted_base"
              value={cfg.snapshot_name}
              onChange={(e) => setCfg((p) => ({ ...p, snapshot_name: e.target.value }))}
            />
          </div>
          {cfg.proxy_mode === "custom" ? (
            <div className="space-y-1">
              <Label className="text-xs">自定义代理地址</Label>
              <Input
                className="h-8 font-mono text-xs"
                placeholder="127.0.0.1:8080"
                value={cfg.proxy_url}
                onChange={(e) => setCfg((p) => ({ ...p, proxy_url: e.target.value }))}
              />
            </div>
          ) : (
            <div className="space-y-1">
              <Label className="text-xs">Frida 设备端口</Label>
              <Input
                type="number"
                className="h-8 font-mono text-xs"
                value={cfg.frida_port}
                onChange={(e) => setCfg((p) => ({ ...p, frida_port: Number(e.target.value) || 27042 }))}
              />
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-6 text-xs">
          <label className="flex items-center gap-2">
            <Switch
              checked={cfg.allow_device_install}
              onCheckedChange={(v) => setCfg((p) => ({ ...p, allow_device_install: v }))}
            />
            <span>允许自动向 AVD 安装任务 APK</span>
          </label>
          <label className="flex items-center gap-2">
            <Switch
              checked={cfg.auto_reset_snapshot}
              onCheckedChange={(v) => setCfg((p) => ({ ...p, auto_reset_snapshot: v }))}
            />
            <span>破坏性测试前自动回滚干净快照</span>
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" disabled={saving} onClick={() => void onSave()}>
            {saving ? "保存中..." : "保存配置"}
          </Button>
          <Button size="sm" variant="secondary" disabled={testing} onClick={() => void onTest()}>
            <RefreshCwIcon className={`mr-1.5 size-3.5 ${testing ? "animate-spin" : ""}`} /> 连通与深度能力体检
          </Button>
          <Button size="sm" variant="outline" disabled={busyAction === "snap"} onClick={() => void onQuickSnapshotLoad()}>
            <RotateCcwIcon className="mr-1.5 size-3.5" /> 恢复快照
          </Button>
          <Button size="sm" variant="outline" disabled={busyAction === "proxy"} onClick={() => void onQuickApplyProxy()}>
            <WifiIcon className="mr-1.5 size-3.5" /> 应用代理
          </Button>
        </div>

        {probe && (
          <div className="space-y-2 rounded-md border bg-muted/30 p-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={probe.adb_connected ? "secondary" : "destructive"} className="gap-1">
                {probe.adb_connected ? <CheckCircle2Icon className="size-3" /> : <XCircleIcon className="size-3" />}
                ADB {probe.adb_connected ? `${probe.model || probe.serial} (API ${probe.api_level || "?"})` : "未连接"}
              </Badge>
              <Badge variant={probe.arm64_translation_ok ? "secondary" : "outline"}>
                ARM64 (libndk_translation): {probe.arm64_translation_ok ? "就绪" : "未检测到"}
              </Badge>
              <Badge variant={probe.root_ok ? "secondary" : "outline"}>Magisk Root: {probe.root_ok ? "uid=0" : "否"}</Badge>
              <Badge variant={probe.frida_ok ? "secondary" : "outline"}>
                Frida: {probe.frida_ok ? `在线 (${probe.frida_process_count ?? 0} 进程)` : "未就绪"}
              </Badge>
              <Badge variant={probe.play_store_installed ? "secondary" : "outline"}>
                Play Store: {probe.play_store_installed ? "已装" : "无"}
              </Badge>
              <Badge variant="outline">System CAs: {probe.system_ca_count}</Badge>
            </div>
            {probe.snapshots.length > 0 && (
              <div className="text-muted-foreground">
                可用快照：<span className="font-mono">{probe.snapshots.join(", ")}</span>
              </div>
            )}
            {probe.error && <div className="text-destructive">{probe.error}</div>}
            {!probe.frida_ok && probe.frida_error && <div className="text-amber-600 dark:text-amber-400">Frida: {probe.frida_error}</div>}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
