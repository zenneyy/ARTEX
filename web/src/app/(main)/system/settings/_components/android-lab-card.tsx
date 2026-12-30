"use client";

import * as React from "react";

import Link from "next/link";

import {
  CheckCircle2Icon,
  ExternalLinkIcon,
  Link2Icon,
  RadarIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SmartphoneIcon,
  WifiIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { AndroidLabConfig, AndroidLabTestResult, DiscoveredAndroidDevice } from "@/lib/types";

const DEFAULT_CFG: AndroidLabConfig = {
  enabled: false,
  device_mode: "auto",
  device_kind: "",
  adb_socket: "tcp:host.docker.internal:5037",
  serial: "emulator-5554",
  wifi_addr: "",
  frida_addr: "host.docker.internal:27042",
  frida_port: 27042,
  proxy_mode: "artex",
  proxy_url: "",
  snapshot_name: "clean_rooted_base",
  auto_reset_snapshot: false,
  allow_device_install: true,
  auto_setup_frida: true,
};

function deviceKindLabel(dev: DiscoveredAndroidDevice): string {
  if (dev.is_emulator) return "AVD";
  return dev.transport === "tcp" ? "Wi-Fi 真机" : "USB 真机";
}

function pickedDeviceMode(picked: DiscoveredAndroidDevice): AndroidLabConfig["device_mode"] {
  if (picked.is_emulator) return "avd";
  return picked.transport === "tcp" ? "physical_wifi" : "physical_usb";
}

function deriveDeviceKind(
  mode: AndroidLabConfig["device_mode"],
  fallback: AndroidLabConfig["device_kind"],
): AndroidLabConfig["device_kind"] {
  if (mode === "avd") return "avd";
  if (mode === "physical_usb" || mode === "physical_wifi") return "physical";
  return fallback;
}

function formatDeviceOption(dev: DiscoveredAndroidDevice): string {
  const kindLabel = deviceKindLabel(dev);
  const model = dev.model ? ` · ${dev.model}` : "";
  const apiVer = dev.android_release ? ` (Android ${dev.android_release})` : "";
  const rootTag = dev.root_ok ? " · Root" : "";
  return `${dev.serial} [${kindLabel}${model}${apiVer}${rootTag}] — ${dev.state}`;
}

export function AndroidLabCard() {
  const [cfg, setCfg] = React.useState<AndroidLabConfig>(DEFAULT_CFG);
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [syncing, setSyncing] = React.useState(false);
  const [discovering, setDiscovering] = React.useState(false);
  const [pairing, setPairing] = React.useState(false);
  const [busyAction, setBusyAction] = React.useState("");
  const [probe, setProbe] = React.useState<AndroidLabTestResult | null>(null);
  const [devices, setDevices] = React.useState<DiscoveredAndroidDevice[]>([]);
  const [syncActions, setSyncActions] = React.useState<string[]>([]);
  const [pairAddr, setPairAddr] = React.useState("");
  const [pairCode, setPairCode] = React.useState("");
  const customTouchedRef = React.useRef(false);

  const patchCfg = React.useCallback((updater: (prev: AndroidLabConfig) => AndroidLabConfig) => {
    customTouchedRef.current = true;
    setCfg(updater);
  }, []);

  React.useEffect(() => {
    let alive = true;
    void api
      .androidLabSettings()
      .then((res) => {
        if (!alive || !res?.config) return;
        setCfg({ ...DEFAULT_CFG, ...res.config });
      })
      .catch(() => {
        /* ignore during initial load */
      });
    return () => {
      alive = false;
    };
  }, []);

  const isPhysicalTarget =
    cfg.device_kind === "physical" || cfg.device_mode === "physical_usb" || cfg.device_mode === "physical_wifi";

  async function onSave() {
    setSaving(true);
    try {
      const res = await api.updateAndroidLabSettings(cfg);
      setCfg({ ...DEFAULT_CFG, ...res.config });
      toast.success("Android 靶机配置已保存");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "保存失败");
    } finally {
      setSaving(false);
    }
  }

  async function onDiscover() {
    setDiscovering(true);
    try {
      const res = await api.discoverAndroidLab({ adb_socket: cfg.adb_socket });
      const found = res.devices || [];
      setDevices(found);
      if (found.length === 0) {
        toast.info(
          "未扫描到在线设备（如使用宿主 AVD / USB 请确认 `--profile android` 或宿主 ADB，或使用 Wi-Fi 真机直连）",
        );
      } else {
        const firstOnline = found.find((d) => d.state === "device") || found[0];
        const hasCustomConfig =
          customTouchedRef.current ||
          (cfg.serial.trim() !== "" && cfg.serial !== DEFAULT_CFG.serial) ||
          (cfg.adb_socket.trim() !== "" && cfg.adb_socket !== DEFAULT_CFG.adb_socket) ||
          cfg.wifi_addr.trim() !== "";
        if (!hasCustomConfig && firstOnline && firstOnline.state === "device") {
          setCfg((p) => ({
            ...p,
            adb_socket: firstOnline.adb_socket || "",
            serial: firstOnline.serial,
            device_kind: firstOnline.is_emulator ? "avd" : "physical",
            wifi_addr: !firstOnline.is_emulator && firstOnline.transport === "tcp" ? firstOnline.serial : p.wifi_addr,
          }));
        }
        toast.success(
          hasCustomConfig
            ? `发现 ${found.length} 台 Android 设备（已保留当前自定义配置，请在下拉列表切换）`
            : `发现 ${found.length} 台 Android 设备`,
        );
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "设备扫描失败");
    } finally {
      setDiscovering(false);
    }
  }

  async function onSync(overrideCfg?: Partial<AndroidLabConfig>) {
    setSyncing(true);
    try {
      const merged = { ...cfg, ...overrideCfg };
      // Re-derive live Frida target automatically when syncing unless explicitly passed in overrideCfg.
      const payload = overrideCfg && "frida_addr" in overrideCfg ? merged : { ...merged, frida_addr: "" };
      const res = await api.syncAndroidLab(payload);
      if (res.config) setCfg({ ...DEFAULT_CFG, ...res.config });
      if (res.probe) setProbe(res.probe);
      if (Array.isArray(res.devices)) setDevices(res.devices);
      setSyncActions(res.actions || []);
      if (res.ok) {
        toast.success(
          `已自动连接并接线：${res.config.serial}（${res.config.device_kind === "physical" ? "已 Root 真机" : "AOSP AVD"}）`,
        );
      } else {
        toast.error(res.error || "自动连接同步失败，请检查设备调试权限或网络");
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "同步失败");
    } finally {
      setSyncing(false);
    }
  }

  async function onPairWifi() {
    if (!pairAddr.trim() || !pairCode.trim()) {
      toast.error("请填写无线调试配对地址（IP:配对端口）与 6 位配对码");
      return;
    }
    setPairing(true);
    try {
      const connectTarget = cfg.wifi_addr.trim();
      const res = await api.pairAndroidLab({
        pair_addr: pairAddr.trim(),
        code: pairCode.trim(),
        connect_addr: connectTarget || undefined,
        adb_socket: cfg.device_mode === "physical_wifi" ? "" : cfg.adb_socket,
      });
      if (!res.paired) {
        toast.error(res.error || "无线调试配对失败");
        return;
      }
      toast.success(
        res.connected ? `无线配对并已连接 ${connectTarget}` : "配对成功，请填入无线调试连接 IP:端口并点击「一键同步」",
      );
      if (res.connected) {
        await onSync({
          device_mode: "physical_wifi",
          adb_socket: "",
          serial: connectTarget,
          wifi_addr: connectTarget,
        });
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "无线配对失败");
    } finally {
      setPairing(false);
    }
  }

  async function onTest() {
    setTesting(true);
    try {
      const res = await api.testAndroidLab({
        device_mode: cfg.device_mode,
        adb_socket: cfg.adb_socket,
        serial: cfg.serial,
        wifi_addr: cfg.wifi_addr,
        frida_addr: cfg.frida_addr,
        frida_port: cfg.frida_port,
      });
      setProbe(res);
      if (res.ok) {
        toast.success(`设备已连通：${res.model || res.serial} (API ${res.api_level || "?"})`);
      } else {
        toast.error(res.error || "未能连接到 Android 设备");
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
      toast.success(`设备全局代理已切至 ${r.proxy}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "代理配置失败");
    } finally {
      setBusyAction("");
    }
  }

  function handleSelectDiscovered(serialKey: string) {
    const picked = devices.find((d) => `${d.serial}|${d.adb_socket || ""}` === serialKey);
    if (!picked) return;
    patchCfg((prev) => ({
      ...prev,
      device_mode: pickedDeviceMode(picked),
      device_kind: picked.is_emulator ? "avd" : "physical",
      adb_socket: picked.adb_socket || "",
      serial: picked.serial,
      wifi_addr: !picked.is_emulator && picked.transport === "tcp" ? picked.serial : prev.wifi_addr,
    }));
  }

  const targetSummary = cfg.device_kind === "physical" ? "已 Root 物理真机" : "AOSP AVD 模拟器";

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <SmartphoneIcon className="size-4 text-emerald-500" />
              Android 深度测试靶机（Kali AOSP AVD + 已 Root 物理真机）
            </CardTitle>
            <CardDescription className="text-xs">
              支持自动识别 Kali 宿主 AVD（`--profile android`）与已 Root 实体手机（USB / Wi-Fi 无线调试），一键完成
              ADB、Frida 注入与 MITM 代理全自动接线。
            </CardDescription>
          </div>
          <div className="flex items-center gap-3">
            {cfg.enabled && (
              <Badge variant={isPhysicalTarget ? "default" : "secondary"} className="text-[11px]">
                {targetSummary}
              </Badge>
            )}
            <Link
              href="/function/android-lab"
              className="inline-flex items-center gap-1 text-primary text-xs hover:underline"
            >
              打开实时测试台 <ExternalLinkIcon className="size-3" />
            </Link>
            <div className="flex items-center gap-2 text-xs">
              <Switch
                id="android-lab-enabled"
                checked={cfg.enabled}
                onCheckedChange={(v) => setCfg((p) => ({ ...p, enabled: v }))}
              />
              <Label htmlFor="android-lab-enabled" className="text-xs">
                启用
              </Label>
            </div>
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {/* Top Row: Device Mode + Auto-Discovery Picker */}
        <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
          <div className="space-y-1 md:col-span-4">
            <Label htmlFor="android-device-mode" className="text-xs">
              连接方式（AVD / 物理真机）
            </Label>
            <Select
              value={cfg.device_mode}
              onValueChange={(v) => {
                const mode = v as AndroidLabConfig["device_mode"];
                setCfg((p) => {
                  const isEmuSerial = p.serial.toLowerCase().startsWith("emulator-");
                  const isWifiSerial = p.serial.includes(":");
                  let nextSerial = p.serial;
                  if (mode === "avd" && !isEmuSerial) nextSerial = "";
                  if (mode === "physical_usb" && (isEmuSerial || isWifiSerial)) nextSerial = "";
                  if (mode === "physical_wifi") nextSerial = p.wifi_addr;
                  if (mode === "auto") nextSerial = "";
                  return {
                    ...p,
                    device_mode: mode,
                    adb_socket: mode === "physical_wifi" ? "" : p.adb_socket || "tcp:host.docker.internal:5037",
                    device_kind: deriveDeviceKind(mode, p.device_kind),
                    serial: nextSerial,
                    frida_addr: "",
                  };
                });
              }}
            >
              <SelectTrigger id="android-device-mode" className="h-8 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="auto">自动探测（Kali AVD + USB 真机）</SelectItem>
                <SelectItem value="avd">Kali AOSP AVD 模拟器（支持快照）</SelectItem>
                <SelectItem value="physical_usb">已 Root 物理真机 · USB 直连</SelectItem>
                <SelectItem value="physical_wifi">已 Root 物理真机 · Wi-Fi / 无线调试</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1 md:col-span-5">
            <Label htmlFor="android-discovered-select" className="text-xs">
              已识别在线设备（点击扫描自动刷新）
            </Label>
            <Select
              value={devices.some((d) => d.serial === cfg.serial) ? `${cfg.serial}|${cfg.adb_socket || ""}` : ""}
              onValueChange={handleSelectDiscovered}
              disabled={devices.length === 0}
            >
              <SelectTrigger id="android-discovered-select" className="h-8 font-mono text-xs">
                <SelectValue
                  placeholder={devices.length === 0 ? "尚未扫描 — 点击右侧「扫描设备」" : "选择检测到的设备"}
                />
              </SelectTrigger>
              <SelectContent>
                {devices.map((d) => (
                  <SelectItem
                    key={`${d.serial}|${d.adb_socket || ""}`}
                    value={`${d.serial}|${d.adb_socket || ""}`}
                    className="font-mono text-xs"
                  >
                    {formatDeviceOption(d)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="flex items-end gap-2 md:col-span-3">
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-8 flex-1 text-xs"
              disabled={discovering}
              onClick={() => void onDiscover()}
            >
              <RadarIcon className={`mr-1.5 size-3.5 ${discovering ? "animate-spin" : ""}`} />
              {discovering ? "扫描中..." : "扫描设备"}
            </Button>
            <Button
              type="button"
              size="sm"
              className="h-8 flex-1 text-xs"
              disabled={syncing}
              onClick={() => void onSync()}
            >
              <Link2Icon className={`mr-1.5 size-3.5 ${syncing ? "animate-spin" : ""}`} />
              {syncing ? "接线中..." : "一键同步 / 连接"}
            </Button>
          </div>
        </div>

        {/* Wireless Physical Device Pair / Connect Box */}
        {cfg.device_mode === "physical_wifi" && (
          <div className="grid grid-cols-1 gap-3 rounded-md border bg-muted/20 p-3 md:grid-cols-12">
            <div className="space-y-1 md:col-span-4">
              <Label htmlFor="android-wifi-addr" className="text-xs">
                真机 Wi-Fi ADB 地址（IP:端口，默认 :5555）
              </Label>
              <Input
                id="android-wifi-addr"
                className="h-8 font-mono text-xs"
                placeholder="192.168.1.50:5555"
                value={cfg.wifi_addr}
                onChange={(e) => setCfg((p) => ({ ...p, wifi_addr: e.target.value, serial: e.target.value }))}
              />
            </div>
            <div className="space-y-1 md:col-span-3">
              <Label htmlFor="android-pair-addr" className="text-xs">
                Android 11+ 配对地址（可选）
              </Label>
              <Input
                id="android-pair-addr"
                className="h-8 font-mono text-xs"
                placeholder="192.168.1.50:37123"
                value={pairAddr}
                onChange={(e) => setPairAddr(e.target.value)}
              />
            </div>
            <div className="space-y-1 md:col-span-2">
              <Label htmlFor="android-pair-code" className="text-xs">
                6 位配对码
              </Label>
              <Input
                id="android-pair-code"
                className="h-8 font-mono text-xs"
                placeholder="482910"
                value={pairCode}
                onChange={(e) => setPairCode(e.target.value)}
              />
            </div>
            <div className="flex items-end md:col-span-3">
              <Button
                type="button"
                size="sm"
                variant="secondary"
                className="h-8 w-full text-xs"
                disabled={pairing}
                onClick={() => void onPairWifi()}
              >
                {pairing ? "配对连接中..." : "无线配对并连接"}
              </Button>
            </div>
          </div>
        )}

        {/* Endpoint & Proxy Details */}
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="space-y-1">
            <Label htmlFor="android-adb-socket" className="text-xs">
              ADB Server Socket（Wi-Fi 直连可留空）
            </Label>
            <Input
              id="android-adb-socket"
              className="h-8 font-mono text-xs"
              placeholder="tcp:host.docker.internal:5037"
              value={cfg.adb_socket}
              onChange={(e) => setCfg((p) => ({ ...p, adb_socket: e.target.value }))}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="android-serial" className="text-xs">
              设备 Serial / TCP 地址
            </Label>
            <Input
              id="android-serial"
              className="h-8 font-mono text-xs"
              placeholder="emulator-5554 或 192.168.1.50:5555"
              value={cfg.serial}
              onChange={(e) => setCfg((p) => ({ ...p, serial: e.target.value }))}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="android-frida-addr" className="text-xs">
              Frida Server 地址（同步自动探测）
            </Label>
            <Input
              id="android-frida-addr"
              className="h-8 font-mono text-xs"
              placeholder="host.docker.internal:27042"
              value={cfg.frida_addr}
              onChange={(e) => setCfg((p) => ({ ...p, frida_addr: e.target.value }))}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="android-proxy-mode" className="text-xs">
              MITM 流量代理路由
            </Label>
            <Select
              value={cfg.proxy_mode}
              onValueChange={(v) => setCfg((p) => ({ ...p, proxy_mode: v as AndroidLabConfig["proxy_mode"] }))}
            >
              <SelectTrigger id="android-proxy-mode" className="h-8 text-xs">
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
            <Label htmlFor="android-snapshot-name" className="text-xs">
              {isPhysicalTarget ? "AVD 基线快照名（物理真机禁用）" : "干净基线快照名"}
            </Label>
            <Input
              id="android-snapshot-name"
              className="h-8 font-mono text-xs"
              disabled={isPhysicalTarget}
              placeholder="clean_rooted_base"
              value={cfg.snapshot_name}
              onChange={(e) => setCfg((p) => ({ ...p, snapshot_name: e.target.value }))}
            />
          </div>
          {cfg.proxy_mode === "custom" ? (
            <div className="space-y-1">
              <Label htmlFor="android-proxy-url" className="text-xs">
                自定义代理地址
              </Label>
              <Input
                id="android-proxy-url"
                className="h-8 font-mono text-xs"
                placeholder="192.168.1.10:8788"
                value={cfg.proxy_url}
                onChange={(e) => setCfg((p) => ({ ...p, proxy_url: e.target.value }))}
              />
            </div>
          ) : (
            <div className="space-y-1">
              <Label htmlFor="android-frida-port" className="text-xs">
                Frida 设备端口
              </Label>
              <Input
                id="android-frida-port"
                type="number"
                className="h-8 font-mono text-xs"
                value={cfg.frida_port}
                onChange={(e) => setCfg((p) => ({ ...p, frida_port: Number(e.target.value) || 27042 }))}
              />
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-6 text-xs">
          <div className="flex items-center gap-2">
            <Switch
              id="android-allow-install"
              checked={cfg.allow_device_install}
              onCheckedChange={(v) => setCfg((p) => ({ ...p, allow_device_install: v }))}
            />
            <Label htmlFor="android-allow-install" className="font-normal text-xs">
              允许自动向设备安装任务 APK
            </Label>
          </div>
          <div className="flex items-center gap-2">
            <Switch
              id="android-auto-frida"
              checked={cfg.auto_setup_frida}
              onCheckedChange={(v) => setCfg((p) => ({ ...p, auto_setup_frida: v }))}
            />
            <Label htmlFor="android-auto-frida" className="font-normal text-xs">
              同步时自动检测并拉起 Root 设备 frida-server
            </Label>
          </div>
          <div className="flex items-center gap-2">
            <Switch
              id="android-auto-snapshot"
              disabled={isPhysicalTarget}
              checked={!isPhysicalTarget && cfg.auto_reset_snapshot}
              onCheckedChange={(v) => setCfg((p) => ({ ...p, auto_reset_snapshot: v }))}
            />
            <Label htmlFor="android-auto-snapshot" className="font-normal text-xs">
              破坏性测试前自动回滚 AVD 快照
            </Label>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" size="sm" variant="secondary" disabled={saving} onClick={() => void onSave()}>
            {saving ? "保存中..." : "仅保存配置"}
          </Button>
          <Button type="button" size="sm" variant="outline" disabled={testing} onClick={() => void onTest()}>
            <RefreshCwIcon className={`mr-1.5 size-3.5 ${testing ? "animate-spin" : ""}`} /> 连通与深度能力体检
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={busyAction === "snap" || isPhysicalTarget}
            title={isPhysicalTarget ? "物理真机不支持 AVD 快照" : undefined}
            onClick={() => void onQuickSnapshotLoad()}
          >
            <RotateCcwIcon className="mr-1.5 size-3.5" /> 恢复快照
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={busyAction === "proxy"}
            onClick={() => void onQuickApplyProxy()}
          >
            <WifiIcon className="mr-1.5 size-3.5" /> 应用代理
          </Button>
        </div>

        {syncActions.length > 0 && (
          <div className="rounded-md border bg-muted/20 px-3 py-2 font-mono text-[11px] text-muted-foreground">
            {syncActions.map((act) => (
              <div key={act}>• {act}</div>
            ))}
          </div>
        )}

        {probe && (
          <div className="space-y-2 rounded-md border bg-muted/30 p-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={probe.adb_connected ? "secondary" : "destructive"} className="gap-1">
                {probe.adb_connected ? <CheckCircle2Icon className="size-3" /> : <XCircleIcon className="size-3" />}
                ADB {probe.adb_connected ? `${probe.model || probe.serial} (API ${probe.api_level || "?"})` : "未连接"}
              </Badge>
              <Badge variant="outline">{probe.is_emulator ? "AOSP AVD" : "物理真机"}</Badge>
              <Badge variant={probe.arm64_translation_ok ? "secondary" : "outline"}>
                ARM64 ABI: {probe.arm64_translation_ok ? "就绪" : "未检测到"}
              </Badge>
              <Badge variant={probe.root_ok ? "secondary" : "outline"}>
                Root (Magisk/KSU): {probe.root_ok ? "uid=0" : "否"}
              </Badge>
              <Badge variant={probe.frida_ok ? "secondary" : "outline"}>
                Frida: {probe.frida_ok ? `在线 (${probe.frida_process_count ?? 0} 进程)` : "未就绪"}
              </Badge>
              <Badge variant={probe.play_store_installed ? "secondary" : "outline"}>
                Play Store: {probe.play_store_installed ? "已装" : "无"}
              </Badge>
              <Badge variant="outline">System CAs: {probe.system_ca_count}</Badge>
            </div>
            {probe.snapshots_supported && probe.snapshots.length > 0 && (
              <div className="text-muted-foreground">
                可用快照：<span className="font-mono">{probe.snapshots.join(", ")}</span>
              </div>
            )}
            {probe.error && <div className="text-destructive">{probe.error}</div>}
            {!probe.frida_ok && probe.frida_error && (
              <div className="text-amber-600 dark:text-amber-400">Frida: {probe.frida_error}</div>
            )}
            {probe.connection_checklist && (!probe.adb_connected || !probe.root_ok) && (
              <div className="space-y-1 border-t pt-2 text-[11px] text-muted-foreground">
                {probe.connection_checklist.usb_bridge_hint && (
                  <div>• {probe.connection_checklist.usb_bridge_hint}</div>
                )}
                {probe.connection_checklist.wifi_bridge_hint && (
                  <div>• {probe.connection_checklist.wifi_bridge_hint}</div>
                )}
                {!probe.root_ok && probe.connection_checklist.gadget_fallback_available && (
                  <div>
                    • 非 Root 物理机可继续 APK/URL 安装、UI 巡检、Intent/Provider 与 MITM 代理；需深度 Frida Hook 时支持
                    Frida Gadget 重打包模式。
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
