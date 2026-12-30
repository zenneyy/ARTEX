"use client";

import * as React from "react";

import Image from "next/image";

import {
  ArrowLeftIcon,
  ArrowRightIcon,
  CheckIcon,
  CookieIcon,
  CopyIcon,
  GlobeIcon,
  KeyboardIcon,
  KeyRoundIcon,
  LockIcon,
  Maximize2Icon,
  Minimize2Icon,
  PanelRightCloseIcon,
  PanelRightOpenIcon,
  PauseIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCwIcon,
  SaveIcon,
  SettingsIcon,
  ShieldCheckIcon,
  SquareIcon,
  TerminalIcon,
  Trash2Icon,
  UnlockIcon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { useConfirm } from "@/components/ui/confirm-dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { usePollingInterval } from "@/hooks/use-polling-interval";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import type { PlaywrightSavedState, PlaywrightSession, PlaywrightSnapshot } from "@/lib/types";
import { copyText as copyToClipboard } from "@/lib/utils";

const PROXY_NONE = "__none__";
const PROFILE_NONE = "__none__";

function copyText(text: string, label: string) {
  if (!text) return;
  void copyToClipboard(text).then((ok) => {
    if (ok) toast.success(`已复制${label}`);
    else toast.error("复制失败，请手动复制");
  });
}

export default function PlaywrightDashboardPage() {
  const confirm = useConfirm();
  const [authed, setAuthed] = React.useState(false);
  const [sessions, setSessions] = React.useState<PlaywrightSession[]>([]);
  const [savedStates, setSavedStates] = React.useState<PlaywrightSavedState[]>([]);
  const [activeId, setActiveId] = React.useState<string>("");
  const [snapshot, setSnapshot] = React.useState<PlaywrightSnapshot | null>(null);
  const [loadingList, setLoadingList] = React.useState(true);
  const [busy, setBusy] = React.useState(false);

  // Standalone full-screen console controls
  const [showLauncher, setShowLauncher] = React.useState(false);
  const [showVault, setShowVault] = React.useState(false);
  const [expandViewport, setExpandViewport] = React.useState(false);
  const [lockedView, setLockedView] = React.useState(false);

  // Launcher fields
  const [launchUrl, setLaunchUrl] = React.useState("https://");
  const [profileName, setProfileName] = React.useState("");
  const [proxyPreset, setProxyPreset] = React.useState<string>(PROXY_NONE);
  const [customProxy, setCustomProxy] = React.useState("");
  const [mitmProxyUrl, setMitmProxyUrl] = React.useState("");
  const [burpProxyUrl, setBurpProxyUrl] = React.useState("");
  const [resumeState, setResumeState] = React.useState<string>(PROFILE_NONE);
  const [headless, setHeadless] = React.useState(true);

  // Interactive viewport controls
  const [addressUrl, setAddressUrl] = React.useState("");
  const [typeText, setTypeText] = React.useState("");
  const [liveRefresh, setLiveRefresh] = React.useState(true);
  const [captureKeys, setCaptureKeys] = React.useState(false);
  const [saveAsName, setSaveAsName] = React.useState("");

  // Import state panel
  const [importName, setImportName] = React.useState("");
  const [importUrl, setImportUrl] = React.useState("");
  const [importCookie, setImportCookie] = React.useState("");
  const [importJson, setImportJson] = React.useState("");
  const [inspectedRaw, setInspectedRaw] = React.useState<{ name: string; raw: string } | null>(null);

  const imgRef = React.useRef<HTMLImageElement | null>(null);

  React.useEffect(() => {
    let cancelled = false;
    async function verifySession() {
      const user = await auth.checkSession();
      if (cancelled) return;
      if (user) {
        setAuthed(true);
        document.title = "Playwright Dashboard";
      } else {
        await auth.clearToken();
        if (!cancelled) {
          window.location.replace("/login");
        }
      }
    }
    void verifySession();
    return () => {
      cancelled = true;
    };
  }, []);

  const activeSession = React.useMemo(() => sessions.find((s) => s.id === activeId) ?? null, [sessions, activeId]);

  const refreshList = React.useCallback(async () => {
    setLoadingList(true);
    try {
      const data = await api.playwrightList();
      const nextSessions = data.sessions ?? [];
      setSessions(nextSessions);
      setSavedStates(data.saved_states ?? []);
      setActiveId((prev) => {
        if (prev && nextSessions.some((s) => s.id === prev)) return prev;
        return nextSessions[0]?.id ?? "";
      });
      if (nextSessions.length > 0) {
        setShowLauncher(false);
      }
    } catch (e) {
      toast.error(`加载浏览器会话失败：${(e as Error).message}`);
    } finally {
      setLoadingList(false);
    }
  }, []);

  React.useEffect(() => {
    if (!authed) return;
    void refreshList();
    let alive = true;
    void Promise.all([api.burpSettings().catch(() => null), api.traffic(0, 1).catch(() => null)]).then(
      ([burpRes, trafficRes]) => {
        if (!alive) return;
        const burpResolved = (burpRes?.effective_proxy_url || burpRes?.proxy_url || "").trim();
        if (burpResolved) setBurpProxyUrl(burpResolved);
        const mitmResolved = (trafficRes?.proxy || "").trim();
        if (mitmResolved) setMitmProxyUrl(mitmResolved);
      },
    );
    return () => {
      alive = false;
    };
  }, [authed, refreshList]);

  const fetchSnapshot = React.useCallback(async (sid: string) => {
    if (!sid) return;
    try {
      const res = await api.playwrightSnapshot(sid);
      setSnapshot(res.snapshot);
      setAddressUrl(res.snapshot.url ?? "");
      setSessions((prev) => prev.map((s) => (s.id === sid ? res.session : s)));
    } catch {
      // Keep polling resilient across transient redirects
    }
  }, []);

  React.useEffect(() => {
    if (!activeId) {
      setSnapshot(null);
      return;
    }
    void fetchSnapshot(activeId);
  }, [activeId, fetchSnapshot]);

  usePollingInterval(() => fetchSnapshot(activeId), activeId && liveRefresh ? 1500 : null);

  const resolvedProxy = React.useMemo(() => {
    if (proxyPreset === "mitm") return mitmProxyUrl;
    if (proxyPreset === "burp") return burpProxyUrl;
    if (proxyPreset === "custom") return customProxy.trim();
    return "";
  }, [proxyPreset, customProxy, mitmProxyUrl, burpProxyUrl]);

  const handleLaunch = async (overrideStateName?: string) => {
    const cleanUrl = launchUrl.trim();
    if (!cleanUrl || cleanUrl === "https://" || cleanUrl === "http://") {
      toast.error("请填写需要登录的目标 URL");
      return;
    }
    setBusy(true);
    try {
      const stateToLoad = overrideStateName ?? (resumeState !== PROFILE_NONE ? resumeState : "");
      const res = await api.playwrightCreateSession({
        url: cleanUrl,
        name: profileName.trim() || undefined,
        headless,
        proxy: resolvedProxy || undefined,
        storage_state_name: stateToLoad || undefined,
      });
      setSessions((prev) => [res.session, ...prev]);
      setActiveId(res.session.id);
      setSnapshot(res.snapshot);
      setAddressUrl(res.snapshot.url ?? res.session.target_url);
      setSaveAsName(res.session.name);
      setShowLauncher(false);
      toast.success("Playwright 会话已就绪");
    } catch (e) {
      toast.error(`启动失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const runAction = async (action: Record<string, unknown>) => {
    if (!activeId) return;
    if (lockedView && action.cmd !== "snapshot") {
      toast.info("视口已锁定，请先点击解锁按钮恢复交互");
      return;
    }
    setBusy(true);
    try {
      const res = await api.playwrightAction(activeId, action);
      setSnapshot(res.snapshot);
      setAddressUrl(res.snapshot.url ?? "");
      setSessions((prev) => prev.map((s) => (s.id === activeId ? res.session : s)));
      if (!res.snapshot.ok && res.snapshot.error) {
        toast.error(res.snapshot.error);
      }
    } catch (e) {
      toast.error(`操作失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleCanvasClick = (e: React.MouseEvent<HTMLElement>) => {
    if (e.detail === 0) return;
    const img = imgRef.current;
    if (!img || !activeId) return;
    const rect = img.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const vw = snapshot?.width || 1280;
    const vh = snapshot?.height || 720;
    const x = Math.round(((e.clientX - rect.left) / rect.width) * vw);
    const y = Math.round(((e.clientY - rect.top) / rect.height) * vh);
    void runAction({ cmd: "click", x, y, button: "left", click_count: 1 });
  };

  const handleCanvasWheel = (e: React.WheelEvent<HTMLElement>) => {
    if (!activeId) return;
    e.preventDefault();
    void runAction({ cmd: "wheel", delta_x: e.deltaX, delta_y: e.deltaY });
  };

  const handleViewportKeyDown = (e: React.KeyboardEvent<HTMLElement>) => {
    if (!captureKeys || !activeId) return;
    e.preventDefault();
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      void runAction({ cmd: "type", text: e.key });
      return;
    }
    const combo = e.ctrlKey && e.key.length === 1 ? `Control+${e.key.toLowerCase()}` : e.key;
    void runAction({ cmd: "press", key: combo });
  };

  const handleSaveState = async () => {
    if (!activeId) return;
    setBusy(true);
    try {
      const res = await api.playwrightSaveState(activeId, saveAsName.trim() || undefined);
      if (res.session) {
        setSessions((prev) => prev.map((s) => (s.id === activeId && res.session ? res.session : s)));
      }
      setShowVault(true);
      toast.success(`登录态已保存为 "${res.state.name}" (${res.state.cookie_count} Cookies)`);
      await refreshList();
    } catch (e) {
      toast.error(`保存登录态失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleClearActions = async () => {
    if (!activeId) return;
    try {
      const res = await api.playwrightClearActions(activeId);
      setSessions((prev) => prev.map((s) => (s.id === activeId ? res.session : s)));
    } catch (e) {
      toast.error(`清空动作日志失败：${(e as Error).message}`);
    }
  };

  const handleCloseSession = async (id: string) => {
    try {
      await api.playwrightCloseSession(id);
      toast.success("已关闭浏览器会话");
      await refreshList();
    } catch (e) {
      toast.error(`关闭失败：${(e as Error).message}`);
    }
  };

  const handleImportState = async () => {
    if (!importName.trim()) {
      toast.error("请填写凭证档案名称");
      return;
    }
    setBusy(true);
    try {
      const res = await api.playwrightImportState({
        name: importName.trim(),
        url: importUrl.trim() || undefined,
        cookie_header: importCookie.trim() || undefined,
        storage_state: importJson.trim() || undefined,
      });
      toast.success(`已导入认证档案 "${res.state.name}"`);
      setImportName("");
      setImportCookie("");
      setImportJson("");
      await refreshList();
    } catch (e) {
      toast.error(`导入失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleInspectState = async (name: string) => {
    try {
      const res = await api.playwrightGetState(name);
      setInspectedRaw({ name, raw: res.raw });
    } catch (e) {
      toast.error(`读取详情失败：${(e as Error).message}`);
    }
  };

  const handleDeleteState = async (name: string) => {
    const ok = await confirm({
      title: "删除登录态档案？",
      description: `确认删除认证档案「${name}」？删除后引用该档案的任务将无法自动加载 Cookie / StorageState。`,
      confirmText: "删除",
      destructive: true,
    });
    if (!ok) return;
    try {
      await api.playwrightDeleteState(name);
      if (inspectedRaw?.name === name) setInspectedRaw(null);
      toast.success(`已删除档案 ${name}`);
      await refreshList();
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    }
  };

  if (!authed) return null;

  const cookies = snapshot?.cookies ?? [];
  const jwts = snapshot?.jwts ?? [];
  const localEntries = Object.entries(snapshot?.local_storage ?? {});
  const actions = activeSession?.actions ?? [];

  return (
    <div className="dark flex h-dvh w-screen overflow-hidden bg-[#16191f] text-zinc-100">
      {/* Left Rail: SESSIONS */}
      {!expandViewport ? (
        <aside className="flex w-64 shrink-0 flex-col border-zinc-800/90 border-r bg-[#12151a]">
          <div className="flex h-11 shrink-0 items-center justify-between border-zinc-800/90 border-b px-3">
            <div className="flex items-center gap-2">
              <GlobeIcon className="size-3.5 text-emerald-500" />
              <span className="font-semibold text-[11px] text-zinc-300 tracking-wider">SESSIONS</span>
            </div>
            <div className="flex items-center gap-0.5">
              <Button
                variant="ghost"
                size="icon"
                className="size-7 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
                onClick={() => setShowLauncher((v) => !v)}
                title="新建 / 配置会话"
              >
                <SettingsIcon className="size-3.5" />
              </Button>
              <Button
                variant="ghost"
                size="icon"
                className="size-7 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
                onClick={() => void refreshList()}
                disabled={loadingList}
                title="刷新列表"
              >
                <RefreshCwIcon className={`size-3.5 ${loadingList ? "animate-spin" : ""}`} />
              </Button>
            </div>
          </div>

          <ScrollArea className="flex-1">
            <div className="space-y-1 p-2">
              {sessions.length === 0 ? (
                <div className="px-2 py-4 text-xs text-zinc-500">No open sessions.</div>
              ) : (
                sessions.map((s) => {
                  const isSelected = s.id === activeId;
                  return (
                    <div
                      key={s.id}
                      className={`group flex items-start justify-between gap-1.5 rounded-md border px-2.5 py-2 text-xs transition-colors ${
                        isSelected
                          ? "border-emerald-500/50 bg-emerald-500/10 text-zinc-100"
                          : "border-transparent text-zinc-300 hover:border-zinc-800 hover:bg-zinc-800/50"
                      }`}
                    >
                      <button
                        type="button"
                        className="min-w-0 flex-1 cursor-pointer text-left"
                        onClick={() => {
                          setActiveId(s.id);
                          setSaveAsName(s.name);
                        }}
                      >
                        <div className="flex items-center gap-1.5 font-medium">
                          <span className="size-2 shrink-0 rounded-full bg-emerald-500" />
                          <span className="truncate">{s.name}</span>
                        </div>
                        <div className="mt-0.5 truncate font-mono text-[11px] text-zinc-400">
                          {s.current_url || s.target_url}
                        </div>
                        <div className="mt-1 flex items-center gap-1.5 text-[10px] text-zinc-500">
                          <span>{s.headless ? "headless" : "headed"}</span>
                          <span>·</span>
                          <span>{s.cookie_count} cookies</span>
                          {s.jwt_count > 0 ? (
                            <>
                              <span>·</span>
                              <span className="text-emerald-400">{s.jwt_count} JWT</span>
                            </>
                          ) : null}
                        </div>
                      </button>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-6 shrink-0 text-zinc-500 opacity-70 hover:text-red-400 group-hover:opacity-100"
                        onClick={() => void handleCloseSession(s.id)}
                        title="关闭会话"
                      >
                        <SquareIcon className="size-3" />
                      </Button>
                    </div>
                  );
                })
              )}
            </div>

            {savedStates.length > 0 ? (
              <div className="border-zinc-800/90 border-t p-2">
                <div className="px-2 pb-1.5 font-semibold text-[10px] text-zinc-500 tracking-wider">
                  SAVED AUTH PROFILES
                </div>
                <div className="space-y-1">
                  {savedStates.map((st) => (
                    <div
                      key={st.name}
                      className="flex items-center justify-between gap-1 rounded px-2 py-1.5 text-xs hover:bg-zinc-800/50"
                    >
                      <button
                        type="button"
                        className="min-w-0 flex-1 cursor-pointer text-left"
                        onClick={() => copyText(st.name, "档案名")}
                        title="点击复制 storage_state 档案名"
                      >
                        <div className="flex items-center gap-1.5 truncate font-medium text-zinc-200">
                          <ShieldCheckIcon className="size-3.5 shrink-0 text-emerald-500" />
                          <span className="truncate">{st.name}</span>
                        </div>
                        <div className="truncate text-[10px] text-zinc-500">
                          {st.cookie_count} cookies · {st.domains[0] || "profile"}
                        </div>
                      </button>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-6 shrink-0 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
                        title="使用该身份启动新会话"
                        onClick={() => {
                          setResumeState(st.name);
                          if (!launchUrl || launchUrl === "https://") {
                            const dom = st.domains[0];
                            if (dom) setLaunchUrl(`https://${dom}`);
                          }
                          void handleLaunch(st.name);
                        }}
                      >
                        <PlayIcon className="size-3" />
                      </Button>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </ScrollArea>
        </aside>
      ) : null}

      {/* Main Content Area: Top Toolbar + Launcher Strip + Dark Viewport + Bottom Actions */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden bg-[#181b21]">
        {/* Top Console Toolbar */}
        <div className="flex h-11 shrink-0 items-center justify-between border-zinc-800/90 border-b bg-[#14171d] px-3">
          <div className="flex items-center gap-1.5">
            <Button
              variant="ghost"
              size="icon"
              className="size-7 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
              title={lockedView ? "解锁交互" : "锁定防误触"}
              onClick={() => setLockedView((v) => !v)}
            >
              {lockedView ? <LockIcon className="size-3.5 text-amber-400" /> : <UnlockIcon className="size-3.5" />}
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="size-7 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
              title={expandViewport ? "显示会话侧栏" : "最大化视口"}
              onClick={() => setExpandViewport((v) => !v)}
            >
              {expandViewport ? <Minimize2Icon className="size-3.5" /> : <Maximize2Icon className="size-3.5" />}
            </Button>
            {activeSession ? (
              <>
                <Button
                  variant="ghost"
                  size="icon"
                  className="size-7 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
                  title={liveRefresh ? "暂停实时画面 (1.5s)" : "恢复实时画面"}
                  onClick={() => setLiveRefresh((v) => !v)}
                >
                  {liveRefresh ? (
                    <PauseIcon className="size-3.5 text-emerald-400" />
                  ) : (
                    <PlayIcon className="size-3.5" />
                  )}
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  className="size-7 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
                  title="立即刷新截图"
                  onClick={() => void fetchSnapshot(activeId)}
                >
                  <RefreshCwIcon className="size-3.5" />
                </Button>
              </>
            ) : null}
            <Button
              variant={showLauncher ? "secondary" : "ghost"}
              size="sm"
              className="h-7 gap-1 px-2 text-xs text-zinc-200 hover:bg-zinc-800"
              onClick={() => setShowLauncher((v) => !v)}
            >
              <PlusIcon className="size-3.5" />
              New Session
            </Button>
          </div>

          <div className="flex items-center gap-2">
            {activeSession ? (
              <div className="hidden items-center gap-1.5 md:flex">
                <Input
                  className="h-7 w-36 border-zinc-700 bg-zinc-900 text-xs text-zinc-100"
                  placeholder="档案名"
                  value={saveAsName}
                  onChange={(e) => setSaveAsName(e.target.value)}
                />
                <Button
                  size="sm"
                  className="h-7 bg-emerald-600 px-2.5 text-white text-xs hover:bg-emerald-500"
                  disabled={busy}
                  onClick={() => void handleSaveState()}
                >
                  <SaveIcon className="mr-1 size-3.5" />
                  保存登录态
                </Button>
              </div>
            ) : null}

            <Button
              variant={showVault ? "secondary" : "outline"}
              size="sm"
              className="h-7 border-zinc-700 bg-zinc-900/70 px-2.5 text-xs text-zinc-200 hover:bg-zinc-800"
              onClick={() => setShowVault((v) => !v)}
            >
              <ShieldCheckIcon className="mr-1 size-3.5 text-emerald-400" />
              Auth Vault ({savedStates.length})
              {showVault ? (
                <PanelRightCloseIcon className="ml-1 size-3.5" />
              ) : (
                <PanelRightOpenIcon className="ml-1 size-3.5" />
              )}
            </Button>
          </div>
        </div>

        {/* Collapsible Session Launcher Strip (clean non-overlapping responsive layout) */}
        {showLauncher ? (
          <div className="shrink-0 border-zinc-800/90 border-b bg-[#14171d]/95 px-4 py-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-12">
              <div className="min-w-0 space-y-1 lg:col-span-4">
                <Label htmlFor="pw-url" className="text-xs text-zinc-300">
                  Target Login URL
                </Label>
                <Input
                  id="pw-url"
                  className="h-8 w-full min-w-0 border-zinc-700 bg-zinc-900 text-xs text-zinc-100"
                  placeholder="https://app.target.com/login"
                  value={launchUrl}
                  onChange={(e) => setLaunchUrl(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void handleLaunch();
                  }}
                />
              </div>
              <div className="min-w-0 space-y-1 lg:col-span-2">
                <Label htmlFor="pw-name" className="text-xs text-zinc-300">
                  Session Name
                </Label>
                <Input
                  id="pw-name"
                  className="h-8 w-full min-w-0 border-zinc-700 bg-zinc-900 text-xs text-zinc-100"
                  placeholder="target-admin"
                  value={profileName}
                  onChange={(e) => setProfileName(e.target.value)}
                />
              </div>
              <div className="min-w-0 space-y-1 lg:col-span-2">
                <Label className="text-xs text-zinc-300">Traffic Proxy</Label>
                <Select value={proxyPreset} onValueChange={setProxyPreset}>
                  <SelectTrigger className="h-8 w-full min-w-0 border-zinc-700 bg-zinc-900 text-xs text-zinc-100">
                    <SelectValue placeholder="Direct" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={PROXY_NONE}>Direct (No Proxy)</SelectItem>
                    {mitmProxyUrl ? <SelectItem value="mitm">ARTEX MITM ({mitmProxyUrl})</SelectItem> : null}
                    {burpProxyUrl ? <SelectItem value="burp">Burp Suite ({burpProxyUrl})</SelectItem> : null}
                    <SelectItem value="custom">Custom Proxy</SelectItem>
                  </SelectContent>
                </Select>
                {proxyPreset === "custom" ? (
                  <Input
                    className="mt-1 h-7 w-full min-w-0 border-zinc-700 bg-zinc-900 text-xs text-zinc-100"
                    placeholder="http://127.0.0.1:8080"
                    value={customProxy}
                    onChange={(e) => setCustomProxy(e.target.value)}
                  />
                ) : null}
              </div>
              <div className="min-w-0 space-y-1 lg:col-span-2">
                <Label className="text-xs text-zinc-300">Preloaded Auth State</Label>
                <Select value={resumeState} onValueChange={setResumeState}>
                  <SelectTrigger className="h-8 w-full min-w-0 border-zinc-700 bg-zinc-900 text-xs text-zinc-100">
                    <SelectValue placeholder="Blank Session" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={PROFILE_NONE}>Blank Session</SelectItem>
                    {savedStates.map((st) => (
                      <SelectItem key={st.name} value={st.name}>
                        {st.name} ({st.cookie_count})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="flex items-end justify-between gap-2 lg:col-span-2">
                <label
                  htmlFor="pw-headless"
                  className="flex cursor-pointer items-center gap-1.5 pb-1.5 text-xs text-zinc-300"
                >
                  <Checkbox id="pw-headless" checked={headless} onCheckedChange={(v) => setHeadless(v === true)} />
                  Headless
                </label>
                <Button
                  size="sm"
                  className="h-8 shrink-0 bg-emerald-600 px-3 text-white hover:bg-emerald-500"
                  onClick={() => void handleLaunch()}
                  disabled={busy}
                >
                  <PlayIcon className="mr-1 size-3.5" />
                  Start
                </Button>
              </div>
            </div>
          </div>
        ) : null}

        {/* Middle Row: Browser Stage + Optional Auth Vault Drawer */}
        <div className="flex min-h-0 flex-1 overflow-hidden">
          <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
            {activeSession ? (
              <div className="flex shrink-0 flex-wrap items-center gap-1.5 border-zinc-800/90 border-b bg-[#14171d] px-3 py-1.5">
                <Button
                  variant="outline"
                  size="icon"
                  className="size-7 border-zinc-700 bg-zinc-900 text-zinc-200 hover:bg-zinc-800"
                  disabled={busy}
                  onClick={() => void runAction({ cmd: "back" })}
                  title="后退"
                >
                  <ArrowLeftIcon className="size-3.5" />
                </Button>
                <Button
                  variant="outline"
                  size="icon"
                  className="size-7 border-zinc-700 bg-zinc-900 text-zinc-200 hover:bg-zinc-800"
                  disabled={busy}
                  onClick={() => void runAction({ cmd: "forward" })}
                  title="前进"
                >
                  <ArrowRightIcon className="size-3.5" />
                </Button>
                <Button
                  variant="outline"
                  size="icon"
                  className="size-7 border-zinc-700 bg-zinc-900 text-zinc-200 hover:bg-zinc-800"
                  disabled={busy}
                  onClick={() => void runAction({ cmd: "reload" })}
                  title="刷新"
                >
                  <RotateCwIcon className="size-3.5" />
                </Button>
                <Input
                  className="h-7 flex-1 border-zinc-700 bg-zinc-900 font-mono text-xs text-zinc-100"
                  value={addressUrl}
                  onChange={(e) => setAddressUrl(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void runAction({ cmd: "goto", url: addressUrl });
                  }}
                />
                <Button
                  size="sm"
                  variant="secondary"
                  className="h-7 px-2.5 text-xs"
                  disabled={busy}
                  onClick={() => void runAction({ cmd: "goto", url: addressUrl })}
                >
                  Go
                </Button>
                <label
                  htmlFor="pw-capture-keys"
                  className="ml-1 flex cursor-pointer items-center gap-1.5 text-xs text-zinc-300"
                >
                  <Checkbox
                    id="pw-capture-keys"
                    checked={captureKeys}
                    onCheckedChange={(v) => setCaptureKeys(v === true)}
                  />
                  <KeyboardIcon className="size-3.5" />
                  直通键盘
                </label>
              </div>
            ) : null}

            {/* Center Canvas */}
            <div className="flex min-h-0 flex-1 flex-col items-center justify-center overflow-auto bg-[#1b1f26] p-4">
              {activeSession && snapshot?.screenshot ? (
                <div className="flex w-full max-w-6xl flex-col gap-2">
                  <button
                    type="button"
                    aria-label={snapshot.title || "Playwright live viewport"}
                    onKeyDown={handleViewportKeyDown}
                    onKeyUp={(e) => {
                      if (captureKeys && e.key === " ") e.preventDefault();
                    }}
                    onClick={handleCanvasClick}
                    onWheel={handleCanvasWheel}
                    className={`relative block w-full overflow-hidden rounded-md border border-zinc-800 bg-black p-0 text-left shadow-2xl outline-none ${
                      captureKeys ? "ring-2 ring-emerald-500" : ""
                    }`}
                  >
                    <Image
                      ref={imgRef}
                      src={`data:image/jpeg;base64,${snapshot.screenshot}`}
                      alt={snapshot.title || "Playwright live viewport"}
                      width={snapshot.width || 1280}
                      height={snapshot.height || 720}
                      unoptimized
                      className={`block h-auto w-full select-none ${
                        lockedView ? "cursor-not-allowed opacity-90" : "cursor-crosshair"
                      }`}
                    />
                  </button>

                  {/* Quick text / password / OTP bar */}
                  <div className="flex flex-wrap items-center gap-1.5 rounded border border-zinc-800 bg-zinc-900/90 p-1.5">
                    <Input
                      className="h-7 flex-1 border-zinc-700 bg-zinc-950 text-xs text-zinc-100"
                      placeholder="点击画面中的表单输入框后，在此键入账号 / 密码 / OTP 验证码…"
                      value={typeText}
                      onChange={(e) => setTypeText(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && typeText) {
                          const txt = typeText;
                          setTypeText("");
                          void runAction({ cmd: "type", text: txt });
                        }
                      }}
                    />
                    <Button
                      size="sm"
                      variant="secondary"
                      className="h-7 px-2.5 text-xs"
                      disabled={busy || !typeText}
                      onClick={() => {
                        const txt = typeText;
                        setTypeText("");
                        void runAction({ cmd: "type", text: txt });
                      }}
                    >
                      输入文本
                    </Button>
                    {["Enter", "Tab", "Backspace", "Escape"].map((k) => (
                      <Button
                        key={k}
                        size="sm"
                        variant="outline"
                        className="h-7 border-zinc-700 bg-zinc-950 px-2 font-mono text-[11px] text-zinc-200 hover:bg-zinc-800"
                        disabled={busy}
                        onClick={() => void runAction({ cmd: "press", key: k })}
                      >
                        {k}
                      </Button>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="flex flex-col items-center justify-center rounded-lg border border-zinc-800/60 bg-[#14171d]/50 px-12 py-16 text-center text-zinc-400">
                  <p className="font-medium text-sm text-zinc-300">Select a session</p>
                  <p className="mt-2 max-w-md text-xs text-zinc-500">
                    Click &quot;New Session&quot; above to open a target login page and save StorageState/Cookies for
                    scanner reuse.
                  </p>
                </div>
              )}
            </div>

            {/* Bottom Actions Dock */}
            <div className="flex h-44 shrink-0 flex-col border-zinc-800/90 border-t bg-[#12151a]">
              <div className="flex h-8 shrink-0 items-center justify-between border-zinc-800/90 border-b px-3">
                <div className="flex items-center gap-2">
                  <TerminalIcon className="size-3.5 text-zinc-400" />
                  <span className="font-semibold text-xs text-zinc-200">Actions</span>
                  {actions.length > 0 ? (
                    <Badge variant="secondary" className="h-4 bg-zinc-800 px-1.5 text-[10px] text-zinc-300">
                      {actions.length}
                    </Badge>
                  ) : null}
                </div>
                <div className="flex items-center gap-1">
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-6 px-2 text-[11px] text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
                    disabled={!activeId}
                    onClick={() => void fetchSnapshot(activeId)}
                  >
                    <RefreshCwIcon className="mr-1 size-3" />
                    Step
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-6 px-2 text-[11px] text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
                    disabled={!activeId || actions.length === 0}
                    onClick={() => void handleClearActions()}
                  >
                    <Trash2Icon className="mr-1 size-3" />
                    Clear
                  </Button>
                </div>
              </div>

              <ScrollArea className="flex-1">
                {actions.length === 0 ? (
                  <div className="px-3 py-4 text-xs text-zinc-500">No actions yet</div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow className="h-7 border-zinc-800/90 hover:bg-transparent">
                        <TableHead className="w-12 text-[11px] text-zinc-400">#</TableHead>
                        <TableHead className="w-20 text-[11px] text-zinc-400">Time</TableHead>
                        <TableHead className="w-24 text-[11px] text-zinc-400">Action</TableHead>
                        <TableHead className="text-[11px] text-zinc-400">Target / Detail</TableHead>
                        <TableHead className="text-[11px] text-zinc-400">URL</TableHead>
                        <TableHead className="w-20 text-right text-[11px] text-zinc-400">Latency</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {[...actions].reverse().map((act) => (
                        <TableRow key={act.seq} className="h-7 border-zinc-800/70 hover:bg-zinc-900/50">
                          <TableCell className="py-1 font-mono text-[11px] text-zinc-500">{act.seq}</TableCell>
                          <TableCell className="py-1 font-mono text-[11px] text-zinc-500">{act.ts}</TableCell>
                          <TableCell className="py-1">
                            <Badge
                              variant={act.ok ? "secondary" : "destructive"}
                              className="h-4 px-1.5 font-mono text-[10px]"
                            >
                              {act.cmd}
                            </Badge>
                          </TableCell>
                          <TableCell className="max-w-[220px] truncate py-1 font-mono text-[11px] text-zinc-200">
                            {act.error ? `${act.detail} (${act.error})` : act.detail}
                          </TableCell>
                          <TableCell className="max-w-[260px] truncate py-1 font-mono text-[11px] text-zinc-400">
                            {act.url}
                          </TableCell>
                          <TableCell className="py-1 text-right font-mono text-[11px] text-zinc-500">
                            {act.duration_ms}ms
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </ScrollArea>
            </div>
          </div>

          {/* Right Collapsible Drawer: Auth Vault & Live Cookies/JWT */}
          {showVault ? (
            <aside className="flex w-80 shrink-0 flex-col border-zinc-800/90 border-l bg-[#12151a]">
              <div className="flex items-center justify-between border-zinc-800/90 border-b px-3 py-2">
                <span className="font-semibold text-xs text-zinc-200">Auth Vault & Telemetry</span>
                <div className="flex items-center gap-1.5 text-[11px] text-zinc-400">
                  <span>{cookies.length} Cookies</span>
                  <span>·</span>
                  <span>{jwts.length} JWT</span>
                </div>
              </div>

              <div className="min-h-0 flex-1 p-3">
                <Tabs defaultValue="vault" className="flex h-full flex-col">
                  <TabsList className="grid w-full shrink-0 grid-cols-3 bg-zinc-900">
                    <TabsTrigger value="vault" className="text-xs">
                      档案 ({savedStates.length})
                    </TabsTrigger>
                    <TabsTrigger value="live" className="text-xs">
                      Cookie ({cookies.length})
                    </TabsTrigger>
                    <TabsTrigger value="import" className="text-xs">
                      导入
                    </TabsTrigger>
                  </TabsList>

                  <TabsContent value="vault" className="mt-2 min-h-0 flex-1 overflow-hidden">
                    <ScrollArea className="h-full pr-2">
                      {savedStates.length === 0 ? (
                        <div className="py-8 text-center text-xs text-zinc-500">
                          暂无保存的登录档案。完成登录后点击顶部“保存登录态”。
                        </div>
                      ) : (
                        <div className="space-y-2">
                          {savedStates.map((st) => (
                            <div
                              key={st.name}
                              className="space-y-2 rounded-md border border-zinc-800 bg-zinc-900/70 p-2.5 text-xs"
                            >
                              <div className="flex items-start justify-between gap-2">
                                <div className="min-w-0">
                                  <div className="flex items-center gap-1.5 font-medium text-zinc-100">
                                    <ShieldCheckIcon className="size-3.5 shrink-0 text-emerald-500" />
                                    <span className="truncate">{st.name}</span>
                                  </div>
                                  <div className="mt-0.5 text-[11px] text-zinc-400">
                                    {st.cookie_count} Cookies · {st.jwts.length} JWTs
                                  </div>
                                </div>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="size-6 shrink-0 text-zinc-500 hover:text-red-400"
                                  onClick={() => void handleDeleteState(st.name)}
                                >
                                  <Trash2Icon className="size-3.5" />
                                </Button>
                              </div>
                              <div className="flex flex-wrap gap-1">
                                <Button
                                  variant="outline"
                                  size="sm"
                                  className="h-6 border-zinc-700 bg-zinc-950 px-2 text-[11px]"
                                  onClick={() => copyText(st.name, "档案名 (storage_state)")}
                                >
                                  <CopyIcon className="mr-1 size-3" />
                                  档案名
                                </Button>
                                {st.cookie_header ? (
                                  <Button
                                    variant="outline"
                                    size="sm"
                                    className="h-6 border-zinc-700 bg-zinc-950 px-2 text-[11px]"
                                    onClick={() => copyText(st.cookie_header, "Cookie Header")}
                                  >
                                    <CookieIcon className="mr-1 size-3" />
                                    Cookie
                                  </Button>
                                ) : null}
                                {st.jwts.length > 0 ? (
                                  <Button
                                    variant="outline"
                                    size="sm"
                                    className="h-6 border-zinc-700 bg-zinc-950 px-2 text-[11px]"
                                    onClick={() => copyText(st.jwts[0], "JWT Token")}
                                  >
                                    <KeyRoundIcon className="mr-1 size-3" />
                                    JWT
                                  </Button>
                                ) : null}
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  className="h-6 px-2 text-[11px]"
                                  onClick={() => void handleLaunch(st.name)}
                                >
                                  <CheckIcon className="mr-1 size-3" />
                                  打开
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="h-6 px-2 text-[11px]"
                                  onClick={() => void handleInspectState(st.name)}
                                >
                                  JSON
                                </Button>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}

                      {inspectedRaw ? (
                        <div className="mt-3 space-y-1.5 rounded-md border border-zinc-800 bg-zinc-900 p-2">
                          <div className="flex items-center justify-between font-medium text-xs">
                            <span>{inspectedRaw.name}.json</span>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-6 px-1.5 text-[11px]"
                              onClick={() => setInspectedRaw(null)}
                            >
                              关闭
                            </Button>
                          </div>
                          <pre className="max-h-44 overflow-auto font-mono text-[10px] text-zinc-300">
                            {inspectedRaw.raw}
                          </pre>
                        </div>
                      ) : null}
                    </ScrollArea>
                  </TabsContent>

                  <TabsContent value="live" className="mt-2 min-h-0 flex-1 overflow-hidden">
                    <ScrollArea className="h-full pr-2">
                      {snapshot?.cookie_header ? (
                        <div className="mb-2 flex items-center justify-between gap-2 rounded border border-zinc-800 bg-zinc-900 p-2">
                          <span className="truncate font-mono text-[11px]">{snapshot.cookie_header}</span>
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-6 shrink-0 border-zinc-700 px-2 text-[11px]"
                            onClick={() => copyText(snapshot.cookie_header ?? "", "Cookie Header")}
                          >
                            复制
                          </Button>
                        </div>
                      ) : null}
                      <div className="space-y-1.5">
                        {cookies.map((c) => (
                          <div key={`${c.domain}:${c.name}`} className="rounded border border-zinc-800 p-2 text-[11px]">
                            <div className="flex items-center justify-between font-medium font-mono">
                              <span className="truncate">{c.name}</span>
                              <span className="text-[10px] text-zinc-500">{c.domain}</span>
                            </div>
                            <div className="mt-0.5 truncate font-mono text-zinc-400" title={c.value}>
                              {c.value}
                            </div>
                          </div>
                        ))}
                        {localEntries.map(([k, v]) => (
                          <div key={`ls:${k}`} className="rounded border border-zinc-800 p-2 text-[11px]">
                            <div className="font-medium font-mono text-blue-400">LS: {k}</div>
                            <div className="mt-0.5 truncate font-mono text-zinc-400" title={String(v)}>
                              {String(v)}
                            </div>
                          </div>
                        ))}
                      </div>
                    </ScrollArea>
                  </TabsContent>

                  <TabsContent value="import" className="mt-2 space-y-2.5">
                    <div className="space-y-1">
                      <Label htmlFor="imp-name" className="text-xs">
                        档案名称
                      </Label>
                      <Input
                        id="imp-name"
                        className="h-8 border-zinc-700 bg-zinc-900 text-xs"
                        placeholder="staging-user"
                        value={importName}
                        onChange={(e) => setImportName(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="imp-url" className="text-xs">
                        目标 URL（导入 Cookie 时必填）
                      </Label>
                      <Input
                        id="imp-url"
                        className="h-8 border-zinc-700 bg-zinc-900 text-xs"
                        placeholder="https://app.target.com"
                        value={importUrl}
                        onChange={(e) => setImportUrl(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="imp-cookie" className="text-xs">
                        Cookie 字符串（可选）
                      </Label>
                      <Textarea
                        id="imp-cookie"
                        rows={3}
                        className="border-zinc-700 bg-zinc-900 font-mono text-xs"
                        placeholder="sessionid=xyz; csrftoken=123"
                        value={importCookie}
                        onChange={(e) => setImportCookie(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="imp-json" className="text-xs">
                        或 Playwright storageState JSON
                      </Label>
                      <Textarea
                        id="imp-json"
                        rows={4}
                        className="border-zinc-700 bg-zinc-900 font-mono text-xs"
                        placeholder='{"cookies":[...],"origins":[]}'
                        value={importJson}
                        onChange={(e) => setImportJson(e.target.value)}
                      />
                    </div>
                    <Button size="sm" className="w-full" disabled={busy} onClick={() => void handleImportState()}>
                      <UploadIcon className="mr-1.5 size-3.5" />
                      导入档案
                    </Button>
                  </TabsContent>
                </Tabs>
              </div>
            </aside>
          ) : null}
        </div>
      </div>
    </div>
  );
}
