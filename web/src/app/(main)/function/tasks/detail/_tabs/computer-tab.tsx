"use client";

import * as React from "react";

import {
  ArrowLeftIcon,
  ArrowRightIcon,
  EyeIcon,
  GlobeIcon,
  HandIcon,
  KeyRoundIcon,
  LinkIcon,
  PlayIcon,
  RefreshCwIcon,
  RotateCwIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  WaypointsIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { ScrollArea } from "@/components/ui/scroll-area";
import { api, openAuthenticatedComputerWS } from "@/lib/api";
import { canDispatchComputerInput, normalizeComputerMode, scaleComputerCoords } from "@/lib/computer-browser";
import type { TaskBrowserState } from "@/lib/types";

const VIEWPORT_WIDTH = 1440;
const VIEWPORT_HEIGHT = 900;

export function ComputerTab({ taskId, active }: { taskId: string; active: boolean }) {
  const [state, setState] = React.useState<TaskBrowserState | null>(null);
  const [connected, setConnected] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [addressUrl, setAddressUrl] = React.useState("");
  const [launchUrl, setLaunchUrl] = React.useState("https://");
  const [showBurpConfig, setShowBurpConfig] = React.useState(false);
  const [burpProxyUrl, setBurpProxyUrl] = React.useState("");
  const [burpCACert, setBurpCACert] = React.useState("");
  const [hasFrame, setHasFrame] = React.useState(false);
  const [visible, setVisible] = React.useState(true);

  const canvasRef = React.useRef<HTMLCanvasElement | null>(null);
  const wsRef = React.useRef<WebSocket | null>(null);
  const addressEditingRef = React.useRef(false);
  const frameSizeRef = React.useRef({ width: VIEWPORT_WIDTH, height: VIEWPORT_HEIGHT });

  React.useEffect(() => {
    let alive = true;
    api
      .burpSettings()
      .then((b) => {
        if (!alive) return;
        const resolved = (b.effective_proxy_url || b.proxy_url || "").trim();
        if (resolved) setBurpProxyUrl((prev) => prev || resolved);
      })
      .catch(() => {
        /* ignore */
      });
    return () => {
      alive = false;
    };
  }, []);

  React.useEffect(() => {
    const onVis = () => setVisible(document.visibilityState === "visible");
    onVis();
    document.addEventListener("visibilitychange", onVis);
    return () => document.removeEventListener("visibilitychange", onVis);
  }, []);

  const refreshState = React.useCallback(async () => {
    if (!taskId) return;
    try {
      const next = await api.taskComputerState(taskId);
      setState(next);
      if (!addressEditingRef.current && next.current_url) {
        setAddressUrl(next.current_url);
      }
    } catch {
      // ignore transient state polling failures
    }
  }, [taskId]);

  React.useEffect(() => {
    if (!active) return;
    void refreshState();
  }, [active, refreshState]);

  React.useEffect(() => {
    if (!active || !visible || !taskId) {
      setConnected(false);
      wsRef.current = null;
      return;
    }

    let disposed = false;
    const closeWS = openAuthenticatedComputerWS(taskId, {
      onOpen: (ws) => {
        if (!disposed) {
          wsRef.current = ws;
          setConnected(true);
        }
      },
      onFrame: (blob) => {
        if (disposed) return;
        const canvas = canvasRef.current;
        if (!canvas) return;
        const ctx = canvas.getContext("2d");
        if (!ctx) return;
        if (typeof createImageBitmap === "function") {
          void createImageBitmap(blob)
            .then((bmp) => {
              if (!disposed) {
                if (canvas.width !== bmp.width || canvas.height !== bmp.height) {
                  canvas.width = bmp.width;
                  canvas.height = bmp.height;
                }
                frameSizeRef.current = { width: bmp.width, height: bmp.height };
                ctx.drawImage(bmp, 0, 0);
                setHasFrame(true);
              }
              bmp.close();
            })
            .catch(() => {
              /* ignore */
            });
        } else {
          const imgUrl = URL.createObjectURL(blob);
          const img = new Image();
          img.onload = () => {
            if (!disposed) {
              if (canvas.width !== img.naturalWidth || canvas.height !== img.naturalHeight) {
                canvas.width = img.naturalWidth;
                canvas.height = img.naturalHeight;
              }
              frameSizeRef.current = { width: img.naturalWidth, height: img.naturalHeight };
              ctx.drawImage(img, 0, 0);
              setHasFrame(true);
            }
            URL.revokeObjectURL(imgUrl);
          };
          img.src = imgUrl;
        }
      },
      onMessage: (msg) => {
        if (disposed) return;
        if (msg.type === "state" && msg.state) {
          setState(msg.state);
          if (!addressEditingRef.current && msg.state.current_url) {
            setAddressUrl(msg.state.current_url);
          }
        } else if (msg.type === "error" && msg.error) {
          toast.error(msg.error);
        }
      },
      onClose: () => {
        if (!disposed) {
          wsRef.current = null;
          setConnected(false);
        }
      },
      onAuthError: () => {
        if (!disposed) {
          toast.error("WebSocket 鉴权失败，请重新登录");
        }
      },
    });

    return () => {
      disposed = true;
      wsRef.current = null;
      setConnected(false);
      closeWS();
    };
  }, [active, visible, taskId]);

  const mode = normalizeComputerMode(state?.mode);
  const interactive = canDispatchComputerInput(mode, connected);

  const sendWS = (payload: Record<string, unknown>) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(JSON.stringify(payload));
  };

  const handleModeSwitch = async (nextMode: "watching" | "take_control") => {
    if (!taskId || busy) return;
    setBusy(true);
    try {
      const next = await api.taskComputerControl(taskId, {
        mode: nextMode,
        url: !state?.running && launchUrl !== "https://" ? launchUrl : undefined,
      });
      setState(next);
      toast.success(
        nextMode === "take_control"
          ? "Take control 已开启（已暂停 Agent 浏览器动作，可处理验证码/登录）"
          : "Watching 已恢复（认证态已同步，Agent 继续自动化）",
      );
    } catch (e) {
      toast.error(`切换模式失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleSyncAuth = async () => {
    if (!taskId || busy) return;
    setBusy(true);
    try {
      const next = await api.taskComputerSync(taskId);
      setState(next);
      toast.success(`已同步认证状态（${next.cookie_count} Cookies · ${next.jwt_count} JWT）`);
    } catch (e) {
      toast.error(`同步失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleOpenTarget = async () => {
    const clean = launchUrl.trim();
    if (!clean || clean === "https://") {
      toast.error("请输入范围内的目标 URL");
      return;
    }
    setBusy(true);
    try {
      const next = await api.taskComputerOpen(taskId, clean);
      setState(next);
      setAddressUrl(next.current_url || clean);
      toast.success("任务共享浏览器已导航至目标页面");
    } catch (e) {
      toast.error(`打开失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleBurpChain = async (enabled: boolean) => {
    setBusy(true);
    try {
      const res = await api.taskComputerBurpChain(taskId, {
        enabled,
        proxy_url: enabled ? burpProxyUrl.trim() : undefined,
        ca_cert: enabled && burpCACert.trim() ? burpCACert.trim() : undefined,
      });
      await refreshState();
      toast.success(res.proxy_chained ? `已链式转发至上游 Burp (${res.upstream_proxy})` : "已关闭上游 Burp 链式转发");
      setShowBurpConfig(false);
    } catch (e) {
      toast.error(`代理链配置失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleResolveChallenge = async (action: "solved" | "skipped") => {
    const ch = state?.pending_challenge;
    if (!taskId || !ch || busy) return;
    setBusy(true);
    try {
      const next = await api.taskComputerResolveChallenge(taskId, {
        challenge_id: ch.challenge_id,
        action,
      });
      setState(next);
      toast.success(
        action === "solved"
          ? `已同步浏览凭据并恢复 ${ch.worker_role || "worker"} 继续执行`
          : `已跳过验证并通知 ${ch.worker_role || "worker"} 继续`,
      );
    } catch (e) {
      toast.error(`操作失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const dispatchPointer = (cmd: "mouse_down" | "mouse_up" | "mouse_move", e: React.MouseEvent<HTMLCanvasElement>) => {
    if (!interactive) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const pt = scaleComputerCoords(e.clientX, e.clientY, canvas.getBoundingClientRect(), frameSizeRef.current);
    let btn: "left" | "middle" | "right" = "left";
    if (e.button === 2) btn = "right";
    else if (e.button === 1) btn = "middle";
    sendWS({ cmd, x: pt.x, y: pt.y, button: btn, buttons: e.buttons ?? 0, click_count: e.detail || 1 });
  };

  const dispatchWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    if (!interactive) return;
    e.preventDefault();
    const canvas = canvasRef.current;
    if (!canvas) return;
    const pt = scaleComputerCoords(e.clientX, e.clientY, canvas.getBoundingClientRect(), frameSizeRef.current);
    sendWS({ cmd: "mouse_wheel", x: pt.x, y: pt.y, delta_x: e.deltaX, delta_y: e.deltaY });
  };

  const dispatchKey = (cmd: "key_down" | "key_up", e: React.KeyboardEvent<HTMLCanvasElement>) => {
    if (!interactive) return;
    // Allow Ctrl+V / Cmd+V to reach the browser's native onPaste handler so clipboard text is sent via insert_text.
    if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === "v") {
      return;
    }
    e.preventDefault();
    const mods = (e.altKey ? 1 : 0) | (e.ctrlKey ? 2 : 0) | (e.metaKey ? 4 : 0) | (e.shiftKey ? 8 : 0);
    const text = cmd === "key_down" && e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey ? e.key : "";
    sendWS({
      cmd,
      key: e.key,
      code: e.code,
      text,
      modifiers: mods,
      key_code: e.keyCode || 0,
    });
  };

  const handlePaste = (e: React.ClipboardEvent<HTMLCanvasElement>) => {
    if (!interactive) return;
    const txt = e.clipboardData?.getData("text");
    if (txt) {
      e.preventDefault();
      sendWS({ cmd: "insert_text", text: txt });
    }
  };

  return (
    <div className="space-y-4">
      {state?.pending_challenge && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/60 bg-amber-500/10 px-4 py-3 text-xs">
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex items-center gap-2 font-semibold text-amber-700 dark:text-amber-300">
              <ShieldAlertIcon className="size-4 shrink-0" />
              <span>
                {state.pending_challenge.worker_role || "worker"} 请求人工处理人机验证 / 登录（
                {state.pending_challenge.challenge_type}）
              </span>
            </div>
            <p className="truncate font-mono text-[11px] text-muted-foreground">
              {state.pending_challenge.url}
              {state.pending_challenge.reason ? ` · ${state.pending_challenge.reason}` : ""}
            </p>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <Button
              type="button"
              size="sm"
              disabled={busy}
              onClick={() => void handleResolveChallenge("solved")}
              className="h-7 gap-1 text-xs"
            >
              <PlayIcon className="size-3" />
              Solved — Resume {state.pending_challenge.worker_role || "Worker"}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={() => void handleResolveChallenge("skipped")}
              className="h-7 text-xs"
            >
              Skip
            </Button>
          </div>
        </div>
      )}
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_22rem]">
        {/* Main browser window card */}
        <Card className="overflow-hidden">
          <CardHeader className="gap-3 border-b bg-muted/30 py-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <div className="inline-flex rounded-md border bg-background p-0.5">
                  <Button
                    type="button"
                    size="sm"
                    variant={mode === "watching" ? "default" : "ghost"}
                    disabled={busy}
                    onClick={() => void handleModeSwitch("watching")}
                    className="h-7 gap-1.5 px-2.5 text-xs"
                  >
                    <EyeIcon className="size-3.5" />
                    Watching
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant={mode === "take_control" ? "destructive" : "ghost"}
                    disabled={busy}
                    onClick={() => void handleModeSwitch("take_control")}
                    className="h-7 gap-1.5 px-2.5 text-xs"
                  >
                    <HandIcon className="size-3.5" />
                    Take control
                  </Button>
                </div>
                <Badge variant={connected && state?.screencast_active ? "default" : "outline"} className="text-[11px]">
                  {(() => {
                    if (!connected) return "Idle (0 FPS)";
                    return state?.screencast_active ? "Live CDP" : "Connected";
                  })()}
                </Badge>
                {mode === "take_control" && (state?.auto_release_remaining_sec ?? 0) > 0 && (
                  <Badge variant="secondary" className="text-[11px]">
                    空闲自动交还 {state?.auto_release_remaining_sec}s
                  </Badge>
                )}
                {state?.proxy_chained && (
                  <Badge variant="outline" className="gap-1 border-amber-500/40 text-[11px] text-amber-600">
                    <LinkIcon className="size-3" />
                    MITM → {state.upstream_proxy}
                  </Badge>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                {mode === "take_control" && (
                  <Button
                    type="button"
                    size="sm"
                    variant="default"
                    disabled={busy}
                    onClick={() => void handleModeSwitch("watching")}
                    className="h-7 gap-1 text-xs"
                  >
                    <PlayIcon className="size-3" />
                    Resume Agent
                  </Button>
                )}
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={busy || !state?.running}
                  onClick={() => void handleSyncAuth()}
                  className="h-7 gap-1 text-xs"
                >
                  <KeyRoundIcon className="size-3" />
                  同步认证
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setShowBurpConfig((v) => !v)}
                  className="h-7 gap-1 text-xs"
                >
                  <ShieldCheckIcon className="size-3" />
                  Burp 链式代理
                </Button>
              </div>
            </div>

            {showBurpConfig && (
              <div className="flex flex-wrap items-end gap-2 rounded-md border bg-background p-2.5 text-xs">
                <div className="min-w-44 flex-1 space-y-1">
                  <span className="text-muted-foreground">上游 Burp Proxy URL</span>
                  <Input
                    value={burpProxyUrl}
                    onChange={(e) => setBurpProxyUrl(e.target.value)}
                    placeholder="自动从 Burp 设置加载（如 http://127.0.0.1:8080）"
                    className="h-7 text-xs"
                  />
                </div>
                <div className="min-w-44 flex-1 space-y-1">
                  <span className="text-muted-foreground">可选 Burp CA PEM 路径</span>
                  <Input
                    value={burpCACert}
                    onChange={(e) => setBurpCACert(e.target.value)}
                    placeholder="/path/to/burp-ca.pem"
                    className="h-7 text-xs"
                  />
                </div>
                <Button
                  type="button"
                  size="sm"
                  className="h-7 text-xs"
                  disabled={busy}
                  onClick={() => void handleBurpChain(true)}
                >
                  启用转发
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="h-7 text-xs"
                  disabled={busy}
                  onClick={() => void handleBurpChain(false)}
                >
                  关闭
                </Button>
              </div>
            )}

            {/* Browser Tabs strip (including OAuth popups) */}
            {state?.tabs && state.tabs.length > 0 && (
              <div className="flex flex-wrap items-center gap-1">
                {state.tabs.map((tab) => (
                  <button
                    key={tab.target_id}
                    type="button"
                    onClick={() => sendWS({ cmd: "switch_tab", target_id: tab.target_id })}
                    className={`flex max-w-52 items-center gap-1.5 rounded border px-2 py-0.5 text-xs transition ${
                      tab.active
                        ? "border-primary bg-primary/10 font-medium text-foreground"
                        : "border-border bg-background text-muted-foreground hover:text-foreground"
                    }`}
                    title={tab.url}
                  >
                    <GlobeIcon className="size-3 shrink-0" />
                    <span className="truncate">{tab.title || tab.url || "New Tab"}</span>
                    {tab.opener_id && (
                      <Badge variant="outline" className="h-4 px-1 text-[9px]">
                        Popup
                      </Badge>
                    )}
                  </button>
                ))}
              </div>
            )}

            {/* Navigation bar */}
            <div className="flex items-center gap-1.5">
              <Button
                type="button"
                size="icon-sm"
                variant="outline"
                disabled={!interactive}
                onClick={() => sendWS({ cmd: "back" })}
                aria-label="后退"
                className="size-7"
              >
                <ArrowLeftIcon className="size-3.5" />
              </Button>
              <Button
                type="button"
                size="icon-sm"
                variant="outline"
                disabled={!interactive}
                onClick={() => sendWS({ cmd: "forward" })}
                aria-label="前进"
                className="size-7"
              >
                <ArrowRightIcon className="size-3.5" />
              </Button>
              <Button
                type="button"
                size="icon-sm"
                variant="outline"
                disabled={!interactive}
                onClick={() => sendWS({ cmd: "reload" })}
                aria-label="刷新"
                className="size-7"
              >
                <RotateCwIcon className="size-3.5" />
              </Button>
              <form
                className="flex flex-1 items-center gap-1.5"
                onSubmit={(e) => {
                  e.preventDefault();
                  addressEditingRef.current = false;
                  if (interactive) {
                    sendWS({ cmd: "goto", url: addressUrl });
                  } else {
                    setLaunchUrl(addressUrl);
                    void handleOpenTarget();
                  }
                }}
              >
                <Input
                  value={addressUrl}
                  onFocus={() => {
                    addressEditingRef.current = true;
                  }}
                  onBlur={() => {
                    addressEditingRef.current = false;
                  }}
                  onChange={(e) => setAddressUrl(e.target.value)}
                  readOnly={!interactive && Boolean(state?.running)}
                  placeholder="https://target.example.com"
                  className="h-7 font-mono text-xs"
                />
                {!state?.running && (
                  <Button
                    type="button"
                    size="sm"
                    className="h-7 text-xs"
                    disabled={busy}
                    onClick={() => void handleOpenTarget()}
                  >
                    打开目标
                  </Button>
                )}
              </form>
            </div>
          </CardHeader>

          <CardContent className="relative bg-neutral-950 p-0">
            {!hasFrame && (
              <div className="flex h-[32rem] flex-col items-center justify-center gap-3 p-6 text-center text-neutral-400 text-xs">
                <GlobeIcon className="size-8 opacity-60" />
                <p>
                  {connected
                    ? "正在等待首个实时 CDP 画面帧…"
                    : "打开 Computer 标签页即按需启动实时 CDP 视频流；切走后自动降为 0 FPS，不消耗无头扫描性能。"}
                </p>
                <div className="flex items-center gap-2">
                  <Input
                    value={launchUrl}
                    onChange={(e) => setLaunchUrl(e.target.value)}
                    placeholder="https://target.example.com"
                    className="h-8 w-64 border-neutral-700 bg-neutral-900 font-mono text-neutral-100 text-xs"
                  />
                  <Button type="button" size="sm" onClick={() => void handleOpenTarget()} disabled={busy}>
                    启动共享浏览器
                  </Button>
                </div>
              </div>
            )}
            <canvas
              ref={canvasRef}
              tabIndex={0}
              onContextMenu={(e) => {
                if (interactive) e.preventDefault();
              }}
              onMouseDown={(e) => {
                canvasRef.current?.focus();
                dispatchPointer("mouse_down", e);
              }}
              onMouseUp={(e) => dispatchPointer("mouse_up", e)}
              onMouseMove={(e) => dispatchPointer("mouse_move", e)}
              onWheel={dispatchWheel}
              onKeyDown={(e) => dispatchKey("key_down", e)}
              onKeyUp={(e) => dispatchKey("key_up", e)}
              onPaste={handlePaste}
              className={`block w-full bg-black outline-none ${hasFrame ? "" : "hidden"} ${
                interactive ? "cursor-crosshair" : "cursor-not-allowed"
              }`}
            />
            {hasFrame && mode === "watching" && (
              <div className="pointer-events-none absolute right-3 bottom-3 rounded-md border border-emerald-500/30 bg-black/70 px-2.5 py-1 text-[11px] text-emerald-300 backdrop-blur">
                Watching（只读观察中 · 点 Take control 可接管操作）
              </div>
            )}
          </CardContent>
        </Card>

        {/* Right telemetry card: auto-harvested endpoints, masked auth tokens & actions */}
        <Card>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardTitle className="flex items-center gap-1.5 text-sm">
                <WaypointsIcon className="size-4 text-sky-500" />
                实时发现与状态
              </CardTitle>
              <Button
                type="button"
                size="icon-sm"
                variant="ghost"
                onClick={() => void refreshState()}
                className="size-7"
              >
                <RefreshCwIcon className="size-3.5" />
              </Button>
            </div>
            <CardDescription className="text-xs">
              范围内的人工点击与页面表单会自动馈入 AssetStore、CRSRuntime 与 API FuzzBrain。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="rounded-md border p-2">
                <div className="font-semibold text-base">{state?.discovered_endpoints_count ?? 0}</div>
                <div className="text-[11px] text-muted-foreground">发现端点</div>
              </div>
              <div className="rounded-md border p-2">
                <div className="font-semibold text-base">{state?.cookie_count ?? 0}</div>
                <div className="text-[11px] text-muted-foreground">Cookies</div>
              </div>
              <div className="rounded-md border p-2">
                <div className="font-semibold text-base">{state?.jwt_count ?? 0}</div>
                <div className="text-[11px] text-muted-foreground">JWT/Tokens</div>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="font-medium text-xs">已提取认证凭据（脱敏预览）</div>
              <ScrollArea className="h-24 rounded-md border p-2">
                {state?.recent_auth && state.recent_auth.length > 0 ? (
                  <div className="space-y-1.5 text-[11px]">
                    {(() => {
                      const counts = new Map<string, number>();
                      return [...state.recent_auth].reverse().map((a) => {
                        const base = `${a.ts}-${a.header}-${a.masked_preview}`;
                        const n = (counts.get(base) ?? 0) + 1;
                        counts.set(base, n);
                        return (
                          <div key={`${base}#${n}`} className="flex items-center justify-between gap-2 font-mono">
                            <span className="truncate font-semibold">{a.header}</span>
                            <span className="truncate text-muted-foreground">{a.masked_preview}</span>
                          </div>
                        );
                      });
                    })()}
                  </div>
                ) : (
                  <div className="text-[11px] text-muted-foreground">
                    暂无新捕获令牌（点 Take control 完成登录后自动同步）
                  </div>
                )}
              </ScrollArea>
            </div>

            <div className="space-y-1.5">
              <div className="font-medium text-xs">自动收获端点与表单（{state?.recent_endpoints?.length ?? 0}）</div>
              <ScrollArea className="h-44 rounded-md border p-2">
                {state?.recent_endpoints && state.recent_endpoints.length > 0 ? (
                  <div className="space-y-2 text-[11px]">
                    {(() => {
                      const counts = new Map<string, number>();
                      return [...state.recent_endpoints].reverse().map((ep) => {
                        const base = `${ep.ts}-${ep.method}-${ep.url}`;
                        const n = (counts.get(base) ?? 0) + 1;
                        counts.set(base, n);
                        return (
                          <div key={`${base}#${n}`} className="space-y-0.5 border-b pb-1.5 last:border-b-0">
                            <div className="flex items-center gap-1.5 font-mono">
                              <Badge variant="secondary" className="h-4 px-1 text-[10px]">
                                {ep.method}
                              </Badge>
                              <span className="truncate">{ep.url}</span>
                            </div>
                            <div className="flex flex-wrap gap-1 text-[10px] text-muted-foreground">
                              <span>{ep.source}</span>
                              {ep.params && ep.params.length > 0 && (
                                <span>· 参数: {ep.params.slice(0, 5).join(", ")}</span>
                              )}
                            </div>
                          </div>
                        );
                      });
                    })()}
                  </div>
                ) : (
                  <div className="text-[11px] text-muted-foreground">范围内网络请求与表单将在浏览时实时显示</div>
                )}
              </ScrollArea>
            </div>

            <div className="space-y-1.5">
              <div className="font-medium text-xs">浏览器控制轨迹</div>
              <ScrollArea className="h-32 rounded-md border p-2">
                {state?.recent_actions && state.recent_actions.length > 0 ? (
                  <div className="space-y-1 text-[11px]">
                    {(() => {
                      const counts = new Map<string, number>();
                      return [...state.recent_actions].reverse().map((act) => {
                        const base = `${act.ts}-${act.actor}-${act.action}-${act.detail ?? ""}`;
                        const n = (counts.get(base) ?? 0) + 1;
                        counts.set(base, n);
                        return (
                          <div key={`${base}#${n}`} className="truncate font-mono">
                            <span className="text-muted-foreground">[{act.ts}]</span>{" "}
                            <span className="font-semibold">{act.actor}</span>: {act.action}
                            {act.detail ? ` (${act.detail})` : ""}
                          </div>
                        );
                      });
                    })()}
                  </div>
                ) : (
                  <div className="text-[11px] text-muted-foreground">等待操作事件…</div>
                )}
              </ScrollArea>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
