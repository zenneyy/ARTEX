"use client";

import * as React from "react";

import {
  BrainIcon,
  ChevronDownIcon,
  EyeIcon,
  EyeOffIcon,
  ImageIcon,
  Loader2Icon,
  PlugZapIcon,
  RefreshCwIcon,
  SaveIcon,
  SparklesIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useConfirm } from "@/components/ui/confirm-dialog";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  LLMContextProbeResult,
  LLMModelLiveMeta,
  LLMProfile,
  LLMRetryOverride,
  LLMThinkingProbeResult,
  LLMURLHint,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { ProfileRetryFields, ZERO_OVERRIDE } from "./retry";
import {
  CUSTOM_UA,
  EFFORT_LEVELS,
  MAX_TOKENS_FIELDS,
  MAX_TOKENS_FIELD_HINTS,
  NONE,
  THINKING_TYPES,
  UA_BROWSER_PRESETS,
  UA_PRESETS,
  UA_TOOL_PRESETS,
  fromStore,
  humanizeTestError,
  toStore,
} from "./shared";

const FORMAT_LABELS: Record<string, string> = {
  anthropic: "Anthropic 协议",
  openai: "OpenAI (Chat Completions)",
  "openai-responses": "OpenAI (Responses API)",
};

const FORMAT_OPTIONS: { value: "anthropic" | "openai" | "openai-responses"; label: string }[] = [
  { value: "anthropic", label: "Anthropic 协议" },
  { value: "openai", label: "OpenAI (Chat Completions)" },
  { value: "openai-responses", label: "OpenAI (Responses API)" },
];

// 视觉三态：存库 ''=自动，UI 用 NONE 哨兵；on/off 原样。
const VISION_MODES: { value: string; label: string }[] = [
  { value: NONE, label: "自动（/models 元数据 + 模型名 + 实测）" },
  { value: "on", label: "支持图片输入" },
  { value: "off", label: "仅文本（不发图片）" },
];

// 结论来源文案：让用户知道「支持/不支持」是实测、接口元数据、用户指定还是推断。
const VISION_SOURCE_LABELS: Record<string, string> = {
  profile: "用户指定",
  probe: "实时实测（Ping Vision）",
  models_api: "/models 接口元数据",
  preset: "模型库记录",
  name: "模型名推断",
  default: "默认（未识别为视觉模型）",
};

function initialSnapshotFor(p: LLMProfile | null): string {
  return JSON.stringify({
    name: p?.name ?? "",
    format: p?.format === "anthropic" ? "anthropic" : p?.format === "openai-responses" ? "openai-responses" : "openai",
    model: p?.model ?? "",
    baseUrl: p?.base_url ?? "",
    proxy: p?.proxy ?? "",
    apiKey: "",
    cw: String(p?.context_window_k ?? 0),
    rps: String(p?.rate_per_second ?? 0),
    rpm: String(p?.rate_per_minute ?? 0),
    thinkingType: fromStore(p?.thinking_type),
    effort: fromStore(p?.reasoning_effort),
    priority: String(p?.priority ?? 0),
    poolExclude: p?.pool_exclude ?? false,
    streaming: p?.streaming ?? true,
    maxTokens: String(p?.max_tokens ?? 0),
    maxTokensField: fromStore(p?.max_tokens_field),
    sessionHeaderKey: p?.session_header_key ?? "",
    userAgent: p?.user_agent ?? "",
    retry: p?.retry ?? ZERO_OVERRIDE,
    presetId: p?.preset_id ?? "",
    prompt: p?.prompt ?? "",
    promptMode: p?.prompt_mode || "prepend",
    promptApplyInherited: !!p?.prompt_apply_inherited,
    visionMode: fromStore(p?.vision_mode),
  });
}

export function ProfileSheet({
  profile,
  open,
  onOpenChange,
  onSaved,
  promptMaxRunes = 0,
}: {
  profile: LLMProfile | null; // null = 新建（单页手动配置，不预设 32 家卡片）
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onSaved: (id: string) => void;
  // 独立提示词上限，由后端经 /llm/profiles 下发；0 = 未知，此时不做客户端预校验，
  // 保存失败直接显示后端的报错文案（文案里的数字同样来自后端常量）。
  promptMaxRunes?: number;
}) {
  const isNew = !profile?.id;
  const confirm = useConfirm();
  // ── 核心字段 ──
  const [name, setName] = React.useState("");
  const [format, setFormat] = React.useState<"anthropic" | "openai" | "openai-responses">("openai");
  const [model, setModel] = React.useState("");
  const [baseUrl, setBaseUrl] = React.useState("");
  const [proxy, setProxy] = React.useState("");
  const [apiKey, setApiKey] = React.useState("");
  const [keyHint, setKeyHint] = React.useState("");
  const [cw, setCw] = React.useState("0"); // 上下文窗口(K tokens)
  const [cwTouched, setCwTouched] = React.useState(false);
  const [contextProbeResult, setContextProbeResult] = React.useState<LLMContextProbeResult | null>(null);
  const [probingContext, setProbingContext] = React.useState(false);
  const [mtfTouched, setMtfTouched] = React.useState(false);
  const [maxTokensTouched, setMaxTokensTouched] = React.useState(false); // 用户手动改过就不再被自动推断覆盖
  const [presetIdStore, setPresetIdStore] = React.useState("");
  // ── 高级字段（新建与编辑共用） ──
  const [rps, setRps] = React.useState("0");
  const [rpm, setRpm] = React.useState("0");
  const [thinkingType, setThinkingType] = React.useState(NONE);
  const [effort, setEffort] = React.useState(NONE);
  const [thinkingProbeResult, setThinkingProbeResult] = React.useState<LLMThinkingProbeResult | null>(null);
  const [probingThinking, setProbingThinking] = React.useState(false);
  const [priority, setPriority] = React.useState("0");
  const [poolExclude, setPoolExclude] = React.useState(false);
  const [streaming, setStreaming] = React.useState(true);
  const [maxTokens, setMaxTokens] = React.useState("0");
  const [maxTokensField, setMaxTokensField] = React.useState(NONE);
  const [sessionHeaderKey, setSessionHeaderKey] = React.useState("");
  const [userAgent, setUserAgent] = React.useState("");
  const [retry, setRetry] = React.useState<LLMRetryOverride>(ZERO_OVERRIDE);
  // 视觉：三态 + 实时「测试视觉」结果 + 模型元数据推断（自动档即时结论）。
  const [visionMode, setVisionMode] = React.useState(NONE);
  const [modelVision, setModelVision] = React.useState<{ vision: boolean; source: string } | null>(null);
  const [probeVerdict, setProbeVerdict] = React.useState<{ ok: boolean; reply?: string; unsupported?: boolean } | null>(null);
  const [probing, setProbing] = React.useState(false);
  // Base URL 失焦提示 + 协议建议（本地归一，不发网络请求）。
  const [urlHint, setUrlHint] = React.useState<LLMURLHint | null>(null);
  const [advOpen, setAdvOpen] = React.useState(false);
  // ── 独立提示词（本配置） ──
  const [prompt, setPrompt] = React.useState("");
  const [promptMode, setPromptMode] = React.useState("prepend");
  const [promptApplyInherited, setPromptApplyInherited] = React.useState(false);
  const [promptOpen, setPromptOpen] = React.useState(false);
  const [boundAgents, setBoundAgents] = React.useState<string[]>([]);
  // 「影响面」是否已知：loading / error 时一律不能把它当成 0。
  const [agentsLoad, setAgentsLoad] = React.useState<"loading" | "ready" | "error">("loading");
  const [unboundAgents, setUnboundAgents] = React.useState<string[]>([]);
  // ── 模型列表（直接从 /models 接口拉取，含 context_k 与 vision 元数据） ──
  const [models, setModels] = React.useState<string[]>([]);
  const [modelInfoMap, setModelInfoMap] = React.useState<Record<string, LLMModelLiveMeta>>({});
  const [loadingModels, setLoadingModels] = React.useState(false);
  const [modelsOpen, setModelsOpen] = React.useState(false);
  // ── 保存/测试 ──
  const [saveAndActivate, setSaveAndActivate] = React.useState(true);
  const [testing, setTesting] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [showKey, setShowKey] = React.useState(false);
  // ── 草稿关闭确认 ──
  const [confirmClose, setConfirmClose] = React.useState(false);
  const initialRef = React.useRef("");

  const profileId = profile?.id ? Number(profile.id) : undefined;
  const uaPresetValue = UA_PRESETS.find((p) => p.ua === userAgent)?.value ?? CUSTOM_UA;
  const normBaseCmp = (u: string) => u.trim().replace(/\/+$/, "").toLowerCase();
  const storedCredEndpointMismatch = Boolean(
    profileId &&
      !apiKey.trim() &&
      (normBaseCmp(baseUrl) !== normBaseCmp(profile?.base_url ?? "") || proxy.trim() !== (profile?.proxy ?? "").trim()),
  );

  const coreSnapshot = () =>
    JSON.stringify({
      name, format, model, baseUrl, proxy, apiKey, cw, rps, rpm, thinkingType, effort,
      priority, poolExclude, streaming, maxTokens, maxTokensField, sessionHeaderKey, userAgent,
      retry, presetId: presetIdStore, prompt, promptMode, promptApplyInherited, visionMode,
    });
  const dirty = open && coreSnapshot() !== initialRef.current;
  // 与后端同一口径：先 CRLF→LF、去尾部空白，再按码点计数。否则行尾多打一个空格
  // 就会让前端提前拦下一个后端本可接受的提示词。
  const promptNormalized = prompt.replace(/\r\n/g, "\n").replace(/[ \t\r\n]+$/, "");
  const promptChars = Array.from(promptNormalized).length;
  const promptTooLong = promptMaxRunes > 0 && promptChars > promptMaxRunes;

  // ── 默认提示词的影响面（保存确认与常驻标签共用）──
  // 显式绑定的 Agent 总受影响；本配置是全局激活且继承开关打开时，未绑定的
  // Agent 也会在运行时落到本配置。已经用 (Agent × 本配置) 覆盖/关闭的 Agent
  // 不受默认层改动影响，单独列出，避免「影响了谁」被高估。
  const promptOverrideRefs = profile?.prompt_overrides ?? [];
  const overriddenAgents = new Set(promptOverrideRefs.map((r) => r.agent_key));
  const inheritors = profile?.is_default && promptApplyInherited ? unboundAgents : [];
  const defaultAffected = Array.from(new Set([...boundAgents, ...inheritors]))
    .filter((k) => !overriddenAgents.has(k))
    .sort();
  const agentListText = (list: string[], max = 8) =>
    list.length > max ? `${list.slice(0, max).join("、")} 等 ${list.length} 个` : list.join("、");
  const promptChanged =
    !isNew &&
    !!profile &&
    ((profile.prompt ?? "") !== prompt ||
      (profile.prompt_mode ?? "") !== (prompt.trim() ? promptMode : "") ||
      !!profile.prompt_apply_inherited !== (prompt.trim() ? promptApplyInherited : false));

  // 每次打开重灌表单（单页手动配置，无 32 家预设向导）。
  React.useEffect(() => {
    if (!open) return;
    const p = profile;
    setName(p?.name ?? "");
    setFormat(
      p?.format === "anthropic"
        ? "anthropic"
        : p?.format === "openai-responses"
          ? "openai-responses"
          : "openai",
    );
    setModel(p?.model ?? "");
    setBaseUrl(p?.base_url ?? "");
    setProxy(p?.proxy ?? "");
    setCw(String(p?.context_window_k ?? 0));
    setCwTouched(false);
    setContextProbeResult(null);
    setPresetIdStore(p?.preset_id ?? "");
    setRps(String(p?.rate_per_second ?? 0));
    setRpm(String(p?.rate_per_minute ?? 0));
    setThinkingType(fromStore(p?.thinking_type));
    setEffort(fromStore(p?.reasoning_effort));
    setThinkingProbeResult(null);
    setPriority(String(p?.priority ?? 0));
    setPoolExclude(p?.pool_exclude ?? false);
    setStreaming(p?.streaming ?? true);
    setMaxTokens(String(p?.max_tokens ?? 0));
    setMaxTokensTouched(false);
    setMaxTokensField(fromStore(p?.max_tokens_field));
    setMtfTouched(false);
    setSessionHeaderKey(p?.session_header_key ?? "");
    setUserAgent(p?.user_agent ?? "");
    setRetry(p?.retry ?? ZERO_OVERRIDE);
    setVisionMode(fromStore(p?.vision_mode));
    setModelVision(null);
    setProbeVerdict(null);
    setUrlHint(null);
    setApiKey("");
    setKeyHint(p?.api_key_hint ?? "");
    setPrompt(p?.prompt ?? "");
    setPromptMode(p?.prompt_mode || "prepend");
    setPromptApplyInherited(!!p?.prompt_apply_inherited);
    setPromptOpen(!!p?.prompt?.trim());
    setBoundAgents([]);
    setUnboundAgents([]);
    setAgentsLoad("loading");
    if (profile?.id) {
      const pid = Number(profile.id);
      api
        .agents()
        .then((as) => {
          setBoundAgents(as.filter((a) => a.llm_profile_id === pid).map((a) => a.key));
          setUnboundAgents(as.filter((a) => a.llm_profile_id !== pid).map((a) => a.key));
          setAgentsLoad("ready");
        })
        .catch(() => setAgentsLoad("error"));
    } else {
      setAgentsLoad("ready");
    }
    setModels([]);
    setModelInfoMap({});
    setModelsOpen(false);
    setSaveAndActivate(true);
    setAdvOpen(false);
    initialRef.current = initialSnapshotFor(p);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, profile]);

  const handleClose = (o: boolean) => {
    if (!o && dirty) {
      setConfirmClose(true);
      return;
    }
    onOpenChange(o);
  };

  // ── 模型列表：直接从 /models 接口拉取，附带 context_k 与 vision 实时元数据 ──
  async function loadModels() {
    if (loadingModels) return;
    if (storedCredEndpointMismatch) {
      toast.error("Base URL 或代理已修改，请先保存配置或输入 API Key 再拉取模型");
      return;
    }
    setLoadingModels(true);
    setModels([]);
    setModelInfoMap({});
    try {
      const r = await api.fetchLLMModels(format, baseUrl, apiKey, proxy, profileId, userAgent.trim());
      if (r.ok && r.models && r.models.length > 0) {
        setModels(r.models);
        const infoMap = r.model_info ?? {};
        setModelInfoMap(infoMap);
        setModelsOpen(true);
        // 若当前已经填了模型名，立即同步它的实时元数据（context 与 vision）
        const cur = model.trim();
        if (cur) {
          applyLiveMetaIfPresent(cur, infoMap);
        }
        toast.success(`已从接口加载 ${r.models.length} 个模型`);
      } else {
        toast.error(`加载模型失败：${r.error ?? "未获取到模型"}；可直接手动填写模型名`);
      }
    } catch (e) {
      toast.error(`加载模型出错：${(e as Error).message}；可直接手动填写模型名`);
    } finally {
      setLoadingModels(false);
    }
  }

  function applyLiveMetaIfPresent(id: string, infoMap: Record<string, LLMModelLiveMeta>): { hasCtx: boolean; hasVision: boolean } {
    const clean = id.trim();
    const low = clean.toLowerCase();
    const live =
      infoMap[clean] ??
      Object.entries(infoMap).find(([k]) => k.toLowerCase() === low)?.[1];
    if (!live) return { hasCtx: false, hasVision: false };
    let hasCtx = false;
    let hasVision = false;
    if (!cwTouched && (live.context_k ?? 0) > 0) {
      setCw(String(live.context_k));
      setContextProbeResult({
        ok: true,
        context_k: live.context_k,
        exact_tokens: live.context_tokens,
        source: "models_api",
        detail: live.context_tokens ? `/models 接口声明 ${live.context_tokens} tokens` : "/models 接口元数据",
      });
      hasCtx = true;
    }
    if (typeof live.vision === "boolean") {
      setModelVision({ vision: live.vision, source: "models_api" });
      hasVision = true;
    }
    if (!maxTokensTouched && (live.max_output_k ?? 0) > 0) {
      setMaxTokens((prev) => (Number(prev) > 0 ? prev : String((live.max_output_k ?? 0) * 1024)));
    }
    return { hasCtx, hasVision };
  }

  // 模型参数自动补全：优先用在线 /models 实时元数据，其次回退后端知识库与模型名推断；绝不覆盖用户手改。
  async function inferModelMeta(m: string, fmt: string = format) {
    const id = m.trim();
    if (!id) return;
    const liveApplied = applyLiveMetaIfPresent(id, modelInfoMap);
    try {
      const meta = await api.llmModelMeta(id, fmt);
      if (!cwTouched && !liveApplied.hasCtx && meta.context_k > 0) {
        setCw(String(meta.context_k));
      }
      if (!maxTokensTouched && (meta.max_tokens ?? 0) > 0) {
        setMaxTokens((prev) => (Number(prev) > 0 ? prev : String(meta.max_tokens)));
      }
      if (!mtfTouched && fmt === "openai" && meta.max_tokens_field) {
        setMaxTokensField(fromStore(meta.max_tokens_field));
      }
      if (!liveApplied.hasVision) {
        setModelVision({ vision: !!meta.vision, source: meta.vision_source ?? "default" });
      }
    } catch {
      /* 推断失败静默：不影响手填 */
    }
  }

  async function pickModel(m: string) {
    setModel(m);
    setModelsOpen(false);
    setProbeVerdict(null);
    setContextProbeResult(null);
    setThinkingProbeResult(null);
    await inferModelMeta(m);
  }

  async function pingThinking() {
    if (probingThinking) return;
    if (!model.trim()) {
      toast.error("请先填写模型名再 Ping 思考");
      return;
    }
    if (!apiKey.trim() && !profileId) {
      toast.error("请先填写 API Key 再 Ping 思考");
      return;
    }
    if (storedCredEndpointMismatch) {
      toast.error("Base URL 或代理已修改，请先保存配置或输入 API Key 再 Ping 思考");
      return;
    }
    setProbingThinking(true);
    try {
      const r = await api.llmThinkingProbe({
        profile_id: profileId,
        provider: format,
        model: model.trim(),
        base_url: baseUrl.trim(),
        api_key: apiKey,
        proxy: proxy.trim(),
        thinking_type: toStore(thinkingType),
        reasoning_effort: toStore(effort),
        streaming,
        session_header_key: sessionHeaderKey.trim(),
        user_agent: userAgent.trim(),
      });
      setThinkingProbeResult(r);
      if (r.ok) {
        const tok = r.reasoning_tokens ? ` · ${r.reasoning_tokens} reasoning tokens` : "";
        toast.success(`思考已验证开启（${r.thinking_mode}${tok} · ${r.latency_ms ?? "?"}ms）`);
      } else if (r.param_rejected) {
        toast.error(`思考参数被网关拒绝：${r.error ?? "不支持当前参数"}`, {
          description: r.hint,
          duration: 12000,
        });
      } else if (r.error) {
        toast.error(`Ping 思考失败：${r.error}`, { duration: 12000 });
      } else {
        toast.warning(r.hint || "请求成功，但模型未返回思考内容（思考未开启）", { duration: 10000 });
      }
    } catch (e) {
      toast.error(`Ping 思考出错：${(e as Error).message}`, { duration: 12000 });
    } finally {
      setProbingThinking(false);
    }
  }

  // ── 实时检测 / Ping 上下文窗口 ──
  async function pingContextWindow() {
    if (probingContext) return;
    if (!model.trim()) {
      toast.error("请先填写模型名再 Ping 上下文");
      return;
    }
    if (!apiKey.trim() && !profileId) {
      toast.error("请先填写 API Key 再 Ping 上下文");
      return;
    }
    if (storedCredEndpointMismatch) {
      toast.error("Base URL 或代理已修改，请先保存配置或输入 API Key 再 Ping 上下文");
      return;
    }
    setProbingContext(true);
    try {
      const r = await api.llmContextProbe({
        profile_id: profileId,
        provider: format,
        model: model.trim(),
        base_url: baseUrl.trim(),
        api_key: apiKey,
        proxy: proxy.trim(),
        streaming,
        session_header_key: sessionHeaderKey.trim(),
        user_agent: userAgent.trim(),
        active_ping: true,
      });
      setContextProbeResult(r);
      if (r.ok && (r.context_k ?? 0) > 0) {
        setCw(String(r.context_k));
        setCwTouched(false);
        const via = r.source === "models_api" ? "/models 接口" : "端点实测 Ping";
        const tok = r.exact_tokens ? `（${r.exact_tokens.toLocaleString()} tokens）` : "";
        toast.success(`上下文窗口：${r.context_k}K ${tok} · ${via}`);
      } else {
        if ((r.inferred_context_k ?? 0) > 0 && !cwTouched && Number(cw) === 0) {
          setCw(String(r.inferred_context_k));
        }
        toast.warning(r.error || "端点未返回精确上下文长度；请参考模型文档手动填写", {
          duration: 10000,
        });
      }
    } catch (e) {
      toast.error(`Ping 上下文出错：${(e as Error).message}`, { duration: 10000 });
    } finally {
      setProbingContext(false);
    }
  }

  // Base URL 失焦：归一 + 协议建议；确定性修正直接写回输入框（无歧义）。
  async function handleBaseUrlBlur() {
    const raw = baseUrl.trim();
    if (!raw) {
      setUrlHint(null);
      return;
    }
    try {
      const h = await api.llmURLHint(format, raw, model.trim());
      setUrlHint(h);
      if (h.changed && h.confident && h.normalized && h.normalized !== raw) {
        setBaseUrl(h.normalized);
        toast.info(`已自动补全 Base URL：${h.normalized}`);
      }
    } catch {
      /* 提示失败不影响手填 */
    }
  }

  // 协议建议需用户确认：不自动切换（会连带改变请求头与请求体形状）。
  function applyProtocolSuggestion() {
    if (!urlHint?.suggested_format) return;
    setFormat(urlHint.suggested_format);
    if (urlHint.suggested_base_url) setBaseUrl(urlHint.suggested_base_url);
    setUrlHint(null);
    toast.success("已切换协议与地址（尚未保存，请点保存）");
  }

  // 测试连接改为「探测」：先拉模型列表筛候选，再用最可能的两组做真实推理；
  // 探测到可用组合（协议/地址不同）时直接写回表单——用户不用自己猜地址。
  async function testConnection() {
    if (testing) return;
    if (!model.trim()) {
      toast.error("先填写模型名再测试");
      return;
    }
    if (storedCredEndpointMismatch) {
      toast.error("Base URL 或代理已修改，请先保存配置或输入 API Key 再测试连接");
      return;
    }
    setTesting(true);
    try {
      const r = await api.llmProbe(
        format, model, baseUrl, apiKey, proxy,
        toStore(thinkingType), toStore(effort), profileId,
        streaming, sessionHeaderKey.trim(), userAgent.trim(),
      );
      if (r.ok && r.best?.base_url) {
        const corrected =
          baseUrl.trim().length > 0 &&
          (r.best.base_url !== baseUrl.trim() || r.best.provider !== format);
        if (corrected) {
          setFormat(r.best.provider as typeof format);
          setBaseUrl(r.best.base_url);
          setUrlHint(null);
        }
        toast.success(
          `连接成功 · ${r.best.latency_ms || "?"}ms${corrected ? " · 已按探测结果补全地址" : ""}`,
          { description: r.best.reply ? `回复：${r.best.reply}` : undefined },
        );
      } else {
        const first = r.attempts.find((a) => !a.ok);
        const detail = r.attempts
          .slice(0, 4)
          .map((a) => `${a.provider} ${a.base_url} · ${a.stage}: ${a.ok ? "ok" : a.error || a.error_class || "失败"}`)
          .join("\n");
        toast.error(`连接失败：${first?.error || first?.error_class || "未找到可用组合"}`, {
          description: detail || undefined,
          duration: 12000,
        });
      }
    } catch (e) {
      toast.error(`测试出错：${humanizeTestError((e as Error).message)}`, { duration: 10000 });
    } finally {
      setTesting(false);
    }
  }

  // ── 「Ping / 测试视觉」：支持保存前或保存后即时发一张纯红小图验证模型能否读图 ──
  async function testVision() {
    if (probing) return;
    if (!model.trim()) {
      toast.error("请先填写模型名再测试视觉");
      return;
    }
    if (!apiKey.trim() && !profileId) {
      toast.error("请先填写 API Key 再测试视觉");
      return;
    }
    if (storedCredEndpointMismatch) {
      toast.error("Base URL 或代理已修改，请先保存配置或输入 API Key 再测试视觉");
      return;
    }
    setProbing(true);
    try {
      const r =
        profileId && !dirty
          ? await api.llmVisionProbe(profileId)
          : await api.llmVisionProbe({
              profile_id: profileId,
              provider: format,
              model: model.trim(),
              base_url: baseUrl.trim(),
              api_key: apiKey,
              proxy: proxy.trim(),
              thinking_type: toStore(thinkingType),
              reasoning_effort: toStore(effort),
              streaming,
              session_header_key: sessionHeaderKey.trim(),
              user_agent: userAgent.trim(),
            });
      if (r.ok) {
        setProbeVerdict({ ok: true, reply: r.reply });
        toast.success(`视觉测试通过 · ${r.latency_ms ?? "?"}ms`, {
          description: r.reply ? `模型回答：${r.reply}` : undefined,
        });
        if (profileId && r.persisted) onSaved(String(profileId));
      } else {
        setProbeVerdict({ ok: false, reply: undefined, unsupported: r.unsupported });
        toast.error(
          r.unsupported
            ? `该模型不支持图片输入：${r.error ?? "网关拒绝图像内容"}`
            : `视觉测试未通过：${r.error ?? "模型没有识别出图片"}`,
          {
            description: r.hint,
            duration: 12000,
          },
        );
      }
    } catch (e) {
      toast.error(`视觉测试出错：${(e as Error).message}`, { duration: 12000 });
    } finally {
      setProbing(false);
    }
  }

  // ── 保存：落库（+激活）→ 连通分诊 → 真实推理；失败不阻止保存但讲人话 ──
  async function save(andActivate: boolean) {
    if (!name.trim() || !model.trim()) {
      toast.error("请填写名称与模型");
      return;
    }
    if (promptTooLong) {
      toast.error(`独立提示词过长（上限 ${promptMaxRunes} 字符）`);
      return;
    }
    // 默认层不是「本 Agent 的提示词」：保存会同时改变所有继承本配置的 Agent。
    // 在写入前把影响面点名，避免链页/配置页各自以为只改了自己那一份。
    // 影响面未知（Agent 列表未取到）时拒绝保存：静默按 0 处理会让这次写入不受任何提示。
    if (promptChanged && agentsLoad !== "ready") {
      toast.error("无法确认这条默认提示词会影响哪些 Agent（Agent 列表未取到），请稍后重试");
      return;
    }
    if (promptChanged && defaultAffected.length > 0) {
      const ok = await confirm({
        title: "改写默认独立提示词？",
        description:
          `这会改写配置「${name.trim()}」的默认独立提示词，作用于 ${defaultAffected.length} 个 Agent：${agentListText(defaultAffected)}。` +
          (overriddenAgents.size > 0
            ? `\n\n另有 ${overriddenAgents.size} 个 Agent 已用 (Agent × 本配置) 覆盖或关闭，不受本次改动影响：${agentListText([...overriddenAgents].sort(), 6)}。`
            : "") +
          "\n\n默认层对所有继承本配置的 Agent 生效；只想改某一个 Agent，请到全链路页编辑它的覆盖。",
        confirmText: "继续保存",
        wide: true,
      });
      if (!ok) return;
    }
    if (saving) return;
    setSaving(true);
    try {
      const saved = await api.saveLLMProfile({
        ...(profile?.id ? { id: Number(profile.id) } : {}),
        name: name.trim(),
        format,
        model: model.trim(),
        base_url: baseUrl.trim(),
        proxy: proxy.trim(),
        api_key: apiKey,
        rate_per_second: Number(rps) || 0,
        rate_per_minute: Number(rpm) || 0,
        context_window_k: Number(cw) || 0,
        thinking_type: toStore(thinkingType),
        reasoning_effort: toStore(effort),
        priority: Number(priority) || 0,
        pool_exclude: poolExclude,
        streaming,
        max_tokens: Math.max(0, Number(maxTokens) || 0),
        // 字段名开关只对 openai(Chat Completions) 有意义，其它格式一律回落默认；
        // 后端会再做一次同样的归一化，这里只是别让 UI 送出自相矛盾的值。
        max_tokens_field: format === "openai" ? toStore(maxTokensField) : "",
        session_header_key: sessionHeaderKey.trim(),
        user_agent: userAgent.trim(),
        retry,
        preset_id: presetIdStore,
        prompt,
        prompt_mode: prompt.trim() ? promptMode : "",
        prompt_apply_inherited: prompt.trim() ? promptApplyInherited : false,
        vision_mode: toStore(visionMode) as "" | "on" | "off",
      });
      const id = saved.id;
      // 保存时后端可能已把地址归一（完整端点去后缀、补 /v1、去多余 /v1）：
      // 用回传值刷新输入框，避免用户以为没生效。
      if (saved.base_url) {
        setBaseUrl(saved.base_url);
      }
      if (saved.normalized || saved.note) {
        toast.info(
          saved.note
            ? `保存时已规范化 Base URL：${saved.note}`
            : `保存时已规范化 Base URL 为：${saved.base_url ?? baseUrl.trim()}`,
        );
      }
      if (andActivate && isNew) {
        try {
          await api.activateLLMProfile(String(id));
        } catch (e) {
          toast.error(`已保存但激活失败：${(e as Error).message}；可在卡片上「设为激活」`);
        }
      }
      toast.success(
        isNew
          ? andActivate
            ? `已新建并激活：${name.trim()}`
            : `已新建：${name.trim()}（在卡片上「设为激活」以启用）`
          : profile?.is_default
            ? "已保存，激活配置即时生效，无需重启"
            : "已保存",
      );
      // 保存成功 ≠ 跑得通：用探测接口做最终验收（失败不阻止——配置已生效）。
      // 探测到可用的协议/地址组合时再保存一次修正值，避免「保存成功、跑起来失败」。
      // 用保存后回传的归一地址，避免闭包里还是旧值。
      const effectiveBase = saved.base_url || baseUrl.trim();
      const pid = profile?.id ? profileId : Number(id);
      try {
        const probe = await api.llmProbe(
          format, model.trim(), effectiveBase, apiKey, proxy.trim(),
          toStore(thinkingType), toStore(effort), pid,
          streaming, sessionHeaderKey.trim(), userAgent.trim(),
        );
        if (!probe.ok) {
          const first = probe.attempts.find((a) => !a.ok);
          toast.warning(`已保存，但连通探测未通过：${first?.error || first?.error_class || "未找到可用组合"}`, {
            duration: 12000,
          });
        } else if (
          probe.suggestion &&
          effectiveBase.length > 0 &&
          (probe.suggestion.provider !== format || probe.suggestion.base_url !== effectiveBase)
        ) {
          try {
            await api.saveLLMProfile({
              id,
              name: name.trim(),
              format: probe.suggestion.provider,
              model: model.trim(),
              base_url: probe.suggestion.base_url,
              proxy: proxy.trim(),
              api_key: "",
              rate_per_second: Number(rps) || 0,
              rate_per_minute: Number(rpm) || 0,
              context_window_k: Number(cw) || 0,
              thinking_type: toStore(thinkingType),
              reasoning_effort: toStore(effort),
              priority: Number(priority) || 0,
              pool_exclude: poolExclude,
              streaming,
              max_tokens: Math.max(0, Number(maxTokens) || 0),
              max_tokens_field: probe.suggestion.provider === "openai" ? toStore(maxTokensField) : "",
              session_header_key: sessionHeaderKey.trim(),
              user_agent: userAgent.trim(),
              retry,
              preset_id: presetIdStore,
              prompt,
              prompt_mode: prompt.trim() ? promptMode : "",
              prompt_apply_inherited: prompt.trim() ? promptApplyInherited : false,
              vision_mode: toStore(visionMode) as "" | "on" | "off",
            });
            setFormat(probe.suggestion.provider as typeof format);
            setBaseUrl(probe.suggestion.base_url);
            toast.success(`已自动修正为可用地址：${probe.suggestion.base_url}`);
          } catch {
            toast.warning("探测到可用地址，但自动修正保存失败；请重开配置手动修改");
          }
        }
      } catch {
        // 验证请求本身失败不该掩盖「保存成功」——配置已生效。
      }
      onSaved(String(id));
      onOpenChange(false);
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  const nameInvalid = !name.trim();
  const modelInvalid = !model.trim();

  // ── 共享渲染片段 ──
  const nameField = (
    <div className="grid gap-4 sm:grid-cols-2">
      <div className="grid gap-2">
        <Label htmlFor="p-name">
          名称 <span className="text-destructive">*</span>
        </Label>
        <Input
          id="p-name"
          placeholder="例如：DeepSeek 生产 / OpenAI 主力"
          value={name}
          onChange={(e) => setName(e.target.value)}
          className={cn(nameInvalid && "border-destructive")}
        />
      </div>
      <div className="grid gap-2">
        <Label htmlFor="p-format">协议格式</Label>
        <Select
          value={format}
          onValueChange={(v) => {
            const nextFmt = v as typeof format;
            setFormat(nextFmt);
            setUrlHint(null);
            if (model.trim()) void inferModelMeta(model, nextFmt);
          }}
        >
          <SelectTrigger id="p-format">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {FORMAT_OPTIONS.map((o) => (
              <SelectItem key={o.value} value={o.value}>
                {o.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
    </div>
  );

  const modelField = (
    <div className="grid gap-2">
      <Label htmlFor="p-model">
        模型 <span className="text-destructive">*</span>
      </Label>
      <div className="flex gap-2">
        <Input
          id="p-model"
          className={cn("font-mono", modelInvalid && "border-destructive")}
          placeholder="输入模型 ID（如 deepseek-v4.1-flash）或点击右侧拉取"
          value={model}
          onChange={(e) => {
            setModel(e.target.value);
            setProbeVerdict(null);
            setContextProbeResult(null);
            setThinkingProbeResult(null);
          }}
          onBlur={() => void inferModelMeta(model)}
        />
        <Popover open={modelsOpen} onOpenChange={setModelsOpen} modal>
          <PopoverTrigger asChild>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="shrink-0 whitespace-nowrap"
              disabled={loadingModels}
              onClick={loadModels}
              title="从当前 API 地址的 /models 接口在线拉取模型清单及上下文/视觉能力"
            >
              {loadingModels ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />}
              拉取模型
            </Button>
          </PopoverTrigger>
          {models.length > 0 && (
            <PopoverContent className="max-h-72 w-80 gap-0 overflow-y-auto overscroll-contain p-1" align="end">
              {models.map((m) => {
                const info = modelInfoMap[m];
                return (
                  <button
                    key={m}
                    type="button"
                    className="flex w-full shrink-0 items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left font-mono text-xs hover:bg-accent hover:text-accent-foreground"
                    onClick={() => void pickModel(m)}
                  >
                    <span className="truncate">{m}</span>
                    {info && ((info.context_k ?? 0) > 0 || typeof info.vision === "boolean") && (
                      <span className="shrink-0 text-[10px] text-muted-foreground">
                        {(info.context_k ?? 0) > 0 ? `${info.context_k}K` : ""}
                        {typeof info.vision === "boolean" ? (info.vision ? " · 视觉" : "") : ""}
                      </span>
                    )}
                  </button>
                );
              })}
            </PopoverContent>
          )}
        </Popover>
      </div>
    </div>
  );

  const baseUrlField = (
    <div className="grid gap-2">
      <Label htmlFor="p-base-url">Base URL（可选）</Label>
      <Input
        id="p-base-url"
        className="font-mono"
        placeholder={format === "anthropic" ? "https://api.anthropic.com" : "https://api.openai.com/v1（如 https://api.deepseek.com/v1）"}
        value={baseUrl}
        onChange={(e) => {
          setBaseUrl(e.target.value);
          setUrlHint(null);
        }}
        onBlur={() => void handleBaseUrlBlur()}
      />
      {urlHint?.note && (
        <p className="text-muted-foreground text-xs">
          {urlHint.note}
          {urlHint.changed && !urlHint.confident && "（未自动改写，请自行确认）"}
        </p>
      )}
      {storedCredEndpointMismatch && (
        <p className="text-amber-600 text-xs dark:text-amber-400">
          Base URL 或代理已变更；探测/拉取模型前请先点击「保存」或重新输入 API Key。
        </p>
      )}
      {urlHint?.suggested_format && urlHint.suggested_format !== format && (
        <p className="flex flex-wrap items-center gap-1 text-amber-600 text-xs dark:text-amber-400">
          建议改用 {FORMAT_LABELS[urlHint.suggested_format] ?? urlHint.suggested_format}
          {urlHint.protocol_reason ? `（${urlHint.protocol_reason}）` : ""}
          <Button type="button" variant="link" size="sm" className="h-auto p-0" onClick={applyProtocolSuggestion}>
            应用建议
          </Button>
        </p>
      )}
    </div>
  );

  const proxyField = (
    <div className="grid gap-2">
      <Label htmlFor="p-proxy">代理（可选）</Label>
      <Input
        id="p-proxy"
        className="font-mono"
        placeholder="socks5://user:pass@127.0.0.1:1080 · http://127.0.0.1:8080"
        value={proxy}
        onChange={(e) => setProxy(e.target.value)}
      />
      <p className="text-muted-foreground text-xs">
        仅 LLM 出站请求走此代理，支持 http/https/socks5，可带账号密码（密码含特殊字符需 URL
        编码）；留空表示直连。
      </p>
    </div>
  );

  const keyField = (
    <div className="grid gap-2">
      <Label htmlFor="p-key">
        API Key{isNew ? <span className="text-destructive"> *</span> : <span className="text-muted-foreground text-xs">（留空 = 保持不变）</span>}
      </Label>
      <div className="relative">
        <Input
          id="p-key"
          type={showKey ? "text" : "password"}
          autoComplete="off"
          placeholder={isNew ? "粘贴厂商控制台的 Key" : keyHint ? `已存 Key（${keyHint}），留空保持不变` : "粘贴 Key"}
          value={apiKey}
          onChange={(e) => setApiKey(e.target.value)}
          className="pr-10"
        />
        <button
          type="button"
          onClick={() => setShowKey(!showKey)}
          className="absolute top-1/2 right-2.5 -translate-y-1/2 text-muted-foreground transition-colors hover:text-foreground"
          aria-label={showKey ? "隐藏 Key" : "显示 Key"}
          title={showKey ? "隐藏 Key" : "显示 Key"}
        >
          {showKey ? <EyeOffIcon className="size-4" /> : <EyeIcon className="size-4" />}
        </button>
      </div>
    </div>
  );

  const cwField = (() => {
    const k = Number(cw) || 0;
    let hint = "留空按模型默认（如 deepseek-v4* 自动 1024K，其余默认 200K，上限 2048K）；点「Ping 上下文」可实时验证端点实际窗口。";
    if (cwTouched) {
      hint = k > 0 ? `已手动设为 ${k}K tokens（支持最高 2048K）。` : "已手动清空（保存时按模型名自动推断）。";
    } else if (contextProbeResult?.ok && (contextProbeResult.context_k ?? 0) > 0) {
      const via = contextProbeResult.source === "models_api" ? "/models 接口声明" : "端点实测 Ping";
      const tokText = contextProbeResult.exact_tokens ? `（${contextProbeResult.exact_tokens.toLocaleString()} tokens）` : "";
      hint = `已验证：${contextProbeResult.context_k}K ${tokText} · 来自${via}。`;
    } else if (k > 0) {
      hint = `当前值：${k}K tokens（自动识别，可手动覆盖或点右侧 Ping 验证）。`;
    }
    return (
      <div className="grid gap-2">
        <Label htmlFor="p-cw">上下文窗口（K tokens，可选，上限 2048）</Label>
        <div className="flex gap-2">
          <Input
            id="p-cw"
            inputMode="numeric"
            placeholder="如 1024 / 200 / 128"
            value={cw === "0" ? "" : cw}
            onChange={(e) => {
              setCw(e.target.value.replace(/[^0-9]/g, ""));
              setCwTouched(true);
            }}
          />
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="shrink-0 whitespace-nowrap"
            disabled={probingContext || !model.trim()}
            onClick={() => void pingContextWindow()}
            title="先查 /models 接口元数据，若无则向端点发送极轻量超限边界探测以读取真实最大上下文"
          >
            {probingContext ? <Loader2Icon className="animate-spin" /> : <SparklesIcon />}
            Ping 上下文
          </Button>
        </div>
        <p className="flex items-start gap-1.5 rounded-md bg-muted/50 px-2 py-1.5 text-muted-foreground text-xs">
          <SparklesIcon className="mt-0.5 size-3 shrink-0 text-primary" />
          <span>{hint}</span>
        </p>
      </div>
    );
  })();

  // 视觉三态 + 实时自动推断 + 支持保存前后随时「Ping 视觉」
  const visionSection = (() => {
    const mode = toStore(visionMode);
    let supported: boolean | null = null;
    let source = "default";
    if (mode === "on") {
      supported = true;
      source = "profile";
    } else if (mode === "off") {
      supported = false;
      source = "profile";
    } else if (probeVerdict) {
      supported = probeVerdict.ok;
      source = "probe";
    } else if (modelVision) {
      supported = modelVision.vision;
      source = modelVision.source;
    } else if (profile && profile.model.trim().toLowerCase() === model.trim().toLowerCase()) {
      supported = !!profile.vision;
      source = profile.vision_source ?? "default";
    }
    const sourceLabel = VISION_SOURCE_LABELS[source] ?? source;
    const conclusion =
      supported === null
        ? "未填模型或待探测（默认按仅文本）"
        : supported
          ? `支持图片输入（${sourceLabel}）`
          : `仅文本，不发图片（${sourceLabel}）`;
    let probeVerdictMsg = "";
    if (probeVerdict) {
      if (probeVerdict.ok) {
        probeVerdictMsg = `Ping 视觉通过：模型识别出图片（回复「${probeVerdict.reply}」）`;
      } else if (probeVerdict.unsupported) {
        probeVerdictMsg = "Ping 视觉结论：模型或网关明确拒绝图片输入（不支持视觉）";
      } else {
        probeVerdictMsg = "Ping 视觉未通过：未能识别测试图片";
      }
    }
    return (
      <div className="grid gap-2">
        <Label htmlFor="p-vision">视觉（图片输入）</Label>
        <div className="flex gap-2">
          <Select value={visionMode} onValueChange={setVisionMode}>
            <SelectTrigger id="p-vision" className="flex-1">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {VISION_MODES.map((v) => (
                <SelectItem key={v.value} value={v.value}>
                  {v.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="shrink-0 whitespace-nowrap"
            disabled={probing || !model.trim()}
            onClick={() => void testVision()}
            title="发一张 64×64 纯红 PNG，实时探测该模型是否支持视觉读图（保存前后均可测试）"
          >
            {probing ? <Loader2Icon className="animate-spin" /> : <ImageIcon />}
            Ping 视觉
          </Button>
        </div>
        <p className="flex items-start gap-1.5 rounded-md bg-muted/50 px-2 py-1.5 text-muted-foreground text-xs">
          <ImageIcon className="mt-0.5 size-3 shrink-0 text-primary" />
          <span>
            实际结论：<b className={supported ? "text-foreground" : ""}>{conclusion}</b>
            。自动档按「实时实测 / /models 元数据 / 模型名」推断；保存后也会后台自动补测。
          </span>
        </p>
        {probeVerdict && (
          <p className={cn("text-xs", probeVerdict.ok ? "text-emerald-600 dark:text-emerald-400" : "text-destructive")}>
            {probeVerdictMsg}
          </p>
        )}
      </div>
    );
  })();

  // 思考开关 + 思考强度：独立卡片直接放在主表单里（不再折叠进高级设置），配「Ping 思考」验证是否真开启。
  let thinkingStatusMsg = "";
  let thinkingStatusOK: boolean | null = null;
  if (thinkingProbeResult) {
    if (thinkingProbeResult.ok) {
      thinkingStatusOK = true;
      const tokText = thinkingProbeResult.reasoning_tokens ? ` · ${thinkingProbeResult.reasoning_tokens} reasoning tokens` : "";
      const preview = thinkingProbeResult.thinking_preview ? `（${thinkingProbeResult.thinking_preview}）` : "";
      thinkingStatusMsg = `Ping 思考已开启（${thinkingProbeResult.thinking_mode}${tokText}）${preview}`;
    } else if (thinkingProbeResult.param_rejected) {
      thinkingStatusOK = false;
      thinkingStatusMsg = `参数被网关拒绝：${thinkingProbeResult.error ?? "当前参数不支持"}`;
    } else if (thinkingProbeResult.error) {
      thinkingStatusOK = false;
      thinkingStatusMsg = `Ping 思考失败：${thinkingProbeResult.error}`;
    } else {
      thinkingStatusOK = false;
      thinkingStatusMsg = thinkingProbeResult.hint || "请求已通但未返回思考内容，当前思考未开启";
    }
  }
  const thinkingSection = (
    <div className="grid gap-3 rounded-lg border p-3">
      <div className="flex items-start justify-between gap-4">
        <div className="grid gap-0.5">
          <Label htmlFor="p-thinking" className="text-sm font-medium">
            思考开关（thinking.type）
          </Label>
          <p className="text-muted-foreground text-xs leading-relaxed">
            控制是否发送 thinking 字段：不发送 = 兼容 MiniMax 等不支持的模型；关闭 = disabled；开启 = enabled，与下方强度互相独立。
          </p>
        </div>
        <Select
          value={thinkingType}
          onValueChange={(v) => {
            setThinkingType(v);
            setThinkingProbeResult(null);
          }}
        >
          <SelectTrigger id="p-thinking" className="w-40 shrink-0">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {THINKING_TYPES.map((t) => (
              <SelectItem key={t.value} value={t.value}>
                {t.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <div className="flex items-start justify-between gap-4 border-t pt-3">
        <div className="grid gap-0.5">
          <Label htmlFor="p-effort" className="text-sm font-medium">
            思考强度 · reasoning_effort
          </Label>
          <p className="text-muted-foreground text-xs leading-relaxed">
            OpenAI reasoning_effort / Anthropic output_config.effort；有些接口无需 thinking 字段、只靠强度即可激活思考。
          </p>
        </div>
        <Select
          value={effort}
          onValueChange={(v) => {
            setEffort(v);
            setThinkingProbeResult(null);
          }}
        >
          <SelectTrigger id="p-effort" className="w-40 shrink-0">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {EFFORT_LEVELS.map((t) => (
              <SelectItem key={t.value} value={t.value}>
                {t.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <div className="flex flex-wrap items-center gap-2 border-t pt-3">
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={probingThinking || !model.trim()}
          onClick={() => void pingThinking()}
          title="发送极短推理测试请求，验证模型/网关是否接受当前参数并真实返回思考块或 reasoning_tokens"
        >
          {probingThinking ? <Loader2Icon className="animate-spin" /> : <BrainIcon />}
          Ping 思考
        </Button>
        {thinkingProbeResult && (
          <span className={cn("text-xs", thinkingStatusOK ? "text-emerald-600 dark:text-emerald-400" : "text-destructive")}>
            {thinkingStatusMsg}
          </span>
        )}
      </div>
    </div>
  );

  // 独立提示词：只在该配置被显式绑定（或开启继承时也生效）时进入 Agent 的 system prompt。
  const promptSection = (
    <Collapsible open={promptOpen} onOpenChange={setPromptOpen} className="rounded-lg border">
      <CollapsibleTrigger className="group flex w-full items-center gap-2 px-3 py-2 text-sm font-medium">
        独立提示词（装载到 Agent 时生效）
        <span className="ml-auto text-muted-foreground text-xs">
          {prompt.trim() ? `已设置 · ${promptChars} 字符` : "未设置"}
        </span>
        <ChevronDownIcon className="size-4 text-muted-foreground transition-transform group-data-[state=open]:rotate-180" />
      </CollapsibleTrigger>
      <CollapsibleContent className="grid gap-3 border-t px-3 py-3">
        <p className="text-muted-foreground text-xs leading-relaxed">
          独立提示词分两层：这里编辑<b>配置默认</b>；单个 Agent 可在「全链路」页用 (Agent × 本配置){" "}
          <b>覆盖或关闭</b>，覆盖永远优先、不受下方开关限制。默认层只在本配置被<b>显式绑定</b>时总生效；
          任务链/全局选路要开启下方「继承时也生效」才会注入。留空 = 不追加。
        </p>
        <p className="rounded-md border bg-muted/20 px-2 py-1.5 text-muted-foreground text-xs leading-relaxed">
          {agentsLoad === "ready" ? (
            <>
              本默认作用于 <b>{defaultAffected.length}</b> 个 Agent：
              {defaultAffected.length > 0 ? agentListText(defaultAffected, 10) : "（无）"}
            </>
          ) : (
            <>本默认的作用面未知：Agent 列表未取到。<b>此时保存会被拒绝</b>，请稍后重试。</>
          )}
          {overriddenAgents.size > 0 && (
            <>
              ；另有 {overriddenAgents.size} 个 Agent 已用 (Agent × 本配置) 覆盖或关闭，不受默认改动影响：
              {agentListText([...overriddenAgents].sort(), 6)}
            </>
          )}
          。
          {!profile?.is_default &&
            "本配置当前不是全局激活；未绑定 Agent 的静态选路不落到它（运行时任务链 / 会话 pin 仍可能选中本配置）。"}
        </p>
        <div className="grid gap-1.5">
          <Label htmlFor="p-prompt-mode" className="text-xs">装配位置</Label>
          <Select value={promptMode} onValueChange={setPromptMode}>
            <SelectTrigger id="p-prompt-mode" className="h-8">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="prepend">置于正文之前（prepend）</SelectItem>
              <SelectItem value="append">追加到正文之后（append）</SelectItem>
              <SelectItem value="replace">替换正文（replace）</SelectItem>
            </SelectContent>
          </Select>
          <p className="text-muted-foreground text-[11px]">
            append 位于正文 + 技能索引之后、代码硬尾巴之前；replace 只替换正文，技能索引与代码硬尾巴仍保留。
          </p>
        </div>
        <Textarea
          id="p-prompt"
          className={cn("font-mono text-xs", promptTooLong && "border-destructive")}
          rows={8}
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
          placeholder="留空则不追加独立提示词"
        />
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className={cn("tabular-nums", promptTooLong ? "text-destructive" : "text-muted-foreground")}>
            {promptChars}
            {promptMaxRunes > 0 ? ` / ${promptMaxRunes}` : ""} 字符 · 约 {Math.ceil(promptChars / 2)} tokens（估算）
          </span>
          <span className="text-muted-foreground">纯文本：{"{{.Now}}"} 等变量原样发送，不会被替换</span>
        </div>
        <div className="flex items-start gap-2 border-t pt-2">
          <Switch
            id="p-prompt-inherited"
            checked={promptApplyInherited}
            onCheckedChange={setPromptApplyInherited}
          />
          <div className="grid gap-0.5">
            <Label htmlFor="p-prompt-inherited" className="text-sm">继承时也生效</Label>
            <span className="text-muted-foreground text-xs">
              开启后，本配置作为全局默认或任务链激活项被选中时也注入；会话 pin 与 Agent 显式绑定始终生效。
            </span>
          </div>
        </div>
        {promptMode === "replace" && (
          <div className="rounded-md border border-amber-500/40 bg-amber-500/5 px-2 py-1.5 text-xs">
            替换会移除所有使用该配置的 Agent 的现有正文（技能索引、代码硬尾巴仍保留）；已用
            (Agent × 本配置) 覆盖或关闭的 Agent 除外。
            {boundAgents.length > 0
              ? `当前被 ${boundAgents.length} 个 Agent 显式绑定：${agentListText(boundAgents, 8)}。`
              : "当前没有被 Agent 显式绑定。"}
          </div>
        )}
        <p className="text-muted-foreground text-[11px]">
          当前被以下 Agent 显式绑定：{boundAgents.length > 0 ? agentListText(boundAgents, 12) : "（无）"}
          {profile?.is_default
            ? promptApplyInherited
              ? `；未绑定 Agent 会作为全局默认继承：${unboundAgents.length > 0 ? agentListText(unboundAgents, 10) : "（无）"}`
              : "；未绑定 Agent 不会继承（「继承时也生效」关闭）"
            : "；本配置不是全局激活配置"}
          ；改动对下一轮运行生效。
        </p>
      </CollapsibleContent>
    </Collapsible>
  );

  // 反向引用：哪些 Agent 覆盖了本配置的思考强度（只读，帮助清理配置时不漏）。
  const effortRefsSection = profile?.effort_overrides?.length ? (
    <div className="rounded-lg border px-3 py-2">
      <p className="font-medium text-sm">被以下 Agent 覆盖思考强度</p>
      <p className="mt-0.5 text-muted-foreground text-xs">
        这些都是 (Agent, 本配置) 的独立 effort 覆盖，优先于本配置自身的 reasoning_effort；只影响请求参数，不改变模型选择。
      </p>
      <div className="mt-2 grid gap-1">
        {profile.effort_overrides!.map((r) => (
          <div key={r.agent_key} className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-mono">{r.agent_key}</span>
            <span className="text-muted-foreground">effort → {r.reasoning_effort}</span>
            {r.updated_at && <span className="text-muted-foreground text-[10px]">{r.updated_at}</span>}
          </div>
        ))}
      </div>
    </div>
  ) : null;

  // 高级设置折叠区（极客参数都收进来；两模式共用）
  const advancedSection = (
    <Collapsible open={advOpen} onOpenChange={setAdvOpen} className="rounded-lg border">
      <CollapsibleTrigger className="group flex w-full items-center justify-between px-3 py-2 text-sm font-medium">
        高级设置（限速 / 输出上限 / 轮询顺位 / 重试覆盖…）
        <ChevronDownIcon className="size-4 text-muted-foreground transition-transform group-data-[state=open]:rotate-180" />
      </CollapsibleTrigger>
      <CollapsibleContent className="grid gap-4 border-t px-3 py-3">
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="grid gap-2">
            <Label htmlFor="p-rps">每秒请求上限（0=不限）</Label>
            <Input id="p-rps" inputMode="decimal" value={rps} onChange={(e) => setRps(e.target.value)} />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="p-rpm">每分钟请求上限（0=不限）</Label>
            <Input id="p-rpm" inputMode="decimal" value={rpm} onChange={(e) => setRpm(e.target.value)} />
          </div>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div className="grid gap-2">
            <Label htmlFor="p-max-tokens">单次回复输出上限（0=不发送）</Label>
            <Input id="p-max-tokens" inputMode="numeric" value={maxTokens} onChange={(e) => setMaxTokens(e.target.value)} />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="p-mtf">输出上限字段名（仅 OpenAI 协议）</Label>
            <Select
              value={maxTokensField}
              onValueChange={(v) => {
                setMaxTokensField(v);
                setMtfTouched(true);
              }}
              disabled={format !== "openai"}
            >
              <SelectTrigger id="p-mtf">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {MAX_TOKENS_FIELDS.map((t) => (
                  <SelectItem key={t.value} value={t.value}>
                    {t.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <p className="text-muted-foreground text-xs">{MAX_TOKENS_FIELD_HINTS[format] ?? ""}</p>
          </div>
        </div>

        <div className="flex items-center justify-between gap-4 rounded-md border px-3 py-2">
          <div>
            <Label htmlFor="p-streaming">流式输出（SSE）</Label>
            <p className="text-muted-foreground text-xs">
              开启=流式（可看实时进度）；关闭=非流式（整段返回，绕开部分网关不稳定的 SSE，代价是没有过程进度）。
            </p>
          </div>
          <Switch id="p-streaming" checked={streaming} onCheckedChange={setStreaming} />
        </div>

        <div className="grid gap-2">
          <Label htmlFor="p-session-header">自定义会话头（可选）</Label>
          <Input
            id="p-session-header"
            className="font-mono"
            placeholder="如 x-session-id（留空=不发送）"
            value={sessionHeaderKey}
            onChange={(e) => setSessionHeaderKey(e.target.value)}
          />
          <p className="text-muted-foreground text-xs">
            填写后每次请求带该 HTTP 头，头值自动填为当前会话的 session id。用于按 session-id
            做提示缓存 / 粘性路由的网关；留空不发送。
          </p>
        </div>

        <div className="grid gap-2">
          <Label htmlFor="p-ua">LLM 请求 User-Agent（可选）</Label>
          <Select
            value={uaPresetValue}
            onValueChange={(v) => {
              const preset = UA_PRESETS.find((x) => x.value === v);
              if (preset) setUserAgent(preset.ua);
            }}
          >
            <SelectTrigger id="p-ua">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectLabel>编程工具（按客户端放行的网关用）</SelectLabel>
                {UA_PRESETS.filter((p) => p.value !== NONE && p.value !== CUSTOM_UA).map((p) =>
                  UA_TOOL_PRESETS.some((t) => t.value === p.value) ? (
                    <SelectItem key={`tool-${p.value}`} value={p.value}>
                      {p.label}
                    </SelectItem>
                  ) : null,
                )}
              </SelectGroup>
              <SelectGroup>
                <SelectLabel>浏览器（WAF 拦 Go UA 时用）</SelectLabel>
                {UA_BROWSER_PRESETS.map((p) => (
                  <SelectItem key={p.value} value={p.value}>
                    {p.label}
                  </SelectItem>
                ))}
              </SelectGroup>
              <SelectItem value={NONE}>不覆盖（默认 Go UA）</SelectItem>
              <SelectItem value={CUSTOM_UA}>自定义（手输）</SelectItem>
            </SelectContent>
          </Select>
          <Input
            className="font-mono text-xs"
            placeholder="自定义 User-Agent（选了模板会自动填入，可再改）"
            value={userAgent}
            onChange={(e) => setUserAgent(e.target.value)}
          />
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div className="grid gap-2">
            <Label htmlFor="p-priority">轮询优先级（数字越大越先）</Label>
            <Input id="p-priority" inputMode="numeric" value={priority} onChange={(e) => setPriority(e.target.value)} />
            <p className="text-muted-foreground text-xs">激活配置恒为第 1 顺位，与本值无关；相同优先级轮流打头。</p>
          </div>
          <div className="flex items-center justify-between gap-4 rounded-md border px-3 py-2">
            <div>
              <Label htmlFor="p-pool-exclude">不参与轮询</Label>
              <p className="text-muted-foreground text-xs">不作为故障转移目标，但仍可被 Agent / 任务显式指定。</p>
            </div>
            <Switch id="p-pool-exclude" checked={poolExclude} onCheckedChange={setPoolExclude} />
          </div>
        </div>

        <ProfileRetryFields value={retry} onChange={setRetry} />
      </CollapsibleContent>
    </Collapsible>
  );

  return (
    <Sheet open={open} onOpenChange={handleClose}>
      <SheetContent side="right" className="flex w-full! max-w-none! flex-col gap-0 p-0 sm:min-w-[420px]! sm:max-w-xl!">
        <SheetHeader className="px-4">
          <SheetTitle className="flex items-center gap-2">
            {isNew ? "新建模型配置" : `编辑：${profile?.name}`}
            {profile?.is_default && (
              <Badge variant="outline" className="border-amber-400/50 text-amber-500">
                激活中
              </Badge>
            )}
          </SheetTitle>
          <SheetDescription>
            {isNew
              ? "手动填写协议、Base URL、Key 与模型（支持自动拉取与实时 Ping 上下文/视觉）。"
              : "修改后点击保存；激活配置保存后对全部 Agent 立即生效。"}
          </SheetDescription>
        </SheetHeader>

        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pb-4">
          {nameField}
          {baseUrlField}
          {keyField}
          {modelField}
          {cwField}
          {visionSection}
          {thinkingSection}
          {proxyField}
          {promptSection}
          {effortRefsSection}
          {advancedSection}
        </div>

        {/* 底部操作条 */}
        <div className="flex items-center gap-2 border-t px-4 py-3">
          <Button variant="outline" size="sm" onClick={() => void testConnection()} disabled={testing}>
            {testing ? <Loader2Icon className="animate-spin" /> : <PlugZapIcon />} 测试连接
          </Button>
          <div className="ml-auto flex items-center gap-2">
            {isNew ? (
              <>
                <Button variant="outline" size="sm" onClick={() => void save(false)} disabled={saving}>
                  <SaveIcon /> 仅保存
                </Button>
                <Button size="sm" onClick={() => void save(saveAndActivate)} disabled={saving}>
                  {saving ? <Loader2Icon className="animate-spin" /> : <ZapIcon />} 保存{saveAndActivate ? "并激活" : ""}
                </Button>
              </>
            ) : (
              <Button size="sm" onClick={() => void save(false)} disabled={saving}>
                {saving ? <Loader2Icon className="animate-spin" /> : <SaveIcon />} 保存
              </Button>
            )}
          </div>
        </div>

        {isNew && (
          <div className="flex items-center gap-2 border-t px-4 py-2 text-sm">
            <Switch checked={saveAndActivate} onCheckedChange={setSaveAndActivate} id="save-activate" />
            <Label htmlFor="save-activate" className="cursor-pointer text-muted-foreground">
              保存后设为激活配置（现有任务不受影响，下一轮开始使用）
            </Label>
          </div>
        )}

        {/* 草稿关闭确认 */}
        <AlertDialog open={confirmClose} onOpenChange={setConfirmClose}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>放弃未保存的更改？</AlertDialogTitle>
              <AlertDialogDescription>抽屉里有尚未保存的修改，关闭后这些输入会丢失。</AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>继续编辑</AlertDialogCancel>
              <AlertDialogAction
                variant="destructive-solid"
                onClick={() => {
                  setConfirmClose(false);
                  onOpenChange(false);
                }}
              >
                放弃更改
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </SheetContent>
    </Sheet>
  );
}

