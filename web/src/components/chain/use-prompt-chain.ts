"use client";

import * as React from "react";

import { toast } from "sonner";

import { useConfirm } from "@/components/ui/confirm-dialog";
import { api } from "@/lib/api";
import { buildChainModel, type ChainItem, type ChainModel } from "@/lib/chain-model";
import { setAppDirty } from "@/lib/dirty-state";
import type { AgentPromptChain as AgentPromptChainData } from "@/lib/types";
import { copyText as writeClipboardText } from "@/lib/utils";

function fallback<T>(value: T | null | undefined, def: T): T {
  return value ?? def;
}

// Go 的 nil slice 序列化成 null；mock 模式未知路由返回 {}。取数后统一补形，
// 下游的 .map/.length/filter 才不用各自判空。
function normalizeChain(data: AgentPromptChainData): AgentPromptChainData {
  const tools = fallback(data.tools, {
    builtin: [],
    custom: [],
    traffic: [],
    shell: [],
    deferred_names: [],
    excluded: [],
    total: 0,
  });
  const llm = fallback(data.llm, {
    profile_id: null,
    name: "",
    model: "",
    format: "",
    source: "none",
    source_label: "未解析",
    prompt_scope: "none" as const,
    prompt_mode: "",
    prompt_chars: 0,
    prompt_text: "",
    prompt_apply_inherited: false,
    prompt_active: false,
    default_prompt_mode: "",
    default_prompt_chars: 0,
  });
  return {
    ...data,
    agent_key: fallback(data.agent_key, ""),
    agent_kind: fallback(data.agent_kind, "builtin"),
    llm,
    totals: fallback(data.totals, { segments: 0, chars: 0, est_tokens: 0 }),
    segments: fallback(data.segments, []),
    mcp: fallback(data.mcp, []).map((m) => ({ ...m, tools: fallback(m.tools, []) })),
    skills: fallback(data.skills, []).map((s) => ({
      ...s,
      mcp_gated: fallback(s.mcp_gated, []),
      index_state: fallback(s.index_state, s.in_index ? "described" : "absent"),
    })),
    warnings: fallback(data.warnings, []),
    static_only: fallback(data.static_only, true),
    prompt_max_runes: fallback(data.prompt_max_runes, 0),
    tools: {
      ...tools,
      builtin: fallback(tools.builtin, []),
      custom: fallback(tools.custom, []),
      traffic: fallback(tools.traffic, []),
      shell: fallback(tools.shell, []),
      deferred_names: fallback(tools.deferred_names, []),
      excluded: fallback(tools.excluded, []),
      total: fallback(tools.total, 0),
    },
  };
}

export interface PromptChainController {
  chain: AgentPromptChainData | null;
  model: ChainModel | null;
  loading: boolean;
  error: string;
  /** 已有数据时刷新失败：旧数据还在，但可能过期。 */
  stale: boolean;
  sel: string | null;
  select: (id: string | null) => Promise<void>;
  expanded: ReadonlySet<string>;
  toggle: (id: string) => void;
  focusId: string | null;
  setFocusId: (id: string) => void;
  item: (id: string | null) => ChainItem | undefined;
  parentOf: (id: string) => ChainItem | undefined;
  /** 成员属于某个分组时给出分组 id；否则就是它自己。 */
  topId: (id: string) => string;
  related: (id: string) => ChainItem[];
  /** 选中并展开分组，必要时把舞台滚到它。 */
  reveal: (id: string) => Promise<void>;
  reload: () => void;
  copyText: (text: string, what: string) => Promise<void>;
  copyStatic: () => Promise<void>;
  stageRef: React.RefObject<HTMLDivElement | null>;
  setDirty: (v: boolean) => void;
  /** 有未保存草稿时先确认；返回是否继续。 */
  confirmDiscard: () => Promise<boolean>;
}

export function usePromptChain({
  agentKey,
  profileId,
  active,
  reloadKey,
  sel,
  onSelect,
}: {
  agentKey: string;
  profileId?: string;
  active: boolean;
  reloadKey?: number;
  sel: string | null;
  onSelect: (id: string | null) => void;
}): PromptChainController {
  const [chain, setChain] = React.useState<AgentPromptChainData | null>(null);
  const [loading, setLoading] = React.useState(false);
  const confirm = useConfirm();
  const [error, setError] = React.useState("");
  const [stale, setStale] = React.useState(false);
  const [expanded, setExpanded] = React.useState<ReadonlySet<string>>(() => new Set());
  const [focusId, setFocusIdState] = React.useState<string | null>(null);
  const stageRef = React.useRef<HTMLDivElement>(null);
  const reqRef = React.useRef(0);
  const dirtyRef = React.useRef(false);
  // The URL key the user is looking at right now. load() reads this ref instead
  // of closing over agentKey/profileId: a save callback captured by an unmounted
  // ConfigActions can otherwise reload the *previous* agent after a switch and
  // overwrite the current graph with another agent's chain (F3).
  const keyRef = React.useRef({ agentKey, profileId });
  keyRef.current = { agentKey, profileId };

  const model = React.useMemo(() => (chain ? buildChainModel(chain) : null), [chain]);

  // Declared BEFORE the loader: on mount it runs first (seq 1), then load takes
  // seq 2. On a key change it invalidates any in-flight response for the old key
  // before the new load starts.
  const prevKeyRef = React.useRef<{ agentKey: string; profileId?: string } | null>(null);
  React.useEffect(() => {
    if (prevKeyRef.current && prevKeyRef.current.agentKey === agentKey && prevKeyRef.current.profileId === profileId) {
      return;
    }
    prevKeyRef.current = { agentKey, profileId };
    reqRef.current++;
    setChain(null);
    setExpanded(new Set());
    setFocusIdState(null);
    setStale(false);
    setLoading(false);
  }, [agentKey, profileId]);

  const load = React.useCallback(async (keepData = false) => {
    const started = keyRef.current;
    const seq = ++reqRef.current;
    setLoading(true);
    setError("");
    try {
      const data = await api.agentPromptChain(started.agentKey, started.profileId);
      if (reqRef.current !== seq) return;
      const now = keyRef.current;
      if (now.agentKey !== started.agentKey || now.profileId !== started.profileId) return;
      // Defense in depth: never render a payload that names another agent.
      if (data.agent_key && data.agent_key !== started.agentKey) return;
      setChain(normalizeChain(data));
      setStale(false);
    } catch (e) {
      if (reqRef.current !== seq) return;
      if (keepData) {
        setStale(true);
        toast.error(`刷新装配链失败：${(e as Error).message}`);
      } else {
        setChain(null);
        setError((e as Error).message);
      }
    } finally {
      if (reqRef.current === seq) setLoading(false);
    }
  }, []);

  const lastLoadTriggerRef = React.useRef<string | null>(null);
  React.useEffect(() => {
    if (!active) {
      lastLoadTriggerRef.current = null;
      return;
    }
    const trigger = `${agentKey}\u0000${profileId ?? ""}\u0000${reloadKey ?? 0}`;
    if (lastLoadTriggerRef.current === trigger) return;
    lastLoadTriggerRef.current = trigger;
    void load();
  }, [active, agentKey, profileId, reloadKey, load]);

  const item = React.useCallback(
    (id: string | null): ChainItem | undefined => {
      if (!model || !id) return undefined;
      for (const it of model.items) {
        if (it.id === id) return it;
        const kid = it.children?.find((c) => c.id === id);
        if (kid) return kid;
      }
      return undefined;
    },
    [model],
  );

  const parentOf = React.useCallback(
    (id: string): ChainItem | undefined => model?.items.find((it) => it.children?.some((c) => c.id === id)),
    [model],
  );

  const topId = React.useCallback(
    (id: string): string => {
      const p = parentOf(id);
      return p ? p.id : id;
    },
    [parentOf],
  );

  const related = React.useCallback(
    (id: string): ChainItem[] => {
      if (!model) return [];
      const it = item(id);
      if (!it) return [];
      const ids = new Set<string>();
      if (it.feeds) ids.add(it.feeds);
      for (const other of model.items) {
        if (other.feeds === it.id) ids.add(other.id);
      }
      ids.delete(it.id);
      return [...ids].map((x) => item(x)).filter((x): x is ChainItem => !!x);
    },
    [model, item],
  );

  const confirmDiscard = React.useCallback(async (): Promise<boolean> => {
    if (!dirtyRef.current) return true;
    // 应用内 AlertDialog，而不是 window.confirm：原生弹窗与产品样式脱节，且会被
    // 浏览器压制（Chrome「阻止此页面创建更多对话框」）——那正是"点了没反应"的来源。
    const go = await confirm({
      title: "放弃未保存的修改？",
      description: "独立提示词有未保存的修改，离开会丢失。",
      confirmText: "放弃修改",
      cancelText: "继续编辑",
      destructive: true,
    });
    if (go) {
      dirtyRef.current = false;
      setAppDirty(false);
      return true;
    }
    return false;
  }, [confirm]);

  const select = React.useCallback(
    async (id: string | null): Promise<void> => {
      // 换一个对象（含回到总览）先拦未保存草稿；再点已选中的对象不拦也不变。
      if (dirtyRef.current && id !== sel && !(await confirmDiscard())) return;
      if (id) {
        const parent = parentOf(id);
        if (parent) {
          setExpanded((prev) => (prev.has(parent.id) ? prev : new Set(prev).add(parent.id)));
        }
        setFocusIdState(id);
      }
      onSelect(id);
    },
    [onSelect, parentOf, sel, confirmDiscard],
  );

  // 刷新后选中的对象可能不存在了：清空选中。成员被选中时展开它所属的分组。
  React.useEffect(() => {
    if (!model || !sel) return;
    if (!item(sel)) {
      onSelect(null);
      return;
    }
    const parent = parentOf(sel);
    if (parent) {
      setExpanded((prev) => (prev.has(parent.id) ? prev : new Set(prev).add(parent.id)));
    }
  }, [model, sel, item, parentOf, onSelect]);

  // focusId 指向已消失的对象（解绑 Skill、段被替换）时清空：否则清单与关系图都
  // 没有 tabIndex=0 的落点，Tab 键直接跳过整块内容。
  React.useEffect(() => {
    if (focusId && !item(focusId)) setFocusIdState(null);
  }, [focusId, item]);

  const toggle = React.useCallback((id: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const reveal = React.useCallback(
    async (id: string) => {
      await select(id);
      requestAnimationFrame(() => {
        stageRef.current
          ?.querySelector<HTMLElement>(`[data-id="${CSS.escape(id)}"]`)
          ?.scrollIntoView({ block: "nearest" });
      });
    },
    [select],
  );

  const copyText = React.useCallback(async (text: string, what: string) => {
    if (!text) {
      toast.error("没有可复制的内容");
      return;
    }
    const ok = await writeClipboardText(text);
    if (ok) {
      toast.success(`已复制${what}`);
    } else {
      toast.error("复制失败：浏览器拒绝了剪贴板访问");
    }
  }, []);

  const copyStatic = React.useCallback(async () => {
    if (!chain) return;
    const text = chain.segments
      .filter((s) => s.present && s.available && s.text)
      .map((s) => s.text)
      .join("");
    await copyText(text, "静态装配提示词（不含运行时段）");
  }, [chain, copyText]);

  const setDirty = React.useCallback((v: boolean) => {
    dirtyRef.current = v;
    // 根布局里的 BuildGuard 看不到这个 ref，需要一份模块级镜像才能判断能否自动重载。
    setAppDirty(v);
  }, []);

  // 离开链页时清掉镜像：否则草稿标记会跟着用户走到别的页面。
  React.useEffect(() => () => setAppDirty(false), []);

  React.useEffect(() => {
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (!dirtyRef.current) return;
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, []);

  const setFocusId = React.useCallback((id: string) => setFocusIdState(id), []);

  return {
    chain,
    model,
    loading,
    error,
    stale,
    sel,
    select,
    expanded,
    toggle,
    focusId,
    setFocusId,
    item,
    parentOf,
    topId,
    related,
    reveal,
    reload: () => void load(true),
    copyText,
    copyStatic,
    stageRef,
    setDirty,
    confirmDiscard,
  };
}
