"use client";

import * as React from "react";

import Link from "next/link";

import {
  AlertTriangleIcon,
  ChevronRightIcon,
  FilePlusIcon,
  FileTextIcon,
  FolderIcon,
  FolderOpenIcon,
  FolderPlusIcon,
  PlusIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { useConfirm } from "@/components/ui/confirm-dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Agent, MCPServer, MissingSkill, SkillCall, SkillItem } from "@/lib/types";
import { cn } from "@/lib/utils";

function fmtTime(ts?: string) {
  if (!ts) return "从未调用";
  return new Date(ts).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

// ── Tree node ──────────────────────────────────────────────────────────────
interface TreeNode {
  name: string;
  path: string; // relative to skill root, dirs WITHOUT trailing slash
  type: "file" | "dir";
  children: TreeNode[];
}

// Backend returns dirs as "scripts/" (trailing slash) and files as "scripts/a.py".
function buildTree(entries: string[]): TreeNode[] {
  const root: TreeNode[] = [];
  const dirMap = new Map<string, TreeNode>();

  function ensureDir(dirPath: string, _parentNodes: TreeNode[]): TreeNode[] {
    const existing = dirMap.get(dirPath);
    if (existing) return existing.children;
    const parts = dirPath.split("/");
    let nodes = root;
    let cur = "";
    for (const part of parts) {
      cur = cur ? `${cur}/${part}` : part;
      let dir = dirMap.get(cur);
      if (!dir) {
        dir = { name: part, path: cur, type: "dir", children: [] };
        nodes.push(dir);
        dirMap.set(cur, dir);
      }
      nodes = dir.children;
    }
    return nodes;
  }

  for (const entry of [...entries].sort()) {
    if (entry.endsWith("/")) {
      // Explicit directory entry — ensure the node exists (may already be created)
      ensureDir(entry.slice(0, -1), root);
    } else {
      // File — ensure parent dirs exist, then push file node
      const parts = entry.split("/");
      let nodes = root;
      let cur = "";
      for (let i = 0; i < parts.length - 1; i++) {
        cur = cur ? `${cur}/${parts[i]}` : parts[i];
        let dir = dirMap.get(cur);
        if (!dir) {
          dir = { name: parts[i], path: cur, type: "dir", children: [] };
          nodes.push(dir);
          dirMap.set(cur, dir);
        }
        nodes = dir.children;
      }
      const fname = parts[parts.length - 1];
      if (fname) nodes.push({ name: fname, path: entry, type: "file", children: [] });
    }
  }
  sortNodes(root);
  return root;
}

// sortNodes orders every level like a file explorer: directories before files,
// then case-insensitive by name. Recurses into children.
function sortNodes(nodes: TreeNode[]): void {
  nodes.sort((a, b) => {
    if (a.type !== b.type) return a.type === "dir" ? -1 : 1;
    return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
  });
  for (const n of nodes) {
    if (n.children.length > 0) sortNodes(n.children);
  }
}

// ── State types ───────────────────────────────────────────────────────────
type Selected = { skill: string; path: null } | { skill: string; path: string };

type Creating = {
  skill: string;
  inDir: string;
  kind: "file" | "dir";
} | null;

type PendingDelete =
  | { kind: "skill"; skill: string }
  | { kind: "file"; skill: string; path: string }
  | { kind: "dir"; skill: string; path: string }
  | null;

// ── Overview (empty-state) ──────────────────────────────────────────────────
// Shown when nothing is selected: a library-wide snapshot from data already loaded
// (the skill list carries per-skill usage; missing is fetched alongside). No extra
// requests — this is pure aggregation over props.
function SkillsOverview({
  skills,
  missing,
  onSelect,
}: {
  skills: SkillItem[];
  missing: MissingSkill[];
  onSelect: (name: string) => void;
}) {
  const agg = React.useMemo(() => {
    const totalCalls = skills.reduce((n, s) => n + s.calls, 0);
    const used = skills.filter((s) => s.calls > 0);
    const ranked = [...used].sort((a, b) => b.calls - a.calls);
    const neverUsed = skills.filter((s) => s.calls === 0);
    const recent = skills
      .filter((s) => s.last_used)
      .sort((a, b) => ((a.last_used ?? "") < (b.last_used ?? "") ? 1 : -1))
      .slice(0, 6);
    const missingCalls = missing.reduce((n, m) => n + m.calls, 0);
    return {
      totalCalls,
      usedCount: used.length,
      ranked,
      topCalls: ranked[0]?.calls ?? 0,
      neverUsed,
      recent,
      missingCalls,
    };
  }, [skills, missing]);

  if (skills.length === 0) {
    return (
      <div className="flex h-full items-center justify-center">
        <p className="text-muted-foreground text-sm">暂无 Skill，点击左侧「新建」或「上传压缩包」开始</p>
      </div>
    );
  }

  const stats: { label: string; value: React.ReactNode; hint?: string }[] = [
    { label: "Skill 总数", value: skills.length, hint: `${agg.usedCount} 个被调用过` },
    { label: "累计调用", value: agg.totalCalls },
    {
      label: "未使用",
      value: agg.neverUsed.length,
      hint: agg.neverUsed.length > 0 ? "从未被任何 agent 加载" : "全部用过",
    },
    {
      label: "未命中调用",
      value: agg.missingCalls,
      hint: missing.length > 0 ? `${missing.length} 个不存在的 skill` : "无",
    },
  ];

  return (
    <div className="mx-auto w-full max-w-3xl space-y-6">
      <div>
        <h2 className="font-semibold text-base">技能库总览</h2>
        <p className="text-muted-foreground text-sm">
          选择左侧的 Skill 查看详情与调用记录，或从这里快速了解整体使用情况。
        </p>
      </div>

      {/* 指标卡 */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {stats.map((s) => (
          <div key={s.label} className="rounded-lg border p-3">
            <p className="font-semibold text-2xl tabular-nums">{s.value}</p>
            <p className="font-medium text-xs">{s.label}</p>
            {s.hint && <p className="mt-0.5 text-[11px] text-muted-foreground">{s.hint}</p>}
          </div>
        ))}
      </div>

      {/* 调用排行 */}
      <div className="space-y-2">
        <Label className="text-muted-foreground text-xs">调用排行</Label>
        {agg.ranked.length === 0 ? (
          <p className="rounded-lg border border-dashed p-4 text-center text-muted-foreground text-xs">
            还没有任何 Skill 调用记录。
          </p>
        ) : (
          <div className="space-y-1.5">
            {agg.ranked.slice(0, 8).map((s) => (
              <button
                key={s.name}
                type="button"
                onClick={() => onSelect(s.name)}
                className="group flex w-full items-center gap-3 rounded-md px-2 py-1.5 text-left hover:bg-muted"
              >
                <span className="w-40 shrink-0 truncate font-mono text-xs" title={s.name}>
                  {s.name}
                </span>
                <span className="relative h-2 flex-1 overflow-hidden rounded-full bg-muted">
                  <span
                    className="absolute inset-y-0 left-0 rounded-full bg-primary/70"
                    style={{ width: `${agg.topCalls > 0 ? (s.calls / agg.topCalls) * 100 : 0}%` }}
                  />
                </span>
                <span className="w-16 shrink-0 text-right text-muted-foreground text-xs tabular-nums">
                  {s.calls} 次
                </span>
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="grid gap-6 sm:grid-cols-2">
        {/* 最近调用 */}
        <div className="space-y-2">
          <Label className="text-muted-foreground text-xs">最近调用</Label>
          {agg.recent.length === 0 ? (
            <p className="text-muted-foreground text-xs">暂无记录。</p>
          ) : (
            <div className="space-y-1">
              {agg.recent.map((s) => (
                <button
                  key={s.name}
                  type="button"
                  onClick={() => onSelect(s.name)}
                  className="flex w-full items-center gap-2 rounded px-1.5 py-1 text-left hover:bg-muted"
                >
                  <span className="min-w-0 flex-1 truncate font-mono text-xs" title={s.name}>
                    {s.name}
                  </span>
                  <span className="shrink-0 text-[11px] text-muted-foreground tabular-nums">
                    {fmtTime(s.last_used)}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* 未使用（可清理 / 需曝光） */}
        <div className="space-y-2">
          <Label className="text-muted-foreground text-xs">
            未使用的 Skill
            {agg.neverUsed.length > 0 && <span className="ml-1 font-normal">（{agg.neverUsed.length}）</span>}
          </Label>
          {agg.neverUsed.length === 0 ? (
            <p className="text-muted-foreground text-xs">所有 Skill 都被调用过。</p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {agg.neverUsed.map((s) => (
                <button key={s.name} type="button" onClick={() => onSelect(s.name)} title={s.name}>
                  <Badge
                    variant="outline"
                    className="max-w-[12rem] cursor-pointer truncate font-mono font-normal text-xs hover:bg-muted"
                  >
                    {s.name}
                  </Badge>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────
export default function SkillsPage() {
  const confirm = useConfirm();
  const [skills, setSkills] = React.useState<SkillItem[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [selected, setSelected] = React.useState<Selected | null>(null);
  const [skillFilter, setSkillFilter] = React.useState<string>("");
  const [domainFilter, setDomainFilter] = React.useState<string>("all");
  const [visibility, setVisibility] = React.useState<Record<string, string[]>>({});
  const [expanded, setExpanded] = React.useState<Set<string>>(new Set());

  // file editor
  const [fileContent, setFileContent] = React.useState("");
  const [fileLoading, setFileLoading] = React.useState(false);
  const [dirty, setDirty] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  // inline create — using a ref to avoid stale closure in onBlur
  const [creating, setCreating] = React.useState<Creating>(null);
  const [newEntryName, setNewEntryName] = React.useState("");
  const inlineRef = React.useRef<HTMLInputElement>(null);
  // cancelRef prevents onBlur from committing when Escape was pressed
  const cancelRef = React.useRef(false);

  // new skill dialog
  const [newOpen, setNewOpen] = React.useState(false);
  const [newName, setNewName] = React.useState("");
  const [newDesc, setNewDesc] = React.useState("");
  const [newLicense, setNewLicense] = React.useState("");
  const [newCompat, setNewCompat] = React.useState("");
  const [newInst, setNewInst] = React.useState("");
  const [newMcps, setNewMcps] = React.useState<string[]>([]);
  const [newVisibility, setNewVisibility] = React.useState<string[]>([]);
  const [mcpOptions, setMcpOptions] = React.useState<MCPServer[]>([]);
  const [creatingSkill, setCreatingSkill] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);
  const uploadRef = React.useRef<HTMLInputElement>(null);

  // skill detail — MCP & metadata edit state
  const [detailMcps, setDetailMcps] = React.useState<string[]>([]);
  const [metaDesc, setMetaDesc] = React.useState("");
  const [metaLicense, setMetaLicense] = React.useState("");
  const [metaCompat, setMetaCompat] = React.useState("");
  const [metaClassTags, setMetaClassTags] = React.useState("");
  const [metaCweTags, setMetaCweTags] = React.useState("");
  const [metaAttackTags, setMetaAttackTags] = React.useState("");
  const [savingMeta, setSavingMeta] = React.useState(false);

  // delete confirmation
  const [pendingDelete, setPendingDelete] = React.useState<PendingDelete>(null);
  const [deleting, setDeleting] = React.useState(false);

  // 调用统计：列表页的次数/最近调用随 api.skills() 一起回来；选中某个 skill 时再拉它的
  // 最近调用明细。missing = 被点名但不存在的 skill（想用但没有）。
  const [usageCalls, setUsageCalls] = React.useState<SkillCall[]>([]);
  const [usageLoading, setUsageLoading] = React.useState(false);
  const [usageLimit, setUsageLimit] = React.useState(20);
  const [missing, setMissing] = React.useState<MissingSkill[]>([]);

  // ── Data ──────────────────────────────────────────────────────────────────
  const load = React.useCallback(() => {
    api
      .agents()
      .then(setAgents)
      .catch(() => {
        /* ignore */
      });
    api
      .mcpServers()
      .then(setMcpOptions)
      .catch(() => {
        /* ignore */
      });
    api
      .missingSkills()
      .then(setMissing)
      .catch(() => {
        /* ignore */
      });
    api
      .skills()
      .then((ss) => {
        setSkills(ss);
        for (const s of ss) {
          void api
            .skillVisibility(s.name)
            .then((ids) => setVisibility((v) => ({ ...v, [s.name]: ids })))
            .catch(() => {
              /* ignore */
            });
        }
      })
      .catch(() => {
        /* ignore */
      });
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  // ── Upload a .zip skill ───────────────────────────────────────────────────
  async function uploadZip(file: File, overwrite = false) {
    setUploading(true);
    try {
      const r = await api.uploadSkill(file, overwrite);
      toast.success(`已安装 Skill：${r.name}（${r.files} 个文件）`);
      load();
    } catch (e) {
      const msg = (e as Error).message;
      // offer overwrite when the skill already exists
      if (!overwrite && msg.includes("已存在")) {
        const ok = await confirm({
          title: "覆盖同名 Skill？",
          description: `${msg}\n\n覆盖会替换该 Skill 的全部文件。`,
          confirmText: "覆盖",
          destructive: true,
        });
        if (ok) {
          await uploadZip(file, true);
          return;
        }
      } else {
        toast.error(`上传失败：${msg}`);
      }
    } finally {
      setUploading(false);
    }
  }
  function onUploadPick(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    e.target.value = ""; // reset so picking the same file again re-fires
    if (f) void uploadZip(f);
  }

  React.useEffect(() => {
    if (creating) {
      // Small timeout so the element is actually in the DOM before focusing
      setTimeout(() => inlineRef.current?.focus(), 20);
    }
  }, [creating]);

  // Sync detail-panel MCP & metadata state when the selected skill changes.
  React.useEffect(() => {
    if (!selected || selected.path !== null) return;
    const sk = skills.find((s) => s.name === selected.skill);
    setDetailMcps(sk?.mcps ?? []);
    setMetaDesc(sk?.description ?? "");
    setMetaLicense(sk?.license ?? "");
    setMetaCompat(sk?.compatibility ?? "");
    setMetaClassTags((sk?.tags?.class ?? []).join(", "));
    setMetaCweTags((sk?.tags?.cwe ?? []).join(", "));
    setMetaAttackTags((sk?.tags?.attack ?? []).join(", "));
    setUsageLimit(20);
  }, [selected, skills]);

  // Recent calls for the selected skill (detail panel only, paginated via limit).
  React.useEffect(() => {
    if (!selected || selected.path !== null) {
      setUsageCalls([]);
      return;
    }
    const name = selected.skill;
    setUsageLoading(true);
    api
      .skillUsage(name, usageLimit)
      .then((calls) => setUsageCalls(calls))
      .catch(() => setUsageCalls([]))
      .finally(() => setUsageLoading(false));
  }, [selected, usageLimit]);

  React.useEffect(() => {
    if (!selected || selected.path === null) {
      setFileContent("");
      setDirty(false);
      return;
    }
    setFileLoading(true);
    api
      .readSkillFile(selected.skill, selected.path)
      .then((c) => {
        setFileContent(c);
        setDirty(false);
      })
      .catch(() => toast.error("读取文件失败"))
      .finally(() => setFileLoading(false));
  }, [selected]);

  // ── Expand helpers ────────────────────────────────────────────────────────
  function toggleExpanded(key: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }
  function ensureExpanded(skill: string, dirPath: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      next.add(skill);
      if (dirPath) {
        let cur = "";
        for (const part of dirPath.split("/")) {
          cur = cur ? `${cur}/${part}` : part;
          next.add(`${skill}:${cur}`);
        }
      }
      return next;
    });
  }

  // ── Inline create ─────────────────────────────────────────────────────────
  function startCreate(skill: string, inDir: string, kind: "file" | "dir") {
    cancelRef.current = false;
    ensureExpanded(skill, inDir);
    setCreating({ skill, inDir, kind });
    setNewEntryName("");
  }

  // Use a ref snapshot so commitCreate reads the latest creating value
  // without depending on potentially stale closure state.
  const creatingRef = React.useRef<Creating>(null);
  React.useEffect(() => {
    creatingRef.current = creating;
  }, [creating]);
  const newEntryRef = React.useRef("");
  React.useEffect(() => {
    newEntryRef.current = newEntryName;
  }, [newEntryName]);

  async function commitCreate() {
    if (cancelRef.current) {
      cancelRef.current = false;
      return;
    }
    const c = creatingRef.current;
    const name = newEntryRef.current.trim();
    setCreating(null);
    setNewEntryName("");
    if (!c || !name) return;

    const fullPath = c.inDir ? `${c.inDir}/${name}` : name;
    try {
      if (c.kind === "dir") {
        await api.createSkillDir(c.skill, fullPath);
        toast.success(`已创建文件夹：${fullPath}`);
        ensureExpanded(c.skill, fullPath);
      } else {
        await api.writeSkillFile(c.skill, fullPath, "");
        toast.success(`已创建文件：${fullPath}`);
        setSelected({ skill: c.skill, path: fullPath });
        ensureExpanded(c.skill, c.inDir);
      }
      load();
    } catch (e) {
      toast.error(`创建失败：${(e as Error).message}`);
    }
  }

  function cancelCreate() {
    cancelRef.current = true;
    setCreating(null);
    setNewEntryName("");
  }

  async function deletePath(skill: string, path: string) {
    try {
      await api.deleteSkillPath(skill, path);
      toast.success(`已删除：${path}`);
      if (selected?.skill === skill && selected.path === path) setSelected(null);
      load();
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    }
  }

  async function deleteSkill(name: string) {
    try {
      await api.deleteSkill(name);
      toast.success(`已删除 Skill：${name}`);
      if (selected?.skill === name) setSelected(null);
      load();
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    }
  }

  async function runPendingDelete() {
    const p = pendingDelete;
    if (!p) return;
    setDeleting(true);
    try {
      if (p.kind === "skill") await deleteSkill(p.skill);
      else await deletePath(p.skill, p.path);
    } finally {
      setDeleting(false);
      setPendingDelete(null);
    }
  }

  async function saveFile() {
    if (!selected || selected.path === null) return;
    setSaving(true);
    try {
      await api.writeSkillFile(selected.skill, selected.path, fileContent);
      toast.success("已保存");
      setDirty(false);
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function toggleSkillMcp(skillName: string, mcpName: string, mcpOn: boolean) {
    const next = mcpOn ? [...detailMcps, mcpName] : detailMcps.filter((n) => n !== mcpName);
    setDetailMcps(next);
    try {
      await api.updateSkillMeta(skillName, { mcps: next });
      toast.success(`${mcpOn ? "关联" : "取消关联"}「${mcpName}」`);
      load();
    } catch (e) {
      // roll back on error
      setDetailMcps(detailMcps);
      toast.error(`操作失败：${(e as Error).message}`);
    }
  }

  async function saveSkillMeta(sk: SkillItem) {
    if (savingMeta) return;
    setSavingMeta(true);
    const splitCsv = (s: string) =>
      s
        .split(/[,，\s]+/)
        .map((x) => x.trim())
        .filter(Boolean);
    const nextClass = splitCsv(metaClassTags).map((x) => x.toLowerCase());
    const nextCwe = splitCsv(metaCweTags).map((x) => x.toUpperCase());
    const nextAttack = splitCsv(metaAttackTags).map((x) => x.toUpperCase());
    const nextTags = {
      class: nextClass,
      cwe: nextCwe,
      attack: nextAttack,
    };
    try {
      await api.updateSkillMeta(sk.name, {
        description: metaDesc.trim(),
        license: metaLicense.trim(),
        compatibility: metaCompat.trim(),
        tags: nextTags,
      });
      toast.success("已更新 Skill 元数据");
      load();
    } catch (e) {
      toast.error(`保存元数据失败：${(e as Error).message}`);
    } finally {
      setSavingMeta(false);
    }
  }

  async function toggleVisibility(skillName: string, agentId: string, agentName: string) {
    const on = (visibility[skillName] ?? []).includes(agentId);
    try {
      await api.toggleSkillVisibility(agentId, skillName, !on);
      toast.success(`${on ? "取消" : "授予"}「${agentName}」可见`);
      const ids = await api.skillVisibility(skillName);
      setVisibility((v) => ({ ...v, [skillName]: ids }));
    } catch (e) {
      toast.error(`操作失败：${(e as Error).message}`);
    }
  }

  async function createNewSkill() {
    if (!newName.trim()) {
      toast.error("请填写 name");
      return;
    }
    if (!newDesc.trim()) {
      toast.error("description 为必填项");
      return;
    }
    setCreatingSkill(true);
    try {
      const name = newName.trim();
      await api.createSkill({
        name,
        description: newDesc.trim(),
        license: newLicense.trim() || undefined,
        compatibility: newCompat.trim() || undefined,
        mcps: newMcps.length ? newMcps : undefined,
        instructions: newInst.trim() || undefined,
      });
      // apply initial visibility (fire-and-forget per agent; best-effort)
      await Promise.all(newVisibility.map((id) => api.toggleSkillVisibility(id, name, true)));
      toast.success("已创建 Skill");
      setNewOpen(false);
      setNewName("");
      setNewDesc("");
      setNewLicense("");
      setNewCompat("");
      setNewInst("");
      setNewMcps([]);
      setNewVisibility([]);
      load();
    } catch (e) {
      toast.error(`创建失败：${(e as Error).message}`);
    } finally {
      setCreatingSkill(false);
    }
  }

  // ── Inline input JSX helper (NOT a React component — avoids remount on re-render) ──
  // Defined as a plain function returning JSX so React never sees a new component type.
  function inlineInputJSX(indent: number) {
    return (
      <div key="__inline_create__" className="flex items-center gap-1 py-0.5 pr-2" style={{ paddingLeft: indent }}>
        {creating?.kind === "dir" ? (
          <FolderIcon className="size-3.5 shrink-0 text-amber-500" />
        ) : (
          <FileTextIcon className="size-3.5 shrink-0 text-muted-foreground" />
        )}
        <Input
          ref={inlineRef}
          className="h-6 flex-1 px-1 py-0 font-mono text-xs"
          placeholder={creating?.kind === "dir" ? "folder-name" : "filename.py"}
          value={newEntryName}
          onChange={(e) => setNewEntryName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              cancelRef.current = false;
              void commitCreate();
            }
            if (e.key === "Escape") cancelCreate();
          }}
          onBlur={() => {
            void commitCreate();
          }}
        />
      </div>
    );
  }

  // ── Recursive tree renderer ───────────────────────────────────────────────
  function renderTree(nodes: TreeNode[], skill: string, depth: number): React.ReactNode {
    // depth+1: the skill root sits at 8px (px-2); its children indent one step
    // further in so the tree reads as nested under the skill folder.
    const baseIndent = 8 + (depth + 1) * 14;
    return nodes.map((node) => {
      if (node.type === "dir") {
        const key = `${skill}:${node.path}`;
        const open = expanded.has(key);
        return (
          <div key={node.path}>
            <div className="group relative flex items-center rounded text-sm hover:bg-muted">
              <button
                type="button"
                className="flex min-w-0 flex-1 cursor-pointer select-none items-center gap-1 py-0.5 pr-1 text-left"
                style={{ paddingLeft: baseIndent }}
                onClick={() => toggleExpanded(key)}
              >
                <ChevronRightIcon className={cn("size-3.5 shrink-0 transition-transform", open && "rotate-90")} />
                {open ? (
                  <FolderOpenIcon className="size-3.5 shrink-0 text-amber-500" />
                ) : (
                  <FolderIcon className="size-3.5 shrink-0 text-amber-500" />
                )}
                <span className="min-w-0 flex-1 truncate" title={node.path}>
                  {node.name}
                </span>
              </button>
              {/* Absolute so a long name can never push the actions out of view */}
              <span className="absolute inset-y-0 right-1 hidden items-center gap-0.5 rounded bg-muted pl-1 group-hover:flex">
                <Button
                  size="icon"
                  variant="ghost"
                  className="size-5"
                  title="新建文件"
                  onClick={() => startCreate(skill, node.path, "file")}
                >
                  <FilePlusIcon className="size-3 text-muted-foreground" />
                </Button>
                <Button
                  size="icon"
                  variant="ghost"
                  className="size-5"
                  title="新建文件夹"
                  onClick={() => startCreate(skill, node.path, "dir")}
                >
                  <FolderPlusIcon className="size-3 text-muted-foreground" />
                </Button>
                <Button
                  size="icon"
                  variant="ghost"
                  className="size-5"
                  title="删除文件夹"
                  onClick={() => setPendingDelete({ kind: "dir", skill, path: node.path })}
                >
                  <Trash2Icon className="size-3 text-destructive" />
                </Button>
              </span>
            </div>
            {open && (
              <>
                {renderTree(node.children, skill, depth + 1)}
                {creating?.skill === skill && creating.inDir === node.path && inlineInputJSX(baseIndent + 14)}
              </>
            )}
          </div>
        );
      }

      // file node
      const isSelected = selected?.skill === skill && selected.path === node.path;
      return (
        <div
          key={node.path}
          className={cn(
            "group relative flex items-center rounded text-sm",
            isSelected ? "bg-accent text-accent-foreground" : "hover:bg-muted",
          )}
        >
          <button
            type="button"
            className="flex min-w-0 flex-1 cursor-pointer select-none items-center gap-1 py-0.5 pr-1 text-left"
            style={{ paddingLeft: baseIndent + 16 }}
            onClick={() => setSelected({ skill, path: node.path })}
          >
            <FileTextIcon className="size-3.5 shrink-0 text-muted-foreground" />
            <span className="min-w-0 flex-1 truncate font-mono text-xs" title={node.path}>
              {node.name}
            </span>
          </button>
          <span
            className={cn(
              "absolute inset-y-0 right-1 hidden items-center rounded pl-1 group-hover:flex",
              isSelected ? "bg-accent" : "bg-muted",
            )}
          >
            <Button
              size="icon"
              variant="ghost"
              className="size-5"
              title="删除文件"
              onClick={() => setPendingDelete({ kind: "file", skill, path: node.path })}
            >
              <Trash2Icon className="size-3 text-destructive" />
            </Button>
          </span>
        </div>
      );
    });
  }

  const selectedSkill = selected ? (skills.find((s) => s.name === selected.skill) ?? null) : null;

  return (
    <div data-content-padding="false" className="flex flex-1 flex-col overflow-hidden">
      <div className="flex items-center gap-3 border-b px-4 py-2.5 lg:px-6">
        <div className="flex flex-col gap-0.5">
          <h1 className="font-semibold text-sm leading-tight">Skill</h1>
          <p className="text-muted-foreground text-xs">技能库 · agentskills.io 规范 · 按 Agent 授权可见</p>
        </div>
        {/* 缺口清单：agent 点名调用、但库里没有的 skill —— 直接是该补什么的依据。 */}
        {missing.length > 0 && (
          <Popover>
            <PopoverTrigger asChild>
              <Button size="sm" variant="outline" className="ml-auto">
                <AlertTriangleIcon className="size-3.5 text-amber-500" />
                {missing.length} 个未命中调用
              </Button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80">
              <p className="mb-2 text-muted-foreground text-xs">
                Agent 点名调用、但技能库里不存在的 skill。按被点名次数排序。
              </p>
              <div className="space-y-1">
                {missing.map((m) => (
                  <div key={m.skill} className="flex items-center gap-2 text-sm">
                    <code className="min-w-0 flex-1 truncate font-mono text-xs" title={m.skill}>
                      {m.skill}
                    </code>
                    <span className="shrink-0 text-muted-foreground text-xs tabular-nums">{m.calls} 次</span>
                    <span className="shrink-0 text-muted-foreground text-xs">{fmtTime(m.last_used)}</span>
                  </div>
                ))}
              </div>
            </PopoverContent>
          </Popover>
        )}
      </div>
      <div className="flex flex-1 flex-col overflow-hidden lg:flex-row">
        {/* ── 左侧文件树 ── */}
        <div className="flex w-full shrink-0 flex-col border-b lg:w-64 lg:border-r lg:border-b-0">
          <div className="flex flex-col gap-2 border-b p-2">
            <Button size="sm" variant="outline" className="w-full" onClick={() => setNewOpen(true)}>
              <PlusIcon className="size-3.5" />
              新建 Skill
            </Button>
            <input
              ref={uploadRef}
              type="file"
              accept=".zip,application/zip"
              className="hidden"
              onChange={onUploadPick}
            />
            <Button
              size="sm"
              variant="outline"
              className="w-full"
              disabled={uploading}
              onClick={() => uploadRef.current?.click()}
              title="上传包含 SKILL.md 的 .zip 压缩包"
            >
              <UploadIcon className="size-3.5" />
              {uploading ? "上传中…" : "上传压缩包"}
            </Button>
            <Input
              value={skillFilter}
              onChange={(e) => setSkillFilter(e.target.value)}
              placeholder="过滤 Skill / CWE / 标签…"
              className="h-7 text-xs"
            />
            <div className="flex flex-wrap gap-1">
              {[
                { key: "all", label: "全部" },
                { key: "web", label: "Web" },
                { key: "api", label: "API" },
                { key: "cloud", label: "Cloud" },
                { key: "android", label: "Android" },
                { key: "code", label: "Code" },
              ].map((d) => (
                <button
                  key={d.key}
                  type="button"
                  onClick={() => setDomainFilter(d.key)}
                  className={cn(
                    "rounded border px-1.5 py-0.5 text-[10px] transition",
                    domainFilter === d.key
                      ? "border-primary bg-primary text-primary-foreground"
                      : "bg-background text-muted-foreground hover:bg-muted",
                  )}
                >
                  {d.label}
                </button>
              ))}
              <Link
                href="/system/payload-lab"
                className="ml-auto rounded border border-dashed px-1.5 py-0.5 text-[10px] text-primary hover:bg-muted"
              >
                Payload Lab ↗
              </Link>
            </div>
          </div>
          {/* Radix viewport wraps children in a display:table div that grows with
              content — force it to block so long names truncate instead of
              widening the rows past the sidebar. */}
          <ScrollArea className="[&>[data-slot=scroll-area-viewport]>div]:!block flex-1">
            <div className="p-1">
              {skills
                .filter((s) => {
                  const q = skillFilter.trim().toLowerCase();
                  if (q) {
                    const hay = [s.name, s.description ?? "", ...(s.tags?.class ?? []), ...(s.tags?.cwe ?? [])]
                      .join(" ")
                      .toLowerCase();
                    if (!hay.includes(q)) return false;
                  }
                  if (domainFilter === "all") return true;
                  const classes = new Set((s.tags?.class ?? []).map((c) => c.toLowerCase()));
                  if (classes.size > 0) {
                    if (domainFilter === "web")
                      return (
                        classes.has("web") ||
                        classes.has("waf-bypass") ||
                        classes.has("xss") ||
                        classes.has("sqli") ||
                        classes.has("ssrf")
                      );
                    if (domainFilter === "api")
                      return (
                        classes.has("api") ||
                        classes.has("api-security") ||
                        classes.has("api-surface") ||
                        classes.has("graphql") ||
                        classes.has("bola")
                      );
                    if (domainFilter === "cloud")
                      return (
                        classes.has("cloud") || classes.has("kubernetes") || classes.has("k8s") || classes.has("iam")
                      );
                    if (domainFilter === "android")
                      return (
                        classes.has("android") || classes.has("mobile") || classes.has("apk") || classes.has("mastg")
                      );
                    if (domainFilter === "code")
                      return (
                        classes.has("cpg") ||
                        classes.has("variant-analysis") ||
                        classes.has("static-analysis") ||
                        classes.has("src") ||
                        classes.has("fuzzing")
                      );
                    return classes.has(domainFilter);
                  }
                  return s.name.toLowerCase().includes(domainFilter);
                })
                .map((s) => {
                  const isOpen = expanded.has(s.name);
                  const tree = buildTree(s.files);
                  const isSkillSelected = selected?.skill === s.name && selected.path === null;
                  return (
                    <div key={s.name}>
                      {/* skill 根节点 */}
                      <div
                        className={cn(
                          "group relative flex items-center rounded text-sm",
                          isSkillSelected ? "bg-accent text-accent-foreground" : "hover:bg-muted",
                        )}
                      >
                        <button
                          type="button"
                          className="flex min-w-0 flex-1 cursor-pointer select-none items-center gap-1 px-2 py-1 text-left"
                          onClick={() => {
                            toggleExpanded(s.name);
                            setSelected({ skill: s.name, path: null });
                          }}
                        >
                          <ChevronRightIcon
                            className={cn("size-3.5 shrink-0 transition-transform", isOpen && "rotate-90")}
                          />
                          {isOpen ? (
                            <FolderOpenIcon className="size-3.5 shrink-0 text-blue-500" />
                          ) : (
                            <FolderIcon className="size-3.5 shrink-0 text-blue-500" />
                          )}
                          <span className="min-w-0 flex-1 truncate font-semibold" title={s.name}>
                            {s.name}
                          </span>
                          {(s.ref_count ?? 0) > 0 && (
                            <span
                              className="shrink-0 rounded border px-1 text-[9px] text-muted-foreground"
                              title={`包含 ${s.ref_count} 个参考文档`}
                            >
                              {s.ref_count}ref
                            </span>
                          )}
                          {(s.kb_pack_count ?? 0) > 0 && (
                            <span
                              className="shrink-0 rounded border px-1 text-[9px] text-primary"
                              title={`包含 ${s.kb_pack_count} 个 KB 内容包`}
                            >
                              KB
                            </span>
                          )}
                          {s.calls > 0 && (
                            <span
                              className="shrink-0 rounded bg-muted px-1 text-[10px] text-muted-foreground tabular-nums"
                              title={`被调用 ${s.calls} 次 · 最近 ${fmtTime(s.last_used)}`}
                            >
                              {s.calls}
                            </span>
                          )}
                        </button>
                        <span
                          className={cn(
                            "absolute inset-y-0 right-1 hidden items-center gap-0.5 rounded pl-1 group-hover:flex",
                            isSkillSelected ? "bg-accent" : "bg-muted",
                          )}
                        >
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-5"
                            title="新建文件"
                            onClick={() => startCreate(s.name, "", "file")}
                          >
                            <FilePlusIcon className="size-3 text-muted-foreground" />
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-5"
                            title="新建文件夹"
                            onClick={() => startCreate(s.name, "", "dir")}
                          >
                            <FolderPlusIcon className="size-3 text-muted-foreground" />
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-5"
                            title="删除 Skill"
                            onClick={() => setPendingDelete({ kind: "skill", skill: s.name })}
                          >
                            <Trash2Icon className="size-3 text-destructive" />
                          </Button>
                        </span>
                      </div>

                      {/* 展开：递归文件树 */}
                      {isOpen && (
                        <>
                          {renderTree(tree, s.name, 0)}
                          {creating?.skill === s.name && creating.inDir === "" && inlineInputJSX(22)}
                        </>
                      )}
                    </div>
                  );
                })}

              {skills.length === 0 && <p className="p-3 text-muted-foreground text-xs">暂无 Skill，点击「新建」开始</p>}
            </div>
          </ScrollArea>
        </div>

        {/* ── 右侧面板 ── */}
        <div className="flex flex-1 flex-col overflow-auto p-4">
          {!selected && (
            <SkillsOverview
              skills={skills}
              missing={missing}
              onSelect={(name) => setSelected({ skill: name, path: null })}
            />
          )}

          {selected && selected.path === null && selectedSkill && (
            <div className="max-w-5xl space-y-5">
              <div>
                <h2 className="font-mono font-semibold text-base">{selectedSkill.name}</h2>
                {selectedSkill.description && (
                  <p className="mt-1 text-muted-foreground text-sm">{selectedSkill.description}</p>
                )}
                <div className="mt-2 flex flex-wrap gap-2">
                  {selectedSkill.license && (
                    <Badge variant="outline" className="font-normal text-xs">
                      License: {selectedSkill.license}
                    </Badge>
                  )}
                  {selectedSkill.compatibility && (
                    <Badge variant="secondary" className="font-normal text-xs">
                      {selectedSkill.compatibility}
                    </Badge>
                  )}
                  {selectedSkill.tags?.cwe?.map((c) => (
                    <Badge key={c} variant="outline" className="font-mono font-normal text-xs">
                      {c}
                    </Badge>
                  ))}
                  {selectedSkill.tags?.attack?.map((a) => (
                    <Badge key={a} variant="outline" className="font-mono font-normal text-xs">
                      {a}
                    </Badge>
                  ))}
                  {selectedSkill.tags?.class?.map((c) => (
                    <Badge key={c} variant="secondary" className="font-mono font-normal text-xs">
                      {c}
                    </Badge>
                  ))}
                </div>
              </div>

              {/* 左右分栏：配置（MCP/可见性）在左为主，调用统计在右为辅。
                  lg 以下放不下时用 flex-row-reverse 回落到单列——统计因 DOM 顺序在前，
                  窄屏时自然落到配置上方（与改版前的上下顺序一致）。 */}
              <div className="flex flex-col gap-6 lg:flex-row-reverse lg:items-start">
                {/* ── 右侧：调用统计 ── */}
                <div className="space-y-2 lg:w-80 lg:shrink-0">
                  <Label className="text-muted-foreground text-xs">调用统计</Label>
                  <div className="grid grid-cols-3 gap-2">
                    <div className="rounded-md border p-2">
                      <p className="font-semibold text-lg tabular-nums">{selectedSkill.calls}</p>
                      <p className="text-muted-foreground text-xs">总调用次数</p>
                    </div>
                    <div className="rounded-md border p-2">
                      <p className="font-semibold text-lg tabular-nums">{selectedSkill.tasks}</p>
                      <p className="text-muted-foreground text-xs">覆盖任务数</p>
                    </div>
                    <div className="rounded-md border p-2">
                      <p className="truncate font-medium text-sm" title={fmtTime(selectedSkill.last_used)}>
                        {fmtTime(selectedSkill.last_used)}
                      </p>
                      <p className="text-muted-foreground text-xs">最近调用</p>
                    </div>
                  </div>
                  {selectedSkill.usage_agents.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1">
                      <span className="text-muted-foreground text-xs">调用方：</span>
                      {selectedSkill.usage_agents.map((k) => (
                        <Badge key={k} variant="secondary" className="font-normal text-xs">
                          {k}
                        </Badge>
                      ))}
                    </div>
                  )}
                  {(() => {
                    if (usageLoading) {
                      return <p className="text-muted-foreground text-xs">加载调用明细…</p>;
                    }
                    if (usageCalls.length === 0) {
                      return <p className="text-muted-foreground text-xs">还没有调用记录。</p>;
                    }
                    const seenCalls = new Map<string, number>();
                    return (
                      <div className="rounded-md border">
                        <div className="border-b px-2 py-1 text-muted-foreground text-xs">
                          最近 {usageCalls.length} 次调用
                        </div>
                        <div className="max-h-56 overflow-y-auto">
                          {usageCalls.map((c) => {
                            const base = `${c.ts}-${c.agent_key}-${c.task_id}-${c.session_id ?? ""}`;
                            const seq = (seenCalls.get(base) ?? 0) + 1;
                            seenCalls.set(base, seq);
                            const callKey = seq === 1 ? base : `${base}#${seq}`;
                            let sourceLabel = "—";
                            if (c.task_id > 0) sourceLabel = `任务 #${c.task_id}`;
                            else if (c.session_id) sourceLabel = "对话会话";
                            return (
                              <div
                                key={callKey}
                                className="flex items-center gap-2 border-b px-2 py-1 text-xs last:border-b-0"
                              >
                                <span className="text-muted-foreground tabular-nums">{fmtTime(c.ts)}</span>
                                <Badge variant="outline" className="font-normal">
                                  {c.agent_key || "—"}
                                </Badge>
                                <span className="ml-auto text-muted-foreground">{sourceLabel}</span>
                              </div>
                            );
                          })}
                        </div>
                        {usageCalls.length >= usageLimit && (
                          <div className="border-t p-1.5 text-center">
                            <Button
                              type="button"
                              size="sm"
                              variant="ghost"
                              className="h-6 text-xs"
                              onClick={() => setUsageLimit((n) => n + 50)}
                            >
                              加载更多调用记录
                            </Button>
                          </div>
                        )}
                      </div>
                    );
                  })()}
                </div>

                {/* ── 左侧：元数据编辑 + 关联 MCP + 可见性 ── */}
                <div className="space-y-5 lg:min-w-0 lg:flex-1">
                  <div className="space-y-2 rounded-md border p-3">
                    <Label className="text-muted-foreground text-xs">元数据（SKILL.md frontmatter）</Label>
                    <div className="grid gap-2">
                      <div className="grid gap-1">
                        <Label className="text-xs">描述 (description)</Label>
                        <Textarea
                          rows={2}
                          className="text-xs"
                          value={metaDesc}
                          onChange={(e) => setMetaDesc(e.target.value)}
                        />
                      </div>
                      <div className="grid gap-2 sm:grid-cols-2">
                        <div className="grid gap-1">
                          <Label className="text-xs">License</Label>
                          <Input
                            className="h-8 text-xs"
                            value={metaLicense}
                            onChange={(e) => setMetaLicense(e.target.value)}
                          />
                        </div>
                        <div className="grid gap-1">
                          <Label className="text-xs">Compatibility</Label>
                          <Input
                            className="h-8 text-xs"
                            value={metaCompat}
                            onChange={(e) => setMetaCompat(e.target.value)}
                          />
                        </div>
                      </div>
                      <div className="grid gap-2 sm:grid-cols-3">
                        <div className="grid gap-1">
                          <Label className="text-xs">Class 标签（逗号分隔）</Label>
                          <Input
                            className="h-8 font-mono text-xs"
                            value={metaClassTags}
                            onChange={(e) => setMetaClassTags(e.target.value)}
                            placeholder="web, sqli"
                          />
                        </div>
                        <div className="grid gap-1">
                          <Label className="text-xs">CWE 标签</Label>
                          <Input
                            className="h-8 font-mono text-xs"
                            value={metaCweTags}
                            onChange={(e) => setMetaCweTags(e.target.value)}
                            placeholder="CWE-89"
                          />
                        </div>
                        <div className="grid gap-1">
                          <Label className="text-xs">ATT&CK 标签</Label>
                          <Input
                            className="h-8 font-mono text-xs"
                            value={metaAttackTags}
                            onChange={(e) => setMetaAttackTags(e.target.value)}
                            placeholder="T1190"
                          />
                        </div>
                      </div>
                      <div>
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={savingMeta}
                          onClick={() => void saveSkillMeta(selectedSkill)}
                        >
                          {savingMeta ? "保存中…" : "保存元数据"}
                        </Button>
                      </div>
                    </div>
                  </div>

                  <div className="space-y-2">
                    <Label className="text-muted-foreground text-xs">
                      关联 MCP
                      <span className="ml-1 font-normal">（加载 Skill 时才披露/解锁其工具）</span>
                    </Label>
                    {mcpOptions.length === 0 ? (
                      <p className="text-muted-foreground text-xs">暂无 MCP，可在「MCP」页添加。</p>
                    ) : (
                      <div className="flex flex-wrap gap-x-4 gap-y-2">
                        {mcpOptions.map((m) => {
                          const mcpId = `skill-detail-mcp-${m.id}`;
                          return (
                            <label
                              key={m.id}
                              htmlFor={mcpId}
                              className="flex cursor-pointer items-center gap-2 text-sm"
                            >
                              <Checkbox
                                id={mcpId}
                                checked={detailMcps.includes(m.name)}
                                onCheckedChange={(on) => toggleSkillMcp(selectedSkill.name, m.name, !!on)}
                              />
                              {m.name}
                            </label>
                          );
                        })}
                      </div>
                    )}
                  </div>

                  <div className="space-y-2">
                    <Label className="text-muted-foreground text-xs">可见性（按 Agent 授权）</Label>
                    <div className="space-y-2">
                      {agents.map((a) => {
                        const visId = `skill-detail-vis-${a.key}`;
                        return (
                          <label key={a.key} htmlFor={visId} className="flex cursor-pointer items-center gap-2 text-sm">
                            <Checkbox
                              id={visId}
                              checked={(visibility[selectedSkill.name] ?? []).includes(a.id)}
                              onCheckedChange={() => toggleVisibility(selectedSkill.name, a.id, a.name)}
                            />
                            {a.name}
                          </label>
                        );
                      })}
                      {agents.length === 0 && <span className="text-muted-foreground text-xs">（暂无 Agent）</span>}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {selected && selected.path !== null && (
            <div className="flex h-full flex-col gap-2">
              <div className="flex items-center gap-2 text-muted-foreground text-xs">
                <span className="font-medium text-foreground">{selected.skill}</span>
                <span>/</span>
                <span className="font-mono">{selected.path}</span>
                <Button size="sm" className="ml-auto" onClick={saveFile} disabled={!dirty || saving}>
                  {saving ? "保存中…" : "保存"}
                </Button>
              </div>
              {fileLoading ? (
                <p className="text-muted-foreground text-xs">加载中…</p>
              ) : (
                <Textarea
                  className="flex-1 resize-none font-mono text-xs"
                  value={fileContent}
                  onChange={(e) => {
                    setFileContent(e.target.value);
                    setDirty(true);
                  }}
                />
              )}
            </div>
          )}
        </div>
      </div>

      {/* ── 删除二次确认 ── */}
      <AlertDialog
        open={!!pendingDelete}
        onOpenChange={(o) => {
          if (!o) setPendingDelete(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {pendingDelete?.kind === "skill" && `删除 Skill「${pendingDelete.skill}」？`}
              {pendingDelete?.kind === "dir" && `删除文件夹「${pendingDelete.path}」？`}
              {pendingDelete?.kind === "file" && `删除文件「${pendingDelete.path}」？`}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {(() => {
                if (pendingDelete?.kind === "skill") {
                  return "将删除该 Skill 的全部文件、MCP 关联与可见性配置。此操作不可撤销。";
                }
                if (pendingDelete?.kind === "dir") {
                  return "将一并删除该文件夹下的所有文件。此操作不可撤销。";
                }
                return "此操作不可撤销。";
              })()}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={deleting}
              onClick={(e) => {
                e.preventDefault();
                void runPendingDelete();
              }}
            >
              {deleting ? "删除中…" : "删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* ── 新建 Skill 对话框 ── */}
      <Sheet open={newOpen} onOpenChange={setNewOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 data-[side=right]:sm:max-w-xl">
          <SheetHeader className="px-4 pt-4">
            <SheetTitle>新建 Skill</SheetTitle>
          </SheetHeader>
          <Tabs defaultValue="basic" className="flex min-h-0 flex-1 flex-col">
            <TabsList className="mx-4 mt-3 shrink-0 justify-start">
              <TabsTrigger value="basic">基本信息</TabsTrigger>
              <TabsTrigger value="mcp">
                关联 MCP
                {newMcps.length > 0 && (
                  <span className="ml-1.5 rounded-full bg-primary px-1.5 py-0.5 text-[10px] text-primary-foreground leading-none">
                    {newMcps.length}
                  </span>
                )}
              </TabsTrigger>
              <TabsTrigger value="visibility">
                可见性
                {newVisibility.length > 0 && (
                  <span className="ml-1.5 rounded-full bg-primary px-1.5 py-0.5 text-[10px] text-primary-foreground leading-none">
                    {newVisibility.length}
                  </span>
                )}
              </TabsTrigger>
            </TabsList>

            {/* 基本信息 */}
            <TabsContent
              value="basic"
              className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pt-4 pb-4 data-[state=inactive]:hidden"
            >
              <div className="grid gap-1.5">
                <Label htmlFor="sk-name">
                  名称 <span className="text-destructive">*</span>
                </Label>
                <Input
                  id="sk-name"
                  placeholder="sqli-deepdive"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                />
                <p className="text-muted-foreground text-xs">小写字母 / 数字 / 连字符，1–64 字符</p>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="sk-desc">
                  描述 <span className="text-destructive">*</span>
                </Label>
                <Textarea
                  id="sk-desc"
                  rows={2}
                  className="resize-none"
                  placeholder="这个 skill 做什么、何时使用。"
                  value={newDesc}
                  onChange={(e) => setNewDesc(e.target.value)}
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="grid gap-1.5">
                  <Label className="text-muted-foreground text-xs">license</Label>
                  <Input
                    placeholder="MIT / Proprietary"
                    value={newLicense}
                    onChange={(e) => setNewLicense(e.target.value)}
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label className="text-muted-foreground text-xs">compatibility</Label>
                  <Input
                    placeholder="需要 sqlmap、python3"
                    value={newCompat}
                    onChange={(e) => setNewCompat(e.target.value)}
                  />
                </div>
              </div>
              <div className="flex min-h-0 flex-1 flex-col gap-1.5">
                <Label htmlFor="sk-inst">
                  正文 <span className="font-normal text-muted-foreground text-xs">（留空自动生成骨架）</span>
                </Label>
                <Textarea
                  id="sk-inst"
                  className="min-h-40 flex-1 resize-none font-mono text-sm leading-relaxed"
                  placeholder={"## 执行方法\n\n1. 先探测错误\n2. 区分盲注类型\n\n脚本放 scripts/ 目录。"}
                  value={newInst}
                  onChange={(e) => setNewInst(e.target.value)}
                />
              </div>
            </TabsContent>

            {/* 关联 MCP */}
            <TabsContent value="mcp" className="overflow-y-auto px-4 pt-4 pb-4 data-[state=inactive]:hidden">
              <p className="mb-3 text-muted-foreground text-xs">加载 Skill 时才披露并解锁所选 MCP 的工具。</p>
              {mcpOptions.length === 0 ? (
                <p className="text-muted-foreground text-xs">暂无 MCP，可在「MCP」页添加。</p>
              ) : (
                <div className="flex flex-col gap-2">
                  {mcpOptions.map((m) => {
                    const mcpId = `skill-new-mcp-${m.id}`;
                    return (
                      <label key={m.id} htmlFor={mcpId} className="flex cursor-pointer items-center gap-2 text-sm">
                        <Checkbox
                          id={mcpId}
                          checked={newMcps.includes(m.name)}
                          onCheckedChange={(on) =>
                            setNewMcps((cur) => (on ? [...cur, m.name] : cur.filter((n) => n !== m.name)))
                          }
                        />
                        {m.name}
                      </label>
                    );
                  })}
                </div>
              )}
            </TabsContent>

            {/* 可见性 */}
            <TabsContent value="visibility" className="overflow-y-auto px-4 pt-4 pb-4 data-[state=inactive]:hidden">
              <p className="mb-3 text-muted-foreground text-xs">选中的 Agent 创建后即可见此 Skill。</p>
              {agents.length === 0 ? (
                <p className="text-muted-foreground text-xs">（暂无 Agent）</p>
              ) : (
                <div className="flex flex-col gap-2">
                  {agents.map((a) => {
                    const visId = `skill-new-vis-${a.key}`;
                    return (
                      <label key={a.key} htmlFor={visId} className="flex cursor-pointer items-center gap-2 text-sm">
                        <Checkbox
                          id={visId}
                          checked={newVisibility.includes(a.id)}
                          onCheckedChange={(on) =>
                            setNewVisibility((cur) => (on ? [...cur, a.id] : cur.filter((id) => id !== a.id)))
                          }
                        />
                        {a.name}
                      </label>
                    );
                  })}
                </div>
              )}
            </TabsContent>
          </Tabs>

          <SheetFooter className="flex-row justify-end gap-2 border-t px-4 py-3">
            <Button variant="outline" onClick={() => setNewOpen(false)}>
              取消
            </Button>
            <Button onClick={createNewSkill} disabled={creatingSkill}>
              {creatingSkill ? "创建中…" : "创建"}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </div>
  );
}
