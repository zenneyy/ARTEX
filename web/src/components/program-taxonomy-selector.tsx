"use client";

import * as React from "react";

import { ChevronDownIcon, ChevronRightIcon, ShieldCheckIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { api } from "@/lib/api";
import type { PlatformTaxonomy } from "@/lib/types";

let cachedTaxonomies: PlatformTaxonomy[] | null = null;
let inflightTaxonomies: Promise<PlatformTaxonomy[]> | null = null;

function loadTaxonomies(): Promise<PlatformTaxonomy[]> {
  if (cachedTaxonomies) return Promise.resolve(cachedTaxonomies);
  if (!inflightTaxonomies) {
    inflightTaxonomies = api
      .programTaxonomies()
      .then((list) => {
        cachedTaxonomies = list;
        return list;
      })
      .catch(() => {
        inflightTaxonomies = null;
        return [];
      });
  }
  return inflightTaxonomies;
}

export const SEVERITY_OPTIONS: {
  id: string;
  label: string;
  tier: string;
  dotClass: string;
}[] = [
  { id: "critical", label: "Critical", tier: "P1", dotClass: "bg-red-500" },
  { id: "high", label: "High", tier: "P2", dotClass: "bg-orange-500" },
  { id: "medium", label: "Medium", tier: "P3", dotClass: "bg-amber-500" },
  { id: "low", label: "Low", tier: "P4", dotClass: "bg-blue-500" },
  { id: "info", label: "Informative", tier: "P5", dotClass: "bg-slate-400" },
];

export function deriveAllowedSeverities(
  allowed?: string[],
  minReportSeverity?: string,
): string[] {
  if (allowed && allowed.length > 0) {
    return allowed;
  }
  switch ((minReportSeverity ?? "").trim().toLowerCase()) {
    case "critical":
    case "p1":
      return ["critical"];
    case "high":
    case "p2":
      return ["critical", "high"];
    case "medium":
    case "p3":
      return ["critical", "high", "medium"];
    case "low":
    case "p4":
      return ["critical", "high", "medium", "low"];
    default:
      return [];
  }
}

export interface ProgramTaxonomyValue {
  platform: string;
  allowedTaxonomyCategories: string[];
  allowedSeverities: string[];
  excludedVulnClasses: string;
  strictTaxonomy: boolean;
}

export function ProgramTaxonomySelector({
  value,
  onChange,
  compact = false,
}: {
  value: ProgramTaxonomyValue;
  onChange: (next: ProgramTaxonomyValue) => void;
  compact?: boolean;
}) {
  const [taxonomies, setTaxonomies] = React.useState<PlatformTaxonomy[]>(cachedTaxonomies ?? []);
  const [expandedCat, setExpandedCat] = React.useState<string | null>(null);

  React.useEffect(() => {
    let alive = true;
    void loadTaxonomies().then((list) => {
      if (alive) setTaxonomies(list);
    });
    return () => {
      alive = false;
    };
  }, []);

  const activeTax = React.useMemo(
    () => taxonomies.find((t) => t.platform === value.platform.toLowerCase()) ?? null,
    [taxonomies, value.platform],
  );

  function handlePlatformChange(nextPlatform: string) {
    const found = taxonomies.find((t) => t.platform === nextPlatform);
    const defaultCats = found?.default_selected_ids ?? [];
    const defaultSevs =
      value.allowedSeverities.length > 0
        ? value.allowedSeverities
        : nextPlatform === "bugcrowd"
          ? ["critical", "high", "medium"]
          : nextPlatform === "yeswehack" || nextPlatform === "intigriti" || nextPlatform === "hackerone"
            ? ["critical", "high", "medium", "low"]
            : [];
    onChange({
      ...value,
      platform: nextPlatform,
      allowedTaxonomyCategories: defaultCats,
      allowedSeverities: defaultSevs,
      strictTaxonomy: !!found,
    });
    setExpandedCat(null);
  }

  function toggleSeverity(id: string) {
    const set = new Set(value.allowedSeverities);
    if (set.has(id)) {
      set.delete(id);
    } else {
      set.add(id);
    }
    const ordered = SEVERITY_OPTIONS.map((o) => o.id).filter((k) => set.has(k));
    onChange({
      ...value,
      allowedSeverities: ordered,
    });
  }

  function toggleCategory(id: string) {
    const set = new Set(value.allowedTaxonomyCategories);
    if (set.has(id)) {
      set.delete(id);
    } else {
      set.add(id);
    }
    onChange({
      ...value,
      allowedTaxonomyCategories: Array.from(set),
    });
  }

  return (
    <div className="space-y-3 rounded-md border bg-muted/20 p-3">
      <div className={`grid gap-2 ${compact ? "sm:grid-cols-2" : "sm:grid-cols-2"}`}>
        <label className="flex flex-col gap-1 text-xs">
          <span className="text-muted-foreground">众测平台 / VRT 体系</span>
          <NativeSelect value={value.platform} onChange={(e) => handlePlatformChange(e.target.value)}>
            <NativeSelectOption value="">未指定</NativeSelectOption>
            <NativeSelectOption value="yeswehack">YesWeHack</NativeSelectOption>
            <NativeSelectOption value="bugcrowd">Bugcrowd (VRT P1–P5)</NativeSelectOption>
            <NativeSelectOption value="intigriti">Intigriti</NativeSelectOption>
            <NativeSelectOption value="hackerone">HackerOne</NativeSelectOption>
            <NativeSelectOption value="other">其他</NativeSelectOption>
          </NativeSelect>
        </label>

        <label className="flex flex-col gap-1 text-xs">
          <span className="text-muted-foreground">排除漏洞类型（逗号分隔，硬拦截）</span>
          <Input
            value={value.excludedVulnClasses}
            onChange={(e) => onChange({ ...value, excludedVulnClasses: e.target.value })}
            placeholder="例如：csrf, reflected_xss, request_smuggling, missing_headers"
          />
        </label>
      </div>

      {/* Individually checkable severity cards: Critical [P1] .. Informative [P5] */}
      <div className="space-y-2 border-t pt-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-xs font-medium">
            <span>允许上报的严重度（勾选需要提交的级别）</span>
            <Badge variant="secondary" className="text-[11px]">
              {value.allowedSeverities.length === 0
                ? "默认过滤 P5"
                : `已选 ${value.allowedSeverities.length}/5`}
            </Badge>
          </div>
          <div className="flex items-center gap-1">
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-6 px-2 text-[11px]"
              onClick={() => onChange({ ...value, allowedSeverities: ["critical", "high", "medium"] })}
            >
              P1–P3
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-6 px-2 text-[11px]"
              onClick={() => onChange({ ...value, allowedSeverities: ["critical", "high", "medium", "low"] })}
            >
              P1–P4
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-6 px-2 text-[11px]"
              onClick={() =>
                onChange({ ...value, allowedSeverities: SEVERITY_OPTIONS.map((o) => o.id) })
              }
            >
              全选
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-6 px-2 text-[11px]"
              onClick={() => onChange({ ...value, allowedSeverities: [] })}
            >
              清空
            </Button>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3 lg:grid-cols-5">
          {SEVERITY_OPTIONS.map((opt) => {
            const checked = value.allowedSeverities.includes(opt.id);
            const plat = value.platform.toLowerCase();
            const displayLabel =
              plat === "intigriti"
                ? opt.id === "critical"
                  ? "Critical / Exceptional"
                  : opt.id === "info"
                    ? "None"
                    : opt.label
                : opt.label;
            const displayTag =
              plat === "intigriti"
                ? opt.id === "critical"
                  ? "9.0–10.0"
                  : opt.id === "high"
                    ? "7.0–8.9"
                    : opt.id === "medium"
                      ? "4.0–6.9"
                      : opt.id === "low"
                        ? "0.1–3.9"
                        : "0.0"
                : plat === "yeswehack"
                  ? opt.id === "critical"
                    ? "9.0–10.0"
                    : opt.id === "high"
                      ? "7.0–8.9"
                      : opt.id === "medium"
                        ? "4.0–6.9"
                        : opt.id === "low"
                          ? "0.1–3.9"
                          : "0.0"
                  : opt.tier;
            return (
              <label
                key={opt.id}
                className={`flex cursor-pointer items-center gap-2 rounded-md border px-2.5 py-2 text-xs transition-colors ${
                  checked
                    ? "border-primary/60 bg-primary/5 font-medium"
                    : "bg-background/80 hover:bg-muted/40"
                }`}
              >
                <Checkbox checked={checked} onCheckedChange={() => toggleSeverity(opt.id)} />
                <span className={`size-2 shrink-0 rounded-full ${opt.dotClass}`} />
                <span className="truncate">
                  {displayLabel} <span className="font-mono text-[11px] text-muted-foreground">[{displayTag}]</span>
                </span>
              </label>
            );
          })}
        </div>
      </div>

      {activeTax && (
        <div className="space-y-2 border-t pt-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-xs font-medium">
              <ShieldCheckIcon className="size-3.5 text-primary" />
              <span>{activeTax.display_name} 可选分类（报告仅允许从已勾选分类中选取）</span>
              <Badge variant="secondary" className="text-[11px]">
                已选 {value.allowedTaxonomyCategories.length}/{activeTax.categories.length}
              </Badge>
            </div>
            <div className="flex items-center gap-1.5">
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-6 px-2 text-[11px]"
                onClick={() =>
                  onChange({
                    ...value,
                    allowedTaxonomyCategories: activeTax.default_selected_ids ?? activeTax.categories.map((c) => c.id),
                  })
                }
              >
                推荐默认
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-6 px-2 text-[11px]"
                onClick={() =>
                  onChange({
                    ...value,
                    allowedTaxonomyCategories: activeTax.categories.map((c) => c.id),
                  })
                }
              >
                全选
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-6 px-2 text-[11px]"
                onClick={() => onChange({ ...value, allowedTaxonomyCategories: [] })}
              >
                清空
              </Button>
            </div>
          </div>

          <div className="grid max-h-56 gap-1.5 overflow-y-auto pr-1 sm:grid-cols-2">
            {activeTax.categories.map((cat) => {
              const checked = value.allowedTaxonomyCategories.includes(cat.id);
              const isOpen = expandedCat === cat.id;
              return (
                <div key={cat.id} className="rounded border bg-background/80 p-2 text-xs">
                  <div className="flex items-center justify-between gap-1.5">
                    <label className="flex cursor-pointer items-center gap-2 font-medium leading-tight">
                      <Checkbox checked={checked} onCheckedChange={() => toggleCategory(cat.id)} />
                      <span>{cat.label}</span>
                    </label>
                    <button
                      type="button"
                      className="text-muted-foreground hover:text-foreground inline-flex items-center gap-0.5 text-[11px]"
                      onClick={() => setExpandedCat(isOpen ? null : cat.id)}
                      title="查看该分类包含的条目"
                    >
                      {cat.entries.length}
                      {isOpen ? <ChevronDownIcon className="size-3" /> : <ChevronRightIcon className="size-3" />}
                    </button>
                  </div>
                  {isOpen && (
                    <ul className="mt-2 max-h-32 space-y-0.5 overflow-y-auto border-t pt-1.5 font-mono text-[11px] text-muted-foreground">
                      {cat.entries.map((e, idx) => (
                        <li key={`${cat.id}-${idx}`} className="truncate" title={e.cwe ? `${e.name} — ${e.cwe}` : e.name}>
                          {e.cwe && !e.name.includes(e.cwe) ? `${e.name} — ${e.cwe}` : e.name}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              );
            })}
          </div>

          {activeTax.platform === "yeswehack" && (
            <div className="flex flex-wrap items-center gap-1.5 rounded bg-primary/5 px-2.5 py-1.5 text-[11px] text-muted-foreground">
              <Badge variant="outline" className="text-[10px]">
                YesWeHack 强校验
              </Badge>
              <span>保留精确名称 + CWE · 13 项 Vulnerable Part 下拉强制选 1 · 完整 CVSS 3.1 特征 · 12 项证据清单</span>
            </div>
          )}

          {activeTax.platform === "intigriti" && (
            <div className="flex flex-wrap items-center gap-1.5 rounded bg-primary/5 px-2.5 py-1.5 text-[11px] text-muted-foreground">
              <Badge variant="outline" className="text-[10px]">
                Intigriti CVSS 3.1 强校验
              </Badge>
              <span>None (0.0) · Low (0.1–3.9) · Medium (4.0–6.9) · High (7.0–8.9) · Critical (9.0–9.4) · Exceptional (9.5–10.0)</span>
            </div>
          )}

          <label className="flex items-center gap-2 text-xs">
            <Checkbox
              checked={value.strictTaxonomy}
              onCheckedChange={(v) => onChange({ ...value, strictTaxonomy: !!v })}
            />
            <span>严格分类校验（Reporter 写报告时必须命中已勾选分类与平台必填项，否则打回重写）</span>
          </label>
        </div>
      )}
    </div>
  );
}
