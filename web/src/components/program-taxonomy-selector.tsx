"use client";

import * as React from "react";

import { ChevronDownIcon, ChevronRightIcon, ShieldCheckIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { api } from "@/lib/api";
import type { PlatformTaxonomy, ProgramTaxonomiesResponse, ReportLanguage } from "@/lib/types";

let cachedTaxonomyResponse: ProgramTaxonomiesResponse | null = null;
let inflightTaxonomyResponse: Promise<ProgramTaxonomiesResponse> | null = null;

const FALLBACK_PLATFORM_LABELS: Array<{ value: string; label: string }> = [
  { value: "yeswehack", label: "YesWeHack" },
  { value: "bugcrowd", label: "Bugcrowd (VRT P1–P5)" },
  { value: "intigriti", label: "Intigriti" },
  { value: "hackerone", label: "HackerOne" },
  { value: "other", label: "其他" },
];

export function getCachedProgramTaxonomyData(): ProgramTaxonomiesResponse | null {
  return cachedTaxonomyResponse;
}

export function loadProgramTaxonomyData(): Promise<ProgramTaxonomiesResponse> {
  if (cachedTaxonomyResponse) return Promise.resolve(cachedTaxonomyResponse);
  if (!inflightTaxonomyResponse) {
    inflightTaxonomyResponse = api
      .programTaxonomies()
      .then((res) => {
        cachedTaxonomyResponse = {
          taxonomies: res.taxonomies ?? [],
          platform_labels: res.platform_labels ?? {},
          severity_map: res.severity_map ?? {},
        };
        return cachedTaxonomyResponse;
      })
      .catch(() => {
        inflightTaxonomyResponse = null;
        return { taxonomies: [], platform_labels: {}, severity_map: {} };
      });
  }
  return inflightTaxonomyResponse;
}

export interface SeverityOption {
  id: string;
  label: string;
  shortLabel: string;
  tier: string;
  dotClass: string;
  bugcrowdCat?: string;
}

export interface PlatformSeverityPreset {
  label: string;
  ids: string[];
}

export interface PlatformSeverityConfig {
  title: string;
  emptyBadge: string;
  options: SeverityOption[];
  defaultSelected: string[];
  presets: PlatformSeverityPreset[];
  gridClass: string;
}

export const SEVERITY_OPTIONS: SeverityOption[] = [
  { id: "critical", label: "Critical", shortLabel: "Critical", tier: "P1", dotClass: "bg-red-500", bugcrowdCat: "P1" },
  { id: "high", label: "High", shortLabel: "High", tier: "P2", dotClass: "bg-orange-500", bugcrowdCat: "P2" },
  { id: "medium", label: "Medium", shortLabel: "Medium", tier: "P3", dotClass: "bg-amber-500", bugcrowdCat: "P3" },
  { id: "low", label: "Low", shortLabel: "Low", tier: "P4", dotClass: "bg-blue-500", bugcrowdCat: "P4" },
  { id: "info", label: "Informative", shortLabel: "Info", tier: "P5", dotClass: "bg-slate-400", bugcrowdCat: "P5" },
];

const BUGCROWD_SEV_TO_CAT: Record<string, string> = {
  critical: "P1",
  high: "P2",
  medium: "P3",
  low: "P4",
  info: "P5",
};

const BUGCROWD_CAT_TO_SEV: Record<string, string> = {
  P1: "critical",
  P2: "high",
  P3: "medium",
  P4: "low",
  P5: "info",
};

function applySeverityLabelsFromMap(
  plat: string,
  config: PlatformSeverityConfig,
  severityMap?: Record<string, Record<string, string>>,
): PlatformSeverityConfig {
  const mapForPlat = severityMap?.[plat];
  if (!mapForPlat) return config;
  return {
    ...config,
    options: config.options.map((opt) => {
      const apiKey = opt.id === "info" ? "none" : opt.id;
      const mapped = mapForPlat[apiKey] ?? mapForPlat[opt.id];
      if (!mapped) return opt;
      return {
        ...opt,
        label: mapped,
        shortLabel: opt.bugcrowdCat ? opt.shortLabel : mapped.split(" ")[0] || opt.shortLabel,
      };
    }),
  };
}

export function getPlatformSeverityConfig(
  platform?: string,
  severityMap?: Record<string, Record<string, string>>,
): PlatformSeverityConfig {
  const plat = (platform ?? "").trim().toLowerCase();
  if (plat === "bugcrowd") {
    const options: SeverityOption[] = [
      { id: "critical", label: "Critical", shortLabel: "P1", tier: "P1", dotClass: "bg-red-500", bugcrowdCat: "P1" },
      { id: "high", label: "Severe", shortLabel: "P2", tier: "P2", dotClass: "bg-orange-500", bugcrowdCat: "P2" },
      { id: "medium", label: "Moderate", shortLabel: "P3", tier: "P3", dotClass: "bg-amber-500", bugcrowdCat: "P3" },
      { id: "low", label: "Low", shortLabel: "P4", tier: "P4", dotClass: "bg-blue-500", bugcrowdCat: "P4" },
      {
        id: "info",
        label: "Informational",
        shortLabel: "P5",
        tier: "P5",
        dotClass: "bg-slate-400",
        bugcrowdCat: "P5",
      },
    ];
    return applySeverityLabelsFromMap(
      plat,
      {
        title: "Bugcrowd VRT 优先级（勾选允许提交的 P1–P5，与下方 VRT 分类同步）",
        emptyBadge: "默认过滤 P5",
        options,
        defaultSelected: ["critical", "high", "medium"],
        presets: [
          { label: "P1–P3", ids: ["critical", "high", "medium"] },
          { label: "P1–P4", ids: ["critical", "high", "medium", "low"] },
        ],
        gridClass: "flex flex-wrap gap-1.5",
      },
      severityMap,
    );
  }
  if (plat === "intigriti") {
    const options: SeverityOption[] = [
      {
        id: "exceptional",
        label: "Exceptional",
        shortLabel: "Exceptional",
        tier: "9.5–10.0",
        dotClass: "bg-fuchsia-600",
      },
      { id: "critical", label: "Critical", shortLabel: "Critical", tier: "9.0–9.4", dotClass: "bg-red-500" },
      { id: "high", label: "High", shortLabel: "High", tier: "7.0–8.9", dotClass: "bg-orange-500" },
      { id: "medium", label: "Medium", shortLabel: "Medium", tier: "4.0–6.9", dotClass: "bg-amber-500" },
      { id: "low", label: "Low", shortLabel: "Low", tier: "0.1–3.9", dotClass: "bg-blue-500" },
      { id: "info", label: "None", shortLabel: "None", tier: "0.0", dotClass: "bg-slate-400" },
    ];
    return applySeverityLabelsFromMap(
      plat,
      {
        title: "Intigriti Severity Selector（按 CVSS 3.1 分数档位勾选允许上报级别）",
        emptyBadge: "默认过滤 None (0.0)",
        options,
        defaultSelected: ["exceptional", "critical", "high", "medium", "low"],
        presets: [
          { label: "Medium+ (4.0–10.0)", ids: ["exceptional", "critical", "high", "medium"] },
          { label: "Low+ (0.1–10.0)", ids: ["exceptional", "critical", "high", "medium", "low"] },
        ],
        gridClass: "flex flex-wrap gap-1.5",
      },
      severityMap,
    );
  }
  if (plat === "yeswehack") {
    const options: SeverityOption[] = [
      { id: "critical", label: "Critical", shortLabel: "Critical", tier: "9.0–10.0", dotClass: "bg-red-500" },
      { id: "high", label: "High", shortLabel: "High", tier: "7.0–8.9", dotClass: "bg-orange-500" },
      { id: "medium", label: "Medium", shortLabel: "Medium", tier: "4.0–6.9", dotClass: "bg-amber-500" },
      { id: "low", label: "Low", shortLabel: "Low", tier: "0.1–3.9", dotClass: "bg-blue-500" },
      { id: "info", label: "Informative", shortLabel: "Info", tier: "0.0", dotClass: "bg-slate-400" },
    ];
    return applySeverityLabelsFromMap(
      plat,
      {
        title: "YesWeHack CVSS 3.1 严重度（勾选允许提交的分数档位）",
        emptyBadge: "默认过滤 0.0",
        options,
        defaultSelected: ["critical", "high", "medium", "low"],
        presets: [
          { label: "Medium+ (4.0–10.0)", ids: ["critical", "high", "medium"] },
          { label: "Low+ (0.1–10.0)", ids: ["critical", "high", "medium", "low"] },
        ],
        gridClass: "flex flex-wrap gap-1.5",
      },
      severityMap,
    );
  }
  if (plat === "hackerone") {
    const options: SeverityOption[] = [
      { id: "critical", label: "Critical", shortLabel: "Critical", tier: "9.0–10.0", dotClass: "bg-red-500" },
      { id: "high", label: "High", shortLabel: "High", tier: "7.0–8.9", dotClass: "bg-orange-500" },
      { id: "medium", label: "Medium", shortLabel: "Medium", tier: "4.0–6.9", dotClass: "bg-amber-500" },
      { id: "low", label: "Low", shortLabel: "Low", tier: "0.1–3.9", dotClass: "bg-blue-500" },
      { id: "info", label: "None", shortLabel: "None", tier: "0.0", dotClass: "bg-slate-400" },
    ];
    return applySeverityLabelsFromMap(
      plat,
      {
        title: "HackerOne CVSS 3.1 严重度（勾选允许提交的分数档位）",
        emptyBadge: "默认过滤 None (0.0)",
        options,
        defaultSelected: ["critical", "high", "medium", "low"],
        presets: [
          { label: "Medium+ (4.0–10.0)", ids: ["critical", "high", "medium"] },
          { label: "Low+ (0.1–10.0)", ids: ["critical", "high", "medium", "low"] },
        ],
        gridClass: "flex flex-wrap gap-1.5",
      },
      severityMap,
    );
  }
  const options: SeverityOption[] = [
    { id: "critical", label: "Critical", shortLabel: "Critical", tier: "9.0–10.0", dotClass: "bg-red-500" },
    { id: "high", label: "High", shortLabel: "High", tier: "7.0–8.9", dotClass: "bg-orange-500" },
    { id: "medium", label: "Medium", shortLabel: "Medium", tier: "4.0–6.9", dotClass: "bg-amber-500" },
    { id: "low", label: "Low", shortLabel: "Low", tier: "0.1–3.9", dotClass: "bg-blue-500" },
    { id: "info", label: "Informative", shortLabel: "Info", tier: "0.0", dotClass: "bg-slate-400" },
  ];
  return {
    title: "允许上报的严重度（勾选需要提交的级别）",
    emptyBadge: "默认过滤 0.0 / Info",
    options,
    defaultSelected: platform ? ["critical", "high", "medium", "low"] : [],
    presets: [
      { label: "Medium+", ids: ["critical", "high", "medium"] },
      { label: "Low+", ids: ["critical", "high", "medium", "low"] },
    ],
    gridClass: "flex flex-wrap gap-1.5",
  };
}

export function formatPlatformSeveritySummary(platform: string | undefined, severities: string[]): string {
  const cfg = getPlatformSeverityConfig(platform);
  return severities.map((id) => cfg.options.find((o) => o.id === id)?.shortLabel ?? id).join("/");
}

export function deriveAllowedSeverities(allowed?: string[], minReportSeverity?: string, platform?: string): string[] {
  const isInti = (platform ?? "").trim().toLowerCase() === "intigriti";
  if (allowed && allowed.length > 0) {
    return allowed;
  }
  const top = isInti ? ["exceptional", "critical"] : ["critical"];
  const minSev = (minReportSeverity ?? "").trim().toLowerCase();
  if (minSev === "exceptional") return isInti ? ["exceptional"] : ["critical"];
  if (minSev === "critical" || minSev === "p1") return top;
  if (minSev === "high" || minSev === "p2") return [...top, "high"];
  if (minSev === "medium" || minSev === "p3") return [...top, "high", "medium"];
  if (minSev === "low" || minSev === "p4") return [...top, "high", "medium", "low"];
  return [];
}

export interface ProgramTaxonomyValue {
  platform: string;
  allowedTaxonomyCategories: string[];
  allowedSeverities: string[];
  excludedVulnClasses: string;
  strictTaxonomy: boolean;
  reportLanguage?: ReportLanguage | "";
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
  const uid = React.useId();
  const [taxonomyData, setTaxonomyData] = React.useState<ProgramTaxonomiesResponse>(
    () => cachedTaxonomyResponse ?? { taxonomies: [], platform_labels: {}, severity_map: {} },
  );
  const [expandedCat, setExpandedCat] = React.useState<string | null>(null);

  React.useEffect(() => {
    let alive = true;
    void loadProgramTaxonomyData().then((res) => {
      if (alive) setTaxonomyData(res);
    });
    return () => {
      alive = false;
    };
  }, []);

  const taxonomies: PlatformTaxonomy[] = taxonomyData.taxonomies;
  const plat = value.platform.trim().toLowerCase();
  const sevConfig = React.useMemo(
    () => getPlatformSeverityConfig(plat, taxonomyData.severity_map),
    [plat, taxonomyData.severity_map],
  );
  const activeTax = React.useMemo(() => taxonomies.find((t) => t.platform === plat) ?? null, [taxonomies, plat]);
  const platformOptions = React.useMemo(() => {
    const labels = taxonomyData.platform_labels ?? {};
    const seen = new Set<string>();
    const options: Array<{ value: string; label: string }> = [];
    for (const item of FALLBACK_PLATFORM_LABELS) {
      seen.add(item.value);
      let label = item.label;
      if (labels[item.value]) {
        label = item.value === "bugcrowd" ? `${labels[item.value]} (VRT P1–P5)` : labels[item.value];
      }
      options.push({
        value: item.value,
        label,
      });
    }
    for (const [k, label] of Object.entries(labels)) {
      if (!seen.has(k)) {
        seen.add(k);
        options.push({ value: k, label });
      }
    }
    return options;
  }, [taxonomyData.platform_labels]);

  function syncBugcrowdCategoriesFromSeverities(sevs: string[]): string[] {
    return sevs.map((id) => BUGCROWD_SEV_TO_CAT[id]).filter(Boolean);
  }

  function handlePlatformChange(nextPlatform: string) {
    const nextPlat = nextPlatform.trim().toLowerCase();
    const found = taxonomies.find((t) => t.platform === nextPlat);
    const nextCfg = getPlatformSeverityConfig(nextPlat, taxonomyData.severity_map);
    const nextSevs = [...nextCfg.defaultSelected];
    const defaultCats =
      nextPlat === "bugcrowd" ? syncBugcrowdCategoriesFromSeverities(nextSevs) : (found?.default_selected_ids ?? []);
    const isBounty = ["bugcrowd", "hackerone", "intigriti", "yeswehack"].includes(nextPlat);
    const prevWasBounty = ["bugcrowd", "hackerone", "intigriti", "yeswehack"].includes(plat);
    let nextLang = value.reportLanguage ?? "";
    if (isBounty && !nextLang) {
      nextLang = "en";
    } else if (!isBounty && prevWasBounty && value.reportLanguage === "en") {
      nextLang = "";
    }
    onChange({
      ...value,
      platform: nextPlatform,
      allowedTaxonomyCategories: defaultCats,
      allowedSeverities: nextSevs,
      strictTaxonomy: !!found,
      reportLanguage: nextLang,
    });
    setExpandedCat(null);
  }

  function applySeverities(nextSet: Set<string>) {
    const ordered = sevConfig.options.map((o) => o.id).filter((k) => nextSet.has(k));
    const nextCats =
      plat === "bugcrowd" ? syncBugcrowdCategoriesFromSeverities(ordered) : value.allowedTaxonomyCategories;
    onChange({
      ...value,
      allowedSeverities: ordered,
      allowedTaxonomyCategories: nextCats,
    });
  }

  function toggleSeverity(id: string) {
    const set = new Set(value.allowedSeverities);
    if (set.has(id)) {
      set.delete(id);
    } else {
      set.add(id);
    }
    applySeverities(set);
  }

  function toggleCategory(id: string) {
    const set = new Set(value.allowedTaxonomyCategories);
    if (set.has(id)) {
      set.delete(id);
    } else {
      set.add(id);
    }
    const nextCats = Array.from(set);
    if (plat === "bugcrowd") {
      const sevSet = new Set(nextCats.map((c) => BUGCROWD_CAT_TO_SEV[c.toUpperCase()]).filter(Boolean));
      const orderedSevs = sevConfig.options.map((o) => o.id).filter((k) => sevSet.has(k));
      onChange({
        ...value,
        allowedTaxonomyCategories: nextCats,
        allowedSeverities: orderedSevs,
      });
      return;
    }
    onChange({
      ...value,
      allowedTaxonomyCategories: nextCats,
    });
  }

  const validSelectedCount = sevConfig.options.filter((o) => value.allowedSeverities.includes(o.id)).length;

  return (
    <div className="space-y-3 rounded-md border bg-muted/20 p-3">
      <div className={`grid gap-2 ${compact ? "sm:grid-cols-3" : "sm:grid-cols-3"}`}>
        <label htmlFor={`${uid}-platform`} className="flex flex-col gap-1 text-xs">
          <span className="text-muted-foreground">众测平台 / VRT 体系</span>
          <NativeSelect
            id={`${uid}-platform`}
            value={value.platform}
            onChange={(e) => handlePlatformChange(e.target.value)}
          >
            <NativeSelectOption value="">未指定（内部通用报告）</NativeSelectOption>
            {platformOptions.map((opt) => (
              <NativeSelectOption key={opt.value} value={opt.value}>
                {opt.label}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </label>

        <label htmlFor={`${uid}-report-lang`} className="flex flex-col gap-1 text-xs">
          <span className="text-muted-foreground">报告输出语言 (Report Language)</span>
          <NativeSelect
            id={`${uid}-report-lang`}
            value={value.reportLanguage ?? ""}
            onChange={(e) => onChange({ ...value, reportLanguage: e.target.value as ReportLanguage | "" })}
          >
            <NativeSelectOption value="">自动（众测平台默认 English · 内部默认中文）</NativeSelectOption>
            <NativeSelectOption value="en">English (Bug Bounty / Triage Standard)</NativeSelectOption>
            <NativeSelectOption value="zh">中文（专业渗透测试 / 分诊报告）</NativeSelectOption>
          </NativeSelect>
        </label>

        <label htmlFor={`${uid}-excluded-vuln`} className="flex flex-col gap-1 text-xs">
          <span className="text-muted-foreground">排除漏洞类型（逗号分隔，硬拦截）</span>
          <Input
            id={`${uid}-excluded-vuln`}
            value={value.excludedVulnClasses}
            onChange={(e) => onChange({ ...value, excludedVulnClasses: e.target.value })}
            placeholder="例如：csrf, reflected_xss, request_smuggling, missing_headers"
          />
        </label>
      </div>

      {/* Platform-native individually checkable severity cards */}
      <div className="space-y-2 border-t pt-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 font-medium text-xs">
            <span>{sevConfig.title}</span>
            <Badge variant="secondary" className="text-[11px]">
              {validSelectedCount === 0
                ? sevConfig.emptyBadge
                : `已选 ${validSelectedCount}/${sevConfig.options.length}`}
            </Badge>
          </div>
          <div className="flex flex-wrap items-center gap-1">
            {sevConfig.presets.map((preset) => (
              <Button
                key={preset.label}
                type="button"
                variant="outline"
                size="sm"
                className="h-6 px-2 text-[11px]"
                onClick={() => applySeverities(new Set(preset.ids))}
              >
                {preset.label}
              </Button>
            ))}
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-6 px-2 text-[11px]"
              onClick={() => applySeverities(new Set(sevConfig.options.map((o) => o.id)))}
            >
              全选
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-6 px-2 text-[11px]"
              onClick={() => applySeverities(new Set())}
            >
              清空
            </Button>
          </div>
        </div>

        <div className={sevConfig.gridClass}>
          {sevConfig.options.map((opt) => {
            const checked = value.allowedSeverities.includes(opt.id);
            const optId = `${uid}-sev-${opt.id}`;
            return (
              <label
                key={opt.id}
                htmlFor={optId}
                className={`flex shrink-0 cursor-pointer items-center gap-2 whitespace-nowrap rounded-md border px-2.5 py-2 text-xs transition-colors ${
                  checked ? "border-primary/60 bg-primary/5 font-medium" : "bg-background/80 hover:bg-muted/40"
                }`}
              >
                <Checkbox id={optId} checked={checked} onCheckedChange={() => toggleSeverity(opt.id)} />
                <span className={`size-2 shrink-0 rounded-full ${opt.dotClass}`} />
                <span className="whitespace-nowrap">
                  {opt.label} <span className="font-mono text-[11px] text-muted-foreground">[{opt.tier}]</span>
                </span>
              </label>
            );
          })}
        </div>

        {plat === "hackerone" && (
          <div className="flex flex-wrap items-center gap-1.5 rounded bg-primary/5 px-2.5 py-1.5 text-[11px] text-muted-foreground">
            <Badge variant="outline" className="text-[10px]">
              HackerOne CVSS 3.1
            </Badge>
            <span>None (0.0) · Low (0.1–3.9) · Medium (4.0–6.9) · High (7.0–8.9) · Critical (9.0–10.0) · CWE 分类</span>
          </div>
        )}
      </div>

      {activeTax && (
        <div className="space-y-2 border-t pt-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-medium text-xs">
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
                onClick={() => {
                  const nextCats = activeTax.default_selected_ids ?? activeTax.categories.map((c) => c.id);
                  if (plat === "bugcrowd") {
                    const sevSet = new Set(nextCats.map((c) => BUGCROWD_CAT_TO_SEV[c.toUpperCase()]).filter(Boolean));
                    onChange({
                      ...value,
                      allowedTaxonomyCategories: nextCats,
                      allowedSeverities: sevConfig.options.map((o) => o.id).filter((k) => sevSet.has(k)),
                    });
                    return;
                  }
                  onChange({ ...value, allowedTaxonomyCategories: nextCats });
                }}
              >
                推荐默认
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-6 px-2 text-[11px]"
                onClick={() => {
                  const nextCats = activeTax.categories.map((c) => c.id);
                  if (plat === "bugcrowd") {
                    onChange({
                      ...value,
                      allowedTaxonomyCategories: nextCats,
                      allowedSeverities: sevConfig.options.map((o) => o.id),
                    });
                    return;
                  }
                  onChange({ ...value, allowedTaxonomyCategories: nextCats });
                }}
              >
                全选
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-6 px-2 text-[11px]"
                onClick={() =>
                  onChange({
                    ...value,
                    allowedTaxonomyCategories: [],
                    ...(plat === "bugcrowd" ? { allowedSeverities: [] } : {}),
                  })
                }
              >
                清空
              </Button>
            </div>
          </div>

          <div className="grid max-h-56 gap-1.5 overflow-y-auto pr-1 sm:grid-cols-2">
            {activeTax.categories.map((cat) => {
              const checked = value.allowedTaxonomyCategories.includes(cat.id);
              const isOpen = expandedCat === cat.id;
              const catId = `${uid}-cat-${cat.id}`;
              return (
                <div key={cat.id} className="rounded border bg-background/80 p-2 text-xs">
                  <div className="flex items-center justify-between gap-1.5">
                    <label htmlFor={catId} className="flex cursor-pointer items-center gap-2 font-medium leading-tight">
                      <Checkbox id={catId} checked={checked} onCheckedChange={() => toggleCategory(cat.id)} />
                      <span>{cat.label}</span>
                    </label>
                    <button
                      type="button"
                      className="inline-flex items-center gap-0.5 text-[11px] text-muted-foreground hover:text-foreground"
                      onClick={() => setExpandedCat(isOpen ? null : cat.id)}
                      title="查看该分类包含的条目"
                    >
                      {cat.entries.length}
                      {isOpen ? <ChevronDownIcon className="size-3" /> : <ChevronRightIcon className="size-3" />}
                    </button>
                  </div>
                  {isOpen && (
                    <ul className="mt-2 max-h-32 space-y-0.5 overflow-y-auto border-t pt-1.5 font-mono text-[11px] text-muted-foreground">
                      {cat.entries.map((e) => (
                        <li
                          key={`${cat.id}-${e.name}-${e.cwe ?? ""}`}
                          className="truncate"
                          title={e.cwe ? `${e.name} — ${e.cwe}` : e.name}
                        >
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

          {activeTax.platform === "bugcrowd" && (
            <div className="flex flex-wrap items-center gap-1.5 rounded bg-primary/5 px-2.5 py-1.5 text-[11px] text-muted-foreground">
              <Badge variant="outline" className="text-[10px]">
                Bugcrowd VRT
              </Badge>
              <span>
                研究者表单采用 VRT（P1 Critical / P2 Severe / P3 Moderate / P4 Low / P5 Informational）；CVSS 3.1
                仅用于内部影响核验
              </span>
            </div>
          )}

          {activeTax.platform === "intigriti" && (
            <div className="flex flex-wrap items-center gap-1.5 rounded bg-primary/5 px-2.5 py-1.5 text-[11px] text-muted-foreground">
              <Badge variant="outline" className="text-[10px]">
                Intigriti CVSS 3.1 强校验
              </Badge>
              <span>
                None (0.0) · Low (0.1–3.9) · Medium (4.0–6.9) · High (7.0–8.9) · Critical (9.0–9.4) · Exceptional
                (9.5–10.0)
              </span>
            </div>
          )}

          <label htmlFor={`${uid}-strict-tax`} className="flex items-center gap-2 text-xs">
            <Checkbox
              id={`${uid}-strict-tax`}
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
