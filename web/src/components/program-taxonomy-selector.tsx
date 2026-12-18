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

export interface ProgramTaxonomyValue {
  platform: string;
  allowedTaxonomyCategories: string[];
  minReportSeverity: string;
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
    const defaultMin = nextPlatform === "bugcrowd" ? "medium" : value.minReportSeverity;
    onChange({
      ...value,
      platform: nextPlatform,
      allowedTaxonomyCategories: defaultCats,
      minReportSeverity: defaultMin,
      strictTaxonomy: !!found,
    });
    setExpandedCat(null);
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
      <div className={`grid gap-2 ${compact ? "sm:grid-cols-2" : "sm:grid-cols-3"}`}>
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
          <span className="text-muted-foreground">最低上报严重度（防止 P4/P5 误报）</span>
          <NativeSelect
            value={value.minReportSeverity}
            onChange={(e) => onChange({ ...value, minReportSeverity: e.target.value })}
          >
            <NativeSelectOption value="">不限（仍过滤 P5 公开数据）</NativeSelectOption>
            <NativeSelectOption value="medium">Medium / P3 及以上（排除 P4/P5）</NativeSelectOption>
            <NativeSelectOption value="high">High / P2 及以上</NativeSelectOption>
            <NativeSelectOption value="critical">仅 Critical / P1</NativeSelectOption>
            <NativeSelectOption value="low">Low / P4 及以上</NativeSelectOption>
          </NativeSelect>
        </label>

        <label className={`flex flex-col gap-1 text-xs ${compact ? "sm:col-span-2" : ""}`}>
          <span className="text-muted-foreground">排除漏洞类型（逗号分隔，硬拦截）</span>
          <Input
            value={value.excludedVulnClasses}
            onChange={(e) => onChange({ ...value, excludedVulnClasses: e.target.value })}
            placeholder="例如：csrf, reflected_xss, request_smuggling, missing_headers"
          />
        </label>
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
