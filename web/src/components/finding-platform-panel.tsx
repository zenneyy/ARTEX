"use client";

import * as React from "react";

import { ChevronDownIcon, Code2Icon, ShieldCheckIcon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { EvidenceView } from "@/components/evidence-view";
import { getCachedProgramTaxonomyData, loadProgramTaxonomyData } from "@/components/program-taxonomy-selector";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import type { Finding, ProgramProfile, ProgramTaxonomiesResponse } from "@/lib/types";

const FALLBACK_PLATFORM_LABELS: Record<string, string> = {
  bugcrowd: "Bugcrowd",
  hackerone: "HackerOne",
  intigriti: "Intigriti",
  yeswehack: "YesWeHack",
  other: "Custom / Internal",
};

const FALLBACK_BUGCROWD_PRIORITY_MAP: Record<string, string> = {
  exceptional: "P1 — Critical",
  critical: "P1 — Critical",
  high: "P2 — Severe",
  medium: "P3 — Moderate",
  low: "P4 — Low",
};

function bugcrowdPriorityFromSeverity(sev?: string, severityMap?: Record<string, Record<string, string>>): string {
  const k = (sev ?? "").trim().toLowerCase();
  const mapKey = k === "info" ? "none" : k;
  const bcMap = severityMap?.bugcrowd as Record<string, string> | undefined;
  const fromApi = bcMap?.[mapKey] ?? bcMap?.[k];
  if (fromApi) return fromApi;
  return FALLBACK_BUGCROWD_PRIORITY_MAP[k] ?? "P5 — Informational";
}

function formatSeverityDisplay(
  finding: Finding,
  platformKey: string,
  severityMap?: Record<string, Record<string, string>>,
): string {
  if (platformKey === "bugcrowd") {
    return bugcrowdPriorityFromSeverity(finding.severity, severityMap);
  }
  const rawSev: string | undefined = finding.severity;
  const sevKey = (rawSev ?? "").trim().toLowerCase();
  const apiKey = sevKey === "info" ? "none" : sevKey;
  const mapped = severityMap?.[platformKey]?.[apiKey] ?? severityMap?.[platformKey]?.[sevKey];
  const baseLabel = mapped || finding.severity.toUpperCase();
  if (finding.cvss_score && finding.cvss_score > 0) {
    return `${baseLabel} (${finding.cvss_score.toFixed(1)})`;
  }
  return baseLabel;
}

function CopyFieldRow({
  label,
  value,
  mono = false,
  badge,
}: {
  label: string;
  value?: string | number | null;
  mono?: boolean;
  badge?: React.ReactNode;
}) {
  const str = value !== undefined && value !== null ? String(value).trim() : "";
  if (!str && !badge) return null;

  return (
    <div className="flex flex-col gap-1 border-b py-2 last:border-b-0 sm:flex-row sm:items-center sm:justify-between sm:gap-3">
      <span className="shrink-0 font-medium text-muted-foreground text-xs">{label}</span>
      <div className="flex min-w-0 flex-1 items-center justify-end gap-2">
        {badge}
        {str ? (
          <>
            <span
              className={`min-w-0 break-all text-right text-xs ${mono ? "font-mono text-foreground" : "text-foreground"}`}
            >
              {str}
            </span>
            <CopyButton
              text={str}
              label=""
              size="sm"
              variant="ghost"
              className="h-6 w-6 shrink-0 px-0"
              successMessage={`已复制 ${label}`}
            />
          </>
        ) : null}
      </div>
    </div>
  );
}

/**
 * Outside-report helper panel displaying platform submission metadata,
 * taxonomy/VRT/CWE/CVSS classification, metric rationale, and raw scanner
 * evidence cleanly separated from the copyable report prose.
 */
export function FindingPlatformPanel({
  finding,
  programProfile,
}: {
  finding: Finding;
  programProfile?: ProgramProfile | null;
}) {
  // Keep raw scanner/PoC evidence collapsed when clean Reporter prose already exists,
  // and open by default when report prose has not been generated yet.
  const [rawOpen, setRawOpen] = React.useState(!finding.report);
  const [taxonomyMeta, setTaxonomyMeta] = React.useState<ProgramTaxonomiesResponse | null>(() =>
    getCachedProgramTaxonomyData(),
  );

  React.useEffect(() => {
    setRawOpen(!finding.report);
  }, [finding.report]);

  React.useEffect(() => {
    let alive = true;
    void loadProgramTaxonomyData().then((meta) => {
      if (alive) setTaxonomyMeta(meta);
    });
    return () => {
      alive = false;
    };
  }, []);

  const rawTitle = finding.name ? finding.name : finding.vulnclass;
  const title = (rawTitle ?? "").trim();
  const platformKey = (programProfile?.platform ?? "").trim().toLowerCase();
  const platformName =
    taxonomyMeta?.platform_labels?.[platformKey] ??
    FALLBACK_PLATFORM_LABELS[platformKey] ??
    (programProfile?.platform || "Standard / Internal");
  const severityDisplay = formatSeverityDisplay(finding, platformKey, taxonomyMeta?.severity_map);

  const endpointLine = [finding.http_method, finding.target_endpoint].filter(Boolean).join(" ").trim();
  const copyAllSummary = [
    `Title: ${title}`,
    `Platform: ${platformName}`,
    finding.taxonomy_entry ? `Taxonomy / VRT: ${finding.taxonomy_entry}` : "",
    finding.vulnerable_part ? `Vulnerable Part: ${finding.vulnerable_part}` : "",
    finding.cwe_id ? `CWE: ${finding.cwe_id}` : "",
    `Severity: ${severityDisplay}`,
    finding.cvss_vector
      ? `CVSS 3.1: ${finding.cvss_vector}${finding.cvss_score ? ` (${finding.cvss_score.toFixed(1)})` : ""}`
      : "",
    endpointLine ? `Target Endpoint: ${endpointLine}` : "",
    finding.parameter ? `Parameter: ${finding.parameter}` : "",
    finding.preconditions ? `Preconditions: ${finding.preconditions}` : "",
    finding.triage_reason ? `Metric Rationale: ${finding.triage_reason}` : "",
  ]
    .filter(Boolean)
    .join("\n");

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex-row items-start justify-between gap-2 pb-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-sm">
              <ShieldCheckIcon className="size-4 text-primary" /> 平台表单填写助手与分诊元数据
            </CardTitle>
            <CardDescription className="mt-1 text-xs">
              独立外置于报告正文之外：用于 Bugcrowd / HackerOne / Intigriti / YesWeHack
              表单逐项粘贴，不会混入可复制或导出的报告正文。
            </CardDescription>
          </div>
          <CopyButton
            text={copyAllSummary}
            label="复制全部字段"
            size="sm"
            variant="outline"
            successMessage="已复制平台表单摘要"
          />
        </CardHeader>
        <CardContent className="pt-0">
          <div className="rounded-md border bg-muted/20 px-3 py-1">
            <CopyFieldRow label="Title / 漏洞标题" value={title} />
            <CopyFieldRow label="Platform / 目标平台" value={platformName} />
            <CopyFieldRow
              label="Taxonomy / VRT 分类"
              value={finding.taxonomy_entry ? finding.taxonomy_entry : finding.vulnclass}
              mono
            />
            <CopyFieldRow label="Vulnerable Part / 受影响部件" value={finding.vulnerable_part} mono />
            <CopyFieldRow label="CWE Identifier" value={finding.cwe_id} mono />
            <CopyFieldRow
              label="Severity / 平台优先级"
              value={severityDisplay}
              badge={<StatusBadge domain="severity" value={finding.severity} dot />}
            />
            <CopyFieldRow
              label="CVSS v3.1 Vector"
              value={finding.cvss_vector}
              mono
              badge={
                finding.cvss_score && finding.cvss_score > 0 ? (
                  <Badge variant="secondary" className="font-mono text-[11px]">
                    {finding.cvss_score.toFixed(1)}
                  </Badge>
                ) : null
              }
            />
            <CopyFieldRow label="Affected Endpoint / URL" value={endpointLine} mono />
            <CopyFieldRow label="Parameter / 可控输入" value={finding.parameter} mono />
            <CopyFieldRow label="Preconditions / 前置条件" value={finding.preconditions} />
            <CopyFieldRow label="Verification Strategy" value={finding.verification_strategy} mono />
            <CopyFieldRow label="Metric Rationale / 定级依据" value={finding.triage_reason} />
            <CopyFieldRow
              label="Audit / Triage Status"
              value={finding.audit_verdict ? finding.audit_verdict : finding.status}
              badge={<StatusBadge domain="finding" value={finding.status} dot />}
            />
          </div>
        </CardContent>
      </Card>

      <Card>
        <Collapsible open={rawOpen} onOpenChange={setRawOpen}>
          <CardHeader className="py-3">
            <CollapsibleTrigger asChild>
              <button type="button" className="flex w-full items-center justify-between text-left">
                <span className="flex items-center gap-2 font-semibold text-sm">
                  <Code2Icon className="size-4 text-muted-foreground" />
                  原始扫描证据 / Raw PoC（外置参考，不混入成品报告）
                </span>
                <span className="flex items-center gap-1 text-muted-foreground text-xs">
                  {finding.evidence ? `${finding.evidence.length} 字符` : "无内容"}
                  <ChevronDownIcon className={`size-4 transition-transform ${rawOpen ? "rotate-180" : ""}`} />
                </span>
              </button>
            </CollapsibleTrigger>
          </CardHeader>
          <CollapsibleContent>
            <CardContent className="pt-0">
              {finding.evidence ? (
                <div className="space-y-2">
                  <div className="flex justify-end">
                    <CopyButton
                      text={finding.evidence}
                      label="复制原始证据"
                      size="sm"
                      variant="ghost"
                      successMessage="已复制原始证据"
                    />
                  </div>
                  <EvidenceView text={finding.evidence} className="max-h-[55vh] overflow-y-auto pr-1" />
                </div>
              ) : (
                <p className="text-muted-foreground text-sm">（暂无原始证据）</p>
              )}
            </CardContent>
          </CollapsibleContent>
        </Collapsible>
      </Card>
    </div>
  );
}
