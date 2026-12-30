"use client";

import * as React from "react";

import { CheckCircle2Icon, CopyIcon, KeyRoundIcon, Loader2Icon, XCircleIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { AuthCheckResult, TaskCredentialInput } from "@/lib/types";

export interface DraftCredentialSlot {
  role: string;
  label: string;
  enabled: boolean;
  authMode: "form" | "json" | "cookie" | "bearer" | "basic";
  loginURL: string;
  method: "POST" | "GET";
  contentType: "form" | "json";
  usernameField: string;
  passwordField: string;
  username: string;
  password: string;
  token: string;
  successStatus: string;
  successContains: string;
  extraFields: string;
  headers: string;
  checking?: boolean;
  checkResult?: AuthCheckResult | null;
}

export function createInitialTwoAccountDrafts(): DraftCredentialSlot[] {
  return [
    {
      role: "user_a",
      label: "账号 A (user_a)",
      enabled: false,
      authMode: "form",
      loginURL: "",
      method: "POST",
      contentType: "form",
      usernameField: "username",
      passwordField: "password",
      username: "",
      password: "",
      token: "",
      successStatus: "",
      successContains: "",
      extraFields: "",
      headers: "",
      checkResult: null,
    },
    {
      role: "user_b",
      label: "账号 B (user_b，用于双账号越权/IDOR 对照)",
      enabled: false,
      authMode: "form",
      loginURL: "",
      method: "POST",
      contentType: "form",
      usernameField: "username",
      passwordField: "password",
      username: "",
      password: "",
      token: "",
      successStatus: "",
      successContains: "",
      extraFields: "",
      headers: "",
      checkResult: null,
    },
  ];
}

function parsePairs(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const i = trimmed.indexOf("=");
    if (i <= 0) continue;
    out[trimmed.slice(0, i).trim()] = trimmed.slice(i + 1);
  }
  return out;
}

function parseHeaders(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const i = line.indexOf(":");
    if (i <= 0) continue;
    out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}

export function draftSlotToCredentialInput(slot: DraftCredentialSlot): TaskCredentialInput {
  const statusNum = slot.successStatus.trim() ? Number(slot.successStatus.trim()) : 0;
  const extra = parsePairs(slot.extraFields);
  const headers = parseHeaders(slot.headers);
  return {
    role: slot.role.trim(),
    config: {
      enabled: slot.enabled,
      auth_mode: slot.authMode,
      login_url: slot.loginURL.trim(),
      method: slot.method,
      content_type: slot.authMode === "json" ? "json" : slot.contentType,
      username_field: slot.usernameField.trim() || "username",
      password_field: slot.passwordField.trim() || "password",
      username: slot.username.trim(),
      password: slot.password,
      token: slot.token.trim(),
      success_status: Number.isFinite(statusNum) && statusNum > 0 ? Math.floor(statusNum) : undefined,
      success_contains: slot.successContains.trim() || undefined,
      extra_fields: Object.keys(extra).length > 0 ? extra : undefined,
      headers: Object.keys(headers).length > 0 ? headers : undefined,
    },
  };
}

export function CreateTaskCredentialsSection({
  slots,
  onChange,
  verifyOnCreate,
  onVerifyOnCreateChange,
}: {
  slots: DraftCredentialSlot[];
  onChange: (next: DraftCredentialSlot[]) => void;
  verifyOnCreate: boolean;
  onVerifyOnCreateChange: (v: boolean) => void;
}) {
  const uid = React.useId();
  const [open, setOpen] = React.useState(false);

  const enabledCount = slots.filter((s) => s.enabled).length;

  function patchSlot(idx: number, patch: Partial<DraftCredentialSlot>) {
    onChange(slots.map((s, i) => (i === idx ? { ...s, ...patch } : s)));
  }

  function copyLoginConfigFromA() {
    const a = slots[0];
    if (!a) return;
    patchSlot(1, {
      enabled: true,
      authMode: a.authMode,
      loginURL: a.loginURL,
      method: a.method,
      contentType: a.contentType,
      usernameField: a.usernameField,
      passwordField: a.passwordField,
      successStatus: a.successStatus,
      successContains: a.successContains,
      extraFields: a.extraFields,
      headers: a.headers,
      checkResult: null,
    });
    toast.success("已将账号 A 的登录 URL 与表单配置复制到账号 B");
  }

  async function testSlot(idx: number) {
    const slot = slots[idx];
    if (!slot) return;
    if (!slot.loginURL.trim()) {
      toast.error(`请先填写 ${slot.role} 的登录 URL`);
      return;
    }
    patchSlot(idx, { checking: true, checkResult: null });
    try {
      const payload = draftSlotToCredentialInput({ ...slot, enabled: true });
      const { result } = await api.previewCheckTaskCredential(payload);
      patchSlot(idx, { checking: false, checkResult: result });
      if (result.ok) {
        toast.success(`${slot.role} 登录验证成功：${result.detail}`);
      } else {
        toast.error(`${slot.role} 登录验证失败：${result.detail}`);
      }
    } catch (e) {
      const msg = (e as Error).message || "验证失败";
      patchSlot(idx, {
        checking: false,
        checkResult: { ok: false, matched: false, detail: msg, elapsed_ms: 0, checked_at: new Date().toISOString() },
      });
      toast.error(`${slot.role} 验证请求失败：${msg}`);
    }
  }

  return (
    <Collapsible open={open} onOpenChange={setOpen} className="rounded-md border p-3">
      <CollapsibleTrigger asChild>
        <button type="button" className="flex w-full items-center justify-between text-left font-medium text-sm">
          <span className="flex items-center gap-2">
            <KeyRoundIcon className="size-4 text-primary" />
            <span>目标测试账号（双账号 A/B，可选，支持创建前验证登录）</span>
            {enabledCount > 0 && (
              <Badge variant="secondary" className="text-xs">
                已启用 {enabledCount} 个
              </Badge>
            )}
          </span>
          <span className="text-muted-foreground text-xs">{open ? "收起" : "展开"}</span>
        </button>
      </CollapsibleTrigger>

      <CollapsibleContent className="mt-3 space-y-3">
        <p className="text-muted-foreground text-xs">
          创建任务时可直接录入两个测试账号（例如 user_a /
          user_b），点击「验证登录」即可在创建前测试是否登录成功（自动处理表单隐藏字段/CSRF 与重定向 Cookie）。
        </p>

        {slots.map((slot, idx) => {
          const isTokenMode = slot.authMode === "cookie" || slot.authMode === "bearer";
          const slotId = `${uid}-slot-${slot.role}`;
          const firstSlot = slots[0] as DraftCredentialSlot | undefined;
          return (
            <div key={slot.role} className="space-y-2.5 rounded-md border bg-muted/20 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label htmlFor={slotId} className="flex cursor-pointer items-center gap-2 font-medium text-xs">
                  <Checkbox
                    id={slotId}
                    checked={slot.enabled}
                    onCheckedChange={(v) => patchSlot(idx, { enabled: !!v })}
                  />
                  <span>{slot.label}</span>
                </label>

                <div className="flex items-center gap-2">
                  {idx === 1 && firstSlot?.loginURL.trim() && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-7 gap-1 px-2 text-xs"
                      onClick={copyLoginConfigFromA}
                    >
                      <CopyIcon className="size-3" />
                      复制账号 A 配置
                    </Button>
                  )}
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    className="h-7 gap-1 px-2.5 text-xs"
                    disabled={slot.checking || !slot.loginURL.trim()}
                    onClick={() => void testSlot(idx)}
                  >
                    {slot.checking && <Loader2Icon className="size-3 animate-spin" />}
                    验证登录
                  </Button>
                </div>
              </div>

              {slot.checkResult && (
                <div
                  className={`flex items-center gap-1.5 rounded px-2.5 py-1.5 text-xs ${
                    slot.checkResult.ok
                      ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                      : "bg-destructive/10 text-destructive"
                  }`}
                >
                  {slot.checkResult.ok ? (
                    <CheckCircle2Icon className="size-3.5 shrink-0" />
                  ) : (
                    <XCircleIcon className="size-3.5 shrink-0" />
                  )}
                  <span className="truncate">
                    {slot.checkResult.ok ? "登录成功" : "登录失败"} · {slot.checkResult.detail}
                    {slot.checkResult.elapsed_ms ? ` (${slot.checkResult.elapsed_ms}ms)` : ""}
                  </span>
                </div>
              )}

              {slot.enabled && (
                <div className="space-y-2 pt-1">
                  <div className="grid gap-2 sm:grid-cols-3">
                    <Input
                      value={slot.role}
                      onChange={(e) => patchSlot(idx, { role: e.target.value })}
                      placeholder="角色名 (user_a)"
                    />
                    <NativeSelect
                      value={slot.authMode}
                      onChange={(e) => {
                        const mode = e.target.value as DraftCredentialSlot["authMode"];
                        patchSlot(idx, {
                          authMode: mode,
                          contentType: mode === "json" ? "json" : "form",
                          checkResult: null,
                        });
                      }}
                    >
                      <NativeSelectOption value="form">HTML 表单登录 (form)</NativeSelectOption>
                      <NativeSelectOption value="json">JSON API 登录 (json)</NativeSelectOption>
                      <NativeSelectOption value="cookie">静态 Cookie (cookie)</NativeSelectOption>
                      <NativeSelectOption value="bearer">Bearer Token (bearer)</NativeSelectOption>
                      <NativeSelectOption value="basic">HTTP Basic (basic)</NativeSelectOption>
                    </NativeSelect>
                    <NativeSelect
                      value={slot.method}
                      onChange={(e) => patchSlot(idx, { method: e.target.value as "POST" | "GET" })}
                    >
                      <NativeSelectOption value="POST">POST</NativeSelectOption>
                      <NativeSelectOption value="GET">GET</NativeSelectOption>
                    </NativeSelect>
                  </div>

                  <Input
                    value={slot.loginURL}
                    onChange={(e) => patchSlot(idx, { loginURL: e.target.value, checkResult: null })}
                    placeholder="登录或验证 URL (如 https://example.com/login)"
                  />

                  {isTokenMode ? (
                    <Textarea
                      rows={2}
                      value={slot.token}
                      onChange={(e) => patchSlot(idx, { token: e.target.value, checkResult: null })}
                      placeholder={
                        slot.authMode === "cookie"
                          ? "Cookie 值 (如 session=abc; csrftoken=xyz)"
                          : "Bearer Token (不含 Bearer 前缀)"
                      }
                    />
                  ) : (
                    <>
                      <div className="grid gap-2 sm:grid-cols-2">
                        <Input
                          value={slot.username}
                          onChange={(e) => patchSlot(idx, { username: e.target.value, checkResult: null })}
                          placeholder="用户名 / 邮箱"
                        />
                        <Input
                          type="password"
                          value={slot.password}
                          onChange={(e) => patchSlot(idx, { password: e.target.value, checkResult: null })}
                          placeholder="密码"
                        />
                      </div>
                      <div className="grid gap-2 sm:grid-cols-2">
                        <Input
                          value={slot.usernameField}
                          onChange={(e) => patchSlot(idx, { usernameField: e.target.value })}
                          placeholder="用户名字段名 (默认 username)"
                        />
                        <Input
                          value={slot.passwordField}
                          onChange={(e) => patchSlot(idx, { passwordField: e.target.value })}
                          placeholder="密码字段名 (默认 password)"
                        />
                      </div>
                    </>
                  )}

                  <div className="grid gap-2 sm:grid-cols-2">
                    <Input
                      type="number"
                      value={slot.successStatus}
                      onChange={(e) => patchSlot(idx, { successStatus: e.target.value })}
                      placeholder="期望状态码（可选，如 200）"
                    />
                    <Input
                      value={slot.successContains}
                      onChange={(e) => patchSlot(idx, { successContains: e.target.value })}
                      placeholder="登录成功响应特征词（可选，如用户名或 dashboard）"
                    />
                  </div>
                </div>
              )}
            </div>
          );
        })}

        {enabledCount > 0 && (
          <label htmlFor={`${uid}-verify-on-create`} className="flex items-center gap-2 text-xs">
            <Checkbox
              id={`${uid}-verify-on-create`}
              checked={verifyOnCreate}
              onCheckedChange={(v) => onVerifyOnCreateChange(!!v)}
            />
            <span>创建任务时自动执行登录自检（写入健康状态后再启动探索）</span>
          </label>
        )}
      </CollapsibleContent>
    </Collapsible>
  );
}
