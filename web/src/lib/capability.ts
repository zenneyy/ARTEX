export type StealthMode = "off" | "balanced" | "strict";
export type TaskStealthOverride = "inherit" | StealthMode;
export type CapabilityTier = "fast" | "balanced" | "deep" | "max_crs" | "finite_max" | "unlimited";
export type GuardMode = "auto" | "on" | "off";

export const MIN_CAPABILITY_LEVEL = 1;
export const MAX_SLIDER_CAPABILITY_LEVEL = 20;
export const DEFAULT_CAPABILITY_LEVEL = 20;
export const CAPABILITY_LEVEL_FINITE_MAX = 21;
export const CAPABILITY_LEVEL_UNLIMITED = 22;
export const MAX_CAPABILITY_LEVEL = 22;

export interface ProtectionGuardConfig {
  provider_guard_mode: GuardMode;
  provider_guard_enabled: boolean;
  provider_max_concurrent_calls: number;
  provider_min_interval_ms: number;
  provider_rate_cooldown_sec: number;
  provider_jitter_pct: number;
  provider_single_flight_probe: boolean;
  unlimited_stall_cutoff: number;

  target_ban_guard_mode: GuardMode;
  target_ban_guard_enabled: boolean;
  target_aimd_min_rps: number;
  target_adaptive_pause_sec: number;
  proxy_exhaust_cooldown_sec: number;
  auth_lockout_guard: boolean;
  frontier_pattern_max_repeats: number;
}

export type CapabilityKnobKey =
  | "max_blocked_auto_recover"
  | "chain_bridge_attempts"
  | "fuzz_plateau_stages"
  | "validator_waf_waves"
  | "validator_csp_waves"
  | "validator_dom_candidates"
  | "validator_rate_retries"
  | "validator_backoff_max_ms"
  | "api_fuzz_max_total_retries"
  | "api_fuzz_auth_retries"
  | "api_fuzz_waf_retries"
  | "api_fuzz_rate_retries"
  | "api_fuzz_schema_retries"
  | "fuzz_param_waves"
  | "fuzz_param_wave_size"
  | "fuzz_param_rate_retries"
  | "intruder_max_requests"
  | "intruder_rate_retries"
  | "egress_rotations_burst"
  | "crawler_max_pages"
  | "crawler_max_depth"
  | "crawler_auth_retries"
  | "variant_fanout_max"
  | "harness_compile_rounds"
  | "remediation_repair_iters"
  | "bypass_probe_waves"
  | "payload_craft_max_limit"
  | "patt_search_limit"
  | "patch_outer_waves"
  | "patch_oracle_probes"
  | "cli_evasive_retries";

export interface CapabilityOverrides extends Partial<Record<CapabilityKnobKey, number>> {
  stealth_max_concurrent?: number;
  stealth_max_rps?: number;
  stealth_jitter_pct?: number;
  stealth_backoff_min_ms?: number;
  stealth_backoff_max_ms?: number;
  stealth_suppress_brute?: boolean;
}

export interface CapabilityProfile {
  level: number;
  tier: CapabilityTier;
  stealth_mode: StealthMode;
  is_unlimited: boolean;

  max_blocked_auto_recover: number;
  chain_bridge_attempts: number;
  fuzz_plateau_stages: number;
  validator_waf_waves: number;
  validator_csp_waves: number;
  validator_dom_candidates: number;
  validator_rate_retries: number;
  validator_backoff_max_ms: number;
  api_fuzz_max_total_retries: number;
  api_fuzz_auth_retries: number;
  api_fuzz_waf_retries: number;
  api_fuzz_rate_retries: number;
  api_fuzz_schema_retries: number;
  fuzz_param_waves: number;
  fuzz_param_wave_size: number;
  fuzz_param_rate_retries: number;
  intruder_max_requests: number;
  intruder_rate_retries: number;
  egress_rotations_burst: number;
  crawler_max_pages: number;
  crawler_max_depth: number;
  crawler_auth_retries: number;
  variant_fanout_max: number;
  harness_compile_rounds: number;
  remediation_repair_iters: number;
  bypass_probe_waves: number;
  payload_craft_max_limit: number;
  patt_search_limit: number;
  patch_outer_waves: number;
  patch_oracle_probes: number;
  cli_evasive_retries: number;

  stealth_max_concurrent: number;
  stealth_max_rps: number;
  stealth_jitter_pct: number;
  stealth_backoff_min_ms: number;
  stealth_backoff_max_ms: number;
  stealth_suppress_brute: boolean;

  protection: ProtectionGuardConfig;
}

export interface CapabilityKnobMeta {
  key: CapabilityKnobKey;
  label: string;
  group: "loop" | "validator" | "api_fuzz" | "param_intruder" | "crawl_patch" | "bypass_cli";
  minFinite: number;
  maxFinite: number;
  allowZero: boolean;
  unit?: string;
}

export const CAPABILITY_KNOB_GROUP_LABELS: Record<CapabilityKnobMeta["group"], string> = {
  loop: "闭环自愈、利用链与出口保护",
  validator: "Validator 多波次自适应验证",
  api_fuzz: "API Fuzz 状态机与重试",
  param_intruder: "FuzzParam 与 Native Intruder",
  crawl_patch: "爬虫、变体追踪、编译与修复",
  bypass_cli: "Bypass Oracle、Payload 合成、Patch 雷达与 CLI",
};

export const CAPABILITY_KNOBS_META: CapabilityKnobMeta[] = [
  {
    key: "max_blocked_auto_recover",
    label: "阻塞自动自愈轮次",
    group: "loop",
    minFinite: 1,
    maxFinite: 500,
    allowZero: true,
    unit: "attempts",
  },
  {
    key: "chain_bridge_attempts",
    label: "利用链假设桥接尝试",
    group: "loop",
    minFinite: 1,
    maxFinite: 200,
    allowZero: true,
    unit: "attempts",
  },
  {
    key: "fuzz_plateau_stages",
    label: "Fuzz 停滞逃逸阶数",
    group: "loop",
    minFinite: 1,
    maxFinite: 100,
    allowZero: true,
    unit: "stages",
  },
  {
    key: "egress_rotations_burst",
    label: "每窗代理切换突发上限",
    group: "loop",
    minFinite: 1,
    maxFinite: 500,
    allowZero: true,
    unit: "rotations",
  },

  {
    key: "validator_waf_waves",
    label: "Validator WAF 自适应波次",
    group: "validator",
    minFinite: 1,
    maxFinite: 100,
    allowZero: true,
    unit: "waves",
  },
  {
    key: "validator_csp_waves",
    label: "Validator CSP 绕过波次",
    group: "validator",
    minFinite: 1,
    maxFinite: 100,
    allowZero: true,
    unit: "waves",
  },
  {
    key: "validator_dom_candidates",
    label: "DOM XSS 候选载荷数",
    group: "validator",
    minFinite: 1,
    maxFinite: 200,
    allowZero: true,
    unit: "candidates",
  },
  {
    key: "validator_rate_retries",
    label: "Validator 429 重试上限",
    group: "validator",
    minFinite: 1,
    maxFinite: 500,
    allowZero: true,
    unit: "retries",
  },
  {
    key: "validator_backoff_max_ms",
    label: "Validator 最大退避",
    group: "validator",
    minFinite: 0,
    maxFinite: 300000,
    allowZero: true,
    unit: "ms",
  },

  {
    key: "api_fuzz_max_total_retries",
    label: "API Fuzz 单探针总重试",
    group: "api_fuzz",
    minFinite: 1,
    maxFinite: 500,
    allowZero: true,
    unit: "retries",
  },
  {
    key: "api_fuzz_auth_retries",
    label: "API Fuzz 鉴权刷新重试",
    group: "api_fuzz",
    minFinite: 1,
    maxFinite: 100,
    allowZero: true,
    unit: "retries",
  },
  {
    key: "api_fuzz_waf_retries",
    label: "API Fuzz WAF 绕过重试",
    group: "api_fuzz",
    minFinite: 1,
    maxFinite: 200,
    allowZero: true,
    unit: "retries",
  },
  {
    key: "api_fuzz_rate_retries",
    label: "API Fuzz 429 限速重试",
    group: "api_fuzz",
    minFinite: 1,
    maxFinite: 500,
    allowZero: true,
    unit: "retries",
  },
  {
    key: "api_fuzz_schema_retries",
    label: "API Fuzz Schema 自修复",
    group: "api_fuzz",
    minFinite: 1,
    maxFinite: 100,
    allowZero: true,
    unit: "retries",
  },

  {
    key: "fuzz_param_waves",
    label: "FuzzParam WAF 自适应波次",
    group: "param_intruder",
    minFinite: 1,
    maxFinite: 100,
    allowZero: true,
    unit: "waves",
  },
  {
    key: "fuzz_param_wave_size",
    label: "FuzzParam 单波扩张载荷数",
    group: "param_intruder",
    minFinite: 8,
    maxFinite: 10000,
    allowZero: true,
    unit: "items",
  },
  {
    key: "fuzz_param_rate_retries",
    label: "FuzzParam 429 重试上限",
    group: "param_intruder",
    minFinite: 1,
    maxFinite: 500,
    allowZero: true,
    unit: "retries",
  },
  {
    key: "intruder_max_requests",
    label: "Intruder 单次最大请求数",
    group: "param_intruder",
    minFinite: 10,
    maxFinite: 500000,
    allowZero: true,
    unit: "requests",
  },
  {
    key: "intruder_rate_retries",
    label: "Intruder 429 重试上限",
    group: "param_intruder",
    minFinite: 1,
    maxFinite: 500,
    allowZero: true,
    unit: "retries",
  },

  {
    key: "crawler_max_pages",
    label: "爬虫 / 状态图最大页面数",
    group: "crawl_patch",
    minFinite: 10,
    maxFinite: 100000,
    allowZero: true,
    unit: "pages",
  },
  {
    key: "crawler_max_depth",
    label: "爬虫 / 状态图最大深度",
    group: "crawl_patch",
    minFinite: 1,
    maxFinite: 50,
    allowZero: true,
    unit: "depth",
  },
  {
    key: "crawler_auth_retries",
    label: "爬虫 401 重登录上限",
    group: "crawl_patch",
    minFinite: 1,
    maxFinite: 100,
    allowZero: true,
    unit: "retries",
  },
  {
    key: "variant_fanout_max",
    label: "同源变体自动扇出上限",
    group: "crawl_patch",
    minFinite: 1,
    maxFinite: 1000,
    allowZero: true,
    unit: "variants",
  },
  {
    key: "harness_compile_rounds",
    label: "Harness 编译自修复轮次",
    group: "crawl_patch",
    minFinite: 1,
    maxFinite: 100,
    allowZero: true,
    unit: "rounds",
  },
  {
    key: "remediation_repair_iters",
    label: "补丁双验证修复迭代",
    group: "crawl_patch",
    minFinite: 1,
    maxFinite: 100,
    allowZero: true,
    unit: "iters",
  },

  {
    key: "bypass_probe_waves",
    label: "Bypass Oracle 自适应探测波次",
    group: "bypass_cli",
    minFinite: 1,
    maxFinite: 50,
    allowZero: true,
    unit: "waves",
  },
  {
    key: "payload_craft_max_limit",
    label: "Payload Crafter 合成上限",
    group: "bypass_cli",
    minFinite: 5,
    maxFinite: 2000,
    allowZero: true,
    unit: "payloads",
  },
  {
    key: "patt_search_limit",
    label: "PATT 语料检索条数上限",
    group: "bypass_cli",
    minFinite: 1,
    maxFinite: 500,
    allowZero: true,
    unit: "results",
  },
  {
    key: "patch_outer_waves",
    label: "Patch Execute 外层自适应波次",
    group: "bypass_cli",
    minFinite: 1,
    maxFinite: 50,
    allowZero: true,
    unit: "waves",
  },
  {
    key: "patch_oracle_probes",
    label: "Patch Oracle 差分探针数",
    group: "bypass_cli",
    minFinite: 1,
    maxFinite: 100,
    allowZero: true,
    unit: "probes",
  },
  {
    key: "cli_evasive_retries",
    label: "CLI / HexStrike WAF 绕过重试",
    group: "bypass_cli",
    minFinite: 1,
    maxFinite: 30,
    allowZero: true,
    unit: "retries",
  },
];

export const CAPABILITY_KNOB_MAP: Record<CapabilityKnobKey, CapabilityKnobMeta> = CAPABILITY_KNOBS_META.reduce(
  (acc, item) => {
    acc[item.key] = item;
    return acc;
  },
  {} as Record<CapabilityKnobKey, CapabilityKnobMeta>,
);

export function mergeCapabilityKnobsMeta(schema?: import("./types").CapabilitySchema | null): CapabilityKnobMeta[] {
  if (!schema?.knobs?.length) return CAPABILITY_KNOBS_META;
  const byName = new Map(schema.knobs.map((k) => [k.name, k]));
  return CAPABILITY_KNOBS_META.map((meta) => {
    const s = byName.get(meta.key);
    if (!s) return meta;
    return {
      ...meta,
      minFinite: Number.isFinite(s.min_finite) ? s.min_finite : meta.minFinite,
      maxFinite: Number.isFinite(s.max_finite) ? s.max_finite : meta.maxFinite,
      allowZero: typeof s.allow_zero === "boolean" ? s.allow_zero : meta.allowZero,
      unit: s.unit ?? meta.unit,
    };
  });
}

export const DEFAULT_STEALTH_PRESETS: Record<
  StealthMode,
  {
    max_concurrent: number;
    max_rps: number;
    jitter_pct: number;
    backoff_min_ms: number;
    backoff_max_ms: number;
    suppress_brute: boolean;
  }
> = {
  off: { max_concurrent: 0, max_rps: 0, jitter_pct: 0, backoff_min_ms: 0, backoff_max_ms: 0, suppress_brute: false },
  balanced: {
    max_concurrent: 3,
    max_rps: 2.0,
    jitter_pct: 35,
    backoff_min_ms: 2000,
    backoff_max_ms: 8000,
    suppress_brute: true,
  },
  strict: {
    max_concurrent: 1,
    max_rps: 0.5,
    jitter_pct: 50,
    backoff_min_ms: 4000,
    backoff_max_ms: 15000,
    suppress_brute: true,
  },
};

export function resolveStealthPresetDefaults(mode: StealthMode, schema?: import("./types").CapabilitySchema | null) {
  const fromSchema = schema?.stealth_presets?.find((p) => p.mode === mode);
  if (fromSchema) {
    return {
      max_concurrent: fromSchema.max_concurrent,
      max_rps: fromSchema.max_rps,
      jitter_pct: fromSchema.jitter_pct,
      backoff_min_ms: fromSchema.backoff_min_ms,
      backoff_max_ms: fromSchema.backoff_max_ms,
      suppress_brute: fromSchema.suppress_brute,
    };
  }
  return DEFAULT_STEALTH_PRESETS[mode] ?? DEFAULT_STEALTH_PRESETS.off;
}

export function normalizeGlobalCapabilityLevel(level: number): number {
  if (!Number.isFinite(level) || level <= 0) return DEFAULT_CAPABILITY_LEVEL;
  if (level > MAX_CAPABILITY_LEVEL) return MAX_CAPABILITY_LEVEL;
  return Math.round(level);
}

export function normalizeTaskCapabilityLevel(level: number): number {
  if (!Number.isFinite(level) || level <= 0) return 0;
  if (level > MAX_CAPABILITY_LEVEL) return MAX_CAPABILITY_LEVEL;
  return Math.round(level);
}

export function normalizeStealthMode(raw?: string | null): StealthMode {
  const low = (raw ?? "").trim().toLowerCase();
  if (low === "balanced" || low === "strict") return low;
  return "off";
}

function normalizeGuardMode(raw?: string | null): GuardMode {
  const low = (raw ?? "").trim().toLowerCase();
  if (low === "on" || low === "off") return low;
  return "auto";
}

function clampInt(v: number | undefined, minV: number, maxV: number, def: number): number {
  if (typeof v !== "number" || !Number.isFinite(v)) return def;
  const r = Math.round(v);
  if (r < 0 || (r === 0 && minV > 0)) return def;
  if (r < minV) return minV;
  if (r > maxV) return maxV;
  return r;
}

export function defaultProtectionGuardConfig(level: number, stealth: StealthMode = "off"): ProtectionGuardConfig {
  const stealthActive = normalizeStealthMode(stealth) !== "off";
  void level;
  return {
    provider_guard_mode: "auto",
    provider_guard_enabled: stealthActive,
    provider_max_concurrent_calls: stealthActive ? 6 : 16,
    provider_min_interval_ms: stealthActive ? 150 : 0,
    provider_rate_cooldown_sec: 30,
    provider_jitter_pct: stealthActive ? 30 : 0,
    provider_single_flight_probe: true,
    unlimited_stall_cutoff: 8,

    target_ban_guard_mode: "auto",
    target_ban_guard_enabled: stealthActive,
    target_aimd_min_rps: stealthActive ? 0.5 : 0,
    target_adaptive_pause_sec: 25,
    proxy_exhaust_cooldown_sec: 45,
    auth_lockout_guard: stealthActive,
    frontier_pattern_max_repeats: 8,
  };
}

export function normalizeProtectionGuardConfig(
  level: number,
  input?: Partial<ProtectionGuardConfig> | null,
  stealth: StealthMode = "off",
  schema?: import("./types").CapabilitySchema | null,
): ProtectionGuardConfig {
  const stealthActive = normalizeStealthMode(stealth) !== "off";
  const def = defaultProtectionGuardConfig(level, stealth);
  if (!input) return def;
  const pb = schema?.protection_bounds;
  const pMode = input.provider_guard_mode
    ? normalizeGuardMode(input.provider_guard_mode)
    : input.provider_guard_enabled === true
      ? "on"
      : input.provider_guard_enabled === false
        ? "off"
        : "auto";
  const tMode = input.target_ban_guard_mode
    ? normalizeGuardMode(input.target_ban_guard_mode)
    : input.target_ban_guard_enabled === true
      ? "on"
      : input.target_ban_guard_enabled === false
        ? "off"
        : "auto";

  const stallMin = pb?.unlimited_stall_cutoff_min ?? 0;
  const stallMax = pb?.unlimited_stall_cutoff_max ?? 1000;
  const rawCutoff = input.unlimited_stall_cutoff;
  let stallCutoff = def.unlimited_stall_cutoff;
  if (typeof rawCutoff === "number" && Number.isFinite(rawCutoff)) {
    const r = Math.round(rawCutoff);
    if (r <= 0 && stallMin <= 0) stallCutoff = 0;
    else stallCutoff = Math.min(stallMax, Math.max(stallMin, r));
  }

  const aimdMin = pb?.target_aimd_min_rps_min ?? 0;
  const aimdMax = pb?.target_aimd_min_rps_max ?? 50;
  let aimd = def.target_aimd_min_rps;
  if (typeof input.target_aimd_min_rps === "number" && Number.isFinite(input.target_aimd_min_rps)) {
    if (input.target_aimd_min_rps <= 0) {
      aimd = aimdMin;
    } else {
      aimd = Math.min(aimdMax, Math.max(aimdMin, input.target_aimd_min_rps));
    }
  }

  return {
    provider_guard_mode: pMode,
    provider_guard_enabled: pMode === "on" || (pMode === "auto" && stealthActive),
    provider_max_concurrent_calls: clampInt(
      input.provider_max_concurrent_calls,
      pb?.provider_max_concurrent_min ?? 1,
      pb?.provider_max_concurrent_max ?? 64,
      def.provider_max_concurrent_calls,
    ),
    provider_min_interval_ms:
      typeof input.provider_min_interval_ms === "number" && Number.isFinite(input.provider_min_interval_ms)
        ? Math.min(pb?.provider_min_interval_ms_max ?? 10000, Math.max(0, Math.round(input.provider_min_interval_ms)))
        : def.provider_min_interval_ms,
    provider_rate_cooldown_sec: clampInt(
      input.provider_rate_cooldown_sec,
      pb?.provider_rate_cooldown_min ?? 2,
      pb?.provider_rate_cooldown_max ?? 600,
      def.provider_rate_cooldown_sec,
    ),
    provider_jitter_pct:
      typeof input.provider_jitter_pct === "number" && Number.isFinite(input.provider_jitter_pct)
        ? Math.min(100, Math.max(0, Math.round(input.provider_jitter_pct)))
        : def.provider_jitter_pct,
    provider_single_flight_probe: input.provider_single_flight_probe ?? def.provider_single_flight_probe,
    unlimited_stall_cutoff: stallCutoff,

    target_ban_guard_mode: tMode,
    target_ban_guard_enabled: tMode === "on" || (tMode === "auto" && stealthActive),
    target_aimd_min_rps: aimd,
    target_adaptive_pause_sec: clampInt(
      input.target_adaptive_pause_sec,
      pb?.target_adaptive_pause_min ?? 1,
      pb?.target_adaptive_pause_max ?? 300,
      def.target_adaptive_pause_sec,
    ),
    proxy_exhaust_cooldown_sec: clampInt(
      input.proxy_exhaust_cooldown_sec,
      pb?.proxy_exhaust_cooldown_min ?? 5,
      pb?.proxy_exhaust_cooldown_max ?? 600,
      def.proxy_exhaust_cooldown_sec,
    ),
    auth_lockout_guard: input.auth_lockout_guard ?? def.auth_lockout_guard,
    frontier_pattern_max_repeats: clampInt(
      input.frontier_pattern_max_repeats,
      pb?.frontier_pattern_repeats_min ?? 0,
      pb?.frontier_pattern_repeats_max ?? 1000,
      def.frontier_pattern_max_repeats,
    ),
  };
}

function lerpInt(level: number, minLvl: number, maxLvl: number, minVal: number, maxVal: number): number {
  if (maxLvl <= minLvl || level <= minLvl) return minVal;
  if (level >= maxLvl) return maxVal;
  const num = (level - minLvl) * (maxVal - minVal) + Math.floor((maxLvl - minLvl) / 2);
  return minVal + Math.floor(num / (maxLvl - minLvl));
}

export function resolveCapabilityProfile(level: number, stealth?: string | null): CapabilityProfile {
  return resolveCapabilityProfileFull(level, stealth, null, null);
}

export function resolveCapabilityProfileFull(
  level: number,
  stealth?: string | null,
  overrides?: CapabilityOverrides | null,
  protection?: Partial<ProtectionGuardConfig> | null,
  schema?: import("./types").CapabilitySchema | null,
): CapabilityProfile {
  const lvl = normalizeGlobalCapabilityLevel(level);
  const st = normalizeStealthMode(stealth);

  let p: CapabilityProfile;
  if (lvl <= 5) {
    p = {
      level: lvl,
      tier: "fast",
      stealth_mode: st,
      is_unlimited: false,
      max_blocked_auto_recover: 2,
      chain_bridge_attempts: 1,
      fuzz_plateau_stages: lerpInt(lvl, 1, 5, 1, 2),
      validator_waf_waves: 1,
      validator_csp_waves: 1,
      validator_dom_candidates: 1,
      validator_rate_retries: 1,
      validator_backoff_max_ms: 5000,
      api_fuzz_max_total_retries: 3,
      api_fuzz_auth_retries: 1,
      api_fuzz_waf_retries: 1,
      api_fuzz_rate_retries: 1,
      api_fuzz_schema_retries: 1,
      fuzz_param_waves: 1,
      fuzz_param_wave_size: 64,
      fuzz_param_rate_retries: 1,
      intruder_max_requests: lerpInt(lvl, 1, 5, 50, 100),
      intruder_rate_retries: 1,
      egress_rotations_burst: lerpInt(lvl, 1, 5, 2, 3),
      crawler_max_pages: lerpInt(lvl, 1, 5, 60, 100),
      crawler_max_depth: 3,
      crawler_auth_retries: 2,
      variant_fanout_max: 3,
      harness_compile_rounds: lerpInt(lvl, 1, 5, 2, 3),
      remediation_repair_iters: 2,
      bypass_probe_waves: 1,
      payload_craft_max_limit: 20,
      patt_search_limit: 5,
      patch_outer_waves: 2,
      patch_oracle_probes: 6,
      cli_evasive_retries: 1,
      stealth_max_concurrent: 0,
      stealth_max_rps: 0,
      stealth_jitter_pct: 0,
      stealth_backoff_min_ms: 0,
      stealth_backoff_max_ms: 0,
      stealth_suppress_brute: false,
      protection: defaultProtectionGuardConfig(lvl),
    };
  } else if (lvl <= 12) {
    p = {
      level: lvl,
      tier: "balanced",
      stealth_mode: st,
      is_unlimited: false,
      max_blocked_auto_recover: 4,
      chain_bridge_attempts: 3,
      fuzz_plateau_stages: lerpInt(lvl, 6, 12, 2, 3),
      validator_waf_waves: lerpInt(lvl, 6, 12, 2, 3),
      validator_csp_waves: 2,
      validator_dom_candidates: lerpInt(lvl, 6, 12, 2, 3),
      validator_rate_retries: 3,
      validator_backoff_max_ms: 5000,
      api_fuzz_max_total_retries: 6,
      api_fuzz_auth_retries: 2,
      api_fuzz_waf_retries: 3,
      api_fuzz_rate_retries: 3,
      api_fuzz_schema_retries: 2,
      fuzz_param_waves: 2,
      fuzz_param_wave_size: 96,
      fuzz_param_rate_retries: 3,
      intruder_max_requests: lerpInt(lvl, 6, 12, 150, 300),
      intruder_rate_retries: 3,
      egress_rotations_burst: lerpInt(lvl, 6, 12, 4, 6),
      crawler_max_pages: lerpInt(lvl, 6, 12, 180, 300),
      crawler_max_depth: 4,
      crawler_auth_retries: 3,
      variant_fanout_max: 5,
      harness_compile_rounds: 5,
      remediation_repair_iters: 4,
      bypass_probe_waves: 2,
      payload_craft_max_limit: 40,
      patt_search_limit: 8,
      patch_outer_waves: 3,
      patch_oracle_probes: 8,
      cli_evasive_retries: 1,
      stealth_max_concurrent: 0,
      stealth_max_rps: 0,
      stealth_jitter_pct: 0,
      stealth_backoff_min_ms: 0,
      stealth_backoff_max_ms: 0,
      stealth_suppress_brute: false,
      protection: defaultProtectionGuardConfig(lvl),
    };
  } else if (lvl <= 17) {
    p = {
      level: lvl,
      tier: "deep",
      stealth_mode: st,
      is_unlimited: false,
      max_blocked_auto_recover: lerpInt(lvl, 13, 17, 6, 8),
      chain_bridge_attempts: lerpInt(lvl, 13, 17, 4, 5),
      fuzz_plateau_stages: 4,
      validator_waf_waves: lerpInt(lvl, 13, 17, 4, 5),
      validator_csp_waves: 3,
      validator_dom_candidates: 4,
      validator_rate_retries: 4,
      validator_backoff_max_ms: 7500,
      api_fuzz_max_total_retries: lerpInt(lvl, 13, 17, 10, 12),
      api_fuzz_auth_retries: 3,
      api_fuzz_waf_retries: 4,
      api_fuzz_rate_retries: 4,
      api_fuzz_schema_retries: 3,
      fuzz_param_waves: lerpInt(lvl, 13, 17, 3, 4),
      fuzz_param_wave_size: 192,
      fuzz_param_rate_retries: 4,
      intruder_max_requests: lerpInt(lvl, 13, 17, 400, 750),
      intruder_rate_retries: 4,
      egress_rotations_burst: lerpInt(lvl, 13, 17, 8, 10),
      crawler_max_pages: lerpInt(lvl, 13, 17, 350, 480),
      crawler_max_depth: 5,
      crawler_auth_retries: 4,
      variant_fanout_max: 10,
      harness_compile_rounds: lerpInt(lvl, 13, 17, 6, 7),
      remediation_repair_iters: 6,
      bypass_probe_waves: 3,
      payload_craft_max_limit: 60,
      patt_search_limit: 12,
      patch_outer_waves: 4,
      patch_oracle_probes: 10,
      cli_evasive_retries: 2,
      stealth_max_concurrent: 0,
      stealth_max_rps: 0,
      stealth_jitter_pct: 0,
      stealth_backoff_min_ms: 0,
      stealth_backoff_max_ms: 0,
      stealth_suppress_brute: false,
      protection: defaultProtectionGuardConfig(lvl),
    };
  } else if (lvl <= MAX_SLIDER_CAPABILITY_LEVEL) {
    p = {
      level: lvl,
      tier: "max_crs",
      stealth_mode: st,
      is_unlimited: false,
      max_blocked_auto_recover: lerpInt(lvl, 18, 20, 10, 16),
      chain_bridge_attempts: lerpInt(lvl, 18, 20, 6, 10),
      fuzz_plateau_stages: lerpInt(lvl, 18, 20, 5, 6),
      validator_waf_waves: lerpInt(lvl, 18, 20, 6, 8),
      validator_csp_waves: lerpInt(lvl, 18, 20, 4, 5),
      validator_dom_candidates: lerpInt(lvl, 18, 20, 6, 8),
      validator_rate_retries: lerpInt(lvl, 18, 20, 5, 6),
      validator_backoff_max_ms: 10000,
      api_fuzz_max_total_retries: lerpInt(lvl, 18, 20, 16, 20),
      api_fuzz_auth_retries: 4,
      api_fuzz_waf_retries: 6,
      api_fuzz_rate_retries: 6,
      api_fuzz_schema_retries: 4,
      fuzz_param_waves: lerpInt(lvl, 18, 20, 5, 6),
      fuzz_param_wave_size: 256,
      fuzz_param_rate_retries: 5,
      intruder_max_requests: lerpInt(lvl, 18, 20, 1000, 2000),
      intruder_rate_retries: 5,
      egress_rotations_burst: lerpInt(lvl, 18, 20, 12, 15),
      crawler_max_pages: lerpInt(lvl, 18, 20, 500, 1000),
      crawler_max_depth: 6,
      crawler_auth_retries: 5,
      variant_fanout_max: 15,
      harness_compile_rounds: lerpInt(lvl, 18, 20, 8, 10),
      remediation_repair_iters: lerpInt(lvl, 18, 20, 8, 10),
      bypass_probe_waves: 4,
      payload_craft_max_limit: 100,
      patt_search_limit: 15,
      patch_outer_waves: 4,
      patch_oracle_probes: 12,
      cli_evasive_retries: 3,
      stealth_max_concurrent: 0,
      stealth_max_rps: 0,
      stealth_jitter_pct: 0,
      stealth_backoff_min_ms: 0,
      stealth_backoff_max_ms: 0,
      stealth_suppress_brute: false,
      protection: defaultProtectionGuardConfig(lvl),
    };
  } else if (lvl === CAPABILITY_LEVEL_FINITE_MAX) {
    p = {
      level: lvl,
      tier: "finite_max",
      stealth_mode: st,
      is_unlimited: false,
      max_blocked_auto_recover: 100,
      chain_bridge_attempts: 50,
      fuzz_plateau_stages: 24,
      validator_waf_waves: 24,
      validator_csp_waves: 15,
      validator_dom_candidates: 50,
      validator_rate_retries: 50,
      validator_backoff_max_ms: 60000,
      api_fuzz_max_total_retries: 100,
      api_fuzz_auth_retries: 15,
      api_fuzz_waf_retries: 30,
      api_fuzz_rate_retries: 25,
      api_fuzz_schema_retries: 15,
      fuzz_param_waves: 20,
      fuzz_param_wave_size: 2048,
      fuzz_param_rate_retries: 25,
      intruder_max_requests: 100000,
      intruder_rate_retries: 30,
      egress_rotations_burst: 50,
      crawler_max_pages: 25000,
      crawler_max_depth: 15,
      crawler_auth_retries: 15,
      variant_fanout_max: 100,
      harness_compile_rounds: 30,
      remediation_repair_iters: 30,
      bypass_probe_waves: 8,
      payload_craft_max_limit: 250,
      patt_search_limit: 40,
      patch_outer_waves: 12,
      patch_oracle_probes: 20,
      cli_evasive_retries: 6,
      stealth_max_concurrent: 0,
      stealth_max_rps: 0,
      stealth_jitter_pct: 0,
      stealth_backoff_min_ms: 0,
      stealth_backoff_max_ms: 0,
      stealth_suppress_brute: false,
      protection: defaultProtectionGuardConfig(lvl),
    };
  } else {
    p = {
      level: CAPABILITY_LEVEL_UNLIMITED,
      tier: "unlimited",
      stealth_mode: st,
      is_unlimited: true,
      max_blocked_auto_recover: 0,
      chain_bridge_attempts: 0,
      fuzz_plateau_stages: 0,
      validator_waf_waves: 0,
      validator_csp_waves: 0,
      validator_dom_candidates: 0,
      validator_rate_retries: 0,
      validator_backoff_max_ms: 0,
      api_fuzz_max_total_retries: 0,
      api_fuzz_auth_retries: 0,
      api_fuzz_waf_retries: 0,
      api_fuzz_rate_retries: 0,
      api_fuzz_schema_retries: 0,
      fuzz_param_waves: 0,
      fuzz_param_wave_size: 0,
      fuzz_param_rate_retries: 0,
      intruder_max_requests: 0,
      intruder_rate_retries: 0,
      egress_rotations_burst: 0,
      crawler_max_pages: 0,
      crawler_max_depth: 0,
      crawler_auth_retries: 0,
      variant_fanout_max: 0,
      harness_compile_rounds: 0,
      remediation_repair_iters: 0,
      bypass_probe_waves: 0,
      payload_craft_max_limit: 0,
      patt_search_limit: 0,
      patch_outer_waves: 0,
      patch_oracle_probes: 0,
      cli_evasive_retries: 0,
      stealth_max_concurrent: 0,
      stealth_max_rps: 0,
      stealth_jitter_pct: 0,
      stealth_backoff_min_ms: 0,
      stealth_backoff_max_ms: 0,
      stealth_suppress_brute: false,
      protection: defaultProtectionGuardConfig(CAPABILITY_LEVEL_UNLIMITED, st),
    };
  }

  const activeKnobs = mergeCapabilityKnobsMeta(schema);
  if (overrides) {
    for (const meta of activeKnobs) {
      const ov = overrides[meta.key];
      if (typeof ov !== "number" || !Number.isFinite(ov)) continue;
      const r = Math.round(ov);
      if (r === 0 && meta.allowZero) {
        p[meta.key] = 0;
      } else if (r >= meta.minFinite && (meta.maxFinite === 0 || r <= meta.maxFinite)) {
        p[meta.key] = r;
      }
    }
  }

  const preset = resolveStealthPresetDefaults(st, schema);
  p.stealth_max_concurrent = preset.max_concurrent;
  p.stealth_max_rps = preset.max_rps;
  p.stealth_jitter_pct = preset.jitter_pct;
  p.stealth_backoff_min_ms = preset.backoff_min_ms;
  p.stealth_backoff_max_ms = preset.backoff_max_ms;
  p.stealth_suppress_brute = preset.suppress_brute;

  if (overrides) {
    const sb = schema?.stealth_bounds;
    const concMin = sb?.max_concurrent_min ?? 0;
    const concMax = sb?.max_concurrent_max ?? 1024;
    const rpsMin = sb?.max_rps_min ?? 0;
    const rpsMax = sb?.max_rps_max ?? 10000;
    const jitMin = sb?.jitter_pct_min ?? 0;
    const jitMax = sb?.jitter_pct_max ?? 100;
    const bMinMax = sb?.backoff_min_ms_max ?? 300000;
    const bMaxMax = sb?.backoff_max_ms_max ?? 600000;

    if (typeof overrides.stealth_max_concurrent === "number" && Number.isFinite(overrides.stealth_max_concurrent)) {
      const v = Math.round(overrides.stealth_max_concurrent);
      if (v >= concMin && (concMax === 0 || v <= concMax)) p.stealth_max_concurrent = v;
    }
    if (typeof overrides.stealth_max_rps === "number" && Number.isFinite(overrides.stealth_max_rps)) {
      const v = overrides.stealth_max_rps;
      if (v >= rpsMin && (rpsMax === 0 || v <= rpsMax)) p.stealth_max_rps = v;
    }
    if (typeof overrides.stealth_jitter_pct === "number" && Number.isFinite(overrides.stealth_jitter_pct)) {
      const v = Math.round(overrides.stealth_jitter_pct);
      if (v >= jitMin && v <= jitMax) p.stealth_jitter_pct = v;
    }
    if (typeof overrides.stealth_backoff_min_ms === "number" && Number.isFinite(overrides.stealth_backoff_min_ms)) {
      const v = Math.round(overrides.stealth_backoff_min_ms);
      if (v >= 0 && (bMinMax === 0 || v <= bMinMax)) p.stealth_backoff_min_ms = v;
    }
    if (typeof overrides.stealth_backoff_max_ms === "number" && Number.isFinite(overrides.stealth_backoff_max_ms)) {
      const v = Math.round(overrides.stealth_backoff_max_ms);
      if (v >= 0 && (bMaxMax === 0 || v <= bMaxMax)) p.stealth_backoff_max_ms = v;
    }
    if (typeof overrides.stealth_suppress_brute === "boolean") {
      p.stealth_suppress_brute = overrides.stealth_suppress_brute;
    }
  }

  if (
    p.stealth_backoff_max_ms > 0 &&
    p.validator_backoff_max_ms > 0 &&
    p.validator_backoff_max_ms < p.stealth_backoff_max_ms
  ) {
    p.validator_backoff_max_ms = p.stealth_backoff_max_ms;
  }

  p.protection = normalizeProtectionGuardConfig(lvl, protection, st, schema);
  return p;
}

export function formatCapabilityKnobValue(val: number, allowZero = true, unit = ""): string {
  if (val === 0 && allowZero) return "∞ (Unlimited)";
  return unit ? `${val} ${unit}` : String(val);
}

export function capabilityTierLabel(tier: CapabilityTier | string): string {
  switch (tier) {
    case "fast":
      return "Fast Triage";
    case "balanced":
      return "Balanced";
    case "deep":
      return "Deep Offensive";
    case "max_crs":
      return "Max CRS";
    case "finite_max":
      return "Finite Max";
    case "unlimited":
      return "Unlimited (∞)";
    default:
      return String(tier);
  }
}

export function capabilityLevelBadgeLabel(level: number, tier?: string | null, isUnlimited?: boolean): string {
  if (isUnlimited || level === CAPABILITY_LEVEL_UNLIMITED || tier === "unlimited") {
    return "∞ · Unlimited";
  }
  if (level === CAPABILITY_LEVEL_FINITE_MAX || tier === "finite_max") {
    return "L21 · Finite Max";
  }
  return `L${level}${tier ? ` · ${tier}` : ""}`;
}
