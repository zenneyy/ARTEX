export type StealthMode = "off" | "balanced" | "strict";
export type TaskStealthOverride = "inherit" | StealthMode;
export type CapabilityTier = "fast" | "balanced" | "deep" | "max_crs";

export interface CapabilityProfile {
  level: number;
  tier: CapabilityTier;
  stealth_mode: StealthMode;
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
  crawler_auth_retries: number;
  harness_compile_rounds: number;
  remediation_repair_iters: number;
  stealth_max_concurrent: number;
  stealth_max_rps: number;
  stealth_jitter_pct: number;
  stealth_backoff_min_ms: number;
  stealth_backoff_max_ms: number;
  stealth_suppress_brute: boolean;
}

export const DEFAULT_CAPABILITY_LEVEL = 20;

export function normalizeGlobalCapabilityLevel(level: number): number {
  if (!Number.isFinite(level) || level <= 0) return DEFAULT_CAPABILITY_LEVEL;
  if (level > 20) return 20;
  return Math.round(level);
}

export function normalizeStealthMode(raw?: string | null): StealthMode {
  const low = (raw ?? "").trim().toLowerCase();
  if (low === "balanced" || low === "strict") return low;
  return "off";
}

function lerpInt(level: number, minLvl: number, maxLvl: number, minVal: number, maxVal: number): number {
  if (maxLvl <= minLvl || level <= minLvl) return minVal;
  if (level >= maxLvl) return maxVal;
  const num = (level - minLvl) * (maxVal - minVal) + Math.floor((maxLvl - minLvl) / 2);
  return minVal + Math.floor(num / (maxLvl - minLvl));
}

export function resolveCapabilityProfile(level: number, stealth?: string | null): CapabilityProfile {
  const lvl = normalizeGlobalCapabilityLevel(level);
  const st = normalizeStealthMode(stealth);

  let p: CapabilityProfile;
  if (lvl <= 5) {
    p = {
      level: lvl,
      tier: "fast",
      stealth_mode: st,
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
      crawler_auth_retries: 2,
      harness_compile_rounds: lerpInt(lvl, 1, 5, 2, 3),
      remediation_repair_iters: 2,
      stealth_max_concurrent: 0,
      stealth_max_rps: 0,
      stealth_jitter_pct: 0,
      stealth_backoff_min_ms: 0,
      stealth_backoff_max_ms: 0,
      stealth_suppress_brute: false,
    };
  } else if (lvl <= 12) {
    p = {
      level: lvl,
      tier: "balanced",
      stealth_mode: st,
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
      crawler_auth_retries: 3,
      harness_compile_rounds: 5,
      remediation_repair_iters: 4,
      stealth_max_concurrent: 0,
      stealth_max_rps: 0,
      stealth_jitter_pct: 0,
      stealth_backoff_min_ms: 0,
      stealth_backoff_max_ms: 0,
      stealth_suppress_brute: false,
    };
  } else if (lvl <= 17) {
    p = {
      level: lvl,
      tier: "deep",
      stealth_mode: st,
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
      crawler_auth_retries: 4,
      harness_compile_rounds: lerpInt(lvl, 13, 17, 6, 7),
      remediation_repair_iters: 6,
      stealth_max_concurrent: 0,
      stealth_max_rps: 0,
      stealth_jitter_pct: 0,
      stealth_backoff_min_ms: 0,
      stealth_backoff_max_ms: 0,
      stealth_suppress_brute: false,
    };
  } else {
    p = {
      level: lvl,
      tier: "max_crs",
      stealth_mode: st,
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
      crawler_auth_retries: 5,
      harness_compile_rounds: lerpInt(lvl, 18, 20, 8, 10),
      remediation_repair_iters: lerpInt(lvl, 18, 20, 8, 10),
      stealth_max_concurrent: 0,
      stealth_max_rps: 0,
      stealth_jitter_pct: 0,
      stealth_backoff_min_ms: 0,
      stealth_backoff_max_ms: 0,
      stealth_suppress_brute: false,
    };
  }

  if (st === "balanced") {
    p.stealth_max_concurrent = 3;
    p.stealth_max_rps = 2.0;
    p.stealth_jitter_pct = 35;
    p.stealth_backoff_min_ms = 2000;
    p.stealth_backoff_max_ms = 8000;
    p.stealth_suppress_brute = true;
    p.validator_backoff_max_ms = Math.max(p.validator_backoff_max_ms, p.stealth_backoff_max_ms);
  } else if (st === "strict") {
    p.stealth_max_concurrent = 1;
    p.stealth_max_rps = 0.5;
    p.stealth_jitter_pct = 50;
    p.stealth_backoff_min_ms = 4000;
    p.stealth_backoff_max_ms = 15000;
    p.stealth_suppress_brute = true;
    p.validator_backoff_max_ms = Math.max(p.validator_backoff_max_ms, p.stealth_backoff_max_ms);
  }

  return p;
}

export function capabilityTierLabel(tier: CapabilityTier): string {
  switch (tier) {
    case "fast":
      return "Fast Triage";
    case "balanced":
      return "Balanced";
    case "deep":
      return "Deep Offensive";
    case "max_crs":
      return "Max CRS";
  }
}
