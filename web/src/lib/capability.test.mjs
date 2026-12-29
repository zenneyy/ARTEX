import {
  CAPABILITY_KNOBS_META,
  CAPABILITY_LEVEL_FINITE_MAX,
  CAPABILITY_LEVEL_UNLIMITED,
  capabilityLevelBadgeLabel,
  capabilityTierLabel,
  formatCapabilityKnobValue,
  MAX_CAPABILITY_LEVEL,
  mergeCapabilityKnobsMeta,
  normalizeGlobalCapabilityLevel,
  normalizeProtectionGuardConfig,
  normalizeStealthMode,
  normalizeTaskCapabilityLevel,
  resolveCapabilityProfile,
  resolveCapabilityProfileFull,
} from "./capability.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("capability level defaults to 20 (Max CRS) and resolves all 6 tiers accurately", () => {
  assert.equal(normalizeGlobalCapabilityLevel(0), 20);
  assert.equal(normalizeGlobalCapabilityLevel(99), MAX_CAPABILITY_LEVEL);
  assert.equal(MAX_CAPABILITY_LEVEL, 22);
  assert.equal(normalizeTaskCapabilityLevel(0), 0);
  assert.equal(normalizeTaskCapabilityLevel(21), CAPABILITY_LEVEL_FINITE_MAX);
  assert.equal(normalizeTaskCapabilityLevel(99), CAPABILITY_LEVEL_UNLIMITED);
  assert.equal(normalizeStealthMode("STRICT"), "strict");
  assert.equal(normalizeStealthMode("unknown"), "off");

  const fast = resolveCapabilityProfile(3, "off");
  assert.equal(fast.tier, "fast");
  assert.equal(fast.max_blocked_auto_recover, 2);
  assert.equal(fast.api_fuzz_max_total_retries, 3);
  assert.equal(fast.remediation_repair_iters, 2);
  assert.equal(fast.protection.provider_guard_enabled, false);

  const bal = resolveCapabilityProfile(10, "off");
  assert.equal(bal.tier, "balanced");
  assert.equal(bal.max_blocked_auto_recover, 4);
  assert.equal(bal.chain_bridge_attempts, 3);
  assert.equal(bal.api_fuzz_max_total_retries, 6);

  const deep = resolveCapabilityProfile(16, "off");
  assert.equal(deep.tier, "deep");
  assert.ok(deep.max_blocked_auto_recover >= 6 && deep.max_blocked_auto_recover <= 8);
  assert.ok(deep.api_fuzz_max_total_retries >= 10 && deep.api_fuzz_max_total_retries <= 12);

  const maxCRS = resolveCapabilityProfile(20, "off");
  assert.equal(maxCRS.tier, "max_crs");
  assert.equal(capabilityTierLabel(maxCRS.tier), "Max CRS");
  assert.equal(maxCRS.max_blocked_auto_recover, 16);
  assert.equal(maxCRS.chain_bridge_attempts, 10);
  assert.equal(maxCRS.fuzz_plateau_stages, 6);
  assert.equal(maxCRS.validator_waf_waves, 8);
  assert.equal(maxCRS.validator_csp_waves, 5);
  assert.equal(maxCRS.api_fuzz_max_total_retries, 20);
  assert.equal(maxCRS.intruder_max_requests, 2000);
  assert.equal(maxCRS.remediation_repair_iters, 10);
  assert.equal(maxCRS.stealth_max_concurrent, 0);

  const finiteMax = resolveCapabilityProfile(21, "off");
  assert.equal(finiteMax.tier, "finite_max");
  assert.equal(capabilityTierLabel(finiteMax.tier), "Finite Max");
  assert.equal(finiteMax.is_unlimited, false);
  assert.equal(finiteMax.intruder_max_requests, 100000);
  assert.equal(finiteMax.crawler_max_pages, 25000);
  // Offensive-first: stealth=off leaves GuardModeAuto disabled even at tier 21
  assert.equal(finiteMax.protection.provider_guard_enabled, false);
  assert.equal(finiteMax.protection.target_ban_guard_enabled, false);

  const unlimited = resolveCapabilityProfile(22, "off");
  assert.equal(unlimited.tier, "unlimited");
  assert.equal(unlimited.is_unlimited, true);
  assert.equal(unlimited.max_blocked_auto_recover, 0);
  assert.equal(unlimited.intruder_max_requests, 0);
  assert.equal(unlimited.crawler_max_pages, 0);
  assert.equal(unlimited.bypass_probe_waves, 0);
  assert.equal(unlimited.validator_rate_retries, 0);
  assert.equal(unlimited.patt_search_limit, 0);
  assert.equal(unlimited.protection.provider_guard_enabled, false);
  assert.equal(formatCapabilityKnobValue(0, true), "∞ (Unlimited)");
  assert.equal(capabilityLevelBadgeLabel(22, "unlimited", true), "∞ · Unlimited");
});

test("capability overrides, schema overrides, and dual-plane protection normalization apply safely", () => {
  assert.equal(CAPABILITY_KNOBS_META.length, 31);
  const full = resolveCapabilityProfileFull(
    18,
    "balanced",
    { intruder_max_requests: 0, bypass_probe_waves: 12, validator_rate_retries: 0 },
    { provider_guard_mode: "on", target_ban_guard_mode: "off", unlimited_stall_cutoff: 0 },
  );
  assert.equal(full.intruder_max_requests, 0);
  assert.equal(full.bypass_probe_waves, 12);
  assert.equal(full.validator_rate_retries, 0);
  assert.equal(full.protection.provider_guard_enabled, true);
  assert.equal(full.protection.target_ban_guard_enabled, false);
  assert.equal(full.protection.unlimited_stall_cutoff, 0);

  // Explicit false booleans without *_guard_mode must resolve to "off", never "auto"
  const explicitOff = normalizeProtectionGuardConfig(
    22,
    { provider_guard_enabled: false, target_ban_guard_enabled: false, frontier_pattern_max_repeats: 0 },
    "strict",
  );
  assert.equal(explicitOff.provider_guard_mode, "off");
  assert.equal(explicitOff.provider_guard_enabled, false);
  assert.equal(explicitOff.target_ban_guard_mode, "off");
  assert.equal(explicitOff.target_ban_guard_enabled, false);
  assert.equal(explicitOff.frontier_pattern_max_repeats, 0);

  const protAuto20 = normalizeProtectionGuardConfig(
    20,
    { provider_guard_mode: "auto", target_ban_guard_mode: "auto" },
    "off",
  );
  assert.equal(protAuto20.provider_guard_enabled, false);
  const protAutoStrict = normalizeProtectionGuardConfig(
    20,
    { provider_guard_mode: "auto", target_ban_guard_mode: "auto" },
    "strict",
  );
  assert.equal(protAutoStrict.provider_guard_enabled, true);
  assert.equal(protAutoStrict.target_ban_guard_enabled, true);

  // Schema override for unbounded (max_finite: 0) and allow_zero: false
  const merged = mergeCapabilityKnobsMeta({
    knobs: [{ name: "validator_rate_retries", min_finite: 2, max_finite: 0, allow_zero: false }],
  });
  const rateMeta = merged.find((k) => k.key === "validator_rate_retries");
  assert.equal(rateMeta?.minFinite, 2);
  assert.equal(rateMeta?.maxFinite, 0);
  assert.equal(rateMeta?.allowZero, false);

  const schemaScoped = resolveCapabilityProfileFull(
    18,
    "off",
    { validator_rate_retries: 0, bypass_probe_waves: 999 },
    null,
    {
      knobs: [
        { name: "validator_rate_retries", min_finite: 1, max_finite: 500, allow_zero: false },
        { name: "bypass_probe_waves", min_finite: 1, max_finite: 0, allow_zero: true },
      ],
    },
  );
  assert.notEqual(schemaScoped.validator_rate_retries, 0);
  assert.equal(schemaScoped.bypass_probe_waves, 999);
});

test("orthogonal stealth mode paces concurrency/RPS/jitter and honors independent stealth overrides", () => {
  const sBal = resolveCapabilityProfile(20, "balanced");
  assert.equal(sBal.max_blocked_auto_recover, 16);
  assert.equal(sBal.api_fuzz_max_total_retries, 20);
  assert.equal(sBal.stealth_max_concurrent, 3);
  assert.equal(sBal.stealth_max_rps, 2.0);
  assert.equal(sBal.stealth_jitter_pct, 35);
  assert.equal(sBal.stealth_suppress_brute, true);

  const sStrict = resolveCapabilityProfile(20, "strict");
  assert.equal(sStrict.max_blocked_auto_recover, 16);
  assert.equal(sStrict.validator_waf_waves, 8);
  assert.equal(sStrict.stealth_max_concurrent, 1);
  assert.equal(sStrict.stealth_max_rps, 0.5);
  assert.equal(sStrict.stealth_jitter_pct, 50);
  assert.equal(sStrict.stealth_backoff_max_ms, 15000);
  assert.equal(sStrict.validator_backoff_max_ms, 15000);

  const customStealth = resolveCapabilityProfileFull(20, "strict", {
    stealth_max_concurrent: 4,
    stealth_max_rps: 5.5,
    stealth_jitter_pct: 15,
    stealth_backoff_min_ms: 500,
    stealth_backoff_max_ms: 2500,
    stealth_suppress_brute: false,
  });
  assert.equal(customStealth.stealth_max_concurrent, 4);
  assert.equal(customStealth.stealth_max_rps, 5.5);
  assert.equal(customStealth.stealth_jitter_pct, 15);
  assert.equal(customStealth.stealth_backoff_min_ms, 500);
  assert.equal(customStealth.stealth_backoff_max_ms, 2500);
  assert.equal(customStealth.stealth_suppress_brute, false);
  assert.equal(customStealth.protection.provider_guard_enabled, true);
});
