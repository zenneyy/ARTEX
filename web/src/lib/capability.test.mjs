import test from "node:test";
import assert from "node:assert/strict";
import {
  capabilityTierLabel,
  normalizeGlobalCapabilityLevel,
  normalizeStealthMode,
  resolveCapabilityProfile,
} from "./capability.ts";

test("capability level defaults to 20 (Max CRS) and resolves all 4 tiers accurately", () => {
  assert.equal(normalizeGlobalCapabilityLevel(0), 20);
  assert.equal(normalizeGlobalCapabilityLevel(99), 20);
  assert.equal(normalizeStealthMode("STRICT"), "strict");
  assert.equal(normalizeStealthMode("unknown"), "off");

  const fast = resolveCapabilityProfile(3, "off");
  assert.equal(fast.tier, "fast");
  assert.equal(fast.max_blocked_auto_recover, 2);
  assert.equal(fast.api_fuzz_max_total_retries, 3);
  assert.equal(fast.remediation_repair_iters, 2);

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
});

test("orthogonal stealth mode paces concurrency/RPS/jitter without shrinking capability depth", () => {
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
});
