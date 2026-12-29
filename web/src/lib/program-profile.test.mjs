import { DEFAULT_PROGRAM_PROFILE_LIMITS, validateProgramProfileLimits } from "./program-profile.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("validateProgramProfileLimits accepts empty/0 as unlimited and enforces default backend bounds", () => {
  assert.equal(DEFAULT_PROGRAM_PROFILE_LIMITS.maxRPS, 10000);
  assert.equal(DEFAULT_PROGRAM_PROFILE_LIMITS.maxConcurrent, 512);

  const empty = validateProgramProfileLimits({ rps: "", maxConcurrent: "" });
  assert.equal(empty.ok, true);
  assert.equal(empty.rps, 0);
  assert.equal(empty.maxConcurrent, 0);

  const zero = validateProgramProfileLimits({ rps: 0, maxConcurrent: "0" });
  assert.equal(zero.ok, true);
  assert.equal(zero.rps, 0);
  assert.equal(zero.maxConcurrent, 0);

  const highFinite = validateProgramProfileLimits({ rps: "250.5", maxConcurrent: "256" });
  assert.equal(highFinite.ok, true);
  assert.equal(highFinite.rps, 250.5);
  assert.equal(highFinite.maxConcurrent, 256);

  const tooHighRPS = validateProgramProfileLimits({ rps: 10001, maxConcurrent: 10 });
  assert.equal(tooHighRPS.ok, false);
  assert.match(tooHighRPS.rpsError ?? "", /0–10000/);

  const tooHighConc = validateProgramProfileLimits({ rps: 5, maxConcurrent: 513 });
  assert.equal(tooHighConc.ok, false);
  assert.match(tooHighConc.maxConcurrentError ?? "", /0–512/);
});

test("validateProgramProfileLimits treats limits=0 as unlimited", () => {
  const unlimited = validateProgramProfileLimits({ rps: 50000, maxConcurrent: 2048 }, { maxRPS: 0, maxConcurrent: 0 });
  assert.equal(unlimited.ok, true);
  assert.equal(unlimited.rps, 50000);
  assert.equal(unlimited.maxConcurrent, 2048);

  const neg = validateProgramProfileLimits({ rps: -1, maxConcurrent: 1 }, { maxRPS: 0, maxConcurrent: 0 });
  assert.equal(neg.ok, false);

  const fractionalConc = validateProgramProfileLimits({ rps: 1, maxConcurrent: 2.5 });
  assert.equal(fractionalConc.ok, false);
});
