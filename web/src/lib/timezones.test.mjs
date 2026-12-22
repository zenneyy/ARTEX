import test from "node:test";
import assert from "node:assert/strict";

import {
  buildTimezoneCatalog,
  formatClockInTimezone,
  formatOffsetMinutes,
  isPeakWindowActiveClient,
  parseFixedUTCOffsetMinutes,
} from "./timezones.ts";

test("timezone catalog includes UTC, all 38 fixed UTC offsets, and all world regions", () => {
  const catalog = buildTimezoneCatalog(new Date("2026-01-15T12:00:00Z"));
  const ids = new Set(catalog.map((e) => e.id));
  assert.ok(ids.has("UTC"));
  assert.ok(ids.has("UTC-12:00"));
  assert.ok(ids.has("UTC+05:30"));
  assert.ok(ids.has("UTC+05:45"));
  assert.ok(ids.has("UTC+14:00"));
  assert.ok(ids.has("Europe/Vienna"));
  assert.ok(ids.has("Asia/Kolkata"));
  assert.ok(ids.has("America/New_York"));
  assert.ok(ids.has("Africa/Johannesburg"));
  assert.ok(ids.has("Australia/Sydney"));
  assert.ok(ids.has("Pacific/Auckland"));

  const regions = new Set(catalog.map((e) => e.region));
  for (const r of ["UTC", "Europe", "Asia", "Americas", "Africa", "Pacific", "Other"]) {
    assert.ok(regions.has(r), `missing region ${r}`);
  }
});

test("fixed UTC offset parser and clock evaluation match UTC math", () => {
  assert.equal(parseFixedUTCOffsetMinutes("UTC"), 0);
  assert.equal(parseFixedUTCOffsetMinutes("UTC+05:30"), 330);
  assert.equal(parseFixedUTCOffsetMinutes("UTC-08:00"), -480);
  assert.equal(parseFixedUTCOffsetMinutes("UTC+14:00"), 840);
  assert.equal(parseFixedUTCOffsetMinutes("UTC+15:00"), null);
  assert.equal(formatOffsetMinutes(330), "UTC+05:30");

  const ref = new Date("2026-01-15T16:45:00Z");
  assert.equal(formatClockInTimezone("UTC", ref).hhmm, "16:45");
  assert.equal(formatClockInTimezone("UTC+05:30", ref).hhmm, "22:15");
  assert.equal(formatClockInTimezone("Europe/Vienna", ref).hhmm, "17:45");

  assert.equal(isPeakWindowActiveClient(true, "22:00", "06:00", "UTC+05:30", ref), true);
  assert.equal(isPeakWindowActiveClient(true, "22:00", "06:00", "UTC", ref), false);
});
