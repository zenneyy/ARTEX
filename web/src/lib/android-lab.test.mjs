import {
  canDispatchAndroidInput,
  filterAndroidEvents,
  normalizeAndroidControlMode,
  scaleAndroidCoords,
} from "./android-lab.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("scaleAndroidCoords maps CSS pointer events into clamped AVD device pixels", () => {
  const pt = scaleAndroidCoords(
    250,
    500,
    { left: 100, top: 100, width: 300, height: 600 },
    { width: 1080, height: 2400 },
  );
  assert.deepEqual(pt, { x: 540, y: 1600 });

  const clamped = scaleAndroidCoords(
    -50,
    9999,
    { left: 100, top: 100, width: 300, height: 600 },
    { width: 1080, height: 2400 },
  );
  assert.deepEqual(clamped, { x: 0, y: 2400 });
});

test("canDispatchAndroidInput strictly enforces Take Control mode + live connection", () => {
  assert.equal(canDispatchAndroidInput("control", true), true);
  assert.equal(canDispatchAndroidInput("watch", true), false);
  assert.equal(canDispatchAndroidInput("control", false), false);
  assert.equal(normalizeAndroidControlMode("control"), "control");
  assert.equal(normalizeAndroidControlMode("other"), "watch");
});

test("filterAndroidEvents filters out logcat lines and honors phase + signal filters", () => {
  const sample = [
    { kind: "action_event", phase: "Triage", status: "success" },
    { kind: "action_event", phase: "IPC/DeepLink", status: "vuln_signal" },
    { kind: "logcat_line", phase: "Storage/Logcat", status: "crash" },
  ];
  assert.equal(filterAndroidEvents(sample, "all", false).length, 2);
  assert.equal(filterAndroidEvents(sample, "IPC/DeepLink", false).length, 1);
  assert.equal(filterAndroidEvents(sample, "all", true).length, 1);
});
