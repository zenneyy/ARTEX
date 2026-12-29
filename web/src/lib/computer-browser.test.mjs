import {
  buildComputerWSUrl,
  canDispatchComputerInput,
  normalizeComputerMode,
  scaleComputerCoords,
} from "./computer-browser.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

test("scaleComputerCoords maps DOM pointer events into CDP coordinates cleanly", () => {
  const pt = scaleComputerCoords(
    740,
    460,
    { left: 100, top: 100, width: 640, height: 360 },
    { width: 1280, height: 720 },
  );
  assert.deepEqual(pt, { x: 1280, y: 720 });

  const clamped = scaleComputerCoords(
    10,
    20,
    { left: 100, top: 100, width: 640, height: 360 },
    { width: 1280, height: 720 },
  );
  assert.deepEqual(clamped, { x: 0, y: 0 });
});

test("buildComputerWSUrl converts HTTP/HTTPS origins cleanly, normalizes slashes, and prevents prefix bypass", () => {
  const prod = buildComputerWSUrl(
    "/tasks/42/computer/ws",
    { protocol: "https:", hostname: "artex.sec", host: "artex.sec", origin: "https://artex.sec" },
    "",
  );
  assert.equal(prod.url, "wss://artex.sec/api/tasks/42/computer/ws");
  assert.equal(prod.crossOrigin, false);

  const sameOriginWithSlash = buildComputerWSUrl(
    "/tasks/42/computer/ws",
    { protocol: "https:", hostname: "artex.sec", host: "artex.sec", origin: "https://artex.sec" },
    "https://artex.sec/",
  );
  assert.equal(sameOriginWithSlash.url, "wss://artex.sec/api/tasks/42/computer/ws");
  assert.equal(sameOriginWithSlash.crossOrigin, false);

  const prefixBypass = buildComputerWSUrl(
    "/tasks/42/computer/ws",
    { protocol: "https:", hostname: "artex.sec", host: "artex.sec", origin: "https://artex.sec" },
    "https://artex.sec.evil.tld/",
  );
  assert.equal(prefixBypass.url, "wss://artex.sec.evil.tld/api/tasks/42/computer/ws");
  assert.equal(prefixBypass.crossOrigin, true);

  const devDefault = buildComputerWSUrl(
    "/tasks/42/computer/ws",
    { protocol: "http:", hostname: "localhost", host: "localhost:3000", origin: "http://localhost:3000" },
    undefined,
  );
  assert.equal(devDefault.url, "ws://localhost:3000/api/tasks/42/computer/ws");
  assert.equal(devDefault.crossOrigin, false);
});

test("canDispatchComputerInput enforces Take control mode strictly", () => {
  assert.equal(normalizeComputerMode(undefined), "watching");
  assert.equal(normalizeComputerInputCheck("watching"), false);
  assert.equal(canDispatchComputerInput("take_control", false), false);
  assert.equal(canDispatchComputerInput("take_control", true), true);
});

function normalizeComputerInputCheck(mode) {
  return canDispatchComputerInput(mode, true);
}
