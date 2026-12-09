import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { auth } from "./auth.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "../..");

function withMockBrowser(fetchImpl, fn) {
  const prevWindow = globalThis.window;
  const prevFetch = globalThis.fetch;
  const prevLocal = globalThis.localStorage;
  const prevSession = globalThis.sessionStorage;
  const prevDoc = globalThis.document;

  const store = new Map();
  const sStore = new Map();
  const makeStorage = (m) => ({
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => m.set(k, String(v)),
    removeItem: (k) => m.delete(k),
  });

  globalThis.localStorage = makeStorage(store);
  globalThis.sessionStorage = makeStorage(sStore);
  globalThis.document = { cookie: "" };
  globalThis.window = {
    location: { pathname: "/function/tasks", href: "http://127.0.0.1:8787/function/tasks" },
  };
  globalThis.fetch = fetchImpl;

  return Promise.resolve()
    .then(() => fn({ sStore }))
    .finally(() => {
      globalThis.window = prevWindow;
      globalThis.fetch = prevFetch;
      globalThis.localStorage = prevLocal;
      globalThis.sessionStorage = prevSession;
      globalThis.document = prevDoc;
    });
}

test("getToken keeps JWT isolated in HttpOnly cookies", () => {
  assert.equal(auth.getToken(), null);
});

test("checkSession validates HttpOnly session and populates user metadata", async () => {
  let calledUrl = "";
  let calledInit = null;
  await withMockBrowser(
    async (url, init) => {
      calledUrl = String(url);
      calledInit = init;
      return {
        ok: true,
        status: 200,
        json: async () => ({ authenticated: true, user: "ARTEX" }),
      };
    },
    async ({ sStore }) => {
      const user = await auth.checkSession();
      assert.equal(calledUrl, "/api/auth/session");
      assert.equal(calledInit?.credentials, "include");
      assert.deepEqual(user, {
        id: "1",
        name: "ARTEX",
        username: "ARTEX",
        email: "",
        avatar: "",
        role: "operator",
      });
      assert.equal(sStore.get("artex_user_meta"), JSON.stringify({ username: "ARTEX" }));
    },
  );
});

test("checkSession returns null when /api/auth/session rejects", async () => {
  await withMockBrowser(
    async () => ({ ok: false, status: 401, json: async () => ({ authenticated: false }) }),
    async () => {
      const user = await auth.checkSession();
      assert.equal(user, null);
    },
  );
});

test("clearToken awaits POST /api/auth/logout with keepalive before resolving", async () => {
  let completed = false;
  let opts = null;
  await withMockBrowser(
    async (_url, init) => {
      opts = init;
      await new Promise((r) => setTimeout(r, 15));
      completed = true;
      return { ok: true, status: 200 };
    },
    async ({ sStore }) => {
      sStore.set("artex_user_meta", JSON.stringify({ username: "ARTEX" }));
      await auth.clearToken();
      assert.equal(completed, true);
      assert.equal(opts?.method, "POST");
      assert.equal(opts?.credentials, "include");
      assert.equal(opts?.keepalive, true);
      assert.equal(sStore.has("artex_user_meta"), false);
    },
  );
});

test("protected route gates rely on async checkSession rather than getToken()", () => {
  const mainLayout = fs.readFileSync(path.join(WEB_ROOT, "src/app/(main)/layout.tsx"), "utf8");
  const pwPage = fs.readFileSync(path.join(WEB_ROOT, "src/app/(external)/function/playwright/page.tsx"), "utf8");
  assert.doesNotMatch(mainLayout, /auth\.getToken\(/);
  assert.match(mainLayout, /auth\.checkSession\(/);
  assert.doesNotMatch(pwPage, /auth\.getToken\(/);
  assert.match(pwPage, /auth\.checkSession\(/);
});
