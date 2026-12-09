import assert from "node:assert/strict";
import test from "node:test";
import { companyScopeRuleError, normalizeCompanyScopeValue, parseCompanyScopeText } from "./company-scope.ts";

test("parseCompanyScopeText accepts wildcard domains and API wildcard URLs", () => {
  const input = [
    "*.example.com",
    "*.api.example.com",
    "*.*.example.com",
    "https://*.example.com:8443/api/*",
    "https://api.example.com/v1/*",
    "//*.cdn.example.com/static/*",
  ].join("\n");

  const parsed = parseCompanyScopeText(input);
  assert.equal(parsed.errors.length, 0);
  assert.equal(parsed.rules.length, 6);
  for (const rule of parsed.rules) {
    assert.equal(rule.kind, "domain");
    assert.equal(companyScopeRuleError(rule), "");
  }

  assert.deepEqual(
    parsed.rules.map((r) => normalizeCompanyScopeValue(r)),
    [
      "example.com",
      "api.example.com",
      "example.com",
      "example.com",
      "api.example.com",
      "cdn.example.com",
    ],
  );
});

test("parseCompanyScopeText rejects bare wildcards, bare TLD wildcards, partial wildcards, and wildcard IPs", () => {
  const invalidLines = [
    "*",
    "*.*",
    "*.com",
    "*.203.0.113.10",
    "https://*.192.168.1.1/api",
    "foo*.example.com",
    "api.*.example.com",
    "*.10.0.0.0/24",
  ];

  const parsed = parseCompanyScopeText(invalidLines.join("\n"));
  assert.equal(parsed.rules.length, 0);
  assert.equal(parsed.errors.length, invalidLines.length);
  for (const val of invalidLines) {
    assert.notEqual(companyScopeRuleError({ kind: "domain", value: val }), "");
  }
});
