import {
  companyScopeRuleError,
  companyScopeRuleWarning,
  normalizeCompanyScopeValue,
  parseCompanyScopeText,
} from "./company-scope.ts";
import assert from "node:assert/strict";
import test from "node:test";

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
    ["example.com", "api.example.com", "example.com", "example.com", "api.example.com", "cdn.example.com"],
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

test("company-scope accepts single-label internal hostnames, /8../32 IPv4 CIDRs (warn /0..7), IPv6 /16..128, and word-bounded ICP", () => {
  assert.equal(companyScopeRuleError({ kind: "domain", value: "dc01" }), "");
  assert.equal(companyScopeRuleError({ kind: "domain", value: "intranet" }), "");
  assert.equal(companyScopeRuleError({ kind: "domain", value: "localhost" }), "");
  assert.equal(companyScopeRuleError({ kind: "cidr", value: "10.0.0.0/8" }), "");
  assert.equal(companyScopeRuleError({ kind: "cidr", value: "2001:db8::/16" }), "");
  assert.notEqual(companyScopeRuleError({ kind: "cidr", value: "2001:db8::/8" }), "");

  const wide = parseCompanyScopeText(
    "10.0.0.0/8\n128.0.0.0/1\n2001:db8::/16\nlocalhost\nhttp://dc01:8080\nmunicipal\n京ICP备123号",
  );
  assert.equal(wide.errors.length, 0);
  assert.equal(wide.warnings?.length, 1);
  assert.match(companyScopeRuleWarning({ kind: "cidr", value: "128.0.0.0/1" }), /超宽 IPv4 网段/);
  assert.equal(wide.rules[3]?.kind, "domain");
  assert.equal(wide.rules[4]?.kind, "domain");
  assert.equal(wide.rules[5]?.kind, "keyword");
  assert.equal(wide.rules[6]?.kind, "icp");
});
