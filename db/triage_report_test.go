package db

import (
	"strings"
	"testing"
)

func TestProgramProfileEffectiveReportLanguage(t *testing.T) {
	cases := []struct {
		name string
		prof ProgramProfile
		want string
	}{
		{"bugcrowd_default_en", ProgramProfile{Platform: "bugcrowd"}, ReportLangEN},
		{"hackerone_default_en", ProgramProfile{Platform: "hackerone"}, ReportLangEN},
		{"intigriti_default_en", ProgramProfile{Platform: "intigriti"}, ReportLangEN},
		{"yeswehack_default_en", ProgramProfile{Platform: "yeswehack"}, ReportLangEN},
		{"other_default_zh", ProgramProfile{Platform: "other"}, ReportLangZH},
		{"empty_default_zh", ProgramProfile{}, ReportLangZH},
		{"bugcrowd_explicit_zh", ProgramProfile{Platform: "bugcrowd", ReportLanguage: "ZH"}, ReportLangZH},
		{"internal_explicit_en", ProgramProfile{Platform: "other", ReportLanguage: "EN"}, ReportLangEN},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp := tc.prof
			if err := cp.Normalize(); err != nil {
				t.Fatalf("Normalize failed: %v", err)
			}
			if got := cp.EffectiveReportLanguage(); got != tc.want {
				t.Fatalf("EffectiveReportLanguage() = %q, want %q", got, tc.want)
			}
		})
	}

	bad := ProgramProfile{Platform: "bugcrowd", ReportLanguage: "fr"}
	if err := bad.Normalize(); err == nil {
		t.Fatalf("expected error for invalid report_language=fr")
	}
}

func TestValidateUniversalTriageReport(t *testing.T) {
	pp := &ProgramProfile{
		Platform:                  "bugcrowd",
		AllowedTaxonomyCategories: []string{"P1", "P2", "P3"},
		AllowedSeverities:         []string{"critical", "high", "medium"},
		StrictTaxonomy:            true,
		ReportLanguage:            ReportLangEN,
	}
	meta := &ReportStructuredMeta{
		Title:          "Unauthenticated User Profile IDOR in /GLOBE/GLOBElookup",
		Severity:       "medium",
		TaxonomyEntry:  "Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > View Sensitive Information(Iterable Object Identifiers) [variant]",
		VulnerablePart: "API Endpoint",
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		CWEID:          "CWE-639",
		TargetEndpoint: "https://vis.globe.gov/GLOBE/GLOBElookup",
		HTTPMethod:     "GET",
		Parameter:      "q",
		Preconditions:  "None (unauthenticated)",
		ReportLang:     ReportLangEN,
	}
	cleanEN := `## Executive Summary

The lookup endpoint allows unauthenticated retrieval of user records via numeric q parameter.

## Target Scope & Preconditions

- **Target URL:** https://vis.globe.gov/GLOBE/GLOBElookup
- **Preconditions:** None (unauthenticated)

## Proof of Concept

` + "```bash\ncurl -s 'https://vis.globe.gov/GLOBE/GLOBElookup?mode=GetAllUserInfo&q=113087630'\n```" + `

## Step-by-Step Reproduction

1. Request without q to confirm baseline returns {"user_id":0}.
2. Request with q=113087630 and q=82553328 to confirm cross-account access.

## Evidence & Annotated Traffic Artifacts

Baseline returns user_id 0 while supplying q returns target profile JSON (see attached capture profile_response.png).

## Verified Security Impact

An unauthenticated requester can retrieve non-public profile attributes for arbitrary user IDs.

## Root Cause Analysis

Missing authorization check on the q parameter in this handler and any affected sibling endpoints sharing the same root cause.

## Remediation Guidance

Enforce session authorization on the object lookup handler and validate object ownership.`

	if issues := ValidateUniversalTriageReport(pp, cleanEN, ReportLangEN, meta, nil); len(issues) != 0 {
		t.Fatalf("expected clean EN report with structured Bugcrowd metadata to pass, got issues: %v", issues)
	}

	// Leaked scorecard / pipeline marker / root_cause_key / artifact URI / wrong language must all fail.
	badCases := []struct {
		name string
		body string
		lang string
	}{
		{"scorecard_leak", "## Triage Scorecard & Classification\n| Field | Value |\n|---|---|\n\n" + cleanEN, ReportLangEN},
		{"povverify_leak", cleanEN + "\n- Signed Verification Marker: povverify:12:deadbeef:confirmed\n", ReportLangEN},
		{"root_cause_key_leak", cleanEN + "\nGrouped under root_cause_key=idor_lookup.\n", ReportLangEN},
		{"artifact_uri_leak", cleanEN + "\n![proof](artifact:42)\n", ReportLangEN},
		{"wrong_lang_zh_in_en", "## 漏洞概述\n存在越权。\n## 分步复现步骤\n1. 测试\n## 修复建议\n加强鉴权。", ReportLangEN},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			issues := ValidateUniversalTriageReport(pp, tc.body, tc.lang, meta, nil)
			if len(issues) == 0 {
				t.Fatalf("expected validation failure for %s", tc.name)
			}
		})
	}

	// Valid clean ZH report on internal task.
	zhPP := &ProgramProfile{Platform: "other", ReportLanguage: ReportLangZH}
	cleanZH := `## 漏洞概述

订单查询接口存在水平越权，允许普通登录用户通过修改 order_id 读取其他租户订单信息。

## 目标范围与前置条件

- **目标 URL：** https://api.example.com/v1/orders/10002

## 快速验证 PoC

` + "```bash\ncurl -s -H 'Authorization: Bearer <TOKEN_A>' https://api.example.com/v1/orders/10002\n```" + `

## 分步复现步骤

1. 使用账号 A 登录并访问自己名下订单 10001。
2. 将路径参数替换为 10002，观察服务端返回账号 B 订单。

## 实证证据与请求对照

正常对照返回账号 A 数据，越权请求返回 HTTP 200 及他人订单字段。

## 已证实影响与危害

已证实可跨租户读取订单详情与收件信息。

## 根因分析

服务端未校验证件或租户归属一致性，建议同步排查存在相同根因的其他受影响端点。

## 修复建议

在对象查询接口服务端强制校验当前会话主体与订单归属关系。`

	if issues := ValidateUniversalTriageReport(zhPP, cleanZH, ReportLangZH, &ReportStructuredMeta{ReportLang: ReportLangZH}, nil); len(issues) != 0 {
		t.Fatalf("expected clean ZH report to pass, got: %v", issues)
	}
}

func TestAssessCVSSOverclaimRisks(t *testing.T) {
	res, err := ParseAndScoreCVSS31("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "bugcrowd")
	if err != nil {
		t.Fatalf("ParseAndScoreCVSS31 failed: %v", err)
	}
	// su without PR:H + single user_id=113087630 metadata only
	risks := AssessCVSSOverclaimRisks(
		res,
		"IDOR",
		"Android ContentProvider IDOR",
		"Reads user_name, user_orgs, user_team, and user_is_student via q=113087630",
		"adb shell su 0 content query --uri content://com.example.notesync/drafts/44",
	)
	joined := strings.Join(risks, " | ")
	if joined == "" {
		t.Fatalf("expected overclaim risks to be flagged")
	}
	if !strings.Contains(joined, "PR:N") || !strings.Contains(joined, "C:H/I:H") {
		t.Fatalf("expected PR:N and C:H/I:H overclaim risks, got: %s", joined)
	}
}
