package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestBuildTaskHTMLAndPDF(t *testing.T) {
	in := TaskDocxInput{
		TaskID:      7,
		Title:       "ARTEX Verification <script>alert(1)</script>",
		Goal:        "Assess API & SSRF chains",
		GeneratedAt: time.Now(),
		Findings: []*db.DBFinding{
			{
				ID:        1,
				VulnClass: "SSRF",
				Name:      "SSRF to Metadata",
				Severity:  "high",
				Summary:   "Full metadata read confirmed",
				Evidence:  "GET /proxy?url=http://169.254.169.254/",
				AssetIDs:  []int64{42},
			},
		},
		AssetNames: map[int64]string{42: "api.example.com"},
	}

	htmlBytes := BuildTaskHTML(in)
	htmlStr := string(htmlBytes)
	if !strings.Contains(htmlStr, "<html") || !strings.Contains(htmlStr, "SSRF to Metadata") {
		t.Fatalf("unexpected HTML output: %s", htmlStr)
	}
	if strings.Contains(htmlStr, "<script>alert(1)</script>") {
		t.Fatalf("XSS payload was not HTML-escaped in BuildTaskHTML")
	}

	pdfBytes := BuildTaskPDF(in)
	if !bytes.HasPrefix(pdfBytes, []byte("%PDF-1.4")) || !bytes.Contains(pdfBytes, []byte("%%EOF")) {
		t.Fatalf("invalid PDF structure: prefix=%q", string(pdfBytes[:minInt(len(pdfBytes), 20)]))
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestBuildTaskHTMLAndPDF_CJKSubsetAndParity(t *testing.T) {
	now := time.Now()
	in := TaskDocxInput{
		TaskID:         99,
		Title:          "中文安全评估报告 — API 越权与链式利用",
		Goal:           "验证核心业务接口越权、注入与配置泄露风险",
		Customer:       "某金融科技测试环境",
		TestWindow:     "2026-12-01 至 2026-12-08",
		Classification: "内部资料 · 仅限授权方",
		GeneratedAt:    now,
		AssetCounts:    map[string]int{"domain": 3, "url": 14},
		Goals: []GoalLine{
			{Text: "完成全部认证与授权边界验证", State: "met", Criteria: "覆盖核心接口"},
		},
		Coverage: &CoverageSection{
			Assets:     17,
			Tested:     15,
			InProgress: 1,
			Findings:   1,
			Rows: []CoverageRow{
				{Dimension: "未授权访问", AssetType: "url", Untested: 2, Samples: "/internal/health"},
			},
			Note: "静态资源 CDN 域名按授权边界排除。",
		},
		Findings: []*db.DBFinding{
			{
				ID:        101,
				VulnClass: "BOLA_IDOR",
				Name:      "订单查询接口存在水平越权（跨租户读取）",
				Severity:  "critical",
				Status:    "confirmed",
				Summary:   "普通用户携带合法凭证修改 order_id 可读取其他租户订单详情与手机号。",
				Evidence:  "GET /api/v1/orders/10002 HTTP/1.1\nAuthorization: Bearer <redacted>",
				Report:    "建议在服务端校验订单归属 tenant_id 与当前会话主体一致。",
				AssetIDs:  []int64{42},
				CreatedAt: now,
			},
		},
		AssetNames: map[int64]string{42: "api.target.local"},
		Retests: map[int64][]*db.FindingRetest{
			101: {{Verdict: "still_vulnerable", Notes: "复测仍可跨租户返回 200 OK", CreatedAt: now}},
		},
		AppendixAssets: map[string][]string{
			"domain": {"api.target.local", "auth.target.local"},
		},
	}

	htmlBytes := BuildTaskHTML(in)
	htmlStr := string(htmlBytes)
	for _, want := range []string{
		"订单查询接口存在水平越权",
		"某金融科技测试环境",
		"2026-12-01 至 2026-12-08",
		"测试覆盖与排除说明",
		"/internal/health",
		"still_vulnerable",
		"auth.target.local",
	} {
		if !strings.Contains(htmlStr, want) {
			t.Fatalf("HTML missing parity content %q", want)
		}
	}

	pdfBytes := BuildTaskPDF(in)
	if !bytes.HasPrefix(pdfBytes, []byte("%PDF-1.4")) || !bytes.Contains(pdfBytes, []byte("%%EOF")) {
		t.Fatalf("invalid CJK PDF structure")
	}
	for _, marker := range []string{"/Type0", "/CIDFontType2", "/Identity-H", "/ToUnicode", "/FontFile2"} {
		if !bytes.Contains(pdfBytes, []byte(marker)) {
			t.Fatalf("PDF missing embedded CJK font structure marker %q", marker)
		}
	}
	// Embedded source TTF is ~4.0 MB; subsetted PDF should stay compact (< 150 KB).
	t.Logf("CJK subsetted PDF size = %d bytes", len(pdfBytes))
	if len(pdfBytes) > 150*1024 {
		t.Fatalf("CJK subset PDF unexpectedly large (%d bytes > 150 KB)", len(pdfBytes))
	}

	// Also verify single-finding HTML & PDF entrypoints.
	fHTML := BuildFindingHTML(FindingDocxInput{
		Finding:      in.Findings[0],
		GeneratedAt:  now,
		AssetNameMap: in.AssetNames,
		Retests:      in.Retests[101],
		Customer:     in.Customer,
	})
	if !strings.Contains(string(fHTML), "订单查询接口存在水平越权") {
		t.Fatalf("BuildFindingHTML missing finding title")
	}
	fPDF := BuildFindingPDF(FindingDocxInput{
		Finding:      in.Findings[0],
		GeneratedAt:  now,
		AssetNameMap: in.AssetNames,
		Retests:      in.Retests[101],
		Customer:     in.Customer,
	})
	if !bytes.Contains(fPDF, []byte("/FontFile2")) || len(fPDF) > 150*1024 {
		t.Fatalf("BuildFindingPDF invalid or unsubsetted (size=%d)", len(fPDF))
	}
}

func TestHTMLTablesExceptionalAndENPDFNonDestructiveAndHighRunes(t *testing.T) {
	now := time.Now().UTC()
	longBody := "## Executive Summary\n\n" + strings.Repeat("A", 6200) + "\n\n| Endpoint | Impact |\n| --- | --- |\n| `/admin` | **Full RCE** |\n"
	assets := make([]string, 55)
	for i := range assets {
		assets[i] = "10.0.0." + string(rune('1'+(i%9)))
	}
	in := TaskDocxInput{
		TaskID:      102,
		Title:       "EN Assessment 🔒",
		GeneratedAt: now,
		Lang:        db.ReportLangEN,
		Coverage: &CoverageSection{
			Assets: 10, Tested: 9, Findings: 2,
			Rows: []CoverageRow{{Dimension: "Auth", AssetType: "root_domain", Untested: 1}},
		},
		Findings: []*db.DBFinding{
			{ID: 1, Name: "Chain RCE", Severity: "exceptional", ReportLang: db.ReportLangEN, Report: longBody, CreatedAt: now},
			{ID: 2, Name: "Banner", Severity: "info", ReportLang: db.ReportLangEN, Summary: "Server header", CreatedAt: now},
		},
		Retests: map[int64][]*db.FindingRetest{
			1: {{Verdict: "reproduced", Summary: "PoC confirmed", CreatedAt: now}},
		},
		AppendixAssets: map[string][]string{"ip": assets},
	}

	htmlOut := string(BuildTaskHTML(in))
	for _, want := range []string{
		"<table><thead><tr><th>Endpoint</th><th>Impact</th></tr></thead><tbody><tr><td><code>/admin</code></td><td><strong>Full RCE</strong></td></tr></tbody></table>",
		"sev-exceptional",
		"Root Domain",
		"Reproduced",
		"PoC confirmed",
	} {
		if !strings.Contains(htmlOut, want) {
			t.Fatalf("HTML missing %q", want)
		}
	}

	pdfOut := BuildTaskPDF(in)
	if !bytes.HasPrefix(pdfOut, []byte("%PDF-1.4")) || !bytes.Contains(pdfOut, []byte("%%EOF")) {
		t.Fatal("invalid EN PDF")
	}
	if bytes.Contains(pdfOut, []byte("... [truncated]")) || bytes.Contains(pdfOut, []byte("additional items omitted")) {
		t.Fatal("PDF truncated body or appendix when caps are 0")
	}

	// Verify buildSubsetCmap supports runes > 0xFFFE via Format 12 subtable.
	cmap := buildSubsetCmap(map[rune]uint16{'A': 1, 0x1F512: 2, 0x20000: 3})
	if len(cmap) < 20 {
		t.Fatalf("unexpectedly short cmap: %d", len(cmap))
	}
	// NumTables in cmap header should be 2 (Format 4 + Format 12) when >0xFFFE runes are present.
	if cmap[2] != 0 || cmap[3] != 2 {
		t.Fatalf("expected 2 cmap subtables (Format 4 + Format 12), got %d", int(cmap[2])<<8|int(cmap[3]))
	}
}
