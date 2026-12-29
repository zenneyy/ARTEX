package server

// 智能关联（v0.4.42）：任务级数据/日志证据自动归属到漏洞。
//
// 数据画像（5 任务）：data/log 证据里约 25% 未挂 finding——worker 存证据时漏洞
// 还没报出来，事后没人补挂。这里按「主机交叉」自动补挂：从证据的 name/note/
// source_url/storage 里提取域名，与漏洞锚定资产的域名/url 求交集——
// · 命中恰好 1 个漏洞 → 自动绑定（source 标注 auto-bind，可手动改归属）；
// · 命中多个 → 跳过（歧义，宁可不动）；
// · 零命中 → 跳过。
// 全程只写 finding_id，不改内容；用户在证据卡里随时可改回任务级。

import (
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var hostInTextRe = regexp.MustCompile(`(?i)(?:https?://)?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::\d+)?`)

var nonHostFileExts = map[string]bool{
	"json": true, "jsonl": true, "ndjson": true, "csv": true, "tsv": true,
	"xml": true, "txt": true, "log": true, "pcap": true, "pcapng": true,
	"zip": true, "gz": true, "apk": true, "png": true, "jpg": true,
	"jpeg": true, "gif": true, "webp": true, "pdf": true, "doc": true,
	"docx": true, "xls": true, "xlsx": true, "ppt": true, "pptx": true,
	"html": true, "htm": true, "yaml": true, "yml": true, "sql": true,
	"out": true, "diff": true, "md": true, "js": true, "ts": true,
}

func stripNonHostExt(s string) string {
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(strings.TrimSpace(s))), ".")
	if nonHostFileExts[ext] {
		return strings.TrimSuffix(s, filepath.Ext(s))
	}
	return s
}

func extractHosts(text string) map[string]bool {
	out := map[string]bool{}
	for _, m := range hostInTextRe.FindAllStringSubmatch(text, 24) {
		h := strings.ToLower(m[1])
		for {
			trimmed := stripNonHostExt(h)
			if trimmed == h {
				break
			}
			h = trimmed
		}
		if h != "" && strings.Contains(h, ".") {
			out[h] = true
		}
	}
	return out
}

func (s *Server) autoBindArtifacts(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 500, "PG 不可用")
		return
	}
	arts, err := pg.ListTaskArtifacts(t.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	findings, err := pg.ListFindingsForExport(db.FindingFilter{TaskID: t.ID}, nil)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(findings) == 0 {
		writeJSON(w, 200, map[string]any{"bound": 0, "skipped": 0, "details": []string{}})
		return
	}

	assetNames := s.reportAssetNames(findings)
	// 漏洞 → 主机集合（锚定资产 + 目标端点 + 报告/证据文本里的主机）
	findingHosts := map[int64]map[string]bool{}
	findingInfo := map[int64]string{}
	for _, f := range findings {
		if f.ID == 0 {
			continue
		}
		var sb strings.Builder
		sb.WriteString(f.Name)
		sb.WriteByte('\n')
		sb.WriteString(f.TargetEndpoint)
		sb.WriteByte('\n')
		sb.WriteString(f.Summary)
		sb.WriteByte('\n')
		sb.WriteString(f.Evidence)
		for _, aid := range f.AssetIDs {
			if n := assetNames[aid]; n != "" {
				sb.WriteByte('\n')
				sb.WriteString(n)
			}
		}
		findingHosts[f.ID] = extractHosts(sb.String())
		findingInfo[f.ID] = f.Name
	}

	bound := 0
	skipped := 0
	details := []string{}
	for _, a := range arts {
		if a.FindingID != 0 || (a.Kind != "data" && a.Kind != "log" && a.Kind != "spreadsheet") {
			continue
		}
		text := stripNonHostExt(a.Name) + "\n" + a.Note + "\n" + a.SourceURL + "\n" + stripNonHostExt(a.Storage)
		hosts := extractHosts(text)
		if len(hosts) == 0 {
			skipped++
			continue
		}
		matches := []int64{}
		for fid, fhosts := range findingHosts {
			for h := range hosts {
				if fhosts[h] {
					matches = append(matches, fid)
					break
				}
			}
		}
		if len(matches) != 1 {
			skipped++
			continue
		}
		fid := matches[0]
		if _, err := pg.UpdateTaskArtifactFinding(a.ID, fid); err != nil {
			skipped++
			continue
		}
		bound++
		details = append(details, fmt.Sprintf("%s → #%d %s", a.Name, fid, truncateRunes(findingInfo[fid], 40)))
	}
	sort.Strings(details)
	writeJSON(w, 200, map[string]any{"bound": bound, "skipped": skipped, "details": details})
}

func truncateRunes(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}
