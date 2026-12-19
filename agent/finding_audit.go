package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	actool "github.com/Autumn-27/norma/tool"
)

// FindingAuditor backs programmatic false-positive auditing and status triage on
// persisted findings without coupling agent tools directly to *db.DB.
type FindingAuditor interface {
	GetFindingByIDOrNodeID(ctx context.Context, idOrNodeID int64) (*db.DBFinding, error)
	ListFindingsByTask(ctx context.Context, taskID int64, limit int) ([]*db.DBFinding, error)
	SetFindingStatusWithNotify(ctx context.Context, id int64, status string) (from string, found bool, notified bool, err error)
}

func (t *ToolSet) SetFindingAuditor(a FindingAuditor)  { t.findingAuditor = a }
func (w *Worker) SetFindingAuditor(a FindingAuditor)   { w.findingAuditor = a }
func (p *Planner) SetFindingAuditor(a FindingAuditor)  { p.findingAuditor = a }
func (m *MainAgent) SetFindingAuditor(a FindingAuditor) { m.findingAuditor = a }

type findingAuditCandidate struct {
	TaskID         int64
	VulnClass      string
	Name           string
	Severity       string
	CVSSVector     string
	Summary        string
	Evidence       string
	RootCauseKey   string
	AssetIDs       []int64
	TrafficRefs    []db.TrafficRef
	ProgramProfile *db.ProgramProfile
}

type findingAuditReport struct {
	Verdict           string           `json:"verdict"` // pass | quarantine | needs_verification | duplicate | reject_false_positive
	Score             int              `json:"score"`   // 0..100
	Reasons           []string         `json:"reasons,omitempty"`
	SimilarFindingIDs []int64          `json:"similar_finding_ids,omitempty"`
	RecommendedAction string           `json:"recommended_next_step,omitempty"`
	CVSS              *db.CVSS31Result `json:"cvss,omitempty"`
	Quarantined       bool             `json:"quarantined,omitempty"`
	QuarantineReason  string           `json:"quarantine_reason,omitempty"`
}

var placeholderEvidenceValues = map[string]bool{
	"":            true,
	"tbd":         true,
	"todo":        true,
	"n/a":         true,
	"na":          true,
	"none":        true,
	"null":        true,
	"placeholder": true,
	"pending":     true,
	"<no output>": true,
	"no output":   true,
	"example":     true,
	"-":           true,
}

func hasConcreteProofSignal(evidence, summary string, refs []db.TrafficRef) bool {
	if len(refs) > 0 {
		return true
	}
	if hasMechanicalVerification(evidence) {
		return true
	}
	comb := strings.ToLower(evidence + "\n" + summary)
	proofSignals := []string{
		"curl -", "sqlmap", "nuclei",
		"alg\":\"none", "alg': 'none", "alg:none", "access-control-allow-credentials",
		"collaborator", "interactsh", "dnslog", "169.254.169.254",
		"<script", "alert(", "onerror=", "onload=", "union select", "root:x:0:0", "uid=0",
		"addresssanitizer", "sigsegv", "sigabrt", "sigill", "sigbus", "segmentation fault",
		"use-after-free", "buffer-overflow", "heap-buffer-overflow", "stack-buffer-overflow",
		"double-free", "null-dereference", "out-of-bounds", "backtrace",
		"diff:", "baseline",
	}
	for _, sig := range proofSignals {
		if strings.Contains(comb, sig) {
			return true
		}
	}
	// Allow concise HTTP JSON/sensitive-data PoCs (e.g. HTTP/1.1 200 OK {"email":...}) without allowing bare 200/403/{
	hasHTTP := strings.Contains(comb, "http/1.") || strings.Contains(comb, "http/2") || strings.Contains(comb, "status=") || strings.Contains(comb, "200 ok")
	if hasHTTP && (strings.Contains(comb, "\"email\"") || strings.Contains(comb, "\"token\"") || strings.Contains(comb, "\"secret\"") ||
		strings.Contains(comb, "\"password\"") || strings.Contains(comb, "admin") || strings.Contains(comb, "victim")) {
		return true
	}
	return false
}

func isBannerOnlyHeuristic(evidence, summary string, refs []db.TrafficRef) bool {
	if len(refs) > 0 {
		return false
	}
	comb := strings.ToLower(evidence + "\n" + summary)
	speculativePhrases := []string{
		"based on version", "version match", "banner match", "detected version",
		"theoretical", "not exploited", "could not verify", "unable to verify",
		"unverified", "might be vulnerable", "may be vulnerable", "potentially vulnerable",
		"appears to be vulnerable", "仅凭版本", "疑似漏洞", "未能触发", "未实际验证", "理论存在",
	}
	flagged := false
	for _, ph := range speculativePhrases {
		if strings.Contains(comb, ph) {
			flagged = true
			break
		}
	}
	if !flagged {
		return false
	}
	// Only clear speculative flag on unambiguous execution proof (never bare http/1.).
	return !hasMechanicalVerification(evidence) &&
		!strings.Contains(comb, "reproduced") &&
		!strings.Contains(comb, "addresssanitizer") &&
		!strings.Contains(comb, "collaborator interaction") &&
		!strings.Contains(comb, "uid=0")
}

func normalizeAuditKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.Join(strings.Fields(s), " ")
}

func assetsOverlap(a, b []int64) bool {
	if len(a) == 0 || len(b) == 0 {
		return len(a) == 0 && len(b) == 0
	}
	set := make(map[int64]bool, len(a))
	for _, id := range a {
		set[id] = true
	}
	for _, id := range b {
		if set[id] {
			return true
		}
	}
	return false
}

func normalizeAuditRootKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) < 4 {
		return ""
	}
	return strings.Join(strings.Fields(s), "-")
}

func evaluateFindingCandidate(c findingAuditCandidate, existing []*db.DBFinding) findingAuditReport {
	rep := findingAuditReport{Verdict: "pass", Score: 85}

	platform := ""
	if c.ProgramProfile != nil {
		platform = c.ProgramProfile.Platform
	}
	effectiveSev := strings.ToLower(strings.TrimSpace(c.Severity))
	if normSev, ok := db.NormalizeProgramSeverity(effectiveSev); ok {
		effectiveSev = normSev
	}

	// 1. Mathematical FIRST.org CVSS 3.1 evaluation (target-agnostic, zero domain hardcoding).
	// Whenever a CVSS 3.1 vector is provided (explicitly or embedded in evidence/summary),
	// its computed Base Score is authoritative over any subjective severity guess.
	rawVec := strings.TrimSpace(c.CVSSVector)
	if rawVec == "" {
		rawVec = db.ExtractCVSS31Vector(c.Evidence + "\n" + c.Summary)
	}
	if rawVec != "" {
		if res, err := db.ParseAndScoreCVSS31(rawVec, platform); err == nil {
			rep.CVSS = res
			effectiveSev = res.InternalSeverity
		}
	}

	// 2. Program Profile exclusions (hard reject) and severity-band quarantine (non-destructive).
	if c.ProgramProfile != nil && !c.ProgramProfile.IsZero() {
		if excluded, reason := c.ProgramProfile.IsVulnClassExcluded(c.VulnClass, c.Name, c.Summary); excluded {
			rep.Verdict = "reject_false_positive"
			rep.Score = 15
			rep.Reasons = append(rep.Reasons, reason)
			rep.RecommendedAction = "该漏洞类型已被任务 Program Profile 排除，禁止调用 report_finding"
			return rep
		}
		var sevAllowed bool
		var sevReason string
		if rep.CVSS != nil {
			sevAllowed, sevReason = c.ProgramProfile.IsCVSSAllowed(rep.CVSS)
		} else {
			sevAllowed, sevReason = c.ProgramProfile.IsSeverityAllowed(effectiveSev)
		}
		if !sevAllowed {
			rep.Verdict = "quarantine"
			rep.Score = 25
			rep.Quarantined = true
			if rep.CVSS != nil {
				rep.QuarantineReason = fmt.Sprintf("CVSS 3.1 %s 计算得分 %.1f（%s），%s", rep.CVSS.Vector, rep.CVSS.Score, rep.CVSS.PlatformRating, sevReason)
			} else {
				rep.QuarantineReason = sevReason
			}
			rep.Reasons = append(rep.Reasons, rep.QuarantineReason)
			rep.RecommendedAction = "已自动隔离留档并跳过自动报告，避免消耗报告额度；如需升级可在 Findings 页面人工确认"
			return rep
		}
	}

	// Even without a Program Profile, a mathematically 0.0 CVSS score (C:N/I:N/A:N) has zero
	// CIA security impact and must be quarantined instead of consuming Reporter credits.
	if rep.CVSS != nil && rep.CVSS.Score <= 0.0 {
		allowsInfo := c.ProgramProfile != nil && c.ProgramProfile.AllowsInformative()
		if !allowsInfo {
			rep.Verdict = "quarantine"
			rep.Score = 20
			rep.Quarantined = true
			rep.QuarantineReason = fmt.Sprintf("CVSS 3.1 %s 数学得分为 0.0（%s，C:N/I:N/A:N 无实质安全影响），已自动隔离并跳过自动撰写报告", rep.CVSS.Vector, rep.CVSS.PlatformRating)
			rep.Reasons = append(rep.Reasons, rep.QuarantineReason)
			rep.RecommendedAction = "已隔离留档；仅当实际证明非公开机密性/完整性/可用性影响时才应重新评估"
			return rep
		}
	}

	normEv := strings.ToLower(strings.TrimSpace(c.Evidence))
	if placeholderEvidenceValues[normEv] && len(c.TrafficRefs) == 0 {
		rep.Verdict = "reject_false_positive"
		rep.Score = 10
		rep.Reasons = append(rep.Reasons, "evidence 为空或占位符且未绑定任何 traffic_refs，缺少可复现证明")
		rep.RecommendedAction = "补充真实命令输出/HTTP 响应对比或 poc_scaffold 结果，再重新审核提交；如仅属猜测请改用 record_fact(inferred)"
		return rep
	}

	if isBannerOnlyHeuristic(c.Evidence, c.Summary, c.TrafficRefs) {
		rep.Verdict = "needs_verification"
		rep.Score = 45
		rep.Reasons = append(rep.Reasons, "证据疑似仅基于版本/指纹推测或未实际复现验证")
		rep.RecommendedAction = "请调用 web_burp_verify_issue（对照 baseline vs proof）或 sandbox/poc_scaffold 取得真实复现证据；无法复现请通过 triage_finding 标为 false_positive"
		return rep
	}

	if !hasConcreteProofSignal(c.Evidence, c.Summary, c.TrafficRefs) {
		rep.Verdict = "reject_false_positive"
		rep.Score = 25
		rep.Reasons = append(rep.Reasons, "evidence 缺少具体触发输出、状态差异、PoC 脚本结果或 traffic_refs 证据")
		rep.RecommendedAction = "运行 web_burp_verify_issue / poc_scaffold / 复现请求并把实际请求响应或输出写入 evidence"
		return rep
	}

	vcNorm := normalizeAuditKey(c.VulnClass)
	nameNorm := normalizeAuditKey(c.Name)
	sumNorm := normalizeAuditKey(c.Summary)
	rootNorm := normalizeAuditRootKey(c.RootCauseKey)
	for _, ex := range existing {
		if ex == nil || ex.Status == db.FindingFalsePositive || ex.Status == db.FindingDuplicate {
			continue
		}
		// Same explicit root_cause_key on the same task (or overlapping assets) is a same-root-cause duplicate.
		if rootNorm != "" && normalizeAuditRootKey(ex.RootCauseKey) == rootNorm &&
			(len(c.AssetIDs) == 0 || len(ex.AssetIDs) == 0 || assetsOverlap(c.AssetIDs, ex.AssetIDs)) {
			rep.SimilarFindingIDs = append(rep.SimilarFindingIDs, ex.ID)
			continue
		}
		if normalizeAuditKey(ex.VulnClass) != vcNorm || !assetsOverlap(c.AssetIDs, ex.AssetIDs) {
			continue
		}
		exName := normalizeAuditKey(ex.Name)
		exSum := normalizeAuditKey(ex.Summary)
		if (nameNorm != "" && nameNorm == exName) || (sumNorm != "" && sumNorm == exSum) {
			rep.SimilarFindingIDs = append(rep.SimilarFindingIDs, ex.ID)
		}
	}
	if len(rep.SimilarFindingIDs) > 0 {
		rep.Verdict = "duplicate"
		rep.Score = 30
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("检测到同任务高度重复漏洞记录: finding_id=%v", rep.SimilarFindingIDs))
		rep.RecommendedAction = "不要重复调用 report_finding；如需补充证据或更新状态，请调用 bind_finding_traffic 或 triage_finding"
		return rep
	}

	sev := strings.ToLower(strings.TrimSpace(c.Severity))
	if (sev == db.SeverityCritical || sev == db.SeverityHigh) && len(c.TrafficRefs) > 0 {
		hasProof := false
		for _, r := range c.TrafficRefs {
			if r.Role == "proof" || r.Role == "verification" {
				hasProof = true
				break
			}
		}
		if !hasProof {
			rep.Score = 70
			rep.Reasons = append(rep.Reasons, "traffic_refs 均为 baseline/supporting，建议同时附上 proof/verification 角色请求")
		} else {
			rep.Score = 95
		}
	}
	if sev == db.SeverityCritical && strings.Contains(strings.ToLower(c.Summary+" "+c.VulnClass), "missing header") {
		rep.Verdict = "needs_verification"
		rep.Score = 40
		rep.Reasons = append(rep.Reasons, "缺失安全响应头不应直接定级为 critical")
		rep.RecommendedAction = "核对实际安全影响或通过 triage_finding / 调整 severity"
	}
	return rep
}

func (t *ToolSet) existingFindingsForAudit(ctx context.Context, taskID int64) []*db.DBFinding {
	if t.findingAuditor != nil && taskID > 0 {
		if rows, err := t.findingAuditor.ListFindingsByTask(ctx, taskID, 200); err == nil {
			return rows
		}
	}
	return nil
}

// auditFinding evaluates a persisted finding (by finding_id / finding_node_id) or a
// candidate report payload against anti-false-positive, duplicate, and proof rules.
func (t *ToolSet) auditFinding() actool.CoreTool {
	return readTool("audit_finding", "审核候选漏洞或已登记漏洞（支持 finding_id 或 finding_node_id）的证据充分性、去重与误报风险，返回 pass / needs_verification / duplicate / reject_false_positive 及修复建议。", obj(map[string]any{
		"finding_id":   idp("可选：要复核的已有 finding_id 或 finding_node_id；传入时自动读取库内详情审核"),
		"vulnclass":    str("候选漏洞类别"),
		"name":         str("候选漏洞名称"),
		"severity":       str("critical|high|medium|low"),
		"cvss_vector":    str("可选：官方 FIRST.org CVSS 3.1 基础向量"),
		"summary":        str("候选漏洞摘要"),
		"evidence":       str("候选证据/PoC/命令输出"),
		"root_cause_key": str("可选：同根因去重短标识"),
		"asset_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "受影响资产 ID 列表"},
		"traffic_refs":   map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "可选流量引用列表"},
	}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			FindingID    json.RawMessage   `json:"finding_id"`
			VulnClass    string            `json:"vulnclass"`
			Name         string            `json:"name"`
			Severity     string            `json:"severity"`
			CVSSVector   string            `json:"cvss_vector"`
			Summary      string            `json:"summary"`
			Evidence     string            `json:"evidence"`
			RootCauseKey string            `json:"root_cause_key"`
			AssetIDs     []json.RawMessage `json:"asset_ids"`
			TrafficRefs  []db.TrafficRef   `json:"traffic_refs"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}

		fid := pid(a.FindingID)
		taskID := t.currentTaskID()
		var existing []*db.DBFinding
		var resolved *db.DBFinding

		if fid > 0 {
			if t.findingAuditor == nil {
				return actool.Errorf("finding auditor 不可用，无法按 finding_id 读取记录；可传 vulnclass/severity/summary/evidence 执行离线候选审核"), nil
			}
			f, err := t.findingAuditor.GetFindingByIDOrNodeID(ctx, fid)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("查询漏洞 #%d 失败: %v", fid, err)), nil
			}
			if f == nil {
				return actool.Errorf(fmt.Sprintf("未找到 finding_id / node_id = %d 的漏洞记录", fid)), nil
			}
			resolved = f
			if f.TaskID != nil && *f.TaskID > 0 {
				taskID = *f.TaskID
			}
			allRows := t.existingFindingsForAudit(ctx, taskID)
			for _, row := range allRows {
				if row.ID != f.ID {
					existing = append(existing, row)
				}
			}
			refs := a.TrafficRefs
			if len(refs) == 0 && f.TrafficCount > 0 {
				for i := 0; i < f.TrafficCount; i++ {
					refs = append(refs, db.TrafficRef{Role: "proof"})
				}
			}
			effProf := t.programProfile
			if effProf == nil && taskID > 0 {
				effProf = GetTaskProgramProfile(taskID)
			}
			rep := evaluateFindingCandidate(findingAuditCandidate{
				TaskID:         taskID,
				VulnClass:      f.VulnClass,
				Name:           f.Name,
				Severity:       f.Severity,
				Summary:        f.Summary,
				Evidence:       f.Evidence,
				RootCauseKey:   f.RootCauseKey,
				AssetIDs:       f.AssetIDs,
				TrafficRefs:    refs,
				ProgramProfile: effProf,
			}, existing)
			var payload map[string]any
			if resolved.NodeID != nil && t.ts != nil {
				if n, nErr := t.ts.GetNode(*resolved.NodeID); nErr == nil && n != nil {
					_ = json.Unmarshal(n.Payload, &payload)
				}
			}
			verAudit := auditFindingPayload(resolved, payload, resolved.TrafficCount)
			return jsonResult(map[string]any{
				"finding_id":         resolved.ID,
				"node_id":            resolved.NodeID,
				"status":             resolved.Status,
				"audit":              rep,
				"verification_audit": verAudit,
			})
		}

		existing = t.existingFindingsForAudit(ctx, taskID)
		effProf := t.programProfile
		if effProf == nil && taskID > 0 {
			effProf = GetTaskProgramProfile(taskID)
		}
		rep := evaluateFindingCandidate(findingAuditCandidate{
			TaskID:         taskID,
			VulnClass:      a.VulnClass,
			Name:           a.Name,
			Severity:       a.Severity,
			CVSSVector:     a.CVSSVector,
			Summary:        a.Summary,
			Evidence:       a.Evidence,
			RootCauseKey:   a.RootCauseKey,
			AssetIDs:       pidList(a.AssetIDs),
			TrafficRefs:    a.TrafficRefs,
			ProgramProfile: effProf,
		}, existing)
		return jsonResult(map[string]any{"audit": rep})
	})
}

// triageFinding updates an existing finding's verification/triage state using
// SetFindingStatusWithNotify (accepting either findings.id or exploration node_id).
func (t *ToolSet) triageFinding() actool.CoreTool {
	return writeTool("triage_finding", "对已登记漏洞执行人工/专家分诊流转（支持 finding_id 或 finding_node_id），通过带通知事务更新 findings.status（confirmed / false_positive / duplicate / in_progress / pending / ignored / risk_accepted）并记录原因。", obj(map[string]any{
		"finding_id": idp("要分诊的 finding_id 或 finding_node_id"),
		"status":     map[string]any{"type": "string", "enum": []string{"confirmed", "false_positive", "duplicate", "in_progress", "pending", "ignored", "risk_accepted"}, "description": "目标分诊状态"},
		"reason":     str("分诊与核实依据说明"),
	}, "finding_id", "status", "reason"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			FindingID json.RawMessage `json:"finding_id"`
			Status    string          `json:"status"`
			Reason    string          `json:"reason"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		idOrNode := pid(a.FindingID)
		if idOrNode <= 0 {
			return actool.Errorf("finding_id 必须为正整数（finding_id 或 finding_node_id）"), nil
		}
		status := strings.TrimSpace(strings.ToLower(a.Status))
		if !db.ValidFindingStatus(status) {
			return actool.Errorf(fmt.Sprintf("无效漏洞状态 %q", a.Status)), nil
		}
		reason := strings.TrimSpace(a.Reason)
		if reason == "" {
			return actool.Errorf("reason 必填，请说明分诊与核实依据"), nil
		}
		if t.findingAuditor == nil {
			return actool.Errorf("finding auditor 不可用（无持久化数据库连接）"), nil
		}
		f, err := t.findingAuditor.GetFindingByIDOrNodeID(ctx, idOrNode)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("查询漏洞 #%d 失败: %v", idOrNode, err)), nil
		}
		if f == nil {
			return actool.Errorf(fmt.Sprintf("未找到 finding_id / node_id = %d 的漏洞记录", idOrNode)), nil
		}
		from, found, notified, err := t.findingAuditor.SetFindingStatusWithNotify(ctx, f.ID, status)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("更新漏洞状态失败: %v", err)), nil
		}
		if !found {
			return actool.Errorf(fmt.Sprintf("未找到 finding #%d", f.ID)), nil
		}
		guard.RecordSecurityEvent("finding_triage", "info", fmt.Sprintf("finding_id=%d from=%s to=%s by=%s reason=%q", f.ID, from, status, t.worker, reason))
		if t.ts != nil {
			summary := fmt.Sprintf("漏洞分诊 #%d（node #%v）: %s -> %s", f.ID, f.NodeID, from, status)
			if _, aErr := t.ts.AppendActivity(db.Activity{
				NodeID:  f.NodeID,
				Worker:  t.worker,
				Kind:    "text",
				Tool:    "triage_finding",
				Summary: summary,
				Detail:  reason,
			}); aErr != nil {
				_ = aErr // best-effort audit note; finding status already committed atomically
			}
		}
		return jsonResult(map[string]any{
			"finding_id":      f.ID,
			"node_id":         f.NodeID,
			"from_status":     from,
			"status":          status,
			"notified":        notified,
			"reason":          reason,
			"triage_advisory": t.buildTriageAdvisory(ctx, f),
		})
	})
}

func (t *ToolSet) buildTriageAdvisory(ctx context.Context, f *db.DBFinding) TriageResult {
	var payload map[string]any
	if f.NodeID != nil && t.ts != nil {
		if n, err := t.ts.GetNode(*f.NodeID); err == nil && n != nil {
			_ = json.Unmarshal(n.Payload, &payload)
		}
	}
	trafficCount := f.TrafficCount
	var mergeIDs []int64
	if pg := t.toolPG(); pg != nil {
		if ft, err := pg.GetFindingTraffic(ctx, f.ID); err == nil && ft != nil && len(ft.Bindings) > trafficCount {
			trafficCount = len(ft.Bindings)
		}
		if cands, err := pg.FindingMergeCandidates(ctx, f.ID); err == nil {
			for _, c := range cands {
				mergeIDs = append(mergeIDs, c.ID)
			}
		}
	}
	return triageCore(f, payload, trafficCount, mergeIDs)
}

func (t *ToolSet) toolPG() *db.DB {
	if t.as != nil {
		return t.as.DB()
	}
	if t.ts != nil {
		return t.ts.DB()
	}
	return nil
}

// VerificationAudit is the deterministic strategy-level verification check result.
type VerificationAudit struct {
	FindingID int64              `json:"finding_id"`
	Strategy  string             `json:"strategy"`
	Status    string             `json:"status"` // pass|fail|needs_human
	Checks    []VerificationStep `json:"checks,omitempty"`
	Missing   []string           `json:"missing,omitempty"`
	Note      string             `json:"note,omitempty"`
}

type VerificationStep struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass|fail|skip
	Detail string `json:"detail,omitempty"`
}

var verificationStrategies = map[string]bool{
	"http_diff": true, "dual_identity": true, "effect_proof": true,
	"poc_replay": true, "oracle": true, "manual": true,
}

func deriveVerificationStrategy(evidence string, trafficCount int) string {
	if trafficCount >= 2 {
		return "http_diff"
	}
	low := strings.ToLower(evidence)
	switch {
	case containsAny(low, "oracle", "validator", "阴性", "对照组", "control group"):
		return "oracle"
	case containsAny(low, "账号a", "账号b", "用户a", "用户b", "双账号", "different user", "another account", "a/b"):
		return "dual_identity"
	case containsAny(low, "curl ", "sqlmap", "nuclei", "python ", "http_request", "payload") &&
		containsAny(low, "200", "响应", "回显", "output", "response"):
		return "poc_replay"
	case containsAny(low, "读取", "数据", "订单", "余额", "文件", "命令", "权限", "影响"):
		return "effect_proof"
	}
	return "manual"
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func auditFindingPayload(f *db.DBFinding, payload map[string]any, trafficCount int) VerificationAudit {
	strategy := strings.ToLower(strings.TrimSpace(fmt.Sprint(payload["verification_strategy"])))
	if strategy == "<nil>" {
		strategy = ""
	}
	if strategy == "" {
		strategy = deriveVerificationStrategy(f.Evidence, trafficCount)
	}
	out := VerificationAudit{FindingID: f.ID, Strategy: strategy}
	add := func(name string, ok bool, detail string) {
		st := "pass"
		if !ok {
			st = "fail"
			out.Missing = append(out.Missing, name)
		}
		out.Checks = append(out.Checks, VerificationStep{Name: name, Status: st, Detail: detail})
	}
	add("evidence_present", strings.TrimSpace(f.Evidence) != "", "必须包含可核验的请求/响应或命令输出")
	switch strategy {
	case "http_diff":
		add("traffic_pair", trafficCount >= 2, fmt.Sprintf("需要至少 2 条流量（baseline+proof），当前 %d 条", trafficCount))
	case "dual_identity":
		add("dual_identity", containsAny(strings.ToLower(f.Evidence), "账号a", "账号b", "用户a", "用户b", "双账号", "different user", "another account", "a/b"),
			"需要 A/B 双身份对照（两个账号的请求/响应）")
	case "effect_proof":
		runes := len([]rune(strings.TrimSpace(f.Evidence)))
		add("impact_evidence", runes >= 120 && containsAny(strings.ToLower(f.Evidence), "读取", "数据", "订单", "余额", "文件", "命令", "权限", "影响"),
			fmt.Sprintf("需要可证明危害的影响证据（≥120 字且含影响字段），当前 %d 字", runes))
	case "poc_replay":
		low := strings.ToLower(f.Evidence)
		add("replayable_command", containsAny(low, "curl ", "sqlmap", "nuclei", "python ", "http_request", "payload") &&
			containsAny(low, "200", "响应", "回显", "output", "response"),
			"需要可重放的命令/请求与对应输出")
	case "oracle":
		add("oracle_evidence", containsAny(strings.ToLower(f.Evidence), "oracle", "validator", "阴性", "对照组", "control"),
			"需要 oracle/阴性对照结果")
	case "manual":
		out.Status = "needs_human"
		out.Note = "验证策略为 manual：需要人工复核证据"
		return out
	default:
		add("known_strategy", false, "未知策略；可选："+strings.Join([]string{"http_diff", "dual_identity", "effect_proof", "poc_replay", "oracle", "manual"}, "/"))
	}
	for _, c := range out.Checks {
		if c.Status == "fail" {
			out.Status = "fail"
			out.Note = "独立复核未通过：按 missing 补齐证据后再上报/出报告"
			return out
		}
	}
	out.Status = "pass"
	out.Note = "独立复核通过（确定性检查，不代表人工终审）"
	return out
}

// TriageCheck and TriageResult provide deterministic pre-delivery triage advisories.
type TriageCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type TriageResult struct {
	FindingID  int64         `json:"finding_id"`
	Verdict    string        `json:"verdict"` // pass|review|needs_evidence|duplicate
	Checks     []TriageCheck `json:"checks"`
	Missing    []string      `json:"missing,omitempty"`
	Duplicates []int64       `json:"duplicate_candidates,omitempty"`
	Note       string        `json:"note,omitempty"`
}

const (
	TriagePass          = "pass"
	TriageReview        = "review"
	TriageNeedsEvidence = "needs_evidence"
	TriageDuplicate     = "duplicate"
)

func triageCore(f *db.DBFinding, payload map[string]any, trafficCount int, mergeCandidates []int64) TriageResult {
	out := TriageResult{FindingID: f.ID, Duplicates: mergeCandidates}
	add := func(name, status, detail string) {
		out.Checks = append(out.Checks, TriageCheck{Name: name, Status: status, Detail: detail})
		if status == "fail" {
			out.Missing = append(out.Missing, name)
		}
	}
	ev := strings.TrimSpace(f.Evidence)
	switch {
	case ev == "":
		add("evidence_present", "fail", "证据为空：没有任何请求/响应或命令输出，不能交付")
	default:
		runes := len([]rune(ev))
		if runes < 120 {
			add("evidence_depth", "warn", fmt.Sprintf("证据只有 %d 字，复核者无法独立重放；建议补原始请求/响应（≥120 字）", runes))
		} else {
			add("evidence_depth", "pass", fmt.Sprintf("%d 字", runes))
		}
	}
	audit := auditFindingPayload(f, payload, trafficCount)
	switch audit.Status {
	case "pass":
		add("verification", "pass", "策略="+audit.Strategy)
	case "needs_human":
		add("verification", "warn", "策略=manual："+audit.Note)
	default:
		add("verification", "fail", "策略="+audit.Strategy+" 未通过："+strings.Join(audit.Missing, "、"))
	}
	if trafficCount > 0 {
		add("traffic_bound", "pass", fmt.Sprintf("%d 条", trafficCount))
	} else {
		add("traffic_bound", "warn", "未绑定流量；HTTP 漏洞请在漏洞页补绑原始交换，TCP/无包可忽略")
	}
	if len(mergeCandidates) > 0 {
		ids := make([]string, 0, len(mergeCandidates))
		for _, id := range mergeCandidates {
			ids = append(ids, fmt.Sprintf("#%d", id))
		}
		add("duplicate", "warn", "同任务存在疑似同根因记录："+strings.Join(ids, "、")+"；交付前核对，确认同源就合并")
	} else {
		add("duplicate", "pass", "无同根因候选")
	}
	switch {
	case f.Status == db.FindingDuplicate:
		out.Verdict = TriageDuplicate
		out.Note = "该记录已是重复/已合并状态：不要重复上报，交付时以目标记录为准。"
	case len(out.Missing) > 0:
		out.Verdict = TriageNeedsEvidence
		out.Note = "证据硬缺口：" + strings.Join(out.Missing, "、") + "。补齐后再交付；报告里不要写成已确认。"
	default:
		out.Verdict = TriagePass
		for _, c := range out.Checks {
			if c.Status == "warn" {
				out.Verdict = TriageReview
				break
			}
		}
		if out.Verdict == TriageReview {
			out.Note = "可以记录，但交付前建议按 warn 项补齐；报告里区分「已确认」与「待补证」。"
		} else {
			out.Note = "确定性检查通过（不代表人工终审）。"
		}
	}
	return out
}
