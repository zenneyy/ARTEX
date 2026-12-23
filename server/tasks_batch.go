package server

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 批量建任务（S2 下放自内部版 908b1eee）：一次提交多个目标描述，逐个创建并走与
// 单任务相同的 launchTask（seed/目标分解/并发排队）。单条失败不影响其他条目，
// 单次上限 50。响应永远 200，逐条带 id 或 error，由调用方汇总提示。
func (s *Server) createTasksBatch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Items []struct {
			Description string `json:"description"`
			Goal        string `json:"goal"`
			Name        string `json:"name"`
		} `json:"items"`
		SharedGoal     string `json:"shared_goal"`
		LLMProfileID   *int64 `json:"llm_profile_id"`
		Autopilot       *bool              `json:"autopilot"`
		TimeoutSeconds  int                `json:"timeout_seconds"`
		ProgramProfile      *db.ProgramProfile        `json:"program_profile,omitempty"`
		CapabilityLevel     *int                      `json:"capability_level,omitempty"`
		CapabilityOverrides *db.CapabilityOverrides   `json:"capability_overrides,omitempty"`
		StealthMode         *string                   `json:"stealth_mode,omitempty"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.ProgramProfile != nil {
		if err := req.ProgramProfile.Normalize(); err != nil {
			writeErr(w, 400, "program_profile 非法: "+err.Error())
			return
		}
	}
	capLevel := 0
	if req.CapabilityLevel != nil {
		if *req.CapabilityLevel < 0 || *req.CapabilityLevel > db.MaxCapabilityLevel {
			writeErr(w, 400, "capability_level 必须在 0–22 之间（0=继承全局，21=Finite Max，22=Unlimited）")
			return
		}
		capLevel = *req.CapabilityLevel
	}
	normOv, ovErr := db.NormalizeCapabilityOverrides(req.CapabilityOverrides)
	if ovErr != nil {
		writeErr(w, 400, "capability_overrides 非法: "+ovErr.Error())
		return
	}
	stealthMode := ""
	if req.StealthMode != nil {
		normSt, stErr := db.ValidateStealthModeInput(*req.StealthMode, true)
		if stErr != nil {
			writeErr(w, 400, stErr.Error())
			return
		}
		stealthMode = normSt
	}
	if len(req.Items) == 0 {
		writeErr(w, 400, "items 不能为空")
		return
	}
	if len(req.Items) > 50 {
		writeErr(w, 400, "单次最多 50 个任务")
		return
	}
	var profiles []int64
	if req.LLMProfileID != nil {
		profiles = []int64{*req.LLMProfileID}
	}
	if err := s.validateTaskProfileIDs(profiles); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	timeout := req.TimeoutSeconds
	if timeout < 0 {
		timeout = 0
	}
	type itemResult struct {
		Index int    `json:"index"`
		ID    string `json:"id,omitempty"`
		Error string `json:"error,omitempty"`
	}
	results := make([]itemResult, 0, len(req.Items))
	for i, it := range req.Items {
		desc := strings.TrimSpace(it.Description)
		if desc == "" {
			results = append(results, itemResult{Index: i, Error: "description 不能为空"})
			continue
		}
		goal := strings.TrimSpace(it.Goal)
		if goal == "" {
			goal = strings.TrimSpace(req.SharedGoal)
		}
		if goal == "" {
			results = append(results, itemResult{Index: i, Error: "goal / shared_goal 至少给一个"})
			continue
		}
		t, err := s.m.CreateTaskWithOptions(desc, goal, db.TaskCreateOptions{
			Name: strings.TrimSpace(it.Name), LLMProfileIDs: profiles,
			TimeoutSeconds:      timeout,
			ProgramProfile:      req.ProgramProfile,
			CapabilityLevel:     capLevel,
			CapabilityOverrides: normOv,
			StealthMode:         stealthMode,
		})
		if err != nil {
			msg := err.Error()
			if errors.Is(err, db.ErrTaskCategoryInvalid) || errors.Is(err, db.ErrTaskCategoryNotFound) {
				msg = "任务分类不存在或无效"
			}
			results = append(results, itemResult{Index: i, Error: msg})
			continue
		}
		if req.ProgramProfile != nil && !req.ProgramProfile.IsZero() {
			if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil && tid > 0 {
				agent.RegisterTaskProgramProfile(tid, req.ProgramProfile)
				agent.ConfigureProgramRPS(tid, req.ProgramProfile.RPS)
			}
		}
		// 与单任务创建同一条建后链：launchTask（seed + 峰谷检查 + 后台目标分解 + 引擎排队）→ 可选立即开启自主推进。
		s.launchTask(t, desc+" "+goal, false)
		if req.Autopilot != nil && *req.Autopilot {
			if _, err := s.m.SetTaskAutopilot(t.ID, true); err != nil {
				log.Printf("[tasks-batch] #%s 开启自主推进失败: %v", t.ID, err)
			}
		}
		log.Printf("[task] 批量新建任务 #%s «%s» 目标: %s", t.ID, desc, goal)
		results = append(results, itemResult{Index: i, ID: t.ID})
	}
	ok := 0
	for _, r := range results {
		if r.ID != "" {
			ok++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": results, "created": ok, "total": len(results)})
}
