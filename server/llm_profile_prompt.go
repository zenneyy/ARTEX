package server

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const maxProfilePromptRunes = 65535

func validProfilePromptMode(m string) bool {
	switch m {
	case "prepend", "append", "replace":
		return true
	}
	return false
}

func trimPromptText(v string) string {
	v = strings.ReplaceAll(v, "\r\n", "\n")
	v = strings.ReplaceAll(v, "\r", "\n")
	return strings.TrimRightFunc(v, unicode.IsSpace)
}

func normalizeProfilePromptRequest(old db.PromptInfo, text, mode *string, apply *bool) (db.PromptInfo, string) {
	next := old
	if text != nil {
		v := trimPromptText(*text)
		if strings.ContainsRune(v, 0) {
			return db.PromptInfo{}, "独立提示词包含非法字符"
		}
		next.Text = v
	}
	if mode != nil {
		next.Mode = strings.TrimSpace(*mode)
	}
	if apply != nil {
		next.ApplyInherited = *apply
	}
	if utf8.RuneCountInString(next.Text) > maxProfilePromptRunes {
		return db.PromptInfo{}, fmt.Sprintf("独立提示词过长（上限 %d 字符）", maxProfilePromptRunes)
	}
	if next.Mode != "" && !validProfilePromptMode(next.Mode) {
		return db.PromptInfo{}, "prompt_mode 只能是 prepend / append / replace"
	}
	if next.Text == "" {
		next.Mode = ""
		return next, ""
	}
	if next.Mode == "" {
		next.Mode = "prepend"
	}
	return next, ""
}

func normalizeAgentPromptRequest(text, mode string) (string, string, string) {
	v := trimPromptText(text)
	if strings.ContainsRune(v, 0) {
		return "", "", "独立提示词包含非法字符"
	}
	if utf8.RuneCountInString(v) > maxProfilePromptRunes {
		return "", "", fmt.Sprintf("独立提示词过长（上限 %d 字符）", maxProfilePromptRunes)
	}
	m := strings.TrimSpace(mode)
	if m != "" && !validProfilePromptMode(m) {
		return "", "", "prompt_mode 只能是 prepend / append / replace"
	}
	if v == "" {
		return "", "", ""
	}
	if m == "" {
		m = "prepend"
	}
	return v, m, ""
}

func profileOverlayFromInfo(id int64, pi db.PromptInfo, source string) agent.ProfilePrompt {
	if strings.TrimSpace(pi.Text) == "" {
		return agent.ProfilePrompt{}
	}
	mode := pi.Mode
	if mode == "" {
		mode = "prepend"
	}
	if !validProfilePromptMode(mode) {
		return agent.ProfilePrompt{}
	}
	return agent.ProfilePrompt{Text: pi.Text, Mode: mode, ProfileID: id, Source: source}
}

func (s *Server) effectiveProfilePrompt(profileID int64, agentKey, source string, requireInherit bool) agent.ProfilePrompt {
	if s == nil || s.m == nil || s.m.pg == nil || profileID <= 0 {
		return agent.ProfilePrompt{}
	}
	pg := s.m.pg
	if agentKey != "" {
		ov, ok, err := pg.AgentProfilePrompt(agentKey, profileID)
		if err != nil {
			return agent.ProfilePrompt{}
		}
		if ok {
			return profileOverlayFromInfo(profileID, db.PromptInfo{Text: ov.Text, Mode: ov.Mode}, "agent_override")
		}
	}
	pi, err := pg.ProfilePrompt(profileID)
	if err != nil {
		return agent.ProfilePrompt{}
	}
	if requireInherit && !pi.ApplyInherited {
		return agent.ProfilePrompt{}
	}
	return profileOverlayFromInfo(profileID, pi, source)
}

func (s *Server) inheritedProfileID(t *Task) (int64, string, bool) {
	if s == nil || s.m == nil || s.m.pg == nil || t == nil {
		return 0, "", false
	}
	state := t.llmStateSnapshot()
	if len(state.ProfileIDs) > 0 {
		if state.ActiveID == nil {
			return 0, "task_chain", false
		}
		p, err := s.m.pg.ProfileByID(*state.ActiveID)
		if err != nil || p == nil || (p.APIKey == "" && !agent.IsLocalAuthlessEndpoint(p.BaseURL, p.Model)) {
			return 0, "task_chain", false
		}
		return p.ID, "task_chain", true
	}
	p, err := s.m.pg.ActiveProfile()
	if err != nil || p == nil || (p.APIKey == "" && !agent.IsLocalAuthlessEndpoint(p.BaseURL, p.Model)) {
		return 0, "global_profile", false
	}
	return p.ID, "global_profile", true
}

func (s *Server) profilePromptForTaskRole(t *Task, agentKey string) agent.ProfilePrompt {
	if s == nil || s.m == nil || s.m.pg == nil {
		return agent.ProfilePrompt{}
	}
	pg := s.m.pg
	if a, err := pg.GetAgentByKey(agentKey); err == nil && a != nil && a.LLMProfileID != nil {
		return s.effectiveProfilePrompt(*a.LLMProfileID, agentKey, "agent_binding", false)
	}
	id, source, ok := s.inheritedProfileID(t)
	if !ok {
		return agent.ProfilePrompt{}
	}
	return s.effectiveProfilePrompt(id, agentKey, source, true)
}

func (s *Server) profilePromptForChat(c *db.Conversation) agent.ProfilePrompt {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil {
		return agent.ProfilePrompt{}
	}
	pg := s.m.pg
	if a, err := pg.GetAgentByKey(c.AgentKey); err == nil && a != nil && a.LLMProfileID != nil {
		return s.effectiveProfilePrompt(*a.LLMProfileID, c.AgentKey, "agent_binding", false)
	}
	if c.LLMProfileID != nil {
		return s.effectiveProfilePrompt(*c.LLMProfileID, c.AgentKey, "conversation_pin", false)
	}
	p, err := pg.ActiveProfile()
	if err != nil || p == nil || (p.APIKey == "" && !agent.IsLocalAuthlessEndpoint(p.BaseURL, p.Model)) {
		return agent.ProfilePrompt{}
	}
	return s.effectiveProfilePrompt(p.ID, c.AgentKey, "global_profile", true)
}
