package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestGetProgramTaxonomiesEndpoint(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/program-taxonomies", nil)
	rec := httptest.NewRecorder()
	s.getProgramTaxonomies(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	var out struct {
		Taxonomies []db.PlatformTaxonomy `json:"taxonomies"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(out.Taxonomies) != 3 {
		t.Fatalf("expected 3 taxonomies, got %d", len(out.Taxonomies))
	}
}

func TestCreateTaskWithTwoCredentialsAndTaxonomy(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer m.Close()
	d := t.TempDir()
	s := newTestServer(t, context.Background(), m, d, d, d)

	body := map[string]any{
		"name":        "YesWeHack Dual Account Test",
		"description": "Test https://example.com",
		"goal":        "Find IDOR",
		"program_profile": map[string]any{
			"platform":                    "yeswehack",
			"handle":                      "acme-ywh",
			"allowed_taxonomy_categories": []string{"A", "E"},
			"min_report_severity":         "medium",
			"excluded_vuln_classes":       []string{"csrf"},
			"strict_taxonomy":             true,
		},
		"credentials": []map[string]any{
			{
				"role": "user_a",
				"config": map[string]any{
					"enabled":        true,
					"auth_mode":      "form",
					"login_url":      "https://example.com/login",
					"method":         "POST",
					"content_type":   "form",
					"username_field": "username",
					"password_field": "password",
					"username":       "alice",
					"password":       "SecretA123!",
				},
			},
			{
				"role": "user_b",
				"config": map[string]any{
					"enabled":        true,
					"auth_mode":      "form",
					"login_url":      "https://example.com/login",
					"method":         "POST",
					"content_type":   "form",
					"username_field": "username",
					"password_field": "password",
					"username":       "bob",
					"password":       "SecretB123!",
				},
			},
		},
		"verify_credentials": false,
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	s.createTask(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("createTask status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}

	// Verify ProgramProfile persisted with YesWeHack taxonomy categories
	pp, found, err := m.PG().GetTaskProgramProfile(created.ID)
	if err != nil || !found || pp == nil {
		t.Fatalf("GetTaskProgramProfile: found=%v err=%v", found, err)
	}
	if pp.Platform != "yeswehack" || !pp.StrictTaxonomy || len(pp.AllowedTaxonomyCategories) != 2 {
		t.Fatalf("unexpected program profile: %+v", pp)
	}

	// Verify both user_a and user_b credentials persisted in DB
	var tid int64
	if err := json.Unmarshal([]byte(created.ID), &tid); err != nil {
		t.Fatalf("parse tid %q: %v", created.ID, err)
	}
	creds, err := m.PG().ListTaskCredentials(t.Context(), tid)
	if err != nil {
		t.Fatalf("ListTaskCredentials: %v", err)
	}
	if len(creds) != 2 {
		t.Fatalf("expected 2 credentials saved on task creation, got %d", len(creds))
	}
	roles := creds[0].Role + "," + creds[1].Role
	if !strings.Contains(roles, "user_a") || !strings.Contains(roles, "user_b") {
		t.Fatalf("expected user_a and user_b, got %q", roles)
	}
}
