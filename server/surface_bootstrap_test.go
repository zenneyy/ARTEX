package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestScanCrossDomainSurfaceHints_AllDomains(t *testing.T) {
	workRoot := t.TempDir()
	upDir := filepath.Join(workRoot, "tasks", "99101", "uploads")
	if err := os.MkdirAll(upDir, 0o750); err != nil {
		t.Fatalf("mkdir uploads: %v", err)
	}
	mustWrite := func(name, content string) {
		if err := os.WriteFile(filepath.Join(upDir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	mustWrite("mobile-app-v1.apk", "PK\x03\x04dummyapk1")
	mustWrite("mobile-app-v2.apk", "PK\x03\x04dummyapk2")
	mustWrite("petstore-spec.yaml", "openapi: 3.0.3\ninfo:\n  title: Test\n")
	mustWrite("ingress-deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n")
	mustWrite("iam-prod.tf", "resource \"aws_iam_role\" \"admin\" {}")

	taskText := `
Target portal: https://portal.example.com
GraphQL endpoint: https://portal.example.com/graphql
Source repo: https://github.com/example/target-cms
Role hint: arn:aws:iam::123456789012:role/DeployRole
Cluster hint: https://k8s.example.com:6443
`
	plan := ScanCrossDomainSurfaceHints(taskText, upDir)
	if len(plan.MobileTargets) != 2 {
		t.Fatalf("expected 2 uploaded APK targets for dual-version diffing, got %#v", plan.MobileTargets)
	}
	if len(plan.Endpoints) == 0 || plan.Endpoints[0].URL != "https://portal.example.com/graphql" {
		t.Fatalf("expected GraphQL API seed endpoint extracted from task text, got %#v", plan.Endpoints)
	}
	if len(plan.CloudSurfaces) < 4 {
		t.Fatalf("expected cloud/K8s/IAM/Terraform surfaces detected (got %d): %#v", len(plan.CloudSurfaces), plan.CloudSurfaces)
	}
	if len(plan.RepoWatchURLs) != 1 || plan.RepoWatchURLs[0] != "https://github.com/example/target-cms" {
		t.Fatalf("expected GitHub repo URL detected for PatchWatch, got %#v", plan.RepoWatchURLs)
	}

	task := &Task{
		ID:          "99101",
		Description: taskText,
		Goal:        "Full cross-domain security audit",
	}
	_ = BootstrapTaskCrossDomainSurfaces(context.Background(), task, workRoot, nil, nil)
	rt := agent.PeekTaskCRSRuntime(99101)
	if rt == nil {
		t.Fatal("expected BootstrapTaskCrossDomainSurfaces to initialize CRSRuntime")
	}
	sum := rt.ReconQueuesSummary()
	if sum["pending_mobile_targets"] != 2 {
		t.Fatalf("expected pending_mobile_targets=2, got %d", sum["pending_mobile_targets"])
	}
	if sum["pending_cloud_surfaces"] < 4 {
		t.Fatalf("expected pending_cloud_surfaces>=4, got %d", sum["pending_cloud_surfaces"])
	}
	if sum["pending_endpoints"] < 1 {
		t.Fatalf("expected pending_endpoints>=1, got %d", sum["pending_endpoints"])
	}
}
