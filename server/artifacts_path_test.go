package server

import (
	"os"
	"path/filepath"
	"testing"
)

// v0.4.99：证据路径允许用 .. 回到任务根（小程序产物在 tasks/<id>/miniapp/），
// 但不得越出任务目录。
func TestResolveArtifactPath(t *testing.T) {
	root := t.TempDir()
	taskRoot := filepath.Join(root, "tasks", "1")
	runDir := filepath.Join(taskRoot, "i2")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcDir := filepath.Join(taskRoot, "miniapp", "wx1234567890abcdef", "source")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(srcDir, "app-service.js")
	if err := os.WriteFile(target, []byte("var a=1"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got, err := resolveArtifactPath(taskRoot, runDir, "../miniapp/wx1234567890abcdef/source/app-service.js"); err != nil || got != target {
		t.Fatalf("任务根内 .. 应允许: got=%q err=%v", got, err)
	}
	if _, err := resolveArtifactPath(taskRoot, runDir, "../../etc/passwd"); err == nil {
		t.Fatal("越出任务根的 .. 应拒绝")
	}
	if _, err := resolveArtifactPath(taskRoot, runDir, target); err == nil {
		t.Fatal("绝对路径应拒绝")
	}
	if _, err := resolveArtifactPath(taskRoot, "", "a.js"); err == nil {
		t.Fatal("空 runDir 应拒绝")
	}
	if _, err := resolveArtifactPath(taskRoot, runDir, "   "); err == nil {
		t.Fatal("空 path 应拒绝")
	}
	// 名字以 .. 开头但不是父目录（如 ..foo）应允许。
	if err := os.WriteFile(filepath.Join(runDir, "..foo"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveArtifactPath(taskRoot, runDir, "..foo"); err != nil {
		t.Fatalf("..foo 不应被误判为越界: %v", err)
	}

	// 断链或逃逸符号链接必须失败关闭，不能回退到词法路径。
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	_ = os.WriteFile(outsideFile, []byte("secret"), 0o600)
	if err := os.Symlink(outsideFile, filepath.Join(runDir, "escape-link.txt")); err == nil {
		if _, err := resolveArtifactPath(taskRoot, runDir, "escape-link.txt"); err == nil {
			t.Fatal("逃逸符号链接应被拒绝")
		}
		if err := os.Symlink(filepath.Join(outside, "nonexistent.txt"), filepath.Join(runDir, "dangling-link.txt")); err == nil {
			if _, err := resolveArtifactPath(taskRoot, runDir, "dangling-link.txt"); err == nil {
				t.Fatal("悬空逃逸符号链接应失败关闭")
			}
		}
		// resolveArtifactStoragePath 也必须拦截逃逸符号链接和越界路径。
		artDir := filepath.Join(taskRoot, "artifacts")
		_ = os.MkdirAll(artDir, 0o755)
		validFile := filepath.Join(artDir, "proof.png")
		_ = os.WriteFile(validFile, []byte("png"), 0o600)
		if got, err := resolveArtifactStoragePath(root, "tasks/1/artifacts/proof.png"); err != nil || got != validFile {
			t.Fatalf("valid storage path failed: got=%q err=%v", got, err)
		}
		if _, err := resolveArtifactStoragePath(root, "../outside.txt"); err == nil {
			t.Fatal("relative escape storage path should be rejected")
		}
		if err := os.Symlink(outsideFile, filepath.Join(artDir, "evil.png")); err == nil {
			if _, err := resolveArtifactStoragePath(root, "tasks/1/artifacts/evil.png"); err == nil {
				t.Fatal("symlink escape storage path should be rejected")
			}
		}
	}
}
