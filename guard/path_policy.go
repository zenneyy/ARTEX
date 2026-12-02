package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/Autumn-27/artex/sandbox"
)

type pathPolicyCtxKey int

const policyKey pathPolicyCtxKey = 1

// PathPolicy confines SDK file/shell operations (Read, Write, Edit, MultiEdit, LS, Glob, Grep)
// to authorized task/session workspaces while unconditionally protecting control secrets.
type PathPolicy struct {
	AllowedWriteRoots []string
	AllowedReadRoots  []string
	DeniedPaths       []string
	IsolatedParents   []string
}

// WithPathPolicy attaches a PathPolicy to ctx for Guard.PreToolUse evaluation.
func WithPathPolicy(ctx context.Context, p PathPolicy) context.Context {
	return context.WithValue(ctx, policyKey, p)
}

// PathPolicyFromContext extracts the attached PathPolicy, if any.
func PathPolicyFromContext(ctx context.Context) (PathPolicy, bool) {
	if ctx == nil {
		return PathPolicy{}, false
	}
	p, ok := ctx.Value(policyKey).(PathPolicy)
	return p, ok
}

// DefaultTaskPathPolicy builds a strict path confinement policy for a running task/session.
func DefaultTaskPathPolicy(workDir, runDir, skillDir, secretDir, configPath string) PathPolicy {
	var writeRoots []string
	addWrite := func(p string) {
		if t := strings.TrimSpace(p); t != "" {
			writeRoots = append(writeRoots, filepath.Clean(t))
		}
	}
	addWrite(runDir)
	addWrite(os.TempDir())
	if runtime.GOOS != "windows" {
		addWrite("/tmp")
	}

	var readRoots []string
	readRoots = append(readRoots, writeRoots...)
	if workDir != "" {
		// Allow reading builds/outputs within .artex_build, fuzz_workspace, and current task dir
		addRead := func(p string) {
			if t := strings.TrimSpace(p); t != "" {
				readRoots = append(readRoots, filepath.Clean(t))
			}
		}
		addRead(filepath.Join(workDir, ".artex_build"))
		addRead(".artex_build")
		addRead("fuzz_workspace")
		addRead("/app/.artex_build")
		addRead("/app/fuzz_workspace")
	}
	if skillDir != "" {
		readRoots = append(readRoots, filepath.Clean(skillDir))
	}
	if runtime.GOOS != "windows" {
		readRoots = append(readRoots, "/usr/include", "/usr/local/include", "/usr/lib", "/opt/jazzer", "/opt/ms-playwright")
	}

	denied := []string{
		"/etc/shadow",
		"/var/run/docker.sock",
		"/var/lib/artex-secrets",
	}
	if secretDir != "" {
		denied = append(denied, filepath.Clean(secretDir))
	}
	if configPath != "" {
		denied = append(denied, filepath.Clean(configPath))
	}
	if workDir != "" {
		denied = append(denied,
			filepath.Clean(filepath.Join(workDir, "jwt.key")),
			filepath.Clean(filepath.Join(workDir, "traffic", "_ca")),
		)
	}

	var isolated []string
	if workDir != "" {
		isolated = append(isolated, filepath.Clean(workDir))
	}

	return PathPolicy{
		AllowedWriteRoots: writeRoots,
		AllowedReadRoots:  readRoots,
		DeniedPaths:       denied,
		IsolatedParents:   isolated,
	}
}

var (
	reProcEnviron = regexp.MustCompile(`(?i)(?:/proc/(?:self|\d+)/environ|/proc/self/fd/|/etc/shadow|/var/run/docker\.sock)`)
	reSecretFiles = regexp.MustCompile(`(?i)(?:^|[\s"'=/\\])(?:jwt\.key|artex-secrets|config\.json)(?:$|[\s"'/\\])`)
)

func (p PathPolicy) validateToolCall(toolName string, rawInput json.RawMessage) (string, bool) {
	var inMap map[string]any
	_ = json.Unmarshal(rawInput, &inMap)

	var writePaths []string
	var readPaths []string

	switch toolName {
	case "Write", "Edit", "MultiEdit":
		if fp, _ := inMap["file_path"].(string); fp != "" {
			writePaths = append(writePaths, fp)
		}
	case "Read":
		if fp, _ := inMap["file_path"].(string); fp != "" {
			readPaths = append(readPaths, fp)
		}
	case "LS", "Glob", "Grep":
		if fp, _ := inMap["path"].(string); fp != "" {
			readPaths = append(readPaths, fp)
		}
	case "poc_scaffold":
		if sn, _ := inMap["script_name"].(string); sn != "" {
			writePaths = append(writePaths, sn)
		}
	case "build_ingest_project", "build_compile_instrumented":
		if fp, _ := inMap["project_dir"].(string); fp != "" {
			readPaths = append(readPaths, fp)
		}
		for _, k := range []string{"out_dir", "log_file"} {
			if fp, _ := inMap[k].(string); fp != "" {
				writePaths = append(writePaths, fp)
			}
		}
	case "Bash", "job_start", "shell_open", "shell_send":
		cmdStr := extractShellText(inMap)
		if reason, blocked := CheckSensitiveCommandText(cmdStr, p.DeniedPaths); blocked {
			return reason, true
		}
		return "", false
	default:
		return "", false
	}

	if len(writePaths) == 0 && len(readPaths) == 0 {
		return "", false
	}

	writeBase := ""
	if len(p.AllowedWriteRoots) > 0 {
		writeBase = p.AllowedWriteRoots[0]
	}
	readBase := writeBase
	if readBase == "" && len(p.AllowedReadRoots) > 0 {
		readBase = p.AllowedReadRoots[0]
	}

	checkSet := func(paths []string, baseDir string, roots []string, isWrite bool) (string, bool) {
		for _, rawPath := range paths {
			if reProcEnviron.MatchString(rawPath) {
				return fmt.Sprintf("拒绝访问受保护的系统凭据/套接字路径: %s", rawPath), true
			}
			if blocked, reason := p.matchesDenied(rawPath, baseDir); blocked {
				return reason, true
			}
			if !filepath.IsAbs(rawPath) && baseDir == "" {
				continue
			}
			if len(roots) > 0 && !pathWithinAny(rawPath, baseDir, roots, p.IsolatedParents) {
				if isWrite {
					return fmt.Sprintf("写入路径 %q 超出当前任务工作区沙箱限制", rawPath), true
				}
				return fmt.Sprintf("读取路径 %q 超出授权工作区与只读技能目录范围", rawPath), true
			}
		}
		return "", false
	}

	if reason, blocked := checkSet(writePaths, writeBase, p.AllowedWriteRoots, true); blocked {
		return reason, true
	}
	if reason, blocked := checkSet(readPaths, readBase, p.AllowedReadRoots, false); blocked {
		return reason, true
	}
	return "", false
}

func (p PathPolicy) matchesDenied(rawPath, baseDir string) (bool, string) {
	cand := rawPath
	if !filepath.IsAbs(cand) && baseDir != "" {
		cand = filepath.Join(baseDir, cand)
	}
	absCand, err := filepath.Abs(cand)
	if err != nil {
		absCand = filepath.Clean(cand)
	}
	if realCand, rerr := filepath.EvalSymlinks(absCand); rerr == nil {
		absCand = realCand
	}
	for _, d := range p.DeniedPaths {
		absDeny, derr := filepath.Abs(d)
		if derr != nil {
			absDeny = filepath.Clean(d)
		}
		if realDeny, rerr := filepath.EvalSymlinks(absDeny); rerr == nil {
			absDeny = realDeny
		}
		if rel, rerr := filepath.Rel(absDeny, absCand); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true, fmt.Sprintf("拒绝访问平台密钥/敏感配置路径: %s", rawPath)
		}
	}
	return false, ""
}

func pathWithinAny(rawPath, defaultBase string, roots, isolatedParents []string) bool {
	cand := rawPath
	if !filepath.IsAbs(cand) && defaultBase != "" {
		cand = filepath.Join(defaultBase, cand)
	}
	_, statErr := os.Lstat(cand)
	exists := statErr == nil
	for _, root := range roots {
		// Prevent broad host roots (e.g. /tmp when workDir lives under /tmp) from
		// implicitly bypassing finer task/session isolation under IsolatedParents.
		if isBroadAncestorOfCandidateParent(root, cand, exists, isolatedParents) {
			continue
		}
		if _, err := sandbox.ResolveConfinedPath(root, cand, false); err == nil {
			// If the path already exists (e.g., an existing symlink), verify the real resolved target as well.
			if exists {
				if _, existErr := sandbox.ResolveConfinedPath(root, cand, true); existErr != nil {
					continue
				}
			}
			return true
		}
	}
	return false
}

func isBroadAncestorOfCandidateParent(root, cand string, candExists bool, isolatedParents []string) bool {
	if len(isolatedParents) == 0 {
		return false
	}
	absRoot, err := sandbox.ResolveConfinedPath(root, root, false)
	if err != nil {
		return false
	}
	absLexCand, err := filepath.Abs(cand)
	if err != nil {
		absLexCand = filepath.Clean(cand)
	}
	for _, ip := range isolatedParents {
		if ip == "" {
			continue
		}
		absIP, err := filepath.Abs(ip)
		if err != nil {
			absIP = filepath.Clean(ip)
		}
		lexRel, lexErr := filepath.Rel(absIP, absLexCand)
		inLex := lexErr == nil && lexRel != ".." && !strings.HasPrefix(lexRel, ".."+string(filepath.Separator))
		if !inLex {
			if _, err := sandbox.ResolveConfinedPath(ip, cand, candExists); err != nil {
				continue
			}
		}
		// Candidate is lexically or canonically inside ip. Reject root if root is a strict
		// ancestor of ip (so /tmp can never bypass tasks/<id> or symlink-out-of-workDir).
		realIP := absIP
		if r, rerr := filepath.EvalSymlinks(absIP); rerr == nil {
			realIP = r
		}
		rel, rerr := filepath.Rel(absRoot, realIP)
		if rerr == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// CheckSensitiveCommandText rejects shell commands attempting to inspect host secrets,
// process environments, JWT keys, config.json, or host Docker sockets.
func CheckSensitiveCommandText(cmd string, deniedPaths []string) (string, bool) {
	if strings.TrimSpace(cmd) == "" {
		return "", false
	}
	if reProcEnviron.MatchString(cmd) {
		return "禁止在 Shell 命令中读取 /proc/*/environ、/etc/shadow 或 Docker Socket", true
	}
	lower := strings.ToLower(cmd)
	for _, d := range deniedPaths {
		dl := strings.ToLower(filepath.ToSlash(d))
		if dl != "" && strings.Contains(lower, dl) {
			return fmt.Sprintf("禁止在 Shell 命令中访问平台敏感路径 %s", d), true
		}
	}
	if reSecretFiles.MatchString(cmd) && (strings.Contains(lower, "/app/") || strings.Contains(lower, "jwt.key") || strings.Contains(lower, "artex-secrets")) {
		return "禁止访问平台 JWT 签名密钥或控制面配置文件", true
	}
	return "", false
}

func extractShellText(inMap map[string]any) string {
	for _, k := range []string{"command", "text"} {
		if s, ok := inMap[k].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
