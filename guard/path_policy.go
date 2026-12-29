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

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/sandbox"
)

type pathPolicyCtxKey int

const policyKey pathPolicyCtxKey = 1

type canonicalRoot struct {
	raw        string
	abs        string
	real       string
	slashLower string
}

type canonicalDeny struct {
	raw        string
	abs        string
	slashLower string
	isAbs      bool
	posixSeg   bool
}

type compiledPathPolicy struct {
	writeRoots      []canonicalRoot
	readRoots       []canonicalRoot
	isolatedParents []canonicalRoot
	denied          []canonicalDeny
	rawDeniedLen    int
	shadowAudit     bool
}

func (cp *compiledPathPolicy) matches(p PathPolicy) bool {
	if cp == nil || cp.shadowAudit != p.AllowTargetShadowAudit ||
		len(cp.writeRoots) != len(p.AllowedWriteRoots) ||
		len(cp.readRoots) != len(p.AllowedReadRoots) ||
		len(cp.isolatedParents) != len(p.IsolatedParents) ||
		cp.rawDeniedLen != len(p.DeniedPaths) {
		return false
	}
	if n := len(p.AllowedReadRoots); n > 0 && cp.readRoots[n-1].raw != p.AllowedReadRoots[n-1] {
		return false
	}
	if n := len(p.AllowedWriteRoots); n > 0 && cp.writeRoots[n-1].raw != p.AllowedWriteRoots[n-1] {
		return false
	}
	return true
}

// PathPolicy confines SDK file/shell operations (Read, Write, Edit, MultiEdit, LS, Glob, Grep)
// to authorized task/session workspaces while unconditionally protecting control secrets.
type PathPolicy struct {
	AllowedWriteRoots      []string
	AllowedReadRoots       []string
	DeniedPaths            []string
	IsolatedParents        []string
	AllowTargetShadowAudit bool // opt-in for task-authorized container /etc/shadow inspection
	compiled               *compiledPathPolicy
}

func canonicalizeRoot(raw string) canonicalRoot {
	clean := filepath.Clean(strings.TrimSpace(raw))
	abs, err := filepath.Abs(clean)
	if err != nil {
		abs = clean
	}
	real := abs
	if r, rerr := filepath.EvalSymlinks(abs); rerr == nil {
		real = r
	}
	return canonicalRoot{
		raw:        raw,
		abs:        abs,
		real:       real,
		slashLower: strings.ToLower(filepath.ToSlash(real)),
	}
}

func pathWithinCleanBase(base, cand string) bool {
	rel, err := filepath.Rel(base, cand)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func buildCompiledPathPolicy(p PathPolicy) *compiledPathPolicy {
	cp := &compiledPathPolicy{
		writeRoots:      make([]canonicalRoot, 0, len(p.AllowedWriteRoots)),
		readRoots:       make([]canonicalRoot, 0, len(p.AllowedReadRoots)),
		isolatedParents: make([]canonicalRoot, 0, len(p.IsolatedParents)),
		denied:          make([]canonicalDeny, 0, len(p.DeniedPaths)),
		rawDeniedLen:    len(p.DeniedPaths),
		shadowAudit:     p.AllowTargetShadowAudit,
	}
	for _, r := range p.AllowedWriteRoots {
		if strings.TrimSpace(r) != "" {
			cp.writeRoots = append(cp.writeRoots, canonicalizeRoot(r))
		}
	}
	for _, r := range p.AllowedReadRoots {
		if strings.TrimSpace(r) != "" {
			cp.readRoots = append(cp.readRoots, canonicalizeRoot(r))
		}
	}
	for _, ip := range p.IsolatedParents {
		if strings.TrimSpace(ip) != "" {
			cp.isolatedParents = append(cp.isolatedParents, canonicalizeRoot(ip))
		}
	}
	for _, d := range p.DeniedPaths {
		dClean := strings.TrimSpace(d)
		if dClean == "" {
			continue
		}
		if p.AllowTargetShadowAudit && strings.EqualFold(filepath.ToSlash(dClean), "/etc/shadow") {
			continue
		}
		if !filepath.IsAbs(dClean) {
			slashD := strings.ToLower(filepath.ToSlash(filepath.Clean(dClean)))
			cp.denied = append(cp.denied, canonicalDeny{
				raw:        dClean,
				slashLower: slashD,
				isAbs:      false,
				posixSeg:   strings.HasPrefix(slashD, "/"),
			})
			continue
		}
		absDeny, derr := filepath.Abs(dClean)
		if derr != nil {
			absDeny = filepath.Clean(dClean)
		}
		if realDeny, rerr := filepath.EvalSymlinks(absDeny); rerr == nil {
			absDeny = realDeny
		}
		cp.denied = append(cp.denied, canonicalDeny{
			raw:   dClean,
			abs:   absDeny,
			isAbs: true,
		})
	}
	return cp
}

// Compile pre-canonicalizes roots and denied paths once so repeated ValidatePath calls
// perform at most one EvalSymlinks syscall on the candidate path.
func (p PathPolicy) Compile() PathPolicy {
	p.compiled = buildCompiledPathPolicy(p)
	return p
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
	if runDir != "" {
		addWrite(filepath.Join(runDir, "tmp"))
	} else {
		addWrite(os.TempDir())
		if runtime.GOOS != "windows" {
			addWrite("/tmp")
		}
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
		cleanSkillDir := filepath.Clean(skillDir)
		readRoots = append(readRoots, cleanSkillDir)
		readRoots = append(readRoots, filepath.Join(filepath.Dir(cleanSkillDir), "data", "payloadsallthethings"))
	}
	if pattEnv := strings.TrimSpace(os.Getenv("ARTEX_PATT_DIR")); pattEnv != "" {
		readRoots = append(readRoots, filepath.Clean(pattEnv))
	}
	if workDir != "" {
		readRoots = append(readRoots, filepath.Join(filepath.Clean(workDir), "payloadsallthethings"))
	}
	if runtime.GOOS != "windows" {
		readRoots = append(readRoots, "/usr/include", "/usr/local/include", "/usr/lib", "/opt/jazzer", "/opt/ms-playwright", "/app/data/payloadsallthethings")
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
			filepath.Clean(filepath.Join(workDir, "shared", "crs_checkpoint.json")),
		)
	}
	if runDir != "" {
		denied = append(denied,
			filepath.Clean(filepath.Join(runDir, "crs_checkpoint.json")),
			filepath.Clean(filepath.Join(filepath.Dir(filepath.Clean(runDir)), "shared", "crs_checkpoint.json")),
		)
	}
	denied = append(denied, "crs_checkpoint.json")

	var isolated []string
	if workDir != "" {
		isolated = append(isolated, filepath.Clean(workDir))
	}
	if snap := config.Snapshot(); snap != nil {
		for _, r := range snap.Config.Guard.ExtraAllowedRoots {
			if t := strings.TrimSpace(r); t != "" {
				readRoots = append(readRoots, filepath.Clean(t))
			}
		}
		for _, d := range snap.Config.Guard.ExtraDeniedPaths {
			if t := strings.TrimSpace(d); t != "" {
				denied = append(denied, filepath.Clean(t))
			}
		}
	}

	return (PathPolicy{
		AllowedWriteRoots: writeRoots,
		AllowedReadRoots:  readRoots,
		DeniedPaths:       denied,
		IsolatedParents:   isolated,
	}).Compile()
}

var (
	reProcEnviron         = regexp.MustCompile(`(?i)(?:/proc/(?:self|\d+)/environ|/proc/self/fd/|/etc/shadow|/var/run/docker\.sock)`)
	reProcEnvironNoShadow = regexp.MustCompile(`(?i)(?:/proc/(?:self|\d+)/environ|/proc/self/fd/|/var/run/docker\.sock)`)
	reSecretFiles         = regexp.MustCompile(`(?i)(?:^|[\s"'=/\\])(?:jwt\.key|artex-secrets|crs_checkpoint\.json)(?:$|[\s"'/\\])`)
	reConfigJSONToken     = regexp.MustCompile(`(?i)(?:^|[\s"'=])([^\s"'=]*config\.json)(?:$|[\s"'])`)
	reURLContext          = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)
)

type toolPathSpec struct {
	readKeys  []string
	writeKeys []string
}

var toolPathRules = map[string]toolPathSpec{
	"Write":                        {writeKeys: []string{"file_path"}},
	"Edit":                         {writeKeys: []string{"file_path"}},
	"MultiEdit":                    {writeKeys: []string{"file_path"}},
	"Read":                         {readKeys: []string{"file_path"}},
	"LS":                           {readKeys: []string{"path"}},
	"Glob":                         {readKeys: []string{"path"}},
	"Grep":                         {readKeys: []string{"path"}},
	"poc_scaffold":                 {writeKeys: []string{"script_name", "out_dir"}},
	"build_ingest_project":         {readKeys: []string{"project_dir", "repo_dir"}, writeKeys: []string{"out_dir", "log_file"}},
	"build_compile_instrumented":   {readKeys: []string{"project_dir", "repo_dir"}, writeKeys: []string{"out_dir", "log_file"}},
	"build_repair_harness":         {readKeys: []string{"project_dir", "harness_path", "source_file"}, writeKeys: []string{"out_dir", "output_path"}},
	"build_synthesize_harness":     {readKeys: []string{"project_dir", "source_file"}, writeKeys: []string{"out_dir", "output_path"}},
	"build_extract_types":          {readKeys: []string{"project_dir", "source_file"}, writeKeys: []string{"out_json", "out_dir"}},
	"build_java_ingest":            {readKeys: []string{"project_dir"}, writeKeys: []string{"out_dir"}},
	"build_java_harness":           {readKeys: []string{"project_dir"}, writeKeys: []string{"out_dir"}},
	"build_verify_harness":         {readKeys: []string{"binary", "harness_binary", "corpus_dir"}, writeKeys: []string{"out_dir"}},
	"remediation_synthesise_patch":        {readKeys: []string{"source_file", "trace_file", "project_dir"}, writeKeys: []string{"out_dir", "patch_path"}},
	"remediation_synthesize_patch":        {readKeys: []string{"source_file", "trace_file", "project_dir"}, writeKeys: []string{"out_dir", "patch_path"}},
	"remediation_verify_patch":            {readKeys: []string{"project_dir", "source_file", "pov_script"}, writeKeys: []string{"out_dir", "log_file"}},
	"remediation_verify_dual_criteria":    {readKeys: []string{"project_dir", "source_file", "pov_script", "target_binary", "binary"}, writeKeys: []string{"out_dir", "log_file"}},
	"remediation_diff_apply":              {readKeys: []string{"project_dir", "patch_file"}, writeKeys: []string{"out_dir", "target_file"}},
	"remediation_apply_patch":             {readKeys: []string{"project_dir", "patch_file", "source_file"}, writeKeys: []string{"out_dir", "target_file"}},
	"vfs_read":                            {readKeys: []string{"path", "file_path", "base_dir"}},
	"vfs_write":                           {writeKeys: []string{"path", "file_path", "base_dir"}},
	"vfs_diff":                            {readKeys: []string{"base_dir"}},
	"vfs_commit":                          {writeKeys: []string{"base_dir", "dest_dir"}},
	"vfs_rollback":                        {readKeys: []string{"base_dir"}},
	"vfs_begin_transaction":               {readKeys: []string{"base_dir", "project_dir"}, writeKeys: []string{"out_dir"}},
	"vfs_stage_patch":                     {readKeys: []string{"base_dir", "project_dir", "patch_file"}, writeKeys: []string{"path", "file_path"}},
	"vfs_inspect_staged":                  {readKeys: []string{"base_dir"}},
	"vfs_commit_transaction":              {writeKeys: []string{"base_dir", "dest_dir"}},
	"vfs_rollback_transaction":            {readKeys: []string{"base_dir"}},
	"cpg_build":                             {readKeys: []string{"project_dir", "source_dir"}, writeKeys: []string{"out_dir", "out_json", "db_path"}},
	"cpg_query":                             {readKeys: []string{"cpg_path", "db_path", "source_dir"}},
	"cpg_taint_trace":                       {readKeys: []string{"cpg_path", "source_dir"}, writeKeys: []string{"out_json"}},
	"cpg_slice":                             {readKeys: []string{"source_file", "cpg_path"}, writeKeys: []string{"out_json", "out_dir"}},
	"cpg_rank":                              {readKeys: []string{"taint_json"}, writeKeys: []string{"out_json"}},
	"cpg_analyze":                           {readKeys: []string{"project_dir"}, writeKeys: []string{"out_dir", "out_json"}},
	"cpg_build_whole_program_graph":         {readKeys: []string{"project_dir", "compile_commands"}, writeKeys: []string{"out_json", "out_dir"}},
	"cpg_find_interprocedural_taint":        {readKeys: []string{"call_graph"}, writeKeys: []string{"out_json"}},
	"cpg_scan_taint_paths":                  {readKeys: []string{"dir", "file"}},
	"cpg_extract_semantic_slice":            {readKeys: []string{"file"}, writeKeys: []string{"out_json"}},
	"cpg_generate_vulnerability_hypotheses": {readKeys: []string{"project_dir", "file"}, writeKeys: []string{"out_json"}},
	"cpg_analyze_root_cause":                {readKeys: []string{"source_file"}},
	"remediation_differential_fuzz":         {readKeys: []string{"unpatched_binary", "patched_binary", "corpus_dir", "pov_seed", "unpatched_file", "patched_file"}, writeKeys: []string{"out_dir"}},
	"fuzz_build_sanitizer_matrix":  {readKeys: []string{"project_dir", "binary"}, writeKeys: []string{"out_dir"}},
	"fuzz_start":                           {readKeys: []string{"binary", "corpus_dir", "dict_path"}, writeKeys: []string{"artifact_dir", "out_dir"}},
	"fuzz_start_daemon":                    {readKeys: []string{"binary", "corpus_dir", "dict_path"}, writeKeys: []string{"artifact_dir", "out_dir"}},
	"fuzz_forge_corpus":                    {readKeys: []string{"project_dir", "seed_dir"}, writeKeys: []string{"out_dir", "corpus_dir"}},
	"fuzz_distill_corpus":                  {readKeys: []string{"binary", "corpus_dir"}, writeKeys: []string{"out_dir"}},
	"fuzz_coverage_bitmap":                 {readKeys: []string{"binary", "corpus_dir"}, writeKeys: []string{"out_json", "out_dir"}},
	"fuzz_cmp_mutate":                      {readKeys: []string{"binary", "seed_file"}, writeKeys: []string{"out_dir"}},
	"fuzz_grammar_extract":                 {readKeys: []string{"project_dir", "sample_dir"}, writeKeys: []string{"out_path", "dict_path"}},
	"fuzz_extract_dictionary":              {readKeys: []string{"project_dir", "sample_dir"}, writeKeys: []string{"out_path", "dict_path", "out_dict"}},
	"fuzz_grammar_gen":                     {readKeys: []string{"grammar_file"}, writeKeys: []string{"out_dir"}},
	"fuzz_protocol_daemon":                 {readKeys: []string{"binary", "corpus_dir"}, writeKeys: []string{"artifact_dir"}},
	"debugger_inspect_crash":               {readKeys: []string{"binary", "crash_file", "trace_file"}, writeKeys: []string{"out_json", "out_dir"}},
	"debugger_triage_binary":               {readKeys: []string{"binary", "crash_file", "trace_file", "payload"}, writeKeys: []string{"out_json", "out_dir"}},
	"concolic_solve":                       {readKeys: []string{"binary", "seed_file", "project_dir"}, writeKeys: []string{"out_dir", "out_json"}},
	"forge_concolic_solve_path":            {readKeys: []string{"binary", "seed_file", "project_dir", "corpus_dir"}, writeKeys: []string{"out_dir", "out_json"}},
	"forge_build_exploit":                  {readKeys: []string{"binary", "crash_file"}, writeKeys: []string{"out_path", "out_dir"}},
	"forge_synthesize_pov":                 {readKeys: []string{"binary", "crash_file", "project_dir"}, writeKeys: []string{"out_path", "out_dir"}},
	"forge_verify_pov":                     {readKeys: []string{"binary", "pov_file", "script_path"}, writeKeys: []string{"out_dir"}},
	"forge_synthesize_exploit_layout":      {readKeys: []string{"binary", "pov_file", "script_path"}, writeKeys: []string{"out_dir", "out_path"}},
	"cli_ingest_scan_output":               {readKeys: []string{"file_path"}},
	"forge_check_mitigations":      {readKeys: []string{"binary"}},
	"report_export_sarif":          {readKeys: []string{"input_json", "source_dir"}, writeKeys: []string{"out_path", "out_file"}},
	"report_generate":              {readKeys: []string{"work_dir", "evidence_dir"}, writeKeys: []string{"out_path", "out_file", "out_dir"}},
	"report_bounty_submit":         {readKeys: []string{"evidence_dir"}, writeKeys: []string{"out_path"}},
	"web_rscan":                    {readKeys: []string{"target_file", "cookies_file", "storage_state", "cookies"}, writeKeys: []string{"out_dir", "out_json", "output"}},
	"web_crawl_spa":                {readKeys: []string{"storage_state", "cookies"}, writeKeys: []string{"out_json", "out_dir"}},
	"web_crawl_state_graph":        {readKeys: []string{"storage_state", "cookies"}, writeKeys: []string{"out_json", "out_dir"}},
	"sandbox_verify_pov":           {readKeys: []string{"target_binary", "pov_script", "script_path", "repo_path", "binary"}},
	"sandbox_verify_deterministic_pov": {readKeys: []string{"target_binary", "pov_script", "script_path", "repo_path", "binary"}},
	"web_test_auth_matrix":         {readKeys: []string{"endpoints_json", "cookies", "storage_state"}, writeKeys: []string{"out_json", "out_dir"}},
	"api_ingest_surface":           {readKeys: []string{"contract_path", "traffic_path", "urls_path"}, writeKeys: []string{"out_dir"}},
	"api_synthesize_viable_harness": {readKeys: []string{"surface_path"}, writeKeys: []string{"out_dir"}},
	"api_fuzz_start_daemon":        {readKeys: []string{"harness_path"}, writeKeys: []string{"out_dir"}},
	"api_fuzz_triage_anomaly":      {readKeys: []string{"harness_path"}},
	"web_pw_bridge":                {readKeys: []string{"storage_state"}, writeKeys: []string{"save_state", "out_path"}},
	"patch_diff":                   {readKeys: []string{"repo_path", "repo_dir", "project_dir", "file_path"}},
	"patch_variants":               {readKeys: []string{"repo_path", "repo_dir", "project_dir", "diff_file"}},
	"patch_semantic_diff":          {readKeys: []string{"repo_path", "repo_dir", "project_dir", "old_dir", "new_dir", "old_apk", "new_apk", "old_manifest", "new_manifest", "file_path"}, writeKeys: []string{"out_json", "out_dir"}},
	"patch_watch_manage":           {readKeys: []string{"local_path", "repo_path"}},
	"patch_draft_exploits":         {readKeys: []string{"diff_file", "repo_path", "project_dir"}, writeKeys: []string{"out_dir", "out_json"}},
	"target_version_recon":         {readKeys: []string{"apk_path", "manifest_path", "project_dir"}},
	"patch_execute_loop":           {readKeys: []string{"draft_file", "out_dir"}, writeKeys: []string{"out_dir"}},
	"patch_resolve_upstream_diff":  {readKeys: []string{"old_file", "new_file"}},
	"post_exploit_handoff":         {readKeys: []string{"artifact_path"}, writeKeys: []string{"out_dir"}},
	"mobile_apk_audit":             {readKeys: []string{"apk_path"}, writeKeys: []string{"out_dir"}},
	"mobile_frida_hook":             {readKeys: []string{"apk_path"}, writeKeys: []string{"out_dir"}},
	"mobile_device_manage":         {readKeys: []string{"apk_path"}},
	"mobile_dynamic_crawl_and_fuzz": {readKeys: []string{"apk_path"}, writeKeys: []string{"out_dir"}},
	"ext_acquire_and_audit":        {readKeys: []string{"source"}, writeKeys: []string{"out_dir"}},
	"ext_dynamic_probe":            {readKeys: []string{"ext_dir"}},
	"ext_craft_ipc_fuzz":           {readKeys: []string{"ext_dir"}},
	"smart_contract_audit":         {readKeys: []string{"project_dir"}},
	"hexstrike_cloud_iac_trivy":    {readKeys: []string{"target_path"}},
	"hexstrike_binary_forensics":   {readKeys: []string{"binary_path"}},
	"hexstrike_subdomain_osint":    {readKeys: []string{"target_path"}},
	"hexstrike_cred_audit":         {readKeys: []string{"hash_file", "wordlist"}},
	"hexstrike_c2_msf":             {writeKeys: []string{"out_file", "out_dir"}},
	"miniapp_unpack":               {readKeys: []string{"pkg_path"}, writeKeys: []string{"out_dir"}},
	"miniapp_audit":                {readKeys: []string{"source_dir", "dir"}},
}

// ValidateToolCall validates raw tool JSON parameters against this PathPolicy confinement boundary.
func (p PathPolicy) ValidateToolCall(toolName string, rawInput json.RawMessage) (string, bool) {
	return p.validateToolCall(toolName, rawInput)
}

func (p PathPolicy) validateToolCall(toolName string, rawInput json.RawMessage) (string, bool) {
	if innerTool, innerInput, ok := unwrapDeferredToolCall(toolName, rawInput); ok {
		return p.validateToolCall(innerTool, innerInput)
	}

	var inMap map[string]any
	_ = json.Unmarshal(rawInput, &inMap)

	var writePaths []string
	var readPaths []string

	switch toolName {
	case "Bash", "job_start", "shell_open", "shell_send":
		cmdStr := extractShellText(inMap)
		if reason, blocked := CheckSensitiveCommandText(cmdStr, p.DeniedPaths); blocked {
			return reason, true
		}
		return "", false
	default:
		if spec, ok := toolPathRules[toolName]; ok {
			for _, k := range spec.readKeys {
				if fp, _ := inMap[k].(string); fp != "" {
					readPaths = append(readPaths, fp)
				}
			}
			for _, k := range spec.writeKeys {
				if fp, _ := inMap[k].(string); fp != "" {
					writePaths = append(writePaths, fp)
				}
			}
		} else {
			// Generic inspection for mcp__*, custom_* or unmapped extension tools taking path/command arguments
			if cmdStr := extractShellText(inMap); cmdStr != "" {
				if reason, blocked := CheckSensitiveCommandText(cmdStr, p.DeniedPaths); blocked {
					return reason, true
				}
			}
			readKeySet := map[string]bool{
				"path": true, "file_path": true, "script_path": true, "source_file": true,
				"trace_file": true, "crash_dir": true, "project_dir": true, "storage_state": true,
				"target_binary": true, "pov_script": true, "repo_path": true, "endpoints_json": true,
				"cookies": true, "apk_path": true, "binary": true, "binary_path": true,
				"image": true, "target_path": true, "wordlist": true, "memory_file": true,
				"cover_file": true, "project_file": true, "config_file": true, "directory": true,
				"dir": true, "filename": true, "input_file": true, "hash_file": true,
			}
			writeKeySet := map[string]bool{
				"out_dir": true, "out_path": true, "out_json": true, "output_file": true,
				"output_path": true, "output_dir": true, "log_file": true, "save_state": true, "destination": true,
			}
			var collectPaths func(v any, depth int)
			collectPaths = func(v any, depth int) {
				if depth > 8 || v == nil {
					return
				}
				switch val := v.(type) {
				case []any:
					for _, item := range val {
						collectPaths(item, depth+1)
					}
				case map[string]any:
					for k, rawVal := range val {
						lk := strings.ToLower(strings.TrimSpace(k))
						if readKeySet[lk] {
							if fp, ok := rawVal.(string); ok && fp != "" {
								readPaths = append(readPaths, fp)
							} else if arr, ok := rawVal.([]any); ok {
								for _, it := range arr {
									if fp, ok := it.(string); ok && fp != "" {
										readPaths = append(readPaths, fp)
									}
								}
							}
						} else if writeKeySet[lk] {
							if fp, ok := rawVal.(string); ok && fp != "" {
								writePaths = append(writePaths, fp)
							}
						} else {
							switch rawVal.(type) {
							case map[string]any, []any:
								collectPaths(rawVal, depth+1)
							}
						}
					}
				}
			}
			collectPaths(inMap, 0)
		}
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

	checkSet := func(paths []string, baseDir string, isWrite bool) (string, bool) {
		for _, rawPath := range paths {
			if reason, blocked := p.ValidatePath(rawPath, baseDir, isWrite); blocked {
				return reason, true
			}
		}
		return "", false
	}

	if reason, blocked := checkSet(writePaths, writeBase, true); blocked {
		return reason, true
	}
	if reason, blocked := checkSet(readPaths, readBase, false); blocked {
		return reason, true
	}
	return "", false
}

// IsUnsafePartialOrRootedPath reports whether raw uses a Windows drive-relative
// form ("C:foo") or a non-absolute slash/backslash-rooted form ("\foo" or
// non-absolute POSIX "/foo" on Windows) that bypasses naive Join/Abs checks.
func IsUnsafePartialOrRootedPath(raw string) bool {
	cleaned := strings.TrimSpace(raw)
	if len(cleaned) >= 2 && ((cleaned[0] >= 'a' && cleaned[0] <= 'z') || (cleaned[0] >= 'A' && cleaned[0] <= 'Z')) && cleaned[1] == ':' {
		if len(cleaned) == 2 || (cleaned[2] != '\\' && cleaned[2] != '/') {
			return true
		}
	}
	if (strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "\\")) && !filepath.IsAbs(cleaned) {
		return true
	}
	return false
}

// ValidatePath checks a single candidate read/write path against DeniedPaths,
// AllowedWriteRoots/AllowedReadRoots, and IsolatedParents using <=1 EvalSymlinks syscall.
func (p PathPolicy) ValidatePath(rawPath, baseDir string, isWrite bool) (string, bool) {
	if IsUnsafePartialOrRootedPath(rawPath) {
		return fmt.Sprintf("拒绝使用不安全的驱动器相对或根相对路径: %s", rawPath), true
	}
	envRe := reProcEnviron
	if p.AllowTargetShadowAudit {
		envRe = reProcEnvironNoShadow
	}
	if envRe.MatchString(rawPath) {
		return fmt.Sprintf("拒绝访问受保护的系统凭据/套接字路径: %s", rawPath), true
	}
	cp := p.compiled
	if !cp.matches(p) {
		cp = buildCompiledPathPolicy(p)
	}
	roots := cp.readRoots
	rawRoots := p.AllowedReadRoots
	if isWrite {
		roots = cp.writeRoots
		rawRoots = p.AllowedWriteRoots
	}
	if baseDir == "" {
		if len(p.AllowedWriteRoots) > 0 {
			baseDir = p.AllowedWriteRoots[0]
		} else if !isWrite && len(p.AllowedReadRoots) > 0 {
			baseDir = p.AllowedReadRoots[0]
		}
	}

	cand := rawPath
	if !filepath.IsAbs(cand) && baseDir != "" {
		cand = filepath.Join(baseDir, cand)
	}
	absCand, err := filepath.Abs(cand)
	if err != nil {
		absCand = filepath.Clean(cand)
	}
	_, statErr := os.Lstat(absCand)
	exists := statErr == nil
	realCand := absCand
	if rerr := error(nil); exists {
		if resolved, rerr2 := filepath.EvalSymlinks(absCand); rerr2 == nil {
			realCand = resolved
		} else {
			_ = rerr
		}
	} else {
		// Still resolve parent symlinks if existing parent dir is a symlink.
		if parentResolved, perr := filepath.EvalSymlinks(filepath.Dir(absCand)); perr == nil {
			realCand = filepath.Join(parentResolved, filepath.Base(absCand))
		}
	}

	if blocked, reason := cp.matchesDeniedCanonical(rawPath, absCand, realCand); blocked {
		return reason, true
	}
	if len(rawRoots) > 0 && !cp.pathWithinAnyCanonical(rawPath, cand, absCand, realCand, exists, roots, isWrite) {
		if isWrite {
			return fmt.Sprintf("写入路径 %q 超出当前任务工作区沙箱限制", rawPath), true
		}
		return fmt.Sprintf("读取路径 %q 超出授权工作区与只读技能目录范围", rawPath), true
	}
	return "", false
}

func (cp *compiledPathPolicy) matchesDeniedCanonical(rawPath, absCand, realCand string) (bool, string) {
	slashReal := strings.ToLower(filepath.ToSlash(realCand))
	slashAbs := strings.ToLower(filepath.ToSlash(absCand))
	baseReal := filepath.Base(realCand)
	for _, d := range cp.denied {
		if !d.isAbs {
			if d.posixSeg {
				if strings.HasSuffix(slashReal, d.slashLower) || strings.Contains(slashReal, d.slashLower+"/") ||
					strings.HasSuffix(slashAbs, d.slashLower) || strings.Contains(slashAbs, d.slashLower+"/") {
					return true, fmt.Sprintf("拒绝访问平台密钥/敏感配置路径: %s", rawPath)
				}
				continue
			}
			// Only block bare relative filename when candidate ends with /<name> (or is in root),
			// not arbitrary target project subtrees containing unrelated filenames.
			if strings.HasSuffix(slashReal, "/"+d.slashLower) || strings.EqualFold(baseReal, d.raw) {
				return true, fmt.Sprintf("拒绝访问平台密钥/敏感配置路径: %s", rawPath)
			}
			continue
		}
		if pathWithinCleanBase(d.abs, realCand) || pathWithinCleanBase(d.abs, absCand) {
			return true, fmt.Sprintf("拒绝访问平台密钥/敏感配置路径: %s", rawPath)
		}
	}
	return false, ""
}

func (cp *compiledPathPolicy) pathWithinAnyCanonical(rawPath, cand, absCand, realCand string, exists bool, roots []canonicalRoot, _ bool) bool {
	for _, root := range roots {
		if cp.isBroadAncestorCanonical(root, absCand, realCand, exists) {
			continue
		}
		if _, err := sandbox.ResolveConfinedPath(root.raw, cand, false); err == nil {
			if exists {
				if _, existErr := sandbox.ResolveConfinedPath(root.raw, cand, true); existErr != nil {
					continue
				}
			}
			return true
		}
	}
	return false
}

func (cp *compiledPathPolicy) isBroadAncestorCanonical(root canonicalRoot, absLexCand, realCand string, candExists bool) bool {
	if len(cp.isolatedParents) == 0 {
		return false
	}
	for _, ip := range cp.isolatedParents {
		inLex := pathWithinCleanBase(ip.abs, absLexCand)
		inReal := candExists && pathWithinCleanBase(ip.real, realCand)
		if !inLex && !inReal {
			continue
		}
		// Reject root if root.real (or root.abs) is a strict ancestor of ip.real.
		rel, rerr := filepath.Rel(root.real, ip.real)
		if rerr == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// CheckSensitiveCommandText rejects shell commands attempting to inspect host secrets,
// process environments, JWT keys, canonical config.json, or host Docker sockets.
func CheckSensitiveCommandText(cmd string, deniedPaths []string) (string, bool) {
	if strings.TrimSpace(cmd) == "" {
		return "", false
	}
	if reProcEnviron.MatchString(cmd) {
		return "禁止在 Shell 命令中读取 /proc/*/environ、/etc/shadow 或 Docker Socket", true
	}
	// Strip URL tokens so normal web requests like `curl https://target.com/config.json` aren't flagged.
	cmdNoURLs := reURLContext.ReplaceAllString(cmd, " ")
	lower := strings.ReplaceAll(strings.ToLower(cmdNoURLs), "\\", "/")
	for _, d := range deniedPaths {
		dl := strings.ToLower(filepath.ToSlash(d))
		if dl != "" && strings.Contains(lower, dl) {
			return fmt.Sprintf("禁止在 Shell 命令中访问平台敏感路径 %s", d), true
		}
	}
	if reSecretFiles.MatchString(cmdNoURLs) {
		return "禁止访问平台 JWT 签名密钥或控制面配置文件", true
	}
	if matches := reConfigJSONToken.FindAllStringSubmatch(cmdNoURLs, -1); len(matches) > 0 {
		cfgCanonical := strings.ToLower(filepath.ToSlash(filepath.Clean(config.Path())))
		for _, m := range matches {
			tok := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(m[1])), "\\", "/")
			// Block bare config.json / ./config.json / /config.json / canonical control-plane config path;
			// allow target project paths like ./src/config.json or target_repo/config.json.
			if tok == "config.json" || tok == "./config.json" || tok == "/config.json" ||
				(cfgCanonical != "" && (tok == cfgCanonical || strings.HasSuffix(tok, "/"+filepath.Base(cfgCanonical)) && strings.Contains(tok, cfgCanonical))) {
				return "禁止访问平台 JWT 签名密钥或控制面配置文件", true
			}
		}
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
