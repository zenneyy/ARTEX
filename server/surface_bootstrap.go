package server

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// CrossDomainSurfacePlan holds deterministic local & scoped attack-surface hints discovered at task startup.
type CrossDomainSurfacePlan struct {
	MobileTargets    []agent.CRSMobileTarget
	ExtensionTargets []agent.CRSExtensionTarget
	CloudSurfaces    []agent.CRSCloudSurface
	Endpoints        []agent.CRSSeedEndpoint
	TechHints        []agent.CRSTechFingerprint
	RepoWatchURLs    []string
}

var (
	reHTTPURLText        = regexp.MustCompile(`https?://[^\s"'<>)\]]+`)
	reGitHubRepoURL      = regexp.MustCompile(`^https://(?:github\.com|gitlab\.com)/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)`)
	reCloudBucketOrK8s   = regexp.MustCompile(`(?i)(s3://[a-z0-9.-]+|arn:aws:[a-z0-9-]+:[^:\s]*:\d*:[^\s]+|[a-z0-9.-]+\.(?:s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|blob\.core\.windows\.net|storage\.googleapis\.com|eks\.[a-z0-9-]+\.amazonaws\.com|azmk8s\.io))`)
	reOpenAPIorSchemaURL = regexp.MustCompile(`(?i)(/openapi(?:\.json|\.yaml|\.yml)|/swagger(?:\.json|\.yaml|\.yml)|/v[23]/api-docs|/graphql)`)
)

// ScanCrossDomainSurfaceHints deterministically extracts Web/API/Cloud/K8s/Android hints from
// task text and local uploaded task files (zero external HTTP probing at startup).
func ScanCrossDomainSurfaceHints(text string, uploadDir string) CrossDomainSurfacePlan {
	var plan CrossDomainSurfacePlan
	seenMobile := map[string]bool{}
	seenExt := map[string]bool{}
	seenCloud := map[string]bool{}
	seenEP := map[string]bool{}
	seenTech := map[string]bool{}
	seenRepo := map[string]bool{}

	addMobile := func(m agent.CRSMobileTarget) {
		k := strings.ToLower(m.Path + "|" + m.URL)
		if k == "|" || seenMobile[k] {
			return
		}
		seenMobile[k] = true
		plan.MobileTargets = append(plan.MobileTargets, m)
	}
	addExtension := func(e agent.CRSExtensionTarget) {
		k := strings.ToLower(e.Path + "|" + e.URL)
		if k == "|" || seenExt[k] {
			return
		}
		seenExt[k] = true
		plan.ExtensionTargets = append(plan.ExtensionTargets, e)
	}
	addCloud := func(c agent.CRSCloudSurface) {
		k := strings.ToLower(c.Kind + "|" + c.Target)
		if seenCloud[k] {
			return
		}
		seenCloud[k] = true
		plan.CloudSurfaces = append(plan.CloudSurfaces, c)
	}
	addEndpoint := func(e agent.CRSSeedEndpoint) {
		k := strings.ToLower(e.Method + "|" + e.URL)
		if seenEP[k] {
			return
		}
		seenEP[k] = true
		plan.Endpoints = append(plan.Endpoints, e)
	}
	addTech := func(tf agent.CRSTechFingerprint) {
		k := strings.ToLower(tf.Target + "|" + tf.Tech + "|" + tf.Version)
		if seenTech[k] {
			return
		}
		seenTech[k] = true
		plan.TechHints = append(plan.TechHints, tf)
	}

	for _, rawURL := range reHTTPURLText.FindAllString(text, 40) {
		uClean := strings.TrimRight(rawURL, ".,;:")
		low := strings.ToLower(uClean)
		lowPath := low
		if qIdx := strings.IndexAny(lowPath, "?#"); qIdx > 0 {
			lowPath = lowPath[:qIdx]
		}
		if strings.HasSuffix(lowPath, ".apk") || strings.HasSuffix(lowPath, ".aab") || strings.HasSuffix(lowPath, ".xapk") || strings.HasSuffix(lowPath, ".apkm") {
			addMobile(agent.CRSMobileTarget{URL: uClean, Source: "task_context_url"})
		} else if playPkg := agent.ExtractPlayStorePackageID(uClean); playPkg != "" {
			addMobile(agent.CRSMobileTarget{URL: uClean, Package: playPkg, Source: "task_playstore_url"})
		}
		if strings.HasSuffix(lowPath, ".crx") || strings.HasSuffix(lowPath, ".xpi") ||
			strings.Contains(low, "chromewebstore.google.com/") ||
			strings.Contains(low, "chrome.google.com/webstore/") ||
			strings.Contains(low, "microsoftedge.microsoft.com/addons/") ||
			strings.Contains(low, "addons.mozilla.org/") {
			srcTag := "task_extension_url"
			if strings.Contains(low, "chromewebstore.google.com/") || strings.Contains(low, "chrome.google.com/webstore/") ||
				strings.Contains(low, "microsoftedge.microsoft.com/addons/") || strings.Contains(low, "addons.mozilla.org/") {
				srcTag = "task_extension_store_url"
			}
			addExtension(agent.CRSExtensionTarget{URL: uClean, Source: srcTag})
		}
		if reOpenAPIorSchemaURL.MatchString(low) {
			addEndpoint(agent.CRSSeedEndpoint{Method: "GET", URL: uClean, Source: "surface_bootstrap_schema"})
			addTech(agent.CRSTechFingerprint{Target: uClean, Tech: "openapi"})
		}
		if m := reGitHubRepoURL.FindStringSubmatch(uClean); len(m) == 2 {
			repoURL := "https://" + strings.TrimPrefix(m[0], "https://")
			if !seenRepo[repoURL] {
				seenRepo[repoURL] = true
				plan.RepoWatchURLs = append(plan.RepoWatchURLs, repoURL)
				addTech(agent.CRSTechFingerprint{Target: repoURL, Tech: m[1]})
			}
		}
		if parsed, err := url.Parse(uClean); err == nil {
			if parsed.Port() == "6443" || parsed.Port() == "10250" || strings.Contains(low, ".eks.") || strings.Contains(low, ".azmk8s.io") || strings.Contains(low, "kube") {
				addCloud(agent.CRSCloudSurface{Kind: "k8s", Target: uClean, Provider: "k8s", Source: "task_context"})
			}
		}
	}

	for _, cm := range reCloudBucketOrK8s.FindAllString(text, 25) {
		low := strings.ToLower(cm)
		switch {
		case strings.Contains(low, "eks") || strings.Contains(low, "azmk8s.io"):
			addCloud(agent.CRSCloudSurface{Kind: "k8s", Target: cm, Provider: "k8s", Source: "task_context"})
		case strings.HasPrefix(low, "arn:aws:"):
			addCloud(agent.CRSCloudSurface{Kind: "iam", Target: cm, Provider: "aws", Source: "task_context"})
		case strings.Contains(low, "blob.core.windows.net"):
			addCloud(agent.CRSCloudSurface{Kind: "storage", Target: cm, Provider: "azure", Source: "task_context"})
		case strings.Contains(low, "storage.googleapis.com"):
			addCloud(agent.CRSCloudSurface{Kind: "storage", Target: cm, Provider: "gcp", Source: "task_context"})
		default:
			addCloud(agent.CRSCloudSurface{Kind: "storage", Target: cm, Provider: "aws", Source: "task_context"})
		}
	}

	if strings.TrimSpace(uploadDir) != "" {
		entries, err := os.ReadDir(uploadDir)
		if err == nil {
			count := 0
			for _, ent := range entries {
				if count >= 200 {
					break
				}
				if ent.IsDir() {
					continue
				}
				count++
				name := ent.Name()
				low := strings.ToLower(name)
				full := filepath.Join(uploadDir, name)
				switch {
				case strings.HasSuffix(low, ".apk") || strings.HasSuffix(low, ".aab") || strings.HasSuffix(low, ".xapk") || strings.HasSuffix(low, ".apkm"):
					addMobile(agent.CRSMobileTarget{Path: full, Source: "task_upload"})
				case strings.HasSuffix(low, ".crx") || strings.HasSuffix(low, ".xpi"):
					addExtension(agent.CRSExtensionTarget{Path: full, Name: name, Source: "task_upload"})
				case strings.Contains(low, "openapi") || strings.Contains(low, "swagger") ||
					strings.HasSuffix(low, ".graphql") || strings.HasSuffix(low, ".gql") || strings.HasSuffix(low, ".proto"):
					addTech(agent.CRSTechFingerprint{Target: full, Tech: "api_schema"})
				case strings.Contains(low, "kubeconfig") || strings.Contains(low, "helm") ||
					strings.Contains(low, "k8s") || strings.HasSuffix(low, ".tf") || strings.HasSuffix(low, ".tfvars"):
					prov := "cloud_iac"
					kind := "cloud_iac"
					if strings.Contains(low, "kube") || strings.Contains(low, "k8s") || strings.Contains(low, "helm") {
						prov = "k8s"
						kind = "k8s"
					}
					addCloud(agent.CRSCloudSurface{Kind: kind, Target: full, Provider: prov, Detail: "uploaded manifest", Source: "task_upload"})
				case (strings.HasSuffix(low, ".yaml") || strings.HasSuffix(low, ".yml")) && count <= 50:
					if head, rerr := readFileHead(full, 4096); rerr == nil && len(head) > 0 {
						snippet := string(head)
						if strings.Contains(snippet, "openapi:") || strings.Contains(snippet, "swagger:") {
							addTech(agent.CRSTechFingerprint{Target: full, Tech: "openapi"})
						} else if strings.Contains(snippet, "apiVersion:") && strings.Contains(snippet, "kind:") {
							addCloud(agent.CRSCloudSurface{Kind: "k8s", Target: full, Provider: "k8s", Detail: "kubernetes yaml manifest", Source: "task_upload"})
						}
					}
				}
			}
		}
	}
	return plan
}

func minIntBootstrap(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func readFileHead(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

// BootstrapTaskCrossDomainSurfaces runs once on Engine.Run to populate CRSRuntime queues
// and ExplorationStore facts for uploaded/scoped Android APKs, API schemas, Cloud/K8s, and Patch repos.
func BootstrapTaskCrossDomainSurfaces(ctx context.Context, t *Task, workDir string, pg *db.DB, ps *db.PrimitiveStore) CrossDomainSurfacePlan {
	if t == nil {
		return CrossDomainSurfacePlan{}
	}
	taskIDInt, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskIDInt <= 0 {
		return CrossDomainSurfacePlan{}
	}
	uploadDir := ""
	if strings.TrimSpace(workDir) != "" {
		uploadDir = filepath.Join(workDir, "tasks", fmt.Sprintf("%d", taskIDInt), "uploads")
	}
	plan := ScanCrossDomainSurfaceHints(t.Description+"\n"+t.Goal, uploadDir)
	rt := agent.PeekTaskCRSRuntime(taskIDInt)
	if rt == nil {
		rt = agent.GetTaskCRSRuntime(taskIDInt, ps)
	}

	se := rt
	isScopedURL := func(raw string) bool {
		if t.Guard == nil || t.Guard.ScopeEngine() == nil {
			return true
		}
		return t.Guard.ScopeEngine().CheckTarget(ctx, raw) == nil
	}

	queuedMobile, queuedExt, queuedCloud, queuedEP := 0, 0, 0, 0
	for _, mt := range plan.MobileTargets {
		if mt.URL != "" && mt.Source != "task_playstore_url" && !isScopedURL(mt.URL) {
			continue
		}
		if se != nil && se.QueueMobileTarget(mt) {
			queuedMobile++
		}
	}
	for _, et := range plan.ExtensionTargets {
		if et.URL != "" && et.Source != "task_extension_store_url" && !isScopedURL(et.URL) {
			continue
		}
		if se != nil && se.QueueExtensionTarget(et) {
			queuedExt++
		}
	}
	for _, cs := range plan.CloudSurfaces {
		if (strings.HasPrefix(cs.Target, "http://") || strings.HasPrefix(cs.Target, "https://")) && !isScopedURL(cs.Target) {
			continue
		}
		if se != nil && se.QueueCloudSurface(cs) {
			queuedCloud++
		}
	}
	for _, ep := range plan.Endpoints {
		if ep.URL != "" && !isScopedURL(ep.URL) {
			continue
		}
		if se != nil && se.QueueEndpoint(ep) {
			queuedEP++
		}
	}
	for _, th := range plan.TechHints {
		if se != nil {
			se.RecordTechFingerprint(th)
		}
	}

	if pg != nil && pg.DB != nil {
		pw := db.NewPatchWatchStore(pg)
		if len(plan.TechHints) > 0 {
			for idx, th := range plan.TechHints {
				if idx >= 15 || strings.TrimSpace(th.Tech) == "" {
					continue
				}
				eco := "web"
				if th.Tech == "openapi" || th.Tech == "api_schema" {
					eco = "api_schema"
				}
				_ = pw.UpsertTechSBOM(ctx, db.AssetTechSBOM{
					TaskID:      taskIDInt,
					Domain:      th.Target,
					Ecosystem:   eco,
					Product:     th.Tech,
					Version:     th.Version,
					SourceProbe: "surface_bootstrap",
					PatchStatus: "unknown",
				})
			}
		}
		if len(plan.RepoWatchURLs) > 0 {
			existing, _ := pw.ListWatchSources(ctx, taskIDInt, false)
			seenURL := map[string]bool{}
			for _, s := range existing {
				seenURL[s.TargetURLOrRef] = true
			}
			for _, repoURL := range plan.RepoWatchURLs {
				if seenURL[repoURL] {
					continue
				}
				_, _ = pw.CreateWatchSource(ctx, db.PatchWatchSource{
					TaskID:          taskIDInt,
					DomainKind:      "git_repo",
					SourceType:      "git",
					Name:            "auto:" + strings.TrimPrefix(repoURL, "https://"),
					TargetURLOrRef:  repoURL,
					PollIntervalSec: 3600,
					Enabled:         true,
					AutoDraft:       true,
				})
			}
		}
	}

	var mobilePaths []string
	for _, mt := range plan.MobileTargets {
		if mt.Path != "" {
			mobilePaths = append(mobilePaths, mt.Path)
		}
	}
	var extRefs []string
	for _, et := range plan.ExtensionTargets {
		if et.Path != "" {
			extRefs = append(extRefs, et.Path)
		} else if et.URL != "" {
			extRefs = append(extRefs, et.URL)
		}
	}
	dualAPKReady := len(mobilePaths) >= 2
	if t.Store != nil && (queuedMobile > 0 || queuedExt > 0 || queuedCloud > 0 || queuedEP > 0 || len(plan.RepoWatchURLs) > 0) {
		summary := fmt.Sprintf("【跨领域启动引导】检测到任务预设攻击面：mobile_apk=%d，browser_ext=%d，cloud_k8s=%d，api_schema=%d，upstream_repo=%d —— 已自动入队 CRSRuntime；请优先调度对应 specialist 执行 mobile_apk_audit / ext_acquire_and_audit + ext_dynamic_probe / cloud_audit_surface / k8s_surface_audit / api_fuzz_start_daemon / target_version_recon + patch_resolve_upstream_diff。",
			queuedMobile, queuedExt, queuedCloud, queuedEP, len(plan.RepoWatchURLs))
		if dualAPKReady {
			summary += fmt.Sprintf(" 检测到双版本 APK/AAB（%s vs %s），可直接调用 patch_resolve_upstream_diff(old_file=..., new_file=..., domain_kind=\"android_apk\") 比对 AndroidManifest 暴露面回归。", filepath.Base(mobilePaths[0]), filepath.Base(mobilePaths[1]))
		}
		_, _ = t.Store.AddNode("fact", map[string]any{
			"kind":                "surface_bootstrap",
			"summary":             summary,
			"mobile_targets":      queuedMobile,
			"mobile_paths":        mobilePaths,
			"browser_extensions":  queuedExt,
			"extension_refs":      extRefs,
			"dual_apk_diff_ready": dualAPKReady,
			"cloud_surfaces":      queuedCloud,
			"api_endpoints":       queuedEP,
			"upstream_repos":      plan.RepoWatchURLs,
			"recommended_next":    []string{"mobile_apk_audit", "ext_acquire_and_audit", "ext_dynamic_probe", "cloud_audit_surface", "k8s_surface_audit", "target_version_recon", "patch_resolve_upstream_diff", "api_fuzz_start_daemon"},
		}, 0, "done", "surface_bootstrap", nil)
	}
	return plan
}
