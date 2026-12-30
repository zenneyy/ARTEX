package agent

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	maxUpstreamPatchBytes   = 512 << 10 // 512 KiB patch cap
	maxUpstreamArchiveBytes = 15 << 20  // 15 MiB archive download cap
	maxExtractedTreeBytes   = 40 << 20  // 40 MiB uncompressed safety cap
	maxExtractedTreeFiles   = 1500
	upstreamHTTPTimeout     = 12 * time.Second
)

var (
	reGitHubCommitURL  = regexp.MustCompile(`^/([^/]+)/([^/]+)/commit/([0-9a-fA-F]{7,64})/?$`)
	reGitHubPullURL    = regexp.MustCompile(`^/([^/]+)/([^/]+)/pull/(\d+)(?:/files)?/?$`)
	reGitHubCompareURL = regexp.MustCompile(`^/([^/]+)/([^/]+)/compare/([^\s?#]+)$`)
	reGitLabCommitURL  = regexp.MustCompile(`^/(.+?)/-/commit/([0-9a-fA-F]{7,64})/?$`)
	reGitLabMRURL      = regexp.MustCompile(`^/(.+?)/-/merge_requests/(\d+)/?$`)
	reGitLabCompareURL = regexp.MustCompile(`^/(.+?)/-/compare/([^\s?#]+)$`)
	reBitbucketCommit  = regexp.MustCompile(`^/([^/]+)/([^/]+)/commits/([0-9a-fA-F]{7,64})/?$`)
	reWPChangesetURL   = regexp.MustCompile(`^/changeset/(\d+)/?$`)
	rePackageSlugSafe  = regexp.MustCompile(`^[A-Za-z0-9._/@-]+$`)
)

// normalizeUpstreamPatchURL validates and converts commit, PR, compare, or changeset URLs
// under strictly allowlisted public source/patch hosts into raw downloadable .patch/.diff URLs.
func normalizeUpstreamPatchURL(raw string) (patchURL string, sourceKind string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return "", "", false
	}
	host := strings.ToLower(u.Hostname())
	p := strings.TrimSpace(u.Path)
	switch host {
	case "github.com":
		if strings.HasSuffix(p, ".patch") || strings.HasSuffix(p, ".diff") {
			u.RawQuery = ""
			u.Fragment = ""
			return u.String(), "github_patch", true
		}
		if m := reGitHubCommitURL.FindStringSubmatch(p); len(m) == 4 {
			return fmt.Sprintf("https://github.com/%s/%s/commit/%s.patch", m[1], m[2], m[3]), "github_commit", true
		}
		if m := reGitHubPullURL.FindStringSubmatch(p); len(m) == 4 {
			return fmt.Sprintf("https://github.com/%s/%s/pull/%s.patch", m[1], m[2], m[3]), "github_pull", true
		}
		if m := reGitHubCompareURL.FindStringSubmatch(p); len(m) == 4 {
			return fmt.Sprintf("https://github.com/%s/%s/compare/%s.diff", m[1], m[2], m[3]), "github_compare", true
		}
	case "gitlab.com":
		if strings.HasSuffix(p, ".patch") || strings.HasSuffix(p, ".diff") {
			u.RawQuery = ""
			u.Fragment = ""
			return u.String(), "gitlab_patch", true
		}
		if m := reGitLabCommitURL.FindStringSubmatch(p); len(m) == 3 {
			return fmt.Sprintf("https://gitlab.com/%s/-/commit/%s.patch", m[1], m[2]), "gitlab_commit", true
		}
		if m := reGitLabMRURL.FindStringSubmatch(p); len(m) == 3 {
			return fmt.Sprintf("https://gitlab.com/%s/-/merge_requests/%s.patch", m[1], m[2]), "gitlab_mr", true
		}
		if m := reGitLabCompareURL.FindStringSubmatch(p); len(m) == 3 {
			return fmt.Sprintf("https://gitlab.com/%s/-/compare/%s.diff", m[1], m[2]), "gitlab_compare", true
		}
	case "bitbucket.org":
		if strings.HasSuffix(p, "/raw") || strings.HasSuffix(p, ".diff") || strings.HasSuffix(p, ".patch") {
			u.RawQuery = ""
			u.Fragment = ""
			return u.String(), "bitbucket_patch", true
		}
		if m := reBitbucketCommit.FindStringSubmatch(p); len(m) == 4 {
			return fmt.Sprintf("https://bitbucket.org/%s/%s/commits/%s/raw", m[1], m[2], m[3]), "bitbucket_commit", true
		}
	case "plugins.trac.wordpress.org":
		if reWPChangesetURL.MatchString(p) {
			q := u.Query()
			q.Set("format", "diff")
			u.RawQuery = q.Encode()
			u.Fragment = ""
			return u.String(), "wp_trac_changeset", true
		}
		if strings.Contains(u.RawQuery, "format=diff") || strings.HasSuffix(p, ".diff") || strings.HasSuffix(p, ".patch") {
			u.Fragment = ""
			return u.String(), "wp_trac_diff", true
		}
	}
	return "", "", false
}

// ExtractPatchRefCandidates filters and normalizes CVE reference URLs into downloadable security patch URLs.
func ExtractPatchRefCandidates(refs []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, r := range refs {
		norm, _, ok := normalizeUpstreamPatchURL(r)
		if !ok || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
		if len(out) >= 12 {
			break
		}
	}
	return out
}

func isAllowedPatchDiffFile(relPath string) bool {
	low := strings.ToLower(filepath.ToSlash(relPath))
	if strings.HasPrefix(low, "node_modules/") || strings.Contains(low, "/node_modules/") ||
		strings.HasPrefix(low, "vendor/") || strings.Contains(low, "/vendor/") ||
		strings.HasPrefix(low, ".git/") || strings.Contains(low, "/.git/") ||
		strings.HasSuffix(low, ".min.js") || strings.HasSuffix(low, ".min.css") {
		return false
	}
	base := filepath.Base(low)
	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || base == "cmakelists.txt" {
		return true
	}
	switch strings.ToLower(filepath.Ext(low)) {
	case ".php", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".go", ".java", ".kt", ".rb", ".rs", ".c", ".cpp", ".h", ".tf", ".hcl", ".smali", ".yaml", ".yml", ".json", ".xml", ".sql",
		".cs", ".swift", ".sh", ".dockerfile", ".ejs", ".jsp", ".aspx", ".cmake":
		return true
	default:
		return false
	}
}

func safeCleanArchiveRel(name string) (string, bool) {
	if strings.ContainsRune(name, 0) {
		return "", false
	}
	slash := strings.ReplaceAll(strings.TrimSpace(name), "\\", "/")
	if strings.HasPrefix(slash, "/") {
		return "", false
	}
	cleaned := filepath.Clean(filepath.FromSlash(slash))
	if cleaned == "" || cleaned == "." || filepath.IsAbs(cleaned) || filepath.VolumeName(cleaned) != "" ||
		strings.HasPrefix(cleaned, "..") || strings.Contains(filepath.ToSlash(cleaned), "/../") {
		return "", false
	}
	return filepath.ToSlash(cleaned), true
}

func isResolvedSubpath(realRoot, candidatePath string) bool {
	realCand, err := filepath.EvalSymlinks(candidatePath)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(realRoot, realCand)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func safeExtractZipBytes(zipBytes []byte, destDir string) (int, error) {
	r, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return 0, err
	}
	realDest, rerr := filepath.EvalSymlinks(destDir)
	if rerr != nil {
		realDest = filepath.Clean(destDir)
	}
	var totalBytes int64
	written := 0
	for _, f := range r.File {
		if written >= maxExtractedTreeFiles {
			break
		}
		if f.FileInfo().IsDir() || (f.Mode()&os.ModeSymlink != 0) || (f.FileInfo().Mode()&os.ModeSymlink != 0) {
			continue
		}
		rel, ok := safeCleanArchiveRel(f.Name)
		if !ok || !isAllowedPatchDiffFile(rel) {
			continue
		}
		target := filepath.Join(destDir, filepath.FromSlash(rel))
		if !strings.HasPrefix(filepath.Clean(target)+string(os.PathSeparator), filepath.Clean(destDir)+string(os.PathSeparator)) {
			continue
		}
		if f.UncompressedSize64 > 2<<20 || totalBytes+int64(f.UncompressedSize64) > maxExtractedTreeBytes {
			continue
		}
		rc, oerr := f.Open()
		if oerr != nil {
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(rc, (2<<20)+1))
		_ = rc.Close()
		if rerr != nil {
			continue
		}
		if int64(len(data)) > 2<<20 || totalBytes+int64(len(data)) > maxExtractedTreeBytes {
			continue
		}
		parentDir := filepath.Dir(target)
		if err := os.MkdirAll(parentDir, 0o750); err != nil {
			continue
		}
		if !isResolvedSubpath(realDest, parentDir) {
			continue
		}
		if lfi, lerr := os.Lstat(target); lerr == nil && lfi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := os.WriteFile(target, data, 0o640); err == nil {
			totalBytes += int64(len(data))
			written++
		}
	}
	return written, nil
}

func safeExtractTarGzBytes(tgzBytes []byte, destDir string) (int, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(tgzBytes))
	if err != nil {
		return 0, err
	}
	defer gzr.Close()
	realDest, rerr := filepath.EvalSymlinks(destDir)
	if rerr != nil {
		realDest = filepath.Clean(destDir)
	}
	tr := tar.NewReader(gzr)
	var totalBytes int64
	written := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return written, err
		}
		if written >= maxExtractedTreeFiles {
			break
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		rel, ok := safeCleanArchiveRel(hdr.Name)
		if !ok || !isAllowedPatchDiffFile(rel) {
			continue
		}
		if hdr.Size < 0 || hdr.Size > 2<<20 || totalBytes+hdr.Size > maxExtractedTreeBytes {
			continue
		}
		target := filepath.Join(destDir, filepath.FromSlash(rel))
		if !strings.HasPrefix(filepath.Clean(target)+string(os.PathSeparator), filepath.Clean(destDir)+string(os.PathSeparator)) {
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(tr, (2<<20)+1))
		if rerr != nil {
			continue
		}
		if int64(len(data)) > 2<<20 || totalBytes+int64(len(data)) > maxExtractedTreeBytes {
			continue
		}
		parentDir := filepath.Dir(target)
		if err := os.MkdirAll(parentDir, 0o750); err != nil {
			continue
		}
		if !isResolvedSubpath(realDest, parentDir) {
			continue
		}
		if lfi, lerr := os.Lstat(target); lerr == nil && lfi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := os.WriteFile(target, data, 0o640); err == nil {
			totalBytes += int64(len(data))
			written++
		}
	}
	return written, nil
}

// collectNormalizedTreeFiles strips a single shared top-level archive folder (e.g. "package/", "plugin-slug/")
// so diffs compare identical relative paths cleanly.
func collectNormalizedTreeFiles(rootDir string) map[string]string {
	realRoot, rerr := filepath.EvalSymlinks(rootDir)
	if rerr != nil {
		realRoot = filepath.Clean(rootDir)
	}
	rawPaths := make(map[string]string)
	_ = filepath.WalkDir(rootDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !isResolvedSubpath(realRoot, path) {
			return nil
		}
		rel, rerr := filepath.Rel(rootDir, path)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if isAllowedPatchDiffFile(relSlash) {
			rawPaths[relSlash] = path
		}
		return nil
	})
	topSegs := map[string]bool{}
	for rel := range rawPaths {
		if seg, _, has := strings.Cut(rel, "/"); has && seg != "" {
			topSegs[seg] = true
		} else {
			topSegs[""] = true
		}
	}
	stripPrefix := ""
	if len(topSegs) == 1 {
		for seg := range topSegs {
			if seg != "" {
				stripPrefix = seg + "/"
			}
		}
	}
	out := make(map[string]string, len(rawPaths))
	for rel, full := range rawPaths {
		norm := strings.TrimPrefix(rel, stripPrefix)
		out[norm] = full
	}
	return out
}

// buildCompactUnifiedDiff produces a valid 3-line-context unified diff for modified/added/removed files
// purely in Go so Tier 2 & Tier 3 comparisons have zero external diff binary requirements.
func buildCompactUnifiedDiff(relPath, oldText, newText string) string {
	oldNorm := strings.ReplaceAll(oldText, "\r\n", "\n")
	newNorm := strings.ReplaceAll(newText, "\r\n", "\n")
	if oldNorm == newNorm {
		return ""
	}
	oldLines := strings.Split(oldNorm, "\n")
	newLines := strings.Split(newNorm, "\n")
	if len(oldLines) > 0 && oldLines[len(oldLines)-1] == "" {
		oldLines = oldLines[:len(oldLines)-1]
	}
	if len(newLines) > 0 && newLines[len(newLines)-1] == "" {
		newLines = newLines[:len(newLines)-1]
	}
	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(oldLines)-prefix && suffix < len(newLines)-prefix &&
		oldLines[len(oldLines)-1-suffix] == newLines[len(newLines)-1-suffix] {
		suffix++
	}

	const ctxLines = 3
	ctxBeforeStart := prefix - ctxLines
	if ctxBeforeStart < 0 {
		ctxBeforeStart = 0
	}
	oldChangeEnd := len(oldLines) - suffix
	newChangeEnd := len(newLines) - suffix
	ctxAfterEndOld := oldChangeEnd + ctxLines
	if ctxAfterEndOld > len(oldLines) {
		ctxAfterEndOld = len(oldLines)
	}
	ctxAfterEndNew := newChangeEnd + ctxLines
	if ctxAfterEndNew > len(newLines) {
		ctxAfterEndNew = len(newLines)
	}

	oldSpan := ctxAfterEndOld - ctxBeforeStart
	newSpan := ctxAfterEndNew - ctxBeforeStart
	oldStart := ctxBeforeStart + 1
	newStart := ctxBeforeStart + 1
	if oldSpan == 0 {
		oldStart = ctxBeforeStart
	}
	if newSpan == 0 {
		newStart = ctxBeforeStart
	}

	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", relPath, relPath)
	fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", oldStart, oldSpan, newStart, newSpan)
	for i := ctxBeforeStart; i < prefix; i++ {
		b.WriteByte(' ')
		b.WriteString(oldLines[i])
		b.WriteByte('\n')
	}
	for i := prefix; i < oldChangeEnd; i++ {
		b.WriteByte('-')
		b.WriteString(oldLines[i])
		b.WriteByte('\n')
	}
	for i := prefix; i < newChangeEnd; i++ {
		b.WriteByte('+')
		b.WriteString(newLines[i])
		b.WriteByte('\n')
	}
	for i := oldChangeEnd; i < ctxAfterEndOld; i++ {
		b.WriteByte(' ')
		b.WriteString(oldLines[i])
		b.WriteByte('\n')
	}
	return b.String()
}

func diffSourceTrees(oldDir, newDir string, maxBytes int) string {
	diff, _, _ := diffSourceTreesWithMeta(oldDir, newDir, maxBytes)
	return diff
}

func diffSourceTreesWithMeta(oldDir, newDir string, maxBytes int) (diff string, truncated bool, totalBytes int) {
	if maxBytes <= 0 {
		maxBytes = maxUpstreamPatchBytes
	}
	oldMap := collectNormalizedTreeFiles(oldDir)
	newMap := collectNormalizedTreeFiles(newDir)
	keySet := make(map[string]bool, len(oldMap)+len(newMap))
	for k := range oldMap {
		keySet[k] = true
	}
	for k := range newMap {
		keySet[k] = true
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out strings.Builder
	for _, rel := range keys {
		var oldText, newText string
		if p, ok := oldMap[rel]; ok {
			if raw, err := os.ReadFile(p); err == nil {
				oldText = string(raw)
			}
		}
		if p, ok := newMap[rel]; ok {
			if raw, err := os.ReadFile(p); err == nil {
				newText = string(raw)
			}
		}
		if oldText == newText {
			continue
		}
		hunk := buildCompactUnifiedDiff(rel, oldText, newText)
		if hunk == "" {
			continue
		}
		totalBytes += len(hunk)
		if truncated {
			continue
		}
		if out.Len()+len(hunk) > maxBytes {
			remain := maxBytes - out.Len()
			if remain > 64 || out.Len() == 0 {
				out.WriteString(truncateUTF8Bytes(hunk, remain))
			}
			truncated = true
			continue
		}
		out.WriteString(hunk)
	}
	return out.String(), truncated, totalBytes
}

func upstreamSafeHTTPClient(proxyURL ...string) *http.Client {
	tr := &http.Transport{
		DialContext:         sandbox.SSRFProtectedDialContext(true),
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if len(proxyURL) > 0 {
		if rawProxy := strings.TrimSpace(proxyURL[0]); rawProxy != "" && !strings.ContainsAny(rawProxy, " \t\r\n\x00") {
			if !strings.Contains(rawProxy, "://") {
				rawProxy = "http://" + rawProxy
			}
			if pu, perr := url.Parse(rawProxy); perr == nil && pu.Hostname() != "" {
				switch strings.ToLower(pu.Scheme) {
				case "http", "https", "socks5", "socks5h":
					tr.Proxy = http.ProxyURL(pu)
				}
			}
		}
	}
	return &http.Client{
		Timeout:   upstreamHTTPTimeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return fmt.Errorf("too many redirects")
			}
			if req == nil || req.URL == nil {
				return fmt.Errorf("invalid redirect request")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("non-https upstream redirect blocked")
			}
			if req.URL.User != nil {
				return fmt.Errorf("upstream redirect with embedded credentials blocked")
			}
			for _, prev := range via {
				if prev != nil && prev.URL != nil && !strings.EqualFold(req.URL.Hostname(), prev.URL.Hostname()) {
					req.Header.Del("Authorization")
					req.Header.Del("Cookie")
					req.Header.Del("Proxy-Authorization")
					break
				}
			}
			return sandbox.ValidateExternalURL(req.Context(), req.URL.String(), false, true)
		},
	}
}

func fetchAllowlistedBytes(ctx context.Context, cli *http.Client, rawURL string, maxBytes int64, allowHosts ...string) ([]byte, error) {
	data, _, _, err := fetchAllowlistedBytesWithMeta(ctx, cli, rawURL, maxBytes, allowHosts...)
	return data, err
}

func fetchAllowlistedBytesWithMeta(ctx context.Context, cli *http.Client, rawURL string, maxBytes int64, allowHosts ...string) ([]byte, bool, int64, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return nil, false, 0, fmt.Errorf("invalid https url")
	}
	host := strings.ToLower(u.Hostname())
	hostOK := false
	for _, ah := range allowHosts {
		if host == strings.ToLower(ah) {
			hostOK = true
			break
		}
	}
	if !hostOK {
		return nil, false, 0, fmt.Errorf("host %q not in allowlist", host)
	}
	if verr := sandbox.ValidateExternalURL(ctx, u.String(), false, true); verr != nil {
		return nil, false, 0, verr
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, false, 0, err
	}
	req.Header.Set("User-Agent", opsec.DefaultUserAgent)
	req.Header.Set("Accept", "application/json, text/plain, application/octet-stream, */*")
	if host == "github.com" || host == "api.github.com" {
		if ghTok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); ghTok != "" {
			req.Header.Set("Authorization", "Bearer "+ghTok)
		}
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, false, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false, 0, fmt.Errorf("upstream status %d for %s", resp.StatusCode, u.Host)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, false, 0, err
	}
	totalBytes := int64(len(data))
	truncated := false
	if totalBytes > maxBytes {
		truncated = true
		data = data[:maxBytes]
		extra, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 8<<20))
		totalBytes += extra
	}
	return data, truncated, totalBytes, nil
}

func resolveTier2RegistryArchives(ctx context.Context, cli *http.Client, ecosystem, pkgName, oldVer, newVer string) (oldArchive, newArchive []byte, isTarGz bool, resolvedOld, resolvedNew string, err error) {
	pkg := strings.TrimSpace(pkgName)
	if pkg == "" || !rePackageSlugSafe.MatchString(pkg) || strings.Contains(pkg, "..") {
		return nil, nil, false, "", "", fmt.Errorf("invalid package name %q", pkgName)
	}
	oldVer = strings.TrimPrefix(strings.TrimSpace(oldVer), "v")
	newVer = strings.TrimPrefix(strings.TrimSpace(newVer), "v")
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "wp_plugin", "wordpress":
		metaURL := fmt.Sprintf("https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=%s", url.QueryEscape(pkg))
		metaRaw, merr := fetchAllowlistedBytes(ctx, cli, metaURL, 2<<20, "api.wordpress.org")
		if merr != nil {
			return nil, nil, false, "", "", merr
		}
		var doc map[string]any
		if jerr := json.Unmarshal(metaRaw, &doc); jerr != nil {
			return nil, nil, false, "", "", jerr
		}
		versionsMap, _ := doc["versions"].(map[string]any)
		latestVer, _ := doc["version"].(string)
		if newVer == "" {
			newVer = strings.TrimSpace(latestVer)
		}
		if oldVer == "" || newVer == "" || strings.EqualFold(oldVer, newVer) {
			return nil, nil, false, oldVer, newVer, fmt.Errorf("need distinct old/new plugin versions (old=%q new=%q)", oldVer, newVer)
		}
		oldURL, _ := versionsMap[oldVer].(string)
		if oldURL == "" {
			oldURL = fmt.Sprintf("https://downloads.wordpress.org/plugin/%s.%s.zip", url.PathEscape(pkg), url.PathEscape(oldVer))
		}
		newURL, _ := versionsMap[newVer].(string)
		if newURL == "" {
			newURL = fmt.Sprintf("https://downloads.wordpress.org/plugin/%s.%s.zip", url.PathEscape(pkg), url.PathEscape(newVer))
		}
		ob, oerr := fetchAllowlistedBytes(ctx, cli, oldURL, maxUpstreamArchiveBytes, "downloads.wordpress.org")
		if oerr != nil {
			return nil, nil, false, oldVer, newVer, oerr
		}
		nb, nerr := fetchAllowlistedBytes(ctx, cli, newURL, maxUpstreamArchiveBytes, "downloads.wordpress.org")
		if nerr != nil {
			return nil, nil, false, oldVer, newVer, nerr
		}
		return ob, nb, false, oldVer, newVer, nil

	case "npm":
		escaped := strings.ReplaceAll(url.PathEscape(pkg), "%2F", "/")
		metaURL := "https://registry.npmjs.org/" + escaped
		metaRaw, merr := fetchAllowlistedBytes(ctx, cli, metaURL, 4<<20, "registry.npmjs.org")
		if merr != nil {
			return nil, nil, true, "", "", merr
		}
		var doc map[string]any
		if jerr := json.Unmarshal(metaRaw, &doc); jerr != nil {
			return nil, nil, true, "", "", jerr
		}
		if newVer == "" {
			if dt, ok := doc["dist-tags"].(map[string]any); ok {
				newVer, _ = dt["latest"].(string)
			}
		}
		if oldVer == "" || newVer == "" || strings.EqualFold(oldVer, newVer) {
			return nil, nil, true, oldVer, newVer, fmt.Errorf("need distinct old/new npm versions (old=%q new=%q)", oldVer, newVer)
		}
		vers, _ := doc["versions"].(map[string]any)
		getTarball := func(v string) string {
			vm, _ := vers[v].(map[string]any)
			dist, _ := vm["dist"].(map[string]any)
			tb, _ := dist["tarball"].(string)
			return tb
		}
		oldURL := getTarball(oldVer)
		newURL := getTarball(newVer)
		if oldURL == "" || newURL == "" {
			return nil, nil, true, oldVer, newVer, fmt.Errorf("tarball URL missing in npm metadata for %s@%s/%s", pkg, oldVer, newVer)
		}
		ob, oerr := fetchAllowlistedBytes(ctx, cli, oldURL, maxUpstreamArchiveBytes, "registry.npmjs.org")
		if oerr != nil {
			return nil, nil, true, oldVer, newVer, oerr
		}
		nb, nerr := fetchAllowlistedBytes(ctx, cli, newURL, maxUpstreamArchiveBytes, "registry.npmjs.org")
		if nerr != nil {
			return nil, nil, true, oldVer, newVer, nerr
		}
		return ob, nb, true, oldVer, newVer, nil

	case "pypi":
		metaURL := fmt.Sprintf("https://pypi.org/pypi/%s/json", url.PathEscape(pkg))
		metaRaw, merr := fetchAllowlistedBytes(ctx, cli, metaURL, 4<<20, "pypi.org")
		if merr != nil {
			return nil, nil, true, "", "", merr
		}
		var doc map[string]any
		if jerr := json.Unmarshal(metaRaw, &doc); jerr != nil {
			return nil, nil, true, "", "", jerr
		}
		if newVer == "" {
			if info, ok := doc["info"].(map[string]any); ok {
				newVer, _ = info["version"].(string)
			}
		}
		if oldVer == "" || newVer == "" || strings.EqualFold(oldVer, newVer) {
			return nil, nil, true, oldVer, newVer, fmt.Errorf("need distinct old/new pypi versions (old=%q new=%q)", oldVer, newVer)
		}
		releases, _ := doc["releases"].(map[string]any)
		findSource := func(v string) (dlURL string, isTgz bool) {
			arr, _ := releases[v].([]any)
			for _, item := range arr {
				m, _ := item.(map[string]any)
				u, _ := m["url"].(string)
				pt, _ := m["packagetype"].(string)
				if u != "" && pt == "sdist" && (strings.HasSuffix(u, ".tar.gz") || strings.HasSuffix(u, ".tgz")) {
					return u, true
				}
			}
			for _, item := range arr {
				m, _ := item.(map[string]any)
				u, _ := m["url"].(string)
				if strings.HasSuffix(u, ".whl") || strings.HasSuffix(u, ".zip") {
					return u, false
				}
			}
			return "", false
		}
		oldURL, oldTgz := findSource(oldVer)
		newURL, newTgz := findSource(newVer)
		if oldURL == "" || newURL == "" || oldTgz != newTgz {
			return nil, nil, true, oldVer, newVer, fmt.Errorf("matching pypi source archives unavailable for %s %s vs %s", pkg, oldVer, newVer)
		}
		ob, oerr := fetchAllowlistedBytes(ctx, cli, oldURL, maxUpstreamArchiveBytes, "files.pythonhosted.org")
		if oerr != nil {
			return nil, nil, oldTgz, oldVer, newVer, oerr
		}
		nb, nerr := fetchAllowlistedBytes(ctx, cli, newURL, maxUpstreamArchiveBytes, "files.pythonhosted.org")
		if nerr != nil {
			return nil, nil, newTgz, oldVer, newVer, nerr
		}
		return ob, nb, oldTgz, oldVer, newVer, nil

	case "composer", "packagist":
		if !strings.Contains(pkg, "/") {
			return nil, nil, false, oldVer, newVer, fmt.Errorf("composer package must be vendor/name, got %q", pkg)
		}
		metaURL := "https://repo.packagist.org/p2/" + strings.ToLower(pkg) + ".json"
		metaRaw, merr := fetchAllowlistedBytes(ctx, cli, metaURL, 4<<20, "repo.packagist.org")
		if merr != nil {
			return nil, nil, false, "", "", merr
		}
		var doc map[string]any
		if jerr := json.Unmarshal(metaRaw, &doc); jerr != nil {
			return nil, nil, false, "", "", jerr
		}
		pkgsMap, _ := doc["packages"].(map[string]any)
		entries, _ := pkgsMap[strings.ToLower(pkg)].([]any)
		findComposerDist := func(wantVer string) (string, string) {
			for _, item := range entries {
				m, _ := item.(map[string]any)
				v, _ := m["version"].(string)
				vn := strings.TrimPrefix(strings.TrimSpace(v), "v")
				if wantVer == "" || strings.EqualFold(vn, wantVer) || strings.EqualFold(v, wantVer) {
					dist, _ := m["dist"].(map[string]any)
					dl, _ := dist["url"].(string)
					if dl != "" && !strings.Contains(strings.ToLower(v), "dev") {
						return vn, dl
					}
				}
			}
			return "", ""
		}
		var newURL string
		if newVer == "" {
			newVer, newURL = findComposerDist("")
		} else {
			_, newURL = findComposerDist(newVer)
		}
		_, oldURL := findComposerDist(oldVer)
		if oldVer == "" || newVer == "" || strings.EqualFold(oldVer, newVer) || oldURL == "" || newURL == "" {
			return nil, nil, false, oldVer, newVer, fmt.Errorf("matching composer dist archives unavailable for %s %s vs %s", pkg, oldVer, newVer)
		}
		ob, oerr := fetchAllowlistedBytes(ctx, cli, oldURL, maxUpstreamArchiveBytes, "api.github.com", "codeload.github.com", "github.com", "gitlab.com")
		if oerr != nil {
			return nil, nil, false, oldVer, newVer, oerr
		}
		nb, nerr := fetchAllowlistedBytes(ctx, cli, newURL, maxUpstreamArchiveBytes, "api.github.com", "codeload.github.com", "github.com", "gitlab.com")
		if nerr != nil {
			return nil, nil, false, oldVer, newVer, nerr
		}
		return ob, nb, false, oldVer, newVer, nil

	case "maven":
		grp, art, hasColon := strings.Cut(pkg, ":")
		if !hasColon || grp == "" || art == "" {
			return nil, nil, false, oldVer, newVer, fmt.Errorf("maven coordinate must be groupId:artifactId, got %q", pkg)
		}
		basePath := strings.ReplaceAll(grp, ".", "/") + "/" + art
		if newVer == "" {
			metaURL := fmt.Sprintf("https://repo1.maven.org/maven2/%s/maven-metadata.xml", basePath)
			if metaRaw, merr := fetchAllowlistedBytes(ctx, cli, metaURL, 1<<20, "repo1.maven.org"); merr == nil {
				if lm := regexp.MustCompile(`<release>([^<]+)</release>`).FindSubmatch(metaRaw); len(lm) == 2 {
					newVer = strings.TrimSpace(string(lm[1]))
				} else if lm := regexp.MustCompile(`<latest>([^<]+)</latest>`).FindSubmatch(metaRaw); len(lm) == 2 {
					newVer = strings.TrimSpace(string(lm[1]))
				}
			}
		}
		if oldVer == "" || newVer == "" || strings.EqualFold(oldVer, newVer) {
			return nil, nil, false, oldVer, newVer, fmt.Errorf("need distinct old/new maven versions (old=%q new=%q)", oldVer, newVer)
		}
		oldURL := fmt.Sprintf("https://repo1.maven.org/maven2/%s/%s/%s-%s-sources.jar", basePath, url.PathEscape(oldVer), url.PathEscape(art), url.PathEscape(oldVer))
		newURL := fmt.Sprintf("https://repo1.maven.org/maven2/%s/%s/%s-%s-sources.jar", basePath, url.PathEscape(newVer), url.PathEscape(art), url.PathEscape(newVer))
		ob, oerr := fetchAllowlistedBytes(ctx, cli, oldURL, maxUpstreamArchiveBytes, "repo1.maven.org")
		if oerr != nil {
			return nil, nil, false, oldVer, newVer, oerr
		}
		nb, nerr := fetchAllowlistedBytes(ctx, cli, newURL, maxUpstreamArchiveBytes, "repo1.maven.org")
		if nerr != nil {
			return nil, nil, false, oldVer, newVer, nerr
		}
		return ob, nb, false, oldVer, newVer, nil

	case "gomod":
		escapedMod := escapeGoModPath(pkg)
		if newVer == "" {
			if latestRaw, lerr := fetchAllowlistedBytes(ctx, cli, fmt.Sprintf("https://proxy.golang.org/%s/@latest", escapedMod), 512<<10, "proxy.golang.org"); lerr == nil {
				var info struct {
					Version string `json:"Version"`
				}
				if json.Unmarshal(latestRaw, &info) == nil && info.Version != "" {
					newVer = strings.TrimPrefix(strings.TrimSpace(info.Version), "v")
				}
			}
		}
		if oldVer == "" || newVer == "" || strings.EqualFold(oldVer, newVer) {
			return nil, nil, false, oldVer, newVer, fmt.Errorf("need distinct old/new gomod versions (old=%q new=%q)", oldVer, newVer)
		}
		oldTag, newTag := "v"+oldVer, "v"+newVer
		oldURL := fmt.Sprintf("https://proxy.golang.org/%s/@v/%s.zip", escapedMod, url.PathEscape(oldTag))
		newURL := fmt.Sprintf("https://proxy.golang.org/%s/@v/%s.zip", escapedMod, url.PathEscape(newTag))
		ob, oerr := fetchAllowlistedBytes(ctx, cli, oldURL, maxUpstreamArchiveBytes, "proxy.golang.org")
		if oerr != nil {
			return nil, nil, false, oldTag, newTag, oerr
		}
		nb, nerr := fetchAllowlistedBytes(ctx, cli, newURL, maxUpstreamArchiveBytes, "proxy.golang.org")
		if nerr != nil {
			return nil, nil, false, oldTag, newTag, nerr
		}
		return ob, nb, false, oldTag, newTag, nil

	case "cargo", "crates":
		metaURL := fmt.Sprintf("https://crates.io/api/v1/crates/%s", url.PathEscape(pkg))
		if newVer == "" {
			if metaRaw, merr := fetchAllowlistedBytes(ctx, cli, metaURL, 2<<20, "crates.io"); merr == nil {
				var doc struct {
					Crate struct {
						MaxStable string `json:"max_stable_version"`
						Newest    string `json:"newest_version"`
					} `json:"crate"`
				}
				if json.Unmarshal(metaRaw, &doc) == nil {
					newVer = doc.Crate.MaxStable
					if newVer == "" {
						newVer = doc.Crate.Newest
					}
				}
			}
		}
		if oldVer == "" || newVer == "" || strings.EqualFold(oldVer, newVer) {
			return nil, nil, true, oldVer, newVer, fmt.Errorf("need distinct old/new crate versions (old=%q new=%q)", oldVer, newVer)
		}
		oldURL := fmt.Sprintf("https://static.crates.io/crates/%s/%s-%s.crate", url.PathEscape(pkg), url.PathEscape(pkg), url.PathEscape(oldVer))
		newURL := fmt.Sprintf("https://static.crates.io/crates/%s/%s-%s.crate", url.PathEscape(pkg), url.PathEscape(pkg), url.PathEscape(newVer))
		ob, oerr := fetchAllowlistedBytes(ctx, cli, oldURL, maxUpstreamArchiveBytes, "static.crates.io")
		if oerr != nil {
			return nil, nil, true, oldVer, newVer, oerr
		}
		nb, nerr := fetchAllowlistedBytes(ctx, cli, newURL, maxUpstreamArchiveBytes, "static.crates.io")
		if nerr != nil {
			return nil, nil, true, oldVer, newVer, nerr
		}
		return ob, nb, true, oldVer, newVer, nil

	default:
		return nil, nil, false, oldVer, newVer, fmt.Errorf("unsupported Tier 2 registry ecosystem: %s", ecosystem)
	}
}

func escapeGoModPath(mod string) string {
	var b strings.Builder
	for i := 0; i < len(mod); i++ {
		c := mod[i]
		if c >= 'A' && c <= 'Z' {
			b.WriteByte('!')
			b.WriteByte(c + ('a' - 'A'))
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// FetchRegistryWatchSnapshot polls an upstream package registry or browser extension store,
// computing an immutable version/digest snapshot and extracting a unified diff when prevVer != newVer.
func FetchRegistryWatchSnapshot(ctx context.Context, cli *http.Client, ecosystem, pkgOrRef, prevVer string) (versionLabel, digest, diffText string, manifest map[string]any, err error) {
	if cli == nil {
		cli = upstreamSafeHTTPClient()
	}
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	pkg := strings.TrimSpace(pkgOrRef)
	prevVer = strings.TrimPrefix(strings.TrimSpace(prevVer), "v")
	if pkg == "" {
		return "", "", "", nil, fmt.Errorf("registry watch target_url_or_ref is required")
	}

	var latestVer, distMeta string
	switch eco {
	case "wp_plugin", "wordpress":
		if !rePackageSlugSafe.MatchString(pkg) {
			return "", "", "", nil, fmt.Errorf("invalid wp_plugin slug %q", pkg)
		}
		metaURL := fmt.Sprintf("https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=%s", url.QueryEscape(pkg))
		metaRaw, merr := fetchAllowlistedBytes(ctx, cli, metaURL, 2<<20, "api.wordpress.org")
		if merr != nil {
			return "", "", "", nil, merr
		}
		var doc map[string]any
		if jerr := json.Unmarshal(metaRaw, &doc); jerr != nil {
			return "", "", "", nil, jerr
		}
		latestVer, _ = doc["version"].(string)
		distMeta, _ = doc["download_link"].(string)
	case "npm":
		if !rePackageSlugSafe.MatchString(pkg) {
			return "", "", "", nil, fmt.Errorf("invalid npm package %q", pkg)
		}
		escaped := strings.ReplaceAll(url.PathEscape(pkg), "%2F", "/")
		metaURL := "https://registry.npmjs.org/" + escaped
		metaRaw, merr := fetchAllowlistedBytes(ctx, cli, metaURL, 4<<20, "registry.npmjs.org")
		if merr != nil {
			return "", "", "", nil, merr
		}
		var doc map[string]any
		if jerr := json.Unmarshal(metaRaw, &doc); jerr != nil {
			return "", "", "", nil, jerr
		}
		if dt, ok := doc["dist-tags"].(map[string]any); ok {
			latestVer, _ = dt["latest"].(string)
		}
		if vers, ok := doc["versions"].(map[string]any); ok && latestVer != "" {
			if vm, ok := vers[latestVer].(map[string]any); ok {
				if dist, ok := vm["dist"].(map[string]any); ok {
					distMeta, _ = dist["integrity"].(string)
					if distMeta == "" {
						distMeta, _ = dist["shasum"].(string)
					}
				}
			}
		}
	case "pypi":
		if !rePackageSlugSafe.MatchString(pkg) {
			return "", "", "", nil, fmt.Errorf("invalid pypi package %q", pkg)
		}
		metaURL := fmt.Sprintf("https://pypi.org/pypi/%s/json", url.PathEscape(pkg))
		metaRaw, merr := fetchAllowlistedBytes(ctx, cli, metaURL, 4<<20, "pypi.org")
		if merr != nil {
			return "", "", "", nil, merr
		}
		var doc map[string]any
		if jerr := json.Unmarshal(metaRaw, &doc); jerr != nil {
			return "", "", "", nil, jerr
		}
		if info, ok := doc["info"].(map[string]any); ok {
			latestVer, _ = info["version"].(string)
		}
		distMeta = latestVer
	case "composer", "packagist":
		if !rePackageSlugSafe.MatchString(pkg) || !strings.Contains(pkg, "/") {
			return "", "", "", nil, fmt.Errorf("invalid composer package %q", pkg)
		}
		metaURL := "https://repo.packagist.org/p2/" + strings.ToLower(pkg) + ".json"
		metaRaw, merr := fetchAllowlistedBytes(ctx, cli, metaURL, 4<<20, "repo.packagist.org")
		if merr != nil {
			return "", "", "", nil, merr
		}
		var doc map[string]any
		if jerr := json.Unmarshal(metaRaw, &doc); jerr != nil {
			return "", "", "", nil, jerr
		}
		if pkgsMap, ok := doc["packages"].(map[string]any); ok {
			if entries, ok := pkgsMap[strings.ToLower(pkg)].([]any); ok {
				for _, item := range entries {
					m, _ := item.(map[string]any)
					v, _ := m["version"].(string)
					if v != "" && !strings.Contains(strings.ToLower(v), "dev") {
						latestVer = strings.TrimPrefix(strings.TrimSpace(v), "v")
						if dist, ok := m["dist"].(map[string]any); ok {
							distMeta, _ = dist["shasum"].(string)
							if distMeta == "" {
								distMeta, _ = dist["reference"].(string)
							}
						}
						break
					}
				}
			}
		}
	case "maven":
		grp, art, hasColon := strings.Cut(pkg, ":")
		if !hasColon || grp == "" || art == "" {
			return "", "", "", nil, fmt.Errorf("maven coordinate must be groupId:artifactId, got %q", pkg)
		}
		basePath := strings.ReplaceAll(grp, ".", "/") + "/" + art
		metaURL := fmt.Sprintf("https://repo1.maven.org/maven2/%s/maven-metadata.xml", basePath)
		metaRaw, merr := fetchAllowlistedBytes(ctx, cli, metaURL, 1<<20, "repo1.maven.org")
		if merr != nil {
			return "", "", "", nil, merr
		}
		if lm := regexp.MustCompile(`<release>([^<]+)</release>`).FindSubmatch(metaRaw); len(lm) == 2 {
			latestVer = strings.TrimSpace(string(lm[1]))
		} else if lm := regexp.MustCompile(`<latest>([^<]+)</latest>`).FindSubmatch(metaRaw); len(lm) == 2 {
			latestVer = strings.TrimSpace(string(lm[1]))
		}
		sum := sha256.Sum256(metaRaw)
		distMeta = hex.EncodeToString(sum[:8])
	case "gomod":
		escapedMod := escapeGoModPath(pkg)
		latestRaw, lerr := fetchAllowlistedBytes(ctx, cli, fmt.Sprintf("https://proxy.golang.org/%s/@latest", escapedMod), 512<<10, "proxy.golang.org")
		if lerr != nil {
			return "", "", "", nil, lerr
		}
		var info struct {
			Version string `json:"Version"`
			Time    string `json:"Time"`
		}
		if jerr := json.Unmarshal(latestRaw, &info); jerr != nil {
			return "", "", "", nil, jerr
		}
		latestVer = strings.TrimPrefix(strings.TrimSpace(info.Version), "v")
		distMeta = info.Time
	case "cargo", "crates":
		if !rePackageSlugSafe.MatchString(pkg) {
			return "", "", "", nil, fmt.Errorf("invalid cargo crate %q", pkg)
		}
		metaURL := fmt.Sprintf("https://crates.io/api/v1/crates/%s", url.PathEscape(pkg))
		metaRaw, merr := fetchAllowlistedBytes(ctx, cli, metaURL, 2<<20, "crates.io")
		if merr != nil {
			return "", "", "", nil, merr
		}
		var doc struct {
			Crate struct {
				MaxStable string `json:"max_stable_version"`
				Newest    string `json:"newest_version"`
			} `json:"crate"`
		}
		if jerr := json.Unmarshal(metaRaw, &doc); jerr != nil {
			return "", "", "", nil, jerr
		}
		latestVer = doc.Crate.MaxStable
		if latestVer == "" {
			latestVer = doc.Crate.Newest
		}
		distMeta = latestVer
	default:
		return "", "", "", nil, fmt.Errorf("unsupported registry ecosystem %q", ecosystem)
	}

	latestVer = strings.TrimPrefix(strings.TrimSpace(latestVer), "v")
	if latestVer == "" {
		return "", "", "", nil, fmt.Errorf("empty latest version returned for %s:%s", eco, pkg)
	}
	versionLabel = latestVer
	dSum := sha256.Sum256([]byte(eco + "|" + pkg + "|" + latestVer + "|" + distMeta))
	digest = "sha256:" + hex.EncodeToString(dSum[:])

	var diffTruncated bool
	var totalDiffBytes int
	if prevVer != "" && !strings.EqualFold(prevVer, latestVer) {
		ob, nb, isTgz, _, _, rerr := resolveTier2RegistryArchives(ctx, cli, eco, pkg, prevVer, latestVer)
		if rerr == nil && len(ob) > 0 && len(nb) > 0 {
			tmpRoot, terr := os.MkdirTemp("", "artex_regwatch_*")
			if terr == nil {
				defer os.RemoveAll(tmpRoot)
				oldDir := filepath.Join(tmpRoot, "old")
				newDir := filepath.Join(tmpRoot, "new")
				_ = os.MkdirAll(oldDir, 0o750)
				_ = os.MkdirAll(newDir, 0o750)
				if isTgz {
					_, _ = safeExtractTarGzBytes(ob, oldDir)
					_, _ = safeExtractTarGzBytes(nb, newDir)
				} else {
					_, _ = safeExtractZipBytes(ob, oldDir)
					_, _ = safeExtractZipBytes(nb, newDir)
				}
				diffText, diffTruncated, totalDiffBytes = diffSourceTreesWithMeta(oldDir, newDir, maxUpstreamPatchBytes)
			}
		}
	}
	if totalDiffBytes == 0 && len(diffText) > 0 {
		totalDiffBytes = len(diffText)
	}
	manifest = map[string]any{
		"ecosystem":   eco,
		"package":     pkg,
		"version":     versionLabel,
		"dist_meta":   distMeta,
		"diff_bytes":  len(diffText),
		"bytes_shown": len(diffText),
		"total_bytes": totalDiffBytes,
		"truncated":   diffTruncated,
		"preview":     diffText,
	}
	return versionLabel, digest, diffText, manifest, nil
}

func readTier3ArtifactFile(t *ToolSet, rawPath string) (content string, isAPK bool, err error) {
	if t == nil {
		return "", false, fmt.Errorf("nil ToolSet")
	}
	resolved, rerr := t.codeAuditResolve(strings.TrimSpace(rawPath))
	if rerr != nil {
		return "", false, rerr
	}
	fi, serr := os.Stat(resolved)
	if serr != nil {
		return "", false, serr
	}
	if fi.IsDir() {
		return "", false, fmt.Errorf("artifact path %q is a directory", filepath.Base(resolved))
	}
	low := strings.ToLower(resolved)
	if strings.HasSuffix(low, ".crx") || strings.HasSuffix(low, ".xpi") {
		if fi.Size() > 30<<20 {
			return "", false, fmt.Errorf("extension archive exceeds 30 MiB limit")
		}
		rawBytes, oerr := os.ReadFile(resolved)
		if oerr != nil {
			return "", false, oerr
		}
		zipBytes := rawBytes
		if strings.HasPrefix(string(rawBytes), "Cr24") {
			if idx := bytes.Index(rawBytes, []byte("PK\x03\x04")); idx > 0 {
				zipBytes = rawBytes[idx:]
			} else {
				return "", false, fmt.Errorf("invalid CRX archive: ZIP payload signature missing")
			}
		}
		zr, zerr := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
		if zerr != nil {
			return "", false, fmt.Errorf("open extension archive: %w", zerr)
		}
		var rootManifest, nestedManifest string
		var scriptNames []string
		for _, f := range zr.File {
			if f.FileInfo().IsDir() || (f.Mode()&os.ModeSymlink != 0) || (f.FileInfo().Mode()&os.ModeSymlink != 0) {
				continue
			}
			relName, ok := safeCleanArchiveRel(f.Name)
			if !ok {
				continue
			}
			if strings.EqualFold(relName, "manifest.json") || strings.EqualFold(filepath.Base(relName), "manifest.json") {
				if f.UncompressedSize64 > 512<<10 {
					continue
				}
				if rc, errOpen := f.Open(); errOpen == nil {
					mBytes, _ := io.ReadAll(io.LimitReader(rc, 512<<10))
					_ = rc.Close()
					if strings.EqualFold(relName, "manifest.json") && rootManifest == "" {
						rootManifest = string(mBytes)
					} else if nestedManifest == "" {
						nestedManifest = string(mBytes)
					}
				}
			} else if (strings.HasSuffix(strings.ToLower(relName), ".js") || strings.HasSuffix(strings.ToLower(relName), ".mjs")) && len(scriptNames) < 500 {
				scriptNames = append(scriptNames, relName)
			}
		}
		manifestContent := rootManifest
		if manifestContent == "" {
			manifestContent = nestedManifest
		}
		if manifestContent == "" {
			return "", false, fmt.Errorf("manifest.json not found in %s", filepath.Base(resolved))
		}
		var sb strings.Builder
		sb.WriteString(manifestContent)
		sb.WriteByte('\n')
		if len(scriptNames) > 0 {
			sort.Strings(scriptNames)
			sb.WriteString("\n// extension_scripts: " + strings.Join(scriptNames, ", ") + "\n")
		}
		return sb.String(), false, nil
	}
	if strings.HasSuffix(low, ".apk") || strings.HasSuffix(low, ".aab") {
		if fi.Size() > 30<<20 {
			return "", true, fmt.Errorf("APK/AAB file exceeds 30 MiB limit")
		}
		zr, zerr := zip.OpenReader(resolved)
		if zerr != nil {
			return "", true, fmt.Errorf("open APK/AAB archive: %w", zerr)
		}
		defer zr.Close()
		for _, f := range zr.File {
			if f.FileInfo().IsDir() || (f.Mode()&os.ModeSymlink != 0) || (f.FileInfo().Mode()&os.ModeSymlink != 0) {
				continue
			}
			if strings.EqualFold(filepath.Base(f.Name), "AndroidManifest.xml") {
				rc, oerr := f.Open()
				if oerr != nil {
					return "", true, oerr
				}
				raw, _ := io.ReadAll(io.LimitReader(rc, 2<<20))
				_ = rc.Close()
				if bytes.Contains(raw, []byte("<manifest")) {
					return string(raw), true, nil
				}
				if decodedXML, aerr := decodeBinaryAndroidAXML(raw); aerr == nil && strings.Contains(decodedXML, "<manifest") {
					return decodedXML, true, nil
				}
				// Fallback if AXML chunk header is absent or severely corrupted: extract readable ASCII tokens.
				var sb strings.Builder
				lastNewline := true
				for i := 0; i < len(raw); i++ {
					b := raw[i]
					if b >= 32 && b < 127 {
						sb.WriteByte(b)
						lastNewline = false
					} else if !lastNewline {
						sb.WriteByte('\n')
						lastNewline = true
					}
				}
				return sb.String(), true, nil
			}
		}
		return "", true, fmt.Errorf("AndroidManifest.xml not found in %s", filepath.Base(resolved))
	}
	if fi.Size() > 4<<20 {
		return "", false, fmt.Errorf("artifact file exceeds 4 MiB limit")
	}
	raw, err := os.ReadFile(resolved)
	if err != nil {
		return "", false, err
	}
	return string(raw), false, nil
}

// patchResolveUpstreamDiff implements the 3-Tier Signal-Triggered Patch Resolver:
//   - Tier 1: Direct commit/PR .patch/.diff URLs resolved from vulnintel CVE/GHSA references
//   - Tier 2: On-demand bounded registry tarball/zip diff fallback (wp_plugin | npm | pypi)
//   - Tier 3: Dual uploaded/local schema, IaC, manifest, or raw text comparison -> semantic_diff_engine.py
func (t *ToolSet) patchResolveUpstreamDiff() actool.CoreTool {
	return writeTool(
		"patch_resolve_upstream_diff",
		"【3层信号驱动补丁差异解析与跨版本漏洞还原器】基于组件版本/CVE/双版本上传包自动获取真实安全修复前后差异：Tier1 从 vulnintel 关联 CVE/GHSA 拉取公开安全补丁 .patch（GitHub/GitLab/Bitbucket/WP-Trac）；Tier2 仅在缺失 commit 时从允许的公开包仓库（wp_plugin/npm/pypi）按大小上限只读拉取新旧源码对比；Tier3 对比本地/上传的新旧 OpenAPI、IaC/K8s 或 Android Manifest，并自动写入 PatchDiffEvent 驱动 Draft A/B 与验证。",
		obj(map[string]any{
			"product":          str("组件/插件/包标识（如 contact-form-7、lodash、django、symfony/http-kernel、org.apache.logging.log4j:log4j-core、kubernetes）"),
			"ecosystem":        str("可选：wp_plugin | npm | pypi | composer | maven | gomod | cargo | git_repo | api_schema | cloud_iac | k8s | android_apk | browser_extension（默认 auto）"),
			"domain_kind":      str("可选：semantic_diff domain_kind（默认按 ecosystem 推断）"),
			"observed_version": str("可选：目标当前观测版本（old version）"),
			"fixed_version":    str("可选：已修复或对比新版号（new version，Tier2 缺省取官方最新稳定版）"),
			"cve_ids":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：关联 CVE 列表，用于 Tier1 自动提取 commit/PR .patch 引用"},
			"patch_urls":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：显式指定 allowlist 内的上游 commit/PR/diff URL"},
			"old_text":         str("可选（Tier3）：旧版文本（schema/IaC/manifest/JS）"),
			"new_text":         str("可选（Tier3）：新版文本（schema/IaC/manifest/JS）"),
			"old_file":         str("可选（Tier3）：任务目录或 uploads 内旧版文件路径（支持 .apk/.aab 自动提取 AndroidManifest.xml、.crx/.xpi 自动提取 manifest.json、OpenAPI/Swagger、K8s/IaC/JS 文件）"),
			"new_file":         str("可选（Tier3）：任务目录或 uploads 内新版文件路径（与 old_file 配对对比）"),
			"project_dir":      str("可选：本地完整源码根目录（用于 1-2 跳 caller/callee 调用链解析；省略时自动检测工作区源码）"),
			"target_base_url":  str("可选：当前测试目标 URL（用于把生成的 DiffEvent 与目标关联）"),
		}),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				Product         string   `json:"product"`
				Ecosystem       string   `json:"ecosystem"`
				DomainKind      string   `json:"domain_kind"`
				ObservedVersion string   `json:"observed_version"`
				FixedVersion    string   `json:"fixed_version"`
				CVEIDs          []string `json:"cve_ids"`
				PatchURLs       []string `json:"patch_urls"`
				OldText         string   `json:"old_text"`
				NewText         string   `json:"new_text"`
				OldFile         string   `json:"old_file"`
				NewFile         string   `json:"new_file"`
				ProjectDir      string   `json:"project_dir"`
				TargetBaseURL   string   `json:"target_base_url"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			if strings.TrimSpace(in.TargetBaseURL) != "" {
				if ok, reason := t.authorizeWebTarget(ctx, in.TargetBaseURL); !ok {
					return toolError("【范围安全拦截】" + reason), nil
				}
			}

			domain := strings.ToLower(strings.TrimSpace(in.DomainKind))
			eco := strings.ToLower(strings.TrimSpace(in.Ecosystem))
			if domain == "" {
				switch eco {
				case "wp_plugin", "wordpress":
					domain = "web_plugin"
				case "api_schema":
					domain = "api_schema"
				case "cloud_iac":
					domain = "cloud_iac"
				case "k8s":
					domain = "k8s"
				case "android_apk":
					domain = "android_apk"
				case "browser_extension":
					domain = "browser_extension"
				default:
					domain = "git_repo"
				}
			}
			if in.DomainKind == "" && (strings.HasSuffix(strings.ToLower(in.OldFile), ".crx") || strings.HasSuffix(strings.ToLower(in.OldFile), ".xpi") ||
				strings.HasSuffix(strings.ToLower(in.NewFile), ".crx") || strings.HasSuffix(strings.ToLower(in.NewFile), ".xpi")) {
				domain = "browser_extension"
			}

			var diffText, oldManifest, newManifest, oldSchema, newSchema, oldIaC, newIaC string
			var diffTruncated bool
			var totalDiffBytes int
			tierUsed := ""
			var patchSources []string

			// Tier 3 fast path if caller provided old_file/new_file OR inline old_text/new_text artifacts.
			if strings.TrimSpace(in.OldFile) != "" && strings.TrimSpace(in.NewFile) != "" {
				ot, oldAPK, oerr := readTier3ArtifactFile(t, in.OldFile)
				if oerr != nil {
					return toolErrorf("读取 old_file 失败: %v", oerr), nil
				}
				nt, newAPK, nerr := readTier3ArtifactFile(t, in.NewFile)
				if nerr != nil {
					return toolErrorf("读取 new_file 失败: %v", nerr), nil
				}
				in.OldText = ot
				in.NewText = nt
				if (oldAPK || newAPK) && in.DomainKind == "" {
					domain = "android_apk"
				}
				patchSources = append(patchSources, filepath.Base(in.OldFile)+" -> "+filepath.Base(in.NewFile))
			}
			if strings.TrimSpace(in.OldText) != "" && strings.TrimSpace(in.NewText) != "" {
				tierUsed = "tier3_artifact_diff"
				switch domain {
				case "android_apk":
					oldManifest, newManifest = in.OldText, in.NewText
				case "api_schema":
					oldSchema, newSchema = in.OldText, in.NewText
				case "cloud_iac", "k8s":
					oldIaC, newIaC = in.OldText, in.NewText
				default:
					label := strings.TrimSpace(in.Product)
					if label == "" {
						label = domain
					}
					fullDiff := buildCompactUnifiedDiff(label, in.OldText, in.NewText)
					totalDiffBytes = len(fullDiff)
					if totalDiffBytes > maxUpstreamPatchBytes {
						diffText = truncateUTF8Bytes(fullDiff, maxUpstreamPatchBytes)
						diffTruncated = true
					} else {
						diffText = fullDiff
					}
				}
			}

			cli := upstreamSafeHTTPClient(t.egressProxy)

			// Tier 1: Explicit patch_urls OR vulnintel CVE/GHSA commit .patch/.diff URLs
			if tierUsed == "" {
				var rawRefs []string
				rawRefs = append(rawRefs, in.PatchURLs...)
				if vulnintelStore != nil {
					seenCVE := map[string]bool{}
					cveIDs := append([]string{}, in.CVEIDs...)
					if len(cveIDs) == 0 && strings.TrimSpace(in.Product) != "" {
						if hits, err := vulnintelStore.SearchVulns(ctx, "", strings.TrimSpace(in.Product), strings.TrimSpace(in.ObservedVersion), 6); err == nil {
							for _, h := range hits {
								cveIDs = append(cveIDs, h.CVEID)
							}
						}
					}
					for _, cid := range cveIDs {
						cid = strings.TrimSpace(cid)
						if cid == "" || seenCVE[cid] {
							continue
						}
						seenCVE[cid] = true
						if det, err := vulnintelStore.GetVuln(ctx, cid); err == nil && det != nil {
							rawRefs = append(rawRefs, det.Refs...)
							if in.FixedVersion == "" {
								for _, vr := range det.VersionRanges {
									if strings.TrimSpace(vr.EndExcluding) != "" &&
										(in.Product == "" || strings.EqualFold(vr.Product, in.Product) || strings.Contains(strings.ToLower(vr.Product), strings.ToLower(in.Product))) {
										in.FixedVersion = strings.TrimSpace(vr.EndExcluding)
										break
									}
								}
							}
						}
					}
				}
				candidates := ExtractPatchRefCandidates(rawRefs)
				var combinedPatch strings.Builder
				for i, pURL := range candidates {
					if combinedPatch.Len() >= maxUpstreamPatchBytes {
						diffTruncated = true
						break
					}
					remain := int64(maxUpstreamPatchBytes - combinedPatch.Len())
					if b, trunc, fullLen, ferr := fetchAllowlistedBytesWithMeta(ctx, cli, pURL, remain, "github.com", "gitlab.com", "bitbucket.org", "plugins.trac.wordpress.org"); ferr == nil && len(bytes.TrimSpace(b)) > 0 {
						combinedPatch.Write(b)
						combinedPatch.WriteByte('\n')
						totalDiffBytes += int(fullLen) + 1
						if trunc {
							diffTruncated = true
						}
						patchSources = append(patchSources, pURL)
						if combinedPatch.Len() >= maxUpstreamPatchBytes && i+1 < len(candidates) {
							diffTruncated = true
						}
					}
				}
				// GitHub owner/repo compare fallback when version pair is provided without commit URLs
				if combinedPatch.Len() == 0 && strings.Count(strings.TrimSpace(in.Product), "/") == 1 &&
					rePackageSlugSafe.MatchString(in.Product) && strings.TrimSpace(in.ObservedVersion) != "" &&
					strings.TrimSpace(in.FixedVersion) != "" && !strings.EqualFold(in.ObservedVersion, in.FixedVersion) {
					compURL := fmt.Sprintf("https://github.com/%s/compare/%s...%s.diff",
						strings.TrimSpace(in.Product), url.PathEscape(strings.TrimSpace(in.ObservedVersion)), url.PathEscape(strings.TrimSpace(in.FixedVersion)))
					if normComp, _, okComp := normalizeUpstreamPatchURL(compURL); okComp {
						if b, trunc, fullLen, ferr := fetchAllowlistedBytesWithMeta(ctx, cli, normComp, maxUpstreamPatchBytes, "github.com"); ferr == nil && len(bytes.TrimSpace(b)) > 0 {
							combinedPatch.Write(b)
							combinedPatch.WriteByte('\n')
							totalDiffBytes += int(fullLen) + 1
							diffTruncated = trunc
							patchSources = append(patchSources, normComp)
						}
					}
				}
				if combinedPatch.Len() > 0 {
					diffText = combinedPatch.String()
					if len(diffText) > maxUpstreamPatchBytes {
						diffText = truncateUTF8Bytes(diffText, maxUpstreamPatchBytes)
						diffTruncated = true
					}
					if totalDiffBytes < len(diffText) {
						totalDiffBytes = len(diffText)
					}
					tierUsed = "tier1_vulnintel_patch"
				}
			}

			// Tier 2: Bounded registry archive diff fallback (only when Tier 1 found nothing)
			tier2Note := ""
			resolvedOld, resolvedNew := in.ObservedVersion, in.FixedVersion
			if tierUsed == "" && strings.TrimSpace(in.Product) != "" {
				switch eco {
				case "wp_plugin", "wordpress", "npm", "pypi", "composer", "packagist", "maven", "gomod", "cargo", "crates":
					ob, nb, isTgz, rOld, rNew, rerr := resolveTier2RegistryArchives(ctx, cli, eco, in.Product, in.ObservedVersion, in.FixedVersion)
					resolvedOld, resolvedNew = rOld, rNew
					if rerr == nil {
						tmpBase := t.runDir
						if strings.TrimSpace(tmpBase) == "" {
							tmpBase = os.TempDir()
						}
						tmpRoot, terr := os.MkdirTemp(tmpBase, ".tier2diff_")
						if terr != nil {
							tmpRoot, terr = os.MkdirTemp("", ".tier2diff_")
						}
						if terr != nil {
							tier2Note = fmt.Sprintf("create temp dir failed: %v", terr)
						} else {
							defer os.RemoveAll(tmpRoot)
							oldDir := filepath.Join(tmpRoot, "old")
							newDir := filepath.Join(tmpRoot, "new")
							_ = os.MkdirAll(oldDir, 0o750)
							_ = os.MkdirAll(newDir, 0o750)
							if isTgz {
								_, _ = safeExtractTarGzBytes(ob, oldDir)
								_, _ = safeExtractTarGzBytes(nb, newDir)
							} else {
								_, _ = safeExtractZipBytes(ob, oldDir)
								_, _ = safeExtractZipBytes(nb, newDir)
							}
							diffText, diffTruncated, totalDiffBytes = diffSourceTreesWithMeta(oldDir, newDir, maxUpstreamPatchBytes)
							if strings.TrimSpace(diffText) != "" {
								tierUsed = "tier2_registry_diff"
								patchSources = append(patchSources, fmt.Sprintf("%s:%s@%s->%s", eco, in.Product, rOld, rNew))
							} else {
								tier2Note = "archives downloaded cleanly but produced zero source file changes"
							}
						}
					} else {
						tier2Note = rerr.Error()
					}
				}
			}

			if strings.TrimSpace(diffText) == "" && strings.TrimSpace(oldManifest) == "" && strings.TrimSpace(oldSchema) == "" && strings.TrimSpace(oldIaC) == "" {
				return jsonResult(map[string]any{
					"status":         "no_upstream_diff_found",
					"product":        in.Product,
					"ecosystem":      eco,
					"cve_ids":        in.CVEIDs,
					"tier2_note":     tier2Note,
					"recommendation": "No public commit .patch or Tier 2 package pair matched; continue dynamic fuzzing (api_fuzz_start_daemon / fuzz_param), CPG slicing, or upload two versions.",
				})
			}

			projectDir := resolveLocalProjectDirForPatchDiff(ctx, t, in.ProjectDir, in.OldFile, in.NewFile)
			semRes, serr := t.runSemanticDiffEngine(ctx, domain, projectDir, diffText, oldManifest, newManifest, oldSchema, newSchema, oldIaC, newIaC, "")
			if serr != nil {
				return toolErrorf("语义差分分析失败: %v", serr), nil
			}

			var persistedEventID int64
			var persistWarning string
			if store := getPatchWatchStore(t); store != nil && t.taskID > 0 {
				srcURL := in.TargetBaseURL
				if len(patchSources) > 0 && strings.HasPrefix(patchSources[0], "https://") {
					srcURL = patchSources[0]
				}
				if srcURL == "" {
					srcURL = "upstream://" + strings.TrimSpace(in.Product)
				}
				srcName := "resolved:" + strings.TrimSpace(in.Product)
				if in.Product == "" {
					srcName = "resolved:" + domain
				}
				var existingWatchID int64
				if srcs, lerr := store.ListWatchSources(ctx, t.taskID, false); lerr == nil {
					for _, s := range srcs {
						if s.TargetURLOrRef == srcURL && s.DomainKind == domain {
							existingWatchID = s.ID
							break
						}
					}
				}
				if existingWatchID == 0 {
					st := normalizePatchWatchSourceType(eco, domain)
					if ws, cerr := store.CreateWatchSource(ctx, db.PatchWatchSource{
						TaskID:         t.taskID,
						DomainKind:     domain,
						SourceType:     st,
						Name:           srcName,
						TargetURLOrRef: srcURL,
						Enabled:        false,
						AutoDraft:      true,
					}); cerr == nil && ws != nil {
						existingWatchID = ws.ID
					} else if cerr != nil {
						persistWarning = cerr.Error()
					}
				}
				if existingWatchID > 0 {
					sumPrev := sha256.Sum256([]byte("before:" + resolvedOld + ":" + srcURL))
					currHash := sha256.Sum256([]byte(diffText + oldManifest + newManifest + oldSchema + newSchema + oldIaC + newIaC))
					_, _, _, _ = store.RecordSnapshotIfChanged(ctx, existingWatchID, resolvedOld, "sha256:"+hex.EncodeToString(sumPrev[:]), "", map[string]any{"version": resolvedOld}, map[string]any{"source": tierUsed})
					_, _, diffEv, _ := store.RecordSnapshotIfChanged(ctx, existingWatchID, resolvedNew, "sha256:"+hex.EncodeToString(currHash[:]), "", map[string]any{"version": resolvedNew, "sources": patchSources}, map[string]any{"source": tierUsed})
					if diffEv != nil {
						persistedEventID = diffEv.ID
						var dbFindings []db.PatchSemanticFinding
						if flist, ok := semRes["findings"].([]any); ok {
							for _, rf := range flist {
								if fm, ok := rf.(map[string]any); ok {
									conf, _ := fm["confidence"].(float64)
									var chainArr []map[string]any
									if cc, ok := fm["call_chain_json"].([]any); ok {
										for _, item := range cc {
											if m, ok := item.(map[string]any); ok {
												chainArr = append(chainArr, m)
											}
										}
									}
									dbFindings = append(dbFindings, db.PatchSemanticFinding{
										FindingKind:       stringVal(fm["finding_kind"]),
										DomainKind:        stringVal(fm["domain_kind"]),
										Language:          stringVal(fm["language"]),
										FilePath:          stringVal(fm["file_path"]),
										SymbolName:        stringVal(fm["symbol_name"]),
										RouteOrEntrypoint: stringVal(fm["route_or_entrypoint"]),
										SinkClass:         stringVal(fm["sink_class"]),
										Confidence:        conf,
										ASTDelta:          mapVal(fm["ast_delta_json"]),
										CallChain:         chainArr,
										DraftA:            mapVal(fm["draft_a_json"]),
										DraftB:            mapVal(fm["draft_b_json"]),
									})
								}
							}
						}
						_ = store.SaveDiffAnalysis(ctx, persistedEventID, "analyzed", "", semRes, dbFindings)
					}
				}
			}

			nextActions := []map[string]any{
				{"tool": "patch_draft_exploits", "diff_event_id": persistedEventID, "target_base_url": in.TargetBaseURL, "reason": "Synthesize Draft A (unpatched/incomplete fix) and Draft B (regression) verification plans."},
				{"tool": "patch_execute_loop", "diff_event_id": persistedEventID, "target_url": in.TargetBaseURL, "reason": "Run tri-state routed verification with Stage 4 adaptive retry loop."},
			}
			if totalDiffBytes == 0 && len(diffText) > 0 {
				totalDiffBytes = len(diffText)
			}
			return jsonResult(map[string]any{
				"status":            "resolved",
				"resolution_tier":   tierUsed,
				"product":           in.Product,
				"ecosystem":         eco,
				"domain_kind":       domain,
				"resolved_versions": map[string]string{"old": resolvedOld, "new": resolvedNew},
				"patch_sources":     patchSources,
				"diff_bytes":        len(diffText),
				"bytes_shown":       len(diffText),
				"total_bytes":       totalDiffBytes,
				"truncated":         diffTruncated,
				"diff_event_id":     persistedEventID,
				"persist_warning":   persistWarning,
				"semantic_analysis": semRes,
				"next_actions":      nextActions,
			})
		},
	)
}

func resolveLocalProjectDirForPatchDiff(ctx context.Context, t *ToolSet, explicitDir, oldFile, newFile string) string {
	if t == nil {
		return ""
	}
	if cand := strings.TrimSpace(explicitDir); cand != "" {
		if resolved, err := t.resolveConfinedBinToolPath(ctx, cand, "", false); err == nil {
			if fi, serr := os.Stat(resolved); serr == nil && fi.IsDir() {
				return resolved
			}
		}
	}
	hasLocalSource := func(dir string) bool {
		if dir == "" {
			return false
		}
		for _, marker := range []string{".git", "go.mod", "package.json", "pyproject.toml", "Cargo.toml", "pom.xml", "CMakeLists.txt", "Makefile", "src"} {
			if _, err := os.Stat(filepath.Join(dir, marker)); err == nil {
				return true
			}
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return false
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			if isAllowedPatchDiffFile(ent.Name()) {
				return true
			}
		}
		return false
	}
	workRoot := t.taskWorkRoot()
	for _, f := range []string{oldFile, newFile} {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if workRoot != "" {
			if resolved, err := resolveConfinedTaskPath(ctx, workRoot, f, false); err == nil {
				dir := filepath.Dir(resolved)
				if hasLocalSource(dir) {
					return dir
				}
			}
		}
	}
	if workRoot != "" && hasLocalSource(workRoot) {
		return workRoot
	}
	if t.runDir != "" && t.runDir != workRoot && hasLocalSource(t.runDir) {
		return t.runDir
	}
	return ""
}

func normalizePatchWatchSourceType(eco, domain string) string {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "wordpress", "wp_plugin", "web_plugin":
		return "wp_plugin"
	case "packagist", "composer":
		return "composer"
	case "crates", "cargo":
		return "cargo"
	case "npm", "pypi", "maven", "gomod", "git", "js_sourcemap", "openapi", "graphql", "proto", "iac_helm", "container_digest", "apk", "browser_extension", "cloud_iam", "k8s_cluster", "web_target":
		return strings.ToLower(strings.TrimSpace(eco))
	case "git_repo":
		return "git"
	case "api_schema":
		return "openapi"
	case "cloud_iac":
		return "iac_helm"
	case "k8s":
		return "k8s_cluster"
	case "android_apk":
		return "apk"
	case "js_bundle":
		return "js_sourcemap"
	}
	switch strings.ToLower(strings.TrimSpace(domain)) {
	case "web_plugin":
		return "wp_plugin"
	case "js_bundle":
		return "js_sourcemap"
	case "api_schema":
		return "openapi"
	case "cloud_iac":
		return "cloud_iam"
	case "k8s":
		return "k8s_cluster"
	case "android_apk":
		return "apk"
	case "browser_extension":
		return "browser_extension"
	default:
		return "git"
	}
}

// DecodeBinaryAndroidAXML decodes Android Binary XML (AXML / ResXMLTree) into readable XML.
func DecodeBinaryAndroidAXML(raw []byte) (string, error) {
	return decodeBinaryAndroidAXML(raw)
}

// decodeBinaryAndroidAXML decodes Android Binary XML (AXML / ResXMLTree) into readable XML.
func decodeBinaryAndroidAXML(raw []byte) (string, error) {
	if len(raw) < 8 {
		return "", fmt.Errorf("axml too short")
	}
	rootType := binary.LittleEndian.Uint16(raw[0:2])
	rootHdrSize := binary.LittleEndian.Uint16(raw[2:4])
	rootSize := binary.LittleEndian.Uint32(raw[4:8])
	if rootType != 0x0003 || rootHdrSize < 8 || int(rootHdrSize) > len(raw) {
		return "", fmt.Errorf("not binary AXML (type=0x%04x)", rootType)
	}
	limit := len(raw)
	if int(rootSize) > 0 && int(rootSize) < limit {
		limit = int(rootSize)
	}

	var stringsPool []string
	nsURIByPrefix := map[string]string{}
	nsPrefixByURI := map[string]string{}
	pendingNSDecl := map[string]string{}
	var elemStack []string

	strAt := func(idx int32) string {
		if idx < 0 || int(idx) >= len(stringsPool) {
			return ""
		}
		return stringsPool[idx]
	}

	var out strings.Builder
	off := int(rootHdrSize)
	for off+8 <= limit {
		cType := binary.LittleEndian.Uint16(raw[off : off+2])
		cHdrSize := int(binary.LittleEndian.Uint16(raw[off+2 : off+4]))
		cSize := int(binary.LittleEndian.Uint32(raw[off+4 : off+8]))
		if cHdrSize < 8 || cSize < cHdrSize || off+cSize > limit {
			break
		}

		switch cType {
		case 0x0001: // RES_STRING_POOL_TYPE
			if cSize >= 28 {
				parsed, perr := parseAXMLStringPool(raw[off : off+cSize])
				if perr == nil {
					stringsPool = parsed
				}
			}
		case 0x0100: // RES_XML_START_NAMESPACE_TYPE
			if off+cHdrSize+8 <= off+cSize {
				body := off + cHdrSize
				pfxIdx := int32(binary.LittleEndian.Uint32(raw[body : body+4]))
				uriIdx := int32(binary.LittleEndian.Uint32(raw[body+4 : body+8]))
				pfx := strAt(pfxIdx)
				uri := strAt(uriIdx)
				if uri != "" {
					if pfx == "" && strings.Contains(uri, "schemas.android.com/apk/res/android") {
						pfx = "android"
					}
					if pfx != "" {
						nsPrefixByURI[uri] = pfx
						nsURIByPrefix[pfx] = uri
						pendingNSDecl[pfx] = uri
					}
				}
			}
		case 0x0101: // RES_XML_END_NAMESPACE_TYPE
			if off+cHdrSize+8 <= off+cSize {
				body := off + cHdrSize
				pfx := strAt(int32(binary.LittleEndian.Uint32(raw[body : body+4])))
				uri := strAt(int32(binary.LittleEndian.Uint32(raw[body+4 : body+8])))
				delete(nsURIByPrefix, pfx)
				delete(nsPrefixByURI, uri)
			}
		case 0x0102: // RES_XML_START_ELEMENT_TYPE
			attrExt := off + cHdrSize
			if attrExt+20 <= off+cSize {
				nsIdx := int32(binary.LittleEndian.Uint32(raw[attrExt : attrExt+4]))
				nameIdx := int32(binary.LittleEndian.Uint32(raw[attrExt+4 : attrExt+8]))
				attrStart := int(binary.LittleEndian.Uint16(raw[attrExt+8 : attrExt+10]))
				attrSize := int(binary.LittleEndian.Uint16(raw[attrExt+10 : attrExt+12]))
				attrCount := int(binary.LittleEndian.Uint16(raw[attrExt+12 : attrExt+14]))
				tagName := strAt(nameIdx)
				if tagName == "" {
					break
				}
				tagNS := strAt(nsIdx)
				fullTag := tagName
				if tagNS != "" {
					if pfx := nsPrefixByURI[tagNS]; pfx != "" {
						fullTag = pfx + ":" + tagName
					}
				}
				out.WriteByte('<')
				out.WriteString(fullTag)
				if len(pendingNSDecl) > 0 {
					pfxs := make([]string, 0, len(pendingNSDecl))
					for p := range pendingNSDecl {
						pfxs = append(pfxs, p)
					}
					sort.Strings(pfxs)
					for _, p := range pfxs {
						out.WriteString(" xmlns:")
						out.WriteString(p)
						out.WriteString(`="`)
						_ = xml.EscapeText(&out, []byte(pendingNSDecl[p]))
						out.WriteByte('"')
					}
					pendingNSDecl = map[string]string{}
				}

				attrBase := attrExt + attrStart
				if attrSize >= 20 && attrCount > 0 && attrCount <= 1024 {
					for i := 0; i < attrCount; i++ {
						aOff := attrBase + i*attrSize
						if aOff+20 > off+cSize {
							break
						}
						aNSIdx := int32(binary.LittleEndian.Uint32(raw[aOff : aOff+4]))
						aNameIdx := int32(binary.LittleEndian.Uint32(raw[aOff+4 : aOff+8]))
						aRawIdx := int32(binary.LittleEndian.Uint32(raw[aOff+8 : aOff+12]))
						dataType := raw[aOff+15]
						dataVal := binary.LittleEndian.Uint32(raw[aOff+16 : aOff+20])

						aName := strAt(aNameIdx)
						if aName == "" {
							continue
						}
						aNS := strAt(aNSIdx)
						attrQName := aName
						if aNS != "" {
							if pfx := nsPrefixByURI[aNS]; pfx != "" {
								attrQName = pfx + ":" + aName
							} else if strings.Contains(aNS, "schemas.android.com/apk/res/android") {
								attrQName = "android:" + aName
							}
						}

						var valStr string
						switch dataType {
						case 0x03: // TYPE_STRING
							valStr = strAt(int32(dataVal))
							if valStr == "" && aRawIdx >= 0 {
								valStr = strAt(aRawIdx)
							}
						case 0x12: // TYPE_INT_BOOLEAN
							if dataVal != 0 {
								valStr = "true"
							} else {
								valStr = "false"
							}
						case 0x10: // TYPE_INT_DEC
							valStr = strconv.FormatInt(int64(int32(dataVal)), 10)
						case 0x11: // TYPE_INT_HEX
							valStr = fmt.Sprintf("0x%x", dataVal)
						case 0x01: // TYPE_REFERENCE
							if aRawIdx >= 0 {
								valStr = strAt(aRawIdx)
							}
							if valStr == "" {
								valStr = fmt.Sprintf("@0x%08x", dataVal)
							}
						default:
							if aRawIdx >= 0 {
								valStr = strAt(aRawIdx)
							} else {
								valStr = strconv.FormatUint(uint64(dataVal), 10)
							}
						}
						out.WriteByte(' ')
						out.WriteString(attrQName)
						out.WriteString(`="`)
						_ = xml.EscapeText(&out, []byte(valStr))
						out.WriteByte('"')
					}
				}
				out.WriteString(">\n")
				elemStack = append(elemStack, fullTag)
			}
		case 0x0103: // RES_XML_END_ELEMENT_TYPE
			attrExt := off + cHdrSize
			if attrExt+8 <= off+cSize {
				nsIdx := int32(binary.LittleEndian.Uint32(raw[attrExt : attrExt+4]))
				nameIdx := int32(binary.LittleEndian.Uint32(raw[attrExt+4 : attrExt+8]))
				tagName := strAt(nameIdx)
				if tagName != "" {
					fullTag := tagName
					if tagNS := strAt(nsIdx); tagNS != "" {
						if pfx := nsPrefixByURI[tagNS]; pfx != "" {
							fullTag = pfx + ":" + tagName
						}
					}
					if len(elemStack) > 0 && elemStack[len(elemStack)-1] == fullTag {
						elemStack = elemStack[:len(elemStack)-1]
					}
					out.WriteString("</")
					out.WriteString(fullTag)
					out.WriteString(">\n")
				}
			}
		case 0x0104: // RES_XML_CDATA_TYPE
			body := off + cHdrSize
			if body+4 <= off+cSize {
				txt := strAt(int32(binary.LittleEndian.Uint32(raw[body : body+4])))
				if txt != "" {
					_ = xml.EscapeText(&out, []byte(txt))
				}
			}
		}
		off += cSize
	}

	for i := len(elemStack) - 1; i >= 0; i-- {
		out.WriteString("</")
		out.WriteString(elemStack[i])
		out.WriteString(">\n")
	}

	xmlStr := out.String()
	if !strings.Contains(xmlStr, "<manifest") {
		return "", fmt.Errorf("decoded AXML missing <manifest> root")
	}
	return xmlStr, nil
}

func parseAXMLStringPool(chunk []byte) ([]string, error) {
	if len(chunk) < 28 {
		return nil, fmt.Errorf("string pool too short")
	}
	hdrSize := int(binary.LittleEndian.Uint16(chunk[2:4]))
	strCount := int(binary.LittleEndian.Uint32(chunk[8:12]))
	flags := binary.LittleEndian.Uint32(chunk[16:20])
	stringsStart := int(binary.LittleEndian.Uint32(chunk[20:24]))
	if strCount < 0 || strCount > 200000 || hdrSize < 28 || stringsStart < hdrSize || stringsStart > len(chunk) {
		return nil, fmt.Errorf("invalid string pool header")
	}
	if hdrSize+strCount*4 > stringsStart {
		return nil, fmt.Errorf("string offset table exceeds stringsStart")
	}
	isUTF8 := (flags & 0x100) != 0
	out := make([]string, strCount)
	for i := 0; i < strCount; i++ {
		relOff := int(binary.LittleEndian.Uint32(chunk[hdrSize+i*4 : hdrSize+(i+1)*4]))
		pos := stringsStart + relOff
		if pos < stringsStart || pos >= len(chunk) {
			continue
		}
		if isUTF8 {
			// First varint: UTF-16 length (skip 1 or 2 bytes)
			if pos >= len(chunk) {
				continue
			}
			if (chunk[pos] & 0x80) != 0 {
				pos += 2
			} else {
				pos++
			}
			if pos >= len(chunk) {
				continue
			}
			var byteLen int
			if (chunk[pos] & 0x80) != 0 {
				if pos+1 >= len(chunk) {
					continue
				}
				byteLen = (int(chunk[pos]&0x7f) << 8) | int(chunk[pos+1])
				pos += 2
			} else {
				byteLen = int(chunk[pos])
				pos++
			}
			if byteLen < 0 || pos+byteLen > len(chunk) {
				continue
			}
			out[i] = string(chunk[pos : pos+byteLen])
		} else {
			if pos+2 > len(chunk) {
				continue
			}
			u0 := uint32(binary.LittleEndian.Uint16(chunk[pos : pos+2]))
			pos += 2
			charLen := int(u0)
			if (u0 & 0x8000) != 0 {
				if pos+2 > len(chunk) {
					continue
				}
				u1 := uint32(binary.LittleEndian.Uint16(chunk[pos : pos+2]))
				pos += 2
				charLen = int(((u0 & 0x7fff) << 16) | u1)
			}
			if charLen < 0 || pos+charLen*2 > len(chunk) {
				continue
			}
			u16 := make([]uint16, charLen)
			for j := 0; j < charLen; j++ {
				u16[j] = binary.LittleEndian.Uint16(chunk[pos+j*2 : pos+j*2+2])
			}
			out[i] = string(utf16.Decode(u16))
		}
	}
	return out, nil
}
