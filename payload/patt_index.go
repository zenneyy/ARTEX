package payload

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	pattMaxIndexFileBytes = 2 << 20 // 2 MB default cap per indexed markdown/wordlist file
	pattDefaultSnippetLen = 420
	pattMaxReadLines      = 1000
	pattDefaultMaxResults = 500
)

// PATTIndexLimits configures PATT indexing and search bounds without blocking hot paths.
type PATTIndexLimits struct {
	MaxIndexFileBytes int64
	DefaultSnippetLen int
	MaxReadLines      int
	MaxSearchLimit    int
}

var pattLimits atomic.Pointer[PATTIndexLimits]

func currentPATTIndexLimits() PATTIndexLimits {
	if p := pattLimits.Load(); p != nil {
		return *p
	}
	return PATTIndexLimits{
		MaxIndexFileBytes: pattMaxIndexFileBytes,
		DefaultSnippetLen: pattDefaultSnippetLen,
		MaxReadLines:      pattMaxReadLines,
		MaxSearchLimit:    pattDefaultMaxResults,
	}
}

// SetPATTIndexLimits updates PATT indexing and search bounds atomically.
func SetPATTIndexLimits(lim PATTIndexLimits) {
	if lim.MaxIndexFileBytes <= 0 {
		lim.MaxIndexFileBytes = pattMaxIndexFileBytes
	}
	if lim.DefaultSnippetLen <= 0 {
		lim.DefaultSnippetLen = pattDefaultSnippetLen
	}
	if lim.MaxReadLines <= 0 {
		lim.MaxReadLines = pattMaxReadLines
	}
	if lim.MaxSearchLimit <= 0 {
		lim.MaxSearchLimit = pattDefaultMaxResults
	}
	pattLimits.Store(&lim)
}

// PATTCategory summarizes one top-level PayloadsAllTheThings attack topic.
type PATTCategory struct {
	Slug          string   `json:"slug"`
	Name          string   `json:"name"`
	MarkdownCount int      `json:"markdown_count"`
	WordlistCount int      `json:"wordlist_count"`
	DocFiles      []string `json:"doc_files,omitempty"`
	WordlistFiles []string `json:"wordlist_files,omitempty"`
}

// PATTChunk represents one markdown heading section or indexed wordlist artifact.
type PATTChunk struct {
	Category   string `json:"category"`
	Slug       string `json:"slug"`
	RelPath    string `json:"rel_path"`
	Section    string `json:"section"`
	Content    string `json:"content"`
	IsWordlist bool   `json:"is_wordlist"`
	LineCount  int    `json:"line_count"`
}

// PATTHit is one ranked match from SearchPATT or ListPATTWordlists.
type PATTHit struct {
	Category   string `json:"category"`
	Slug       string `json:"slug"`
	RelPath    string `json:"rel_path"`
	Section    string `json:"section,omitempty"`
	Snippet    string `json:"snippet"`
	Content    string `json:"-"` // full PATTChunk.Content for zero-I/O inline payload extraction
	Score      int    `json:"score"`
	IsWordlist bool   `json:"is_wordlist"`
	LineCount  int    `json:"line_count,omitempty"`
}

// PATTIndex holds the parsed categories, markdown sections, and wordlists for a checkout.
type PATTIndex struct {
	Dir            string
	Categories     []PATTCategory
	Chunks         []PATTChunk
	Wordlists      []PATTHit
	TotalFiles     int
	TotalWordlists int
}

var (
	pattIndexMu    sync.RWMutex
	pattIndexCache = map[string]*PATTIndex{}
)

// InvalidatePATTIndex clears cached parsed chunks so the next search re-indexes dir.
func InvalidatePATTIndex(dir string) {
	pattIndexMu.Lock()
	defer pattIndexMu.Unlock()
	if strings.TrimSpace(dir) == "" {
		pattIndexCache = map[string]*PATTIndex{}
		return
	}
	delete(pattIndexCache, filepath.Clean(dir))
}

func slugifyTopic(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func isWordlistRelPath(relSlash string) bool {
	low := strings.ToLower(relSlash)
	if strings.Contains(low, "/intruder/") || strings.Contains(low, "/intruders/") ||
		strings.HasPrefix(low, "intruder/") || strings.HasPrefix(low, "intruders/") {
		return true
	}
	ext := strings.ToLower(filepath.Ext(low))
	return ext == ".txt" || ext == ".lst" || ext == ".fuzz"
}

func isMarkdownRelPath(relSlash string) bool {
	ext := strings.ToLower(filepath.Ext(relSlash))
	return ext == ".md" || ext == ".markdown"
}

type pattLowerChunk struct {
	catLow  string
	slugLow string
	secLow  string
	pathLow string
	bodyLow string
	hasCode bool
}

var (
	pattBuildMu    sync.Mutex
	pattLowerCache = map[*PATTIndex][]pattLowerChunk{}
)

func getPATTLowerChunks(idx *PATTIndex) []pattLowerChunk {
	if idx == nil {
		return nil
	}
	pattIndexMu.RLock()
	cached := pattLowerCache[idx]
	pattIndexMu.RUnlock()
	if len(cached) == len(idx.Chunks) {
		return cached
	}
	built := make([]pattLowerChunk, len(idx.Chunks))
	for i, ch := range idx.Chunks {
		built[i] = pattLowerChunk{
			catLow:  strings.ToLower(ch.Category),
			slugLow: strings.ToLower(ch.Slug),
			secLow:  strings.ToLower(ch.Section),
			pathLow: strings.ToLower(ch.RelPath),
			bodyLow: strings.ToLower(ch.Content),
			hasCode: strings.Contains(ch.Content, "```") || strings.Contains(ch.Content, "~~~"),
		}
	}
	pattIndexMu.Lock()
	pattLowerCache[idx] = built
	pattIndexMu.Unlock()
	return built
}

// LoadPATTIndex returns the cached PATTIndex for dir or builds it lazily.
func LoadPATTIndex(dir string) (*PATTIndex, error) {
	cleanDir := filepath.Clean(strings.TrimSpace(dir))
	if cleanDir == "" || cleanDir == "." {
		return nil, fmt.Errorf("PayloadsAllTheThings directory not configured")
	}
	pattIndexMu.RLock()
	if cached, ok := pattIndexCache[cleanDir]; ok {
		pattIndexMu.RUnlock()
		return cached, nil
	}
	pattIndexMu.RUnlock()

	// Serialize cold index builds per process so concurrent specialists share one walk.
	pattBuildMu.Lock()
	defer pattBuildMu.Unlock()
	pattIndexMu.RLock()
	if cached, ok := pattIndexCache[cleanDir]; ok {
		pattIndexMu.RUnlock()
		return cached, nil
	}
	pattIndexMu.RUnlock()

	idx, err := buildPATTIndex(cleanDir)
	if err != nil {
		return nil, err
	}
	_ = getPATTLowerChunks(idx)
	pattIndexMu.Lock()
	pattIndexCache[cleanDir] = idx
	pattIndexMu.Unlock()
	return idx, nil
}

func buildPATTIndex(cleanDir string) (*PATTIndex, error) {
	info, err := os.Stat(cleanDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("PayloadsAllTheThings directory unavailable at %s", cleanDir)
	}
	lim := currentPATTIndexLimits()
	idx := &PATTIndex{Dir: cleanDir}
	catMap := map[string]*PATTCategory{}

	ensureCat := func(name string) *PATTCategory {
		if c, ok := catMap[name]; ok {
			return c
		}
		c := &PATTCategory{Slug: slugifyTopic(name), Name: name}
		catMap[name] = c
		return c
	}

	walkErr := filepath.WalkDir(cleanDir, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if strings.HasPrefix(name, ".") || name == ".git" || name == ".github" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(name, ".") {
			return nil
		}
		rel, err := filepath.Rel(cleanDir, path)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		parts := strings.Split(relSlash, "/")
		if len(parts) == 0 {
			return nil
		}
		topCat := parts[0]
		if len(parts) == 1 {
			topCat = "_Root"
		}
		cat := ensureCat(topCat)
		idx.TotalFiles++

		fInfo, err := d.Info()
		if err != nil {
			return nil
		}

		if isWordlistRelPath(relSlash) {
			cat.WordlistCount++
			cat.WordlistFiles = append(cat.WordlistFiles, relSlash)
			idx.TotalWordlists++

			preview := ""
			lineCount := 0
			if fInfo.Size() <= lim.MaxIndexFileBytes {
				if raw, rErr := os.ReadFile(path); rErr == nil {
					txt := string(raw)
					lines := strings.Split(txt, "\n")
					lineCount = len(lines)
					if len(lines) > 12 {
						lines = lines[:12]
					}
					preview = strings.TrimSpace(strings.Join(lines, "\n"))
				}
			}
			hit := PATTHit{
				Category:   topCat,
				Slug:       cat.Slug,
				RelPath:    relSlash,
				Section:    filepath.Base(relSlash),
				Snippet:    truncateSnippet(preview, lim.DefaultSnippetLen),
				Content:    preview,
				IsWordlist: true,
				LineCount:  lineCount,
			}
			idx.Wordlists = append(idx.Wordlists, hit)
			idx.Chunks = append(idx.Chunks, PATTChunk{
				Category:   topCat,
				Slug:       cat.Slug,
				RelPath:    relSlash,
				Section:    filepath.Base(relSlash),
				Content:    preview,
				IsWordlist: true,
				LineCount:  lineCount,
			})
			return nil
		}

		if isMarkdownRelPath(relSlash) {
			cat.MarkdownCount++
			cat.DocFiles = append(cat.DocFiles, relSlash)
			if fInfo.Size() > lim.MaxIndexFileBytes {
				return nil
			}
			raw, rErr := os.ReadFile(path)
			if rErr != nil {
				return nil
			}
			sections := splitMarkdownSections(string(raw), filepath.Base(relSlash))
			for _, sec := range sections {
				idx.Chunks = append(idx.Chunks, PATTChunk{
					Category:  topCat,
					Slug:      cat.Slug,
					RelPath:   relSlash,
					Section:   sec.heading,
					Content:   sec.body,
					LineCount: strings.Count(sec.body, "\n") + 1,
				})
			}
		}
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	cats := make([]PATTCategory, 0, len(catMap))
	for _, c := range catMap {
		if c.MarkdownCount == 0 && c.WordlistCount == 0 {
			continue
		}
		sort.Strings(c.DocFiles)
		sort.Strings(c.WordlistFiles)
		cats = append(cats, *c)
	}
	sort.Slice(cats, func(i, j int) bool {
		if cats[i].Name == "_Root" {
			return false
		}
		if cats[j].Name == "_Root" {
			return true
		}
		return strings.ToLower(cats[i].Name) < strings.ToLower(cats[j].Name)
	})
	idx.Categories = cats
	return idx, nil
}

type mdSection struct {
	heading string
	body    string
}

func splitMarkdownSections(src, fallbackTitle string) []mdSection {
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var out []mdSection
	curHeading := fallbackTitle
	var buf []string
	inFence := false

	flush := func() {
		body := strings.TrimSpace(strings.Join(buf, "\n"))
		if body == "" {
			buf = buf[:0]
			return
		}
		out = append(out, mdSection{heading: curHeading, body: body})
		buf = buf[:0]
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
		}
		if !inFence && (strings.HasPrefix(trimmed, "# ") || strings.HasPrefix(trimmed, "## ") || strings.HasPrefix(trimmed, "### ")) {
			flush()
			curHeading = strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
			continue
		}
		buf = append(buf, line)
	}
	flush()
	if len(out) == 0 && strings.TrimSpace(src) != "" {
		out = append(out, mdSection{heading: fallbackTitle, body: strings.TrimSpace(src)})
	}
	return out
}

func truncateSnippet(s string, maxChars int) string {
	s = strings.TrimSpace(s)
	if s == "" || maxChars <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxChars {
		return s
	}
	return string(runes[:maxChars]) + "\n..."
}

// ListPATTCategories lists all indexed PayloadsAllTheThings categories.
func ListPATTCategories(dir string) ([]PATTCategory, error) {
	idx, err := LoadPATTIndex(dir)
	if err != nil {
		return nil, err
	}
	out := make([]PATTCategory, len(idx.Categories))
	copy(out, idx.Categories)
	return out, nil
}

// SearchPATT performs ranked full-text & topic search across PayloadsAllTheThings markdown and wordlists.
func SearchPATT(dir, query, category string, wordlistsOnly bool, limit int) ([]PATTHit, error) {
	idx, err := LoadPATTIndex(dir)
	if err != nil {
		return nil, err
	}
	lim := currentPATTIndexLimits()
	if limit <= 0 {
		limit = 10
	} else if limit > lim.MaxSearchLimit {
		limit = lim.MaxSearchLimit
	}
	q := strings.ToLower(strings.TrimSpace(query))
	catFilter := strings.ToLower(strings.TrimSpace(category))
	tokens := tokenizeQuery(q)
	lowered := getPATTLowerChunks(idx)

	var hits []PATTHit
	for i, ch := range idx.Chunks {
		if wordlistsOnly && !ch.IsWordlist {
			continue
		}
		lc := lowered[i]
		if catFilter != "" {
			if !strings.Contains(lc.catLow, catFilter) && !strings.Contains(lc.slugLow, catFilter) {
				continue
			}
		}
		score := scoreLowerChunk(ch, lc, q, tokens)
		if q != "" && score == 0 {
			continue
		}
		if q == "" {
			score = 1
		}
		hits = append(hits, PATTHit{
			Category:   ch.Category,
			Slug:       ch.Slug,
			RelPath:    ch.RelPath,
			Section:    ch.Section,
			Snippet:    extractBestSnippet(ch.Content, tokens, lim.DefaultSnippetLen),
			Content:    ch.Content,
			Score:      score,
			IsWordlist: ch.IsWordlist,
			LineCount:  ch.LineCount,
		})
	}

	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		if hits[i].RelPath != hits[j].RelPath {
			return hits[i].RelPath < hits[j].RelPath
		}
		return hits[i].Section < hits[j].Section
	})

	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, nil
}

// ListPATTWordlists returns Intruder/Intruders and wordlist files filtered by optional category/query.
func ListPATTWordlists(dir, category, query string, limit int) ([]PATTHit, error) {
	return SearchPATT(dir, query, category, true, limit)
}

// ReadPATTFile safely reads a line window from a file inside the PayloadsAllTheThings directory.
func ReadPATTFile(dir, relPath string, startLine, limitLines int) (string, int, string, error) {
	cleanRoot := filepath.Clean(strings.TrimSpace(dir))
	if cleanRoot == "" || cleanRoot == "." {
		return "", 0, "", fmt.Errorf("PayloadsAllTheThings directory not configured")
	}
	relClean := filepath.Clean(strings.TrimPrefix(strings.TrimSpace(relPath), "/"))
	if relClean == "" || relClean == "." || strings.HasPrefix(relClean, "..") || filepath.IsAbs(relClean) {
		return "", 0, "", fmt.Errorf("invalid PayloadsAllTheThings relative path %q", relPath)
	}
	joined := filepath.Join(cleanRoot, relClean)
	rootReal, err := filepath.EvalSymlinks(cleanRoot)
	if err != nil {
		rootReal = cleanRoot
	}
	targetReal, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return "", 0, "", fmt.Errorf("file not found: %s", filepath.ToSlash(relClean))
	}
	relCheck, err := filepath.Rel(rootReal, targetReal)
	if err != nil || strings.HasPrefix(relCheck, "..") {
		return "", 0, "", fmt.Errorf("path escapes PayloadsAllTheThings root")
	}
	info, err := os.Stat(targetReal)
	if err != nil || info.IsDir() {
		return "", 0, "", fmt.Errorf("target is not a readable file: %s", filepath.ToSlash(relClean))
	}
	if info.Size() > 8<<20 {
		return "", 0, "", fmt.Errorf("file exceeds 8MB read limit")
	}
	raw, err := os.ReadFile(targetReal)
	if err != nil {
		return "", 0, "", err
	}
	allLines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	total := len(allLines)

	if startLine <= 0 {
		startLine = 1
	}
	if limitLines <= 0 {
		limitLines = 200
	}
	lim := currentPATTIndexLimits()
	if limitLines > lim.MaxReadLines {
		limitLines = lim.MaxReadLines
	}
	if startLine > total {
		return "", total, filepath.ToSlash(relCheck), nil
	}
	end := startLine - 1 + limitLines
	if end > total {
		end = total
	}
	return strings.Join(allLines[startLine-1:end], "\n"), total, filepath.ToSlash(relCheck), nil
}

func tokenizeQuery(q string) []string {
	if q == "" {
		return nil
	}
	raw := strings.FieldsFunc(q, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == '|' || r == '/' || r == ':'
	})
	seen := map[string]bool{}
	var out []string
	for _, tok := range raw {
		t := strings.TrimSpace(tok)
		if len(t) < 2 || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

func scoreChunk(ch PATTChunk, fullQuery string, tokens []string) int {
	lc := pattLowerChunk{
		catLow:  strings.ToLower(ch.Category),
		secLow:  strings.ToLower(ch.Section),
		pathLow: strings.ToLower(ch.RelPath),
		bodyLow: strings.ToLower(ch.Content),
		hasCode: strings.Contains(ch.Content, "```") || strings.Contains(ch.Content, "~~~"),
	}
	return scoreLowerChunk(ch, lc, fullQuery, tokens)
}

func scoreLowerChunk(ch PATTChunk, lc pattLowerChunk, fullQuery string, tokens []string) int {
	if fullQuery == "" {
		return 1
	}

	score := 0
	if strings.Contains(lc.catLow, fullQuery) {
		score += 45
	}
	if strings.Contains(lc.secLow, fullQuery) {
		score += 40
	}
	if strings.Contains(lc.pathLow, fullQuery) {
		score += 22
	}
	if strings.Contains(lc.bodyLow, fullQuery) {
		score += 28
	}

	matched := 0
	for _, tok := range tokens {
		hit := false
		if strings.Contains(lc.catLow, tok) {
			score += 18
			hit = true
		}
		if strings.Contains(lc.secLow, tok) {
			score += 16
			hit = true
		}
		if strings.Contains(lc.pathLow, tok) {
			score += 10
			hit = true
		}
		if strings.Contains(lc.bodyLow, tok) {
			score += 8
			hit = true
		}
		if hit {
			matched++
		}
	}
	if len(tokens) > 1 && matched == len(tokens) {
		score += 24
	}
	if len(tokens) > 0 && matched == 0 && !strings.Contains(lc.bodyLow, fullQuery) && !strings.Contains(lc.catLow, fullQuery) {
		return 0
	}
	if lc.hasCode {
		score += 6 // Prefer actionable payload code sections over pure prose references.
	}
	if ch.IsWordlist && (strings.Contains(fullQuery, "bypass") || strings.Contains(fullQuery, "fuzz") || strings.Contains(fullQuery, "wordlist") || strings.Contains(fullQuery, "waf")) {
		score += 8
	}
	return score
}

func extractBestSnippet(content string, tokens []string, maxChars int) string {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return ""
	}
	if len(tokens) == 0 {
		return truncateSnippet(trimmed, maxChars)
	}
	low := strings.ToLower(trimmed)
	bestPos := -1
	for _, tok := range tokens {
		if pos := strings.Index(low, tok); pos >= 0 && (bestPos == -1 || pos < bestPos) {
			bestPos = pos
		}
	}
	if bestPos <= 80 {
		return truncateSnippet(trimmed, maxChars)
	}
	start := bestPos - 80
	if start < 0 {
		start = 0
	}
	// Advance to valid UTF-8 boundary if sliced mid-rune.
	for start < len(trimmed) && (trimmed[start]&0xC0) == 0x80 {
		start++
	}
	sub := trimmed[start:]
	if nl := strings.IndexByte(sub, '\n'); nl > 0 && nl < 40 {
		sub = sub[nl+1:]
	}
	return "..." + truncateSnippet(sub, maxChars)
}
