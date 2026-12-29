package remediation

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"
)

// Hunk represents a single contiguous modification block in a unified diff.
type Hunk struct {
	OldStart int      `json:"old_start"`
	OldCount int      `json:"old_count"`
	NewStart int      `json:"new_start"`
	NewCount int      `json:"new_count"`
	Heading  string   `json:"heading,omitempty"`
	Lines    []string `json:"lines"` // prefixed with ' ', '+', or '-'
}

// FilePatch represents all hunks targeting a specific file.
type FilePatch struct {
	OldPath  string  `json:"old_path"`
	NewPath  string  `json:"new_path"`
	IsNew    bool    `json:"is_new"`
	IsDelete bool    `json:"is_delete"`
	Hunks    []*Hunk `json:"hunks"`
}

// UnifiedDiff represents an entire parsed unified diff spanning one or more files.
type UnifiedDiff struct {
	Patches []*FilePatch `json:"patches"`
}

// HunkApplyReport details the outcome of applying an individual hunk.
type HunkApplyReport struct {
	HunkIndex   int    `json:"hunk_index"`
	ExpectedAt  int    `json:"expected_at"`
	AppliedAt   int    `json:"applied_at"`
	OffsetDelta int    `json:"offset_delta"`
	FuzzUsed    int    `json:"fuzz_used"`
	Success     bool   `json:"success"`
	Error       string `json:"error,omitempty"`
}

// PatchApplyResult summarizes the patch application to a buffer.
type PatchApplyResult struct {
	FilePath     string            `json:"file_path"`
	TotalHunks   int               `json:"total_hunks"`
	HunksApplied int               `json:"hunks_applied"`
	Success      bool              `json:"success"`
	Reports      []HunkApplyReport `json:"reports"`
	PatchedBytes []byte            `json:"-"`
}

const maxDiffScanTokenBytes = 16 << 20

// ParseUnifiedDiff parses a unified diff string containing one or more file patches and multiple hunks.
func ParseUnifiedDiff(diffStr string) (*UnifiedDiff, error) {
	ud := &UnifiedDiff{}
	scanner := bufio.NewScanner(strings.NewReader(diffStr))
	scanner.Buffer(make([]byte, 64*1024), maxDiffScanTokenBytes)

	var currentPatch *FilePatch
	var currentHunk *Hunk

	cleanPath := func(p string) string {
		p = strings.TrimSpace(p)
		// strip a/ or b/ prefixes standard in git diffs
		if strings.HasPrefix(p, "a/") || strings.HasPrefix(p, "b/") {
			p = p[2:]
		}
		// strip /dev/null
		if p == "/dev/null" {
			return ""
		}
		return p
	}

	for scanner.Scan() {
		line := scanner.Text()

		// 1. Detect diff header: diff --git a/file b/file or --- a/file
		if strings.HasPrefix(line, "diff --git ") {
			if currentHunk != nil && currentPatch != nil {
				currentPatch.Hunks = append(currentPatch.Hunks, currentHunk)
				currentHunk = nil
			}
			if currentPatch != nil {
				ud.Patches = append(ud.Patches, currentPatch)
			}
			currentPatch = &FilePatch{}
			continue
		}

		if strings.HasPrefix(line, "--- ") {
			if currentHunk != nil && currentPatch != nil {
				currentPatch.Hunks = append(currentPatch.Hunks, currentHunk)
				currentHunk = nil
			}
			if currentPatch == nil {
				currentPatch = &FilePatch{}
			} else if len(currentPatch.Hunks) > 0 && currentPatch.NewPath != "" {
				// new patch started without diff --git
				ud.Patches = append(ud.Patches, currentPatch)
				currentPatch = &FilePatch{}
			}

			rawPath := strings.TrimPrefix(line, "--- ")
			// handle tab separated timestamp if present
			if idx := strings.Index(rawPath, "\t"); idx != -1 {
				rawPath = rawPath[:idx]
			}
			currentPatch.OldPath = cleanPath(rawPath)
			if currentPatch.OldPath == "" {
				currentPatch.IsNew = true
			}
			continue
		}

		if strings.HasPrefix(line, "+++ ") {
			if currentPatch == nil {
				currentPatch = &FilePatch{}
			}
			rawPath := strings.TrimPrefix(line, "+++ ")
			if idx := strings.Index(rawPath, "\t"); idx != -1 {
				rawPath = rawPath[:idx]
			}
			currentPatch.NewPath = cleanPath(rawPath)
			if currentPatch.NewPath == "" {
				currentPatch.IsDelete = true
			}
			continue
		}

		// 2. Detect hunk header: @@ -old_start,old_count +new_start,new_count @@
		if strings.HasPrefix(line, "@@") {
			if currentHunk != nil && currentPatch != nil {
				currentPatch.Hunks = append(currentPatch.Hunks, currentHunk)
			}
			if currentPatch == nil {
				currentPatch = &FilePatch{OldPath: "target", NewPath: "target"}
			}

			hunk, err := parseHunkHeader(line)
			if err != nil {
				return nil, fmt.Errorf("malformed hunk header %q: %w", line, err)
			}
			currentHunk = hunk
			continue
		}

		// 3. Hunk contents
		if currentHunk != nil {
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
				currentHunk.Lines = append(currentHunk.Lines, line)
			} else if line == "" {
				// empty line treated as empty context line
				currentHunk.Lines = append(currentHunk.Lines, " ")
			} else if strings.HasPrefix(line, "\\ No newline at end of file") {
				// skip git newline warning
				continue
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed scanning unified diff: %w", err)
	}
	if currentHunk != nil && currentPatch != nil {
		currentPatch.Hunks = append(currentPatch.Hunks, currentHunk)
	}
	if currentPatch != nil && (len(currentPatch.Hunks) > 0 || currentPatch.OldPath != "" || currentPatch.NewPath != "") {
		ud.Patches = append(ud.Patches, currentPatch)
	}

	return ud, nil
}

func parseHunkHeader(line string) (*Hunk, error) {
	// Format: @@ -old_start[,old_count] +new_start[,new_count] @@ [optional heading]
	parts := strings.Split(line, "@@")
	if len(parts) < 3 {
		return nil, fmt.Errorf("invalid hunk header format")
	}

	coords := strings.TrimSpace(parts[1])
	heading := strings.TrimSpace(strings.Join(parts[2:], "@@"))

	coordParts := strings.Fields(coords)
	if len(coordParts) < 2 {
		return nil, fmt.Errorf("insufficient range specifiers in hunk header: %s", coords)
	}

	oldSpec := strings.TrimPrefix(coordParts[0], "-")
	newSpec := strings.TrimPrefix(coordParts[1], "+")

	oldStart, oldCount, err := parseRangeSpec(oldSpec)
	if err != nil {
		return nil, fmt.Errorf("invalid old range %s: %w", oldSpec, err)
	}

	newStart, newCount, err := parseRangeSpec(newSpec)
	if err != nil {
		return nil, fmt.Errorf("invalid new range %s: %w", newSpec, err)
	}

	return &Hunk{
		OldStart: oldStart,
		OldCount: oldCount,
		NewStart: newStart,
		NewCount: newCount,
		Heading:  heading,
		Lines:    make([]string, 0),
	}, nil
}

func parseRangeSpec(spec string) (start, count int, err error) {
	parts := strings.Split(spec, ",")
	start, err = strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, err
	}
	if len(parts) > 1 {
		count, err = strconv.Atoi(parts[1])
		if err != nil {
			return 0, 0, err
		}
	} else {
		count = 1
	}
	return start, count, nil
}

// ApplyPatch applies a multi-hunk FilePatch to a byte slice buffer with fuzzy matching.
// maxFuzz defines how many lines before/after expected line to search if line numbers drifted (default 3).
func ApplyPatch(orig []byte, patch *FilePatch, maxFuzz int) (*PatchApplyResult, error) {
	if maxFuzz < 0 {
		maxFuzz = 3
	}

	res := &PatchApplyResult{
		FilePath:   patch.NewPath,
		TotalHunks: len(patch.Hunks),
		Reports:    make([]HunkApplyReport, 0, len(patch.Hunks)),
	}
	if res.FilePath == "" {
		res.FilePath = patch.OldPath
	}

	// Detect line ending (\r\n vs \n)
	newline := "\n"
	if strings.Contains(string(orig), "\r\n") {
		newline = "\r\n"
	}

	origLines, err := splitLines(string(orig))
	if err != nil {
		return res, fmt.Errorf("failed to split source lines: %w", err)
	}
	curLines := make([]string, len(origLines))
	copy(curLines, origLines)

	accumulatedDelta := 0

	for hIdx, hunk := range patch.Hunks {
		report := HunkApplyReport{
			HunkIndex:  hIdx,
			ExpectedAt: hunk.OldStart,
		}

		// Separate context/deletion lines from addition lines
		var matchLines []string
		var replacementLines []string

		for _, l := range hunk.Lines {
			if len(l) == 0 {
				continue
			}
			prefix := l[0]
			text := l[1:]
			if prefix == ' ' {
				matchLines = append(matchLines, text)
				replacementLines = append(replacementLines, text)
			} else if prefix == '-' {
				matchLines = append(matchLines, text)
			} else if prefix == '+' {
				replacementLines = append(replacementLines, text)
			}
		}

		// Find target index in curLines
		expectedIdx := (hunk.OldStart - 1) + accumulatedDelta
		if expectedIdx < 0 {
			expectedIdx = 0
		}
		if expectedIdx > len(curLines) {
			expectedIdx = len(curLines)
		}

		bestMatchIdx := -1
		fuzzUsed := 0

		// If matchLines is empty (e.g. pure addition to new or empty file)
		if len(matchLines) == 0 {
			bestMatchIdx = expectedIdx
		} else {
			// 1. Try exact expected position
			if matchesAt(curLines, expectedIdx, matchLines) {
				bestMatchIdx = expectedIdx
			} else {
				// 2. Fuzzy search within +/- maxFuzz
				for f := 1; f <= maxFuzz; f++ {
					// Check upwards
					upIdx := expectedIdx - f
					if upIdx >= 0 && matchesAt(curLines, upIdx, matchLines) {
						bestMatchIdx = upIdx
						fuzzUsed = f
						break
					}
					// Check downwards
					downIdx := expectedIdx + f
					if downIdx <= len(curLines)-len(matchLines) && matchesAt(curLines, downIdx, matchLines) {
						bestMatchIdx = downIdx
						fuzzUsed = f
						break
					}
				}
			}
		}

		if bestMatchIdx == -1 {
			report.Success = false
			report.Error = fmt.Sprintf("hunk #%d failed: could not locate context lines within fuzz tolerance %d", hIdx+1, maxFuzz)
			res.Reports = append(res.Reports, report)
			res.Success = false
			return res, fmt.Errorf("patch application failed at hunk %d: %s", hIdx+1, report.Error)
		}

		// Apply replacement at bestMatchIdx
		deleteCount := len(matchLines)
		newBuffer := make([]string, 0, len(curLines)-deleteCount+len(replacementLines))
		newBuffer = append(newBuffer, curLines[:bestMatchIdx]...)
		newBuffer = append(newBuffer, replacementLines...)
		if bestMatchIdx+deleteCount <= len(curLines) {
			newBuffer = append(newBuffer, curLines[bestMatchIdx+deleteCount:]...)
		}

		// Calculate actual delta introduced
		lineDelta := len(replacementLines) - deleteCount
		accumulatedDelta += lineDelta

		report.Success = true
		report.AppliedAt = bestMatchIdx + 1
		report.OffsetDelta = lineDelta
		report.FuzzUsed = fuzzUsed
		res.Reports = append(res.Reports, report)
		res.HunksApplied++

		curLines = newBuffer
	}

	res.Success = true
	res.PatchedBytes = []byte(strings.Join(curLines, newline))
	// If original ended with newline, preserve it
	if len(orig) > 0 && orig[len(orig)-1] == '\n' && (len(res.PatchedBytes) == 0 || res.PatchedBytes[len(res.PatchedBytes)-1] != '\n') {
		res.PatchedBytes = append(res.PatchedBytes, '\n')
	}

	return res, nil
}

// matchesAt checks if targetLines starting at pos match candidateLines exactly.
func matchesAt(targetLines []string, pos int, candidateLines []string) bool {
	if pos < 0 || pos+len(candidateLines) > len(targetLines) {
		return false
	}
	for i, cand := range candidateLines {
		if strings.TrimRight(targetLines[pos+i], "\r") != strings.TrimRight(cand, "\r") {
			return false
		}
	}
	return true
}

func splitLines(text string) ([]string, error) {
	var lines []string
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 64*1024), maxDiffScanTokenBytes)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return lines, nil
}

// GenerateReversePatch creates an inverted patch that reverses the effect of the given patch.
func GenerateReversePatch(patch *FilePatch) *FilePatch {
	rev := &FilePatch{
		OldPath:  patch.NewPath,
		NewPath:  patch.OldPath,
		IsNew:    patch.IsDelete,
		IsDelete: patch.IsNew,
		Hunks:    make([]*Hunk, 0, len(patch.Hunks)),
	}

	for _, h := range patch.Hunks {
		revHunk := &Hunk{
			OldStart: h.NewStart,
			OldCount: h.NewCount,
			NewStart: h.OldStart,
			NewCount: h.OldCount,
			Heading:  h.Heading,
			Lines:    make([]string, 0, len(h.Lines)),
		}

		for _, l := range h.Lines {
			if len(l) == 0 {
				continue
			}
			prefix := l[0]
			text := l[1:]
			if prefix == '+' {
				revHunk.Lines = append(revHunk.Lines, "-"+text)
			} else if prefix == '-' {
				revHunk.Lines = append(revHunk.Lines, "+"+text)
			} else {
				revHunk.Lines = append(revHunk.Lines, l)
			}
		}
		rev.Hunks = append(rev.Hunks, revHunk)
	}

	return rev
}

// FormatUnifiedDiff serializes a UnifiedDiff back to a standard unified diff string.
func FormatUnifiedDiff(ud *UnifiedDiff) string {
	var sb strings.Builder
	for _, p := range ud.Patches {
		oldP := p.OldPath
		if oldP == "" {
			oldP = "/dev/null"
		} else {
			oldP = "a/" + oldP
		}

		newP := p.NewPath
		if newP == "" {
			newP = "/dev/null"
		} else {
			newP = "b/" + newP
		}

		sb.WriteString(fmt.Sprintf("--- %s\n", oldP))
		sb.WriteString(fmt.Sprintf("+++ %s\n", newP))

		for _, h := range p.Hunks {
			sb.WriteString(fmt.Sprintf("@@ -%d,%d +%d,%d @@", h.OldStart, h.OldCount, h.NewStart, h.NewCount))
			if h.Heading != "" {
				sb.WriteString(" " + h.Heading)
			}
			sb.WriteString("\n")

			for _, l := range h.Lines {
				sb.WriteString(l)
				sb.WriteString("\n")
			}
		}
	}
	return sb.String()
}
