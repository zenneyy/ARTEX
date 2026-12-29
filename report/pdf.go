package report

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

type pdfStyledLine struct {
	text       string
	fontSize   float64
	indent     float64
	spaceAfter float64
	ruleAbove  bool
	isFooter   bool
}

// BuildTaskPDF renders a valid multi-page PDF 1.4 summary & finding report with
// subsetted embedded CJK TrueType fonts (Type0 / CIDFontType2 / Identity-H / ToUnicode).
func BuildTaskPDF(in TaskDocxInput) []byte {
	genAt := in.GeneratedAt
	if genAt.IsZero() {
		genAt = time.Now()
	}

	items := append([]*db.DBFinding(nil), in.Findings...)
	sortFindingsForExport(items)

	lang := ResolveLang(in.Lang, in.ProgramProfile, items...)
	blocks := buildTaskPDFBlocks(in, items, genAt, lang)

	font, err := loadEmbeddedFont()
	if err != nil {
		var plain []string
		for _, b := range blocks {
			plain = append(plain, b.text)
		}
		return renderLinesToPDF(plain)
	}

	texts := make([]string, 0, len(blocks)+16)
	for _, b := range blocks {
		texts = append(texts, b.text)
	}
	texts = append(texts, "ARTEX 第 页 / 共 | Page / 0123456789")
	subset, err := font.subsetForText(texts)
	if err != nil {
		var plain []string
		for _, b := range blocks {
			plain = append(plain, b.text)
		}
		return renderLinesToPDF(plain)
	}

	return renderBlocksToPDF(blocks, subset, lang)
}

// BuildFindingPDF renders a single-finding PDF 1.4 deliverable with full CJK font support.
func BuildFindingPDF(in FindingDocxInput) []byte {
	lang := ResolveLang(in.Lang, in.ProgramProfile, in.Finding)
	if in.Finding == nil {
		return BuildTaskPDF(TaskDocxInput{
			Title:          "Single Finding Report",
			Goal:           "Finding not found",
			GeneratedAt:    in.GeneratedAt,
			Customer:       in.Customer,
			Classification: in.Classification,
			Lang:           lang,
			ProgramProfile: in.ProgramProfile,
		})
	}
	var retests map[int64][]*db.FindingRetest
	if len(in.Retests) > 0 {
		retests = map[int64][]*db.FindingRetest{in.Finding.ID: in.Retests}
	}
	defaultGoal := "单漏洞验证与复现交付报告"
	if lang == db.ReportLangEN {
		defaultGoal = "Single-finding security assessment and reproduction deliverable"
	}
	return BuildTaskPDF(TaskDocxInput{
		Title:          findingTitle(in.Finding),
		Goal:           nz(in.Finding.TaskDescription, defaultGoal),
		GeneratedAt:    in.GeneratedAt,
		Findings:       []*db.DBFinding{in.Finding},
		AssetNames:     in.AssetNameMap,
		ArtifactNames:  in.ArtifactNames,
		Retests:        retests,
		Customer:       in.Customer,
		Classification: in.Classification,
		Lang:           lang,
		ProgramProfile: in.ProgramProfile,
	})
}

func buildTaskPDFBlocks(in TaskDocxInput, items []*db.DBFinding, genAt time.Time, lang string) []pdfStyledLine {
	lp := getLangPack(lang)
	isBounty := in.ProgramProfile != nil && in.ProgramProfile.IsBountyPlatform()

	var out []pdfStyledLine
	addHeading := func(size float64, text string, ruleAbove bool) {
		out = append(out, pdfStyledLine{
			text:       cleanText(text),
			fontSize:   size,
			spaceAfter: 4,
			ruleAbove:  ruleAbove,
		})
	}
	addPara := func(text string, size, indent, spaceAfter float64) {
		text = strings.TrimRight(cleanText(text), " \t\r\n")
		if text == "" {
			return
		}
		out = append(out, pdfStyledLine{
			text:       text,
			fontSize:   size,
			indent:     indent,
			spaceAfter: spaceAfter,
		})
	}
	addGap := func() {
		out = append(out, pdfStyledLine{text: "", fontSize: 9, spaceAfter: 5})
	}

	addHeading(15, fmt.Sprintf("ARTEX %s — %s", lp.DocTitlePrefix, nz(in.Title, lp.UnnamedTask)), false)
	if cls := strings.TrimSpace(in.Classification); cls != "" {
		addPara(lp.Classification+": "+cls, 9.5, 0, 2)
	}
	if cust := strings.TrimSpace(in.Customer); cust != "" {
		addPara(lp.Client+": "+cust, 9.5, 0, 2)
	}
	if tw := strings.TrimSpace(in.TestWindow); tw != "" {
		addPara(lp.TestWindow+": "+tw, 9.5, 0, 2)
	}
	addPara(lp.GeneratedAt+": "+FormatTimeUTC(genAt), 9.5, 0, 2)
	if goal := strings.TrimSpace(in.Goal); goal != "" {
		addPara(lp.TaskGoal+": "+goal, 9.5, 0, 4)
	}

	counts := map[string]int{}
	for _, f := range items {
		sev := strings.ToLower(strings.TrimSpace(nz(f.Severity, "info")))
		if sev == "informative" || sev == "none" {
			sev = "info"
		}
		counts[sev]++
	}
	if lang == db.ReportLangEN {
		addHeading(12, "1. Executive Summary", true)
		excepPrefix := ""
		if counts["exceptional"] > 0 {
			excepPrefix = fmt.Sprintf("Exceptional %d / ", counts["exceptional"])
		}
		addPara(fmt.Sprintf(
			"Confirmed Findings: %d (%sCritical %d / High %d / Medium %d / Low %d / Info %d)",
			len(items), excepPrefix, counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"],
		), 9.5, 8, 3)
	} else {
		addHeading(12, "一、执行摘要", true)
		excepPrefix := ""
		if counts["exceptional"] > 0 {
			excepPrefix = fmt.Sprintf("超危 %d / ", counts["exceptional"])
		}
		addPara(fmt.Sprintf(
			"确认漏洞总数: %d （%s严重 %d / 高危 %d / 中危 %d / 低危 %d / 信息 %d）",
			len(items), excepPrefix, counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"],
		), 9.5, 8, 3)
	}

	if len(in.AssetCounts) > 0 {
		types := make([]string, 0, len(in.AssetCounts))
		for k := range in.AssetCounts {
			types = append(types, k)
		}
		sort.Strings(types)
		var parts []string
		for _, k := range types {
			parts = append(parts, fmt.Sprintf("%s %d", assetTypeLabel(k, lang), in.AssetCounts[k]))
		}
		if lang == db.ReportLangEN {
			addPara("Managed Assets: "+strings.Join(parts, ", "), 9.5, 8, 4)
		} else {
			addPara("纳管资产统计: "+strings.Join(parts, "、"), 9.5, 8, 4)
		}
	}

	if len(in.Goals) > 0 {
		met, total := GoalTally(in.Goals)
		addHeading(12, lp.GoalStatus, true)
		addPara(fmt.Sprintf(lp.GoalsTotalMet, total, met), 9.5, 8, 3)
		for i, g := range in.Goals {
			mark := lp.GoalUnmet
			if g.Met() {
				mark = lp.GoalMet
			}
			line := fmt.Sprintf("%d. [%s] %s", i+1, mark, g.Text)
			if strings.TrimSpace(g.Criteria) != "" {
				if lang == db.ReportLangEN {
					line += " (" + lp.AcceptanceCriteria + ": " + strings.TrimSpace(g.Criteria) + ")"
				} else {
					line += "（" + lp.AcceptanceCriteria + ": " + strings.TrimSpace(g.Criteria) + "）"
				}
			}
			addPara(line, 9.5, 10, 2)
		}
	}

	if c := in.Coverage; c != nil {
		addHeading(12, lp.CoverageTitle, true)
		addPara(fmt.Sprintf(lp.CoverageStatsFmt, c.Assets, c.Tested, c.InProgress, c.Findings), 9.5, 8, 3)
		for _, row := range c.Rows {
			addPara(fmt.Sprintf(
				"- [%s / %s] %s: %d | %s: %s",
				nz(row.Dimension, "-"), assetTypeLabel(nz(row.AssetType, "-"), lang),
				lp.CoverageColUntested, row.Untested, lp.CoverageColSamples, nz(row.Samples, lp.None),
			), 9, 12, 2)
		}
		if strings.TrimSpace(c.Note) != "" {
			addPara(c.Note, 9, 8, 4)
		}
	}

	addHeading(12, lp.FindingsDetailTitle, true)
	if len(items) == 0 {
		addPara(lp.NoFindings, 9.5, 8, 6)
	} else {
		for idx, f := range items {
			itemLang := lang
			if in.Lang == "" {
				itemLang = ResolveLang("", in.ProgramProfile, f)
			}
			itemLP := getLangPack(itemLang)
			addHeading(10.5, fmt.Sprintf("%d. [%s] %s", idx+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f)), idx > 0)
			meta := fmt.Sprintf("%s: %s | %s: %s", itemLP.CategoryLabel, nz(f.VulnClass, itemLP.None), itemLP.StatusCol, triageStatusLabel(f.Status, itemLang))
			if len(f.AssetIDs) > 0 && len(in.AssetNames) > 0 {
				var assets []string
				for _, aid := range f.AssetIDs {
					if name := strings.TrimSpace(in.AssetNames[aid]); name != "" {
						assets = append(assets, name)
					}
				}
				if len(assets) > 0 {
					meta += " | " + itemLP.AssetsAffectedLabel + ": " + strings.Join(assets, ", ")
				}
			}
			addPara(meta, 9, 8, 2)
			cleanBody := RenderCleanFindingBody(f, in.ArtifactNames, itemLang)
			if cleanBody != "" {
				for _, ln := range strings.Split(clipPDF(cleanBody, in.PDFBodyMaxChars), "\n") {
					addPara(ln, 9, 8, 1.5)
				}
			}
			if !isBounty {
				if rts := in.Retests[f.ID]; len(rts) > 0 {
					for _, rt := range rts {
						ts := FormatTimeUTC(rt.CreatedAt)
						verdict := retestVerdictLabel(rt.Verdict, itemLang)
						detail := retestDetailText(rt)
						if detail != "" {
							addPara(fmt.Sprintf("%s [%s] %s: %s", itemLP.RetestSectionTitle, verdict, ts, detail), 8.5, 14, 2)
						} else {
							addPara(fmt.Sprintf("%s [%s] %s", itemLP.RetestSectionTitle, verdict, ts), 8.5, 14, 2)
						}
					}
				}
			}
			addGap()
		}
	}

	if len(in.AppendixAssets) > 0 {
		addHeading(12, lp.AppendixTitle, true)
		types := make([]string, 0, len(in.AppendixAssets))
		for k := range in.AppendixAssets {
			types = append(types, k)
		}
		sort.Strings(types)
		for _, k := range types {
			vals := in.AppendixAssets[k]
			addPara(fmt.Sprintf("%s (%d):", assetTypeLabel(k, lang), len(vals)), 9.5, 8, 2)
			limit := len(vals)
			if in.AppendixAssetCap > 0 && limit > in.AppendixAssetCap {
				limit = in.AppendixAssetCap
			}
			for i := 0; i < limit; i++ {
				addPara("- "+vals[i], 8.5, 16, 1)
			}
			if limit < len(vals) {
				addPara(fmt.Sprintf(lp.OmittedAssetsFmt, len(vals)-limit), 8.5, 16, 3)
			}
		}
	}

	return out
}

func renderBlocksToPDF(blocks []pdfStyledLine, subset *ttfSubset, lang string) []byte {
	const (
		pageW    = 595.0
		pageH    = 842.0
		marginL  = 46.0
		marginR  = 46.0
		topY     = 792.0
		bottomY  = 58.0
		contentW = pageW - marginL - marginR
	)

	type drawLine struct {
		text      string
		fontSize  float64
		x, y      float64
		ruleAbove bool
	}

	var pages [][]drawLine
	var curPage []drawLine
	y := topY

	newPage := func() {
		if len(curPage) > 0 {
			pages = append(pages, curPage)
		}
		curPage = nil
		y = topY
	}

	for _, blk := range blocks {
		if blk.text == "" {
			y -= blk.spaceAfter
			if y < bottomY {
				newPage()
			}
			continue
		}
		wrapped := subset.wrapText(blk.text, contentW-blk.indent, blk.fontSize)
		lineStep := blk.fontSize * 1.42
		if y-(float64(len(wrapped))*lineStep) < bottomY && len(curPage) > 0 && len(wrapped) <= 4 {
			newPage()
		}
		for idx, wline := range wrapped {
			if y-lineStep < bottomY {
				newPage()
			}
			curPage = append(curPage, drawLine{
				text:      wline,
				fontSize:  blk.fontSize,
				x:         marginL + blk.indent,
				y:         y,
				ruleAbove: idx == 0 && blk.ruleAbove,
			})
			y -= lineStep
		}
		y -= blk.spaceAfter
	}
	if len(curPage) > 0 || len(pages) == 0 {
		pages = append(pages, curPage)
	}

	totalPages := len(pages)
	contentStreams := make([][]byte, totalPages)
	for pIdx, pg := range pages {
		var sb strings.Builder
		sb.WriteString("0.12 0.14 0.18 rg\n")
		for _, dl := range pg {
			if dl.ruleAbove {
				ruleY := dl.y + dl.fontSize + 4
				sb.WriteString("q\n0.82 0.85 0.90 RG\n0.6 w\n")
				fmt.Fprintf(&sb, "%.2f %.2f m %.2f %.2f l S\nQ\n", marginL, ruleY, pageW-marginR, ruleY)
			}
			sb.WriteString("BT\n")
			fmt.Fprintf(&sb, "/F1 %.2f Tf\n1 0 0 1 %.2f %.2f Tm\n", dl.fontSize, dl.x, dl.y)
			sb.WriteString(subset.encodePDFHex(dl.text))
			sb.WriteString(" Tj\nET\n")
		}
		// Footer
		footer := fmt.Sprintf("ARTEX | 第 %d / %d 页", pIdx+1, totalPages)
		if lang == db.ReportLangEN {
			footer = fmt.Sprintf("ARTEX | Page %d / %d", pIdx+1, totalPages)
		}
		sb.WriteString("q\n0.45 0.48 0.55 rg\nBT\n")
		fmt.Fprintf(&sb, "/F1 8.50 Tf\n1 0 0 1 %.2f %.2f Tm\n", marginL, 32.0)
		sb.WriteString(subset.encodePDFHex(footer))
		sb.WriteString(" Tj\nET\nQ\n")

		var comp bytes.Buffer
		zw, err := zlib.NewWriterLevel(&comp, zlib.DefaultCompression)
		if err == nil {
			_, _ = zw.Write([]byte(sb.String()))
			_ = zw.Close()
			contentStreams[pIdx] = comp.Bytes()
		} else {
			contentStreams[pIdx] = []byte(sb.String())
		}
	}

	toUnicode := subset.buildToUnicodeCMap()
	ttfObjLen := len(subset.ttfBytes)

	// PDF Objects:
	// 1: Catalog
	// 2: Pages
	// 3: Type0 Font
	// 4: CIDFontType2
	// 5: FontDescriptor
	// 6: ToUnicode CMap
	// 7: FontFile2 (zlib FlateDecode)
	// 8..: Page + Content pairs
	totalObjects := 7 + totalPages*2
	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	offsets := make([]int, totalObjects+1)

	writeObjRaw := func(id int, body []byte) {
		offsets[id] = out.Len()
		out.WriteString(strconv.Itoa(id))
		out.WriteString(" 0 obj\n")
		out.Write(body)
		out.WriteString("\nendobj\n")
	}
	writeObjStr := func(id int, body string) {
		writeObjRaw(id, []byte(body))
	}

	writeObjStr(1, "<< /Type /Catalog /Pages 2 0 R >>")

	var kids strings.Builder
	for i := 0; i < totalPages; i++ {
		if i > 0 {
			kids.WriteByte(' ')
		}
		fmt.Fprintf(&kids, "%d 0 R", 8+i*2)
	}
	writeObjStr(2, fmt.Sprintf("<< /Type /Pages /Kids [ %s ] /Count %d >>", kids.String(), totalPages))
	writeObjStr(3, "<< /Type /Font /Subtype /Type0 /BaseFont /ARTEX-FangSong /Encoding /Identity-H /DescendantFonts [4 0 R] /ToUnicode 6 0 R >>")
	writeObjStr(4, fmt.Sprintf(
		"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /ARTEX-FangSong /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor 5 0 R /W %s /CIDToGIDMap /Identity >>",
		subset.widthsPDFArray(),
	))
	writeObjStr(5, fmt.Sprintf(
		"<< /Type /FontDescriptor /FontName /ARTEX-FangSong /Flags 4 /FontBBox [%d %d %d %d] /ItalicAngle 0 /Ascent %d /Descent %d /CapHeight %d /StemV 80 /FontFile2 7 0 R >>",
		subset.bbox[0], subset.bbox[1], subset.bbox[2], subset.bbox[3],
		subset.ascender, subset.descender, subset.ascender,
	))

	var uBuf bytes.Buffer
	fmt.Fprintf(&uBuf, "<< /Length %d >>\nstream\n", len(toUnicode))
	uBuf.Write(toUnicode)
	uBuf.WriteString("\nendstream")
	writeObjRaw(6, uBuf.Bytes())

	var fBuf bytes.Buffer
	fmt.Fprintf(&fBuf, "<< /Length %d /Length1 %d /Filter /FlateDecode >>\nstream\n", len(subset.compressed), ttfObjLen)
	fBuf.Write(subset.compressed)
	fBuf.WriteString("\nendstream")
	writeObjRaw(7, fBuf.Bytes())

	for i, cStream := range contentStreams {
		pageObjID := 8 + i*2
		contObjID := pageObjID + 1
		writeObjStr(pageObjID, fmt.Sprintf(
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>",
			contObjID,
		))
		var cBuf bytes.Buffer
		fmt.Fprintf(&cBuf, "<< /Length %d /Filter /FlateDecode >>\nstream\n", len(cStream))
		cBuf.Write(cStream)
		cBuf.WriteString("\nendstream")
		writeObjRaw(contObjID, cBuf.Bytes())
	}

	xrefOffset := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", totalObjects+1)
	for i := 1; i <= totalObjects; i++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", totalObjects+1, xrefOffset)
	return out.Bytes()
}

func pdfCleanASCII(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 32 || r >= 127:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func clipPDF(s string, maxChars int) string {
	s = strings.TrimSpace(s)
	if maxChars <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxChars {
		return s
	}
	return string(runes[:maxChars]) + "\n... [truncated]"
}

func escapePDFLiteral(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `(`, `\(`)
	s = strings.ReplaceAll(s, `)`, `\)`)
	return s
}

func renderLinesToPDF(lines []string) []byte {
	const linesPerPage = 48
	var pages [][]string
	for i := 0; i < len(lines); i += linesPerPage {
		end := min(i+linesPerPage, len(lines))
		pages = append(pages, lines[i:end])
	}
	if len(pages) == 0 {
		pages = [][]string{{""}}
	}

	var objects []string
	objects = append(objects, "<< /Type /Catalog /Pages 2 0 R >>")
	var kids strings.Builder
	for i := range pages {
		fmt.Fprintf(&kids, "%d 0 R ", 4+i*2)
	}
	objects = append(objects, fmt.Sprintf("<< /Type /Pages /Kids [ %s] /Count %d >>", kids.String(), len(pages)))
	objects = append(objects, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	for i, pg := range pages {
		pageObj := fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>", 5+i*2)
		var stream strings.Builder
		stream.WriteString("BT\n/F1 10 Tf\n14 TL\n46 792 Td\n")
		for j, line := range pg {
			if j > 0 {
				stream.WriteString("T*\n")
			}
			stream.WriteByte('(')
			stream.WriteString(escapePDFLiteral(pdfCleanASCII(line)))
			stream.WriteString(") Tj\n")
		}
		stream.WriteString("ET")
		content := stream.String()
		contentObj := fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content)
		objects = append(objects, pageObj, contentObj)
	}

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objects)+1)
	for i, obj := range objects {
		offsets[i+1] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", i+1, obj)
	}
	xrefOffset := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for i := 1; i <= len(objects); i++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xrefOffset)
	return out.Bytes()
}
