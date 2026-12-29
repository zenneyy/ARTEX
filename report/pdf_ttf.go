package report

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"
)

type sfntTable struct {
	tag  string
	data []byte
}

type parsedSFNT struct {
	tables       map[string][]byte
	unitsPerEm   uint16
	xMin, yMin   int16
	xMax, yMax   int16
	ascender     int16
	descender    int16
	lineGap      int16
	locaFmt      int16
	numHMetrics  uint16
	numGlyphs    uint16
	locaOffsets  []uint32
	unicodeToGID map[rune]uint16
}

type ttfSubset struct {
	ttfBytes     []byte
	compressed   []byte
	unitsPerEm   int
	bbox         [4]int
	ascender     int
	descender    int
	widths1000   []int
	runeToNewGID map[rune]uint16
	newGIDToRune map[uint16]rune
}

var (
	embeddedFontOnce sync.Once
	embeddedFont     *parsedSFNT
	embeddedFontErr  error
)

func loadEmbeddedFont() (*parsedSFNT, error) {
	embeddedFontOnce.Do(func() {
		raw, err := gongwenFontFS.ReadFile("fonts/fangsong_gb2312.ttf")
		if err != nil {
			embeddedFontErr = err
			return
		}
		embeddedFont, embeddedFontErr = parseSFNT(raw)
	})
	return embeddedFont, embeddedFontErr
}

func parseSFNT(data []byte) (*parsedSFNT, error) {
	if len(data) < 12 {
		return nil, errors.New("sfnt too short")
	}
	numTables := int(binary.BigEndian.Uint16(data[4:6]))
	if len(data) < 12+numTables*16 {
		return nil, errors.New("sfnt table directory truncated")
	}
	tables := make(map[string][]byte, numTables)
	for i := 0; i < numTables; i++ {
		rec := data[12+i*16 : 28+i*16]
		tag := string(rec[0:4])
		off := int(binary.BigEndian.Uint32(rec[8:12]))
		ln := int(binary.BigEndian.Uint32(rec[12:16]))
		if off < 0 || ln < 0 || off+ln > len(data) {
			return nil, fmt.Errorf("sfnt table %q out of bounds", tag)
		}
		tables[tag] = data[off : off+ln]
	}

	for _, req := range []string{"head", "hhea", "maxp", "cmap", "loca", "glyf", "hmtx"} {
		if _, ok := tables[req]; !ok {
			return nil, fmt.Errorf("sfnt missing required table %q", req)
		}
	}

	head := tables["head"]
	hhea := tables["hhea"]
	maxp := tables["maxp"]
	if len(head) < 54 || len(hhea) < 36 || len(maxp) < 6 {
		return nil, errors.New("sfnt core header table truncated")
	}

	f := &parsedSFNT{
		tables:       tables,
		unitsPerEm:   binary.BigEndian.Uint16(head[18:20]),
		xMin:         int16(binary.BigEndian.Uint16(head[36:38])),
		yMin:         int16(binary.BigEndian.Uint16(head[38:40])),
		xMax:         int16(binary.BigEndian.Uint16(head[40:42])),
		yMax:         int16(binary.BigEndian.Uint16(head[42:44])),
		locaFmt:      int16(binary.BigEndian.Uint16(head[50:52])),
		ascender:     int16(binary.BigEndian.Uint16(hhea[4:6])),
		descender:    int16(binary.BigEndian.Uint16(hhea[6:8])),
		lineGap:      int16(binary.BigEndian.Uint16(hhea[8:10])),
		numHMetrics:  binary.BigEndian.Uint16(hhea[34:36]),
		numGlyphs:    binary.BigEndian.Uint16(maxp[4:6]),
		unicodeToGID: make(map[rune]uint16),
	}
	if f.unitsPerEm == 0 {
		f.unitsPerEm = 1000
	}

	loca := tables["loca"]
	glyfLen := uint32(len(tables["glyf"]))
	expectedLoca := int(f.numGlyphs) + 1
	f.locaOffsets = make([]uint32, expectedLoca)
	if f.locaFmt == 0 {
		if len(loca) < expectedLoca*2 {
			return nil, errors.New("short loca truncated")
		}
		for i := 0; i < expectedLoca; i++ {
			off := uint32(binary.BigEndian.Uint16(loca[i*2:i*2+2])) * 2
			if off > glyfLen {
				off = glyfLen
			}
			f.locaOffsets[i] = off
		}
	} else {
		if len(loca) < expectedLoca*4 {
			return nil, errors.New("long loca truncated")
		}
		for i := 0; i < expectedLoca; i++ {
			off := binary.BigEndian.Uint32(loca[i*4 : i*4+4])
			if off > glyfLen {
				off = glyfLen
			}
			f.locaOffsets[i] = off
		}
	}

	if err := f.parseCmap(tables["cmap"]); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *parsedSFNT) parseCmap(cmap []byte) error {
	if len(cmap) < 4 {
		return errors.New("cmap truncated")
	}
	numSub := int(binary.BigEndian.Uint16(cmap[2:4]))
	if len(cmap) < 4+numSub*8 {
		return errors.New("cmap subtable directory truncated")
	}

	var bestFmt4 []byte
	var bestFmt12 []byte
	for i := 0; i < numSub; i++ {
		rec := cmap[4+i*8 : 12+i*8]
		plat := binary.BigEndian.Uint16(rec[0:2])
		enc := binary.BigEndian.Uint16(rec[2:4])
		off := int(binary.BigEndian.Uint32(rec[4:8]))
		if off < 0 || off+4 > len(cmap) {
			continue
		}
		sub := cmap[off:]
		fmtID := binary.BigEndian.Uint16(sub[0:2])
		isUnicode := (plat == 3 && (enc == 1 || enc == 10)) || plat == 0
		if !isUnicode {
			continue
		}
		if fmtID == 12 && bestFmt12 == nil {
			bestFmt12 = sub
		} else if fmtID == 4 && bestFmt4 == nil {
			bestFmt4 = sub
		}
	}

	if bestFmt4 != nil {
		f.parseCmapFormat4(bestFmt4)
	}
	if bestFmt12 != nil {
		f.parseCmapFormat12(bestFmt12)
	}
	if len(f.unicodeToGID) == 0 {
		return errors.New("no unicode cmap subtable found")
	}
	return nil
}

func (f *parsedSFNT) parseCmapFormat4(sub []byte) {
	if len(sub) < 16 {
		return
	}
	segCountX2 := int(binary.BigEndian.Uint16(sub[6:8]))
	segCount := segCountX2 / 2
	endBase := 14
	startBase := endBase + segCountX2 + 2
	deltaBase := startBase + segCountX2
	rangeBase := deltaBase + segCountX2
	if rangeBase+segCountX2 > len(sub) {
		return
	}
	for i := 0; i < segCount; i++ {
		endC := binary.BigEndian.Uint16(sub[endBase+i*2 : endBase+i*2+2])
		startC := binary.BigEndian.Uint16(sub[startBase+i*2 : startBase+i*2+2])
		if startC == 0xFFFF && endC == 0xFFFF {
			break
		}
		idDelta := int32(int16(binary.BigEndian.Uint16(sub[deltaBase+i*2 : deltaBase+i*2+2])))
		idRangeOff := int(binary.BigEndian.Uint16(sub[rangeBase+i*2 : rangeBase+i*2+2]))
		for c := uint32(startC); c <= uint32(endC); c++ {
			var gid uint16
			if idRangeOff == 0 {
				gid = uint16((int32(c) + idDelta) & 0xFFFF)
			} else {
				idx := rangeBase + i*2 + idRangeOff + int(c-uint32(startC))*2
				if idx+2 > len(sub) {
					continue
				}
				val := binary.BigEndian.Uint16(sub[idx : idx+2])
				if val != 0 {
					gid = uint16((int32(val) + idDelta) & 0xFFFF)
				}
			}
			if gid != 0 {
				f.unicodeToGID[rune(c)] = gid
			}
		}
	}
}

func (f *parsedSFNT) parseCmapFormat12(sub []byte) {
	if len(sub) < 16 {
		return
	}
	numGroups := int(binary.BigEndian.Uint32(sub[12:16]))
	if 16+numGroups*12 > len(sub) {
		return
	}
	for i := 0; i < numGroups; i++ {
		g := sub[16+i*12 : 28+i*12]
		startChar := binary.BigEndian.Uint32(g[0:4])
		endChar := binary.BigEndian.Uint32(g[4:8])
		startGID := binary.BigEndian.Uint32(g[8:12])
		for c := startChar; c <= endChar && c <= 0x10FFFF; c++ {
			gid := uint16(startGID + (c - startChar))
			if gid != 0 {
				f.unicodeToGID[rune(c)] = gid
			}
		}
	}
}

func (f *parsedSFNT) hMetric(origGID uint16) (adv uint16, lsb int16) {
	hmtx := f.tables["hmtx"]
	nh := f.numHMetrics
	if nh == 0 {
		return 0, 0
	}
	if origGID < nh {
		off := int(origGID) * 4
		if off+4 <= len(hmtx) {
			return binary.BigEndian.Uint16(hmtx[off : off+2]), int16(binary.BigEndian.Uint16(hmtx[off+2 : off+4]))
		}
	}
	lastAdvOff := int(nh-1) * 4
	if lastAdvOff+2 <= len(hmtx) {
		adv = binary.BigEndian.Uint16(hmtx[lastAdvOff : lastAdvOff+2])
	}
	lsbOff := int(nh)*4 + int(origGID-nh)*2
	if lsbOff+2 <= len(hmtx) {
		lsb = int16(binary.BigEndian.Uint16(hmtx[lsbOff : lsbOff+2]))
	}
	return adv, lsb
}

func (f *parsedSFNT) glyphSlice(origGID uint16) []byte {
	idx := int(origGID)
	if idx < 0 || idx+1 >= len(f.locaOffsets) {
		return nil
	}
	start := f.locaOffsets[idx]
	end := f.locaOffsets[idx+1]
	if start >= end || int(end) > len(f.tables["glyf"]) {
		return nil
	}
	return f.tables["glyf"][start:end]
}

func (f *parsedSFNT) subsetForText(texts []string) (*ttfSubset, error) {
	keptSet := map[uint16]bool{0: true}
	runeToOrig := make(map[rune]uint16)

	addRune := func(r rune) {
		if gid, ok := f.unicodeToGID[r]; ok && int(gid) < int(f.numGlyphs) {
			keptSet[gid] = true
			runeToOrig[r] = gid
		}
	}
	for _, r := range []rune{' ', '?', '-', '.', ':', '/', '[', ']'} {
		addRune(r)
	}
	for _, s := range texts {
		for _, r := range s {
			if r == '\r' || r == '\n' || r == '\t' {
				continue
			}
			addRune(r)
		}
	}

	// Traverse composite glyph components recursively.
	queue := make([]uint16, 0, len(keptSet))
	for gid := range keptSet {
		queue = append(queue, gid)
	}
	for head := 0; head < len(queue); head++ {
		g := f.glyphSlice(queue[head])
		if len(g) < 10 {
			continue
		}
		numContours := int16(binary.BigEndian.Uint16(g[0:2]))
		if numContours >= 0 {
			continue
		}
		pos := 10
		for pos+4 <= len(g) {
			flags := binary.BigEndian.Uint16(g[pos : pos+2])
			compGID := binary.BigEndian.Uint16(g[pos+2 : pos+4])
			if int(compGID) < int(f.numGlyphs) && !keptSet[compGID] {
				keptSet[compGID] = true
				queue = append(queue, compGID)
			}
			pos += 4
			if flags&0x0001 != 0 {
				pos += 4
			} else {
				pos += 2
			}
			switch {
			case flags&0x0008 != 0:
				pos += 2
			case flags&0x0040 != 0:
				pos += 4
			case flags&0x0080 != 0:
				pos += 8
			}
			if flags&0x0020 == 0 {
				break
			}
		}
	}

	keptOrig := make([]uint16, 0, len(keptSet))
	for gid := range keptSet {
		keptOrig = append(keptOrig, gid)
	}
	sort.Slice(keptOrig, func(i, j int) bool { return keptOrig[i] < keptOrig[j] })

	origToNew := make(map[uint16]uint16, len(keptOrig))
	for newGID, origGID := range keptOrig {
		origToNew[origGID] = uint16(newGID)
	}

	runeToNewGID := make(map[rune]uint16, len(runeToOrig))
	newGIDToRune := make(map[uint16]rune, len(runeToOrig))
	for r, origGID := range runeToOrig {
		ng := origToNew[origGID]
		runeToNewGID[r] = ng
		if _, exists := newGIDToRune[ng]; !exists {
			newGIDToRune[ng] = r
		}
	}

	// Build subset glyf + long loca + hmtx + PDF /W metrics.
	var glyfBuf bytes.Buffer
	locaBuf := make([]byte, (len(keptOrig)+1)*4)
	hmtxBuf := make([]byte, len(keptOrig)*4)
	widths1000 := make([]int, len(keptOrig))
	scale := 1000.0 / float64(f.unitsPerEm)

	for newGID, origGID := range keptOrig {
		binary.BigEndian.PutUint32(locaBuf[newGID*4:newGID*4+4], uint32(glyfBuf.Len()))
		raw := f.glyphSlice(origGID)
		if len(raw) > 0 {
			cloned := append([]byte(nil), raw...)
			if len(cloned) >= 10 && int16(binary.BigEndian.Uint16(cloned[0:2])) < 0 {
				pos := 10
				for pos+4 <= len(cloned) {
					flags := binary.BigEndian.Uint16(cloned[pos : pos+2])
					compOrig := binary.BigEndian.Uint16(cloned[pos+2 : pos+4])
					binary.BigEndian.PutUint16(cloned[pos+2:pos+4], origToNew[compOrig])
					pos += 4
					if flags&0x0001 != 0 {
						pos += 4
					} else {
						pos += 2
					}
					switch {
					case flags&0x0008 != 0:
						pos += 2
					case flags&0x0040 != 0:
						pos += 4
					case flags&0x0080 != 0:
						pos += 8
					}
					if flags&0x0020 == 0 {
						break
					}
				}
			}
			glyfBuf.Write(cloned)
			for glyfBuf.Len()%4 != 0 {
				glyfBuf.WriteByte(0)
			}
		}

		adv, lsb := f.hMetric(origGID)
		binary.BigEndian.PutUint16(hmtxBuf[newGID*4:newGID*4+2], adv)
		binary.BigEndian.PutUint16(hmtxBuf[newGID*4+2:newGID*4+4], uint16(lsb))
		widths1000[newGID] = int(math.Round(float64(adv) * scale))
	}
	binary.BigEndian.PutUint32(locaBuf[len(keptOrig)*4:], uint32(glyfBuf.Len()))

	headBuf := append([]byte(nil), f.tables["head"]...)
	binary.BigEndian.PutUint32(headBuf[8:12], 0)
	binary.BigEndian.PutUint16(headBuf[50:52], 1) // long loca format

	hheaBuf := append([]byte(nil), f.tables["hhea"]...)
	binary.BigEndian.PutUint16(hheaBuf[34:36], uint16(len(keptOrig)))

	maxpBuf := append([]byte(nil), f.tables["maxp"]...)
	binary.BigEndian.PutUint16(maxpBuf[4:6], uint16(len(keptOrig)))

	cmapBuf := buildSubsetCmap(runeToNewGID)

	outTables := []sfntTable{
		{tag: "cmap", data: cmapBuf},
		{tag: "glyf", data: glyfBuf.Bytes()},
		{tag: "head", data: headBuf},
		{tag: "hhea", data: hheaBuf},
		{tag: "hmtx", data: hmtxBuf},
		{tag: "loca", data: locaBuf},
		{tag: "maxp", data: maxpBuf},
	}
	for _, opt := range []string{"OS/2", "cvt ", "fpgm", "name", "post", "prep"} {
		if tbl, ok := f.tables[opt]; ok && len(tbl) > 0 {
			outTables = append(outTables, sfntTable{tag: opt, data: append([]byte(nil), tbl...)})
		}
	}

	ttfBytes := assembleSFNT(outTables)
	var compressed bytes.Buffer
	zw, err := zlib.NewWriterLevel(&compressed, zlib.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(ttfBytes); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}

	return &ttfSubset{
		ttfBytes:     ttfBytes,
		compressed:   compressed.Bytes(),
		unitsPerEm:   int(f.unitsPerEm),
		bbox:         [4]int{int(math.Round(float64(f.xMin) * scale)), int(math.Round(float64(f.yMin) * scale)), int(math.Round(float64(f.xMax) * scale)), int(math.Round(float64(f.yMax) * scale))},
		ascender:     int(math.Round(float64(f.ascender) * scale)),
		descender:    int(math.Round(float64(f.descender) * scale)),
		widths1000:   widths1000,
		runeToNewGID: runeToNewGID,
		newGIDToRune: newGIDToRune,
	}, nil
}

type cmapRun struct {
	start, end uint16
	delta      int16
}

func buildSubsetCmap(runeToGID map[rune]uint16) []byte {
	hasHigh := false
	for r := range runeToGID {
		if r > 0xFFFE {
			hasHigh = true
			break
		}
	}
	sub4 := buildSubsetCmapFormat4Subtable(runeToGID)
	if !hasHigh {
		out := make([]byte, 12+len(sub4))
		binary.BigEndian.PutUint16(out[0:2], 0)
		binary.BigEndian.PutUint16(out[2:4], 1)
		binary.BigEndian.PutUint16(out[4:6], 3)
		binary.BigEndian.PutUint16(out[6:8], 1)
		binary.BigEndian.PutUint32(out[8:12], 12)
		copy(out[12:], sub4)
		return out
	}

	sub12 := buildSubsetCmapFormat12Subtable(runeToGID)
	headerLen := 4 + 2*8
	sub4Off := headerLen
	sub12Off := sub4Off + len(sub4)
	out := make([]byte, sub12Off+len(sub12))
	binary.BigEndian.PutUint16(out[0:2], 0)
	binary.BigEndian.PutUint16(out[2:4], 2)
	// Record 0: Platform 3, Encoding 1 (Unicode BMP) -> Format 4
	binary.BigEndian.PutUint16(out[4:6], 3)
	binary.BigEndian.PutUint16(out[6:8], 1)
	binary.BigEndian.PutUint32(out[8:12], uint32(sub4Off))
	// Record 1: Platform 3, Encoding 10 (Unicode Full Repertoire) -> Format 12
	binary.BigEndian.PutUint16(out[12:14], 3)
	binary.BigEndian.PutUint16(out[14:16], 10)
	binary.BigEndian.PutUint32(out[16:20], uint32(sub12Off))
	copy(out[sub4Off:], sub4)
	copy(out[sub12Off:], sub12)
	return out
}

func buildSubsetCmapFormat4(runeToGID map[rune]uint16) []byte {
	sub := buildSubsetCmapFormat4Subtable(runeToGID)
	out := make([]byte, 12+len(sub))
	binary.BigEndian.PutUint16(out[0:2], 0)
	binary.BigEndian.PutUint16(out[2:4], 1)
	binary.BigEndian.PutUint16(out[4:6], 3)
	binary.BigEndian.PutUint16(out[6:8], 1)
	binary.BigEndian.PutUint32(out[8:12], 12)
	copy(out[12:], sub)
	return out
}

func buildSubsetCmapFormat4Subtable(runeToGID map[rune]uint16) []byte {
	type pair struct {
		cp  uint16
		gid uint16
	}
	pairs := make([]pair, 0, len(runeToGID))
	for r, gid := range runeToGID {
		if r >= 0 && r <= 0xFFFE {
			pairs = append(pairs, pair{cp: uint16(r), gid: gid})
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].cp < pairs[j].cp })

	var runs []cmapRun
	for _, p := range pairs {
		delta := int16(int32(p.gid) - int32(p.cp))
		if n := len(runs); n > 0 && runs[n-1].end+1 == p.cp && runs[n-1].delta == delta {
			runs[n-1].end = p.cp
		} else {
			runs = append(runs, cmapRun{start: p.cp, end: p.cp, delta: delta})
		}
	}
	runs = append(runs, cmapRun{start: 0xFFFF, end: 0xFFFF, delta: 1})

	segCount := len(runs)
	segCountX2 := segCount * 2
	searchRange := 2
	entrySelector := 0
	for searchRange*2 <= segCountX2 {
		searchRange *= 2
		entrySelector++
	}
	rangeShift := segCountX2 - searchRange

	subLen := 16 + segCount*8
	sub := make([]byte, subLen)
	binary.BigEndian.PutUint16(sub[0:2], 4)
	binary.BigEndian.PutUint16(sub[2:4], uint16(subLen))
	binary.BigEndian.PutUint16(sub[4:6], 0)
	binary.BigEndian.PutUint16(sub[6:8], uint16(segCountX2))
	binary.BigEndian.PutUint16(sub[8:10], uint16(searchRange))
	binary.BigEndian.PutUint16(sub[10:12], uint16(entrySelector))
	binary.BigEndian.PutUint16(sub[12:14], uint16(rangeShift))

	endOff := 14
	startOff := endOff + segCountX2 + 2
	deltaOff := startOff + segCountX2
	for i, r := range runs {
		binary.BigEndian.PutUint16(sub[endOff+i*2:endOff+i*2+2], r.end)
		binary.BigEndian.PutUint16(sub[startOff+i*2:startOff+i*2+2], r.start)
		binary.BigEndian.PutUint16(sub[deltaOff+i*2:deltaOff+i*2+2], uint16(r.delta))
	}
	return sub
}

func buildSubsetCmapFormat12Subtable(runeToGID map[rune]uint16) []byte {
	type pair struct {
		cp  uint32
		gid uint32
	}
	pairs := make([]pair, 0, len(runeToGID))
	for r, gid := range runeToGID {
		if r >= 0 && r <= 0x10FFFF {
			pairs = append(pairs, pair{cp: uint32(r), gid: uint32(gid)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].cp < pairs[j].cp })

	type group struct {
		startChar uint32
		endChar   uint32
		startGID  uint32
	}
	var groups []group
	for _, p := range pairs {
		if n := len(groups); n > 0 && groups[n-1].endChar+1 == p.cp && groups[n-1].startGID+(p.cp-groups[n-1].startChar) == p.gid {
			groups[n-1].endChar = p.cp
		} else {
			groups = append(groups, group{startChar: p.cp, endChar: p.cp, startGID: p.gid})
		}
	}

	subLen := 16 + len(groups)*12
	sub := make([]byte, subLen)
	binary.BigEndian.PutUint16(sub[0:2], 12)
	binary.BigEndian.PutUint16(sub[2:4], 0)
	binary.BigEndian.PutUint32(sub[4:8], uint32(subLen))
	binary.BigEndian.PutUint32(sub[8:12], 0)
	binary.BigEndian.PutUint32(sub[12:16], uint32(len(groups)))
	for i, g := range groups {
		off := 16 + i*12
		binary.BigEndian.PutUint32(sub[off:off+4], g.startChar)
		binary.BigEndian.PutUint32(sub[off+4:off+8], g.endChar)
		binary.BigEndian.PutUint32(sub[off+8:off+12], g.startGID)
	}
	return sub
}

func sfntChecksum(b []byte) uint32 {
	var sum uint32
	for i := 0; i < len(b); i += 4 {
		var chunk [4]byte
		copy(chunk[:], b[i:min(i+4, len(b))])
		sum += binary.BigEndian.Uint32(chunk[:])
	}
	return sum
}

func assembleSFNT(tables []sfntTable) []byte {
	sort.Slice(tables, func(i, j int) bool { return tables[i].tag < tables[j].tag })
	numTables := len(tables)
	entrySelector := 0
	maxPow2 := 1
	for maxPow2*2 <= numTables {
		maxPow2 *= 2
		entrySelector++
	}
	searchRange := maxPow2 * 16
	rangeShift := numTables*16 - searchRange

	headerLen := 12 + numTables*16
	totalLen := headerLen
	for _, t := range tables {
		padded := (len(t.data) + 3) &^ 3
		totalLen += padded
	}

	buf := make([]byte, totalLen)
	binary.BigEndian.PutUint32(buf[0:4], 0x00010000)
	binary.BigEndian.PutUint16(buf[4:6], uint16(numTables))
	binary.BigEndian.PutUint16(buf[6:8], uint16(searchRange))
	binary.BigEndian.PutUint16(buf[8:10], uint16(entrySelector))
	binary.BigEndian.PutUint16(buf[10:12], uint16(rangeShift))

	curOff := headerLen
	headOff := -1
	for i, t := range tables {
		rec := buf[12+i*16 : 28+i*16]
		copy(rec[0:4], t.tag)
		binary.BigEndian.PutUint32(rec[4:8], sfntChecksum(t.data))
		binary.BigEndian.PutUint32(rec[8:12], uint32(curOff))
		binary.BigEndian.PutUint32(rec[12:16], uint32(len(t.data)))
		copy(buf[curOff:], t.data)
		if t.tag == "head" {
			headOff = curOff
		}
		curOff += (len(t.data) + 3) &^ 3
	}
	if headOff >= 0 && headOff+12 <= len(buf) {
		adj := 0xB1B0AFBA - sfntChecksum(buf)
		binary.BigEndian.PutUint32(buf[headOff+8:headOff+12], adj)
	}
	return buf
}

func (s *ttfSubset) gidForRune(r rune) uint16 {
	if r == '\t' || r == '\u00A0' {
		r = ' '
	}
	if g, ok := s.runeToNewGID[r]; ok {
		return g
	}
	if g, ok := s.runeToNewGID['?']; ok {
		return g
	}
	return 0
}

func (s *ttfSubset) encodePDFHex(line string) string {
	var b strings.Builder
	b.Grow(len(line)*4 + 2)
	b.WriteByte('<')
	for _, r := range line {
		if r == '\r' || r == '\n' {
			continue
		}
		fmt.Fprintf(&b, "%04X", s.gidForRune(r))
	}
	b.WriteByte('>')
	return b.String()
}

func (s *ttfSubset) widthAtSize(line string, fontSizePt float64) float64 {
	total := 0
	for _, r := range line {
		if r == '\r' || r == '\n' {
			continue
		}
		gid := int(s.gidForRune(r))
		if gid >= 0 && gid < len(s.widths1000) {
			total += s.widths1000[gid]
		} else {
			total += 500
		}
	}
	return float64(total) * fontSizePt / 1000.0
}

func (s *ttfSubset) wrapText(text string, maxWidthPt, fontSizePt float64) []string {
	text = cleanText(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"))
	rawLines := strings.Split(text, "\n")
	var out []string
	for _, raw := range rawLines {
		if raw == "" {
			out = append(out, "")
			continue
		}
		var cur strings.Builder
		curW := 0.0
		for _, r := range raw {
			if r == '\t' || r == '\u00A0' {
				r = ' '
			}
			gid := int(s.gidForRune(r))
			w1000 := 500
			if gid >= 0 && gid < len(s.widths1000) {
				w1000 = s.widths1000[gid]
			}
			rw := float64(w1000) * fontSizePt / 1000.0
			if cur.Len() > 0 && curW+rw > maxWidthPt {
				out = append(out, cur.String())
				cur.Reset()
				curW = 0
			}
			cur.WriteRune(r)
			curW += rw
		}
		if cur.Len() > 0 {
			out = append(out, cur.String())
		}
	}
	return out
}

func (s *ttfSubset) widthsPDFArray() string {
	var b strings.Builder
	b.WriteString("[0 [")
	for i, w := range s.widths1000 {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%d", w)
	}
	b.WriteString("]]")
	return b.String()
}

func (s *ttfSubset) buildToUnicodeCMap() []byte {
	type entry struct {
		gid uint16
		r   rune
	}
	entries := make([]entry, 0, len(s.newGIDToRune))
	for gid, r := range s.newGIDToRune {
		if gid == 0 {
			continue
		}
		entries = append(entries, entry{gid: gid, r: r})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].gid < entries[j].gid })

	var b strings.Builder
	b.WriteString("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n")
	b.WriteString("/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n")
	b.WriteString("/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n")
	b.WriteString("1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n")
	for i := 0; i < len(entries); i += 100 {
		end := min(i+100, len(entries))
		fmt.Fprintf(&b, "%d beginbfchar\n", end-i)
		for _, e := range entries[i:end] {
			if e.r > 0xFFFF {
				r1, r2 := utf16.EncodeRune(e.r)
				fmt.Fprintf(&b, "<%04X> <%04X%04X>\n", e.gid, r1, r2)
			} else {
				fmt.Fprintf(&b, "<%04X> <%04X>\n", e.gid, uint16(e.r))
			}
		}
		b.WriteString("endbfchar\n")
	}
	b.WriteString("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n")
	return []byte(b.String())
}
