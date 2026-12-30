package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlan2B_RemediationApplyPatch_TransactionManagerAndRollback(t *testing.T) {
	ts := NewToolSet(nil, "plan2b-tx")
	runDir := t.TempDir()
	ts.SetRunDir(runDir)
	tool := ts.remediationApplyPatch()

	srcFile := filepath.Join(runDir, "handler.c")
	origCode := "int f(int x) {\n    return x;\n}\n"
	if err := os.WriteFile(srcFile, []byte(origCode), 0o644); err != nil {
		t.Fatal(err)
	}

	diffText := `--- a/handler.c
+++ b/handler.c
@@ -1,3 +1,4 @@
 int f(int x) {
+    if (x < 0) return -1;
     return x;
 }
`
	applyIn, _ := json.Marshal(map[string]any{
		"source_file": srcFile,
		"vuln_class":  "integer-underflow",
		"diff_text":   diffText,
		"rollback":    false,
	})
	res, err := tool.Call(context.Background(), applyIn, nil)
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	var outApply map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &outApply); err != nil {
		t.Fatalf("invalid json: %v (%s)", err, res.Flatten())
	}
	txID, _ := outApply["transaction_id"].(string)
	if outApply["status"] != "success" || txID == "" || outApply["applied"] != true {
		t.Fatalf("expected TransactionManager apply with transaction_id, got %+v", outApply)
	}
	patched, _ := os.ReadFile(srcFile)
	if !strings.Contains(string(patched), "if (x < 0) return -1;") {
		t.Fatalf("expected patched content on disk, got %q", string(patched))
	}
	if _, err := os.Stat(srcFile + ".orig"); err != nil {
		t.Fatalf("expected .orig backup created by TransactionManager: %v", err)
	}

	// Rollback without explicitly passing transaction_id uses tracked txID via TransactionManager.
	rbIn, _ := json.Marshal(map[string]any{
		"source_file": srcFile,
		"rollback":    true,
	})
	rbRes, err := tool.Call(context.Background(), rbIn, nil)
	if err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	var outRB map[string]any
	_ = json.Unmarshal([]byte(rbRes.Flatten()), &outRB)
	if outRB["status"] != "success" || outRB["transaction_id"] != txID {
		t.Fatalf("expected TransactionManager rollback with txID=%q, got %+v", txID, outRB)
	}
	restored, _ := os.ReadFile(srcFile)
	if string(restored) != origCode {
		t.Fatalf("restored content mismatch: got %q want %q", string(restored), origCode)
	}
	if _, err := os.Stat(srcFile + ".orig"); !os.IsNotExist(err) {
		t.Fatalf("expected .orig backup removed on TransactionManager rollback")
	}
}

func TestPlan2B_PatchUpstreamResolver_ExtensionsAndTruncation(t *testing.T) {
	for _, allowed := range []string{
		"Program.cs", "Sources/Auth.swift", "scripts/deploy.sh",
		"infra/app.dockerfile", "Dockerfile", "views/index.ejs",
		"web/admin.jsp", "portal/login.aspx", "cmake/build.cmake", "CMakeLists.txt",
	} {
		if !isAllowedPatchDiffFile(allowed) {
			t.Fatalf("expected %q to be allowed in patch diffing", allowed)
		}
	}
	for _, denied := range []string{"node_modules/a.js", ".git/config", "dist/app.min.js"} {
		if isAllowedPatchDiffFile(denied) {
			t.Fatalf("expected %q to remain excluded", denied)
		}
	}

	// diffSourceTreesWithMeta surfaces explicit truncation metadata when exceeding maxBytes.
	oldDir := t.TempDir()
	newDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(oldDir, "big.cs"), []byte("class A { int x = 1; }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(newDir, "big.cs"), []byte("class A {\n"+strings.Repeat("  int y = 2;\n", 40)+"}\n"), 0o644)
	diff, trunc, total := diffSourceTreesWithMeta(oldDir, newDir, 120)
	if !trunc || len(diff) > 120 || total <= len(diff) {
		t.Fatalf("expected truncated=true, len(diff)<=120, total>len(diff); got trunc=%v len=%d total=%d", trunc, len(diff), total)
	}

	// Tier 3 tool call surfaces truncated/bytes_shown/total_bytes explicitly.
	ts := NewToolSet(nil, "plan2b-trunc")
	ts.SetRunDir(t.TempDir())
	bigBody := strings.Repeat("int safe_line = 42;\n", 35000) // > 512 KiB
	in, _ := json.Marshal(map[string]any{
		"product":  "big.cs",
		"old_text": "int safe_line = 0;\n",
		"new_text": bigBody,
	})
	res, err := ts.patchResolveUpstreamDiff().Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("patchResolveUpstreamDiff failed: err=%v out=%s", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if out["truncated"] != true {
		t.Fatalf("expected truncated=true for >512KiB diff, got %#v", out["truncated"])
	}
	shown, _ := out["bytes_shown"].(float64)
	tot, _ := out["total_bytes"].(float64)
	if shown <= 0 || shown > float64(maxUpstreamPatchBytes) || tot <= shown {
		t.Fatalf("expected 0 < bytes_shown <= 512KiB < total_bytes, got shown=%v total=%v", shown, tot)
	}
}

func TestPlan2B_BinaryAndroidAXMLDecodeAndSemanticDiff(t *testing.T) {
	buildAXML := func(allowBackup, cleartext, grantURI bool) []byte {
		const androidNS = "http://schemas.android.com/apk/res/android"
		stringsList := []string{
			"android",
			androidNS,
			"manifest",
			"package",
			"com.demo.axml",
			"application",
			"allowBackup",
			"usesCleartextTraffic",
			"provider",
			"name",
			".SecretProvider",
			"exported",
			"grantUriPermissions",
		}
		strIdx := map[string]int32{}
		for i, s := range stringsList {
			strIdx[s] = int32(i)
		}

		// Build UTF-8 string pool chunk
		var strData bytes.Buffer
		offsets := make([]uint32, len(stringsList))
		for i, s := range stringsList {
			offsets[i] = uint32(strData.Len())
			strData.WriteByte(byte(len(s))) // utf16 len
			strData.WriteByte(byte(len(s))) // utf8 len
			strData.WriteString(s)
			strData.WriteByte(0)
		}
		for strData.Len()%4 != 0 {
			strData.WriteByte(0)
		}
		poolHdrSize := 28
		stringsStart := poolHdrSize + len(stringsList)*4
		poolSize := stringsStart + strData.Len()
		var poolBuf bytes.Buffer
		_ = binary.Write(&poolBuf, binary.LittleEndian, uint16(0x0001))
		_ = binary.Write(&poolBuf, binary.LittleEndian, uint16(poolHdrSize))
		_ = binary.Write(&poolBuf, binary.LittleEndian, uint32(poolSize))
		_ = binary.Write(&poolBuf, binary.LittleEndian, uint32(len(stringsList)))
		_ = binary.Write(&poolBuf, binary.LittleEndian, uint32(0))     // styleCount
		_ = binary.Write(&poolBuf, binary.LittleEndian, uint32(0x100)) // UTF8_FLAG
		_ = binary.Write(&poolBuf, binary.LittleEndian, uint32(stringsStart))
		_ = binary.Write(&poolBuf, binary.LittleEndian, uint32(0)) // stylesStart
		for _, off := range offsets {
			_ = binary.Write(&poolBuf, binary.LittleEndian, off)
		}
		poolBuf.Write(strData.Bytes())

		var body bytes.Buffer
		// Start namespace
		writeNS := func(cType uint16) {
			_ = binary.Write(&body, binary.LittleEndian, cType)
			_ = binary.Write(&body, binary.LittleEndian, uint16(16))
			_ = binary.Write(&body, binary.LittleEndian, uint32(24))
			_ = binary.Write(&body, binary.LittleEndian, uint32(1))
			_ = binary.Write(&body, binary.LittleEndian, uint32(0xffffffff))
			_ = binary.Write(&body, binary.LittleEndian, uint32(strIdx["android"]))
			_ = binary.Write(&body, binary.LittleEndian, uint32(strIdx[androidNS]))
		}
		type axmlAttr struct {
			ns, name, rawVal int32
			dataType         uint8
			data             uint32
		}
		writeStartElem := func(name string, attrs []axmlAttr) {
			cSize := uint32(36 + len(attrs)*20)
			_ = binary.Write(&body, binary.LittleEndian, uint16(0x0102))
			_ = binary.Write(&body, binary.LittleEndian, uint16(16))
			_ = binary.Write(&body, binary.LittleEndian, cSize)
			_ = binary.Write(&body, binary.LittleEndian, uint32(1))
			_ = binary.Write(&body, binary.LittleEndian, uint32(0xffffffff))
			_ = binary.Write(&body, binary.LittleEndian, int32(-1))
			_ = binary.Write(&body, binary.LittleEndian, strIdx[name])
			_ = binary.Write(&body, binary.LittleEndian, uint16(20)) // attrStart
			_ = binary.Write(&body, binary.LittleEndian, uint16(20)) // attrSize
			_ = binary.Write(&body, binary.LittleEndian, uint16(len(attrs)))
			_ = binary.Write(&body, binary.LittleEndian, uint16(0))
			_ = binary.Write(&body, binary.LittleEndian, uint16(0))
			_ = binary.Write(&body, binary.LittleEndian, uint16(0))
			for _, a := range attrs {
				_ = binary.Write(&body, binary.LittleEndian, a.ns)
				_ = binary.Write(&body, binary.LittleEndian, a.name)
				_ = binary.Write(&body, binary.LittleEndian, a.rawVal)
				_ = binary.Write(&body, binary.LittleEndian, uint16(8))
				_ = binary.Write(&body, binary.LittleEndian, uint8(0))
				_ = binary.Write(&body, binary.LittleEndian, a.dataType)
				_ = binary.Write(&body, binary.LittleEndian, a.data)
			}
		}
		writeEndElem := func(name string) {
			_ = binary.Write(&body, binary.LittleEndian, uint16(0x0103))
			_ = binary.Write(&body, binary.LittleEndian, uint16(16))
			_ = binary.Write(&body, binary.LittleEndian, uint32(24))
			_ = binary.Write(&body, binary.LittleEndian, uint32(1))
			_ = binary.Write(&body, binary.LittleEndian, uint32(0xffffffff))
			_ = binary.Write(&body, binary.LittleEndian, int32(-1))
			_ = binary.Write(&body, binary.LittleEndian, strIdx[name])
		}
		boolVal := func(b bool) uint32 {
			if b {
				return 0xffffffff
			}
			return 0
		}

		writeNS(0x0100)
		writeStartElem("manifest", []axmlAttr{
			{ns: -1, name: strIdx["package"], rawVal: strIdx["com.demo.axml"], dataType: 0x03, data: uint32(strIdx["com.demo.axml"])},
		})
		writeStartElem("application", []axmlAttr{
			{ns: strIdx[androidNS], name: strIdx["allowBackup"], rawVal: -1, dataType: 0x12, data: boolVal(allowBackup)},
			{ns: strIdx[androidNS], name: strIdx["usesCleartextTraffic"], rawVal: -1, dataType: 0x12, data: boolVal(cleartext)},
		})
		writeStartElem("provider", []axmlAttr{
			{ns: strIdx[androidNS], name: strIdx["name"], rawVal: strIdx[".SecretProvider"], dataType: 0x03, data: uint32(strIdx[".SecretProvider"])},
			{ns: strIdx[androidNS], name: strIdx["exported"], rawVal: -1, dataType: 0x12, data: boolVal(false)},
			{ns: strIdx[androidNS], name: strIdx["grantUriPermissions"], rawVal: -1, dataType: 0x12, data: boolVal(grantURI)},
		})
		writeEndElem("provider")
		writeEndElem("application")
		writeEndElem("manifest")
		writeNS(0x0101)

		totalSize := 8 + poolBuf.Len() + body.Len()
		var full bytes.Buffer
		_ = binary.Write(&full, binary.LittleEndian, uint16(0x0003))
		_ = binary.Write(&full, binary.LittleEndian, uint16(8))
		_ = binary.Write(&full, binary.LittleEndian, uint32(totalSize))
		full.Write(poolBuf.Bytes())
		full.Write(body.Bytes())
		return full.Bytes()
	}

	makeAPK := func(axml []byte) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		fw, _ := zw.Create("AndroidManifest.xml")
		_, _ = fw.Write(axml)
		_ = zw.Close()
		return buf.Bytes()
	}

	workDir := t.TempDir()
	oldAPK := filepath.Join(workDir, "v1.apk")
	newAPK := filepath.Join(workDir, "v2.apk")
	_ = os.WriteFile(oldAPK, makeAPK(buildAXML(false, false, false)), 0o644)
	_ = os.WriteFile(newAPK, makeAPK(buildAXML(true, true, true)), 0o644)

	ts := NewToolSet(nil, "plan2b-axml")
	ts.SetRunDir(workDir)

	decodedXML, isAPK, err := readTier3ArtifactFile(ts, newAPK)
	if err != nil || !isAPK {
		t.Fatalf("readTier3ArtifactFile failed: isAPK=%v err=%v", isAPK, err)
	}
	if !strings.Contains(decodedXML, `android:allowBackup="true"`) ||
		!strings.Contains(decodedXML, `android:usesCleartextTraffic="true"`) ||
		!strings.Contains(decodedXML, `android:grantUriPermissions="true"`) {
		t.Fatalf("expected clean decoded AXML attributes, got:\n%s", decodedXML)
	}

	in, _ := json.Marshal(map[string]any{
		"product":  "com.demo.axml",
		"old_file": oldAPK,
		"new_file": newAPK,
	})
	res, err := ts.patchResolveUpstreamDiff().Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("patchResolveUpstreamDiff dual-AXML failed: err=%v out=%s", err, res.Flatten())
	}
	outText := res.Flatten()
	for _, want := range []string{"application.allowBackup", "application.usesCleartextTraffic", "provider:.SecretProvider.grantUriPermissions"} {
		if !strings.Contains(outText, want) {
			t.Fatalf("expected %q in semantic_analysis of binary AXML APKs, got:\n%s", want, outText)
		}
	}
}

func TestPlan2B_DebuggerInputModeAndCMPLogCompanionContracts(t *testing.T) {
	ts := NewToolSet(nil, "plan2b-contracts")
	workDir := t.TempDir()
	ts.SetRunDir(workDir)

	binPath := filepath.Join(workDir, "fuzz_target_bin")
	cmpPath := filepath.Join(workDir, "fuzz_target_cmplog_bin")
	if err := os.WriteFile(binPath, []byte("\x7fELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cmpPath, []byte("\x7fELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := discoverCMPLogCompanion(binPath); got != cmpPath {
		t.Fatalf("discoverCMPLogCompanion(%q) = %q, want %q", binPath, got, cmpPath)
	}

	// Verify debuggerTriageBinary rejects invalid input_mode and passes valid input_mode through raw_trace mode.
	dbgTool := ts.debuggerTriageBinary()
	badIn, _ := json.Marshal(map[string]any{
		"binary":     binPath,
		"input_mode": "socket",
		"raw_trace":  "Program received signal SIGSEGV",
	})
	badRes, err := dbgTool.Call(context.Background(), badIn, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(badRes.Flatten(), "unsupported input_mode") {
		t.Fatalf("expected unsupported input_mode rejection, got: %s", badRes.Flatten())
	}

	okIn, _ := json.Marshal(map[string]any{
		"binary":     binPath,
		"input_mode": "argv",
		"raw_trace":  "---GDB_CRASH_INFO_START---\nProgram received signal SIGSEGV, Segmentation fault.\n---GDB_REGISTERS_START---\nrip 0x41414141\n---GDB_DISASM_START---\n---GDB_BT_START---\n---GDB_INFO_END---\n",
	})
	okRes, err := dbgTool.Call(context.Background(), okIn, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var outDbg map[string]any
	if err := json.Unmarshal([]byte(okRes.Flatten()), &outDbg); err != nil {
		t.Fatalf("decode debugger output: %v (%s)", err, okRes.Flatten())
	}
	if outDbg["input_mode"] != "argv" {
		t.Fatalf("expected input_mode=argv, got %+v", outDbg)
	}
}
