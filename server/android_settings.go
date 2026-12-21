package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

const (
	settingAndroidLabEnabled           = "android_lab_enabled"
	settingAndroidLabADBSocket         = "android_lab_adb_socket"
	settingAndroidLabSerial            = "android_lab_serial"
	settingAndroidLabFridaAddr         = "android_lab_frida_addr"
	settingAndroidLabFridaPort         = "android_lab_frida_port"
	settingAndroidLabProxyMode         = "android_lab_proxy_mode"
	settingAndroidLabProxyURL          = "android_lab_proxy_url"
	settingAndroidLabSnapshotName      = "android_lab_snapshot_name"
	settingAndroidLabAutoResetSnapshot = "android_lab_auto_reset_snapshot"
	settingAndroidLabAllowInstall      = "android_lab_allow_device_install"
)

var reSafeSnapshotName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func (s *Server) initAndroidLabSettings() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	agent.SetAndroidLabConfigResolver(func() agent.AndroidLabConfig {
		return s.loadAndroidLabConfig()
	})
}

func (s *Server) loadAndroidLabConfig() agent.AndroidLabConfig {
	var cfg agent.AndroidLabConfig
	if s == nil || s.m == nil || s.m.pg == nil {
		return agent.NormalizeAndroidLabConfig(cfg)
	}
	pg := s.m.pg
	cfg.Enabled = pg.GetBool(settingAndroidLabEnabled, false)
	cfg.ADBSocket = settingString(pg, settingAndroidLabADBSocket)
	cfg.Serial = settingString(pg, settingAndroidLabSerial)
	cfg.FridaAddr = settingString(pg, settingAndroidLabFridaAddr)
	if rawPort := settingString(pg, settingAndroidLabFridaPort); rawPort != "" {
		if p, err := strconv.Atoi(rawPort); err == nil && p > 0 && p <= 65535 {
			cfg.FridaPort = p
		}
	}
	cfg.ProxyMode = settingString(pg, settingAndroidLabProxyMode)
	cfg.ProxyURL = settingString(pg, settingAndroidLabProxyURL)
	cfg.SnapshotName = settingString(pg, settingAndroidLabSnapshotName)
	cfg.AutoResetSnapshot = pg.GetBool(settingAndroidLabAutoResetSnapshot, false)
	cfg.AllowDeviceInstall = pg.GetBool(settingAndroidLabAllowInstall, true)
	return agent.NormalizeAndroidLabConfig(cfg)
}

func (s *Server) runAndroidLabADB(ctx context.Context, cfg agent.AndroidLabConfig, timeout time.Duration, args ...string) ([]byte, error) {
	cfg = agent.NormalizeAndroidLabConfig(cfg)
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	fullArgs := make([]string, 0, len(args)+2)
	if cfg.Serial != "" {
		fullArgs = append(fullArgs, "-s", cfg.Serial)
	}
	fullArgs = append(fullArgs, args...)
	return sandbox.RunToolExec(ctx, sandbox.ExecRequest{
		Program: "adb",
		Args:    fullArgs,
		Env:     agent.AndroidLabExecEnv(cfg),
		Timeout: timeout,
	})
}

func (s *Server) getAndroidLabSettings(w http.ResponseWriter, r *http.Request) {
	cfg := agent.CurrentAndroidLabConfig()
	proxyHost, proxyPort := agent.ResolveAndroidProxyTarget(cfg)
	writeJSON(w, 200, map[string]any{
		"config":              cfg,
		"effective_proxy":     proxyHost,
		"effective_proxy_port": proxyPort,
	})
}

func (s *Server) putAndroidLabSettings(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "settings store unavailable")
		return
	}
	var req struct {
		Enabled            *bool   `json:"enabled"`
		ADBSocket          *string `json:"adb_socket"`
		Serial             *string `json:"serial"`
		FridaAddr          *string `json:"frida_addr"`
		FridaPort          *int    `json:"frida_port"`
		ProxyMode          *string `json:"proxy_mode"`
		ProxyURL           *string `json:"proxy_url"`
		SnapshotName       *string `json:"snapshot_name"`
		AutoResetSnapshot  *bool   `json:"auto_reset_snapshot"`
		AllowDeviceInstall *bool   `json:"allow_device_install"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pg := s.m.pg
	if req.Enabled != nil {
		if err := pg.SetBool(settingAndroidLabEnabled, *req.Enabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ADBSocket != nil {
		if err := pg.SetSetting(settingAndroidLabADBSocket, strings.TrimSpace(*req.ADBSocket)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Serial != nil {
		if err := pg.SetSetting(settingAndroidLabSerial, strings.TrimSpace(*req.Serial)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.FridaAddr != nil {
		if err := pg.SetSetting(settingAndroidLabFridaAddr, strings.TrimSpace(*req.FridaAddr)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.FridaPort != nil {
		p := *req.FridaPort
		if p < 1 || p > 65535 {
			writeErr(w, 400, "frida_port must be 1..65535")
			return
		}
		if err := pg.SetSetting(settingAndroidLabFridaPort, strconv.Itoa(p)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ProxyMode != nil {
		m := strings.ToLower(strings.TrimSpace(*req.ProxyMode))
		switch m {
		case "off", "artex", "burp", "custom":
			if err := pg.SetSetting(settingAndroidLabProxyMode, m); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		default:
			writeErr(w, 400, "invalid proxy_mode (must be off|artex|burp|custom)")
			return
		}
	}
	if req.ProxyURL != nil {
		if err := pg.SetSetting(settingAndroidLabProxyURL, strings.TrimSpace(*req.ProxyURL)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.SnapshotName != nil {
		snap := strings.TrimSpace(*req.SnapshotName)
		if snap != "" && !reSafeSnapshotName.MatchString(snap) {
			writeErr(w, 400, "invalid snapshot_name (alphanumeric, ., _, - only)")
			return
		}
		if err := pg.SetSetting(settingAndroidLabSnapshotName, snap); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutoResetSnapshot != nil {
		if err := pg.SetBool(settingAndroidLabAutoResetSnapshot, *req.AutoResetSnapshot); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AllowDeviceInstall != nil {
		if err := pg.SetBool(settingAndroidLabAllowInstall, *req.AllowDeviceInstall); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	s.getAndroidLabSettings(w, r)
}

func (s *Server) testAndroidLabSettings(w http.ResponseWriter, r *http.Request) {
	cfg := agent.CurrentAndroidLabConfig()
	var override struct {
		ADBSocket string `json:"adb_socket"`
		Serial    string `json:"serial"`
		FridaAddr string `json:"frida_addr"`
		FridaPort int    `json:"frida_port"`
	}
	_ = decode(r, &override)
	if strings.TrimSpace(override.ADBSocket) != "" {
		cfg.ADBSocket = strings.TrimSpace(override.ADBSocket)
	}
	if strings.TrimSpace(override.Serial) != "" {
		cfg.Serial = strings.TrimSpace(override.Serial)
	}
	if strings.TrimSpace(override.FridaAddr) != "" {
		cfg.FridaAddr = strings.TrimSpace(override.FridaAddr)
	}
	if override.FridaPort > 0 {
		cfg.FridaPort = override.FridaPort
	}
	cfg = agent.NormalizeAndroidLabConfig(cfg)

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	res := map[string]any{
		"ok":                   false,
		"adb_connected":        false,
		"serial":               cfg.Serial,
		"adb_socket":           cfg.ADBSocket,
		"frida_addr":           cfg.FridaAddr,
		"frida_ok":             false,
		"root_ok":              false,
		"arm64_translation_ok": false,
		"play_store_installed": false,
		"system_ca_count":      0,
		"snapshots":            []string{},
	}

	// If serial looks like host:port and no ADBSocket override, attempt adb connect first.
	if cfg.ADBSocket == "" && strings.Contains(cfg.Serial, ":") {
		_, _ = sandbox.RunToolExec(ctx, sandbox.ExecRequest{
			Program: "adb",
			Args:    []string{"connect", cfg.Serial},
			Env:     agent.AndroidLabExecEnv(cfg),
			Timeout: 5 * time.Second,
		})
	}

	stOut, stErr := s.runAndroidLabADB(ctx, cfg, 6*time.Second, "get-state")
	if stErr != nil || strings.TrimSpace(string(stOut)) != "device" {
		res["error"] = fmt.Sprintf("adb device unavailable: %s %v", strings.TrimSpace(string(stOut)), stErr)
		writeJSON(w, 200, res)
		return
	}
	res["adb_connected"] = true

	getProp := func(prop string) string {
		b, err := s.runAndroidLabADB(ctx, cfg, 4*time.Second, "shell", "getprop", prop)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	model := getProp("ro.product.model")
	apiLevel := getProp("ro.build.version.sdk")
	androidRelease := getProp("ro.build.version.release")
	abilist := getProp("ro.product.cpu.abilist")
	res["model"] = model
	res["api_level"] = apiLevel
	res["android_release"] = androidRelease
	res["abilist"] = abilist
	res["arm64_translation_ok"] = strings.Contains(strings.ToLower(abilist), "arm64-v8a")

	if idOut, err := s.runAndroidLabADB(ctx, cfg, 4*time.Second, "shell", "su -c id 2>/dev/null || id"); err == nil {
		idStr := strings.TrimSpace(string(idOut))
		res["root_identity"] = idStr
		res["root_ok"] = strings.Contains(idStr, "uid=0")
	}
	if pmOut, err := s.runAndroidLabADB(ctx, cfg, 4*time.Second, "shell", "pm", "path", "com.android.vending"); err == nil {
		res["play_store_installed"] = strings.Contains(string(pmOut), "package:")
	}
	if caOut, err := s.runAndroidLabADB(ctx, cfg, 4*time.Second, "shell", "ls /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts 2>/dev/null | wc -l"); err == nil {
		if n, convErr := strconv.Atoi(strings.TrimSpace(string(caOut))); convErr == nil {
			res["system_ca_count"] = n
		}
	}
	if snapOut, err := s.runAndroidLabADB(ctx, cfg, 5*time.Second, "emu", "avd", "snapshot", "list"); err == nil {
		res["snapshots"] = parseAVDSnapshotList(string(snapOut))
	}

	// Probe Frida server via frida-ps
	fridaTarget := cfg.FridaAddr
	if fridaTarget == "" {
		_, _ = s.runAndroidLabADB(ctx, cfg, 4*time.Second, "forward", fmt.Sprintf("tcp:%d", cfg.FridaPort), fmt.Sprintf("tcp:%d", cfg.FridaPort))
		fridaTarget = fmt.Sprintf("127.0.0.1:%d", cfg.FridaPort)
	}
	fOut, fErr := sandbox.RunToolExec(ctx, sandbox.ExecRequest{
		Program: "frida-ps",
		Args:    []string{"-H", fridaTarget},
		Env:     agent.AndroidLabExecEnv(cfg),
		Timeout: 6 * time.Second,
	})
	if fErr == nil && strings.Contains(string(fOut), "PID") {
		res["frida_ok"] = true
		res["frida_process_count"] = max(0, len(strings.Split(strings.TrimSpace(string(fOut)), "\n"))-2)
	} else {
		res["frida_error"] = strings.TrimSpace(string(fOut))
		if res["frida_error"] == "" && fErr != nil {
			res["frida_error"] = fErr.Error()
		}
	}

	res["ok"] = res["adb_connected"].(bool)
	writeJSON(w, 200, res)
}

func parseAVDSnapshotList(raw string) []string {
	var snaps []string
	seen := map[string]bool{}
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "List of") || strings.HasPrefix(ln, "ID") || strings.HasPrefix(ln, "OK") {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) >= 2 {
			tag := fields[1]
			if reSafeSnapshotName.MatchString(tag) && !seen[tag] {
				seen[tag] = true
				snaps = append(snaps, tag)
			}
		}
	}
	return snaps
}

func (s *Server) androidLabSnapshotAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"` // list | save | load
		Name   string `json:"name"`
		TaskID int64  `json:"task_id"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := agent.CurrentAndroidLabConfig()
	action := strings.ToLower(strings.TrimSpace(req.Action))
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = cfg.SnapshotName
	}
	if action != "list" && !reSafeSnapshotName.MatchString(name) {
		writeErr(w, 400, "invalid snapshot name")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	var out []byte
	var err error
	var cmdStr string
	switch action {
	case "list":
		cmdStr = "adb emu avd snapshot list"
		out, err = s.runAndroidLabADB(ctx, cfg, 10*time.Second, "emu", "avd", "snapshot", "list")
	case "save":
		cmdStr = "adb emu avd snapshot save " + name
		out, err = s.runAndroidLabADB(ctx, cfg, 25*time.Second, "emu", "avd", "snapshot", "save", name)
	case "load":
		cmdStr = "adb emu avd snapshot load " + name
		out, err = s.runAndroidLabADB(ctx, cfg, 25*time.Second, "emu", "avd", "snapshot", "load", name)
	default:
		writeErr(w, 400, "action must be list, save, or load")
		return
	}
	if err != nil {
		writeErr(w, 502, fmt.Sprintf("snapshot %s failed: %s (%v)", action, strings.TrimSpace(string(out)), err))
		return
	}
	if action == "save" || action == "load" {
		agent.PublishAndroidLiveEvent(agent.AndroidLiveEvent{
			TaskID:        req.TaskID,
			Kind:          "action_event",
			Phase:         "Install/Proxy",
			Title:         fmt.Sprintf("AVD Snapshot %s: %s", action, name),
			What:          fmt.Sprintf("Executed snapshot %s on AOSP AVD (%s).", action, name),
			WhyLearnNote:  "Snapshots freeze the exact rooted, Play-Store-authenticated, CA-trusted AVD state so destructive fuzzing or tampered app state resets cleanly in ~2 seconds.",
			Command:       cmdStr,
			Status:        "success",
			OutputSnippet: strings.TrimSpace(string(out)),
		})
	}
	resp := map[string]any{
		"ok":     true,
		"action": action,
		"name":   name,
		"output": strings.TrimSpace(string(out)),
	}
	if action == "list" {
		resp["snapshots"] = parseAVDSnapshotList(string(out))
	}
	writeJSON(w, 200, resp)
}

func (s *Server) androidLabProxyAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"` // apply | clear
		TaskID int64  `json:"task_id"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := agent.CurrentAndroidLabConfig()
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "clear" {
		out, err := s.runAndroidLabADB(ctx, cfg, 6*time.Second, "shell", "settings", "put", "global", "http_proxy", ":0")
		if err != nil {
			writeErr(w, 502, fmt.Sprintf("clear proxy failed: %s (%v)", strings.TrimSpace(string(out)), err))
			return
		}
		agent.PublishAndroidLiveEvent(agent.AndroidLiveEvent{
			TaskID:       req.TaskID,
			Kind:         "action_event",
			Phase:        "Install/Proxy",
			Title:        "Cleared AVD global HTTP proxy",
			What:         "Reset global http_proxy to :0 (direct traffic).",
			WhyLearnNote: "Disabling the MITM proxy lets you verify whether app failures are caused by TLS pinning vs proxy routing.",
			Command:      "adb shell settings put global http_proxy :0",
			Status:       "success",
		})
		writeJSON(w, 200, map[string]any{"ok": true, "proxy": ""})
		return
	}

	proxyAddr, proxyPort := agent.ResolveAndroidProxyTarget(cfg)
	if proxyAddr == "" || proxyPort <= 0 {
		writeErr(w, 400, "proxy_mode is off or proxy_url is empty")
		return
	}
	_, _ = s.runAndroidLabADB(ctx, cfg, 5*time.Second, "reverse", fmt.Sprintf("tcp:%d", proxyPort), fmt.Sprintf("tcp:%d", proxyPort))
	out, err := s.runAndroidLabADB(ctx, cfg, 6*time.Second, "shell", "settings", "put", "global", "http_proxy", proxyAddr)
	if err != nil {
		writeErr(w, 502, fmt.Sprintf("apply proxy failed: %s (%v)", strings.TrimSpace(string(out)), err))
		return
	}
	cmdStr := fmt.Sprintf("adb reverse tcp:%d tcp:%d && adb shell settings put global http_proxy %s", proxyPort, proxyPort, proxyAddr)
	agent.PublishAndroidLiveEvent(agent.AndroidLiveEvent{
		TaskID:       req.TaskID,
		Kind:         "action_event",
		Phase:        "Install/Proxy",
		Title:        fmt.Sprintf("Routed AVD traffic through %s (%s)", proxyAddr, cfg.ProxyMode),
		What:         fmt.Sprintf("Configured adb reverse tcp:%d and set Android global http_proxy to %s.", proxyPort, proxyAddr),
		WhyLearnNote: "Routing AVD traffic through ARTEX (:8788) or Burp (:8080) with a System CA cert + Frida SSL-pinning bypass captures every hidden mobile API endpoint and auth token into the live traffic database.",
		CWE:          "CWE-295",
		Command:      cmdStr,
		Status:       "success",
	})
	writeJSON(w, 200, map[string]any{"ok": true, "proxy": proxyAddr, "port": proxyPort})
}

func (s *Server) androidLabEvents(w http.ResponseWriter, r *http.Request) {
	var taskID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("task_id")); raw != "" {
		taskID, _ = strconv.ParseInt(raw, 10, 64)
	}
	limit := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	events := agent.ListAndroidLiveEvents(taskID, limit)
	if events == nil {
		events = []agent.AndroidLiveEvent{}
	}
	writeJSON(w, 200, map[string]any{
		"config":  agent.CurrentAndroidLabConfig(),
		"events":  events,
		"surface": agent.GetAndroidSurfaceSnapshot(taskID),
	})
}

func (s *Server) androidLabPlaybook(w http.ResponseWriter, r *http.Request) {
	var taskID int64
	if pv := strings.TrimSpace(r.PathValue("id")); pv != "" {
		taskID, _ = strconv.ParseInt(pv, 10, 64)
	} else if q := strings.TrimSpace(r.URL.Query().Get("task_id")); q != "" {
		taskID, _ = strconv.ParseInt(q, 10, 64)
	}
	md := agent.RenderAndroidStudyPlaybook(taskID)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="artex-android-playbook-%d.md"`, taskID))
	w.WriteHeader(200)
	_, _ = w.Write([]byte(md))
}

func (s *Server) androidLabPlaygroundRun(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID    int64  `json:"task_id"`
		Action    string `json:"action"` // open_playstore | launch_activity | open_deeplink | query_provider | pull_installed_apk | list_storage
		Package   string `json:"package"`
		Component string `json:"component"`
		URI       string `json:"uri"`
		Authority string `json:"authority"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := agent.CurrentAndroidLabConfig()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	// Reject shell metacharacters in playground parameters strictly.
	noShellMeta := func(val string) bool {
		return !strings.ContainsAny(val, ";|&`$()<>\"\n\r\x00")
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	var out []byte
	var err error
	var title, what, why, cwe, cmdStr string

	switch action {
	case "open_playstore":
		if pkg := strings.TrimSpace(req.Package); pkg != "" {
			if !agent.IsValidAndroidPackageName(pkg) {
				writeErr(w, 400, "invalid package name")
				return
			}
			uri := "market://details?id=" + pkg
			cmdStr = fmt.Sprintf("adb shell am start -a android.intent.action.VIEW -d %s", uri)
			out, err = s.runAndroidLabADB(ctx, cfg, 10*time.Second, "shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", uri)
			title = "Opened Play Store listing for " + pkg
			what = fmt.Sprintf("Launched Google Play Store directly to %s so you can verify/install it via Take Control.", pkg)
		} else {
			cmdStr = "adb shell monkey -p com.android.vending -c android.intent.category.LAUNCHER 1"
			out, err = s.runAndroidLabADB(ctx, cfg, 10*time.Second, "shell", "monkey", "-p", "com.android.vending", "-c", "android.intent.category.LAUNCHER", "1")
			title = "Opened Google Play Store"
			what = "Launched Google Play Store so you can sign into your test Google account via Take Control and save clean_rooted_base."
		}
		why = "Signing into a dedicated test Google account once on google_apis_playstore + Magisk and saving a snapshot lets ARTEX install target apps straight from Play Store and pull exact production split APKs."

	case "launch_activity":
		pkg := strings.TrimSpace(req.Package)
		comp := strings.TrimSpace(req.Component)
		if !agent.IsValidAndroidPackageName(pkg) || comp == "" || !noShellMeta(comp) {
			writeErr(w, 400, "valid package and component are required")
			return
		}
		target := pkg + "/" + comp
		cmdStr = fmt.Sprintf("adb shell am start -W -n %s", target)
		out, err = s.runAndroidLabADB(ctx, cfg, 10*time.Second, "shell", "am", "start", "-W", "-n", target)
		title = "Launched exported Activity " + comp
		what = fmt.Sprintf("Directly invoked exported Activity %s from outside the app without passing through login/launcher flows.", target)
		why = "Exported Activities (android:exported=\"true\") lacking signature permissions can be launched by any malicious local app, enabling authentication bypass, WebView URL injection, or hidden screen access."
		cwe = "CWE-926"

	case "open_deeplink":
		uri := strings.TrimSpace(req.URI)
		if uri == "" || !noShellMeta(uri) {
			writeErr(w, 400, "valid uri is required")
			return
		}
		cmdStr = fmt.Sprintf("adb shell am start -W -a android.intent.action.VIEW -d '%s'", uri)
		out, err = s.runAndroidLabADB(ctx, cfg, 10*time.Second, "shell", "am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", uri)
		title = "Fired Deep Link " + uri
		what = fmt.Sprintf("Sent android.intent.action.VIEW Intent for custom scheme / App Link: %s.", uri)
		why = "Deep links accept untrusted attacker-controlled parameters from browsers or other apps. Unvalidated parameters often reach WebView.loadUrl (XSS/token theft), OAuth callbacks, or state-changing actions."
		cwe = "CWE-939"

	case "query_provider":
		auth := strings.TrimSpace(req.Authority)
		if auth == "" || !noShellMeta(auth) {
			writeErr(w, 400, "valid content provider authority is required")
			return
		}
		uri := auth
		if !strings.HasPrefix(uri, "content://") {
			uri = "content://" + uri + "/"
		}
		cmdStr = fmt.Sprintf("adb shell content query --uri %s", uri)
		out, err = s.runAndroidLabADB(ctx, cfg, 10*time.Second, "shell", "content", "query", "--uri", uri)
		title = "Queried ContentProvider " + uri
		what = fmt.Sprintf("Executed read-only content query against exported provider %s.", uri)
		why = "Exported ContentProviders without readPermission/path-permission restrictions can leak SQLite records, accept SQL injection in projection/selection, or expose arbitrary files via openFile path traversal."
		cwe = "CWE-926"

	case "pull_installed_apk":
		pkg := strings.TrimSpace(req.Package)
		if !agent.IsValidAndroidPackageName(pkg) {
			writeErr(w, 400, "valid package name is required")
			return
		}
		pmOut, pmErr := s.runAndroidLabADB(ctx, cfg, 10*time.Second, "shell", "pm", "path", pkg)
		if pmErr != nil || !strings.Contains(string(pmOut), "package:") {
			writeErr(w, 404, fmt.Sprintf("package %s not installed on AVD (%s)", pkg, strings.TrimSpace(string(pmOut))))
			return
		}
		destDir := filepath.Join(s.dataDir, "android_pulled", pkg)
		if req.TaskID > 0 && s.dataDir != "" {
			destDir = filepath.Join(s.dataDir, "tasks", strconv.FormatInt(req.TaskID, 10), "uploads", "apk_pulled_"+pkg)
		}
		if mkErr := os.MkdirAll(destDir, 0o750); mkErr != nil {
			writeErr(w, 500, mkErr.Error())
			return
		}
		var pulled []string
		for _, ln := range strings.Split(string(pmOut), "\n") {
			ln = strings.TrimSpace(ln)
			if !strings.HasPrefix(ln, "package:") {
				continue
			}
			devPath := strings.TrimSpace(strings.TrimPrefix(ln, "package:"))
			if devPath == "" || !noShellMeta(devPath) {
				continue
			}
			localFile := filepath.Join(destDir, filepath.Base(devPath))
			if _, pErr := s.runAndroidLabADB(ctx, cfg, 25*time.Second, "pull", devPath, localFile); pErr == nil {
				pulled = append(pulled, localFile)
			}
		}
		if req.TaskID > 0 && len(pulled) > 0 {
			rt := agent.GetTaskCRSRuntime(req.TaskID, s.m.PrimitiveStore())
			for _, lf := range pulled {
				if strings.EqualFold(filepath.Base(lf), "base.apk") || len(pulled) == 1 {
					rt.QueueMobileTarget(agent.CRSMobileTarget{
						Path:    lf,
						Package: pkg,
						Source:  "avd_playstore_pull",
					})
					break
				}
			}
		}
		cmdStr = fmt.Sprintf("adb shell pm path %s && adb pull <paths> %s", pkg, destDir)
		out = []byte(fmt.Sprintf("pulled %d APK split(s) into %s:\n%s", len(pulled), destDir, strings.Join(pulled, "\n")))
		title = fmt.Sprintf("Pulled %d APK file(s) for %s", len(pulled), pkg)
		what = fmt.Sprintf("Extracted base.apk and split APKs for %s from the live AVD into %s and queued for static JADX/JNI/Patch-Diff auditing.", pkg, destDir)
		why = "Play Store delivers apps as App Bundles (base.apk + split_config.arm64_v8a.apk). Pulling all splits directly from the AVD guarantees static analysis covers the exact production DEX and native JNI binaries."

	case "list_storage":
		pkg := strings.TrimSpace(req.Package)
		if !agent.IsValidAndroidPackageName(pkg) {
			writeErr(w, 400, "valid package name is required")
			return
		}
		cmdStr = fmt.Sprintf("adb shell \"su -c 'ls -la /data/data/%s/shared_prefs /data/data/%s/databases /data/data/%s/files 2>/dev/null'\"", pkg, pkg, pkg)
		out, err = s.runAndroidLabADB(ctx, cfg, 10*time.Second, "shell", fmt.Sprintf("su -c 'ls -la /data/data/%s/shared_prefs /data/data/%s/databases /data/data/%s/files 2>/dev/null'", pkg, pkg, pkg))
		title = "Inspected private app storage for " + pkg
		what = fmt.Sprintf("Enumerated shared_prefs, databases, and files inside /data/data/%s via Magisk root.", pkg)
		why = "Checking private storage uncovers plaintext JWTs/refresh tokens, unencrypted SQLite PII databases, or insecure Keystore fallbacks (CWE-312 / CWE-922)."
		cwe = "CWE-312"

	default:
		writeErr(w, 400, "unsupported playground action")
		return
	}

	status := "success"
	outStr := strings.TrimSpace(string(out))
	if err != nil {
		status = "blocked"
		if outStr == "" {
			outStr = err.Error()
		}
	}
	ev := agent.PublishAndroidLiveEvent(agent.AndroidLiveEvent{
		TaskID:        req.TaskID,
		Kind:          "action_event",
		Phase:         "Playground",
		Title:         title,
		What:          what,
		WhyLearnNote:  why,
		CWE:           cwe,
		Command:       cmdStr,
		Status:        status,
		OutputSnippet: outStr,
		Package:       req.Package,
		Component:     req.Component,
	})
	writeJSON(w, 200, map[string]any{
		"ok":     err == nil,
		"event":  ev,
		"output": outStr,
	})
}
