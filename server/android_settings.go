package server

import (
	"context"
	"crypto/md5"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

const (
	settingAndroidLabEnabled           = "android_lab_enabled"
	settingAndroidLabDeviceMode        = "android_lab_device_mode"
	settingAndroidLabDeviceKind        = "android_lab_device_kind"
	settingAndroidLabADBSocket         = "android_lab_adb_socket"
	settingAndroidLabSerial            = "android_lab_serial"
	settingAndroidLabWifiAddr          = "android_lab_wifi_addr"
	settingAndroidLabFridaAddr         = "android_lab_frida_addr"
	settingAndroidLabFridaPort         = "android_lab_frida_port"
	settingAndroidLabProxyMode         = "android_lab_proxy_mode"
	settingAndroidLabProxyURL          = "android_lab_proxy_url"
	settingAndroidLabSnapshotName      = "android_lab_snapshot_name"
	settingAndroidLabAutoResetSnapshot = "android_lab_auto_reset_snapshot"
	settingAndroidLabAllowInstall      = "android_lab_allow_device_install"
	settingAndroidLabAutoSetupFrida    = "android_lab_auto_setup_frida"
)

var (
	reSafeSnapshotName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	reSafeADBToken     = regexp.MustCompile(`^[A-Za-z0-9._:\[\]-]{1,160}$`)
	reSafePairCode     = regexp.MustCompile(`^[A-Za-z0-9_-]{4,16}$`)
	reSafeURIScheme    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*$`)
)

func isSafeAndroidDeepLinkURI(uri string) bool {
	if uri == "" || strings.ContainsAny(uri, ";|&`$()<>\"' \t\v\f\n\r\x00") {
		return false
	}
	parsed, err := url.Parse(uri)
	if err != nil || parsed == nil || !reSafeURIScheme.MatchString(parsed.Scheme) {
		return false
	}
	return parsed.Opaque != "" || parsed.Host != "" || parsed.Path != ""
}

func quotePOSIXSingleArg(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func (s *Server) putAndroidGlobalSetting(ctx context.Context, cfg agent.AndroidLabConfig, key, value string) ([]byte, error) {
	if strings.ContainsAny(key, " ;|&`$()<>\"'\t\r\n\x00") || strings.ContainsAny(value, ";|&`$()<>\"'\t\r\n\x00") {
		return nil, fmt.Errorf("invalid Android setting parameter")
	}
	// OEMs like Realme/ColorOS/OPPO/Xiaomi deny `settings put global` from non-root `shell`
	// with SecurityException: WRITE_SECURE_SETTINGS. Elevate via `su -c` automatically when rooted.
	out, err := s.runAndroidLabADB(ctx, cfg, 6*time.Second, "shell", "settings", "put", "global", key, value)
	if err == nil && !strings.Contains(string(out), "SecurityException") && !strings.Contains(string(out), "Permission denial") {
		return out, nil
	}
	suCmd := fmt.Sprintf("su -c %s", quotePOSIXSingleArg("settings put global "+key+" "+value))
	suOut, suErr := s.runAndroidLabADB(ctx, cfg, 6*time.Second, "shell", suCmd)
	if suErr == nil && !strings.Contains(string(suOut), "SecurityException") && !strings.Contains(string(suOut), "Permission denial") {
		return suOut, nil
	}
	if len(suOut) > 0 && suErr != nil {
		return suOut, suErr
	}
	return out, err
}

// DiscoveredAndroidDevice represents an attached Android emulator or rooted physical device
// enumerated via `adb devices -l` and lightweight property inspection.
type DiscoveredAndroidDevice struct {
	Serial             string `json:"serial"`
	State              string `json:"state"`
	Model              string `json:"model,omitempty"`
	Manufacturer       string `json:"manufacturer,omitempty"`
	Brand              string `json:"brand,omitempty"`
	DeviceCode         string `json:"device_code,omitempty"`
	Product            string `json:"product,omitempty"`
	DeviceName         string `json:"device_name,omitempty"`
	Transport          string `json:"transport,omitempty"` // usb | tcp | emulator
	DeviceKind         string `json:"device_kind"`         // avd | physical
	IsEmulator         bool   `json:"is_emulator"`
	ADBSocket          string `json:"adb_socket,omitempty"`
	API                string `json:"api_level,omitempty"`
	AndroidRelease     string `json:"android_release,omitempty"`
	SecurityPatch      string `json:"security_patch,omitempty"`
	BuildID            string `json:"build_id,omitempty"`
	ABI                string `json:"abilist,omitempty"`
	RootOK             bool   `json:"root_ok"`
	RootIdentity       string `json:"root_identity,omitempty"`
	SELinux            string `json:"selinux,omitempty"`
	PlayStoreInstalled bool   `json:"play_store_installed"`
	FridaOK            bool   `json:"frida_ok"`
	FridaBinaryPath    string `json:"frida_binary_path,omitempty"`
	FridaPID           string `json:"frida_pid,omitempty"`
	SystemCACount      int    `json:"system_ca_count"`
	BatteryLevel       *int   `json:"battery_level,omitempty"`
	BatteryCharging    bool   `json:"battery_charging,omitempty"`
	IPAddress          string `json:"ip_address,omitempty"`
	HTTPProxy          string `json:"http_proxy,omitempty"`
	ScreenAwake        *bool  `json:"screen_awake,omitempty"`
	TopActivity        string `json:"top_activity,omitempty"`
	ScannedAt          string `json:"scanned_at,omitempty"`
}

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
		cfg.AutoSetupFrida = true
		return agent.NormalizeAndroidLabConfig(cfg)
	}
	pg := s.m.pg
	cfg.Enabled = pg.GetBool(settingAndroidLabEnabled, false)
	cfg.DeviceMode = settingString(pg, settingAndroidLabDeviceMode)
	cfg.DeviceKind = settingString(pg, settingAndroidLabDeviceKind)
	cfg.ADBSocket = settingString(pg, settingAndroidLabADBSocket)
	cfg.Serial = settingString(pg, settingAndroidLabSerial)
	cfg.WifiAddr = settingString(pg, settingAndroidLabWifiAddr)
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
	cfg.AutoSetupFrida = pg.GetBool(settingAndroidLabAutoSetupFrida, true)
	return agent.NormalizeAndroidLabConfig(cfg)
}

func isValidADBToken(raw string) bool {
	s := strings.TrimSpace(raw)
	return s == "" || reSafeADBToken.MatchString(s)
}

func (s *Server) saveAndroidLabConfigToPG(cfg agent.AndroidLabConfig) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return fmt.Errorf("settings store unavailable")
	}
	cfg = agent.NormalizeAndroidLabConfig(cfg)
	pg := s.m.pg
	pairs := []struct {
		k string
		v string
	}{
		{settingAndroidLabDeviceMode, cfg.DeviceMode},
		{settingAndroidLabDeviceKind, cfg.DeviceKind},
		{settingAndroidLabADBSocket, cfg.ADBSocket},
		{settingAndroidLabSerial, cfg.Serial},
		{settingAndroidLabWifiAddr, cfg.WifiAddr},
		{settingAndroidLabFridaAddr, cfg.FridaAddr},
		{settingAndroidLabFridaPort, strconv.Itoa(cfg.FridaPort)},
		{settingAndroidLabProxyMode, cfg.ProxyMode},
		{settingAndroidLabProxyURL, cfg.ProxyURL},
		{settingAndroidLabSnapshotName, cfg.SnapshotName},
	}
	for _, kv := range pairs {
		if err := pg.SetSetting(kv.k, kv.v); err != nil {
			return err
		}
	}
	for _, bv := range []struct {
		k string
		v bool
	}{
		{settingAndroidLabEnabled, cfg.Enabled},
		{settingAndroidLabAutoResetSnapshot, cfg.AutoResetSnapshot},
		{settingAndroidLabAllowInstall, cfg.AllowDeviceInstall},
		{settingAndroidLabAutoSetupFrida, cfg.AutoSetupFrida},
	} {
		if err := pg.SetBool(bv.k, bv.v); err != nil {
			return err
		}
	}
	return nil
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

func (s *Server) runAndroidLabADBBinary(ctx context.Context, cfg agent.AndroidLabConfig, timeout time.Duration, args ...string) ([]byte, error) {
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
		Program:      "adb",
		Args:         fullArgs,
		Env:          agent.AndroidLabExecEnv(cfg),
		Timeout:      timeout,
		BinaryOutput: true,
	})
}

func runADBOnSocket(ctx context.Context, adbSocket string, timeout time.Duration, args ...string) ([]byte, error) {
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	var env []string
	if sock := strings.TrimSpace(adbSocket); sock != "" {
		env = append(env, "ADB_SERVER_SOCKET="+sock)
	}
	return sandbox.RunToolExec(ctx, sandbox.ExecRequest{
		Program: "adb",
		Args:    args,
		Env:     env,
		Timeout: timeout,
	})
}

func inContainerRuntime() bool {
	_, err := os.Stat("/.dockerenv")
	return err == nil
}

func candidateADBSockets(preferred string) []string {
	pref := strings.TrimSpace(preferred)
	envSock := strings.TrimSpace(os.Getenv("ARTEX_ANDROID_ADB_SOCKET"))
	raw := []string{
		pref,
		envSock,
	}
	if !inContainerRuntime() || (pref == "" && envSock == "") {
		raw = append(raw, "")
	}
	raw = append(raw, "tcp:host.docker.internal:5037")
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func parseADBDevicesLong(raw string, adbSocket string) []DiscoveredAndroidDevice {
	var out []DiscoveredAndroidDevice
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "List of devices") || strings.HasPrefix(ln, "*") {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) < 2 {
			continue
		}
		serial := strings.TrimSpace(fields[0])
		state := strings.TrimSpace(fields[1])
		dev := DiscoveredAndroidDevice{
			Serial:    serial,
			State:     state,
			ADBSocket: adbSocket,
		}
		for _, f := range fields[2:] {
			k, v, ok := strings.Cut(f, ":")
			if !ok {
				continue
			}
			switch k {
			case "model":
				dev.Model = v
			case "product":
				dev.Product = v
			case "device":
				dev.DeviceName = v
			}
		}
		isEmu := strings.HasPrefix(strings.ToLower(serial), "emulator-")
		dev.IsEmulator = isEmu
		if isEmu {
			dev.DeviceKind = "avd"
			dev.Transport = "emulator"
		} else if strings.Contains(serial, ":") {
			dev.DeviceKind = "physical"
			dev.Transport = "tcp"
		} else {
			dev.DeviceKind = "physical"
			dev.Transport = "usb"
		}
		out = append(out, dev)
	}
	return out
}

func adbSocketHost(adbSocket string) string {
	s := strings.TrimSpace(adbSocket)
	s = strings.TrimPrefix(s, "tcp:")
	if h, _, ok := strings.Cut(s, ":"); ok && h != "" {
		return h
	}
	return ""
}

func resolveFridaTargetForConfig(cfg agent.AndroidLabConfig, isEmulator bool) (fridaTarget string, useADBForward bool) {
	cfg = agent.NormalizeAndroidLabConfig(cfg)
	port := cfg.FridaPort
	if port <= 0 {
		port = 27042
	}
	if cfg.FridaAddr != "" {
		// Explicit host:port (keep ADB forward active when backed by local/bridged ADB socket)
		useForward := !strings.Contains(cfg.Serial, ":") || isEmulator || cfg.ADBSocket != ""
		return cfg.FridaAddr, useForward
	}
	if sockHost := adbSocketHost(cfg.ADBSocket); sockHost != "" {
		return fmt.Sprintf("%s:%d", sockHost, port), true
	}
	if strings.Contains(cfg.Serial, ":") && !isEmulator {
		if h, _, ok := strings.Cut(cfg.Serial, ":"); ok && h != "" {
			return fmt.Sprintf("%s:%d", h, port), false
		}
	}
	// Only fall back to saved WifiAddr when actively targeting Wi-Fi mode (not when attached to an AVD or USB device).
	if cfg.WifiAddr != "" && !isEmulator && cfg.DeviceMode == "physical_wifi" {
		if h, _, ok := strings.Cut(cfg.WifiAddr, ":"); ok && h != "" {
			return fmt.Sprintf("%s:%d", h, port), false
		}
	}
	return fmt.Sprintf("127.0.0.1:%d", port), true
}

func (s *Server) getAndroidLabSettings(w http.ResponseWriter, r *http.Request) {
	cfg := agent.CurrentAndroidLabConfig()
	proxyHost, proxyPort := agent.ResolveAndroidProxyTarget(cfg)
	writeJSON(w, 200, map[string]any{
		"config":               cfg,
		"effective_proxy":      proxyHost,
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
		DeviceMode         *string `json:"device_mode"`
		DeviceKind         *string `json:"device_kind"`
		ADBSocket          *string `json:"adb_socket"`
		Serial             *string `json:"serial"`
		WifiAddr           *string `json:"wifi_addr"`
		FridaAddr          *string `json:"frida_addr"`
		FridaPort          *int    `json:"frida_port"`
		ProxyMode          *string `json:"proxy_mode"`
		ProxyURL           *string `json:"proxy_url"`
		SnapshotName       *string `json:"snapshot_name"`
		AutoResetSnapshot  *bool   `json:"auto_reset_snapshot"`
		AllowDeviceInstall *bool   `json:"allow_device_install"`
		AutoSetupFrida     *bool   `json:"auto_setup_frida"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pg := s.m.pg
	boolUpdates := make(map[string]bool)
	strUpdates := make(map[string]string)

	if req.Enabled != nil {
		boolUpdates[settingAndroidLabEnabled] = *req.Enabled
	}
	if req.DeviceMode != nil {
		dm := strings.ToLower(strings.TrimSpace(*req.DeviceMode))
		switch dm {
		case "auto", "avd", "physical_usb", "physical_wifi":
			strUpdates[settingAndroidLabDeviceMode] = dm
		default:
			writeErr(w, 400, "invalid device_mode (must be auto|avd|physical_usb|physical_wifi)")
			return
		}
	}
	if req.DeviceKind != nil {
		dk := strings.ToLower(strings.TrimSpace(*req.DeviceKind))
		switch dk {
		case "", "avd", "physical":
			strUpdates[settingAndroidLabDeviceKind] = dk
		default:
			writeErr(w, 400, "invalid device_kind (must be avd|physical)")
			return
		}
	}
	if req.ADBSocket != nil {
		val := strings.TrimSpace(*req.ADBSocket)
		if !isValidADBToken(val) {
			writeErr(w, 400, "invalid adb_socket")
			return
		}
		strUpdates[settingAndroidLabADBSocket] = val
	}
	if req.Serial != nil {
		val := strings.TrimSpace(*req.Serial)
		if !isValidADBToken(val) {
			writeErr(w, 400, "invalid serial")
			return
		}
		strUpdates[settingAndroidLabSerial] = val
	}
	if req.WifiAddr != nil {
		val := strings.TrimSpace(*req.WifiAddr)
		if !isValidADBToken(val) {
			writeErr(w, 400, "invalid wifi_addr")
			return
		}
		strUpdates[settingAndroidLabWifiAddr] = val
	}
	if req.FridaAddr != nil {
		val := strings.TrimSpace(*req.FridaAddr)
		if !isValidADBToken(val) {
			writeErr(w, 400, "invalid frida_addr")
			return
		}
		strUpdates[settingAndroidLabFridaAddr] = val
	}
	if req.FridaPort != nil {
		p := *req.FridaPort
		if p < 1 || p > 65535 {
			writeErr(w, 400, "frida_port must be 1..65535")
			return
		}
		strUpdates[settingAndroidLabFridaPort] = strconv.Itoa(p)
	}
	if req.ProxyMode != nil {
		m := strings.ToLower(strings.TrimSpace(*req.ProxyMode))
		switch m {
		case "off", "artex", "burp", "custom":
			strUpdates[settingAndroidLabProxyMode] = m
		default:
			writeErr(w, 400, "invalid proxy_mode (must be off|artex|burp|custom)")
			return
		}
	}
	if req.ProxyURL != nil {
		pu := strings.TrimSpace(*req.ProxyURL)
		if pu != "" {
			norm, perr := traffic.ValidateProxyURL(pu)
			if perr != nil {
				writeErr(w, 400, "invalid proxy_url: "+perr.Error())
				return
			}
			pu = norm.String()
		}
		strUpdates[settingAndroidLabProxyURL] = pu
	}
	if req.SnapshotName != nil {
		snap := strings.TrimSpace(*req.SnapshotName)
		if snap != "" && !reSafeSnapshotName.MatchString(snap) {
			writeErr(w, 400, "invalid snapshot_name (alphanumeric, ., _, - only)")
			return
		}
		strUpdates[settingAndroidLabSnapshotName] = snap
	}
	if req.AutoResetSnapshot != nil {
		boolUpdates[settingAndroidLabAutoResetSnapshot] = *req.AutoResetSnapshot
	}
	if req.AllowDeviceInstall != nil {
		boolUpdates[settingAndroidLabAllowInstall] = *req.AllowDeviceInstall
	}
	if req.AutoSetupFrida != nil {
		boolUpdates[settingAndroidLabAutoSetupFrida] = *req.AutoSetupFrida
	}
	for k, v := range boolUpdates {
		if err := pg.SetBool(k, v); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	for k, v := range strUpdates {
		if err := pg.SetSetting(k, v); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	s.getAndroidLabSettings(w, r)
}

func (s *Server) runAndroidLabProbe(ctx context.Context, cfg agent.AndroidLabConfig) map[string]any {
	cfg = agent.NormalizeAndroidLabConfig(cfg)
	res := map[string]any{
		"ok":                   false,
		"adb_connected":        false,
		"serial":               cfg.Serial,
		"adb_socket":           cfg.ADBSocket,
		"device_mode":          cfg.DeviceMode,
		"device_kind":          cfg.DeviceKind,
		"is_emulator":          false,
		"snapshots_supported":  false,
		"frida_addr":           cfg.FridaAddr,
		"frida_ok":             false,
		"root_ok":              false,
		"arm64_translation_ok": false,
		"play_store_installed": false,
		"system_ca_count":      0,
		"snapshots":            []string{},
	}

	// If serial looks like host:port and no remote ADBSocket bridge, attempt adb connect first.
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
		res["connection_checklist"] = map[string]any{
			"adb_connected":             false,
			"device_kind":               cfg.DeviceKind,
			"root_ok":                   false,
			"frida_ok":                  false,
			"gadget_fallback_available": true,
			"usb_bridge_hint":           "USB: start with `./install.sh --android` or `./update.sh --android`, enable USB Debugging, accept RSA prompt, then select physical_usb & click Sync.",
			"wifi_bridge_hint":          "Wi-Fi (Android 11+): enable Wireless Debugging, pair via Pair Wi-Fi ADB (ip:pair_port + 6-digit code), then select physical_wifi (ip:connect_port) & click Sync.",
		}
		return res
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
	qemu := getProp("ro.kernel.qemu")
	isEmu := qemu == "1" || strings.HasPrefix(strings.ToLower(cfg.Serial), "emulator-")
	devKind := "physical"
	if isEmu {
		devKind = "avd"
	}

	res["model"] = model
	res["api_level"] = apiLevel
	res["android_release"] = androidRelease
	res["abilist"] = abilist
	res["is_emulator"] = isEmu
	res["device_kind"] = devKind
	res["snapshots_supported"] = isEmu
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
	if isEmu {
		if snapOut, err := s.runAndroidLabADB(ctx, cfg, 5*time.Second, "emu", "avd", "snapshot", "list"); err == nil {
			res["snapshots"] = parseAVDSnapshotList(string(snapOut))
		}
	}

	// Probe Frida server via frida-ps
	fridaTarget, useForward := resolveFridaTargetForConfig(cfg, isEmu)
	if useForward {
		_, _ = s.runAndroidLabADB(ctx, cfg, 4*time.Second, "forward", fmt.Sprintf("tcp:%d", cfg.FridaPort), fmt.Sprintf("tcp:%d", cfg.FridaPort))
	}
	res["frida_addr"] = fridaTarget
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

	res["ok"] = true
	res["connection_checklist"] = map[string]any{
		"adb_connected":             true,
		"device_kind":               devKind,
		"root_ok":                   res["root_ok"],
		"frida_ok":                  res["frida_ok"],
		"gadget_fallback_available": true,
		"usb_bridge_hint":           "USB: start with `./install.sh --android` or `./update.sh --android`, enable USB Debugging, accept RSA prompt, then select physical_usb & click Sync.",
		"wifi_bridge_hint":          "Wi-Fi (Android 11+): enable Wireless Debugging, pair via Pair Wi-Fi ADB (ip:pair_port + 6-digit code), then select physical_wifi (ip:connect_port) & click Sync.",
	}
	return res
}

// seedTaskTargetArtifacts registers structured Web, Android (APK/URL/package), and Browser Extension
// targets into the task's CRSRuntime queues and Dual Graph AssetStore immediately on task creation.
func (s *Server) seedTaskTargetArtifacts(taskID int64, artifacts []createTaskTargetArtifactReq) {
	if s == nil || s.m == nil || taskID <= 0 || len(artifacts) == 0 {
		return
	}
	rt := agent.GetTaskCRSRuntime(taskID, s.m.PrimitiveStore())
	as := s.m.Assets()
	for _, a := range artifacts {
		kind := strings.ToLower(strings.TrimSpace(a.Kind))
		u := strings.TrimSpace(a.URL)
		p := strings.TrimSpace(a.Path)
		pkg := strings.TrimSpace(a.PackageName)
		if pkg == "" && u != "" {
			if extracted := agent.ExtractPlayStorePackageID(u); extracted != "" {
				pkg = extracted
			}
		}
		switch kind {
		case "android":
			if rt != nil {
				rt.QueueMobileTarget(agent.CRSMobileTarget{
					Path:    p,
					URL:     u,
					Package: pkg,
					Source:  "task_create",
				})
			}
			if as != nil && (pkg != "" || p != "" || u != "") {
				name := pkg
				if name == "" && p != "" {
					name = filepath.Base(p)
				}
				if name == "" {
					name = u
				}
				_, _ = as.UpsertApp(db.UpsertAppReq{
					Name:        name,
					BundleID:    pkg,
					Category:    "android_apk",
					Description: strings.TrimSpace("task_create " + u + " " + p),
					TaskID:      taskID,
				})
			}
		case "extension":
			if rt != nil {
				rt.QueueExtensionTarget(agent.CRSExtensionTarget{
					Path:           p,
					URL:            u,
					Name:           filepath.Base(p),
					BrowserEngines: append([]string(nil), a.BrowserEngines...),
					Source:         "task_create",
				})
			}
			if as != nil && (p != "" || u != "") {
				name := filepath.Base(p)
				if name == "" || name == "." {
					name = u
				}
				_, _ = as.UpsertApp(db.UpsertAppReq{
					Name:        name,
					Category:    "browser_extension",
					Description: strings.TrimSpace("task_create " + u + " " + p),
					TaskID:      taskID,
				})
			}
		default:
			if rt != nil && u != "" {
				rt.QueueEndpoint(agent.CRSSeedEndpoint{
					Method: "GET",
					URL:    u,
					Source: "task_create",
				})
			}
		}
	}
}

func (s *Server) testAndroidLabSettings(w http.ResponseWriter, r *http.Request) {
	cfg := agent.CurrentAndroidLabConfig()
	var override struct {
		DeviceMode string `json:"device_mode"`
		ADBSocket  string `json:"adb_socket"`
		Serial     string `json:"serial"`
		WifiAddr   string `json:"wifi_addr"`
		FridaAddr  string `json:"frida_addr"`
		FridaPort  int    `json:"frida_port"`
	}
	_ = decode(r, &override)
	if strings.TrimSpace(override.DeviceMode) != "" {
		cfg.DeviceMode = strings.TrimSpace(override.DeviceMode)
	}
	if strings.TrimSpace(override.ADBSocket) != "" {
		cfg.ADBSocket = strings.TrimSpace(override.ADBSocket)
	}
	if strings.TrimSpace(override.Serial) != "" {
		cfg.Serial = strings.TrimSpace(override.Serial)
	}
	if strings.TrimSpace(override.WifiAddr) != "" {
		cfg.WifiAddr = strings.TrimSpace(override.WifiAddr)
	}
	if strings.TrimSpace(override.FridaAddr) != "" {
		cfg.FridaAddr = strings.TrimSpace(override.FridaAddr)
	}
	if override.FridaPort > 0 {
		cfg.FridaPort = override.FridaPort
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	writeJSON(w, 200, s.runAndroidLabProbe(ctx, cfg))
}

func (s *Server) enumerateAndroidDevices(ctx context.Context, preferredSocket string) (devices []DiscoveredAndroidDevice, probed []string, recSocket string) {
	sockets := candidateADBSockets(preferredSocket)
	probed = make([]string, len(sockets))
	perSocket := make([][]DiscoveredAndroidDevice, len(sockets))

	var sockWG sync.WaitGroup
	for i, sock := range sockets {
		label := sock
		if label == "" {
			label = "local:5037"
		}
		probed[i] = label
		sockWG.Add(1)
		go func(idx int, sAddr string) {
			defer sockWG.Done()
			out, err := runADBOnSocket(ctx, sAddr, 3*time.Second, "devices", "-l")
			if err != nil {
				return
			}
			perSocket[idx] = parseADBDevicesLong(string(out), sAddr)
		}(i, sock)
	}
	sockWG.Wait()

	seenDev := map[string]bool{}
	var inspectSockets []string
	for i, parsed := range perSocket {
		sock := sockets[i]
		if len(parsed) > 0 && recSocket == "" {
			recSocket = sock
		}
		for _, dev := range parsed {
			key := dev.Serial + "|" + dev.ADBSocket
			if seenDev[key] {
				continue
			}
			seenDev[key] = true
			devices = append(devices, dev)
			inspectSockets = append(inspectSockets, sock)
		}
	}

	// Launch device inspection only after `devices` stops growing so slice headers never reallocate concurrently.
	var inspectWG sync.WaitGroup
	for slot, dev := range devices {
		if dev.State != "device" {
			continue
		}
		sock := inspectSockets[slot]
		inspectWG.Add(1)
		go func(slot int, d DiscoveredAndroidDevice, sAddr string) {
			defer inspectWG.Done()
			devCfg := agent.AndroidLabConfig{
				ADBSocket: sAddr,
				Serial:    d.Serial,
			}
			getP := func(prop string) string {
				b, pErr := s.runAndroidLabADB(ctx, devCfg, 4*time.Second, "shell", "getprop", prop)
				if pErr != nil {
					return ""
				}
				return strings.TrimSpace(string(b))
			}
			var propMu sync.Mutex
			var pWG sync.WaitGroup
			pWG.Add(8)
			go func() {
				defer pWG.Done()
				if m := getP("ro.product.model"); m != "" {
					propMu.Lock()
					devices[slot].Model = m
					propMu.Unlock()
				}
			}()
			go func() {
				defer pWG.Done()
				v := getP("ro.build.version.sdk")
				propMu.Lock()
				devices[slot].API = v
				propMu.Unlock()
			}()
			go func() {
				defer pWG.Done()
				v := getP("ro.build.version.release")
				propMu.Lock()
				devices[slot].AndroidRelease = v
				propMu.Unlock()
			}()
			go func() {
				defer pWG.Done()
				v := getP("ro.product.cpu.abilist")
				propMu.Lock()
				devices[slot].ABI = v
				propMu.Unlock()
			}()
			go func() {
				defer pWG.Done()
				if getP("ro.kernel.qemu") == "1" {
					propMu.Lock()
					devices[slot].IsEmulator = true
					devices[slot].DeviceKind = "avd"
					propMu.Unlock()
				}
			}()
			go func() {
				defer pWG.Done()
				if idOut, idErr := s.runAndroidLabADB(ctx, devCfg, 2*time.Second, "shell", "su -c id 2>/dev/null || id"); idErr == nil {
					idStr := strings.TrimSpace(string(idOut))
					ok := strings.Contains(idStr, "uid=0")
					propMu.Lock()
					devices[slot].RootOK = ok
					devices[slot].RootIdentity = idStr
					propMu.Unlock()
				}
			}()
			go func() {
				defer pWG.Done()
				if pmOut, pmErr := s.runAndroidLabADB(ctx, devCfg, 2*time.Second, "shell", "pm", "path", "com.android.vending"); pmErr == nil {
					ok := strings.Contains(string(pmOut), "package:")
					propMu.Lock()
					devices[slot].PlayStoreInstalled = ok
					propMu.Unlock()
				}
			}()
			go func() {
				defer pWG.Done()
				telemScript := `echo "ARTEX_MODEL=$(getprop ro.product.model)"` + "\n" +
					`echo "ARTEX_SDK=$(getprop ro.build.version.sdk)"` + "\n" +
					`echo "ARTEX_REL=$(getprop ro.build.version.release)"` + "\n" +
					`echo "ARTEX_ABI=$(getprop ro.product.cpu.abilist)"` + "\n" +
					`echo "ARTEX_QEMU=$(getprop ro.kernel.qemu)"` + "\n" +
					`echo "ARTEX_MFG=$(getprop ro.product.manufacturer)"` + "\n" +
					`echo "ARTEX_BRAND=$(getprop ro.product.brand)"` + "\n" +
					`echo "ARTEX_DEV=$(getprop ro.product.device)"` + "\n" +
					`echo "ARTEX_PATCH=$(getprop ro.build.version.security_patch)"` + "\n" +
					`echo "ARTEX_BUILD=$(getprop ro.build.display.id)"` + "\n" +
					`echo "ARTEX_SELINUX=$(getenforce 2>/dev/null)"` + "\n" +
					`echo "ARTEX_PROXY=$(settings get global http_proxy 2>/dev/null)"` + "\n" +
					`echo "ARTEX_CA=$(ls /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts 2>/dev/null | wc -l)"` + "\n" +
					`FB=""; for p in /data/local/tmp/frida-server* /data/adb/modules/*frida*/frida-server* /data/adb/frida-server* /system/bin/frida-server; do if [ -x "$p" ]; then FB="$p"; break; fi; done` + "\n" +
					`echo "ARTEX_FBIN=$FB"` + "\n" +
					`echo "ARTEX_FPID=$(ps -A -o PID,NAME 2>/dev/null | awk '$2 ~ /^frida-server/ {print $1; exit}' || pidof frida-server 2>/dev/null)"` + "\n" +
					`echo "ARTEX_IP=$(ip -4 -o addr show 2>/dev/null | awk '$2 != "lo" {print $4; exit}' | cut -d/ -f1)"` + "\n" +
					`echo "ARTEX_BAT=$(dumpsys battery 2>/dev/null | awk '/level:/{l=$2} /AC powered:/{ac=$3} /USB powered:/{usb=$3} END{print l":"ac":"usb}')"` + "\n" +
					`echo "ARTEX_WAKE=$(dumpsys power 2>/dev/null | grep -m1 'mWakefulness=' | tr -d '\r')"` + "\n" +
					`echo "ARTEX_TOP=$(dumpsys activity activities 2>/dev/null | grep -E 'mResumedActivity|topResumedActivity' | head -n1 | tr -d '\r')"`
				tOut, tErr := s.runAndroidLabADB(ctx, devCfg, 4*time.Second, "shell", telemScript)
				if tErr != nil && len(tOut) == 0 {
					return
				}
				propMu.Lock()
				applyAndroidDeviceTelemetry(&devices[slot], string(tOut))
				devices[slot].ScannedAt = time.Now().UTC().Format(time.RFC3339)
				propMu.Unlock()
			}()
			pWG.Wait()
		}(slot, dev, sock)
	}
	inspectWG.Wait()
	return devices, probed, recSocket
}

func (s *Server) discoverAndroidLabDevices(w http.ResponseWriter, r *http.Request) {
	cfg := agent.CurrentAndroidLabConfig()
	var req struct {
		ADBSocket string `json:"adb_socket"`
	}
	_ = decode(r, &req)
	pref := cfg.ADBSocket
	if strings.TrimSpace(req.ADBSocket) != "" {
		if !isValidADBToken(req.ADBSocket) {
			writeErr(w, 400, "invalid adb_socket")
			return
		}
		pref = strings.TrimSpace(req.ADBSocket)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	devices, probed, recSock := s.enumerateAndroidDevices(ctx, pref)
	if devices == nil {
		devices = []DiscoveredAndroidDevice{}
	}
	writeJSON(w, 200, map[string]any{
		"ok":                 len(devices) > 0,
		"devices":            devices,
		"probed_sockets":     probed,
		"recommended_socket": recSock,
		"config":             cfg,
	})
}

func (s *Server) pairAndroidLabDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PairAddr    string `json:"pair_addr"`
		Code        string `json:"code"`
		ConnectAddr string `json:"connect_addr"`
		ADBSocket   string `json:"adb_socket"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pairAddr := strings.TrimSpace(req.PairAddr)
	code := strings.TrimSpace(req.Code)
	connAddr := strings.TrimSpace(req.ConnectAddr)
	adbSock := strings.TrimSpace(req.ADBSocket)
	if pairAddr == "" || !reSafeADBToken.MatchString(pairAddr) || !strings.Contains(pairAddr, ":") {
		writeErr(w, 400, "pair_addr must be host:port (e.g. 192.168.1.50:37123)")
		return
	}
	if !reSafePairCode.MatchString(code) {
		writeErr(w, 400, "invalid pairing code")
		return
	}
	if connAddr != "" && (!reSafeADBToken.MatchString(connAddr) || !strings.Contains(connAddr, ":")) {
		writeErr(w, 400, "invalid connect_addr")
		return
	}
	if !isValidADBToken(adbSock) {
		writeErr(w, 400, "invalid adb_socket")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	pOut, pErr := runADBOnSocket(ctx, adbSock, 12*time.Second, "pair", pairAddr, code)
	pairText := strings.TrimSpace(string(pOut))
	if pErr != nil || strings.Contains(strings.ToLower(pairText), "failed") {
		writeJSON(w, 200, map[string]any{
			"ok":     false,
			"paired": false,
			"error":  fmt.Sprintf("adb pair failed: %s %v", pairText, pErr),
			"output": pairText,
		})
		return
	}

	resp := map[string]any{
		"ok":     true,
		"paired": true,
		"output": pairText,
	}
	if connAddr != "" {
		cOut, cErr := runADBOnSocket(ctx, adbSock, 10*time.Second, "connect", connAddr)
		connText := strings.TrimSpace(string(cOut))
		connected := cErr == nil && (strings.Contains(strings.ToLower(connText), "connected to") || strings.Contains(strings.ToLower(connText), "already connected"))
		resp["connected"] = connected
		resp["connect_output"] = connText
		if connected {
			cfg := agent.CurrentAndroidLabConfig()
			cfg.Enabled = true
			cfg.DeviceMode = "physical_wifi"
			cfg.DeviceKind = "physical"
			cfg.ADBSocket = adbSock
			cfg.Serial = connAddr
			cfg.WifiAddr = connAddr
			cfg = agent.NormalizeAndroidLabConfig(cfg)
			_ = s.saveAndroidLabConfigToPG(cfg)
			resp["config"] = cfg
		}
	}
	writeJSON(w, 200, resp)
}

func (s *Server) bootstrapRootedFridaServer(ctx context.Context, cfg agent.AndroidLabConfig, isEmulator bool) (started bool, note string) {
	cfg = agent.NormalizeAndroidLabConfig(cfg)
	port := cfg.FridaPort
	if port <= 0 {
		port = 27042
	}
	// Check standard locations for existing frida-server on the rooted AVD or physical device.
	findCmd := `for p in /data/local/tmp/frida-server* /data/adb/modules/*frida*/frida-server* /data/adb/frida-server* /system/bin/frida-server; do if [ -x "$p" ]; then echo "$p"; break; fi; done`
	out, err := s.runAndroidLabADB(ctx, cfg, 5*time.Second, "shell", "su -c '"+findCmd+"' 2>/dev/null || "+findCmd)
	binPath := strings.TrimSpace(string(out))
	if err != nil || binPath == "" || strings.ContainsAny(binPath, " \t\r\n\x00'\"`$;|&<>\\") {
		return false, "no executable frida-server found under /data/local/tmp or /data/adb"
	}

	listenFlag := fmt.Sprintf("-l 127.0.0.1:%d ", port)
	if !isEmulator && strings.Contains(cfg.Serial, ":") && cfg.ADBSocket == "" {
		// Physical Wi-Fi phone reached across container egress_net needs 0.0.0.0 listener.
		listenFlag = fmt.Sprintf("-l 0.0.0.0:%d ", port)
	}
	// Run pkill in its own command with NO literal `frida-server` anywhere in cmdline
	// (putting `pkill -f "[f]rida-server"` in the same `sh -c` string as `/data/local/tmp/frida-server`
	// causes pkill -f to match its own parent shell cmdline and terminate with exit status 143).
	_, _ = s.runAndroidLabADB(ctx, cfg, 4*time.Second, "shell", `su -c 'pkill -f "[f]rida-server" 2>/dev/null || true'`)
	select {
	case <-ctx.Done():
		return false, ctx.Err().Error()
	case <-time.After(200 * time.Millisecond):
	}
	startCmd := fmt.Sprintf(
		`su -c 'if command -v setsid >/dev/null 2>&1; then setsid %s %s-D </dev/null >/data/local/tmp/.artex-frida.log 2>&1 & else nohup %s %s-D </dev/null >/data/local/tmp/.artex-frida.log 2>&1 & fi'`,
		binPath, listenFlag, binPath, listenFlag,
	)
	if _, sErr := s.runAndroidLabADB(ctx, cfg, 6*time.Second, "shell", startCmd); sErr != nil {
		return false, fmt.Sprintf("failed to launch %s: %v", binPath, sErr)
	}
	select {
	case <-ctx.Done():
		return false, ctx.Err().Error()
	case <-time.After(900 * time.Millisecond):
	}
	chkOut, _ := s.runAndroidLabADB(ctx, cfg, 3*time.Second, "shell", `pgrep -f "[f]rida-server" 2>/dev/null || true`)
	pid := strings.TrimSpace(string(chkOut))
	if pid == "" {
		logOut, _ := s.runAndroidLabADB(ctx, cfg, 3*time.Second, "shell", `cat /data/local/tmp/.artex-frida.log 2>/dev/null || true`)
		verOut, verErr := s.runAndroidLabADB(ctx, cfg, 3*time.Second, "shell", fmt.Sprintf(`su -c '%s --version' 2>&1`, binPath))
		return false, fmt.Sprintf("%s exited after launch (%s; %s %v)", binPath, strings.TrimSpace(string(logOut)), strings.TrimSpace(string(verOut)), verErr)
	}
	return true, fmt.Sprintf("started %s (pid %s)", binPath, strings.Fields(pid)[0])
}

func (s *Server) syncAndroidLab(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceMode         string `json:"device_mode"`
		ADBSocket          string `json:"adb_socket"`
		Serial             string `json:"serial"`
		WifiAddr           string `json:"wifi_addr"`
		FridaAddr          string `json:"frida_addr"`
		FridaPort          int    `json:"frida_port"`
		ProxyMode          string `json:"proxy_mode"`
		ProxyURL           string `json:"proxy_url"`
		AutoSetupFrida     *bool  `json:"auto_setup_frida"`
		AllowDeviceInstall *bool  `json:"allow_device_install"`
		AutoResetSnapshot  *bool  `json:"auto_reset_snapshot"`
		TaskID             int64  `json:"task_id"`
	}
	_ = decode(r, &req)

	cfg := agent.CurrentAndroidLabConfig()
	prevSerial := cfg.Serial
	prevMode := cfg.DeviceMode
	if strings.TrimSpace(req.DeviceMode) != "" {
		cfg.DeviceMode = strings.ToLower(strings.TrimSpace(req.DeviceMode))
	}
	if !isValidADBToken(req.ADBSocket) || !isValidADBToken(req.Serial) || !isValidADBToken(req.WifiAddr) || !isValidADBToken(req.FridaAddr) {
		writeErr(w, 400, "invalid ADB/Frida endpoint parameter")
		return
	}
	if req.ADBSocket != "" {
		cfg.ADBSocket = strings.TrimSpace(req.ADBSocket)
	} else if req.DeviceMode != "" && req.DeviceMode != prevMode && req.DeviceMode != "physical_wifi" && cfg.ADBSocket == "" {
		if envSock := strings.TrimSpace(os.Getenv("ARTEX_ANDROID_ADB_SOCKET")); envSock != "" {
			cfg.ADBSocket = envSock
		}
	}
	if req.Serial != "" {
		cfg.Serial = strings.TrimSpace(req.Serial)
	} else if req.DeviceMode != "" && req.DeviceMode != prevMode {
		cfg.Serial = ""
	}
	if req.WifiAddr != "" {
		cfg.WifiAddr = strings.TrimSpace(req.WifiAddr)
		if req.Serial == "" && cfg.DeviceMode == "physical_wifi" {
			cfg.Serial = cfg.WifiAddr
		}
	} else if req.DeviceMode == "physical_wifi" && cfg.WifiAddr != "" && req.Serial == "" {
		cfg.Serial = cfg.WifiAddr
	}
	if req.FridaAddr != "" {
		cfg.FridaAddr = strings.TrimSpace(req.FridaAddr)
	}
	if req.FridaPort > 0 && req.FridaPort <= 65535 {
		cfg.FridaPort = req.FridaPort
	}
	if strings.TrimSpace(req.ProxyMode) != "" {
		cfg.ProxyMode = strings.ToLower(strings.TrimSpace(req.ProxyMode))
	}
	if req.ProxyURL != "" {
		cfg.ProxyURL = strings.TrimSpace(req.ProxyURL)
	}
	if req.AutoSetupFrida != nil {
		cfg.AutoSetupFrida = *req.AutoSetupFrida
	}
	if req.AllowDeviceInstall != nil {
		cfg.AllowDeviceInstall = *req.AllowDeviceInstall
	}
	if req.AutoResetSnapshot != nil {
		cfg.AutoResetSnapshot = *req.AutoResetSnapshot
	}

	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()

	actions := make([]string, 0, 8)
	var discovered []DiscoveredAndroidDevice

	// 1. Direct Wi-Fi / TCP ADB connection when requested or wifi_addr given
	wifiTarget := strings.TrimSpace(cfg.WifiAddr)
	if wifiTarget == "" && cfg.DeviceMode == "physical_wifi" && strings.Contains(cfg.Serial, ":") {
		wifiTarget = cfg.Serial
	}
	if cfg.DeviceMode == "physical_wifi" && wifiTarget != "" {
		// Connect via runner's direct network ADB unless user pinned an explicit ADB socket bridge
		if req.ADBSocket == "" {
			cfg.ADBSocket = ""
		}
		cOut, cErr := runADBOnSocket(ctx, cfg.ADBSocket, 10*time.Second, "connect", wifiTarget)
		cTxt := strings.TrimSpace(string(cOut))
		actions = append(actions, fmt.Sprintf("adb connect %s -> %s", wifiTarget, cTxt))
		if cErr == nil && (strings.Contains(strings.ToLower(cTxt), "connected to") || strings.Contains(strings.ToLower(cTxt), "already connected")) {
			cfg.Serial = wifiTarget
			cfg.WifiAddr = wifiTarget
			cfg.DeviceKind = "physical"
			if req.FridaAddr == "" {
				if h, _, ok := strings.Cut(wifiTarget, ":"); ok && h != "" {
					cfg.FridaAddr = fmt.Sprintf("%s:%d", h, cfg.FridaPort)
				}
			}
		}
	}

	// 2. Discover online devices across local/bridged ADB sockets
	devs, probed, _ := s.enumerateAndroidDevices(ctx, cfg.ADBSocket)
	discovered = devs
	var chosen *DiscoveredAndroidDevice
	deviceMatchesMode := func(mode string, d DiscoveredAndroidDevice) bool {
		switch mode {
		case "avd":
			return d.IsEmulator
		case "physical_usb":
			return !d.IsEmulator && d.Transport == "usb"
		case "physical_wifi":
			return !d.IsEmulator && d.Transport == "tcp"
		default:
			return true
		}
	}
	pickDevice := func(match func(d DiscoveredAndroidDevice) bool) *DiscoveredAndroidDevice {
		for i := range devs {
			if devs[i].State == "device" && match(devs[i]) {
				return &devs[i]
			}
		}
		return nil
	}
	if cfg.Serial != "" {
		chosen = pickDevice(func(d DiscoveredAndroidDevice) bool {
			return strings.EqualFold(d.Serial, cfg.Serial) && deviceMatchesMode(cfg.DeviceMode, d)
		})
	}
	if chosen == nil {
		switch cfg.DeviceMode {
		case "avd":
			chosen = pickDevice(func(d DiscoveredAndroidDevice) bool { return d.IsEmulator })
		case "physical_usb":
			chosen = pickDevice(func(d DiscoveredAndroidDevice) bool { return !d.IsEmulator && d.Transport == "usb" })
			if chosen == nil {
				chosen = pickDevice(func(d DiscoveredAndroidDevice) bool { return !d.IsEmulator })
			}
		case "physical_wifi":
			chosen = pickDevice(func(d DiscoveredAndroidDevice) bool { return !d.IsEmulator && d.Transport == "tcp" })
			if chosen == nil {
				chosen = pickDevice(func(d DiscoveredAndroidDevice) bool { return !d.IsEmulator })
			}
		default: // auto
			chosen = pickDevice(func(d DiscoveredAndroidDevice) bool { return true })
		}
	}

	if chosen == nil {
		writeJSON(w, 200, map[string]any{
			"ok":             false,
			"error":          "no online Android device found (start Kali AVD with `--profile android` or connect rooted phone via Wi-Fi ADB)",
			"devices":        discovered,
			"probed_sockets": probed,
			"actions":        actions,
			"config":         agent.NormalizeAndroidLabConfig(cfg),
		})
		return
	}

	cfg.Enabled = true
	cfg.ADBSocket = chosen.ADBSocket
	cfg.Serial = chosen.Serial
	cfg.DeviceKind = chosen.DeviceKind
	if !chosen.IsEmulator && strings.Contains(chosen.Serial, ":") {
		cfg.WifiAddr = chosen.Serial
	}
	// Clear stale FridaAddr across device/mode switches unless explicitly pinned in this request.
	if req.FridaAddr == "" || !strings.EqualFold(prevSerial, chosen.Serial) || (req.DeviceMode != "" && req.DeviceMode != prevMode) {
		cfg.FridaAddr = ""
	}
	actions = append(actions, fmt.Sprintf("selected %s (%s via %s)", chosen.Serial, chosen.DeviceKind, func() string {
		if chosen.ADBSocket != "" {
			return chosen.ADBSocket
		}
		return "direct"
	}()))

	// 3. Ensure Frida endpoint & forward + optional auto-start on rooted device
	fridaTarget, useForward := resolveFridaTargetForConfig(cfg, chosen.IsEmulator)
	if useForward {
		_, _ = s.runAndroidLabADB(ctx, cfg, 4*time.Second, "forward", fmt.Sprintf("tcp:%d", cfg.FridaPort), fmt.Sprintf("tcp:%d", cfg.FridaPort))
		actions = append(actions, fmt.Sprintf("adb forward tcp:%d tcp:%d", cfg.FridaPort, cfg.FridaPort))
	}
	cfg.FridaAddr = fridaTarget

	probe := s.runAndroidLabProbe(ctx, cfg)
	if fridaOK, _ := probe["frida_ok"].(bool); !fridaOK && cfg.AutoSetupFrida {
		if rootOK, _ := probe["root_ok"].(bool); rootOK {
			started, fNote := s.bootstrapRootedFridaServer(ctx, cfg, chosen.IsEmulator)
			actions = append(actions, "frida bootstrap: "+fNote)
			if started {
				if useForward {
					_, _ = s.runAndroidLabADB(ctx, cfg, 4*time.Second, "forward", fmt.Sprintf("tcp:%d", cfg.FridaPort), fmt.Sprintf("tcp:%d", cfg.FridaPort))
				}
				probe = s.runAndroidLabProbe(ctx, cfg)
			}
		} else {
			actions = append(actions, "frida bootstrap skipped: device is not rooted (uid=0 required)")
		}
	}

	// 4. Auto-apply MITM proxy reverse tunnel when enabled
	if cfg.ProxyMode != "off" {
		if pAddr, pPort := agent.ResolveAndroidProxyTarget(cfg); pAddr != "" && pPort > 0 {
			_, _ = s.runAndroidLabADB(ctx, cfg, 4*time.Second, "reverse", fmt.Sprintf("tcp:%d", pPort), fmt.Sprintf("tcp:%d", pPort))
			if pOut, pErr := s.putAndroidGlobalSetting(ctx, cfg, "http_proxy", pAddr); pErr != nil {
				actions = append(actions, fmt.Sprintf("proxy reverse tcp:%d wired, global http_proxy failed: %s (%v)", pPort, strings.TrimSpace(string(pOut)), pErr))
			} else {
				actions = append(actions, fmt.Sprintf("proxy wired -> %s (adb reverse tcp:%d)", pAddr, pPort))
			}
		}
	}

	// Disable AVD-only snapshot auto-reset warning when attached to physical device
	if !chosen.IsEmulator && cfg.AutoResetSnapshot {
		actions = append(actions, "note: auto_reset_snapshot ignored on physical hardware (AVD only)")
	}

	cfg = agent.NormalizeAndroidLabConfig(cfg)
	if err := s.saveAndroidLabConfigToPG(cfg); err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	agent.PublishAndroidLiveEvent(agent.AndroidLiveEvent{
		TaskID:        req.TaskID,
		Kind:          "action_event",
		Phase:         "Install/Proxy",
		Title:         fmt.Sprintf("Connected %s target %s", cfg.DeviceKind, cfg.Serial),
		What:          strings.Join(actions, " | "),
		WhyLearnNote:  "One-click Android Lab Sync aligns ADB transport, Frida instrumentation, and MITM traffic routing across AVDs (snapshot-capable) and rooted physical ARM64 phones.",
		Command:       fmt.Sprintf("adb -s %s get-state && frida-ps -H %s", cfg.Serial, cfg.FridaAddr),
		Status:        "success",
		OutputSnippet: strings.Join(actions, "\n"),
	})

	writeJSON(w, 200, map[string]any{
		"ok":      probe["ok"],
		"config":  cfg,
		"probe":   probe,
		"devices": discovered,
		"actions": actions,
	})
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

	// Physical Android devices do not support QEMU AVD snapshots (`adb emu avd snapshot ...`).
	isPhysical := strings.EqualFold(cfg.DeviceKind, "physical") ||
		(cfg.Serial != "" && !strings.HasPrefix(strings.ToLower(cfg.Serial), "emulator-") && cfg.DeviceMode != "avd")
	if isPhysical {
		if qOut, qErr := s.runAndroidLabADB(ctx, cfg, 3*time.Second, "shell", "getprop", "ro.kernel.qemu"); qErr == nil && strings.TrimSpace(string(qOut)) == "1" {
			isPhysical = false
		}
	}
	if isPhysical {
		if action == "list" {
			writeJSON(w, 200, map[string]any{
				"ok":                  true,
				"action":              "list",
				"snapshots_supported": false,
				"snapshots":           []string{},
				"output":              "physical device connected: QEMU/AVD snapshots disabled",
			})
			return
		}
		writeErr(w, 400, "AVD snapshots require an AOSP emulator; attached target is a physical device")
		return
	}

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
		"ok":                  true,
		"action":              action,
		"name":                name,
		"snapshots_supported": true,
		"output":              strings.TrimSpace(string(out)),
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
		out, err := s.putAndroidGlobalSetting(ctx, cfg, "http_proxy", ":0")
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
	out, err := s.putAndroidGlobalSetting(ctx, cfg, "http_proxy", proxyAddr)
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
		return !strings.ContainsAny(val, ";|&`$()<>\"' \t\v\f\n\r\x00")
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
			lowOut := strings.ToLower(string(out))
			if err != nil || strings.Contains(lowOut, "monkey aborted") || strings.Contains(lowOut, "no activities found") {
				// OEM ROMs (ColorOS/Realme/MIUI) sometimes block monkey or resolve Play Store better via resolved launcher activity.
				fbCmd := `su -c 'act=$(cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER com.android.vending 2>/dev/null | tail -n1); if [ -n "$act" ] && [ "$act" != "No activity found" ]; then am start -n "$act"; else am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER com.android.vending; fi'`
				fbOut, fbErr := s.runAndroidLabADB(ctx, cfg, 10*time.Second, "shell", fbCmd)
				if fbErr == nil && !strings.Contains(string(fbOut), "Error:") {
					out, err = fbOut, nil
					cmdStr = "adb shell su -c 'am start ... com.android.vending'"
				} else if err == nil {
					if fbErr != nil {
						err = fbErr
						out = fbOut
					} else {
						err = fmt.Errorf("failed to launch Play Store: %s", strings.TrimSpace(string(out)))
					}
				}
			}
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
		baseDir := s.dataDir
		if baseDir == "" && s.m != nil {
			baseDir = s.m.dir
		}
		if baseDir == "" {
			baseDir = os.TempDir()
		}
		destDir := filepath.Join(baseDir, "android_pulled", pkg)
		if req.TaskID > 0 && baseDir != "" {
			destDir = filepath.Join(baseDir, "tasks", strconv.FormatInt(req.TaskID, 10), "uploads", "apk_pulled_"+pkg)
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

func applyAndroidDeviceTelemetry(dev *DiscoveredAndroidDevice, raw string) {
	if dev == nil || raw == "" {
		return
	}
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimSpace(ln)
		k, v, ok := strings.Cut(ln, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "ARTEX_MODEL":
			if dev.Model == "" && v != "" {
				dev.Model = v
			}
		case "ARTEX_SDK":
			if dev.API == "" && v != "" {
				dev.API = v
			}
		case "ARTEX_REL":
			if dev.AndroidRelease == "" && v != "" {
				dev.AndroidRelease = v
			}
		case "ARTEX_ABI":
			if dev.ABI == "" && v != "" {
				dev.ABI = v
			}
		case "ARTEX_QEMU":
			if v == "1" {
				dev.IsEmulator = true
				dev.DeviceKind = "avd"
			}
		case "ARTEX_MFG":
			if v != "" {
				dev.Manufacturer = v
			}
		case "ARTEX_BRAND":
			if v != "" {
				dev.Brand = v
			}
		case "ARTEX_DEV":
			if v != "" {
				dev.DeviceCode = v
			}
		case "ARTEX_PATCH":
			if v != "" {
				dev.SecurityPatch = v
			}
		case "ARTEX_BUILD":
			if v != "" {
				dev.BuildID = v
			}
		case "ARTEX_SELINUX":
			if v != "" {
				dev.SELinux = v
			}
		case "ARTEX_PROXY":
			if v == "null" || v == ":0" {
				dev.HTTPProxy = ""
			} else {
				dev.HTTPProxy = v
			}
		case "ARTEX_CA":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				dev.SystemCACount = n
			}
		case "ARTEX_FBIN":
			if v != "" {
				dev.FridaBinaryPath = v
			}
		case "ARTEX_FPID":
			if fields := strings.Fields(v); len(fields) > 0 {
				dev.FridaPID = fields[0]
				dev.FridaOK = true
			}
		case "ARTEX_IP":
			if v != "" {
				dev.IPAddress = v
			}
		case "ARTEX_BAT":
			parts := strings.Split(v, ":")
			if len(parts) >= 1 && parts[0] != "" {
				if lvl, err := strconv.Atoi(strings.TrimSpace(parts[0])); err == nil && lvl >= 0 && lvl <= 100 {
					dev.BatteryLevel = &lvl
				}
			}
			if len(parts) >= 3 {
				dev.BatteryCharging = strings.EqualFold(parts[1], "true") || strings.EqualFold(parts[2], "true")
			}
		case "ARTEX_WAKE":
			if v != "" {
				awake := strings.Contains(strings.ToLower(v), "awake")
				dev.ScreenAwake = &awake
			}
		case "ARTEX_TOP":
			if v != "" {
				for _, tok := range strings.Fields(v) {
					if strings.Contains(tok, "/") && !strings.Contains(tok, "=") {
						dev.TopActivity = strings.TrimSuffix(tok, "}")
						break
					}
				}
			}
		}
	}
}

// AndroidDeviceActionSpec describes a pushable operational action exposed in Settings.
type AndroidDeviceActionSpec struct {
	ID               string `json:"id"`
	Label            string `json:"label"`
	Description      string `json:"description"`
	Category         string `json:"category"` // frida | network | app | forensics | device
	RequiresRoot     bool   `json:"requires_root"`
	AvdOnly          bool   `json:"avd_only,omitempty"`
	NeedsParam       bool   `json:"needs_param,omitempty"`
	ParamKey         string `json:"param_key,omitempty"`
	ParamLabel       string `json:"param_label,omitempty"`
	ParamPlaceholder string `json:"param_placeholder,omitempty"`
}

// AndroidDeviceActionResult holds the execution result of one pushed device action.
type AndroidDeviceActionResult struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	OK         bool   `json:"ok"`
	Command    string `json:"command,omitempty"`
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

func androidDeviceActionCatalog() []AndroidDeviceActionSpec {
	return []AndroidDeviceActionSpec{
		{
			ID:           "start_frida",
			Label:        "启动 frida-server 并转发端口",
			Description:  "安全重启 Root 设备上的 frida-server 守护进程，建立 adb forward 并通过 frida-ps 验证连通性。",
			Category:     "frida",
			RequiresRoot: true,
		},
		{
			ID:           "stop_frida",
			Label:        "停止 frida-server",
			Description:  "停止手机上正在运行的 frida-server 进程。",
			Category:     "frida",
			RequiresRoot: true,
		},
		{
			ID:          "apply_proxy",
			Label:       "下发并启用 MITM 代理",
			Description: "建立 adb reverse 反向隧道并将设备全局 HTTP 代理切换至 ARTEX / Burp / 自定义代理。",
			Category:    "network",
		},
		{
			ID:          "clear_proxy",
			Label:       "清除设备全局 HTTP 代理",
			Description: "将 Android global http_proxy 重置为直连 (:0)。",
			Category:    "network",
		},
		{
			ID:          "push_ca_cert",
			Label:       "推送 ARTEX MITM 根证书到手机",
			Description: "将 mitmproxy-ca-cert.pem 推送到 /sdcard/Download/artex-ca.crt，并在已 Root 设备同步 <hash>.0 信任证书。",
			Category:    "network",
		},
		{
			ID:          "keep_awake",
			Label:       "USB 调试常亮防休眠",
			Description: "执行 svc power stayon usb，防止测试期间手机锁屏导致 USB / ADB 断连。",
			Category:    "device",
		},
		{
			ID:               "launch_app",
			Label:            "启动目标应用",
			Description:      "通过 monkey Launcher Intent 在手机前台拉起指定包名应用。",
			Category:         "app",
			NeedsParam:       true,
			ParamKey:         "package",
			ParamLabel:       "应用包名 (Package)",
			ParamPlaceholder: "com.example.app",
		},
		{
			ID:               "force_stop_app",
			Label:            "强行停止目标应用",
			Description:      "执行 am force-stop，在 Frida spawn 或洁净会话前清理应用进程。",
			Category:         "app",
			NeedsParam:       true,
			ParamKey:         "package",
			ParamLabel:       "应用包名 (Package)",
			ParamPlaceholder: "com.example.app",
		},
		{
			ID:               "pull_apk",
			Label:            "提取目标应用 Base + Split APK",
			Description:      "通过 pm path 查找真机安装路径并将全部 APK 分片拉取到 ARTEX 服务端工作区。",
			Category:         "app",
			NeedsParam:       true,
			ParamKey:         "package",
			ParamLabel:       "应用包名 (Package)",
			ParamPlaceholder: "com.example.app",
		},
		{
			ID:               "install_apk",
			Label:            "向手机推送并安装 APK",
			Description:      "将 ARTEX 工作区内的 APK 文件推送安装到设备并授予全部运行时权限 (-r -d -g)。",
			Category:         "app",
			NeedsParam:       true,
			ParamKey:         "apk_path",
			ParamLabel:       "服务端 APK 路径",
			ParamPlaceholder: "uploads/target.apk 或 /app/data/android_pulled/.../base.apk",
		},
		{
			ID:               "inspect_storage",
			Label:            "检查应用私有存储目录",
			Description:      "以 Root 权限列出 /data/data/<pkg>/shared_prefs、databases 与 files。",
			Category:         "forensics",
			RequiresRoot:     true,
			NeedsParam:       true,
			ParamKey:         "package",
			ParamLabel:       "应用包名 (Package)",
			ParamPlaceholder: "com.example.app",
		},
		{
			ID:               "fire_deeplink",
			Label:            "向手机推送 Deep Link Intent",
			Description:      "触发 android.intent.action.VIEW，验证自定义 Scheme 或 App Link 路由。",
			Category:         "app",
			NeedsParam:       true,
			ParamKey:         "uri",
			ParamLabel:       "Deep Link URI",
			ParamPlaceholder: "myapp://auth/callback?token=test",
		},
		{
			ID:          "logcat_tail",
			Label:       "抓取最新 Logcat 快照",
			Description: "提取设备最近 80 行系统与应用日志用于快速排障。",
			Category:    "forensics",
		},
		{
			ID:          "load_avd_snapshot",
			Label:       "恢复 AVD 基线快照",
			Description: "仅适用于 AOSP AVD 模拟器，一键回滚到已配置的干净基线快照。",
			Category:    "device",
			AvdOnly:     true,
		},
	}
}

func (s *Server) getAndroidLabDeviceActions(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{
		"ok":      true,
		"actions": androidDeviceActionCatalog(),
	})
}

func (s *Server) resolveARTEXDataDir() string {
	if s != nil {
		if strings.TrimSpace(s.dataDir) != "" {
			return strings.TrimSpace(s.dataDir)
		}
		if s.m != nil && strings.TrimSpace(s.m.dir) != "" {
			return strings.TrimSpace(s.m.dir)
		}
	}
	return os.TempDir()
}

func (s *Server) resolveARTEXMitmCAPath() string {
	baseDir := s.resolveARTEXDataDir()
	candidates := []string{
		strings.TrimSpace(os.Getenv("ARTEX_MITM_CA_PATH")),
		filepath.Join(baseDir, "traffic", "_ca", "mitmproxy-ca-cert.pem"),
		filepath.Join(baseDir, "traffic", "_ca", "mitmproxy-ca-cert.cer"),
		filepath.Join(baseDir, "_ca", "mitmproxy-ca-cert.pem"),
		"/app/data/traffic/_ca/mitmproxy-ca-cert.pem",
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Size() > 0 {
			return p
		}
	}
	return ""
}

func androidCASubjectHashFilename(pemData []byte) (string, error) {
	for len(pemData) > 0 {
		var blk *pem.Block
		blk, pemData = pem.Decode(pemData)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return "", err
		}
		sum := md5.Sum(cert.RawSubject)
		h := binary.LittleEndian.Uint32(sum[:4])
		return fmt.Sprintf("%08x.0", h), nil
	}
	return "", fmt.Errorf("no X509 certificate block found in PEM")
}

func resolveSafeARTEXAPKPath(rawPath, baseDir string) (string, error) {
	p := strings.TrimSpace(rawPath)
	if p == "" || strings.ContainsAny(p, ";|&`$()<>\"\n\r\x00") {
		return "", fmt.Errorf("invalid apk_path")
	}
	if !strings.HasSuffix(strings.ToLower(p), ".apk") {
		return "", fmt.Errorf("apk_path must end with .apk")
	}
	cleanBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	candidate := p
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(cleanBase, p)
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return "", err
	}
	realCand, err := filepath.EvalSymlinks(absCand)
	if err != nil {
		return "", fmt.Errorf("APK file not accessible: %w", err)
	}
	st, err := os.Stat(realCand)
	if err != nil || st.IsDir() {
		return "", fmt.Errorf("APK path must reference an existing file")
	}
	allowedRoots := []string{cleanBase, os.TempDir()}
	if realBase, bErr := filepath.EvalSymlinks(cleanBase); bErr == nil {
		allowedRoots = append(allowedRoots, realBase)
	}
	if realTmp, tErr := filepath.EvalSymlinks(os.TempDir()); tErr == nil {
		allowedRoots = append(allowedRoots, realTmp)
	}
	inside := false
	for _, root := range allowedRoots {
		rel, rErr := filepath.Rel(root, realCand)
		if rErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			inside = true
			break
		}
	}
	if !inside {
		return "", fmt.Errorf("apk_path must reside inside ARTEX data directory (%s)", cleanBase)
	}
	return realCand, nil
}

func (s *Server) pushAndroidLabDeviceActions(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Serial     string            `json:"serial"`
		ADBSocket  string            `json:"adb_socket"`
		DeviceMode string            `json:"device_mode"`
		FridaPort  int               `json:"frida_port"`
		ProxyMode  string            `json:"proxy_mode"`
		ProxyURL   string            `json:"proxy_url"`
		Actions    []string          `json:"actions"`
		Params     map[string]string `json:"params"`
		TaskID     int64             `json:"task_id"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(req.Actions) == 0 {
		writeErr(w, 400, "select at least one action to push")
		return
	}
	if !isValidADBToken(req.Serial) || !isValidADBToken(req.ADBSocket) {
		writeErr(w, 400, "invalid serial or adb_socket")
		return
	}

	cfg := agent.CurrentAndroidLabConfig()
	if strings.TrimSpace(req.Serial) != "" {
		cfg.Serial = strings.TrimSpace(req.Serial)
	}
	if req.ADBSocket != "" {
		cfg.ADBSocket = strings.TrimSpace(req.ADBSocket)
	}
	if strings.TrimSpace(req.DeviceMode) != "" {
		cfg.DeviceMode = strings.ToLower(strings.TrimSpace(req.DeviceMode))
	}
	if req.FridaPort > 0 && req.FridaPort <= 65535 {
		cfg.FridaPort = req.FridaPort
	}
	if strings.TrimSpace(req.ProxyMode) != "" {
		cfg.ProxyMode = strings.ToLower(strings.TrimSpace(req.ProxyMode))
	}
	if strings.TrimSpace(req.ProxyURL) != "" {
		cfg.ProxyURL = strings.TrimSpace(req.ProxyURL)
	}
	cfg = agent.NormalizeAndroidLabConfig(cfg)
	if cfg.Serial == "" {
		writeErr(w, 400, "no target Android device serial configured; scan and select a device first")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	// Verify device state and type up-front
	stOut, stErr := s.runAndroidLabADB(ctx, cfg, 5*time.Second, "get-state")
	if stErr != nil || strings.TrimSpace(string(stOut)) != "device" {
		writeErr(w, 502, fmt.Sprintf("target device %s not ready (%s %v)", cfg.Serial, strings.TrimSpace(string(stOut)), stErr))
		return
	}
	isEmu := strings.HasPrefix(strings.ToLower(cfg.Serial), "emulator-") || cfg.DeviceMode == "avd"
	if qOut, qErr := s.runAndroidLabADB(ctx, cfg, 3*time.Second, "shell", "getprop", "ro.kernel.qemu"); qErr == nil {
		if strings.TrimSpace(string(qOut)) == "1" {
			isEmu = true
		} else if !strings.HasPrefix(strings.ToLower(cfg.Serial), "emulator-") {
			isEmu = false
		}
	}

	catalog := androidDeviceActionCatalog()
	specMap := make(map[string]AndroidDeviceActionSpec, len(catalog))
	for _, spec := range catalog {
		specMap[spec.ID] = spec
	}
	noShellMeta := func(val string) bool {
		return !strings.ContainsAny(val, ";|&`$()<>\"' \t\v\f\n\r\x00")
	}

	seen := map[string]bool{}
	var ordered []string
	for _, rawID := range req.Actions {
		id := strings.ToLower(strings.TrimSpace(rawID))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ordered = append(ordered, id)
	}

	results := make([]AndroidDeviceActionResult, 0, len(ordered))
	allOK := true
	baseDir := s.resolveARTEXDataDir()

	for _, id := range ordered {
		spec, known := specMap[id]
		if !known {
			results = append(results, AndroidDeviceActionResult{
				ID:    id,
				Label: id,
				OK:    false,
				Error: "unknown action id",
			})
			allOK = false
			continue
		}
		startedAt := time.Now()
		res := AndroidDeviceActionResult{
			ID:    spec.ID,
			Label: spec.Label,
		}

		switch spec.ID {
		case "start_frida":
			fridaTarget, useForward := resolveFridaTargetForConfig(cfg, isEmu)
			started, note := s.bootstrapRootedFridaServer(ctx, cfg, isEmu)
			if useForward {
				_, _ = s.runAndroidLabADB(ctx, cfg, 4*time.Second, "forward", fmt.Sprintf("tcp:%d", cfg.FridaPort), fmt.Sprintf("tcp:%d", cfg.FridaPort))
			}
			fOut, fErr := sandbox.RunToolExec(ctx, sandbox.ExecRequest{
				Program: "frida-ps",
				Args:    []string{"-H", fridaTarget},
				Env:     agent.AndroidLabExecEnv(cfg),
				Timeout: 6 * time.Second,
			})
			res.Command = fmt.Sprintf("adb forward tcp:%d tcp:%d && frida-ps -H %s", cfg.FridaPort, cfg.FridaPort, fridaTarget)
			if started && fErr == nil && strings.Contains(string(fOut), "PID") {
				cnt := max(0, len(strings.Split(strings.TrimSpace(string(fOut)), "\n"))-2)
				res.OK = true
				res.Output = fmt.Sprintf("%s; frida-ps verified %d running processes on %s", note, cnt, fridaTarget)
			} else {
				res.OK = false
				errText := strings.TrimSpace(string(fOut))
				if errText == "" && fErr != nil {
					errText = fErr.Error()
				}
				res.Error = fmt.Sprintf("%s (%s)", note, errText)
			}

		case "stop_frida":
			res.Command = `adb shell "su -c 'pkill -f \"[f]rida-server\" 2>/dev/null || true'"`
			out, err := s.runAndroidLabADB(ctx, cfg, 6*time.Second, "shell", `su -c 'pkill -f "[f]rida-server" 2>/dev/null || true'`)
			if err != nil {
				res.Error = fmt.Sprintf("%s (%v)", strings.TrimSpace(string(out)), err)
			} else {
				res.OK = true
				res.Output = "stopped frida-server on device"
			}

		case "apply_proxy":
			proxyAddr, proxyPort := agent.ResolveAndroidProxyTarget(cfg)
			if proxyAddr == "" || proxyPort <= 0 {
				res.Error = "proxy_mode is off or proxy_url is empty"
			} else {
				_, _ = s.runAndroidLabADB(ctx, cfg, 5*time.Second, "reverse", fmt.Sprintf("tcp:%d", proxyPort), fmt.Sprintf("tcp:%d", proxyPort))
				out, err := s.putAndroidGlobalSetting(ctx, cfg, "http_proxy", proxyAddr)
				res.Command = fmt.Sprintf("adb reverse tcp:%d tcp:%d && adb shell settings put global http_proxy %s", proxyPort, proxyPort, proxyAddr)
				if err != nil {
					res.Error = fmt.Sprintf("%s (%v)", strings.TrimSpace(string(out)), err)
				} else {
					res.OK = true
					res.Output = fmt.Sprintf("global http_proxy wired -> %s", proxyAddr)
				}
			}

		case "clear_proxy":
			res.Command = "adb shell settings put global http_proxy :0"
			out, err := s.putAndroidGlobalSetting(ctx, cfg, "http_proxy", ":0")
			if err != nil {
				res.Error = fmt.Sprintf("%s (%v)", strings.TrimSpace(string(out)), err)
			} else {
				res.OK = true
				res.Output = "reset device global http_proxy to :0"
			}

		case "push_ca_cert":
			caPath := s.resolveARTEXMitmCAPath()
			if caPath == "" {
				res.Error = "ARTEX MITM CA file not found (mitmproxy-ca-cert.pem); start Traffic Agent first"
			} else {
				res.Command = fmt.Sprintf("adb push %s /sdcard/Download/artex-ca.crt", caPath)
				out, err := s.runAndroidLabADB(ctx, cfg, 10*time.Second, "push", caPath, "/sdcard/Download/artex-ca.crt")
				if err != nil {
					res.Error = fmt.Sprintf("%s (%v)", strings.TrimSpace(string(out)), err)
				} else {
					notes := []string{"pushed /sdcard/Download/artex-ca.crt"}
					if rawPEM, rErr := os.ReadFile(caPath); rErr == nil {
						if hashName, hErr := androidCASubjectHashFilename(rawPEM); hErr == nil {
							tmpDev := "/data/local/tmp/" + hashName
							if _, tpErr := s.runAndroidLabADB(ctx, cfg, 8*time.Second, "push", caPath, tmpDev); tpErr == nil {
								syncCmd := fmt.Sprintf(
									`su -c 'mkdir -p /data/misc/user/0/cacerts-added && cp %s /data/misc/user/0/cacerts-added/%s && chmod 644 /data/misc/user/0/cacerts-added/%s && chown system:system /data/misc/user/0/cacerts-added/%s 2>/dev/null; for d in /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts; do if [ -w "$d" ] && cp %s "$d/%s" 2>/dev/null; then chmod 644 "$d/%s"; echo "SYNCED:$d/%s"; fi; done'`,
									tmpDev, hashName, hashName, hashName, tmpDev, hashName, hashName, hashName,
								)
								if sOut, sErr := s.runAndroidLabADB(ctx, cfg, 8*time.Second, "shell", syncCmd); sErr == nil {
									notes = append(notes, fmt.Sprintf("synced %s (%s)", hashName, strings.TrimSpace(string(sOut))))
								} else {
									notes = append(notes, fmt.Sprintf("user store staged %s (install via Settings or AlwaysTrustUserCerts reboot if system store read-only)", hashName))
								}
							}
						}
					}
					res.OK = true
					res.Output = strings.Join(notes, "; ")
				}
			}

		case "keep_awake":
			res.Command = "adb shell svc power stayon usb"
			out, err := s.runAndroidLabADB(ctx, cfg, 5*time.Second, "shell", "svc", "power", "stayon", "usb")
			if err != nil {
				out, err = s.runAndroidLabADB(ctx, cfg, 5*time.Second, "shell", "su -c 'svc power stayon usb'")
				if err == nil {
					res.Command = `adb shell "su -c 'svc power stayon usb'"`
				} else {
					out, err = s.putAndroidGlobalSetting(ctx, cfg, "stay_on_while_plugged_in", "2")
					if err == nil {
						res.Command = `adb shell "su -c 'settings put global stay_on_while_plugged_in 2'"`
					}
				}
			}
			if err != nil {
				res.Error = fmt.Sprintf("%s (%v)", strings.TrimSpace(string(out)), err)
			} else {
				res.OK = true
				res.Output = "enabled USB stay-awake mode (stay_on_while_plugged_in / svc power stayon usb)"
			}

		case "launch_app":
			pkg := strings.TrimSpace(req.Params["package"])
			if !agent.IsValidAndroidPackageName(pkg) {
				res.Error = "valid package parameter is required (e.g. com.example.app)"
			} else {
				res.Command = fmt.Sprintf("adb shell monkey -p %s -c android.intent.category.LAUNCHER 1", pkg)
				out, err := s.runAndroidLabADB(ctx, cfg, 10*time.Second, "shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1")
				if err != nil {
					res.Error = fmt.Sprintf("%s (%v)", strings.TrimSpace(string(out)), err)
				} else {
					res.OK = true
					res.Output = strings.TrimSpace(string(out))
				}
			}

		case "force_stop_app":
			pkg := strings.TrimSpace(req.Params["package"])
			if !agent.IsValidAndroidPackageName(pkg) {
				res.Error = "valid package parameter is required"
			} else {
				res.Command = fmt.Sprintf("adb shell am force-stop %s", pkg)
				out, err := s.runAndroidLabADB(ctx, cfg, 8*time.Second, "shell", "am", "force-stop", pkg)
				if err != nil {
					res.Error = fmt.Sprintf("%s (%v)", strings.TrimSpace(string(out)), err)
				} else {
					res.OK = true
					res.Output = "force-stopped " + pkg
				}
			}

		case "pull_apk":
			pkg := strings.TrimSpace(req.Params["package"])
			if !agent.IsValidAndroidPackageName(pkg) {
				res.Error = "valid package parameter is required"
			} else {
				pmOut, pmErr := s.runAndroidLabADB(ctx, cfg, 10*time.Second, "shell", "pm", "path", pkg)
				if pmErr != nil || !strings.Contains(string(pmOut), "package:") {
					res.Error = fmt.Sprintf("package %s not installed (%s)", pkg, strings.TrimSpace(string(pmOut)))
				} else {
					destDir := filepath.Join(baseDir, "android_pulled", pkg)
					if req.TaskID > 0 {
						destDir = filepath.Join(baseDir, "tasks", strconv.FormatInt(req.TaskID, 10), "uploads", "apk_pulled_"+pkg)
					}
					if mkErr := os.MkdirAll(destDir, 0o750); mkErr != nil {
						res.Error = mkErr.Error()
					} else {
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
						res.Command = fmt.Sprintf("adb shell pm path %s && adb pull <splits> %s", pkg, destDir)
						if len(pulled) == 0 {
							res.Error = "failed to pull any APK splits"
						} else {
							res.OK = true
							res.Output = fmt.Sprintf("pulled %d APK file(s) to %s", len(pulled), destDir)
						}
					}
				}
			}

		case "install_apk":
			apkResolved, pErr := resolveSafeARTEXAPKPath(req.Params["apk_path"], baseDir)
			if pErr != nil {
				res.Error = pErr.Error()
			} else {
				res.Command = fmt.Sprintf("adb install -r -d -g %s", apkResolved)
				out, err := s.runAndroidLabADB(ctx, cfg, 40*time.Second, "install", "-r", "-d", "-g", apkResolved)
				if err != nil {
					res.Error = fmt.Sprintf("%s (%v)", strings.TrimSpace(string(out)), err)
				} else {
					res.OK = true
					res.Output = strings.TrimSpace(string(out))
				}
			}

		case "inspect_storage":
			pkg := strings.TrimSpace(req.Params["package"])
			if !agent.IsValidAndroidPackageName(pkg) {
				res.Error = "valid package parameter is required"
			} else {
				res.Command = fmt.Sprintf("adb shell \"su -c 'ls -la /data/data/%s/shared_prefs /data/data/%s/databases /data/data/%s/files 2>/dev/null'\"", pkg, pkg, pkg)
				out, err := s.runAndroidLabADB(ctx, cfg, 10*time.Second, "shell", fmt.Sprintf("su -c 'ls -la /data/data/%s/shared_prefs /data/data/%s/databases /data/data/%s/files 2>/dev/null'", pkg, pkg, pkg))
				if err != nil && len(out) == 0 {
					res.Error = err.Error()
				} else {
					res.OK = true
					res.Output = strings.TrimSpace(string(out))
					if res.Output == "" {
						res.Output = "(empty or inaccessible private data dirs)"
					}
				}
			}

		case "fire_deeplink":
			uri := strings.TrimSpace(req.Params["uri"])
			if !isSafeAndroidDeepLinkURI(uri) {
				res.Error = "valid Deep Link uri parameter is required"
			} else {
				quotedURI := quotePOSIXSingleArg(uri)
				res.Command = fmt.Sprintf("adb shell am start -W -a android.intent.action.VIEW -d %s", quotedURI)
				out, err := s.runAndroidLabADB(ctx, cfg, 10*time.Second, "shell", "am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", quotedURI)
				if err != nil {
					res.Error = fmt.Sprintf("%s (%v)", strings.TrimSpace(string(out)), err)
				} else {
					res.OK = true
					res.Output = strings.TrimSpace(string(out))
				}
			}

		case "logcat_tail":
			res.Command = "adb logcat -d -t 80"
			out, err := s.runAndroidLabADB(ctx, cfg, 8*time.Second, "logcat", "-d", "-t", "80")
			if err != nil {
				res.Error = fmt.Sprintf("%s (%v)", strings.TrimSpace(string(out)), err)
			} else {
				res.OK = true
				res.Output = strings.TrimSpace(string(out))
			}

		case "load_avd_snapshot":
			if !isEmu {
				res.Error = "target is a physical device; AVD snapshots apply only to emulators"
			} else {
				snapName := cfg.SnapshotName
				if !reSafeSnapshotName.MatchString(snapName) {
					snapName = "clean_rooted_base"
				}
				res.Command = "adb emu avd snapshot load " + snapName
				out, err := s.runAndroidLabADB(ctx, cfg, 25*time.Second, "emu", "avd", "snapshot", "load", snapName)
				if err != nil {
					res.Error = fmt.Sprintf("%s (%v)", strings.TrimSpace(string(out)), err)
				} else {
					res.OK = true
					res.Output = strings.TrimSpace(string(out))
				}
			}
		}

		res.DurationMS = time.Since(startedAt).Milliseconds()
		if !res.OK {
			allOK = false
		}
		results = append(results, res)

		evStatus := "success"
		snippet := res.Output
		if !res.OK {
			evStatus = "blocked"
			snippet = res.Error
		}
		agent.PublishAndroidLiveEvent(agent.AndroidLiveEvent{
			TaskID:        req.TaskID,
			Kind:          "action_event",
			Phase:         "DeviceAction",
			Title:         res.Label,
			What:          fmt.Sprintf("Pushed action %s to %s.", res.ID, cfg.Serial),
			Command:       res.Command,
			Status:        evStatus,
			OutputSnippet: snippet,
			Package:       strings.TrimSpace(req.Params["package"]),
		})
	}

	// Refresh live telemetry and probe state immediately after pushing actions.
	devices, _, _ := s.enumerateAndroidDevices(ctx, cfg.ADBSocket)
	probe := s.runAndroidLabProbe(ctx, cfg)
	writeJSON(w, 200, map[string]any{
		"ok":      allOK,
		"serial":  cfg.Serial,
		"results": results,
		"probe":   probe,
		"devices": devices,
	})
}
