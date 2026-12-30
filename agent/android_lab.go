package agent

import (
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// AndroidLabConfig describes the host/networked Android target — either a local AOSP AVD
// emulator (google_apis_playstore + rootAVD/Magisk + libndk_translation + snapshots)
// or a rooted physical Android device connected via USB ADB bridge or Wi-Fi/TCP ADB.
type AndroidLabConfig struct {
	Enabled            bool   `json:"enabled"`
	DeviceMode         string `json:"device_mode"` // auto | avd | physical_usb | physical_wifi
	DeviceKind         string `json:"device_kind"` // "" | avd | physical
	ADBSocket          string `json:"adb_socket"`
	Serial             string `json:"serial"`
	WifiAddr           string `json:"wifi_addr"`
	FridaAddr          string `json:"frida_addr"`
	FridaPort          int    `json:"frida_port"`
	ProxyMode          string `json:"proxy_mode"` // off | artex | burp | custom
	ProxyURL           string `json:"proxy_url"`
	SnapshotName       string `json:"snapshot_name"`
	AutoResetSnapshot  bool   `json:"auto_reset_snapshot"`
	AllowDeviceInstall bool   `json:"allow_device_install"`
	AutoSetupFrida     bool   `json:"auto_setup_frida"`
}

var (
	androidLabMu       sync.RWMutex
	androidLabResolver func() AndroidLabConfig
)

// SetAndroidLabConfigResolver registers the server-side DB settings resolver for Android Lab.
func SetAndroidLabConfigResolver(fn func() AndroidLabConfig) {
	androidLabMu.Lock()
	androidLabResolver = fn
	androidLabMu.Unlock()
}

// CurrentAndroidLabConfig resolves the active AndroidLabConfig combining DB settings with
// environment defaults (ARTEX_ANDROID_DEVICE_MODE, ARTEX_ANDROID_ADB_SOCKET, ARTEX_ANDROID_SERIAL, ARTEX_ANDROID_FRIDA_ADDR).
func CurrentAndroidLabConfig() AndroidLabConfig {
	androidLabMu.RLock()
	fn := androidLabResolver
	androidLabMu.RUnlock()

	var cfg AndroidLabConfig
	dbEmpty := fn == nil
	if fn != nil {
		cfg = fn()
		dbEmpty = !cfg.Enabled &&
			strings.TrimSpace(cfg.ADBSocket) == "" &&
			strings.TrimSpace(cfg.Serial) == "" &&
			strings.TrimSpace(cfg.WifiAddr) == "" &&
			strings.TrimSpace(cfg.FridaAddr) == ""
	} else {
		cfg.AutoSetupFrida = true
	}
	if strings.TrimSpace(cfg.DeviceMode) == "" {
		if envMode := strings.TrimSpace(os.Getenv("ARTEX_ANDROID_DEVICE_MODE")); envMode != "" {
			cfg.DeviceMode = envMode
		}
	}
	if strings.TrimSpace(cfg.ADBSocket) == "" {
		if envSock := strings.TrimSpace(os.Getenv("ARTEX_ANDROID_ADB_SOCKET")); envSock != "" {
			cfg.ADBSocket = envSock
		} else if envSock := strings.TrimSpace(os.Getenv("ADB_SERVER_SOCKET")); envSock != "" {
			cfg.ADBSocket = envSock
		}
	}
	if strings.TrimSpace(cfg.Serial) == "" {
		if envSer := strings.TrimSpace(os.Getenv("ARTEX_ANDROID_SERIAL")); envSer != "" {
			cfg.Serial = envSer
		} else if envSer := strings.TrimSpace(os.Getenv("ANDROID_SERIAL")); envSer != "" {
			cfg.Serial = envSer
		}
	}
	if strings.TrimSpace(cfg.WifiAddr) == "" {
		if envWifi := strings.TrimSpace(os.Getenv("ARTEX_ANDROID_WIFI_ADDR")); envWifi != "" {
			cfg.WifiAddr = envWifi
		}
	}
	if strings.TrimSpace(cfg.FridaAddr) == "" {
		if envFr := strings.TrimSpace(os.Getenv("ARTEX_ANDROID_FRIDA_ADDR")); envFr != "" {
			cfg.FridaAddr = envFr
		}
	}
	if !cfg.Enabled && (cfg.ADBSocket != "" || cfg.Serial != "" || cfg.WifiAddr != "" || cfg.FridaAddr != "") && dbEmpty {
		cfg.Enabled = true
	}
	return NormalizeAndroidLabConfig(cfg)
}

// NormalizeAndroidLabConfig fills safe defaults and strips control characters.
func NormalizeAndroidLabConfig(cfg AndroidLabConfig) AndroidLabConfig {
	clean := func(s string) string {
		s = strings.TrimSpace(s)
		s = strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == '\x00' {
				return -1
			}
			return r
		}, s)
		return s
	}
	cfg.DeviceMode = strings.ToLower(clean(cfg.DeviceMode))
	switch cfg.DeviceMode {
	case "auto", "avd", "physical_usb", "physical_wifi":
	default:
		cfg.DeviceMode = "auto"
	}
	cfg.DeviceKind = strings.ToLower(clean(cfg.DeviceKind))
	switch cfg.DeviceKind {
	case "avd", "physical":
	default:
		cfg.DeviceKind = ""
	}
	cfg.ADBSocket = clean(cfg.ADBSocket)
	cfg.Serial = clean(cfg.Serial)
	cfg.WifiAddr = clean(cfg.WifiAddr)
	cfg.FridaAddr = clean(cfg.FridaAddr)
	cfg.ProxyURL = clean(cfg.ProxyURL)
	cfg.SnapshotName = clean(cfg.SnapshotName)
	if cfg.SnapshotName == "" {
		cfg.SnapshotName = "clean_rooted_base"
	}
	if cfg.DeviceKind == "" {
		switch {
		case strings.HasPrefix(strings.ToLower(cfg.Serial), "emulator-") || cfg.DeviceMode == "avd":
			cfg.DeviceKind = "avd"
		case cfg.DeviceMode == "physical_usb" || cfg.DeviceMode == "physical_wifi":
			cfg.DeviceKind = "physical"
		}
	}
	if cfg.FridaPort <= 0 || cfg.FridaPort > 65535 {
		cfg.FridaPort = 27042
	}
	switch strings.ToLower(clean(cfg.ProxyMode)) {
	case "off", "artex", "burp", "custom":
		cfg.ProxyMode = strings.ToLower(clean(cfg.ProxyMode))
	default:
		cfg.ProxyMode = "artex"
	}
	return cfg
}

// AndroidLabExecEnv returns child-process environment overrides for ADB/Frida tools.
func AndroidLabExecEnv(cfg AndroidLabConfig) []string {
	cfg = NormalizeAndroidLabConfig(cfg)
	if !cfg.Enabled && cfg.ADBSocket == "" && cfg.Serial == "" && cfg.WifiAddr == "" && cfg.FridaAddr == "" {
		return nil
	}
	var env []string
	if cfg.ADBSocket != "" {
		env = append(env, "ADB_SERVER_SOCKET="+cfg.ADBSocket)
	}
	if cfg.Serial != "" {
		env = append(env, "ANDROID_SERIAL="+cfg.Serial)
	}
	if cfg.WifiAddr != "" {
		env = append(env, "ARTEX_ANDROID_WIFI_ADDR="+cfg.WifiAddr)
	}
	if cfg.FridaAddr != "" {
		env = append(env, "ARTEX_ANDROID_FRIDA_ADDR="+cfg.FridaAddr)
	}
	env = append(env,
		"ARTEX_ANDROID_DEVICE_MODE="+cfg.DeviceMode,
		"ARTEX_ANDROID_FRIDA_PORT="+strconv.Itoa(cfg.FridaPort),
		"ARTEX_ANDROID_SNAPSHOT="+cfg.SnapshotName,
		"ARTEX_ANDROID_PROXY_MODE="+cfg.ProxyMode,
	)
	if cfg.DeviceKind != "" {
		env = append(env, "ARTEX_ANDROID_DEVICE_KIND="+cfg.DeviceKind)
	}
	if cfg.ProxyURL != "" {
		env = append(env, "ARTEX_ANDROID_PROXY_URL="+cfg.ProxyURL)
	}
	if cfg.Enabled {
		env = append(env, "ARTEX_ANDROID_LAB_ENABLED=1")
	}
	if cfg.AllowDeviceInstall {
		env = append(env, "ARTEX_ANDROID_ALLOW_INSTALL=1")
	}
	return env
}

func splitEndpointHost(ep string) string {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(ep); err == nil {
		return strings.Trim(strings.ToLower(h), "[]")
	}
	if strings.Count(ep, ":") == 1 {
		h, _, _ := strings.Cut(ep, ":")
		return strings.Trim(strings.ToLower(h), "[]")
	}
	return strings.Trim(strings.ToLower(ep), "[]")
}

// IsConfiguredLabFridaAddr reports whether addr refers to the user's explicitly
// enabled local/host Android AVD or paired physical device Frida endpoint (never an external attack target).
func IsConfiguredLabFridaAddr(addr string) bool {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if addr == "" {
		return false
	}
	cfg := CurrentAndroidLabConfig()
	if !cfg.Enabled {
		return false
	}
	host := splitEndpointHost(addr)
	if host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "host.docker.internal" {
		return true
	}
	matchEndpointHost := func(ep string) bool {
		ep = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ep)), "tcp:")
		if ep == "" {
			return false
		}
		if addr == ep {
			return true
		}
		h := splitEndpointHost(ep)
		return h != "" && host == h
	}
	return matchEndpointHost(cfg.FridaAddr) ||
		matchEndpointHost(cfg.ADBSocket) ||
		matchEndpointHost(cfg.Serial) ||
		matchEndpointHost(cfg.WifiAddr)
}

var reAndroidPkgName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`)

// IsValidAndroidPackageName validates standard Java/Android application IDs.
func IsValidAndroidPackageName(pkg string) bool {
	pkg = strings.TrimSpace(pkg)
	if len(pkg) < 3 || len(pkg) > 180 {
		return false
	}
	return reAndroidPkgName.MatchString(pkg)
}

// ExtractPlayStorePackageID extracts the Android package ID from a Google Play Store URL
// (https://play.google.com/store/apps/details?id=com.example.app) or market:// URI.
func ExtractPlayStorePackageID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if IsValidAndroidPackageName(raw) && !strings.Contains(raw, "/") && !strings.Contains(raw, ":") {
		// Only treat bare strings with at least 2 dots and non-TLD suffix cautiously?
		// Keep explicit URL extraction here; bare package IDs are validated separately.
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if scheme == "market" || (host == "play.google.com" && strings.Contains(strings.ToLower(u.Path), "/store/apps/details")) {
		id := strings.TrimSpace(u.Query().Get("id"))
		if IsValidAndroidPackageName(id) {
			return id
		}
	}
	return ""
}

// ResolveAndroidProxyTarget computes the effective host:port MITM proxy address reachable
// from the host/AVD (via adb reverse) based on AndroidLabConfig.
func ResolveAndroidProxyTarget(cfg AndroidLabConfig) (string, int) {
	cfg = NormalizeAndroidLabConfig(cfg)
	switch cfg.ProxyMode {
	case "off":
		return "", 0
	case "burp":
		pURL := strings.TrimSpace(DefaultBurpProxyURL())
		if pURL == "" {
			pURL = "http://127.0.0.1:8080"
		}
		if u, err := url.Parse(pURL); err == nil && u.Port() != "" {
			if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 && p <= 65535 {
				return net.JoinHostPort("127.0.0.1", strconv.Itoa(p)), p
			}
		}
		return "127.0.0.1:8080", 8080
	case "custom":
		if cfg.ProxyURL != "" {
			raw := cfg.ProxyURL
			if net.ParseIP(raw) != nil && strings.Contains(raw, ":") {
				raw = "[" + raw + "]"
			}
			if !strings.Contains(raw, "://") {
				raw = "http://" + raw
			}
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				port := 8080
				if u.Port() != "" {
					if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 && p <= 65535 {
						port = p
					}
				}
				return net.JoinHostPort(u.Hostname(), strconv.Itoa(port)), port
			}
		}
		return "", 0
	default: // "artex"
		return "127.0.0.1:8788", 8788
	}
}
