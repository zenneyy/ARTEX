package agent

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// AndroidLabConfig describes the host/networked Android AOSP AVD lab target
// (e.g. Google AOSP x86_64 google_apis_playstore + rootAVD/Magisk + libndk_translation).
type AndroidLabConfig struct {
	Enabled            bool   `json:"enabled"`
	ADBSocket          string `json:"adb_socket"`
	Serial             string `json:"serial"`
	FridaAddr          string `json:"frida_addr"`
	FridaPort          int    `json:"frida_port"`
	ProxyMode          string `json:"proxy_mode"` // off | artex | burp | custom
	ProxyURL           string `json:"proxy_url"`
	SnapshotName       string `json:"snapshot_name"`
	AutoResetSnapshot  bool   `json:"auto_reset_snapshot"`
	AllowDeviceInstall bool   `json:"allow_device_install"`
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
// environment defaults (ARTEX_ANDROID_ADB_SOCKET, ARTEX_ANDROID_SERIAL, ARTEX_ANDROID_FRIDA_ADDR).
func CurrentAndroidLabConfig() AndroidLabConfig {
	androidLabMu.RLock()
	fn := androidLabResolver
	androidLabMu.RUnlock()

	var cfg AndroidLabConfig
	if fn != nil {
		cfg = fn()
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
	if strings.TrimSpace(cfg.FridaAddr) == "" {
		if envFr := strings.TrimSpace(os.Getenv("ARTEX_ANDROID_FRIDA_ADDR")); envFr != "" {
			cfg.FridaAddr = envFr
		}
	}
	if !cfg.Enabled && (cfg.ADBSocket != "" || cfg.Serial != "" || cfg.FridaAddr != "") && fn == nil {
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
	cfg.ADBSocket = clean(cfg.ADBSocket)
	cfg.Serial = clean(cfg.Serial)
	cfg.FridaAddr = clean(cfg.FridaAddr)
	cfg.ProxyURL = clean(cfg.ProxyURL)
	cfg.SnapshotName = clean(cfg.SnapshotName)
	if cfg.SnapshotName == "" {
		cfg.SnapshotName = "clean_rooted_base"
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
	if !cfg.Enabled && cfg.ADBSocket == "" && cfg.Serial == "" && cfg.FridaAddr == "" {
		return nil
	}
	var env []string
	if cfg.ADBSocket != "" {
		env = append(env, "ADB_SERVER_SOCKET="+cfg.ADBSocket)
	}
	if cfg.Serial != "" {
		env = append(env, "ANDROID_SERIAL="+cfg.Serial)
	}
	if cfg.FridaAddr != "" {
		env = append(env, "ARTEX_ANDROID_FRIDA_ADDR="+cfg.FridaAddr)
	}
	env = append(env,
		"ARTEX_ANDROID_FRIDA_PORT="+strconv.Itoa(cfg.FridaPort),
		"ARTEX_ANDROID_SNAPSHOT="+cfg.SnapshotName,
		"ARTEX_ANDROID_PROXY_MODE="+cfg.ProxyMode,
	)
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

// IsConfiguredLabFridaAddr reports whether addr refers to the user's explicitly
// enabled local/host Android AVD lab Frida endpoint (never an external attack target).
func IsConfiguredLabFridaAddr(addr string) bool {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if addr == "" {
		return false
	}
	cfg := CurrentAndroidLabConfig()
	if !cfg.Enabled {
		return false
	}
	host, _, _ := strings.Cut(addr, ":")
	if host == "127.0.0.1" || host == "localhost" || host == "::1" {
		return true
	}
	if cfg.FridaAddr != "" {
		cfgAddr := strings.ToLower(strings.TrimSpace(cfg.FridaAddr))
		if addr == cfgAddr {
			return true
		}
		cfgHost, _, _ := strings.Cut(cfgAddr, ":")
		if cfgHost != "" && host == cfgHost {
			return true
		}
	}
	if cfg.ADBSocket != "" {
		sock := strings.TrimPrefix(strings.ToLower(cfg.ADBSocket), "tcp:")
		sockHost, _, _ := strings.Cut(sock, ":")
		if sockHost != "" && host == sockHost {
			return true
		}
	}
	if cfg.Serial != "" {
		serHost, _, _ := strings.Cut(strings.ToLower(cfg.Serial), ":")
		if serHost != "" && host == serHost {
			return true
		}
	}
	return false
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
			if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 {
				return fmt.Sprintf("127.0.0.1:%d", p), p
			}
		}
		return "127.0.0.1:8080", 8080
	case "custom":
		if cfg.ProxyURL != "" {
			raw := cfg.ProxyURL
			if !strings.Contains(raw, "://") {
				raw = "http://" + raw
			}
			if u, err := url.Parse(raw); err == nil && u.Host != "" {
				port := 8080
				if u.Port() != "" {
					if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 {
						port = p
					}
				}
				return u.Host, port
			}
		}
		return "", 0
	default: // "artex"
		return "127.0.0.1:8788", 8788
	}
}
