//go:build !linux

package sandbox

import (
	"fmt"
	"os"
	"strings"
)

// InvalidateBwrapCache is a no-op on non-Linux hosts.
func InvalidateBwrapCache() {}

// ProbeBwrap reports false on non-Linux hosts where Linux bubblewrap namespaces do not exist.
func ProbeBwrap() bool {
	return false
}

// RequireBwrap reports whether fail-closed bubblewrap enforcement is requested via ARTEX_REQUIRE_BWRAP=1.
func RequireBwrap() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_REQUIRE_BWRAP"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// ProbeUnshareNet reports false on non-Linux hosts.
func ProbeUnshareNet() bool {
	return false
}

// WrapCommandWithUnshareNet returns prog and args unchanged on non-Linux hosts.
func WrapCommandWithUnshareNet(prog string, args []string) (string, []string, bool) {
	return prog, args, false
}

// WrapCommandWithBwrap returns prog and args unchanged on non-Linux hosts.
func WrapCommandWithBwrap(_ string, prog string, args []string) (string, []string, bool) {
	return prog, args, false
}

// WrapCommandWithBwrapWithNet returns prog and args unchanged on non-Linux hosts,
// failing closed if ARTEX_REQUIRE_BWRAP=1 is explicitly requested.
func WrapCommandWithBwrapWithNet(_ string, prog string, args []string, _ bool) (string, []string, bool, error) {
	if RequireBwrap() {
		return prog, args, false, fmt.Errorf("ARTEX_REQUIRE_BWRAP=1 requires Linux bubblewrap")
	}
	return prog, args, false, nil
}
