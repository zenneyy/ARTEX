//go:build !linux

package sandbox

// ProbeBwrap reports false on non-Linux hosts where Linux bubblewrap namespaces do not exist.
func ProbeBwrap() bool {
	return false
}

// WrapCommandWithBwrap returns prog and args unchanged on non-Linux hosts.
func WrapCommandWithBwrap(_ string, prog string, args []string) (string, []string, bool) {
	return prog, args, false
}
