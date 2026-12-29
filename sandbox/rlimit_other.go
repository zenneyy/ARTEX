//go:build !windows && !linux

package sandbox

func applyProcessMemoryLimit(_ int, _ uint64, _ bool) {}
