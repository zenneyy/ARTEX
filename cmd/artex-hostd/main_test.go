package main

import "testing"

func TestDirOfHandlesWindowsAndPosixPaths(t *testing.T) {
	if got := dirOf("/run/artex/hostd.sock"); got != "/run/artex" {
		t.Fatalf("posix dirOf = %q", got)
	}
	if got := dirOf(`C:\run\artex\hostd.sock`); got != `C:\run\artex` {
		t.Fatalf("windows dirOf = %q", got)
	}
	if got := dirOf(`C:\hostd.sock`); got != `C:\` {
		t.Fatalf("windows root dirOf = %q", got)
	}
	if got := dirOf("/hostd.sock"); got != "/" {
		t.Fatalf("posix root dirOf = %q", got)
	}
	if got := dirOf("hostd.sock"); got != "" {
		t.Fatalf("bare filename dirOf = %q, want empty", got)
	}
}
