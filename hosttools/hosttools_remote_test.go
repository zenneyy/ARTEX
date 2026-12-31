package hosttools

import "testing"

func TestN10_RemoteWhichAndDetectHooks(t *testing.T) {
	t.Cleanup(func() {
		SetRemoteWhichFunc(nil)
		SetRemoteDetectFunc(nil)
	})

	whichCalls := 0
	SetRemoteWhichFunc(func(bin string) bool {
		whichCalls++
		return bin == "remote-nuclei-bin"
	})
	SetRemoteDetectFunc(func(detect string) bool {
		return detect == "python:remote_only_mod"
	})

	if !(Tool{Name: "remote-nuclei-bin", Bin: "remote-nuclei-bin"}).AvailableInPath() {
		t.Fatal("expected AvailableInPath to consult remote which hook")
	}
	if (Tool{Name: "missing-bin", Bin: "missing-bin"}).AvailableInPath() {
		t.Fatal("expected missing remote binary to return false even if present locally")
	}
	if whichCalls < 2 {
		t.Fatalf("expected remote which hook to be invoked for both checks, got %d", whichCalls)
	}
	if !(Tool{Name: "zeep", Detect: "python:remote_only_mod"}).AvailableInPath() {
		t.Fatal("expected remote detect hook to resolve python module")
	}

	SetRemoteWhichFunc(func(bin string) bool {
		return bin == "ld.lld" || bin == "mitmdump"
	})
	lldTool, ok := Lookup("lld")
	if !ok || !lldTool.AvailableInPath() {
		t.Fatal("expected lld Detect bin:ld.lld to use remote which hook")
	}
	mitmTool, ok := Lookup("mitmproxy")
	if !ok || !mitmTool.AvailableInPath() {
		t.Fatal("expected mitmproxy Detect bin:mitmdump to use remote which hook")
	}
}
