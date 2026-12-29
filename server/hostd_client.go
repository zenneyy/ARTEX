package server

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// defaultHostdSocket matches hostd's -socket path; ARTEX_HOSTD_SOCKET (or legacy POJUN_HOSTD_SOCKET) overrides it.
const defaultHostdSocket = "/run/artex/hostd.sock"

var (
	hostdClientMu    sync.Mutex
	hostdClientCache = map[string]*http.Client{}
)

func hostdSocket() string {
	for _, key := range []string{"ARTEX_HOSTD_SOCKET", "POJUN_HOSTD_SOCKET"} {
		if p := strings.TrimSpace(os.Getenv(key)); p != "" {
			return p
		}
	}
	return defaultHostdSocket
}

// hostdClient communicates with the optional host helper strictly over Unix domain sockets.
// Reuses a pooled Transport/Client per socket path to avoid per-call Transport leaks.
func hostdClient() *http.Client {
	sock := hostdSocket()
	hostdClientMu.Lock()
	defer hostdClientMu.Unlock()
	if cl, ok := hostdClientCache[sock]; ok {
		return cl
	}
	cl := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
			MaxIdleConns:    16,
			IdleConnTimeout: 60 * time.Second,
		},
	}
	hostdClientCache[sock] = cl
	return cl
}
