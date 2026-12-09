package server

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// defaultHostdSocket matches hostd's -socket path; ARTEX_HOSTD_SOCKET (or legacy POJUN_HOSTD_SOCKET) overrides it.
const defaultHostdSocket = "/run/artex/hostd.sock"

func hostdSocket() string {
	for _, key := range []string{"ARTEX_HOSTD_SOCKET", "POJUN_HOSTD_SOCKET"} {
		if p := strings.TrimSpace(os.Getenv(key)); p != "" {
			return p
		}
	}
	return defaultHostdSocket
}

// hostdClient communicates with the optional host helper strictly over Unix domain sockets.
func hostdClient() *http.Client {
	sock := hostdSocket()
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
}
