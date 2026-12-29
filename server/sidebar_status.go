package server

import "net/http"

// 侧栏实时态势（S2 下放自内部版 908b1eee/d474c53d）：任务运行数 / C2 在线会话 /
// 可用出口数。页面轮询低频（15s），因此这里只做廉价 COUNT，不触目标、不读大表。
func (s *Server) sidebarStatus(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"tasks_running": 0, "c2_online": 0, "proxy_usable": 0}
	if s != nil && s.m != nil && s.m.pg != nil {
		ctx := r.Context()
		var n int
		if err := s.m.pg.QueryRowContext(ctx, `SELECT count(*) FROM tasks
WHERE deleted_at IS NULL AND completed_at IS NULL AND paused=false AND COALESCE(queued,false)=false AND COALESCE(peak_hold,false)=false`).Scan(&n); err == nil {
			out["tasks_running"] = n
		}
		// S3 下放的原生 C2：在线 = status=online 且心跳新鲜（2 分钟）。
		if err := s.m.pg.QueryRowContext(ctx, `SELECT count(*) FROM c2_sessions
WHERE status='online' AND last_seen > now() - interval '2 minutes'`).Scan(&n); err == nil {
			out["c2_online"] = n
		}
	}
	if s != nil && s.m != nil && s.m.traffic != nil {
		out["proxy_usable"] = s.usableProxyCount(s.m.traffic.ProxyPoolStatus())
	}
	writeJSON(w, http.StatusOK, out)
}
