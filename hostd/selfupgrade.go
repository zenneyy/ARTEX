package hostd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/selfupdate"
)

// ValidVersionTag 报告 tag 是否是允许的版本号形态。校验实现放在 selfupdate，
// 与「按版本号取 Release」的逻辑待在一起，避免两处规则漂移。
func ValidVersionTag(tag string) bool { return selfupdate.ValidVersionTag(tag) }

// sanitizeMirrors 收口主程序递来的镜像前缀清单：仅 https 前缀、去空白、去重、
// 上限 5 个。镜像只影响下载路径（内容仍由官方 SHA256SUMS 兜底），这里防的是
// 形态滥用而不是内容篡改。
func sanitizeMirrors(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, m := range in {
		m = strings.TrimRight(strings.TrimSpace(m), "/")
		if m == "" || !strings.HasPrefix(m, "https://") || seen[m] {
			continue
		}
		if len(m) > 128 {
			continue
		}
		seen[m] = true
		out = append(out, m)
		if len(out) >= 5 {
			break
		}
	}
	return out
}

// UpgradeSelf 把助手自己换装到指定 Release 版本。
func (s *Server) UpgradeSelf(ctx context.Context, tag, proxy string, mirrors []string) error {
	tag = strings.TrimSpace(tag)
	if !ValidVersionTag(tag) {
		return fmt.Errorf("版本号格式非法: %q", tag)
	}
	if s.SelfPath == "" {
		return fmt.Errorf("未知自身路径，无法换装")
	}
	dir := filepath.Dir(s.SelfPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("准备目标目录 %s: %w", dir, err)
	}

	c := selfupdate.NewClient(proxy)
	rel, err := selfupdate.FetchByTag(ctx, c, tag)
	if err != nil {
		return err
	}
	zipPath, err := selfupdate.FetchVerifiedZip(ctx, c, rel, mirrors, dir, nil)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(zipPath) }()

	tmp := filepath.Join(dir, ".artex-hostd.new")
	defer func() { _ = os.Remove(tmp) }()
	if err := selfupdate.ExtractMember(zipPath, "artex-hostd", tmp); err != nil {
		if legErr := selfupdate.ExtractMember(zipPath, "pojun-hostd", tmp); legErr != nil {
			return fmt.Errorf("发布包里没有 artex-hostd（或 pojun-hostd）：%w", err)
		}
	}
	if err := selfupdate.SmokeTestBinary(tmp, "-version"); err != nil {
		return fmt.Errorf("新版本无法在当前系统运行：%w", err)
	}
	if err := selfupdate.ReplaceBinary(tmp, s.SelfPath); err != nil {
		return err
	}
	return nil
}
