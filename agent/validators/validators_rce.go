package validators

import (
	"context"
	"net/http"
	"time"
)

// RunRCE 验证命令注入/ RCE 类：两组探针。
//  1. 回显型——注入 echo <token> 的常见连接符变体，断言响应包含 token；
//  2. 时延型——注入 sleep 7，与基线时延差 ≥5s 判命中（盲注型 RCE 的机械信号）。
//
// verdict：回显命中 → pass；仅时延命中 → pass（带「盲注」note）；全未命中 → fail。
//
// sleep 秒数与时延阈值是包内变量（测试用短值覆盖，生产走默认）。
var (
	rceSleepSeconds    = 7
	rceTimingThreshold = 5 * time.Second
)

func RunRCE(ctx context.Context, client *http.Client, targetURL, param, token string, opts ...TargetSpec) *Result {
	spec := firstSpec(opts)
	defaults := []string{
		";echo " + token,
		"|echo " + token,
		"$(echo " + token + ")",
		"&&echo " + token,
		"||echo " + token,
		"`echo " + token + "`",
		"';echo " + token + ";'",
		"\";echo " + token + ";\"",
		"\necho " + token,
		"&echo " + token,
		";powershell -c Write-Output " + token,
	}
	echoProbes := customPayloadsOf(spec, defaults)
	var probes []ProbeResult
	_, baseBody, _, base, _ := baselineForSpec(ctx, client, targetURL, spec)
	baseHadTok := containsToken(baseBody, token)

	wafBlocked := false
	rateLimited := false
	for _, v := range echoProbes {
		status, body, _, _, err := doSpecProbe(ctx, client, targetURL, param, v, spec)
		name := "echo_token"
		if err != nil {
			probes = append(probes, ProbeResult{Name: name, Injected: v, Detail: "请求失败: " + err.Error()})
			continue
		}
		if status == http.StatusTooManyRequests {
			rateLimited = true
		}
		if isWAFBlockStatus(status) {
			wafBlocked = true
		}
		hit := !baseHadTok && containsToken(body, token)
		probes = append(probes, ProbeResult{
			Name: name, Injected: v, Hit: hit,
			Detail: verdictText(hit, "响应回显了探针 token（命令拼接生效）", "响应未包含探针 token"),
		})
			if hit {
				return finalizeResultFlags(joinProbes("rce", token, probes, ""), wafBlocked, rateLimited)
			}
		}
		if wafBlocked {
			for _, v := range adaptiveWAFPayloads("rce", spec, token, "echo "+token) {
				st, body, _, _, err := doSpecProbe(ctx, client, targetURL, param, v, spec)
				if err != nil {
					continue
				}
				if st == http.StatusTooManyRequests {
					rateLimited = true
				}
				hit := !baseHadTok && containsToken(body, token)
				probes = append(probes, ProbeResult{
					Name: "echo_token_waf_bypass", Injected: v, Hit: hit,
					Detail: verdictText(hit, "WAF 自适应绕过变体回显了探针 token", "WAF 绕过变体未触发回显"),
				})
				if hit {
					return finalizeResultFlags(joinProbes("rce", token, probes, "WAF bypass RCE echo confirmed"), wafBlocked, rateLimited)
				}
			}
		}

	// 时延型：sleep N / Windows ping 盲注，与基线差 >= 阈值 + 统计学复测判命中。
	secStr := itoa(rceSleepSeconds)
	sleepProbes := []string{
		";sleep " + secStr,
		"|sleep " + secStr,
		"$(sleep " + secStr + ")",
		"&&sleep " + secStr,
		"';sleep " + secStr + ";'",
		"&ping -n " + itoa(rceSleepSeconds+1) + " 127.0.0.1",
	}
	for _, v := range sleepProbes {
		st, _, _, el, err := doSpecProbe(ctx, client, targetURL, param, v, spec)
		if err != nil {
			continue
		}
		if st == http.StatusTooManyRequests {
			rateLimited = true
		}
		if isWAFBlockStatus(st) {
			wafBlocked = true
		}
		hit, statDetail := verifyTimingStatistical(ctx, client, targetURL, param, v, base, el, rceTimingThreshold, spec)
		if statDetail == "" {
			statDetail = "时延差异不足（" + (el - base).Truncate(time.Millisecond).String() + "）"
		}
		probes = append(probes, ProbeResult{
			Name: "sleep_timing", Injected: v, Hit: hit,
			Detail: verdictText(hit, statDetail, statDetail),
		})
		if hit {
			return finalizeResultFlags(joinProbes("rce", token, probes, "盲注型命中：无回显，经统计学多轮采样确认；建议再用带外（OOB）探针补强证据。"), wafBlocked, rateLimited)
		}
	}
	return finalizeResultFlags(joinProbes("rce", token, probes, ""), wafBlocked, rateLimited)
}
