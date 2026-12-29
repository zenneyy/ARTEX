package agent

import (
	"fmt"
	"math"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/resource"
)

// ResourceCapabilityNote 把当前生效的资源计划翻译成给模型看的命令参数建议，
// 追加到 Bash 工具描述。与 EnvCapabilityNote 不同，它每次调用都重新读取计划
// （设置页改完/每小时重算后无需重启），且计划未启用时返回空串——默认部署的
// Bash 描述与升级前逐字一致。
func ResourceCapabilityNote() string {
	p := resource.PlanNow()
	if !p.Enabled {
		return ""
	}
	capProf := EffectiveCapabilityProfile(0)
	var lines []string
	if p.MaxJobs > 0 {
		lines = append(lines, fmt.Sprintf(
			"后台作业上限：全局 %d 个、单任务 %d 个；超过时 job_start 会排队，不要把长任务拆成一堆并行 job。",
			p.MaxJobs, p.JobMaxPerTask))
	}
	if p.JobRuntimeS > 0 {
		lines = append(lines, fmt.Sprintf("单个后台作业墙钟上限约 %d 分钟，超时会被终止并写回退出码。", p.JobRuntimeS/60))
	}
	if scale := resource.ScannerScaleNow(); scale < 0.999 {
		baseNucleiRPS := 150
		if capProf.StealthMode != db.StealthOff && capProf.StealthMaxRPS > 0 {
			if s := int(math.Ceil(capProf.StealthMaxRPS)); s > 0 && s < baseNucleiRPS {
				baseNucleiRPS = s
			}
		}
		if rl := resource.NucleiRateLimit(baseNucleiRPS); rl > 0 {
			ffufThreads := int(math.Round(20 * scale))
			if ffufThreads < 4 {
				ffufThreads = 4
			}
			if capProf.StealthMode != db.StealthOff && capProf.StealthMaxConcurrent > 0 && capProf.StealthMaxConcurrent < ffufThreads {
				ffufThreads = capProf.StealthMaxConcurrent
			}
			lines = append(lines, fmt.Sprintf(
				"扫描限速：手工 nuclei 加 `-rate-limit %d`（scan_with_nuclei 会自动带），ffuf 用 `-rate %d -t %d`，不要开高并发。",
				rl, rl, ffufThreads))
		}
	}
	if p.CrackerWorkload > 0 && p.CrackerRuntimeS > 0 {
		lines = append(lines, fmt.Sprintf(
			"离线破解低负载参数：hashcat 用 `-w %d --runtime %d`，john 用 `--max-run-time=%d`；避免长时间占满 CPU/GPU。",
			p.CrackerWorkload, p.CrackerRuntimeS, p.CrackerRuntimeS))
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n\n**资源自适应**（当前机器的容量计划，已生效）：\n- " + strings.Join(lines, "\n- ")
}
