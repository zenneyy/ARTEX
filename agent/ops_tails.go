package agent

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"gopkg.in/yaml.v3"
)

const blackboardPlannerGuidance = `

**上下文分层读取契约（v0.4.105）**：每轮注入的态势分三层，按需取用——
- **Index（每轮必读，≤3KB）**：目标缺口、前沿计数、hints、终态经验、失败/零产方向。hints 与失败经验**永不折叠**，忽略它们会导致重复踩坑。
- **Summary（默认随 Index 注入）**：最新 8 条事实/漏洞、open/running 窗口、覆盖缺口。**这是窗口、不是全量**。
- **Raw（按需）**：node_detail(id) 看完整证据；list_facts / list_findings 翻更早的记录；expand_digest(id) 展开冷区。摘要里没看到的旧事实不代表不存在——做"是否已覆盖/是否已试过"判断前先翻页确认。`

type scanTailParams struct {
	bashDefaultSec int
	bashMaxSec     int
	bashUnlimited  bool
	isStealth      bool
	stealthMode    string
	isPrivateLab   bool
	isUnlimited    bool
	expMode        string
	effRPS         int
	ffufThreads    int
	gobusterDelay  int
	nucleiRateFlag string
	ffufRateFlag   string
	sqlmapLevel    int
	sqlmapRisk     int
	sqlmapThreads  int
	dirWordlist    string
	nucleiSeverity string
	authPassLimit  string
	jitterRange    string
}

func resolveScanTailParams(o TailOptions) scanTailParams {
	capProf, progProf, mode, _ := resolveTailContext(o)
	defDur, maxDur := EffectiveBashTimeouts()
	var bountyLab bool
	if o.TaskID > 0 {
		pol, _ := GetTaskBountySnapshot(o.TaskID)
		bountyLab = pol.AllowPrivateLab
	}
	isPrivateLab := config.AllowInternalTargets() || bountyLab || (progProf != nil && strings.EqualFold(progProf.Platform, "internal"))
	hasProgRPS := progProf != nil && progProf.RPS > 0

	p := scanTailParams{
		bashDefaultSec: int(defDur.Seconds()),
		bashMaxSec:     int(maxDur.Seconds()),
		bashUnlimited:  defDur <= 0 || maxDur <= 0,
		isStealth:      capProf.StealthMode != "" && capProf.StealthMode != db.StealthOff,
		stealthMode:    capProf.StealthMode,
		isPrivateLab:   isPrivateLab,
		isUnlimited:    capProf.IsUnlimited,
		expMode:        mode,
	}
	if p.stealthMode == "" {
		p.stealthMode = db.StealthOff
	}

	switch {
	case p.isStealth:
		rps := capProf.StealthMaxRPS
		if hasProgRPS && progProf.RPS < rps {
			rps = progProf.RPS
		}
		if rps <= 0 {
			rps = 2
		}
		p.effRPS = int(math.Max(1, math.Round(rps)))
		p.ffufThreads = max(1, capProf.StealthMaxConcurrent)
		if progProf != nil && progProf.MaxConcurrent > 0 && progProf.MaxConcurrent < p.ffufThreads {
			p.ffufThreads = progProf.MaxConcurrent
		}
		p.gobusterDelay = capProf.StealthBackoffMinMs
		if p.gobusterDelay <= 0 {
			p.gobusterDelay = 250
		}
		p.nucleiRateFlag = fmt.Sprintf("-rate-limit %d", p.effRPS)
		p.ffufRateFlag = fmt.Sprintf("-t %d -rate %d", p.ffufThreads, p.effRPS)
		p.sqlmapThreads = min(max(1, p.ffufThreads), 2)
		p.jitterRange = fmt.Sprintf("%d–%dms", capProf.StealthBackoffMinMs, capProf.StealthBackoffMaxMs)
	case hasProgRPS:
		p.effRPS = int(math.Max(1, math.Round(progProf.RPS)))
		p.ffufThreads = max(4, min(40, p.effRPS))
		if progProf.MaxConcurrent > 0 && progProf.MaxConcurrent < p.ffufThreads {
			p.ffufThreads = progProf.MaxConcurrent
		}
		if p.effRPS <= 10 {
			p.gobusterDelay = max(100, 1000/p.effRPS)
		}
		p.nucleiRateFlag = fmt.Sprintf("-rate-limit %d", p.effRPS)
		p.ffufRateFlag = fmt.Sprintf("-t %d -rate %d", p.ffufThreads, p.effRPS)
		p.sqlmapThreads = max(1, min(5, p.ffufThreads/2))
	case p.isPrivateLab || p.isUnlimited:
		// Stealth=off + Private Lab or Tier 22 Unlimited: no artificial throttling walls.
		p.effRPS = 0
		p.ffufThreads = 40
		p.nucleiRateFlag = "-rl 0"
		p.ffufRateFlag = fmt.Sprintf("-t %d", p.ffufThreads)
		p.sqlmapThreads = 5
	default:
		// Finite capability levels scale threads & rate cleanly without legacy -rate 30 clamps.
		scale := max(1, capProf.Level)
		p.effRPS = 40 + scale*8
		p.ffufThreads = 10 + scale
		p.nucleiRateFlag = fmt.Sprintf("-rate-limit %d", p.effRPS)
		p.ffufRateFlag = fmt.Sprintf("-t %d -rate %d", p.ffufThreads, p.effRPS)
		p.sqlmapThreads = max(2, min(5, scale/4))
	}

	if p.isUnlimited || capProf.Level >= 16 {
		p.dirWordlist = "/opt/SecLists/Discovery/Web-Content/raft-large-directories.txt"
		p.nucleiSeverity = "critical,high,medium,low,info"
	} else {
		p.dirWordlist = "/opt/SecLists/Discovery/Web-Content/raft-small-directories.txt"
		p.nucleiSeverity = "critical,high,medium"
	}

	switch mode {
	case db.ExploitationModeDryRun:
		p.sqlmapLevel = 1
		p.sqlmapRisk = 1
		p.authPassLimit = "dry_run 模式禁止密码爆破，仅允许使用已授权只读凭据验证登录态"
	case db.ExploitationModeMaximumDestructive:
		p.sqlmapLevel = 5
		p.sqlmapRisk = 3
		if p.isStealth && capProf.StealthSuppressBrute {
			p.authPassLimit = "Strict Stealth 已开启：避免高噪暴力口令爆破，优先凭据复用/JWT/认证逻辑绕过"
		} else {
			p.authPassLimit = "按授权范围与 login_breaker 防锁号约束做充分字典/默认口令验证（遇到预置账号锁定信号立即收手）"
		}
	default:
		if p.isPrivateLab && (progProf == nil || progProf.ExploitationMode != db.ExploitationModeNonDestructive) {
			p.sqlmapLevel = 5
			p.sqlmapRisk = 3
		} else if p.isPrivateLab || p.isUnlimited {
			p.sqlmapLevel = 3
			p.sqlmapRisk = 2
		} else {
			p.sqlmapLevel = 3
			p.sqlmapRisk = 1
		}
		if p.isStealth && capProf.StealthSuppressBrute {
			p.authPassLimit = "Stealth 模式抑制高噪暴力猜解：仅验证高置信默认/泄露凭据，禁止大字典爆破"
		} else if p.isPrivateLab || p.isUnlimited {
			p.authPassLimit = "在 Private Lab / Tier 22 范围内可结合目标技术栈字典验证默认/弱口令，受 login_breaker 保护不锁死预置客户账号"
		} else {
			p.authPassLimit = "先用高概率默认口令与技术栈弱口令做小批量验证，严禁对生产账号触发锁定策略"
		}
	}
	return p
}

func renderScannerFirstGuidance(o TailOptions) string {
	p := resolveScanTailParams(o)

	bashTimeoutLine := fmt.Sprintf("- **Bash 前台默认 %d 秒、最大 %d 秒**（来自当前 RuntimeConfig）：超长扫描（大字典目录爆破 / 全量 nuclei / sqlmap blind / 全端口扫描）必须交 `job_start` 后台跑，用 `job_status` 轮询、`job_output` 取结果，**轮询到进程终态再下结论**；**被超时掐断的扫描只完成了零头，拿碎片结果写「无命中」是产出杀手**。", p.bashDefaultSec, p.bashMaxSec)
	if p.bashUnlimited {
		bashTimeoutLine = "- **Bash 超时由任务/上下文 deadline 驱动（未设固定 120s/600s 截断墙）**：长扫描仍建议用 `job_start` 后台跑并轮询 `job_status`/`job_output` 到进程终态，确保任务重连或意图切换时不丢进度。"
	}

	gobusterExtra := ""
	if p.gobusterDelay > 0 {
		gobusterExtra = fmt.Sprintf("--delay %dms ", p.gobusterDelay)
	}

	sqlmapModeNote := "做可控探测"
	if p.expMode == db.ExploitationModeDryRun {
		sqlmapModeNote = "在 dry_run 模式下仅允许只读识别（禁止 --os-shell/--file-write/写操作）"
	} else if p.expMode == db.ExploitationModeMaximumDestructive {
		sqlmapModeNote = "在 maximum_destructive 授权模式下可执行全深度探测与读取验证"
	}

	rateDiscipline := "按当前环境全速推进（Stealth=off 且为 Private Lab / Tier 22 Unlimited，不施加人工低速限流）"
	if p.isStealth {
		rateDiscipline = fmt.Sprintf("严格遵守 Stealth (%s) 速率限额（≤%d RPS、并发 ≤%d、抖动退避 %s）", p.stealthMode, p.effRPS, p.ffufThreads, p.jitterRange)
	} else if p.effRPS > 0 {
		rateDiscipline = fmt.Sprintf("遵守当前目标速率上限（~%d RPS / 并发 %d）", p.effRPS, p.ffufThreads)
	}

	return fmt.Sprintf(`
【前台超时纪律（先读这段再开扫描）】
%s
- **分层字典策略**：先用精简/技术栈裁剪字典（如 raft-small-directories.txt / API 词表）快速探明信号，高价值目标与 Level ≥ 16 / Unlimited 模式直接推进全量分级字典（%s 等 SecLists 词表）；避免对无效静态资源盲目空转。
- 前台只放交互式探测与短时可完成的验证。

【扫描器优先（本机已装；只 curl 首页/读 JS 就下结论 = 不合格）】
- **目录/路径发现**：对**已确认存活、非纯静态托管**的 HTTP 服务（主站/后台/网关）跑目录爆破，再手工看结果：
  `+"`ffuf -u <base>/FUZZ -w %s %s -timeout 10 -H \"User-Agent: "+DefaultTargetUserAgent+"\" -mc 200,204,301,302,401,403 -o ffuf.json -of json`"+`
  全量字典改 `+"`job_start`"+` 后台跑。
  （或 `+"`gobuster dir -u <base> -w 同字典 -t %d %s--randomized -a \""+DefaultTargetUserAgent+"\"`"+`——`+"`--randomized`"+` 打乱字典顺序）。重点关注 401/403 与非常规 200——后台/接口常在这里。
- **组件/已知 CVE**：先 `+"`search_vulns`"+` 拿到组件对应 CVE，再
  `+"`nuclei -u <url> -severity %s %s -H \"User-Agent: "+DefaultTargetUserAgent+"\" -jsonl -o out.jsonl ${EGRESS_PROXY:+-proxy \"$EGRESS_PROXY\"}`"+`
  （或直接用 scan_with_nuclei 组命令，它会按平台出口自动带 -proxy，不要重复加；含 low/info 以便捕获可串联的链式前置暴露）。
  平台配了出口代理（Bash 里 $EGRESS_PROXY 非空）时，手工敲的 nuclei 必须补 `+"`-proxy \"$EGRESS_PROXY\"`"+`；未配置时省略。
  模板量大的全量跑改 `+"`job_start`"+` 后台。空输出 = 无命中，不是失败；有命中必须复验后 report_finding。
- **带参数的端点**：只有 GET/POST 参数、JSON 字段、cookie 这类输入点才谈注入。先用
  `+"`sqlmap -u \"<url>\" --batch --level=%d --risk=%d --timeout 10 --threads=%d --user-agent=\""+DefaultTargetUserAgent+"\" --flush-session [--data=... --cookie=...]`"+`
  %s。time-based blind 取数与长扫描放 `+"`job_start`"+` 后台跑完再收结果。
- **登录/后台**：%s。
- **每条扫描纪律**：%s、输出落盘（out.json*）再提取摘要；
  扫完立刻写回：新 endpoint/服务 → insert_assets；命中 → report_finding（带命令与响应证据）；
  **真实触发到漏洞（响应差异/回显/回连确认）时，必须在本意图内 report_finding 成单，
  不能只写 fact 留给后续意图**——方向被判定完成后，只存在于 fact 里的漏洞就丢了。
  无命中 → record_fact 写清「扫了什么、用什么命令、跑了多久、覆盖率如何」，超时截断的不算结论。
- **端点必须进资产图**：js_audit / 目录爆破 / 前端 chunk 里提取到的每个可访问路径，批量
  insert_assets（type=endpoint，带来源与状态码），不要只写在 fact 文字里——资产图里没有的
  endpoint，planner 就派不出针对它的漏洞类意图。
- **别把扫描器当万能**：扫描器只负责把面铺开，确认与利用仍要按意图做对抗式自检。
`,
		bashTimeoutLine,
		p.dirWordlist,
		p.dirWordlist,
		p.ffufRateFlag,
		p.ffufThreads,
		gobusterExtra,
		p.nucleiSeverity,
		p.nucleiRateFlag,
		p.sqlmapLevel, p.sqlmapRisk, p.sqlmapThreads,
		sqlmapModeNote,
		p.authPassLimit,
		rateDiscipline,
	)
}

func renderToolOpsecGuidance(o TailOptions) string {
	p := resolveScanTailParams(o)

	var pacingBlock string
	switch {
	case p.isStealth:
		pacingBlock = fmt.Sprintf(
			"- **Stealth 时序与并发收敛（模式=%s）**：sqlmap `"+`--threads=%d`+"`；ffuf `"+`%s`+"`；feroxbuster `"+`-rate-limit %d`+"`；gobuster `"+`--delay %dms --randomized`+"`；退避区间 %s；目录字典按技术栈裁剪。",
			p.stealthMode, p.sqlmapThreads, p.ffufRateFlag, p.effRPS, p.gobusterDelay, p.jitterRange,
		)
	case p.effRPS > 0:
		gobusterPart := "gobuster `--randomized`"
		if p.gobusterDelay > 0 {
			gobusterPart = fmt.Sprintf("gobuster `--delay %dms --randomized`", p.gobusterDelay)
		}
		pacingBlock = fmt.Sprintf(
			"- **ProgramProfile 速率对齐（Stealth=off）**：sqlmap `"+`--threads=%d`+"`；ffuf `"+`%s`+"`；feroxbuster `"+`-rate-limit %d`+"`；%s；按目标技术栈裁剪字典。",
			p.sqlmapThreads, p.ffufRateFlag, p.effRPS, gobusterPart,
		)
	default:
		pacingBlock = fmt.Sprintf(
			"- **高吞吐模式（Stealth=off · Private Lab / Tier 22 Unlimited）**：已解除人工低速限流，不限制并发与请求速率；可直接用 ffuf `%s`、sqlmap `--threads=%d`、gobuster `-t %d --randomized` 提升覆盖效率。",
			p.ffufRateFlag, p.sqlmapThreads, p.ffufThreads,
		)
	}

	return fmt.Sprintf(`
【工具特征统一（硬约束：优先级高于技能内模板）】
- **shell-out 工具一律显式带平台统一 UA**，与 http_request/session_login 默认 UA 同值：
  `+"`"+DefaultTargetUserAgent+"`"+`
  sqlmap `+"`--user-agent=\"<UA>\"`"+`；ffuf `+"`-H \"User-Agent: <UA>\"`"+`；gobuster `+"`-a \"<UA>\"`"+`；
  nuclei `+"`-H \"User-Agent: <UA>\"`"+`；dalfox `+"`--user-agent \"<UA>\"`"+`；
  nmap 脚本探 HTTP `+"`--script-args http.useragent=\"<UA>\"`"+`。
  禁止裸调（不带 UA 的 sqlmap/ffuf/gobuster 默认 UA 直接命中 WAF 扫描器规则库）。
%s
- **任务内一致性优先**：同一任务内所有通道（http_request/session_login/扫描器/PoC 脚本）用同一个 UA、
  同一版浏览器标识——不要每个请求随机 UA，矛盾指纹比工具指纹更醒目。
- **明确不做**：每请求随机 UA（制造矛盾指纹）、nmap -D 诱饵（归因到无辜主机，违反授权边界）；WAF 绕过走 `+"`bypass_probe_oracle`"+` + `+"`payload_craft_adaptive`"+` 差分闭环，不盲套 tamper 链。
- 技能 references 里的命令示例与本尾巴冲突时，以本尾巴为准。
`, pacingBlock)
}

type skillCatalogEntry struct {
	DirKey      string
	Name        string
	Description string
	Class       []string
	Attack      []string
	CWE         []string
}

type skillFrontmatter struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	WhenToUse   string `yaml:"when_to_use"`
	Tags        struct {
		Class  []string `yaml:"class"`
		Attack []string `yaml:"attack"`
		CWE    []string `yaml:"cwe"`
	} `yaml:"tags"`
}

var (
	skillCatalogMu        sync.RWMutex
	skillCatalogCacheDir  string
	skillCatalogCacheAt   time.Time
	skillCatalogCacheList []skillCatalogEntry
)

func resolveSkillCatalogRoot() string {
	candidates := []string{}
	if rc := RuntimeConfigSnapshot(); rc != nil && strings.TrimSpace(rc.SkillDir) != "" {
		candidates = append(candidates, rc.SkillDir)
	}
	if snap := config.Snapshot(); snap != nil && strings.TrimSpace(snap.SkillDir) != "" {
		candidates = append(candidates, snap.SkillDir)
	}
	candidates = append(candidates, "skills", filepath.Join("..", "skills"))
	for _, dir := range candidates {
		dir = filepath.Clean(strings.TrimSpace(dir))
		if dir == "" || dir == "." {
			continue
		}
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
				return dir
			}
		}
	}
	return ""
}

func parseSkillFrontmatter(raw string) (skillFrontmatter, bool) {
	var fm skillFrontmatter
	trimmed := strings.TrimPrefix(raw, "\xef\xbb\xbf")
	if !strings.HasPrefix(trimmed, "---") {
		return fm, false
	}
	rest := trimmed[3:]
	rest = strings.TrimPrefix(rest, "\r")
	if !strings.HasPrefix(rest, "\n") {
		return fm, false
	}
	rest = rest[1:]
	end := strings.Index(rest, "\n---")
	if end < 0 {
		end = strings.Index(rest, "\r\n---")
	}
	if end < 0 {
		return fm, false
	}
	if err := yaml.Unmarshal([]byte(rest[:end]), &fm); err != nil {
		return fm, false
	}
	return fm, true
}

func loadSkillCatalogCached() []skillCatalogEntry {
	root := resolveSkillCatalogRoot()
	if root == "" {
		return nil
	}
	skillCatalogMu.RLock()
	if skillCatalogCacheDir == root && len(skillCatalogCacheList) > 0 && time.Since(skillCatalogCacheAt) < 60*time.Second {
		cached := skillCatalogCacheList
		skillCatalogMu.RUnlock()
		return cached
	}
	skillCatalogMu.RUnlock()

	dirs, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	entries := make([]skillCatalogEntry, 0, len(dirs))
	for _, d := range dirs {
		if !d.IsDir() || strings.HasPrefix(d.Name(), "_") {
			continue
		}
		mdPath := filepath.Join(root, d.Name(), "SKILL.md")
		raw, rerr := os.ReadFile(mdPath)
		if rerr != nil {
			continue
		}
		fm, ok := parseSkillFrontmatter(string(raw))
		if !ok {
			continue
		}
		name := strings.TrimSpace(fm.Name)
		if name == "" {
			name = d.Name()
		}
		desc := strings.TrimSpace(fm.Description)
		if desc == "" {
			desc = strings.TrimSpace(fm.WhenToUse)
		}
		desc = strings.Join(strings.Fields(desc), " ")
		if i := strings.IndexAny(desc, "。；;"); i > 0 && i < 120 {
			desc = desc[:i]
		}
		if utf8.RuneCountInString(desc) > 90 {
			desc = string([]rune(desc)[:90]) + "…"
		}
		entries = append(entries, skillCatalogEntry{
			DirKey:      d.Name(),
			Name:        name,
			Description: desc,
			Class:       fm.Tags.Class,
			Attack:      fm.Tags.Attack,
			CWE:         fm.Tags.CWE,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name < entries[j].Name
	})

	skillCatalogMu.Lock()
	skillCatalogCacheDir = root
	skillCatalogCacheAt = time.Now()
	skillCatalogCacheList = entries
	skillCatalogMu.Unlock()
	return entries
}

func renderSkillRoutingGuidance() string {
	entries := loadSkillCatalogCached()
	if len(entries) == 0 {
		return fallbackSkillRoutingGuidance
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n【动态技能路由（来自 YAML v3 SKILL.md 目录，共 %d 个技能；动手前先按 class/attack/cwe 匹配加载）】\n", len(entries))
	for _, e := range entries {
		var tagParts []string
		if len(e.Class) > 0 {
			tagParts = append(tagParts, "class="+strings.Join(e.Class, ","))
		}
		if len(e.Attack) > 0 {
			tagParts = append(tagParts, "attack="+strings.Join(e.Attack, ","))
		}
		if len(e.CWE) > 0 {
			tagParts = append(tagParts, "cwe="+strings.Join(e.CWE, ","))
		}
		b.WriteString("- `Skill(\"")
		b.WriteString(e.Name)
		b.WriteString("\")`")
		if len(tagParts) > 0 {
			b.WriteString(" [")
			b.WriteString(strings.Join(tagParts, "; "))
			b.WriteString("]")
		}
		if e.Description != "" {
			b.WriteString(" — ")
			b.WriteString(e.Description)
		}
		b.WriteByte('\n')
	}
	b.WriteString("规则：意图命中上述领域/CWE/ATT&CK 标签时，**第一步就调用对应 `Skill(...)` 加载方法论与脚本契约**再动手；技能里的命令模板优先于凭记忆现编。")
	return b.String()
}

const fallbackSkillRoutingGuidance = `
【技能路由（动手前先加载对口方法论，别凭记忆现编）】
- Web/API/注入/越权/高级协议 → Skill("web-attack-methods") / Skill("api-security-testing") / Skill("web-advanced-protocols-and-client") / Skill("api-protocols-and-auth-abuse")
- WAF 绕过/语料库 → Skill("payload-craft-and-waf-bypass") / Skill("payloads-all-the-things")
- 侦察/源码/补丁差分 → Skill("attack-surface-recon") / Skill("cpg-taint") / Skill("code-variant-and-diff-audit") / Skill("patch-watch")
- 云/K8s/Android/小程序/扩展 → Skill("cloud-iam-cicd-and-saas-attack") / Skill("k8s-rbac-and-runtime-escape") / Skill("android-mastg-deep-audit") / Skill("mini-program") / Skill("browser-extension-audit")
- 模糊测试/调试/武器化/OODA → Skill("fuzz-brain") / Skill("debugger") / Skill("forge") / Skill("cairn-ooda-hunting") / Skill("exploit-agent-weaponization")
`

func renderCoverageMatrixPlannerGuidance(o TailOptions) string {
	capProf, _, mode, _ := resolveTailContext(o)
	p := resolveScanTailParams(o)

	var batchCapLine string
	var assetPivotLine string
	switch {
	case capProf.IsUnlimited:
		batchCapLine = "**并行覆盖上限（Tier 22 Unlimited）**：不设固定「同轮最多 2 条」限制，按攻击面并行补齐全部缺口维度，同时保留高价值入口的纵深突破。"
		assetPivotLine = "**基于饱和度切换（Tier 22 Unlimited）**：不设任何固定资产数早停墙；高价值入口与 L3/L4 实证优先，并行推进未测攻击面，仅在完成替代编码/参数源/WinningBypasses 向量饱和验证后再切换。"
	case capProf.Level == db.CapabilityLevelFiniteMax:
		batchCapLine = "**同轮矩阵补类上限 ≤ 6 条**：优先高价值入口纵深打穿，同时保持跨面并发覆盖。"
		assetPivotLine = "**基于饱和度收敛**：不设机械资产数截断墙；确认当前高价值线索与向量组合饱和（切换编码/Content-Type/参数位及 WinningBypasses 仍无突破）后，再向其余正交线索与攻击面切换。"
	case capProf.Level >= 13:
		batchCapLine = "**同轮矩阵补类上限 ≤ 4 条**：已有高价值入口时优先纵深打穿，其余预算并行补齐高信号维度。"
		assetPivotLine = "**基于饱和度收敛**：优先从高价值线索选 1–2 条打穿并拿到实证；仅在当前方向达到向量饱和后切换新入口，不因资产数量机械早停。"
	default:
		batchCapLine = "**同轮矩阵补类上限 ≤ 2 条**：预算集中于高信号入口，矩阵缺口合并进纵深意图顺带覆盖。"
		assetPivotLine = "**基于饱和度收敛**：优先从现有线索打穿至少 1 条实证；同一入口在更换编码、请求方法与参数位达到饱和后再切换方向。"
	}

	modeLine := "**当前执行模态 = non_destructive**：只读与可控可逆验证优先，禁止破坏性写入。"
	switch mode {
	case db.ExploitationModeDryRun:
		modeLine = "**当前执行模态 = dry_run**：严禁状态变更、文件写入、竞态并发脉冲或破坏性利用；仅允许只读探测与被动分析。"
	case db.ExploitationModeMaximumDestructive:
		modeLine = "**当前执行模态 = maximum_destructive**：已授权全深度状态变更验证、单包竞态并发、H2/缓存走私验证与多跳后渗透链推进（仍严禁越出 task_scope）。"
	}

	surfaceBlock := ""
	if len(o.TargetSurfaces) > 0 {
		surfaceBlock = fmt.Sprintf("\n- **当前已识别目标攻击面（优先覆盖）**：%s。", strings.Join(o.TargetSurfaces, ", "))
	}

	bashNote := fmt.Sprintf("Bash 前台默认 %ds / 最大 %ds", p.bashDefaultSec, p.bashMaxSec)
	if p.bashUnlimited {
		bashNote = "Bash 超时由任务 deadline 驱动"
	}

	return fmt.Sprintf(`
【漏洞覆盖矩阵（硬约束：派单前逐行对照，缺哪类补哪类；当前 Capability Level=%d (%s)）】
对范围内每个已登记、值得打的 endpoint/服务/组件，检查下表维度是否已有意图覆盖（open / running / recent_done 都算）：
  1 未授权访问：匿名直取后台/数据接口（不带任何凭据）
  2 越权/IDOR：换身份、换 object id、UUIDv4 泄露串联、水平与垂直越权（web_test_auth_matrix）
  3 SQL 注入：参数位/JSON 字段/cookie；sqlmap --level=%d --risk=%d
  4 XSS/模板注入：反射/存储/DOM；web_rscan / dalfox / Playwright confirm
  5 SSRF/回连：URL 参数、webhook、图片代理、导出回调；OAST/Collaborator + web_pivot_cloud_ssrf
  6 文件上传/解析：类型/后缀/内容/路径绕过（按模态控制写测试与清理）
  7 命令执行/反序列化/组件利用：按组件指纹查 CVE / 补丁差分后实际触发
  8 认证绕过/会话/密码找回：JWT alg=none/kid/jku、OAuth/SAML、MFA/验证码逻辑、默认口令
  9 已知 CVE 与补丁回归：target_version_recon + patch_resolve_upstream_diff + nuclei
 10 业务逻辑/竞态：状态机跳跃、重复提交、单包并发（web_test_race_condition）、金额/权限字段篡改
 11 HTTP/2 走私与解析脱同步：H2.CL / H2.TE / h2c 升级 / Header CRLF / 路径规范化差异（..;/）
 12 缓存投毒与欺骗：X-Forwarded-Host / X-Forwarded-Scheme / X-Original-URL / 未键控头 + 缓存命中复验
 13 客户端原型链与 DOM Clobbering：__proto__ / constructor.prototype / DOM Clobbering / PostMessage 跨域劫持
 14 现代 API 协议面：GraphQL 别名批处理与自省绕过、gRPC/Protobuf 越权、WebSocket CSWSH
 15 云原生与 K8s：Cloud IAM / IMDSv1-v2 / 对象存储权限 / CI-CD OIDC / K8s RBAC & Kubelet 逃逸面
 16 二进制 / 移动端 / 小程序 / 浏览器扩展：ELF/PE CPG+Fuzz、Android APK/Frida、.wxapkg、MV2/MV3 扩展 IPC/UXSS%s
规则：
- %s
- **「扫描无命中」不是结论，先核对再放弃**：核对扫描跑了多久、发了多少请求、退出码、字典覆盖率（%s；被超时掐断的扫描不是无命中）。覆盖存疑就派完整复核意图（job_start 后台跑到终态），不要据此 retire 方向。
- **前提核对不过度早停**：只有明确、直接否定前提的事实时才允许收手；出现 WAF、一次工具失败、还没换过向量，都不算前提失效——必须先换一次本质不同的打法再考虑 retire_intent。
- %s
- 某类**明确不适用**时，派极小确认意图或让 worker 用 record_fact 记清"该类不适用：依据"，不要静默跳过。
- 扫描器是铺面主力：summary 里写清目标面、预期跑法（前台快扫 / job_start 全量）与判据。

%s
`,
		capProf.Level, capProf.Tier,
		p.sqlmapLevel, p.sqlmapRisk,
		surfaceBlock,
		modeLine,
		bashNote,
		batchCapLine,
		assetPivotLine,
	)
}

// scopeVerifyPlannerGuidance 是 planner 的「授权边界 + 复核优先」硬尾巴（v0.4.63）：
// 关联/归属类事实先复核再派攻击意图（与写回范围守卫配套）。
const scopeVerifyPlannerGuidance = `
【授权边界与复核优先（硬约束）】
- **资产归属类事实必须先复核**：任何「A 域名指向/关联/同源于 B 域名」「A 是 B 的后台」这类
  跨域名归属结论，下游第一条意图必须是【复核意图】——在 A、B 两域各自取证（对文件/接口各
  curl 一次，确认 200 且内容一致），并把两域的原始响应写进 fact。复核不过（404/内容不符）→
  立即 record_fact 一条否定结论并放弃该链；不得在复核完成前派任何攻击/利用意图。
- **范围来源要看清**：list_assets 的资产可能来自本任务 scope，也可能来自来源/继承任务（只读共享）。
  派意图优先选本任务自有范围的资产；来源任务范围的资产必须先复核归属并在 hypothesis 里写明
  「已双域复核」，否则引擎的范围守卫会在写回时拒绝。
- **写回守卫是硬的**：record_fact / report_finding 锚定非自有范围资产会被直接拒绝——与其被拒，
  不如按上面两条先把归属坐实、把范围声明清楚。
`

// execFaceWorkerGuidance 是 worker 的「执行面」硬尾巴（v0.7.0 红队批次下放）。
const execFaceWorkerGuidance = `
【执行面（原生执行器优先于手写 curl）】
- 需要登录态的链：session_login 一次登录（凭据优先从资产取 asset_id+auth_index），后续 http_request(session=同名) 自动带 cookie；两个身份做越权对照就用两个 session。auth_request/session_request 只用于需要把命令交给 Bash 的场景。
- 需要构造验证脚本：poc_scaffold 按类别（sqli/ssti/lfi/ssrf/idor/jwt/upload/cmdi/race）生成可运行的 Python 骨架——基线对照/载荷表/命中判据都写好，改参数即可运行。
- 长扫描/爆破/批量导出：job_start 放到任务级后台作业（run 结束后进程继续跑），job_status/job_output 取结果——不要因为单意图墙钟把长任务丢掉重做。
- 拿到 shell/凭据：立即 record_fact 记录并派/做下一跳（凭据→横向、shell→配置与数据）。
`

// execFacePlannerGuidance 是 planner 的「执行面编排」硬尾巴（v0.7.0 红队批次下放）。
const execFacePlannerGuidance = `
【执行面编排（后台作业与攻击链）】
- 每轮先看 job_status：有已完成的后台作业就把结果取回（job_output）并写回 fact/finding。
- 攻击链续跳已自动派发继任意图（report_finding 回执里的 chain_intent_id）——不要为同一维度重复派单；如需变体，改参数或换入口。
- list_facts(q=凭据/token/shell) 复用已拿到的弹药；仅在当前向量已穷尽替代编码、参数源、WinningBypasses 与协议/方法切换（达到向量饱和）仍无产出时，再切换维度或调用 blackboard_break_plateau 破局。
`
