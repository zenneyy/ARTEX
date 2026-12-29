package agent

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

var (
	reAuthLockoutSignals = regexp.MustCompile(`(?i)(account.{0,12}(locked|suspended|disabled)|locked\s+out|too\s+many\s+(failed\s+)?(login\s+)?attempts|exceeded\s+maximum\s+login)`)
	reCSRF403Signals     = regexp.MustCompile(`(?i)(csrf|xsrf|anti[-_]?forgery|invalid\s+authenticity\s+token|missing\s+csrf)`)
	re503GuardSignals    = regexp.MustCompile(`(?i)(cloudflare|ddos|rate\s*limit|too\s+many\s+requests|bot\s+management|waf|firewall|throttl|attention\s+required|checking\s+your\s+browser|cf_chl_|just\s+a\s+moment|retry\s+later|access\s+temporarily\s+restricted)`)
)

// TargetGuardThresholds configures adjustable thresholds for TargetBanGuard and AuthLockoutGuard
// layered cleanly alongside ProtectionGuardConfig.
type TargetGuardThresholds struct {
	ConsecBlocksPauseThreshold int
	AuthLockoutTTL             time.Duration
	HumanChallengeCooldown     time.Duration
	AIMDRecoveryFactor         float64
	DefaultNominalRPS          float64
	DefaultStartRPS            float64
	DefaultMinRPS              float64
	MaxWaitCap                 time.Duration
	DefaultBurstLimit          int
	DefaultCooldownSec         int
}

func defaultTargetGuardThresholds() TargetGuardThresholds {
	return TargetGuardThresholds{
		ConsecBlocksPauseThreshold: 3,
		AuthLockoutTTL:             5 * time.Minute,
		HumanChallengeCooldown:     30 * time.Second,
		AIMDRecoveryFactor:         1.25,
		DefaultNominalRPS:          12.0,
		DefaultStartRPS:            8.0,
		DefaultMinRPS:              0.5,
		MaxWaitCap:                 30 * time.Second,
		DefaultBurstLimit:          15,
		DefaultCooldownSec:         45,
	}
}

var (
	targetGuardThresholdsMu sync.RWMutex
	targetGuardThresholds   = defaultTargetGuardThresholds()
)

// SetTargetGuardThresholds updates configurable target guard thresholds (zero/non-positive fields keep defaults).
func SetTargetGuardThresholds(th TargetGuardThresholds) {
	def := defaultTargetGuardThresholds()
	if th.ConsecBlocksPauseThreshold <= 0 {
		th.ConsecBlocksPauseThreshold = def.ConsecBlocksPauseThreshold
	}
	if th.AuthLockoutTTL <= 0 {
		th.AuthLockoutTTL = def.AuthLockoutTTL
	}
	if th.HumanChallengeCooldown <= 0 {
		th.HumanChallengeCooldown = def.HumanChallengeCooldown
	}
	if th.AIMDRecoveryFactor <= 1.0 {
		th.AIMDRecoveryFactor = def.AIMDRecoveryFactor
	}
	if th.DefaultNominalRPS <= 0 {
		th.DefaultNominalRPS = def.DefaultNominalRPS
	}
	if th.DefaultStartRPS <= 0 {
		th.DefaultStartRPS = def.DefaultStartRPS
	}
	if th.DefaultMinRPS <= 0 {
		th.DefaultMinRPS = def.DefaultMinRPS
	}
	if th.MaxWaitCap <= 0 {
		th.MaxWaitCap = def.MaxWaitCap
	}
	if th.DefaultBurstLimit <= 0 {
		th.DefaultBurstLimit = def.DefaultBurstLimit
	}
	if th.DefaultCooldownSec <= 0 {
		th.DefaultCooldownSec = def.DefaultCooldownSec
	}
	targetGuardThresholdsMu.Lock()
	targetGuardThresholds = th
	targetGuardThresholdsMu.Unlock()
}

func currentTargetGuardThresholds(prot db.ProtectionGuardConfig) TargetGuardThresholds {
	targetGuardThresholdsMu.RLock()
	th := targetGuardThresholds
	targetGuardThresholdsMu.RUnlock()
	if prot.TargetAIMDMinRPS > 0 {
		th.DefaultMinRPS = prot.TargetAIMDMinRPS
	}
	if prot.ProxyExhaustCooldownSec > 0 {
		th.DefaultCooldownSec = prot.ProxyExhaustCooldownSec
	}
	return th
}

type targetHostGuardState struct {
	mu                  sync.Mutex
	aimdRPS             float64 // 0 = no AIMD throttle active yet
	consecBlocks        int
	pauseUntil          time.Time
	lastReqAt           time.Time
	egressRotations     int
	egressWindowStart   time.Time
	egressCooldownUntil time.Time
	authLockedUntil     time.Time
	humanChallengeUntil time.Time
}

var targetHostGuards sync.Map // "taskID|host" -> *targetHostGuardState

// CleanupTaskTargetGuards removes all per-host guard states associated with taskID.
func CleanupTaskTargetGuards(taskID int64) {
	if taskID <= 0 {
		return
	}
	prefix := strconv.FormatInt(taskID, 10) + "|"
	targetHostGuards.Range(func(k, _ any) bool {
		if ks, ok := k.(string); ok && strings.HasPrefix(ks, prefix) {
			targetHostGuards.Delete(k)
		}
		return true
	})
}

func init() {
	RegisterCRSCloseHook(CleanupTaskTargetGuards)
	RegisterCRSCloseHook(CleanupTaskLoginBreakers)
}

func normalizeGuardHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if h, _, hasPort := strings.Cut(s, ":"); hasPort && h != "" && !strings.Contains(s, "[") {
		s = h
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func guardStateFor(taskID int64, host string) *targetHostGuardState {
	h := normalizeGuardHost(host)
	if h == "" {
		h = "_global"
	}
	k := strconv.FormatInt(taskID, 10) + "|" + h
	if v, ok := targetHostGuards.Load(k); ok {
		return v.(*targetHostGuardState)
	}
	st := &targetHostGuardState{}
	actual, _ := targetHostGuards.LoadOrStore(k, st)
	return actual.(*targetHostGuardState)
}

// IsAuthLockoutSignal detects explicit account lockout barriers (excluding WAF/CSRF 403 and
// interactive human CAPTCHA challenges) so auth-refresh loops halt cleanly without locking out accounts.
func IsAuthLockoutSignal(statusCode int, bodyOrErr string) bool {
	if statusCode == 423 { // HTTP 423 Locked
		return true
	}
	if statusCode == 403 && reCSRF403Signals.MatchString(bodyOrErr) && !reAuthLockoutSignals.MatchString(bodyOrErr) {
		return false
	}
	return reAuthLockoutSignals.MatchString(bodyOrErr)
}

// IsHostAuthLocked reports whether AuthLockoutGuard currently holds a lockout backoff for (taskID, rawURLOrHost).
func IsHostAuthLocked(taskID int64, rawURLOrHost string) bool {
	capProf := EffectiveCapabilityProfile(taskID)
	if !capProf.Protection.AuthLockoutGuard {
		return false
	}
	st := guardStateFor(taskID, rawURLOrHost)
	st.mu.Lock()
	defer st.mu.Unlock()
	return !st.authLockedUntil.IsZero() && time.Now().Before(st.authLockedUntil)
}

// IsHostHumanChallenged reports whether a host recently triggered FailHumanChallenge.
func IsHostHumanChallenged(taskID int64, rawURLOrHost string) bool {
	st := guardStateFor(taskID, rawURLOrHost)
	st.mu.Lock()
	defer st.mu.Unlock()
	return !st.humanChallengeUntil.IsZero() && time.Now().Before(st.humanChallengeUntil)
}

func classify503GuardSignal(cls FailureClass, retryAfterSec int, bodyOrErr string) bool {
	if retryAfterSec > 0 || cls == FailRateLimited || cls == FailWAFBlock || cls == FailFingerprintBlock {
		return true
	}
	if re503GuardSignals.MatchString(bodyOrErr) {
		return true
	}
	if cls == FailNone && strings.TrimSpace(bodyOrErr) != "" {
		fc := ClassifyFailure(503, nil, bodyOrErr)
		return fc.Class == FailRateLimited || fc.Class == FailWAFBlock || fc.Class == FailFingerprintBlock
	}
	return false
}

// RecordTargetGuardSignal updates per-(taskID, host) AIMD target RPS, lockout detection, and
// adaptive backoff pause when 429 / WAF / fingerprint / lockout signals are observed.
func RecordTargetGuardSignal(taskID int64, rawURLOrHost string, statusCode int, cls FailureClass, retryAfterSec int, bodyOrErr string) (authLocked bool) {
	capProf := EffectiveCapabilityProfile(taskID)
	th := currentTargetGuardThresholds(capProf.Protection)
	host := normalizeGuardHost(rawURLOrHost)
	if host == "" {
		return false
	}
	st := guardStateFor(taskID, host)
	st.mu.Lock()
	defer st.mu.Unlock()

	now := time.Now()
	if cls == FailHumanChallenge {
		st.humanChallengeUntil = now.Add(th.HumanChallengeCooldown)
	}
	isCSRF403 := statusCode == 403 && reCSRF403Signals.MatchString(bodyOrErr)
	if capProf.Protection.AuthLockoutGuard &&
		cls != FailWAFBlock &&
		cls != FailHumanChallenge &&
		!isCSRF403 &&
		IsAuthLockoutSignal(statusCode, bodyOrErr) {
		st.authLockedUntil = now.Add(th.AuthLockoutTTL)
		authLocked = true
	}

	if !capProf.Protection.TargetBanGuardEnabled {
		return authLocked
	}

	isRateOrBlock := statusCode == 429 ||
		cls == FailRateLimited ||
		cls == FailWAFBlock ||
		cls == FailFingerprintBlock ||
		(statusCode == 503 && classify503GuardSignal(cls, retryAfterSec, bodyOrErr))
	if !isRateOrBlock {
		return authLocked
	}

	st.consecBlocks++
	minRPS := th.DefaultMinRPS
	if minRPS <= 0 {
		minRPS = 0.5
	}
	if st.aimdRPS <= 0 {
		startRPS := th.DefaultStartRPS
		if pp := GetTaskProgramProfile(taskID); pp != nil && pp.RPS > 0 {
			startRPS = pp.RPS
		}
		if capProf.StealthMaxRPS > 0 && capProf.StealthMaxRPS < startRPS {
			startRPS = capProf.StealthMaxRPS
		}
		st.aimdRPS = maxFloat(minRPS, startRPS/2.0)
	} else {
		st.aimdRPS = maxFloat(minRPS, st.aimdRPS/2.0)
	}

	if retryAfterSec > 0 || st.consecBlocks >= th.ConsecBlocksPauseThreshold {
		pauseSec := retryAfterSec
		if pauseSec <= 0 {
			pauseSec = 2 * st.consecBlocks
			if capProf.Protection.TargetAdaptivePauseSec > 0 && pauseSec > capProf.Protection.TargetAdaptivePauseSec {
				pauseSec = capProf.Protection.TargetAdaptivePauseSec
			}
		}
		if capProf.Protection.TargetAdaptivePauseSec > 0 && pauseSec > capProf.Protection.TargetAdaptivePauseSec {
			pauseSec = capProf.Protection.TargetAdaptivePauseSec
		}
		if pauseSec > 0 {
			until := now.Add(time.Duration(pauseSec) * time.Second)
			if until.After(st.pauseUntil) {
				st.pauseUntil = until
			}
		}
	}
	return authLocked
}

func nominalTargetRPS(taskID int64, capProf db.CapabilityProfile, th TargetGuardThresholds) float64 {
	nominal := th.DefaultNominalRPS
	if nominal <= 0 {
		nominal = 12.0
	}
	if pp := GetTaskProgramProfile(taskID); pp != nil && pp.RPS > 0 {
		nominal = pp.RPS
	}
	if capProf.StealthMaxRPS > 0 && capProf.StealthMaxRPS < nominal {
		nominal = capProf.StealthMaxRPS
	}
	return nominal
}

// RecordTargetGuardSuccess gently restores AIMD RPS against ProgramProfile.RPS/Stealth and clears consecutive block streaks.
func RecordTargetGuardSuccess(taskID int64, rawURLOrHost string) {
	host := normalizeGuardHost(rawURLOrHost)
	if host == "" {
		return
	}
	capProf := EffectiveCapabilityProfile(taskID)
	th := currentTargetGuardThresholds(capProf.Protection)
	nominal := nominalTargetRPS(taskID, capProf, th)

	st := guardStateFor(taskID, host)
	st.mu.Lock()
	defer st.mu.Unlock()
	st.consecBlocks = 0
	if st.aimdRPS > 0 {
		st.aimdRPS *= th.AIMDRecoveryFactor
		if st.aimdRPS >= nominal {
			st.aimdRPS = 0 // full nominal rate restored
		}
	}
}

// WaitTargetGuard blocks respectfully when TargetBanGuard holds an active cooldown or AIMD RPS
// cap for (taskID, rawURLOrHost), reserving slotAt = max(now, lastReqAt + spacing) before unlocking
// st.mu so concurrent workers sleep once with O(1) lock acquisitions instead of O(N^2) spin-contention.
func WaitTargetGuard(ctx context.Context, taskID int64, rawURLOrHost string) error {
	capProf := EffectiveCapabilityProfile(taskID)
	if !capProf.Protection.TargetBanGuardEnabled {
		return nil
	}
	th := currentTargetGuardThresholds(capProf.Protection)
	host := normalizeGuardHost(rawURLOrHost)
	if host == "" {
		return nil
	}
	st := guardStateFor(taskID, host)
	for {
		st.mu.Lock()
		now := time.Now()
		cooldownUntil := st.egressCooldownUntil
		if st.pauseUntil.After(cooldownUntil) {
			cooldownUntil = st.pauseUntil
		}
		if cooldownUntil.After(now) {
			waitDur := cooldownUntil.Sub(now)
			st.mu.Unlock()
			if th.MaxWaitCap > 0 && waitDur > th.MaxWaitCap {
				waitDur = th.MaxWaitCap
			}
			timer := time.NewTimer(waitDur)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			continue
		}

		var spacing time.Duration
		if st.aimdRPS > 0 {
			spacing = time.Duration(float64(time.Second) / st.aimdRPS)
		}
		slotAt := now
		if spacing > 0 && !st.lastReqAt.IsZero() {
			if nextAllowed := st.lastReqAt.Add(spacing); nextAllowed.After(slotAt) {
				slotAt = nextAllowed
			}
		}
		st.lastReqAt = slotAt
		waitDur := slotAt.Sub(now)
		st.mu.Unlock()

		if waitDur <= 0 {
			return nil
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
}

// CheckEgressRotateBurst tracks per-(taskID, host) proxy rotations against EgressRotationsBurst.
// When the burst quota is exhausted, it opens an egress cooldown window of ProxyExhaustCooldownSec
// so ARTEX cools down cleanly instead of burning through the raw host IP.
func CheckEgressRotateBurst(taskID int64, host string) (allowed bool, burstRemaining int) {
	capProf := EffectiveCapabilityProfile(taskID)
	th := currentTargetGuardThresholds(capProf.Protection)
	burstLimit := capProf.EgressRotationsBurst
	if burstLimit <= 0 {
		burstLimit = th.DefaultBurstLimit
	}
	coolSec := th.DefaultCooldownSec
	if coolSec <= 0 {
		coolSec = 45
	}
	st := guardStateFor(taskID, host)
	st.mu.Lock()
	defer st.mu.Unlock()

	now := time.Now()
	if !st.egressCooldownUntil.IsZero() && now.Before(st.egressCooldownUntil) {
		return false, 0
	}
	// Reset burst counter after a full cooldown window has elapsed cleanly.
	if st.egressWindowStart.IsZero() || now.Sub(st.egressWindowStart) > time.Duration(coolSec*2)*time.Second {
		st.egressWindowStart = now
		st.egressRotations = 0
	}
	if st.egressRotations >= burstLimit {
		if capProf.Protection.TargetBanGuardEnabled {
			st.egressCooldownUntil = now.Add(time.Duration(coolSec) * time.Second)
		}
		return false, 0
	}
	st.egressRotations++
	return true, burstLimit - st.egressRotations
}

// MarkEgressPoolExhausted sets an explicit cooldown when every configured proxy node failed or cooled down.
func MarkEgressPoolExhausted(taskID int64, host string) {
	capProf := EffectiveCapabilityProfile(taskID)
	if !capProf.Protection.TargetBanGuardEnabled {
		return
	}
	th := currentTargetGuardThresholds(capProf.Protection)
	coolSec := th.DefaultCooldownSec
	if coolSec <= 0 {
		coolSec = 45
	}
	st := guardStateFor(taskID, host)
	st.mu.Lock()
	until := time.Now().Add(time.Duration(coolSec) * time.Second)
	if until.After(st.egressCooldownUntil) {
		st.egressCooldownUntil = until
	}
	st.mu.Unlock()
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
