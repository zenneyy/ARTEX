package agent

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var reAuthLockoutSignals = regexp.MustCompile(`(?i)(account.{0,12}(locked|suspended|disabled)|locked\s+out|too\s+many\s+(failed\s+)?(login\s+)?attempts|exceeded\s+maximum\s+login|verify\s+you\s+are\s+human|please\s+complete\s+(the\s+)?captcha)`)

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
}

var targetHostGuards sync.Map // "taskID|host" -> *targetHostGuardState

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

// IsAuthLockoutSignal detects explicit account lockout or human CAPTCHA verification barriers
// so auth-refresh loops halt cleanly instead of permanently locking out credentials.
func IsAuthLockoutSignal(statusCode int, bodyOrErr string) bool {
	if statusCode == 423 { // HTTP 423 Locked
		return true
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

// RecordTargetGuardSignal updates per-(taskID, host) AIMD target RPS, lockout detection, and
// adaptive backoff pause when 429 / WAF / fingerprint / lockout signals are observed.
func RecordTargetGuardSignal(taskID int64, rawURLOrHost string, statusCode int, cls FailureClass, retryAfterSec int, bodyOrErr string) (authLocked bool) {
	capProf := EffectiveCapabilityProfile(taskID)
	host := normalizeGuardHost(rawURLOrHost)
	if host == "" {
		return false
	}
	st := guardStateFor(taskID, host)
	st.mu.Lock()
	defer st.mu.Unlock()

	now := time.Now()
	if capProf.Protection.AuthLockoutGuard && IsAuthLockoutSignal(statusCode, bodyOrErr) {
		st.authLockedUntil = now.Add(5 * time.Minute)
		authLocked = true
	}

	if !capProf.Protection.TargetBanGuardEnabled {
		return authLocked
	}

	isRateOrBlock := statusCode == 429 ||
		cls == FailRateLimited ||
		cls == FailWAFBlock ||
		cls == FailFingerprintBlock ||
		statusCode == 503
	if !isRateOrBlock {
		return authLocked
	}

	st.consecBlocks++
	minRPS := capProf.Protection.TargetAIMDMinRPS
	if minRPS <= 0 {
		minRPS = 0.5
	}
	if st.aimdRPS <= 0 {
		startRPS := 8.0
		if pp := GetTaskProgramProfile(taskID); pp != nil && pp.RPS > 0 && pp.RPS < startRPS {
			startRPS = pp.RPS
		}
		if capProf.StealthMaxRPS > 0 && capProf.StealthMaxRPS < startRPS {
			startRPS = capProf.StealthMaxRPS
		}
		st.aimdRPS = maxFloat(minRPS, startRPS/2.0)
	} else {
		st.aimdRPS = maxFloat(minRPS, st.aimdRPS/2.0)
	}

	if retryAfterSec > 0 || st.consecBlocks >= 3 {
		pauseSec := retryAfterSec
		if pauseSec <= 0 {
			pauseSec = min(capProf.Protection.TargetAdaptivePauseSec, 2*st.consecBlocks)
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

// RecordTargetGuardSuccess gently restores AIMD RPS and clears consecutive block streaks.
func RecordTargetGuardSuccess(taskID int64, rawURLOrHost string) {
	host := normalizeGuardHost(rawURLOrHost)
	if host == "" {
		return
	}
	st := guardStateFor(taskID, host)
	st.mu.Lock()
	defer st.mu.Unlock()
	st.consecBlocks = 0
	if st.aimdRPS > 0 {
		st.aimdRPS *= 1.25
		if st.aimdRPS >= 12.0 {
			st.aimdRPS = 0 // full nominal rate restored
		}
	}
}

// WaitTargetGuard blocks respectfully when TargetBanGuard holds an active cooldown or AIMD RPS
// cap for (taskID, rawURLOrHost), preventing 429/IP-ban floods during Unlimited/FiniteMax sweeps.
func WaitTargetGuard(ctx context.Context, taskID int64, rawURLOrHost string) error {
	capProf := EffectiveCapabilityProfile(taskID)
	if !capProf.Protection.TargetBanGuardEnabled {
		return nil
	}
	host := normalizeGuardHost(rawURLOrHost)
	if host == "" {
		return nil
	}
	st := guardStateFor(taskID, host)
	for {
		st.mu.Lock()
		now := time.Now()
		var waitDur time.Duration
		if !st.egressCooldownUntil.IsZero() && now.Before(st.egressCooldownUntil) {
			waitDur = st.egressCooldownUntil.Sub(now)
		} else if !st.pauseUntil.IsZero() && now.Before(st.pauseUntil) {
			waitDur = st.pauseUntil.Sub(now)
		} else if st.aimdRPS > 0 {
			spacing := time.Duration(float64(time.Second) / st.aimdRPS)
			if spacing > 0 && !st.lastReqAt.IsZero() {
				nextAllowed := st.lastReqAt.Add(spacing)
				if now.Before(nextAllowed) {
					waitDur = nextAllowed.Sub(now)
				}
			}
			if waitDur <= 0 {
				st.lastReqAt = now
				st.mu.Unlock()
				return nil
			}
		} else {
			st.lastReqAt = now
			st.mu.Unlock()
			return nil
		}
		st.mu.Unlock()

		if waitDur > 30*time.Second {
			waitDur = 30 * time.Second
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// CheckEgressRotateBurst tracks per-(taskID, host) proxy rotations against EgressRotationsBurst.
// When the burst quota is exhausted, it opens an egress cooldown window of ProxyExhaustCooldownSec
// so ARTEX cools down cleanly instead of burning through the raw host IP.
func CheckEgressRotateBurst(taskID int64, host string) (allowed bool, burstRemaining int) {
	capProf := EffectiveCapabilityProfile(taskID)
	burstLimit := capProf.EgressRotationsBurst
	if burstLimit <= 0 {
		burstLimit = 15
	}
	coolSec := capProf.Protection.ProxyExhaustCooldownSec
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
	coolSec := capProf.Protection.ProxyExhaustCooldownSec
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
