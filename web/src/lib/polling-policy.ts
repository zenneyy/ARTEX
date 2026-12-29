export const DEFAULT_POLL_MAX_BACKOFF_MS = 60_000;

export interface PollingPolicyOptions {
  baseDelayMs: number | null | false;
  enabled?: boolean;
  maxBackoffMs?: number;
  pauseWhenHidden?: boolean;
  catchUpOnVisible?: boolean;
}

export interface PollingPolicyState {
  failures: number;
  inFlight: boolean;
  hidden: boolean;
  paused: boolean;
}

export function createPollingPolicyState(hidden = false): PollingPolicyState {
  return {
    failures: 0,
    inFlight: false,
    hidden,
    paused: false,
  };
}

export function computePollDelayMs(
  baseDelayMs: number | null | false,
  failures: number,
  maxBackoffMs = DEFAULT_POLL_MAX_BACKOFF_MS,
): number | null {
  if (typeof baseDelayMs !== "number" || !Number.isFinite(baseDelayMs) || baseDelayMs <= 0) {
    return null;
  }
  const cap = Math.max(baseDelayMs, maxBackoffMs);
  if (failures <= 0) return baseDelayMs;
  const exp = Math.min(failures, 10);
  return Math.min(cap, baseDelayMs * 2 ** exp);
}

export function shouldRunPollTick(state: PollingPolicyState, opts: PollingPolicyOptions): boolean {
  if (opts.enabled === false) return false;
  if (computePollDelayMs(opts.baseDelayMs, 0, opts.maxBackoffMs) === null) return false;
  if ((opts.pauseWhenHidden ?? true) && state.hidden) return false;
  if (state.inFlight) return false;
  return true;
}

export function onPollStart(state: PollingPolicyPolicyOrState): PollingPolicyState {
  return { ...state, inFlight: true };
}

type PollingPolicyPolicyOrState = PollingPolicyState;

export function onPollSuccess(state: PollingPolicyState): PollingPolicyState {
  return { ...state, inFlight: false, failures: 0 };
}

export function onPollFailure(state: PollingPolicyState): PollingPolicyState {
  return { ...state, inFlight: false, failures: state.failures + 1 };
}

export function onVisibilityTransition(
  state: PollingPolicyState,
  nextHidden: boolean,
  opts: PollingPolicyOptions,
): { state: PollingPolicyState; shouldCatchUp: boolean } {
  const prevHidden = state.hidden;
  const nextState: PollingPolicyState = { ...state, hidden: nextHidden };
  const becameVisible = prevHidden && !nextHidden;
  const shouldCatchUp = becameVisible && (opts.catchUpOnVisible ?? true) && shouldRunPollTick(nextState, opts);
  return { state: nextState, shouldCatchUp };
}
