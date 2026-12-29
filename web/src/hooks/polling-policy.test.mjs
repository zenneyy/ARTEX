import {
  computePollDelayMs,
  createPollingPolicyState,
  DEFAULT_POLL_MAX_BACKOFF_MS,
  onPollFailure,
  onPollStart,
  onPollSuccess,
  onVisibilityTransition,
  shouldRunPollTick,
} from "../lib/polling-policy.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("computePollDelayMs applies exponential backoff capped at 60s and handles disabled delays", () => {
  assert.equal(computePollDelayMs(null, 0), null);
  assert.equal(computePollDelayMs(false, 0), null);
  assert.equal(computePollDelayMs(0, 0), null);
  assert.equal(computePollDelayMs(-100, 0), null);

  assert.equal(computePollDelayMs(2000, 0), 2000);
  assert.equal(computePollDelayMs(2000, 1), 4000);
  assert.equal(computePollDelayMs(2000, 2), 8000);
  assert.equal(computePollDelayMs(2000, 5), DEFAULT_POLL_MAX_BACKOFF_MS);
  assert.equal(computePollDelayMs(2000, 12), DEFAULT_POLL_MAX_BACKOFF_MS);
});

test("polling state machine deduplicates in-flight ticks, suspends when hidden, and catches up on visible", () => {
  const opts = { baseDelayMs: 3000, enabled: true, pauseWhenHidden: true, catchUpOnVisible: true };
  let state = createPollingPolicyState(false);

  assert.equal(shouldRunPollTick(state, opts), true);
  state = onPollStart(state);
  assert.equal(shouldRunPollTick(state, opts), false);

  state = onPollFailure(state);
  assert.equal(state.inFlight, false);
  assert.equal(state.failures, 1);
  assert.equal(computePollDelayMs(3000, state.failures), 6000);

  state = onPollStart(state);
  state = onPollSuccess(state);
  assert.equal(state.inFlight, false);
  assert.equal(state.failures, 0);

  const toHidden = onVisibilityTransition(state, true, opts);
  state = toHidden.state;
  assert.equal(toHidden.shouldCatchUp, false);
  assert.equal(shouldRunPollTick(state, opts), false);

  const toVisible = onVisibilityTransition(state, false, opts);
  state = toVisible.state;
  assert.equal(toVisible.shouldCatchUp, true);
  assert.equal(shouldRunPollTick(state, opts), true);

  // If still in-flight when becoming visible, no duplicate catch-up fires
  state = onPollStart(onVisibilityTransition(state, true, opts).state);
  const stillInFlight = onVisibilityTransition(state, false, opts);
  assert.equal(stillInFlight.shouldCatchUp, false);
});
