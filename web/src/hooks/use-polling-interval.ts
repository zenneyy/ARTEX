"use client";

import { useEffect, useRef } from "react";

import {
  computePollDelayMs,
  createPollingPolicyState,
  DEFAULT_POLL_MAX_BACKOFF_MS,
  onPollFailure,
  onPollStart,
  onPollSuccess,
  onVisibilityTransition,
  shouldRunPollTick,
} from "@/lib/polling-policy";

export interface UsePollingIntervalOptions {
  enabled?: boolean;
  immediate?: boolean;
  maxBackoffMs?: number;
  pauseWhenHidden?: boolean;
  catchUpOnVisible?: boolean;
}

/**
 * Shared visibility-aware polling hook with in-flight deduplication and
 * exponential backoff (capped at 60s by default). Passing null/false/<=0
 * as delayMs or enabled=false suspends polling cleanly.
 */
export function usePollingInterval(
  callback: () => void | Promise<void>,
  delayMs: number | null | false,
  options?: UsePollingIntervalOptions,
): void {
  const callbackRef = useRef(callback);
  callbackRef.current = callback;

  const enabled = options?.enabled ?? true;
  const immediate = options?.immediate ?? false;
  const maxBackoffMs = options?.maxBackoffMs ?? DEFAULT_POLL_MAX_BACKOFF_MS;
  const pauseWhenHidden = options?.pauseWhenHidden ?? true;
  const catchUpOnVisible = options?.catchUpOnVisible ?? true;

  useEffect(() => {
    const policyOpts = {
      baseDelayMs: delayMs,
      enabled,
      maxBackoffMs,
      pauseWhenHidden,
      catchUpOnVisible,
    };
    const baseDelay = computePollDelayMs(delayMs, 0, maxBackoffMs);
    if (!enabled || baseDelay === null) return;

    let disposed = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const isHidden = () => typeof document !== "undefined" && document.visibilityState === "hidden";
    let state = createPollingPolicyState(isHidden());

    const clearTimer = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
    };

    const scheduleNext = () => {
      clearTimer();
      if (disposed) return;
      if (pauseWhenHidden && state.hidden) return;
      const waitMs = computePollDelayMs(delayMs, state.failures, maxBackoffMs);
      if (waitMs === null) return;
      timer = setTimeout(() => {
        void runTick();
      }, waitMs);
    };

    const runTick = async () => {
      if (disposed) return;
      if (!shouldRunPollTick(state, policyOpts)) {
        scheduleNext();
        return;
      }
      state = onPollStart(state);
      try {
        await callbackRef.current();
        if (!disposed) {
          state = onPollSuccess(state);
        }
      } catch {
        if (!disposed) {
          state = onPollFailure(state);
        }
      } finally {
        if (!disposed) {
          scheduleNext();
        }
      }
    };

    const handleVisibilityChange = () => {
      if (disposed) return;
      const transition = onVisibilityTransition(state, isHidden(), policyOpts);
      state = transition.state;
      if (pauseWhenHidden && state.hidden) {
        clearTimer();
        return;
      }
      if (transition.shouldCatchUp) {
        void runTick();
      } else {
        scheduleNext();
      }
    };

    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", handleVisibilityChange);
    }

    if (immediate && shouldRunPollTick(state, policyOpts)) {
      void runTick();
    } else {
      scheduleNext();
    }

    return () => {
      disposed = true;
      clearTimer();
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", handleVisibilityChange);
      }
    };
  }, [delayMs, enabled, immediate, maxBackoffMs, pauseWhenHidden, catchUpOnVisible]);
}
