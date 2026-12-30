"use client";

import * as React from "react";

import { sharedPollScheduler } from "./poll-scheduler";

export interface UsePollingOptions {
  /**
   * Master switch. When false (or when `intervalMs` is null / <= 0) no timer
   * runs and the current generation's signal is aborted. Default: true.
   */
  enabled?: boolean;
  /**
   * Run the callback once as soon as polling (re)starts — on mount, when
   * `enabled` flips on, when `intervalMs` changes, or when `deps` change —
   * instead of waiting for the first tick. Default: false.
   */
  immediate?: boolean;
  /**
   * With `immediate`, also run the initial call while polling is disabled
   * (load once, then only keep polling when the condition holds — e.g. a
   * live view that still needs its first page when paused). Default: false.
   */
  immediateWhenDisabled?: boolean;
  /**
   * Pause ticks while the page is hidden and run once (staggered against the
   * other pollers) when it becomes visible again. Default: true — set false
   * only for jobs that genuinely must keep ticking in a background tab.
   * Callers no longer need their own `document.hidden` checks or
   * `visibilitychange` listeners.
   */
  pauseWhenHidden?: boolean;
  /**
   * Restart keys, mirroring a `useEffect(..., deps)` that both loaded once
   * and started an interval: when any entry changes the timer is reset, the
   * previous generation's signal is aborted, and (with `immediate`) the
   * callback runs right away. The callback itself always sees the latest
   * render's closure, so values only read inside the callback do not need
   * to be listed here — only values that should force a reload / retime.
   */
  deps?: readonly unknown[];
}

/**
 * Shared polling hook. All jobs register with the page-wide scheduler in
 * `poll-scheduler.ts`: one shared timer instead of an interval per component,
 * hidden-tab pause + staggered resume by default, missed beats skipped, and
 * a tick never overlaps the same job's still-running previous call.
 *
 * The callback receives an `AbortSignal` for the current polling generation:
 * it aborts when polling stops, restarts (deps / interval / enabled change),
 * or the component unmounts. Async callbacks should check `signal.aborted`
 * before writing state — that replaces the per-effect `let alive = true`
 * flag and keeps stale responses from overwriting fresher ones after a
 * dependency change.
 *
 * The callback's second argument is true only for the immediate run, for
 * pollers whose first load differs from ticks (e.g. a progressive first
 * fetch, then cheap refreshes). The resume-after-hidden run is a normal
 * tick (`immediate === false`).
 */
export function usePolling(
  callback: (signal: AbortSignal, immediate: boolean) => void | Promise<void>,
  intervalMs: number | null,
  options: UsePollingOptions = {},
): void {
  const {
    enabled = true,
    immediate = false,
    immediateWhenDisabled = false,
    pauseWhenHidden = true,
    deps = [],
  } = options;

  // Always invoke the latest closure so ticks never act on stale props/state,
  // without resetting the timer on every render.
  const callbackRef = React.useRef(callback);
  React.useEffect(() => {
    callbackRef.current = callback;
  });

  const active = enabled && intervalMs !== null && intervalMs > 0;

  React.useEffect(() => {
    const controller = new AbortController();
    if (!active || intervalMs === null) {
      if (immediate && immediateWhenDisabled) void callbackRef.current(controller.signal, true);
      return () => controller.abort();
    }
    let first = immediate;
    const cancel = sharedPollScheduler().schedule(
      () => {
        const isImmediate = first;
        first = false;
        return callbackRef.current(controller.signal, isImmediate);
      },
      { intervalMs, pauseWhenHidden, immediate },
    );
    return () => {
      cancel();
      controller.abort();
    };
    // `deps` are caller-supplied restart keys, spread intentionally.
  }, [active, intervalMs, immediate, immediateWhenDisabled, pauseWhenHidden, ...deps]);
}
