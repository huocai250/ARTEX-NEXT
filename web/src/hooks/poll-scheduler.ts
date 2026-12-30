// Unified polling scheduler (item 8): every `usePolling` job in the console
// registers here instead of owning a private `setInterval`.
//
// What centralising buys us:
//  - One shared timer for the whole page, armed for the earliest due job,
//    instead of dozens of independent intervals waking the tab.
//  - Page-visibility pause in exactly one place: jobs with
//    `pauseWhenHidden` (the default) never fire while the tab is hidden, and
//    overdue jobs run once — staggered, so a dashboard full of pollers does
//    not stampede the API in the same millisecond — when it becomes visible
//    again. Missed beats are skipped, never replayed as a burst.
//  - Overlap protection: a tick is skipped while the previous run of the same
//    job is still in flight, so a slow request cannot stack up behind itself.
//
// The scheduler is environment-injected (clock, timers, visibility) so the
// timing rules are unit-testable without a DOM; `use-polling.ts` wires it to
// the real `window`/`document`.

export interface PollJobOptions {
  intervalMs: number;
  /** Default true. Set false only for jobs that must keep ticking in a hidden tab. */
  pauseWhenHidden?: boolean;
  /** Run once synchronously on registration instead of waiting one interval. */
  immediate?: boolean;
}

export interface PollSchedulerEnv {
  now: () => number;
  setTimeout: (fn: () => void, ms: number) => unknown;
  clearTimeout: (handle: unknown) => void;
  isHidden: () => boolean;
  /** Subscribe to visibility flips; returns an unsubscribe function. */
  onVisibilityChange: (fn: () => void) => () => void;
  /** Delay between overdue jobs when resuming from hidden. Default 75ms. */
  resumeStaggerMs?: number;
}

interface Job {
  run: () => void | Promise<void>;
  intervalMs: number;
  pauseWhenHidden: boolean;
  nextDue: number;
  running: boolean;
  cancelled: boolean;
}

export class PollScheduler {
  private jobs = new Set<Job>();
  private timer: unknown = null;
  private unsubscribeVisibility: (() => void) | null = null;
  private readonly staggerMs: number;
  private readonly env: PollSchedulerEnv;

  constructor(env: PollSchedulerEnv) {
    this.env = env;
    this.staggerMs = env.resumeStaggerMs ?? 75;
  }

  /** Register a job; returns its cancel function. */
  schedule(run: () => void | Promise<void>, options: PollJobOptions): () => void {
    const job: Job = {
      run,
      intervalMs: options.intervalMs,
      pauseWhenHidden: options.pauseWhenHidden ?? true,
      nextDue: this.env.now() + options.intervalMs,
      running: false,
      cancelled: false,
    };
    this.jobs.add(job);
    this.ensureVisibilityListener();
    if (options.immediate) this.fire(job);
    this.arm();
    return () => {
      job.cancelled = true;
      this.jobs.delete(job);
      if (this.jobs.size === 0) this.teardown();
      else this.arm();
    };
  }

  /** Number of live jobs (diagnostics / tests). */
  get size(): number {
    return this.jobs.size;
  }

  private ensureVisibilityListener() {
    if (this.unsubscribeVisibility) return;
    this.unsubscribeVisibility = this.env.onVisibilityChange(() => this.onVisibility());
  }

  private teardown() {
    if (this.timer !== null) this.env.clearTimeout(this.timer);
    this.timer = null;
    this.unsubscribeVisibility?.();
    this.unsubscribeVisibility = null;
  }

  private onVisibility() {
    if (this.env.isHidden()) {
      // Re-arm: hidden-paused jobs drop out of the earliest-due computation,
      // so the shared timer only wakes for jobs allowed to run hidden.
      this.arm();
      return;
    }
    // Visible again: every overdue paused job runs once, staggered in
    // registration order; jobs not yet due keep their original schedule.
    const now = this.env.now();
    let slot = 0;
    for (const job of this.jobs) {
      if (job.cancelled || !job.pauseWhenHidden || job.nextDue > now) continue;
      job.nextDue = now + slot * this.staggerMs;
      slot += 1;
    }
    this.arm();
  }

  /** (Re)arm the single shared timer for the earliest runnable job. */
  private arm() {
    if (this.timer !== null) {
      this.env.clearTimeout(this.timer);
      this.timer = null;
    }
    if (this.jobs.size === 0) return;
    const hidden = this.env.isHidden();
    let earliest = Number.POSITIVE_INFINITY;
    for (const job of this.jobs) {
      if (hidden && job.pauseWhenHidden) continue;
      earliest = Math.min(earliest, job.nextDue);
    }
    if (!Number.isFinite(earliest)) return; // everything paused until visible
    const delay = Math.max(0, earliest - this.env.now());
    this.timer = this.env.setTimeout(() => {
      this.timer = null;
      this.tick();
    }, delay);
  }

  private tick() {
    const now = this.env.now();
    const hidden = this.env.isHidden();
    for (const job of [...this.jobs]) {
      if (job.cancelled || job.nextDue > now) continue;
      if (hidden && job.pauseWhenHidden) continue;
      // Skip missed beats: the next run is one interval from now, however
      // long the tab was asleep. A still-running job skips this beat too.
      job.nextDue = now + job.intervalMs;
      if (!job.running) this.fire(job);
    }
    this.arm();
  }

  private fire(job: Job) {
    let result: void | Promise<void>;
    try {
      result = job.run();
    } catch {
      return; // a throwing poller must not kill the shared timer
    }
    if (result && typeof result.then === "function") {
      job.running = true;
      const done = () => {
        job.running = false;
      };
      result.then(done, done);
    }
  }
}

let shared: PollScheduler | null = null;

/** The page-wide scheduler instance used by `usePolling`. */
export function sharedPollScheduler(): PollScheduler {
  if (!shared) {
    shared = new PollScheduler({
      now: () => Date.now(),
      setTimeout: (fn, ms) => window.setTimeout(fn, ms),
      clearTimeout: (handle) => window.clearTimeout(handle as number),
      isHidden: () => document.hidden,
      onVisibilityChange: (fn) => {
        document.addEventListener("visibilitychange", fn);
        return () => document.removeEventListener("visibilitychange", fn);
      },
    });
  }
  return shared;
}
