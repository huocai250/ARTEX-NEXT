import { PollScheduler } from "./poll-scheduler.ts";
import assert from "node:assert/strict";
import test from "node:test";

// Fake clock/timers/visibility so timing rules are deterministic.
function harness() {
  let now = 0;
  let hidden = false;
  let seq = 0;
  const timers = new Map();
  const listeners = new Set();
  const env = {
    now: () => now,
    setTimeout: (fn, ms) => {
      const id = ++seq;
      timers.set(id, { fn, at: now + ms });
      return id;
    },
    clearTimeout: (id) => timers.delete(id),
    isHidden: () => hidden,
    onVisibilityChange: (fn) => {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    resumeStaggerMs: 50,
  };
  return {
    scheduler: new PollScheduler(env),
    timers,
    advance(ms) {
      const target = now + ms;
      for (;;) {
        let next = null;
        for (const [id, t] of timers) {
          if (t.at <= target && (!next || t.at < next.t.at)) next = { id, t };
        }
        if (!next) break;
        timers.delete(next.id);
        now = next.t.at;
        next.t.fn();
      }
      now = target;
    },
    setHidden(value) {
      hidden = value;
      for (const fn of [...listeners]) fn();
    },
    listenerCount: () => listeners.size,
  };
}

test("one shared timer drives jobs at different intervals", () => {
  const h = harness();
  let a = 0;
  let b = 0;
  h.scheduler.schedule(() => a++, { intervalMs: 1000 });
  h.scheduler.schedule(() => b++, { intervalMs: 3000 });
  assert.equal(h.timers.size, 1);
  h.advance(3000);
  assert.equal(a, 3);
  assert.equal(b, 1);
  assert.equal(h.timers.size, 1);
});

test("immediate runs once at registration, then on interval", () => {
  const h = harness();
  let runs = 0;
  h.scheduler.schedule(() => runs++, { intervalMs: 1000, immediate: true });
  assert.equal(runs, 1);
  h.advance(1000);
  assert.equal(runs, 2);
});

test("hidden tab pauses ticks; resume runs overdue job once, skipping missed beats", () => {
  const h = harness();
  let runs = 0;
  h.scheduler.schedule(() => runs++, { intervalMs: 1000 });
  h.advance(1000);
  assert.equal(runs, 1);
  h.setHidden(true);
  h.advance(10_000); // ten missed beats while hidden
  assert.equal(runs, 1);
  assert.equal(h.timers.size, 0); // nothing armed while everything is paused
  h.setHidden(false);
  h.advance(0);
  assert.equal(runs, 2); // exactly one catch-up run, no burst
  h.advance(1000);
  assert.equal(runs, 3);
});

test("resume staggers multiple overdue jobs", () => {
  const h = harness();
  const order = [];
  h.scheduler.schedule(() => order.push("a"), { intervalMs: 1000 });
  h.scheduler.schedule(() => order.push("b"), { intervalMs: 1000 });
  h.scheduler.schedule(() => order.push("c"), { intervalMs: 1000 });
  h.setHidden(true);
  h.advance(5000);
  h.setHidden(false);
  h.advance(0);
  assert.deepEqual(order, ["a"]);
  h.advance(50);
  assert.deepEqual(order, ["a", "b"]);
  h.advance(50);
  assert.deepEqual(order, ["a", "b", "c"]);
});

test("pauseWhenHidden=false keeps ticking in a hidden tab", () => {
  const h = harness();
  let runs = 0;
  h.scheduler.schedule(() => runs++, { intervalMs: 1000, pauseWhenHidden: false });
  h.setHidden(true);
  h.advance(3000);
  assert.equal(runs, 3);
});

test("a tick never overlaps the same job's in-flight run", async () => {
  const h = harness();
  let runs = 0;
  let release;
  h.scheduler.schedule(
    () => {
      runs++;
      return new Promise((resolve) => {
        release = resolve;
      });
    },
    { intervalMs: 1000 },
  );
  h.advance(3000); // first run still pending: beats at 2000/3000 skipped
  assert.equal(runs, 1);
  release();
  await Promise.resolve();
  h.advance(1000);
  assert.equal(runs, 2);
});

test("cancel removes the job and tears down timer + visibility listener", () => {
  const h = harness();
  let runs = 0;
  const cancel = h.scheduler.schedule(() => runs++, { intervalMs: 1000 });
  assert.equal(h.listenerCount(), 1);
  cancel();
  assert.equal(h.scheduler.size, 0);
  assert.equal(h.timers.size, 0);
  assert.equal(h.listenerCount(), 0);
  h.advance(5000);
  assert.equal(runs, 0);
});

test("a throwing job does not kill the shared timer", () => {
  const h = harness();
  let runs = 0;
  h.scheduler.schedule(
    () => {
      throw new Error("boom");
    },
    { intervalMs: 1000 },
  );
  h.scheduler.schedule(() => runs++, { intervalMs: 1000 });
  h.advance(2000);
  assert.equal(runs, 2);
});
