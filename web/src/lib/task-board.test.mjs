import { boardColumn, groupTasksForBoard, taskMatchesQuery } from "./task-board.ts";
import assert from "node:assert/strict";
import test from "node:test";

const task = (overrides) => ({
  id: "1",
  description: "desc",
  goal: "goal",
  status: "created",
  created_at: "2026-01-01T00:00:00Z",
  ...overrides,
});

test("boardColumn folds statuses and flags into five columns", () => {
  assert.equal(boardColumn(task({ status: "created" })), "queued");
  assert.equal(boardColumn(task({ status: "queued" })), "queued");
  assert.equal(boardColumn(task({ status: "running", queued: true })), "queued");
  assert.equal(boardColumn(task({ status: "running" })), "running");
  assert.equal(boardColumn(task({ status: "running", paused: true })), "paused");
  assert.equal(boardColumn(task({ status: "paused" })), "paused");
  assert.equal(boardColumn(task({ status: "done" })), "done");
  assert.equal(boardColumn(task({ status: "failed" })), "failed");
  assert.equal(boardColumn(task({ status: "timeout" })), "failed");
});

test("queue column is FIFO; other columns are recent-first with pinned on top", () => {
  const { columns, summary } = groupTasksForBoard([
    task({ id: "q2", status: "queued", created_unix: 200 }),
    task({ id: "q1", status: "created", created_unix: 100 }),
    task({ id: "r1", status: "running", last_activity_unix: 10, in_flight: 2 }),
    task({ id: "r2", status: "running", last_activity_unix: 99, pinned: true }),
    task({ id: "r3", status: "running", last_activity_unix: 50 }),
    task({ id: "d1", status: "done", findings: { critical: 1, high: 2, medium: 0, low: 3 } }),
  ]);
  assert.deepEqual(
    columns.queued.map((t) => t.id),
    ["q1", "q2"],
  );
  assert.deepEqual(
    columns.running.map((t) => t.id),
    ["r2", "r3", "r1"],
  );
  assert.equal(summary.total, 6);
  assert.equal(summary.queued, 2);
  assert.equal(summary.running, 3);
  assert.equal(summary.findings, 6);
  assert.equal(summary.inFlight, 2);
});

test("taskMatchesQuery searches name/description/goal/id/category", () => {
  const t = task({ id: "42", name: "Alpha", description: "scan example.com", category_name: "web" });
  assert.equal(taskMatchesQuery(t, ""), true);
  assert.equal(taskMatchesQuery(t, "alpha"), true);
  assert.equal(taskMatchesQuery(t, "EXAMPLE"), true);
  assert.equal(taskMatchesQuery(t, "42"), true);
  assert.equal(taskMatchesQuery(t, "web"), true);
  assert.equal(taskMatchesQuery(t, "nope"), false);
});
