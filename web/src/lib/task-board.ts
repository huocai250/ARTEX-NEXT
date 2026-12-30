// Pure grouping/summary logic for the multi-task board (item 21), kept out of
// the page component so the column rules are unit-testable.

import type { Task } from "./types";

export type BoardColumnId = "queued" | "running" | "paused" | "done" | "failed";

export const BOARD_COLUMNS: readonly BoardColumnId[] = ["queued", "running", "paused", "done", "failed"];

/**
 * Which column a task belongs to. `paused`/`queued` flags win over the raw
 * status (a running task that was paused reports status "paused" on some
 * paths and a flag on others); `created` counts as queued and `timeout`
 * folds into the failed column.
 */
export function boardColumn(task: Pick<Task, "status" | "paused" | "queued">): BoardColumnId {
  if (task.paused || task.status === "paused") return "paused";
  if (task.queued || task.status === "queued" || task.status === "created") return "queued";
  if (task.status === "running") return "running";
  if (task.status === "done") return "done";
  return "failed"; // failed | timeout
}

function createdUnix(task: Task): number {
  return task.created_unix ?? (Date.parse(task.created_at) || 0) / 1000;
}

function activityUnix(task: Task): number {
  return task.last_activity_unix ?? createdUnix(task);
}

export interface BoardGroups {
  columns: Record<BoardColumnId, Task[]>;
  summary: {
    total: number;
    running: number;
    queued: number;
    paused: number;
    findings: number;
    inFlight: number;
  };
}

/**
 * Group tasks into board columns. The queue column is in FIFO order (oldest
 * first = next to run, matching the queue-position badge); every other
 * column is most-recently-active first. Pinned tasks float to the top of
 * their column except in the queue, where position must stay truthful.
 */
export function groupTasksForBoard(tasks: readonly Task[]): BoardGroups {
  const columns: Record<BoardColumnId, Task[]> = { queued: [], running: [], paused: [], done: [], failed: [] };
  for (const task of tasks) columns[boardColumn(task)].push(task);

  columns.queued.sort((a, b) => createdUnix(a) - createdUnix(b) || a.id.localeCompare(b.id));
  for (const id of BOARD_COLUMNS) {
    if (id === "queued") continue;
    columns[id].sort(
      (a, b) =>
        Number(b.pinned ?? false) - Number(a.pinned ?? false) ||
        activityUnix(b) - activityUnix(a) ||
        a.id.localeCompare(b.id),
    );
  }

  let findings = 0;
  let inFlight = 0;
  for (const task of tasks) {
    const f = task.findings;
    if (f) findings += f.critical + f.high + f.medium + f.low;
    inFlight += task.in_flight ?? 0;
  }

  return {
    columns,
    summary: {
      total: tasks.length,
      running: columns.running.length,
      queued: columns.queued.length,
      paused: columns.paused.length,
      findings,
      inFlight,
    },
  };
}

/** Case-insensitive match over the fields the board search box promises. */
export function taskMatchesQuery(task: Task, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return [task.id, task.name, task.description, task.goal, task.category_name, task.remark]
    .filter((value): value is string => Boolean(value))
    .some((value) => value.toLowerCase().includes(q));
}
