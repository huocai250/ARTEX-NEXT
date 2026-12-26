import type { TFunction } from "i18next";

import { fmtBytes } from "@/lib/format-bytes";
import type { ChatAttachment, DeleteTaskResult, Task, TaskStatus } from "@/lib/types";

// UPLOAD_MARKER labels the auto-appended block of uploaded-file paths inside the task
// description, so re-uploads append under the same block instead of adding a new header.
export const UPLOAD_MARKER = "【上传文件（绝对路径）】";

// appendUploads folds newly-uploaded files' ABSOLUTE paths into the description as a
// Read/Bash-friendly manifest — the worker opens them by path. Keeps one marked block:
// first upload adds the header, later uploads append bullets under it.
export function appendUploads(desc: string, atts: ChatAttachment[]): string {
  const bullets = atts.map((a) => `- ${a.abs ?? a.path}（${fmtBytes(a.size)}）`).join("\n");
  if (desc.includes(UPLOAD_MARKER)) {
    return `${desc.replace(/\s*$/, "")}\n${bullets}\n`;
  }
  const head = desc.trim() ? `${desc.replace(/\s*$/, "")}\n\n` : "";
  return `${head}${UPLOAD_MARKER} worker 可用 Read/Bash 按路径打开：\n${bullets}\n`;
}

// POLL_MS is the task-list refresh interval. Task state moves on the server (planner /
// worker), so the list has to be pulled; 10s is plenty for status / 进度 / token 变化.
export const POLL_MS = 10_000;
export const MAX_SOURCE_TASKS = 8;

// fmtTokens renders a compact token count (1234 → 1.2k, 2_000_000 → 2M).
export function fmtTokens(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(n >= 10000 ? 0 : 1) + "k";
  return String(n);
}

// fmtDuration renders a run duration in seconds as a compact human string.
export function fmtDuration(sec: number): string {
  if (sec <= 0) return "—";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

// taskDuration counts only active execution segments. A live segment ticks locally;
// paused, queued, and terminal tasks stay fixed at their persisted active total.
export function taskDuration(task: Task, nowSec: number): number {
  const active = Math.max(0, Math.floor(task.active_run_seconds ?? 0));
  const segmentStart = task.run_segment_started_unix ?? 0;
  if (task.status === "running" && !task.paused && !task.queued && segmentStart > 0) {
    return active + Math.max(0, Math.floor(nowSec - segmentStart));
  }
  return active;
}

// deleteDetails takes only the countable part of the result so callers can pass an
// aggregate accumulated over a bulk delete.
export type DeleteCounts = Omit<DeleteTaskResult, "deleted" | "cleanup_warning">;

export function deleteDetails(result: DeleteCounts, translate: TFunction): string[] {
  const details: string[] = [];
  if (result.assets_deleted > 0) details.push(translate("taskUI.deletedAssets", { count: result.assets_deleted }));
  if (result.assets_detached > 0) details.push(translate("taskUI.detachedAssets", { count: result.assets_detached }));
  if (result.traffic_deleted > 0) details.push(translate("taskUI.deletedTraffic", { count: result.traffic_deleted }));
  if (result.files_deleted) details.push(translate("taskUI.filesDeleted"));
  if (result.findings_deleted > 0)
    details.push(translate("taskUI.deletedFindings", { count: result.findings_deleted }));
  if (result.llm_records_deleted > 0)
    details.push(translate("taskUI.deletedLLM", { count: result.llm_records_deleted }));
  return details;
}

export function deleteSummary(result: DeleteTaskResult, translate: TFunction): string {
  const details = deleteDetails(result, translate);
  return details.length > 0
    ? translate("taskUI.deletedDetails", { details: details.join(", ") })
    : translate("taskUI.taskDeleted");
}

// fmtDateTime renders a unix-seconds timestamp as a compact local date-time
// (MM-DD HH:mm), or "—" when unset.
export function fmtDateTime(unix: number | undefined, locale: string): string {
  if (!unix || unix <= 0) return "—";
  const d = new Date(unix * 1000);
  return d.toLocaleString(locale, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

export const STATUS_OPTIONS: { value: TaskStatus; label: string }[] = [
  { value: "created", label: "taskUI.created" },
  { value: "queued", label: "taskUI.queued" },
  { value: "running", label: "taskUI.running" },
  { value: "paused", label: "taskUI.paused" },
  { value: "done", label: "taskUI.done" },
  { value: "failed", label: "taskUI.failed" },
  { value: "timeout", label: "taskUI.timeout" },
];

// Select 不接受空字符串 value,所以「无分类」在筛选器、新建表单和批量移动里
// 统一用这个哨兵值,提交时再翻译成后端的 null。
export const UNCATEGORIZED_VALUE = "uncategorized";

// 可暂停 = 非终态且未暂停,与后端 applyTaskControlWithCause 的门控一致
// (done/failed/timeout 为终态);paused 才可继续。行内按钮与批量控制共用此判断,
// 两边不会出现一个可点、另一个不可点的分歧。
export const PAUSABLE_STATUSES = new Set<TaskStatus>(["created", "queued", "running"]);
export const ARCHIVABLE_STATUSES = new Set<TaskStatus>(["paused", "done", "failed", "timeout"]);

export function taskControlAction(status: TaskStatus): "pause" | "resume" | null {
  if (status === "paused") return "resume";
  if (PAUSABLE_STATUSES.has(status)) return "pause";
  return null;
}

export type TaskSortField = "id" | "created" | "duration" | "status";

export const TASK_SORT_FIELDS: readonly TaskSortField[] = ["id", "created", "duration", "status"];
export const TASK_SORT_PREFERENCE_KEY = "artex_task_list_sort";
export const TASK_FILTER_PREFERENCE_KEY = "artex_task_list_filters";
export const TASK_COLUMNS_PREFERENCE_KEY = "artex_task_list_columns";
export type TaskColumnKey =
  | "id"
  | "name"
  | "remark"
  | "description"
  | "goal"
  | "status"
  | "progress"
  | "findings"
  | "inFlight"
  | "created"
  | "duration"
  | "tokens";
export const TASK_COLUMNS: readonly { key: TaskColumnKey; label: string }[] = [
  ["id", "ID"],
  ["name", "taskUI.name"],
  ["remark", "taskUI.remark"],
  ["description", "taskUI.description"],
  ["goal", "taskUI.goal"],
  ["status", "taskUI.status"],
  ["progress", "taskUI.progress"],
  ["findings", "taskUI.findings"],
  ["inFlight", "taskUI.workers"],
  ["created", "taskUI.createdAt"],
  ["duration", "taskUI.duration"],
  ["tokens", "Token"],
].map(([key, label]) => ({ key: key as TaskColumnKey, label }));
export const DEFAULT_TASK_COLUMNS = Object.fromEntries(TASK_COLUMNS.map(({ key }) => [key, true])) as Record<
  TaskColumnKey,
  boolean
>;

export function taskIsPinned(task: Task): boolean {
  return task.pinned ?? Boolean(task.pinned_at);
}
