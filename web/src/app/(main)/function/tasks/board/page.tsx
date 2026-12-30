"use client";

// Multi-task board / queue view (item 21): every task in status columns with
// FIFO queue positions, bulk pause/resume per column, and per-card control.
// Data comes from the existing tasks API; polling goes through the unified
// scheduler, so refresh pauses while the tab is hidden.

import * as React from "react";

import Link from "next/link";

import { PauseIcon, PlayIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { usePolling } from "@/hooks/use-polling";
import { localizedError } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import { BOARD_COLUMNS, type BoardColumnId, groupTasksForBoard, taskMatchesQuery } from "@/lib/task-board";
import type { Task } from "@/lib/types";

const BOARD_LIMIT = 200;
const COLUMN_TITLE_KEY: Record<BoardColumnId, string> = {
  queued: "board.column.queued",
  running: "taskUI.running",
  paused: "taskUI.paused",
  done: "taskUI.done",
  failed: "board.column.failed",
};

export default function TaskBoardPage() {
  const { t, liveT } = useLiveTranslation();
  const [tasks, setTasks] = React.useState<Task[] | null>(null);
  const [activeId, setActiveId] = React.useState("");
  const [total, setTotal] = React.useState(0);
  const [error, setError] = React.useState<string | null>(null);
  const [query, setQuery] = React.useState("");
  const [busyColumn, setBusyColumn] = React.useState<BoardColumnId | null>(null);
  const [busyTask, setBusyTask] = React.useState<string | null>(null);

  const load = React.useCallback(
    async (signal?: AbortSignal) => {
      try {
        const page = await api.tasksPage({ page: 1, limit: BOARD_LIMIT, sort: "created", direction: "asc" });
        if (signal?.aborted) return;
        setTasks(page.tasks);
        setActiveId(page.active);
        setTotal(page.all_total);
        setError(null);
      } catch (e) {
        if (signal?.aborted) return;
        setError(localizedError(e, liveT));
      }
    },
    [liveT],
  );

  usePolling((signal) => load(signal), 5000, { immediate: true });

  const visible = React.useMemo(() => (tasks ?? []).filter((task) => taskMatchesQuery(task, query)), [tasks, query]);
  const { columns, summary } = React.useMemo(() => groupTasksForBoard(visible), [visible]);

  const controlColumn = async (column: BoardColumnId, action: "pause" | "resume") => {
    const ids = columns[column].map((task) => task.id);
    if (ids.length === 0) return;
    setBusyColumn(column);
    try {
      const result = await api.controlTasksBatch(ids, action);
      toast.success(t("board.controlDone", { count: result.items.length }));
      await load();
    } catch (e) {
      toast.error(t("board.controlFailed", { message: localizedError(e, t) }));
    } finally {
      setBusyColumn(null);
    }
  };

  const controlOne = async (task: Task, action: "pause" | "resume") => {
    setBusyTask(task.id);
    try {
      await api.controlTask(task.id, action);
      await load();
    } catch (e) {
      toast.error(t("board.controlFailed", { message: localizedError(e, t) }));
    } finally {
      setBusyTask(null);
    }
  };

  const summaryTiles: Array<[string, number]> = [
    ["board.summary.total", summary.total],
    ["board.summary.running", summary.running],
    ["board.summary.queued", summary.queued],
    ["board.summary.paused", summary.paused],
    ["board.summary.findings", summary.findings],
  ];

  return (
    <div className="flex flex-col gap-4 p-4 md:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">{t("board.title")}</h1>
          <p className="text-sm text-muted-foreground">{t("board.subtitle")}</p>
        </div>
        <div className="flex items-center gap-2">
          <div className="relative">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t("board.search")}
              className="w-64 pl-8"
              aria-label={t("board.search")}
            />
          </div>
          <Button variant="outline" size="sm" onClick={() => void load()}>
            <RefreshCwIcon className="size-4" />
            {t("board.refresh")}
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        {summaryTiles.map(([key, value]) => (
          <Card key={key}>
            <CardContent className="py-3">
              <div className="text-2xl font-semibold tabular-nums">{value}</div>
              <div className="text-xs text-muted-foreground">{t(key)}</div>
            </CardContent>
          </Card>
        ))}
      </div>

      {error ? (
        <p role="alert" className="text-sm text-destructive">
          {t("board.loadFailed", { message: error })}
        </p>
      ) : null}
      {tasks !== null && total > tasks.length ? (
        <p className="text-xs text-muted-foreground">{t("board.truncated", { shown: tasks.length, total })}</p>
      ) : null}

      {tasks === null ? (
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Spinner className="size-4" />
          {t("board.loading")}
        </div>
      ) : null}
      {tasks !== null && tasks.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("board.emptyAll")}</p>
      ) : null}
      {tasks !== null && tasks.length > 0 ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-5">
          {BOARD_COLUMNS.map((column) => (
            <section key={column} aria-label={t(COLUMN_TITLE_KEY[column])} className="flex min-w-0 flex-col gap-2">
              <div className="flex items-center justify-between gap-2">
                <h2 className="flex items-center gap-2 text-sm font-semibold">
                  {t(COLUMN_TITLE_KEY[column])}
                  <Badge variant="secondary">{columns[column].length}</Badge>
                </h2>
                {column === "queued" || column === "running" || column === "paused" ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={columns[column].length === 0 || busyColumn !== null}
                    onClick={() => void controlColumn(column, column === "paused" ? "resume" : "pause")}
                  >
                    {column === "paused" ? <PlayIcon className="size-3.5" /> : <PauseIcon className="size-3.5" />}
                    {t(column === "paused" ? "board.resumeAll" : "board.pauseAll")}
                  </Button>
                ) : null}
              </div>

              {columns[column].length === 0 ? (
                <p className="rounded-md border border-dashed px-3 py-6 text-center text-xs text-muted-foreground">
                  {t("board.emptyColumn")}
                </p>
              ) : (
                columns[column].map((task, index) => {
                  const findings = task.findings
                    ? task.findings.critical + task.findings.high + task.findings.medium + task.findings.low
                    : 0;
                  let action: "pause" | "resume" | null = "pause";
                  if (column === "paused") action = "resume";
                  if (column === "done" || column === "failed") action = null;
                  return (
                    <Card key={task.id} className="gap-2 py-3">
                      <CardHeader className="px-3 pb-0">
                        <CardTitle className="flex items-start justify-between gap-2 text-sm">
                          <Link
                            href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
                            className="min-w-0 truncate hover:underline"
                            title={t("board.openDetail")}
                          >
                            {task.name || task.description || `#${task.id}`}
                          </Link>
                          <StatusBadge domain="task" value={task.status} dot />
                        </CardTitle>
                      </CardHeader>
                      <CardContent className="flex flex-col gap-1.5 px-3 text-xs text-muted-foreground">
                        <div className="flex flex-wrap gap-1.5">
                          {column === "queued" ? (
                            <Badge variant="outline">{t("board.queuePosition", { position: index + 1 })}</Badge>
                          ) : null}
                          {task.id === activeId || task.active ? <Badge>{t("board.active")}</Badge> : null}
                          {task.stalled ? <Badge variant="destructive">{t("board.stalled")}</Badge> : null}
                          {task.category_name ? <Badge variant="secondary">{task.category_name}</Badge> : null}
                        </div>
                        {task.goal ? <p className="line-clamp-2">{task.goal}</p> : null}
                        <div className="flex flex-wrap gap-x-3 gap-y-0.5 tabular-nums">
                          {findings > 0 ? <span>{t("board.findings", { count: findings })}</span> : null}
                          {task.goals_total ? (
                            <span>{t("board.goals", { met: task.goals_met ?? 0, total: task.goals_total })}</span>
                          ) : null}
                          {task.worker_target_count ? (
                            <span>
                              {t("board.workers", {
                                actual: task.worker_actual_count ?? 0,
                                target: task.worker_target_count,
                              })}
                            </span>
                          ) : null}
                          {task.in_flight ? <span>{t("board.inFlight", { count: task.in_flight })}</span> : null}
                          {task.last_activity_unix ? (
                            <span>
                              {t("board.updated", {
                                time: new Date(task.last_activity_unix * 1000).toLocaleString(),
                              })}
                            </span>
                          ) : null}
                        </div>
                        {action ? (
                          <div>
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={busyTask !== null}
                              onClick={() => void controlOne(task, action)}
                            >
                              {action === "pause" ? (
                                <PauseIcon className="size-3.5" />
                              ) : (
                                <PlayIcon className="size-3.5" />
                              )}
                              {t(action === "pause" ? "taskUI.pause" : "taskUI.resume")}
                            </Button>
                          </div>
                        ) : null}
                      </CardContent>
                    </Card>
                  );
                })
              )}
            </section>
          ))}
        </div>
      ) : null}
    </div>
  );
}
