"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowDownIcon,
  ArrowUpDownIcon,
  ArrowUpIcon,
  EyeIcon,
  Loader2Icon,
  PinIcon,
  SlidersHorizontalIcon,
  StarIcon,
  TablePropertiesIcon,
} from "lucide-react";
import { toast } from "sonner";

import { TaskProxyPopoverControl } from "@/components/proxy-route-selector";
import { RemarkEditor } from "@/components/remark-editor";
import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { TableCell, TableHead, TableRow } from "@/components/ui/table";
import { taskError } from "@/i18n/task-runtime";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import type { SortDirection } from "@/lib/sort-preference";
import type { DeleteTaskOptions, Task } from "@/lib/types";
import { cn } from "@/lib/utils";

import { TaskActionTooltip } from "./task-action-tooltip";
import { TaskArchiveAction } from "./task-archives";
import { DeleteTaskDialog } from "./task-dialogs";
import { TaskControlButton, TaskGlobalAssetsAction, TaskNameEditor, TaskPinAction } from "./task-row-actions";
import {
  DEFAULT_TASK_COLUMNS,
  fmtDateTime,
  fmtDuration,
  fmtTokens,
  TASK_COLUMNS,
  type TaskColumnKey,
  type TaskSortField,
  taskDuration,
  taskIsPinned,
} from "./task-shared";

export function taskSortIcon(active: boolean, direction: SortDirection) {
  if (!active) {
    return <ArrowUpDownIcon className="size-3.5 opacity-40 transition-opacity group-hover/sort:opacity-100" />;
  }
  if (direction === "asc") return <ArrowUpIcon className="size-3.5" />;
  return <ArrowDownIcon className="size-3.5" />;
}

export function SortableTaskHead({
  field,
  label,
  activeField,
  direction,
  align = "left",
  className,
  hidden = false,
  onSort,
}: {
  field: TaskSortField;
  label: string;
  activeField: TaskSortField;
  direction: SortDirection;
  align?: "left" | "right";
  className?: string;
  hidden?: boolean;
  onSort: (field: TaskSortField) => void;
}) {
  const { t: translate } = useLiveTranslation();
  const active = activeField === field;
  let ariaSort: React.AriaAttributes["aria-sort"] = "none";
  if (active) ariaSort = direction === "asc" ? "ascending" : "descending";

  let actionLabel = translate("taskUI.sortDescending", { label: label });
  if (active)
    actionLabel = translate("taskUI.sortCurrent", {
      label: label,
      direction: direction === "asc" ? translate("taskUI.ascending") : translate("taskUI.descending"),
    });

  return (
    <TableHead className={cn(className, hidden && "hidden")} aria-sort={ariaSort}>
      <button
        type="button"
        className={cn(
          "group/sort inline-flex h-full w-full items-center gap-1 outline-none focus-visible:underline",
          align === "right" && "justify-end",
        )}
        aria-label={actionLabel}
        onClick={() => onSort(field)}
      >
        <span>{label}</span>
        {taskSortIcon(active, direction)}
      </button>
    </TableHead>
  );
}

export function TaskColumnsSettingsDialog({
  visibleColumns,
  onChange,
}: {
  visibleColumns: Record<TaskColumnKey, boolean>;
  onChange: React.Dispatch<React.SetStateAction<Record<TaskColumnKey, boolean>>>;
}) {
  const { t: translate } = useLiveTranslation();
  const [open, setOpen] = React.useState(false);
  const visibleCount = TASK_COLUMNS.filter(({ key }) => visibleColumns[key]).length;
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm" variant="outline" aria-label={translate("taskUI.columnsSettings")}>
          <TablePropertiesIcon /> {translate("taskUI.columns")}
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{translate("taskUI.columnsSettings")}</DialogTitle>
          <DialogDescription>{translate("taskUI.columnsHelp")}</DialogDescription>
        </DialogHeader>
        <div className="grid grid-cols-2 gap-3 py-2">
          {TASK_COLUMNS.map(({ key, label }) => (
            <div key={key} className="flex items-center gap-2 text-sm">
              <Checkbox
                id={`task-column-${key}`}
                checked={visibleColumns[key]}
                disabled={visibleColumns[key] && visibleCount === 1}
                onCheckedChange={(checked) =>
                  onChange((current) => ({
                    ...current,
                    [key]: checked === true,
                  }))
                }
              />
              <label htmlFor={`task-column-${key}`}>{translate(label)}</label>
            </div>
          ))}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onChange(DEFAULT_TASK_COLUMNS)}>
            {translate("taskUI.reset")}
          </Button>
          <DialogClose asChild>
            <Button>{translate("taskUI.finish")}</Button>
          </DialogClose>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function ConcurrencySettingsDialog() {
  const { t: translate } = useLiveTranslation();
  const [open, setOpen] = React.useState(false);
  const [enabled, setEnabled] = React.useState(false);
  const [limit, setLimit] = React.useState("5");
  const [loading, setLoading] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    setLoading(true);
    api
      .settings()
      .then((settings) => {
        setEnabled(!!settings.task_concurrency_enabled);
        setLimit(String(settings.task_concurrency_limit ?? 5));
      })
      .catch(() => {
        // Keep the dialog usable with defaults; reopening retries the request.
      })
      .finally(() => setLoading(false));
  }, [open]);

  async function save() {
    const nextLimit = Math.max(1, Math.floor(Number(limit) || 5));
    setSaving(true);
    try {
      await api.setSettings({
        task_concurrency_enabled: enabled,
        task_concurrency_limit: nextLimit,
      });
      toast.success(
        enabled
          ? translate("taskUI.concurrencyEnabled", { count: nextLimit })
          : translate("taskUI.concurrencyDisabled"),
      );
      setOpen(false);
    } catch (error) {
      toast.error(translate("taskUI.saveFailed", { message: taskError(error, translate) }));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm" variant="outline" className="ml-auto" aria-label={translate("taskUI.concurrencySettings")}>
          <SlidersHorizontalIcon /> {translate("taskUI.concurrency")}
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{translate("taskUI.concurrencyLimit")}</DialogTitle>
          <DialogDescription>{translate("taskUI.concurrencyHelp")}</DialogDescription>
        </DialogHeader>
        <div className="grid gap-5 py-2">
          <div className="flex items-center justify-between gap-4">
            <div className="grid gap-1">
              <Label htmlFor="task-concurrency-enabled">{translate("taskUI.enableConcurrency")}</Label>
              <span className="text-muted-foreground text-xs">{translate("taskUI.offByDefault")}</span>
            </div>
            <Switch id="task-concurrency-enabled" checked={enabled} onCheckedChange={setEnabled} disabled={loading} />
          </div>
          {enabled && (
            <div className="grid gap-2">
              <Label htmlFor="task-concurrency-limit">{translate("taskUI.maxConcurrent")}</Label>
              <Input
                id="task-concurrency-limit"
                type="number"
                min={1}
                className="w-32"
                value={limit}
                onChange={(event) => setLimit(event.target.value)}
                disabled={loading}
              />
            </div>
          )}
        </div>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="outline">{translate("taskUI.cancel")}</Button>
          </DialogClose>
          <Button onClick={save} disabled={loading || saving}>
            {saving && <Loader2Icon className="animate-spin" />} {translate("taskUI.save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// TaskRow renders one row of the task table. Memoized so the per-second 运行时长 tick and
// the POLL_MS list refresh only re-render the rows whose data actually moved — a table page
// is 20 rows × (StatusBadge + Link + a Radix AlertDialog tree), far too heavy to rebuild
// wholesale on every parent render.
export const TaskRow = React.memo(function TaskRow({
  task,
  nowSec,
  onDelete,
  onControl,
  onRename,
  onRemark,
  onTogglePinned,
  onToggleGlobalAssets,
  onArchive,
  onProxyUpdated,
  selected,
  onSelectedChange,
  visibleColumns,
}: {
  task: Task;
  nowSec: number;
  onDelete: (id: string, options: DeleteTaskOptions) => Promise<void>;
  onControl: (id: string, action: "pause" | "resume") => Promise<void>;
  onRename: (task: Task, name: string) => Promise<void>;
  onRemark: (task: Task, remark: string) => Promise<void>;
  onTogglePinned: (task: Task) => Promise<void>;
  onToggleGlobalAssets: (task: Task) => Promise<void>;
  onArchive: (task: Task) => Promise<void>;
  onProxyUpdated: () => void;
  selected: boolean;
  onSelectedChange: (id: string, checked: boolean) => void;
  visibleColumns: Record<TaskColumnKey, boolean>;
}) {
  const { t: translate, i18n } = useLiveTranslation();
  return (
    <TableRow className="group border-border/60" data-state={selected ? "selected" : undefined}>
      <TableCell>
        <Checkbox
          checked={selected}
          onCheckedChange={(checked) => onSelectedChange(task.id, checked === true)}
          aria-label={translate("taskUI.selectTask", { id: task.id })}
        />
      </TableCell>
      <TableCell className={cn(!visibleColumns.id && "hidden")}>
        <code className="bg-muted rounded px-1.5 py-0.5 font-mono text-xs">{task.id}</code>
      </TableCell>
      <TableCell className={cn("font-medium", !visibleColumns.name && "hidden")}>
        <div className="flex max-w-xs items-center gap-2">
          <TaskNameEditor task={task} onRename={onRename} />
          {task.active && <StarIcon className="size-4 shrink-0 fill-amber-400 text-amber-400" />}
          {taskIsPinned(task) && (
            <PinIcon className="text-primary size-4 shrink-0" aria-label={translate("taskUI.pinned")} />
          )}
        </div>
      </TableCell>
      <TableCell className={cn(!visibleColumns.remark && "hidden")}>
        <RemarkEditor
          value={task.remark}
          label={translate("taskUI.taskId", { id: task.id })}
          onSave={(remark) => onRemark(task, remark)}
        />
      </TableCell>
      <TableCell className={cn("text-muted-foreground max-w-40", !visibleColumns.description && "hidden")}>
        <Link
          href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
          className="block truncate rounded-sm hover:text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          title={task.description}
        >
          {task.description}
        </Link>
      </TableCell>
      <TableCell className="text-muted-foreground max-w-40 truncate" title={task.goal}>
        {task.goal}
      </TableCell>
      <TableCell className={cn(!visibleColumns.status && "hidden")}>
        <StatusBadge domain="task" value={task.status} stopReason={task.stop_reason} dot />
      </TableCell>
      <TableCell
        className={cn("text-muted-foreground text-center text-xs tabular-nums", !visibleColumns.progress && "hidden")}
      >
        {typeof task.goals_total === "number" && task.goals_total > 0 ? (
          `${task.goals_met}/${task.goals_total}`
        ) : (
          <span className="text-muted-foreground">—</span>
        )}
      </TableCell>
      <TableCell className={cn("text-center text-xs tabular-nums", !visibleColumns.findings && "hidden")}>
        {(() => {
          // Keep report severity counts visible while a merged folder awaits its own assessment.
          const f = task.findings ?? task.distinct_findings;
          const total = f ? f.critical + f.high + f.medium + f.low : 0;
          if (!f || (total === 0 && !task.distinct_findings?.total))
            return <span className="text-muted-foreground">0</span>;
          const seg = (n: number, cls: string) => <span className={n > 0 ? cls : "text-muted-foreground"}>{n}</span>;
          return (
            <span
              className="font-medium whitespace-nowrap"
              title={translate("taskUI.findingSummary", {
                source: task.findings ? translate("taskUI.rawReports") : translate("taskUI.distinctFindings"),
                reports: task.distinct_findings?.reports ?? total,
                pending: task.distinct_findings?.unassessed ?? 0,
              })}
            >
              {seg(f.critical, "text-rose-600 dark:text-rose-400")}
              <span className="text-muted-foreground">/</span>
              {seg(f.high, "text-red-600 dark:text-red-400")}
              <span className="text-muted-foreground">/</span>
              {seg(f.medium, "text-amber-600 dark:text-amber-400")}
              <span className="text-muted-foreground">/</span>
              {seg(f.low, "text-slate-600 dark:text-slate-400")}
              {task.distinct_findings ? (
                <span className="ml-1 text-muted-foreground">
                  {translate("taskUI.findingCounts", {
                    count: task.distinct_findings.total,
                    reports: task.distinct_findings.reports,
                  })}
                  {task.distinct_findings.unassessed > 0
                    ? translate("taskUI.unassessed", { count: task.distinct_findings.unassessed })
                    : ""}
                </span>
              ) : null}
            </span>
          );
        })()}
      </TableCell>
      <TableCell className={cn("text-center text-xs tabular-nums", !visibleColumns.inFlight && "hidden")}>
        {task.in_flight && task.in_flight > 0 ? (
          <span className="text-foreground font-medium">{task.in_flight}</span>
        ) : (
          <span className="text-muted-foreground">0</span>
        )}
      </TableCell>
      <TableCell
        className={cn(
          "text-muted-foreground text-right text-xs whitespace-nowrap tabular-nums",
          !visibleColumns.created && "hidden",
        )}
      >
        {fmtDateTime(task.created_unix, i18n.resolvedLanguage ?? "zh-CN")}
      </TableCell>
      <TableCell
        className={cn("text-right text-xs whitespace-nowrap tabular-nums", !visibleColumns.duration && "hidden")}
      >
        {(() => {
          const secs = taskDuration(task, nowSec);
          if (secs <= 0) return <span className="text-muted-foreground">—</span>;
          return (
            <span className={task.status === "running" ? "text-foreground" : "text-muted-foreground"}>
              {fmtDuration(secs)}
            </span>
          );
        })()}
      </TableCell>
      <TableCell
        className={cn("text-right text-xs whitespace-nowrap tabular-nums", !visibleColumns.tokens && "hidden")}
        title={
          task.tokens
            ? translate("taskUI.tokens", {
                input: task.tokens.input_tokens,
                cache: task.tokens.cache_read_tokens,
                output: task.tokens.output_tokens,
              })
            : undefined
        }
      >
        {task.tokens ? (
          <span className="text-muted-foreground">
            {translate("taskUI.inputShort")}{" "}
            <span className="text-foreground">{fmtTokens(task.tokens.input_tokens)}</span>
            {translate("taskUI.cacheShort")}
            <span className="text-foreground">{fmtTokens(task.tokens.cache_read_tokens)}</span>
            {translate("taskUI.outputShort")}
            <span className="text-foreground">{fmtTokens(task.tokens.output_tokens)}</span>
          </span>
        ) : (
          "—"
        )}
      </TableCell>
      <TableCell className="sticky right-0 z-10 bg-card text-right shadow-[-1px_0_0_0_hsl(var(--border))] group-hover:bg-muted/50">
        <div className="flex items-center justify-end gap-0.5">
          <TaskGlobalAssetsAction task={task} onToggle={onToggleGlobalAssets} />
          <TaskProxyPopoverControl taskId={task.id} proxyRoute={task.proxy_route} iconOnly onUpdated={onProxyUpdated} />
          <TaskActionTooltip label={translate("taskUI.viewTask")} description={translate("taskUI.viewTaskHelp")}>
            <Button size="icon" variant="ghost" asChild aria-label={translate("taskUI.viewTask")}>
              <Link href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}>
                <EyeIcon />
              </Link>
            </Button>
          </TaskActionTooltip>
          <TaskControlButton task={task} onControl={onControl} />
          <TaskPinAction task={task} onTogglePinned={onTogglePinned} />
          <TaskArchiveAction task={task} onArchive={onArchive} />
          <DeleteTaskDialog task={task} onDelete={onDelete} />
        </div>
      </TableCell>
    </TableRow>
  );
});
