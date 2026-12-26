"use client";

import * as React from "react";

import type { TFunction } from "i18next";
import { ArchiveIcon, SearchIcon, Trash2Icon, Undo2Icon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { usePolling } from "@/hooks/use-polling";
import { taskError } from "@/i18n/task-runtime";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import type { Task, TaskArchive, TaskArchiveState } from "@/lib/types";

import { TaskActionTooltip } from "./task-action-tooltip";
import { ARCHIVABLE_STATUSES } from "./task-shared";

export function archiveBlockReason(task: Task, translate: TFunction): string {
  if (task.queued) return translate("taskUI.pauseQueuedFirst");
  if (!ARCHIVABLE_STATUSES.has(task.status)) return translate("taskUI.pauseActiveFirst");
  if (task.archive_blocked_by_task_id) {
    return translate("taskUI.archiveDependency", { id: task.archive_blocked_by_task_id });
  }
  return "";
}

export function ArchiveConfirmDialog({
  count,
  trigger,
  onConfirm,
}: {
  count: number;
  trigger: React.ReactNode;
  onConfirm: () => Promise<void>;
}) {
  const { t: translate } = useLiveTranslation();
  const [open, setOpen] = React.useState(false);
  const [pending, setPending] = React.useState(false);
  return (
    <AlertDialog open={open} onOpenChange={(next) => !pending && setOpen(next)}>
      <AlertDialogTrigger asChild>{trigger}</AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            {count === 1 ? translate("taskUI.archiveTask") : translate("taskUI.archiveTasks", { count: count })}
          </AlertDialogTitle>
          <AlertDialogDescription className="[overflow-wrap:anywhere]">
            {translate("taskUI.archiveHelp")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={pending}>{translate("taskUI.cancel")}</AlertDialogCancel>
          <AlertDialogAction
            disabled={pending}
            onClick={async (event) => {
              event.preventDefault();
              setPending(true);
              try {
                await onConfirm();
                setOpen(false);
              } finally {
                setPending(false);
              }
            }}
          >
            {pending && <Spinner data-icon="inline-start" />}
            {translate("taskUI.confirmArchive")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

export function TaskArchiveAction({ task, onArchive }: { task: Task; onArchive: (task: Task) => Promise<void> }) {
  const { t: translate } = useLiveTranslation();
  const reason = archiveBlockReason(task, translate);
  const trigger = (
    <Button
      size="icon"
      variant="ghost"
      disabled={Boolean(reason)}
      aria-label={translate("taskUI.archiveTaskId", { id: task.id })}
    >
      <ArchiveIcon />
    </Button>
  );
  if (reason) {
    return (
      <TaskActionTooltip label={translate("taskUI.cannotArchive")} description={reason} disabled>
        {trigger}
      </TaskActionTooltip>
    );
  }
  return (
    <Tooltip delayDuration={200}>
      <ArchiveConfirmDialog
        count={1}
        trigger={<TooltipTrigger asChild>{trigger}</TooltipTrigger>}
        onConfirm={() => onArchive(task)}
      />
      <TooltipContent side="top" sideOffset={6} className="block max-w-64 space-y-1 text-left leading-relaxed">
        <p className="font-medium">{translate("taskUI.archiveTask")}</p>
        <p>{translate("taskUI.archiveTooltip")}</p>
      </TooltipContent>
    </Tooltip>
  );
}

export const ARCHIVE_PROCESSING_STATES = new Set<TaskArchiveState>([
  "archive_queued",
  "archiving",
  "restore_queued",
  "restoring",
  "delete_queued",
  "deleting",
]);

export const ARCHIVE_FAILED_STATES = new Set<TaskArchiveState>(["archive_failed", "restore_failed", "delete_failed"]);

export function archiveStateLabel(state: TaskArchiveState, translate: TFunction): string {
  const labels: Record<TaskArchiveState, string> = {
    archive_queued: translate("taskUI.archiveQueued"),
    archiving: translate("taskUI.archiving"),
    archive_failed: translate("taskUI.archiveFailed"),
    ready: translate("taskUI.ready"),
    restore_queued: translate("taskUI.restoreQueued"),
    restoring: translate("taskUI.restoring"),
    restore_failed: translate("taskUI.restoreFailed"),
    delete_queued: translate("taskUI.deleteQueued"),
    deleting: translate("taskUI.deleting"),
    delete_failed: translate("taskUI.deleteFailed"),
  };
  return labels[state];
}

export function ArchiveStateBadge({ state }: { state: TaskArchiveState }) {
  const { t: translate } = useLiveTranslation();
  let variant: "default" | "secondary" | "destructive" | "outline" = "outline";
  if (state === "ready") variant = "secondary";
  if (ARCHIVE_PROCESSING_STATES.has(state)) variant = "default";
  if (ARCHIVE_FAILED_STATES.has(state)) variant = "destructive";
  return <Badge variant={variant}>{archiveStateLabel(state, translate)}</Badge>;
}

export function formatArchiveBytes(bytes: number): string {
  if (bytes <= 0) return "—";
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

export function archiveCompressionLabel(archive: TaskArchive, translate: TFunction): string {
  if (archive.original_size <= 0 || archive.compressed_size <= 0) return "—";
  const saved = Math.max(0, 100 - (archive.compressed_size / archive.original_size) * 100);
  return translate("taskUI.compression", {
    size: formatArchiveBytes(archive.compressed_size),
    saved: saved.toFixed(0),
  });
}

export function archiveDataTotal(archive: TaskArchive): number {
  return Object.values(archive.data_counts).reduce((sum, value) => sum + (Number(value) || 0), 0);
}

export function archiveDate(value: string | undefined, locale: string): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(locale);
}

export function ArchiveDeleteDialog({
  archives,
  onConfirm,
  trigger,
}: {
  archives: TaskArchive[];
  onConfirm: () => Promise<void>;
  trigger: React.ReactNode;
}) {
  const { t: translate, i18n } = useLiveTranslation();
  const [open, setOpen] = React.useState(false);
  const [pending, setPending] = React.useState(false);
  const rows = archives.reduce((sum, archive) => sum + archiveDataTotal(archive), 0);
  const bytes = archives.reduce((sum, archive) => sum + archive.compressed_size, 0);
  return (
    <AlertDialog open={open} onOpenChange={(next) => !pending && setOpen(next)}>
      <AlertDialogTrigger asChild>{trigger}</AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{translate("taskUI.confirmDeleteArchives", { count: archives.length })}</AlertDialogTitle>
          <AlertDialogDescription className="[overflow-wrap:anywhere]">
            {translate("taskUI.deleteArchiveDetails", {
              size: formatArchiveBytes(bytes),
              rows: rows.toLocaleString(i18n.resolvedLanguage),
            })}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={pending}>{translate("taskUI.cancel")}</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={pending}
            onClick={async (event) => {
              event.preventDefault();
              setPending(true);
              try {
                await onConfirm();
                setOpen(false);
              } finally {
                setPending(false);
              }
            }}
          >
            {pending && <Spinner data-icon="inline-start" />}
            {translate("taskUI.permanentDelete")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

export function TaskArchivesPanel({ onChanged }: { onChanged: () => void }) {
  const { t: translate, liveT, i18n } = useLiveTranslation();
  const [archives, setArchives] = React.useState<TaskArchive[]>([]);
  const [query, setQuery] = React.useState("");
  const [stateFilter, setStateFilter] = React.useState("all");
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [total, setTotal] = React.useState(0);
  const [selected, setSelected] = React.useState<Set<number>>(() => new Set());
  const [loading, setLoading] = React.useState(true);
  const pendingRestoreIDs = React.useRef(new Set<number>());

  const load = React.useCallback(async () => {
    try {
      const result = await api.taskArchives({
        page,
        size: pageSize,
        q: query.trim(),
        state: stateFilter === "all" ? undefined : stateFilter,
      });
      setArchives(result.items);
      setTotal(result.total);
      setSelected((current) => {
        const visible = new Set(result.items.map((archive) => archive.id));
        return new Set([...current].filter((id) => visible.has(id)));
      });
      const pending = [...pendingRestoreIDs.current];
      if (pending.length > 0) {
        const states = await Promise.allSettled(pending.map((id) => api.taskArchive(id)));
        let restored = false;
        states.forEach((state, index) => {
          if (state.status !== "rejected" || !(state.reason instanceof Error)) return;
          if (!state.reason.message.includes(liveT("taskUI.archiveNotFound"))) return;
          pendingRestoreIDs.current.delete(pending[index]);
          restored = true;
        });
        if (restored) onChanged();
      }
    } catch (error) {
      toast.error(liveT("taskUI.loadArchivesFailed", { message: taskError(error, liveT) }));
    } finally {
      setLoading(false);
    }
  }, [onChanged, page, pageSize, query, stateFilter, liveT]);

  usePolling(() => void load(), 2_000, { immediate: true, deps: [load] });

  const selectable = React.useMemo(
    () => archives.filter((archive) => !ARCHIVE_PROCESSING_STATES.has(archive.state)),
    [archives],
  );
  const selectedArchives = React.useMemo(
    () => archives.filter((archive) => selected.has(archive.id)),
    [archives, selected],
  );
  const restorable = selectedArchives.filter(
    (archive) => archive.state === "ready" || archive.state === "restore_failed",
  );
  const deletable = selectedArchives.filter(
    (archive) => archive.state === "ready" || archive.state === "delete_failed",
  );
  const selectedAll = selectable.length > 0 && selectable.every((archive) => selected.has(archive.id));
  const selectedSome = selectable.some((archive) => selected.has(archive.id));

  const afterAction = React.useCallback(() => {
    setSelected(new Set());
    void load();
    onChanged();
  }, [load, onChanged]);

  async function restoreMany(items: TaskArchive[]) {
    try {
      const result =
        items.length === 1
          ? {
              items: [
                {
                  id: String(items[0].id),
                  ok: true,
                  queued: true,
                  archive_id: (await api.restoreTaskArchive(items[0].id)).id,
                },
              ],
            }
          : await api.restoreTaskArchives(items.map((archive) => archive.id));
      const succeeded = result.items.filter((item) => item.ok).length;
      const failed = result.items.length - succeeded;
      for (const item of result.items) {
        const archiveID = Number(item.archive_id ?? item.id);
        if (item.ok && Number.isSafeInteger(archiveID) && archiveID > 0) pendingRestoreIDs.current.add(archiveID);
      }
      if (succeeded > 0) toast.success(translate("taskUI.tasksRestoreQueued", { count: succeeded }));
      if (failed > 0) toast.error(translate("taskUI.restoreFailures", { count: failed }));
      afterAction();
    } catch (error) {
      toast.error(translate("taskUI.restoreError", { message: taskError(error, translate) }));
    }
  }

  async function deleteMany(items: TaskArchive[]) {
    try {
      const result =
        items.length === 1
          ? {
              items: [
                {
                  id: String(items[0].id),
                  ok: true,
                  queued: true,
                  archive_id: (await api.deleteTaskArchive(items[0].id)).id,
                },
              ],
            }
          : await api.deleteTaskArchives(items.map((archive) => archive.id));
      const succeeded = result.items.filter((item) => item.ok).length;
      const failed = result.items.length - succeeded;
      if (succeeded > 0) toast.success(translate("taskUI.archivesDeleteQueued", { count: succeeded }));
      if (failed > 0) toast.error(translate("taskUI.archiveDeleteFailures", { count: failed }));
      afterAction();
    } catch (error) {
      toast.error(translate("taskUI.permanentDeleteFailed", { message: taskError(error, translate) }));
      throw error;
    }
  }

  async function retry(archive: TaskArchive) {
    try {
      if (archive.state === "archive_failed") await api.archiveTask(String(archive.task_id));
      if (archive.state === "restore_failed") await api.restoreTaskArchive(archive.id);
      if (archive.state === "delete_failed") await api.deleteTaskArchive(archive.id);
      toast.success(translate("taskUI.requeued"));
      afterAction();
    } catch (error) {
      toast.error(translate("taskUI.retryFailed", { message: taskError(error, translate) }));
    }
  }

  return (
    <Card>
      <CardContent className="flex flex-col gap-4 px-0 pt-6">
        <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6">
          <div className="relative w-full sm:max-w-xs">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={query}
              onChange={(event) => {
                setQuery(event.target.value);
                setPage(1);
              }}
              placeholder={translate("taskUI.archiveSearch")}
              className="pl-8"
            />
          </div>
          <Select
            value={stateFilter}
            onValueChange={(value) => {
              setStateFilter(value);
              setPage(1);
            }}
          >
            <SelectTrigger className="w-36">
              <SelectValue placeholder={translate("taskUI.processingState")} />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="all">{translate("taskUI.allStates")}</SelectItem>
                <SelectItem value="archive_queued">{translate("taskUI.archiveQueued")}</SelectItem>
                <SelectItem value="archiving">{translate("taskUI.archiving")}</SelectItem>
                <SelectItem value="ready">{translate("taskUI.ready")}</SelectItem>
                <SelectItem value="restore_queued">{translate("taskUI.restoreQueued")}</SelectItem>
                <SelectItem value="restoring">{translate("taskUI.restoring")}</SelectItem>
                <SelectItem value="delete_queued">{translate("taskUI.deleteQueued")}</SelectItem>
                <SelectItem value="deleting">{translate("taskUI.deleting")}</SelectItem>
                <SelectItem value="archive_failed">{translate("taskUI.archiveFailed")}</SelectItem>
                <SelectItem value="restore_failed">{translate("taskUI.restoreFailed")}</SelectItem>
                <SelectItem value="delete_failed">{translate("taskUI.deleteFailed")}</SelectItem>
              </SelectGroup>
            </SelectContent>
          </Select>
          <span className="text-muted-foreground text-xs tabular-nums">
            {translate("taskUI.archiveCount", { count: total })}
          </span>
          {selectedArchives.length > 0 && (
            <>
              <span className="text-xs tabular-nums">
                {translate("taskUI.selectedCount", { count: selectedArchives.length })}
              </span>
              {restorable.length > 0 && (
                <Button size="sm" variant="outline" onClick={() => void restoreMany(restorable)}>
                  <Undo2Icon data-icon="inline-start" />
                  {translate("taskUI.restore")}
                  {restorable.length}
                </Button>
              )}
              {deletable.length > 0 && (
                <ArchiveDeleteDialog
                  archives={deletable}
                  onConfirm={() => deleteMany(deletable)}
                  trigger={
                    <Button size="sm" variant="destructive">
                      <Trash2Icon data-icon="inline-start" />
                      {translate("taskUI.permanentDelete")}
                      {deletable.length}
                    </Button>
                  }
                />
              )}
            </>
          )}
        </div>
        {loading ? (
          <div className="flex justify-center py-20">
            <Spinner />
          </div>
        ) : archives.length === 0 ? (
          <Empty className="mx-4 border border-dashed lg:mx-6">
            <EmptyHeader>
              <EmptyTitle>{translate("taskUI.noArchives")}</EmptyTitle>
              <EmptyDescription>{translate("taskUI.noArchivesHelp")}</EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <Table className="**:data-[slot='table-cell']:px-4 **:data-[slot='table-head']:px-4">
            <TableHeader className="[&_tr]:border-t">
              <TableRow>
                <TableHead className="w-10">
                  <Checkbox
                    checked={selectedAll || (selectedSome ? "indeterminate" : false)}
                    onCheckedChange={(checked) =>
                      setSelected(checked === true ? new Set(selectable.map((archive) => archive.id)) : new Set())
                    }
                    aria-label={translate("taskUI.selectArchivePage")}
                  />
                </TableHead>
                <TableHead>{translate("taskUI.task")}</TableHead>
                <TableHead>{translate("taskUI.originalState")}</TableHead>
                <TableHead>{translate("taskUI.categoryLabel")}</TableHead>
                <TableHead>{translate("taskUI.archivedAt")}</TableHead>
                <TableHead>{translate("taskUI.compressedSize")}</TableHead>
                <TableHead>{translate("taskUI.dataCount")}</TableHead>
                <TableHead className="min-w-44">{translate("taskUI.processingState")}</TableHead>
                <TableHead className="text-right">{translate("taskUI.actions")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {archives.map((archive) => {
                const processing = ARCHIVE_PROCESSING_STATES.has(archive.state);
                const canRestore = archive.state === "ready" || archive.state === "restore_failed";
                const canDelete = archive.state === "ready" || archive.state === "delete_failed";
                return (
                  <TableRow key={archive.id} data-state={selected.has(archive.id) ? "selected" : undefined}>
                    <TableCell>
                      <Checkbox
                        checked={selected.has(archive.id)}
                        disabled={processing}
                        onCheckedChange={(checked) =>
                          setSelected((current) => {
                            const next = new Set(current);
                            if (checked === true) next.add(archive.id);
                            else next.delete(archive.id);
                            return next;
                          })
                        }
                        aria-label={translate("taskUI.selectArchive", { id: archive.task_id })}
                      />
                    </TableCell>
                    <TableCell className="max-w-sm">
                      <div className="flex min-w-0 flex-col gap-0.5">
                        <span className="truncate font-medium">
                          {archive.task_name ||
                            archive.task_description ||
                            translate("taskUI.taskId", { id: archive.task_id })}
                        </span>
                        <span className="text-muted-foreground truncate text-xs">
                          #{archive.task_id} · {archive.task_description}
                        </span>
                      </div>
                    </TableCell>
                    <TableCell>
                      <StatusBadge domain="task" value={archive.original_status} dot />
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      {archive.category_name || translate("taskUI.uncategorized")}
                    </TableCell>
                    <TableCell className="text-muted-foreground whitespace-nowrap text-xs">
                      {archiveDate(archive.archived_at || archive.requested_at, i18n.resolvedLanguage ?? "zh-CN")}
                    </TableCell>
                    <TableCell
                      className="whitespace-nowrap text-xs"
                      title={translate("taskUI.beforeCompression", { size: formatArchiveBytes(archive.original_size) })}
                    >
                      {archiveCompressionLabel(archive, translate)}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">{archiveDataTotal(archive).toLocaleString()}</TableCell>
                    <TableCell>
                      <div className="flex min-w-0 flex-col gap-1.5">
                        <ArchiveStateBadge state={archive.state} />
                        {processing && <Progress value={archive.progress} />}
                        {archive.error && (
                          <p className="text-destructive text-xs [overflow-wrap:anywhere]">
                            {taskError(archive.error, translate)}
                          </p>
                        )}
                        {[...new Set(archive.warnings ?? [])].map((warning) => (
                          <p
                            key={taskError(warning, translate)}
                            className="text-amber-700 text-xs [overflow-wrap:anywhere] dark:text-amber-400"
                          >
                            {warning}
                          </p>
                        ))}
                        <span className="text-muted-foreground text-xs">
                          {translate(`taskUI.phase.${archive.phase}`, { defaultValue: archive.phase })} ·{" "}
                          {archive.progress}%
                        </span>
                      </div>
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex justify-end gap-0.5">
                        {ARCHIVE_FAILED_STATES.has(archive.state) && (
                          <TaskActionTooltip
                            label={translate("taskUI.retryArchive")}
                            description={translate("taskUI.retryArchiveHelp")}
                          >
                            <Button
                              size="icon"
                              variant="ghost"
                              onClick={() => void retry(archive)}
                              aria-label={translate("taskUI.retryArchive")}
                            >
                              <Undo2Icon />
                            </Button>
                          </TaskActionTooltip>
                        )}
                        {canRestore && (
                          <TaskActionTooltip
                            label={translate("taskUI.restoreTask")}
                            description={translate("taskUI.restoreHelp")}
                          >
                            <Button
                              size="icon"
                              variant="ghost"
                              onClick={() => void restoreMany([archive])}
                              aria-label={translate("taskUI.restoreTask")}
                            >
                              <Undo2Icon />
                            </Button>
                          </TaskActionTooltip>
                        )}
                        {canDelete && (
                          <Tooltip delayDuration={200}>
                            <ArchiveDeleteDialog
                              archives={[archive]}
                              onConfirm={() => deleteMany([archive])}
                              trigger={
                                <TooltipTrigger asChild>
                                  <Button size="icon" variant="ghost" aria-label={translate("taskUI.deleteArchive")}>
                                    <Trash2Icon />
                                  </Button>
                                </TooltipTrigger>
                              }
                            />
                            <TooltipContent
                              side="top"
                              sideOffset={6}
                              className="block max-w-64 space-y-1 text-left leading-relaxed"
                            >
                              <p className="font-medium">{translate("taskUI.deleteArchive")}</p>
                              <p>{translate("taskUI.deleteArchiveHelp")}</p>
                            </TooltipContent>
                          </Tooltip>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
        <TablePagination
          page={page}
          pageSize={pageSize}
          total={total}
          onPageChange={setPage}
          onPageSizeChange={(size) => {
            setPageSize(size);
            setPage(1);
          }}
        />
      </CardContent>
    </Card>
  );
}
