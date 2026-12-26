"use client";

import * as React from "react";

import { ArchiveIcon, PauseIcon, PlayIcon, SearchIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { TablePagination } from "@/components/table-pagination";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { usePolling } from "@/hooks/use-polling";
import { taskError } from "@/i18n/task-runtime";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { useStoredSortPreference } from "@/lib/sort-preference";
import type { DeleteTaskOptions, Task, TaskCategory, TaskStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

import { CategoryManagementSheet } from "./_components/category-management";
import { CreateTaskSheet } from "./_components/create-task-sheet";
import { ArchiveConfirmDialog, TaskArchivesPanel } from "./_components/task-archives";
import { BulkDeleteTasksDialog, MoveTasksCategoryDialog } from "./_components/task-dialogs";
import {
  ARCHIVABLE_STATUSES,
  DEFAULT_TASK_COLUMNS,
  type DeleteCounts,
  deleteDetails,
  deleteSummary,
  POLL_MS,
  STATUS_OPTIONS,
  TASK_COLUMNS,
  TASK_COLUMNS_PREFERENCE_KEY,
  TASK_FILTER_PREFERENCE_KEY,
  TASK_SORT_FIELDS,
  TASK_SORT_PREFERENCE_KEY,
  type TaskColumnKey,
  type TaskSortField,
  taskControlAction,
  taskIsPinned,
  UNCATEGORIZED_VALUE,
} from "./_components/task-shared";
import {
  ConcurrencySettingsDialog,
  SortableTaskHead,
  TaskColumnsSettingsDialog,
  TaskRow,
} from "./_components/task-table";

export default function TasksPage() {
  const { t: translate, liveT } = useLiveTranslation();
  const [activeTab, setActiveTab] = React.useState("current");
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [total, setTotal] = React.useState(0);
  const [allTotal, setAllTotal] = React.useState(0);
  const [categories, setCategories] = React.useState<TaskCategory[]>([]);
  const [categoriesLoaded, setCategoriesLoaded] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const [debouncedQuery, setDebouncedQuery] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState<TaskStatus | "all">("all");
  const [categoryFilter, setCategoryFilter] = React.useState("all");
  const [filtersHydrated, setFiltersHydrated] = React.useState(false);
  const [sortPreference, setSortPreference] = useStoredSortPreference(
    TASK_SORT_PREFERENCE_KEY,
    TASK_SORT_FIELDS,
    "id",
    "desc",
  );
  const { field: sortField, direction: sortDirection } = sortPreference;
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [nowSec, setNowSec] = React.useState(() => Math.floor(Date.now() / 1000));
  const [batchControlling, setBatchControlling] = React.useState<"pause" | "resume" | null>(null);
  const [movingCategory, setMovingCategory] = React.useState(false);
  const [visibleColumns, setVisibleColumns] = React.useState<Record<TaskColumnKey, boolean>>(DEFAULT_TASK_COLUMNS);
  React.useEffect(() => {
    const raw = getLocalStorageValue(TASK_COLUMNS_PREFERENCE_KEY);
    if (!raw) return;
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      setVisibleColumns(
        (current) =>
          Object.fromEntries(
            TASK_COLUMNS.map(({ key }) => [key, typeof parsed[key] === "boolean" ? parsed[key] : current[key]]),
          ) as Record<TaskColumnKey, boolean>,
      );
    } catch {
      // Ignore malformed saved preferences.
    }
  }, []);
  React.useEffect(() => {
    setLocalStorageValue(TASK_COLUMNS_PREFERENCE_KEY, JSON.stringify(visibleColumns));
  }, [visibleColumns]);

  React.useEffect(() => {
    const raw = getLocalStorageValue(TASK_FILTER_PREFERENCE_KEY);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as {
          status?: unknown;
          category?: unknown;
        };
        if (parsed.status === "all" || STATUS_OPTIONS.some((option) => option.value === parsed.status)) {
          setStatusFilter(parsed.status as TaskStatus | "all");
        }
        if (
          typeof parsed.category === "string" &&
          (parsed.category === "all" || parsed.category === UNCATEGORIZED_VALUE || /^\d+$/.test(parsed.category))
        ) {
          setCategoryFilter(parsed.category);
        }
      } catch {
        // Ignore malformed or legacy preferences and retain the defaults.
      }
    }
    setFiltersHydrated(true);
  }, []);

  React.useEffect(() => {
    if (!filtersHydrated) return;
    setLocalStorageValue(
      TASK_FILTER_PREFERENCE_KEY,
      JSON.stringify({ status: statusFilter, category: categoryFilter }),
    );
  }, [categoryFilter, filtersHydrated, statusFilter]);

  React.useEffect(() => {
    const tid = setTimeout(() => setDebouncedQuery(query), query.trim() ? 200 : 0);
    return () => clearTimeout(tid);
  }, [query]);

  const sortTasksBy = React.useCallback(
    (field: TaskSortField) => {
      setSortPreference((current) => {
        if (current.field !== field) return { field, direction: "desc" };
        return {
          field,
          direction: current.direction === "asc" ? "desc" : "asc",
        };
      });
    },
    [setSortPreference],
  );

  // reset to page 1 whenever filters or ordering change
  // biome-ignore lint/correctness/useExhaustiveDependencies: filters intentionally reset pagination.
  React.useEffect(() => {
    setPage(1);
  }, [debouncedQuery, statusFilter, categoryFilter, sortField, sortDirection]);

  const paginated = tasks;
  // 多选删除:选择跨翻页/筛选保留,只在任务真的消失(被删或后端不再返回)时收敛。
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(() => new Set());

  React.useEffect(() => {
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      const live = new Set(tasks.map((t) => t.id));
      const next = new Set([...prev].filter((id) => live.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [tasks]);

  const toggleSelected = React.useCallback((id: string, checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  const pageIds = React.useMemo(() => paginated.map((t) => t.id), [paginated]);
  const pageSelectedCount = React.useMemo(
    () => pageIds.filter((id) => selectedIds.has(id)).length,
    [pageIds, selectedIds],
  );
  let headerChecked: boolean | "indeterminate" = false;
  if (pageIds.length > 0 && pageSelectedCount === pageIds.length) {
    headerChecked = true;
  } else if (pageSelectedCount > 0) {
    headerChecked = "indeterminate";
  }

  const toggleSelectedPage = React.useCallback(
    (checked: boolean) => {
      setSelectedIds((prev) => {
        const next = new Set(prev);
        for (const id of pageIds) {
          if (checked) next.add(id);
          else next.delete(id);
        }
        return next;
      });
    },
    [pageIds],
  );

  // lastRef holds the previous poll's serialized payload: the list is re-fetched every
  // POLL_MS but usually comes back unchanged, and setTasks on an identical payload would
  // re-render the whole page for nothing. Bail out when it matches.
  const lastRef = React.useRef<string>("");
  const loadSeqRef = React.useRef(0);
  const loadPendingRef = React.useRef(0);

  const load = React.useCallback(() => {
    const seq = ++loadSeqRef.current;
    loadPendingRef.current++;
    api
      .tasksPage({
        page,
        limit: pageSize,
        q: debouncedQuery,
        status: statusFilter,
        category: categoryFilter,
        sort: sortField,
        direction: sortDirection,
      })
      .then((r) => {
        if (seq !== loadSeqRef.current) return;
        const next = r.tasks.map((t) => (t.id === r.active ? { ...t, active: true } : t));
        if (page > 1 && next.length === 0 && r.total > 0) {
          setPage(Math.max(1, Math.ceil(r.total / pageSize)));
          return;
        }
        const sig = JSON.stringify({ tasks: next, total: r.total, all_total: r.all_total, page: r.page });
        if (sig === lastRef.current) return;
        lastRef.current = sig;
        setTasks(next);
        setTotal(r.total);
        setAllTotal(r.all_total);
      })
      .catch(() => {
        // Polling is best-effort; the next interval retries automatically.
      })
      .finally(() => {
        loadPendingRef.current--;
      });
  }, [page, pageSize, debouncedQuery, statusFilter, categoryFilter, sortField, sortDirection]);
  const loadCategories = React.useCallback(() => {
    api
      .taskCategories()
      .then((next) => {
        setCategories(next);
        setCategoriesLoaded(true);
      })
      .catch(() => {
        // Category management remains retryable without blocking the task list.
      });
  }, []);

  const pollTasks = React.useCallback(() => {
    if (!document.hidden && loadPendingRef.current === 0) load();
  }, [load]);
  // 首拉任务+分类,之后只轮询任务;deps 变化时重拉并重置计时(同原 effect)。
  usePolling(
    (_signal, immediate) => {
      if (immediate) {
        load();
        loadCategories();
      } else {
        pollTasks();
      }
    },
    POLL_MS,
    { immediate: true, deps: [load, loadCategories] },
  );
  React.useEffect(() => {
    document.addEventListener("visibilitychange", pollTasks);
    return () => document.removeEventListener("visibilitychange", pollTasks);
  }, [pollTasks]);

  const refreshCategoriesAndTasks = React.useCallback(() => {
    lastRef.current = "";
    loadCategories();
    load();
  }, [load, loadCategories]);

  const applyTaskCategoryMove = React.useCallback(
    (taskID: string, category: TaskCategory | null) => {
      setTasks((current) => {
        const next = current.map((task) =>
          task.id === taskID
            ? {
                ...task,
                category_id: category?.id,
                category_name: category?.name,
              }
            : task,
        );
        lastRef.current = JSON.stringify(next);
        return next;
      });
      loadCategories();
    },
    [loadCategories],
  );

  React.useEffect(() => {
    if (!categoriesLoaded) return;
    if (categoryFilter === "all" || categoryFilter === UNCATEGORIZED_VALUE) return;
    if (!categories.some((category) => String(category.id) === categoryFilter)) setCategoryFilter("all");
  }, [categories, categoriesLoaded, categoryFilter]);

  // 只在确有 running 任务时才每秒 tick——其余情况「运行时长」是静态值,空转的 tick 会白白
  // 重渲染整张表。
  const hasRunning = React.useMemo(() => tasks.some((t) => t.status === "running"), [tasks]);

  // tick every second so running tasks' 运行时长 counts up live.
  usePolling(() => setNowSec(Math.floor(Date.now() / 1000)), 1000, { enabled: hasRunning, immediate: true });

  const deleteTask = React.useCallback(
    async (id: string, options: DeleteTaskOptions) => {
      try {
        const result = await api.deleteTask(id, options);
        if (result.cleanup_warning) {
          toast.warning(
            liveT("taskUI.cleanupWarning", { summary: deleteSummary(result, liveT), message: result.cleanup_warning }),
          );
        } else {
          toast.success(deleteSummary(result, liveT));
        }
        load();
      } catch (e) {
        toast.error(liveT("taskUI.deleteError", { message: taskError(e, liveT) }));
        throw e;
      }
    },
    [load, liveT],
  );

  // controlTask 是行内暂停/继续:批量走 controlTasksBatch,单行走单任务接口,省去
  // 「先勾选再点批量」。清空 lastRef 让下一次轮询即使负载相同也照单接收,否则状态
  // 回写会被去重挡掉、按钮看起来没反应。
  const controlTask = React.useCallback(
    async (id: string, action: "pause" | "resume") => {
      try {
        const result = await api.controlTask(id, action);
        toast.success(
          action === "pause"
            ? liveT("taskUI.taskPaused", { id: id })
            : liveT("taskUI.taskResumed", { id: id, queue: result.queued ? liveT("taskUI.queueSuffix") : "" }),
        );
      } catch (e) {
        toast.error(
          liveT("taskUI.actionFailed", {
            action: action === "pause" ? liveT("taskUI.pause") : liveT("taskUI.resume"),
            message: taskError(e, liveT),
          }),
        );
      } finally {
        // 无论成败都刷新:失败多半是状态已变化,重新拉取才能让按钮回到正确形态。
        lastRef.current = "";
        load();
      }
    },
    [load, liveT],
  );

  const updateTaskRemark = React.useCallback(
    async (task: Task, remark: string) => {
      const updated = await api.updateTask(task.id, { remark });
      setTasks((current) =>
        current.map((entry) => (entry.id === task.id ? { ...entry, remark: updated.remark } : entry)),
      );
      lastRef.current = "";
      load();
    },
    [load],
  );

  const renameTask = React.useCallback(
    async (task: Task, name: string) => {
      try {
        await api.renameTask(task.id, name);
        toast.success(liveT("taskUI.taskRenamed", { id: task.id }));
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(liveT("taskUI.renameFailed", { message: taskError(error, liveT) }));
        throw error;
      }
    },
    [load, liveT],
  );

  const toggleTaskPinned = React.useCallback(
    async (task: Task) => {
      const pinned = taskIsPinned(task);
      try {
        await api.pinTask(task.id, !pinned);
        toast.success(
          pinned ? liveT("taskUI.taskUnpinned", { id: task.id }) : liveT("taskUI.taskPinned", { id: task.id }),
        );
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(
          liveT("taskUI.actionFailed", {
            action: pinned ? liveT("taskUI.unpin") : liveT("taskUI.pinAction"),
            message: taskError(error, liveT),
          }),
        );
        throw error;
      }
    },
    [load, liveT],
  );

  const toggleTaskGlobalAssets = React.useCallback(
    async (task: Task) => {
      const enabled = task.share_global_assets === true;
      try {
        const updated = await api.updateTask(task.id, {
          share_global_assets: !enabled,
        });
        setTasks((current) =>
          current.map((entry) =>
            entry.id === task.id ? { ...entry, share_global_assets: updated.share_global_assets } : entry,
          ),
        );
        toast.success(liveT(enabled ? "taskUI.globalAssetsDisabled" : "taskUI.globalAssetsEnabled", { id: task.id }));
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(liveT("taskUI.settingFailed", { message: taskError(error, liveT) }));
      }
    },
    [load, liveT],
  );

  const queueTaskArchive = React.useCallback(
    async (task: Task) => {
      try {
        await api.archiveTask(task.id);
        toast.success(liveT("taskUI.taskArchiveQueued", { id: task.id }));
        setActiveTab("archived");
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(liveT("taskUI.archiveError", { message: taskError(error, liveT) }));
        throw error;
      }
    },
    [load, liveT],
  );

  // deleteTasks 逐个删除所选任务:后端没有批量接口,且单次删除会连带清理资产/流量/文件,
  // 串行执行以免一次性打爆后端;成功的从选中集移除,失败的保留以便重试。
  const deleteTasks = React.useCallback(
    async (ids: string[], options: DeleteTaskOptions, onProgress: (done: number) => void) => {
      const total: DeleteCounts = {
        assets_deleted: 0,
        assets_detached: 0,
        traffic_deleted: 0,
        files_deleted: false,
        findings_deleted: 0,
        llm_records_deleted: 0,
      };
      const deleted: string[] = [];
      const failed: { id: string; message: string }[] = [];
      const warnings: string[] = [];

      for (const id of ids) {
        try {
          const r = await api.deleteTask(id, options);
          total.assets_deleted += r.assets_deleted;
          total.assets_detached += r.assets_detached;
          total.traffic_deleted += r.traffic_deleted;
          total.files_deleted = total.files_deleted || r.files_deleted;
          total.findings_deleted += r.findings_deleted;
          total.llm_records_deleted += r.llm_records_deleted;
          if (r.cleanup_warning) warnings.push(`#${id}：${r.cleanup_warning}`);
          deleted.push(id);
        } catch (e) {
          failed.push({ id, message: taskError(e, liveT) });
        }
        onProgress(deleted.length + failed.length);
      }

      if (deleted.length > 0) {
        setSelectedIds((prev) => {
          const next = new Set(prev);
          for (const id of deleted) next.delete(id);
          return next;
        });
        const details = deleteDetails(total, liveT);
        const summary =
          liveT("taskUI.deletedTasks", { count: deleted.length }) +
          (details.length > 0 ? `（${details.join(", ")}）` : "");
        if (warnings.length > 0) {
          toast.warning(liveT("taskUI.cleanupWarning", { summary: summary, message: warnings.join("; ") }));
        } else {
          toast.success(summary);
        }
      }
      if (failed.length > 0) {
        const head = failed
          .slice(0, 3)
          .map((f) => liveT("taskUI.itemError", { id: f.id, message: f.message }))
          .join("; ");
        toast.error(
          liveT("taskUI.deleteFailures", {
            count: failed.length,
            details: head,
            more: failed.length > 3 ? liveT("taskUI.andMore") : "",
          }),
        );
      }
      load();
    },
    [load, liveT],
  );

  const selectedTasks = React.useMemo(() => tasks.filter((task) => selectedIds.has(task.id)), [tasks, selectedIds]);
  const pausableTaskIDs = React.useMemo(
    () => selectedTasks.filter((task) => taskControlAction(task.status) === "pause").map((task) => task.id),
    [selectedTasks],
  );
  const resumableTaskIDs = React.useMemo(
    () => selectedTasks.filter((task) => taskControlAction(task.status) === "resume").map((task) => task.id),
    [selectedTasks],
  );
  const archivableTaskIDs = React.useMemo(
    () => selectedTasks.filter((task) => ARCHIVABLE_STATUSES.has(task.status) && !task.queued).map((task) => task.id),
    [selectedTasks],
  );

  const archiveSelectedTasks = React.useCallback(async () => {
    if (archivableTaskIDs.length === 0) return;
    const result = await api.archiveTasks(archivableTaskIDs);
    const succeeded = result.items.filter((item) => item.ok);
    const failed = result.items.filter((item) => !item.ok);
    if (succeeded.length > 0) toast.success(liveT("taskUI.tasksArchiveQueued", { count: succeeded.length }));
    if (failed.length > 0) {
      toast.error(
        liveT("taskUI.archiveFailures", {
          count: failed.length,
          details: failed
            .slice(0, 3)
            .map((item) =>
              liveT("taskUI.itemError", {
                id: item.id,
                message: item.error ? taskError(item.error, liveT) : liveT("taskUI.stateChanged"),
              }),
            )
            .join("; "),
        }),
      );
    }
    setSelectedIds(new Set());
    setActiveTab("archived");
    lastRef.current = "";
    load();
  }, [archivableTaskIDs, load, liveT]);

  const controlSelectedTasks = React.useCallback(
    async (action: "pause" | "resume", ids: string[]) => {
      if (ids.length === 0 || batchControlling) return;
      if (ids.length > 100) {
        toast.error(liveT("taskUI.batchLimit"));
        return;
      }
      setBatchControlling(action);
      try {
        const result = await api.controlTasksBatch(ids, action);
        const succeeded = result.items.filter((item) => item.ok);
        const failed = result.items.filter((item) => !item.ok);
        if (succeeded.length > 0) {
          toast.success(
            action === "pause"
              ? liveT("taskUI.tasksPaused", { count: succeeded.length })
              : liveT("taskUI.tasksResumed", {
                  count: succeeded.length,
                  queue: succeeded.some((item) => item.queued) ? liveT("taskUI.queueSome") : "",
                }),
          );
        }
        if (failed.length > 0) {
          const details = failed
            .slice(0, 3)
            .map((item) =>
              liveT("taskUI.itemError", { id: item.id, message: item.error || liveT("taskUI.stateChanged") }),
            )
            .join("; ");
          toast.error(
            liveT("taskUI.controlFailures", {
              count: failed.length,
              details: details,
              more: failed.length > 3 ? liveT("taskUI.andMore") : "",
            }),
          );
        }
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(
          liveT("taskUI.actionFailed", {
            action: action === "pause" ? liveT("taskUI.batchPause") : liveT("taskUI.batchResume"),
            message: taskError(error, liveT),
          }),
        );
      } finally {
        setBatchControlling(null);
      }
    },
    [batchControlling, load, liveT],
  );

  // 后端把整批分类写入放在一个事务里，所以失败项只可能是勾选后又被删掉的任务。
  const moveSelectedTasksCategory = React.useCallback(
    async (categoryID?: number) => {
      const ids = [...selectedIds];
      if (ids.length === 0 || movingCategory) return;
      if (ids.length > 100) {
        toast.error(liveT("taskUI.categoryBatchLimit"));
        return;
      }
      setMovingCategory(true);
      try {
        const result = await api.updateTasksCategory(ids, categoryID);
        const succeeded = result.items.filter((item) => item.ok);
        const failed = result.items.filter((item) => !item.ok);
        const target = result.category?.name ?? liveT("taskUI.uncategorized");
        if (succeeded.length > 0) {
          toast.success(liveT("taskUI.tasksMoved", { count: succeeded.length, category: target }));
          setSelectedIds(new Set());
        }
        if (failed.length > 0) {
          const details = failed
            .slice(0, 3)
            .map((item) =>
              liveT("taskUI.itemError", {
                id: item.id,
                message: item.error ? taskError(item.error, liveT) : liveT("taskUI.taskMissing"),
              }),
            )
            .join("; ");
          toast.error(
            liveT("taskUI.moveFailures", {
              count: failed.length,
              details: details,
              more: failed.length > 3 ? liveT("taskUI.andMore") : "",
            }),
          );
        }
        refreshCategoriesAndTasks();
      } catch (error) {
        toast.error(liveT("taskUI.categoryChangeFailed", { message: taskError(error, liveT) }));
      } finally {
        setMovingCategory(false);
      }
    },
    [movingCategory, refreshCategoriesAndTasks, selectedIds, liveT],
  );

  return (
    <Tabs value={activeTab} onValueChange={setActiveTab} className="gap-4">
      <TabsList className="mx-4 lg:mx-6">
        <TabsTrigger value="current">{translate("taskUI.currentTasks")}</TabsTrigger>
        <TabsTrigger value="archived">{translate("taskUI.archived")}</TabsTrigger>
      </TabsList>
      <TabsContent value="current">
        <Card>
          <CardContent className="flex flex-col gap-4 px-0 pt-6">
            <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6">
              <div className="relative w-full sm:max-w-xs">
                <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2" />
                <Input
                  placeholder={translate("taskUI.search")}
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  className="pl-8"
                />
                {query && (
                  <button
                    type="button"
                    onClick={() => setQuery("")}
                    aria-label={translate("taskUI.clearSearch")}
                    className="text-muted-foreground hover:text-foreground absolute top-1/2 right-2 -translate-y-1/2"
                  >
                    <XIcon className="size-4" />
                  </button>
                )}
              </div>
              <Select value={statusFilter} onValueChange={(v) => setStatusFilter(v as TaskStatus | "all")}>
                <SelectTrigger className="w-36">
                  <SelectValue placeholder={translate("taskUI.status")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="all">{translate("taskUI.allStates")}</SelectItem>
                    {STATUS_OPTIONS.map((s) => (
                      <SelectItem key={s.value} value={s.value}>
                        {translate(s.label)}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
              <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                <SelectTrigger className="w-40">
                  <SelectValue placeholder={translate("taskUI.category")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="all">{translate("taskUI.allCategories")}</SelectItem>
                    <SelectItem value={UNCATEGORIZED_VALUE}>{translate("taskUI.uncategorized")}</SelectItem>
                    {categories.map((category) => (
                      <SelectItem key={category.id} value={String(category.id)}>
                        {category.name}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
              <span className="text-muted-foreground text-xs tabular-nums">
                {translate("taskUI.filteredCount", { visible: total, total: allTotal })}
              </span>
              {selectedIds.size > 0 && (
                <>
                  <span className="text-xs tabular-nums">
                    {translate("taskUI.selectedCount", { count: selectedIds.size })}
                  </span>
                  <Button size="sm" variant="ghost" onClick={() => setSelectedIds(new Set())}>
                    {translate("taskUI.deselect")}
                  </Button>
                  {pausableTaskIDs.length > 0 && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={batchControlling !== null}
                      onClick={() => void controlSelectedTasks("pause", pausableTaskIDs)}
                    >
                      {batchControlling === "pause" ? (
                        <Spinner data-icon="inline-start" />
                      ) : (
                        <PauseIcon data-icon="inline-start" />
                      )}
                      {translate("taskUI.pause")}
                      {pausableTaskIDs.length}
                    </Button>
                  )}
                  {resumableTaskIDs.length > 0 && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={batchControlling !== null}
                      onClick={() => void controlSelectedTasks("resume", resumableTaskIDs)}
                    >
                      {batchControlling === "resume" ? (
                        <Spinner data-icon="inline-start" />
                      ) : (
                        <PlayIcon data-icon="inline-start" />
                      )}
                      {translate("taskUI.resume")}
                      {resumableTaskIDs.length}
                    </Button>
                  )}
                  {archivableTaskIDs.length > 0 && (
                    <ArchiveConfirmDialog
                      count={archivableTaskIDs.length}
                      onConfirm={archiveSelectedTasks}
                      trigger={
                        <Button size="sm" variant="outline">
                          <ArchiveIcon data-icon="inline-start" />
                          {translate("taskUI.archive")}
                          {archivableTaskIDs.length}
                        </Button>
                      }
                    />
                  )}
                  <MoveTasksCategoryDialog
                    categories={categories}
                    count={selectedIds.size}
                    moving={movingCategory}
                    onMove={moveSelectedTasksCategory}
                  />
                  <BulkDeleteTasksDialog ids={[...selectedIds]} onDelete={deleteTasks} />
                </>
              )}
              <TaskColumnsSettingsDialog visibleColumns={visibleColumns} onChange={setVisibleColumns} />
              <ConcurrencySettingsDialog />
              <CategoryManagementSheet
                categories={categories}
                tasks={tasks}
                onChanged={refreshCategoriesAndTasks}
                onTaskMoved={applyTaskCategoryMove}
              />
              <CreateTaskSheet
                tasks={tasks}
                categories={categories}
                onCreated={refreshCategoriesAndTasks}
                onCategoriesChanged={refreshCategoriesAndTasks}
              />
            </div>

            {allTotal === 0 && tasks.length === 0 ? (
              <div className="text-muted-foreground mx-4 flex items-center justify-center rounded-lg border border-dashed py-20 text-sm lg:mx-6">
                {translate("taskUI.empty")}
              </div>
            ) : tasks.length === 0 ? (
              <div className="text-muted-foreground mx-4 flex items-center justify-center rounded-lg border border-dashed py-20 text-sm lg:mx-6">
                {translate("taskUI.noMatches")}
              </div>
            ) : (
              <Table className="**:data-[slot='table-cell']:px-4 **:data-[slot='table-head']:px-4">
                <TableHeader className="[&_tr]:border-t">
                  <TableRow>
                    <TableHead className="w-10">
                      <Checkbox
                        checked={headerChecked}
                        onCheckedChange={(checked) => toggleSelectedPage(checked === true)}
                        aria-label={translate("taskUI.selectPage")}
                      />
                    </TableHead>
                    <SortableTaskHead
                      field="id"
                      label="ID"
                      activeField={sortField}
                      direction={sortDirection}
                      className="font-mono"
                      hidden={!visibleColumns.id}
                      onSort={sortTasksBy}
                    />
                    <TableHead className={cn(!visibleColumns.name && "hidden")}>{translate("taskUI.name")}</TableHead>
                    <TableHead className={cn("w-px", !visibleColumns.remark && "hidden")}>
                      {translate("taskUI.remark")}
                    </TableHead>
                    <TableHead className={cn(!visibleColumns.description && "hidden")}>
                      {translate("taskUI.description")}
                    </TableHead>
                    <TableHead className={cn(!visibleColumns.goal && "hidden")}>{translate("taskUI.goal")}</TableHead>
                    <SortableTaskHead
                      field="status"
                      label={translate("taskUI.status")}
                      hidden={!visibleColumns.status}
                      activeField={sortField}
                      direction={sortDirection}
                      onSort={sortTasksBy}
                    />
                    <TableHead className={cn("text-center", !visibleColumns.progress && "hidden")}>
                      {translate("taskUI.progress")}
                    </TableHead>
                    <TableHead className="text-center" title={translate("taskUI.findingSeverity")}>
                      {translate("taskUI.findings")}{" "}
                      <span className="text-muted-foreground font-normal">{translate("taskUI.severityShort")}</span>
                    </TableHead>
                    <TableHead className={cn("text-center", !visibleColumns.inFlight && "hidden")}>
                      {translate("taskUI.workers")}
                    </TableHead>
                    <SortableTaskHead
                      field="created"
                      label={translate("taskUI.createdAt")}
                      hidden={!visibleColumns.created}
                      activeField={sortField}
                      direction={sortDirection}
                      align="right"
                      onSort={sortTasksBy}
                    />
                    <SortableTaskHead
                      field="duration"
                      label={translate("taskUI.duration")}
                      hidden={!visibleColumns.duration}
                      activeField={sortField}
                      direction={sortDirection}
                      align="right"
                      onSort={sortTasksBy}
                    />
                    <TableHead className={cn("text-right", !visibleColumns.tokens && "hidden")}>Token</TableHead>
                    <TableHead className="sticky right-0 z-10 bg-card text-right shadow-[-1px_0_0_0_hsl(var(--border))]">
                      {translate("taskUI.actions")}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {paginated.map((task) => (
                    <TaskRow
                      key={task.id}
                      task={task}
                      // running 任务才吃 nowSec;其余行传 0 —— props 不变,memo 就能拦下每秒 tick
                      // 带来的整表重渲染,只让在跑的那几行走时长。
                      nowSec={task.status === "running" ? nowSec : 0}
                      onDelete={deleteTask}
                      onControl={controlTask}
                      onRename={renameTask}
                      onRemark={updateTaskRemark}
                      onTogglePinned={toggleTaskPinned}
                      onToggleGlobalAssets={toggleTaskGlobalAssets}
                      onArchive={queueTaskArchive}
                      onProxyUpdated={refreshCategoriesAndTasks}
                      selected={selectedIds.has(task.id)}
                      onSelectedChange={toggleSelected}
                      visibleColumns={visibleColumns}
                    />
                  ))}
                </TableBody>
              </Table>
            )}
            <TablePagination
              page={page}
              pageSize={pageSize}
              total={total}
              onPageChange={setPage}
              onPageSizeChange={(nextPageSize) => {
                setPageSize(nextPageSize);
                setPage(1);
              }}
            />
          </CardContent>
        </Card>
      </TabsContent>
      <TabsContent value="archived">
        <TaskArchivesPanel onChanged={load} />
      </TabsContent>
    </Tabs>
  );
}
