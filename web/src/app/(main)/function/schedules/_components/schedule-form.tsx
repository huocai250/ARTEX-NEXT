"use client";

import * as React from "react";

import { Loader2, Search } from "lucide-react";

import { DateSelect } from "@/components/date-select";
import { normalizeProxyMode, ProxyRouteFields } from "@/components/proxy-route-selector";
import { TimeSelect } from "@/components/time-select";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import type { ScheduleInput } from "@/lib/api";
import { scheduleDisplay } from "@/lib/schedule-display";
import type { ProxyPoolEntry, Task } from "@/lib/types";

export function ScheduleForm({
  value,
  tasks,
  proxyPool,
  onSave,
  onCancel,
  saving,
}: {
  value: ScheduleInput;
  tasks: Task[];
  proxyPool: ProxyPoolEntry[];
  onSave: (v: ScheduleInput) => void;
  onCancel?: () => void;
  saving: boolean;
}) {
  const { t: translate, i18n, isEn } = useLiveTranslation();
  const { weekdays } = scheduleDisplay(translate, i18n.resolvedLanguage ?? "zh-CN");
  const [draft, setDraft] = React.useState(value);
  const [taskQuery, setTaskQuery] = React.useState("");
  const set = (patch: Partial<ScheduleInput>) => setDraft((v) => ({ ...v, ...patch }));
  const toggleTask = (id: number, checked: boolean) =>
    set({ task_ids: checked ? [...(draft.task_ids ?? []), id] : (draft.task_ids ?? []).filter((x) => x !== id) });
  const toggleDay = (day: number) =>
    set({
      weekdays: (draft.weekdays ?? []).includes(day)
        ? (draft.weekdays ?? []).filter((x) => x !== day)
        : [...(draft.weekdays ?? []), day].sort(),
    });
  const filteredTasks = React.useMemo(() => {
    const query = taskQuery.trim().toLowerCase();
    if (!query) return tasks;
    return tasks.filter((task) =>
      [String(task.id), task.name ?? "", task.description, task.goal].some((value) =>
        value.toLowerCase().includes(query),
      ),
    );
  }, [taskQuery, tasks]);
  let taskListContent: React.ReactNode;
  if (tasks.length === 0) {
    taskListContent = <span className="text-muted-foreground text-sm">{translate("schedule.noTasks")}</span>;
  } else if (filteredTasks.length === 0) {
    taskListContent = <span className="text-muted-foreground text-sm">{translate("schedule.noMatchingTasks")}</span>;
  } else {
    taskListContent = filteredTasks.map((task) => (
      <div key={task.id} className="flex items-center gap-2 py-1 text-sm">
        <Checkbox
          id={`schedule-task-${task.id}`}
          checked={(draft.task_ids ?? []).includes(Number(task.numeric_id ?? task.id))}
          onCheckedChange={(v) => toggleTask(Number(task.numeric_id ?? task.id), !!v)}
        />
        <Label htmlFor={`schedule-task-${task.id}`} className="truncate">
          #{task.id} {task.name || task.description}
        </Label>
      </div>
    ));
  }
  return (
    <div className="grid gap-4">
      <div className="grid gap-2">
        <Label>{translate("schedule.name")}</Label>
        <Input
          value={draft.name}
          onChange={(e) => set({ name: e.target.value })}
          placeholder={translate("schedule.nameExample")}
        />
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="grid gap-2">
          <Label>{translate("schedule.rule")}</Label>
          <Select
            value={draft.schedule_type}
            onValueChange={(value) => set({ schedule_type: value as ScheduleInput["schedule_type"] })}
          >
            <SelectTrigger className="h-10 w-full bg-background">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="weekly">{translate("schedule.weekly")}</SelectItem>
              <SelectItem value="once">{translate("schedule.once")}</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-2">
          <Label>{translate("schedule.timezone")}</Label>
          <Select
            value={draft.timezone_mode}
            onValueChange={(value) => set({ timezone_mode: value as ScheduleInput["timezone_mode"] })}
          >
            <SelectTrigger className="h-10 w-full bg-background">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="beijing">{translate("schedule.beijing")}</SelectItem>
              <SelectItem value="system">{translate("schedule.systemTimezone")}</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>
      {draft.schedule_type === "once" ? (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="grid gap-2">
            <Label>{translate("schedule.startDate")}</Label>
            <DateSelect
              value={draft.run_date ?? ""}
              onValueChange={(value) => set({ run_date: value })}
              aria-label={translate("schedule.startDate")}
            />
          </div>
          <div className="grid gap-2">
            <Label>{translate("schedule.endDateOptional")}</Label>
            <DateSelect
              value={draft.end_date ?? ""}
              onValueChange={(value) => set({ end_date: value })}
              optional
              placeholder={translate("schedule.noEndDate")}
              aria-label={translate("schedule.endDateAccessible")}
            />
          </div>
        </div>
      ) : (
        <div className="grid gap-2">
          <Label>{translate("schedule.weekdays")}</Label>
          <div className="flex flex-wrap gap-3">
            {weekdays.map((label, index) => (
              <div key={label} className="flex items-center gap-2 text-sm">
                <Checkbox
                  id={`schedule-weekday-${index + 1}`}
                  checked={(draft.weekdays ?? []).includes(index + 1)}
                  onCheckedChange={() => toggleDay(index + 1)}
                />
                <Label htmlFor={`schedule-weekday-${index + 1}`}>{label}</Label>
              </div>
            ))}
          </div>
        </div>
      )}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="grid gap-2">
          <Label>{translate("schedule.startTime")}</Label>
          <TimeSelect
            value={draft.start_time}
            onValueChange={(value) => set({ start_time: value })}
            aria-label={translate("schedule.startTime")}
          />
        </div>
        <div className="grid gap-2">
          <Label>{translate("schedule.endTimeOptional")}</Label>
          <TimeSelect
            value={draft.end_time ?? ""}
            onValueChange={(value) => set({ end_time: value })}
            optional
            aria-label={translate("schedule.endTimeAccessible")}
          />
        </div>
      </div>
      <p className="text-muted-foreground text-xs">{translate("schedule.windowHelp")}</p>
      <div className="flex items-center gap-2 text-sm">
        <Checkbox
          id="schedule-start-immediately"
          checked={draft.start_immediately}
          onCheckedChange={(v) => set({ start_immediately: !!v })}
        />
        <Label htmlFor="schedule-start-immediately">{translate("schedule.startImmediately")}</Label>
      </div>
      <div className="grid gap-2">
        <Label>{translate("schedule.proxy")}</Label>
        <ProxyRouteFields
          value={{
            mode: normalizeProxyMode(draft.proxy_mode),
            proxy_pool_id: draft.proxy_pool_id ?? "",
            proxy_url: draft.proxy_url ?? "",
          }}
          onChange={(next) =>
            set({
              proxy_mode: next.mode,
              proxy_pool_id: next.proxy_pool_id,
              proxy_url: next.proxy_url,
            })
          }
          proxyPool={proxyPool}
          inheritLabel={translate("schedule.proxyInherit")}
          idPrefix="schedule-proxy"
        />
        <p className="text-muted-foreground text-xs">{translate("schedule.proxyHelp")}</p>
      </div>
      <div className="grid gap-2">
        <div className="flex items-center justify-between gap-3">
          <Label>{translate("schedule.boundTasks")}</Label>
          <span className="text-muted-foreground text-xs">
            {translate("schedule.selectedTasks", { count: (draft.task_ids ?? []).length })}
          </span>
        </div>
        <div className="relative">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={taskQuery}
            onChange={(event) => setTaskQuery(event.target.value)}
            placeholder={translate("schedule.searchTasks")}
            className="h-9 pl-8"
          />
        </div>
        <div className="max-h-40 overflow-auto rounded border p-2">{taskListContent}</div>
      </div>
      <div className="flex justify-end gap-2">
        <Button variant="outline" onClick={onCancel}>
          {translate("schedule.cancel")}
        </Button>
        <Button disabled={saving} onClick={() => onSave(draft)}>
          {saving && <Loader2 className="animate-spin" data-icon="inline-start" />}
          {translate("schedule.save")}
        </Button>
      </div>
    </div>
  );
}
