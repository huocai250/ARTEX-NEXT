"use client";

import * as React from "react";

import Link from "next/link";

import {
  GlobeIcon,
  GlobeOffIcon,
  Loader2Icon,
  PauseIcon,
  PencilIcon,
  PinIcon,
  PinOffIcon,
  PlayIcon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import type { Task } from "@/lib/types";

import { TaskActionTooltip } from "./task-action-tooltip";
import { taskControlAction, taskIsPinned } from "./task-shared";

export function TaskNameEditor({
  task,
  onRename,
}: {
  task: Task;
  onRename: (task: Task, name: string) => Promise<void>;
}) {
  const { t: translate } = useLiveTranslation();
  const [editing, setEditing] = React.useState(false);
  const [name, setName] = React.useState(task.name ?? "");
  const [saving, setSaving] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement>(null);
  const cancelOnBlurRef = React.useRef(false);

  React.useEffect(() => {
    if (!editing) setName(task.name ?? "");
  }, [editing, task.name]);

  async function finishEditing() {
    if (cancelOnBlurRef.current) {
      cancelOnBlurRef.current = false;
      setName(task.name ?? "");
      setEditing(false);
      return;
    }

    const next = name.trim();
    if (!next || next === task.name?.trim()) {
      setName(task.name ?? "");
      setEditing(false);
      return;
    }

    setSaving(true);
    try {
      await onRename(task, next);
      setEditing(false);
    } catch {
      requestAnimationFrame(() => inputRef.current?.focus());
    } finally {
      setSaving(false);
    }
  }

  if (editing) {
    return (
      <div className="flex min-w-0 items-center gap-1">
        <Input
          ref={inputRef}
          value={name}
          maxLength={200}
          autoFocus
          disabled={saving}
          aria-label={translate("taskUI.taskNameLabel", { id: task.id })}
          className="h-7 min-w-28 max-w-48 px-2 font-medium"
          onFocus={(event) => event.currentTarget.select()}
          onChange={(event) => setName(event.target.value)}
          onBlur={() => void finishEditing()}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              event.preventDefault();
              event.currentTarget.blur();
            } else if (event.key === "Escape") {
              event.preventDefault();
              cancelOnBlurRef.current = true;
              event.currentTarget.blur();
            }
          }}
        />
        {saving && <Spinner className="shrink-0" />}
      </div>
    );
  }

  return (
    <div className="flex min-w-0 items-center gap-1">
      <Link
        href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
        className="min-w-0 truncate rounded-sm hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        title={task.name?.trim() ? task.name : task.description}
      >
        {task.name?.trim() ? task.name : <span className="text-muted-foreground">{translate("taskUI.untitled")}</span>}
      </Link>
      <TaskActionTooltip label={translate("taskUI.rename")} description={translate("taskUI.renameHelp")}>
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          className="shrink-0 opacity-100 transition-opacity [@media(hover:hover)]:opacity-0 [@media(hover:hover)]:group-focus-within:opacity-100 [@media(hover:hover)]:group-hover:opacity-100"
          aria-label={translate("taskUI.renameTaskId", { id: task.id })}
          onClick={() => {
            setName(task.name ?? "");
            setEditing(true);
          }}
        >
          <PencilIcon />
        </Button>
      </TaskActionTooltip>
    </div>
  );
}

export function taskPinIcon(pinning: boolean, pinned: boolean) {
  if (pinning) return <Spinner />;
  if (pinned) return <PinOffIcon />;
  return <PinIcon />;
}

export function TaskPinAction({ task, onTogglePinned }: { task: Task; onTogglePinned: (task: Task) => Promise<void> }) {
  const { t: translate } = useLiveTranslation();
  const [pinning, setPinning] = React.useState(false);
  const pinned = taskIsPinned(task);

  return (
    <TaskActionTooltip
      label={pinned ? translate("taskUI.unpin") : translate("taskUI.pin")}
      description={pinned ? translate("taskUI.unpinHelp") : translate("taskUI.pinHelp")}
      disabled={pinning}
    >
      <Button
        type="button"
        variant="ghost"
        size="icon"
        disabled={pinning}
        aria-label={
          pinned ? translate("taskUI.unpinTaskId", { id: task.id }) : translate("taskUI.pinTaskId", { id: task.id })
        }
        onClick={async () => {
          setPinning(true);
          try {
            await onTogglePinned(task);
          } finally {
            setPinning(false);
          }
        }}
      >
        {taskPinIcon(pinning, pinned)}
      </Button>
    </TaskActionTooltip>
  );
}

export function taskGlobalAssetsIcon(saving: boolean, enabled: boolean) {
  if (saving) return <Loader2Icon className="animate-spin" />;
  if (enabled) return <GlobeIcon />;
  return <GlobeOffIcon />;
}

export function TaskGlobalAssetsAction({ task, onToggle }: { task: Task; onToggle: (task: Task) => Promise<void> }) {
  const { t: translate } = useLiveTranslation();
  const [saving, setSaving] = React.useState(false);
  const enabled = task.share_global_assets === true;
  const label = translate("taskUI.shareStateLabel", {
    state: enabled ? translate("taskUI.shareOnLabel") : translate("taskUI.shareOffLabel"),
  });
  return (
    <Tooltip delayDuration={200}>
      <TooltipTrigger asChild>
        <Button
          size="icon"
          variant="ghost"
          aria-label={label}
          aria-pressed={enabled}
          aria-busy={saving}
          className={enabled ? "text-foreground" : "text-muted-foreground"}
          disabled={saving}
          onClick={async () => {
            setSaving(true);
            try {
              await onToggle(task);
            } finally {
              setSaving(false);
            }
          }}
        >
          {taskGlobalAssetsIcon(saving, enabled)}
        </Button>
      </TooltipTrigger>
      <TooltipContent side="top" sideOffset={6} className="block max-w-64 space-y-1 text-left leading-relaxed">
        <p className="font-medium">{translate(enabled ? "taskUI.sharingOn" : "taskUI.sharingOff")}</p>
        <p>{translate("taskUI.shareHelp")}</p>
        <p className="opacity-75">{enabled ? translate("taskUI.stopSharing") : translate("taskUI.startSharing")}</p>
      </TooltipContent>
    </Tooltip>
  );
}

// 三态图标分开写而非嵌套三元:仓库 Biome 基线禁 noNestedTernary。
export function taskControlIcon(pending: boolean, action: "pause" | "resume" | null) {
  if (pending) return <Loader2Icon className="animate-spin" />;
  if (action === "resume") return <PlayIcon />;
  return <PauseIcon />;
}

// TaskControlButton 是行内的暂停/继续开关。终态任务渲染为 disabled 而不是隐藏,
// 这样各行操作列宽度一致,按钮位置不会随状态跳动。
export function TaskControlButton({
  task,
  onControl,
}: {
  task: Task;
  onControl: (id: string, action: "pause" | "resume") => Promise<void>;
}) {
  const { t: translate } = useLiveTranslation();
  const [pending, setPending] = React.useState(false);
  const action = taskControlAction(task.status);
  const label = action === "resume" ? translate("taskUI.resumeTask") : translate("taskUI.pauseTask");
  let description = translate("taskUI.pauseHelp");
  if (action === "resume") description = translate("taskUI.resumeHelp");
  if (!action) description = translate("taskUI.controlUnavailable");
  return (
    <TaskActionTooltip label={label} description={description} disabled={!action || pending}>
      <Button
        size="icon"
        variant="ghost"
        aria-label={label}
        disabled={!action || pending}
        onClick={async () => {
          if (!action) return;
          setPending(true);
          try {
            await onControl(task.id, action);
          } finally {
            setPending(false);
          }
        }}
      >
        {taskControlIcon(pending, action)}
      </Button>
    </TaskActionTooltip>
  );
}
