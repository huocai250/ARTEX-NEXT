"use client";
// ARTEX NEXT 共享 UI。作者：火柴(huocai250)。参考 ARTEX / ARTEX-Pro，AGPL-3.0。
// 数据一律来自 /api/next/* 真实查询/写操作；失败显示明确错误，空数据显示空状态，不编造、不假成功。
// 文案走 i18n（next.*），查询默认轮询实时刷新（页面隐藏时暂停）。
import { useCallback, useEffect, useRef, useState } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { usePolling } from "@/hooks/use-polling";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { type NextTask, nextApi } from "@/lib/next-api";
import { createLatestRequestGate, type LatestRequestGate } from "@/lib/next-query-gate";

export const NEXT_POLL_MS = 15000;

export function PageShell({ title, desc, children }: { title: string; desc: string; children: React.ReactNode }) {
  const { ui } = useUITranslation();
  return (
    <div className="mx-auto w-full max-w-[1400px] space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="font-semibold text-2xl tracking-tight">{title}</h1>
          <p className="max-w-2xl text-muted-foreground text-sm leading-relaxed">{desc}</p>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-card px-2.5 py-1 text-muted-foreground text-xs shadow-xs">
          <span className="size-1.5 animate-pulse rounded-full bg-emerald-500" />
          {ui("next.autoRefresh", { seconds: NEXT_POLL_MS / 1000 })}
        </span>
      </div>
      {children}
    </div>
  );
}

export function HealthBadge({ name }: { name: string }) {
  const { ui } = useUITranslation();
  const [s, setS] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const loadHealth = useCallback(
    (signal: AbortSignal) => {
      if (document.hidden) return;
      nextApi
        .health(name)
        .then((h) => {
          if (signal.aborted) return;
          setRunning(h.ok && h.enabled !== false);
          setS(
            h.ok
              ? h.enabled === false
                ? ui("next.health.registeredOff")
                : ui("next.health.running")
              : ui("next.health.down"),
          );
        })
        .catch((e: unknown) => {
          if (!signal.aborted) {
            setRunning(false);
            setS(ui("next.health.failed", { error: e instanceof Error ? e.message : String(e) }));
          }
        });
    },
    [name, ui],
  );
  usePolling(loadHealth, NEXT_POLL_MS, { immediate: true, deps: [name, ui] });
  return (
    <Badge
      variant="outline"
      className={
        running
          ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
          : "border-border bg-muted/60 text-muted-foreground"
      }
    >
      <span
        className={`size-1.5 rounded-full ${running ? "animate-pulse bg-emerald-500" : "bg-muted-foreground/50"}`}
      />
      {s ?? ui("next.health.checking")}
    </Badge>
  );
}

export function InfoCard({ title, rows }: { title: string; rows: [string, string][] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{title}</CardTitle>
      </CardHeader>
      <CardContent className="divide-y divide-border/60">
        {rows.map(([k, v]) => (
          <div key={k} className="flex justify-between gap-4 py-2 text-sm first:pt-0 last:pb-0">
            <span className="text-muted-foreground">{k}</span>
            <span className="text-right font-medium tabular-nums">{v}</span>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

// 风险徽标：一律显示等级文字（严重/高危/中危/低危/信息），不显示数字。
// 后端可能返回字符串等级（critical/HIGH/高危…）或数字（0=信息…4=严重，字符串数字同理）。
const RISK_BY_NUMBER = ["info", "low", "medium", "high", "critical"] as const;
export function normalizeRisk(
  risk: string | number | undefined | null,
): (typeof RISK_BY_NUMBER)[number] | "none" | "unknown" {
  if (risk === undefined || risk === null || risk === "") return "unknown";
  if (typeof risk === "number" || /^\d+$/.test(String(risk).trim())) {
    const n = Number(risk);
    return RISK_BY_NUMBER[Math.max(0, Math.min(4, n))] ?? "unknown";
  }
  const s = String(risk).trim().toLowerCase();
  if (["critical", "severe", "严重", "p0"].includes(s)) return "critical";
  if (["high", "高危", "高", "p1"].includes(s)) return "high";
  if (["medium", "moderate", "中危", "中", "p2"].includes(s)) return "medium";
  if (["low", "低危", "低", "p3"].includes(s)) return "low";
  if (["info", "informational", "信息", "提示", "p4"].includes(s)) return "info";
  if (["none", "无", "无风险"].includes(s)) return "none";
  return "unknown";
}

export function RiskBadge({ risk, prefix }: { risk: string | number | undefined | null; prefix?: string }) {
  const { ui } = useUITranslation();
  const level = normalizeRisk(risk);
  const label = ui(`next.risk.${level}`);
  return (
    <Badge
      variant="outline"
      className={
        level === "critical"
          ? "border-rose-500/40 bg-rose-500/10 font-semibold text-rose-600 dark:text-rose-400"
          : level === "high"
            ? "border-red-500/40 bg-red-500/10 font-semibold text-red-600 dark:text-red-400"
            : level === "medium"
              ? "border-amber-500/40 bg-amber-500/10 font-semibold text-amber-600 dark:text-amber-400"
              : level === "low"
                ? "border-sky-500/40 bg-sky-500/10 text-sky-600 dark:text-sky-400"
                : "border-border bg-muted/60 text-muted-foreground"
      }
    >
      {prefix ? `${prefix} ${label}` : label}
    </Badge>
  );
}

export interface QueryResult<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  updatedAt: number | null;
  reload: () => void;
}

// 通用查询 hook：挂载即 fetch + 定时轮询（默认 15s，页面隐藏暂停，pollMs=0 关闭）。
// 轮询失败保留上一份数据并记录错误，不降级假数据。
export function useNextQuery<T>(
  fn: () => Promise<T>,
  deps: unknown[] = [],
  pollMs: number = NEXT_POLL_MS,
): QueryResult<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const hasData = useRef(false);
  const gateRef = useRef<LatestRequestGate | null>(null);
  if (!gateRef.current) gateRef.current = createLatestRequestGate();
  const reload = useCallback(() => {
    const isCurrent = gateRef.current!.begin();
    if (!hasData.current) setLoading(true);
    fnRef
      .current()
      .then((d) => {
        if (!isCurrent()) return;
        hasData.current = true;
        setData(d);
        setError(null);
        setUpdatedAt(Date.now());
      })
      .catch((e: unknown) => {
        if (!isCurrent()) return;
        if (!hasData.current) setData(null);
        setError(e instanceof Error ? e.message : String(e));
      })
      .finally(() => {
        if (isCurrent()) setLoading(false);
      });
    // biome-ignore lint/correctness/useExhaustiveDependencies: deps 由调用方传入，fn 经 ref 读取
  }, deps);
  // deps 改变时立即丢弃旧查询的状态，避免把上一任务/上一端点的数据当成新查询结果。
  // 卸载时 invalidate，使尚未返回的请求不再提交状态。
  useEffect(() => {
    gateRef.current?.invalidate();
    hasData.current = false;
    setData(null);
    setError(null);
    setUpdatedAt(null);
    setLoading(true);
    return () => gateRef.current?.invalidate();
  }, [reload]);
  // pollMs=0 时只首拉不轮询(immediateWhenDisabled);tick 时页面隐藏暂停。
  usePolling(
    (_signal, immediate) => {
      if (immediate || !document.hidden) reload();
    },
    pollMs || null,
    { immediate: true, immediateWhenDisabled: true, deps: [reload] },
  );
  return { data, error, loading, updatedAt, reload };
}

export function QueryState<T>({
  query,
  empty,
  emptyText,
  children,
}: {
  query: QueryResult<T>;
  empty?: (data: T) => boolean;
  emptyText?: string;
  children: (data: T) => React.ReactNode;
}) {
  const { ui } = useUITranslation();
  if (query.loading && query.data === null)
    return <p className="text-muted-foreground text-sm">{ui("next.loading")}</p>;
  if (query.error && query.data === null)
    return (
      <div className="space-y-2 rounded-2xl border border-destructive/40 bg-destructive/5 p-5 text-sm">
        <p className="text-destructive">{ui("next.loadFailed", { error: query.error })}</p>
        <p className="text-muted-foreground">{ui("next.noPlaceholder")}</p>
        <Button size="sm" variant="outline" onClick={query.reload}>
          {ui("common.retry")}
        </Button>
      </div>
    );
  if (query.data === null) return <p className="text-muted-foreground text-sm">{ui("next.empty")}</p>;
  if (empty?.(query.data))
    return (
      <p className="rounded-2xl border border-dashed border-border bg-muted/30 px-4 py-8 text-center text-muted-foreground text-sm">
        {emptyText ?? ui("next.empty")}
      </p>
    );
  return (
    <>
      {query.error ? <p className="text-destructive text-xs">{ui("next.loadFailed", { error: query.error })}</p> : null}
      {children(query.data)}
    </>
  );
}

// 写操作状态：busy / 成功文案 / 失败文案。成功只在后端返回后设置，不假成功。
export function useAction() {
  const { ui } = useUITranslation();
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [failed, setFailed] = useState(false);
  const run = useCallback(
    async (fn: () => Promise<string>, confirm = false): Promise<boolean> => {
      if (confirm && !window.confirm(ui("next.action.confirm"))) return false;
      setBusy(true);
      setMsg("");
      setFailed(false);
      try {
        setMsg(await fn());
        return true;
      } catch (e) {
        setFailed(true);
        setMsg(ui("next.action.failed", { error: e instanceof Error ? e.message : String(e) }));
        return false;
      } finally {
        setBusy(false);
      }
    },
    [ui],
  );
  const note = msg ? (
    <p
      className={`rounded-xl border px-3.5 py-2.5 text-sm ${failed ? "border-destructive/40 bg-destructive/5 text-destructive" : "border-emerald-500/30 bg-emerald-500/5 text-foreground"}`}
    >
      {msg}
    </p>
  ) : null;
  return { busy, msg, failed, run, note, setMsg, setFailed };
}

export function ActionPanel({
  title,
  children,
  note,
}: {
  title: string;
  children: React.ReactNode;
  note?: React.ReactNode;
}) {
  return (
    <section className="space-y-4 rounded-2xl bg-card p-5 shadow-[0_1px_2px_rgb(15_23_42/0.05),0_4px_16px_-8px_rgb(15_23_42/0.12)] ring-1 ring-foreground/8 dark:shadow-none dark:ring-white/10">
      <p className="font-semibold text-sm tracking-tight">{title}</p>
      {children}
      {note}
    </section>
  );
}

export function TextField({
  label,
  value,
  onChange,
  placeholder,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
}) {
  return (
    <div className="space-y-1">
      <Label>{label}</Label>
      <Input value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} autoComplete="off" />
    </div>
  );
}

// 创建任务表单（AI 控制中心 / 任务详情共用）：POST /api/next/tasks，再启动任务；
// 后端默认随即在后台运行自动闭环，这里如实显示是否已自动启动。
export function CreateTaskForm({ onCreated }: { onCreated?: (task: NextTask) => void }) {
  const { ui } = useUITranslation();
  const action = useAction();
  const [title, setTitle] = useState("");
  const [target, setTarget] = useState("");
  const [scope, setScope] = useState("");
  const [goal, setGoal] = useState("");
  const [subject, setSubject] = useState("");
  const [record, setRecord] = useState("");
  const [projectId, setProjectId] = useState("");
  async function submit() {
    if (!title.trim()) {
      action.setFailed(true);
      action.setMsg(ui("next.titleRequired"));
      return;
    }
    await action.run(async () => {
      const task = await nextApi.createTask({ title, target, scope, goal, subject, record, projectId });
      onCreated?.(task);
      return task.auto_started
        ? ui("next.taskCreatedAuto", { id: task.id, state: task.state })
        : ui("next.taskCreated", { id: task.id, state: task.state });
    });
  }
  return (
    <ActionPanel title={ui("next.createTaskTitle")} note={action.note}>
      <div className="grid gap-3 md:grid-cols-2">
        <TextField label={ui("next.field.title")} value={title} onChange={setTitle} />
        <TextField label={ui("next.field.target")} value={target} onChange={setTarget} />
        <TextField label={ui("next.field.scope")} value={scope} onChange={setScope} />
        <TextField label={ui("next.field.goal")} value={goal} onChange={setGoal} />
        <TextField label={ui("next.field.subject")} value={subject} onChange={setSubject} />
        <TextField label={ui("next.field.record")} value={record} onChange={setRecord} />
        <TextField label={ui("next.field.projectId")} value={projectId} onChange={setProjectId} />
      </div>
      <Button onClick={submit} disabled={action.busy}>
        {action.busy ? ui("next.action.running") : ui("next.createTask")}
      </Button>
    </ActionPanel>
  );
}

// 审批批准/拒绝按钮（参谋建议 / 审批队列 / 任务详情共用）。
export function ApprovalButtons({ id, onDone }: { id: string; onDone?: () => void }) {
  const { ui } = useUITranslation();
  const action = useAction();
  const [note, setNote] = useState("");
  async function decide(approve: boolean) {
    const ok = await action.run(async () => {
      const r = approve ? await nextApi.approve(id, note) : await nextApi.reject(id, note);
      return ui("next.action.done", { status: r.status });
    }, true);
    if (ok) onDone?.();
  }
  return (
    <span className="flex flex-wrap items-center gap-2">
      <Input
        className="h-8 w-40"
        value={note}
        onChange={(e) => setNote(e.target.value)}
        placeholder={ui("next.field.note")}
        autoComplete="off"
      />
      <Button size="sm" disabled={action.busy} onClick={() => decide(true)}>
        {ui("next.approve")}
      </Button>
      <Button size="sm" variant="destructive" disabled={action.busy} onClick={() => decide(false)}>
        {ui("next.reject")}
      </Button>
      {action.msg ? (
        <span className={`text-xs ${action.failed ? "text-destructive" : "text-muted-foreground"}`}>{action.msg}</span>
      ) : null}
    </span>
  );
}

// 审批队列（GET /api/next/approvals?status=pending），批准/拒绝后自动刷新。
export function ApprovalQueue({ taskId = "" }: { taskId?: string }) {
  const { ui } = useUITranslation();
  const approvals = useNextQuery(() => nextApi.approvals(taskId), [taskId]);
  return (
    <ActionPanel title={ui("next.approvalsTitle")}>
      <QueryState query={approvals} empty={(d) => d.approvals.length === 0} emptyText={ui("next.approvalsEmpty")}>
        {(d) => (
          <div className="space-y-2">
            {d.approvals.map((a) => (
              <div
                key={a.id}
                className="flex flex-wrap items-center gap-2 rounded-xl border border-border bg-muted/30 p-3.5 text-sm transition-colors hover:bg-muted/50"
              >
                <span className="font-medium">{a.tool || a.id}</span>
                {a.target ? <Badge variant="outline">{a.target}</Badge> : null}
                {a.risk ? <RiskBadge risk={a.risk} /> : null}
                <Badge>{a.status}</Badge>
                {a.reason ? <span className="text-muted-foreground text-xs">{a.reason}</span> : null}
                <span className="ml-auto">
                  <ApprovalButtons id={a.id} onDone={approvals.reload} />
                </span>
              </div>
            ))}
          </div>
        )}
      </QueryState>
    </ActionPanel>
  );
}
