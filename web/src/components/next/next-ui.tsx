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
import { useUITranslation } from "@/i18n/use-ui-translation";
import { type NextTask, nextApi } from "@/lib/next-api";

export const NEXT_POLL_MS = 15000;

export function PageShell({ title, desc, children }: { title: string; desc: string; children: React.ReactNode }) {
  const { ui } = useUITranslation();
  return (
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h1 className="font-semibold text-xl">{title}</h1>
          <p className="text-muted-foreground text-sm">{desc}</p>
        </div>
        <span className="text-muted-foreground text-xs">
          {ui("next.autoRefresh", { seconds: NEXT_POLL_MS / 1000 })}
        </span>
      </div>
      {children}
      <p className="text-muted-foreground text-xs">{ui("next.footer")}</p>
    </div>
  );
}

export function HealthBadge({ name }: { name: string }) {
  const { ui } = useUITranslation();
  const [s, setS] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  useEffect(() => {
    let alive = true;
    const load = () => {
      if (document.hidden) return;
      nextApi
        .health(name)
        .then((h) => {
          if (!alive) return;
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
          if (alive) {
            setRunning(false);
            setS(ui("next.health.failed", { error: e instanceof Error ? e.message : String(e) }));
          }
        });
    };
    load();
    const t = setInterval(load, NEXT_POLL_MS);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [name, ui]);
  return <Badge variant={running ? "default" : "secondary"}>{s ?? ui("next.health.checking")}</Badge>;
}

export function InfoCard({ title, rows }: { title: string; rows: [string, string][] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{title}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-2">
        {rows.map(([k, v]) => (
          <div key={k} className="flex justify-between gap-4 text-sm">
            <span className="text-muted-foreground">{k}</span>
            <span className="text-right">{v}</span>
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
      variant={level === "critical" || level === "high" ? "destructive" : level === "medium" ? "default" : "secondary"}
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
  const reload = useCallback(() => {
    if (!hasData.current) setLoading(true);
    fnRef
      .current()
      .then((d) => {
        hasData.current = true;
        setData(d);
        setError(null);
        setUpdatedAt(Date.now());
      })
      .catch((e: unknown) => {
        if (!hasData.current) setData(null);
        setError(e instanceof Error ? e.message : String(e));
      })
      .finally(() => setLoading(false));
    // biome-ignore lint/correctness/useExhaustiveDependencies: deps 由调用方传入，fn 经 ref 读取
  }, deps);
  useEffect(() => {
    reload();
    if (!pollMs) return;
    const t = setInterval(() => {
      if (!document.hidden) reload();
    }, pollMs);
    return () => clearInterval(t);
  }, [reload, pollMs]);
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
      <div className="space-y-2 rounded-lg border border-destructive/50 p-4 text-sm">
        <p className="text-destructive">{ui("next.loadFailed", { error: query.error })}</p>
        <p className="text-muted-foreground">{ui("next.noPlaceholder")}</p>
        <Button size="sm" variant="outline" onClick={query.reload}>
          {ui("common.retry")}
        </Button>
      </div>
    );
  if (query.data === null) return <p className="text-muted-foreground text-sm">{ui("next.empty")}</p>;
  if (empty?.(query.data))
    return <p className="rounded-lg border p-4 text-muted-foreground text-sm">{emptyText ?? ui("next.empty")}</p>;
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
      className={`rounded-lg border p-3 text-sm ${failed ? "border-destructive/50 text-destructive" : "text-muted-foreground"}`}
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
    <section className="space-y-3 rounded-lg border p-4">
      <p className="font-medium text-sm">{title}</p>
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

// 创建任务表单（AI 控制中心 / 任务详情共用）：POST /api/next/tasks，成功回显后端任务 ID/状态。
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
      return ui("next.taskCreated", { id: task.id, state: task.state });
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
              <div key={a.id} className="flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm">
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
