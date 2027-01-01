"use client";
// 任务详情（NEXT 增强）。作者：火柴(huocai250)。按提示词 16.7 展示任务信息、AI 决策、
// 工具调用、原始输出、执行日志、证据、失败原因、后续任务（真实执行状态）。
// 写操作：创建任务（POST /api/next/tasks，默认随后自动启动后台闭环）、恢复暂停任务。
// 后台推进中时静默刷新任务、自动推进状态和工具审计；人工查询/续跑仍保留。
import { useEffect, useRef, useState } from "react";

import { CreateTaskForm, InfoCard, PageShell, QueryState, RiskBadge, useNextQuery } from "@/components/next/next-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { type AdviceRecord, type NextTask, nextApi, type ToolExecution } from "@/lib/next-api";

interface TaskDetail {
  task: NextTask;
  advice: AdviceRecord[];
  executions: ToolExecution[];
  followups: unknown[];
  followupError: string;
}

const AUTOMATION_STATUS_KEYS: Record<string, string> = {
  queued: "next.task.automationQueued",
  paused: "next.task.automationPaused",
  running: "next.task.automationRunning",
  achieved: "next.task.automationAchieved",
  incomplete: "next.task.automationIncomplete",
  failed: "next.task.automationFailed",
  cancelled: "next.task.automationCancelled",
  stopped: "next.task.automationStopped",
  already_running: "next.task.automationAlreadyRunning",
};

export default function Page() {
  const { ui } = useUITranslation();
  const [taskId, setTaskId] = useState("");
  const [detail, setDetail] = useState<TaskDetail | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [resuming, setResuming] = useState(false);
  const [busyTaskId, setBusyTaskId] = useState("");
  const [busyControl, setBusyControl] = useState(false);
  const migrations = useNextQuery(() => nextApi.migrations());
  const taskList = useNextQuery(() => nextApi.tasks());
  const control = useNextQuery(() => nextApi.automationControl());

  // quiet=true 用于后台状态刷新：不清空正在查看的详情，也不让瞬时网络错误覆盖已有结果。
  async function load(idOverride?: string, quiet = false) {
    const id = (idOverride ?? taskId).trim();
    if (!id) {
      setError(ui("next.taskIdRequired"));
      return;
    }
    if (!quiet) {
      setLoading(true);
      setError("");
    }
    try {
      const [task, advice, executions] = await Promise.all([
        nextApi.task(id),
        nextApi.advice(id),
        nextApi.executions(id),
      ]);
      let followups: unknown[] = [];
      let followupError = "";
      try {
        followups = (await nextApi.followupChain(id)).tasks;
      } catch (e) {
        followupError = e instanceof Error ? e.message : String(e);
      }
      setDetail({ task, advice: advice.records, executions: executions.executions, followups, followupError });
      if (quiet) setError("");
    } catch (e) {
      if (!quiet) {
        setDetail(null);
        setError(e instanceof Error ? e.message : String(e));
      }
    } finally {
      if (!quiet) setLoading(false);
    }
  }

  const loadRef = useRef(load);
  loadRef.current = load;
  const liveTaskId =
    ["queued", "running"].includes(detail?.task.automation?.status ?? "") && detail?.task.id === taskId.trim()
      ? detail.task.id
      : "";
  useEffect(() => {
    if (!liveTaskId) return;
    const timer = window.setInterval(() => {
      void loadRef.current(liveTaskId, true);
    }, 3000);
    return () => window.clearInterval(timer);
  }, [liveTaskId]);

  async function resume(id: string) {
    setResuming(true);
    setError("");
    try {
      const target = detail?.task.id === id ? detail.task : taskList.data?.tasks.find((t) => t.id === id);
      if (target?.automation?.status === "paused") await nextApi.resumeTask(id);
      else await nextApi.startTask(id);
      setTaskId(id);
      await load(id, true);
      void taskList.reload();
      void control.reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setResuming(false);
    }
  }

  async function pause(id: string) {
    setBusyTaskId(id);
    setError("");
    try {
      await nextApi.pauseTask(id);
      setTaskId(id);
      await load(id, true);
      void taskList.reload();
      void control.reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyTaskId("");
    }
  }

  async function switchGlobal(action: "stop_all" | "resume_all") {
    const prompt = action === "stop_all" ? ui("next.task.globalStopConfirm") : ui("next.task.globalResumeConfirm");
    if (!window.confirm(prompt)) return;
    setBusyControl(true);
    setError("");
    try {
      await nextApi.setAutomationControl(action);
      await control.reload();
      await taskList.reload();
      if (detail?.task.id === taskId.trim()) await load(detail.task.id, true);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyControl(false);
    }
  }

  const automation = detail?.task.automation;
  const automationRows: [string, string][] = [];
  if (detail) {
    let statusLabel = ui("next.task.automationIdle");
    if (detail.task.automation_enabled === false) {
      statusLabel = ui("next.task.automationDisabled");
    } else if (automation) {
      statusLabel = ui(AUTOMATION_STATUS_KEYS[automation.status] ?? "next.task.automationIdle");
    }
    automationRows.push([ui("next.task.automation"), statusLabel]);
    if (automation?.rounds) automationRows.push([ui("next.task.automationRounds"), String(automation.rounds)]);
    if (automation?.resume_count) {
      automationRows.push([ui("next.task.automationResumes"), String(automation.resume_count)]);
    }
    if (automation?.stop_reason) automationRows.push([ui("next.task.automationStopReason"), automation.stop_reason]);
    if (automation?.stop_note) automationRows.push([ui("next.task.automationStopNote"), automation.stop_note]);
    if (automation?.error) automationRows.push([ui("next.task.automationError"), automation.error]);
  }

  return (
    <PageShell title={ui("next.task.title")} desc={ui("next.task.desc")}>
      <CreateTaskForm
        onCreated={(task) => {
          setTaskId(task.id);
          void load(task.id);
        }}
      />
      <QueryState query={control} empty={() => false} emptyText="">
        {(d) => {
          let gateLabel = ui("next.task.automationDisabled");
          if (d.automation_enabled) {
            gateLabel = d.control.stopped
              ? ui("next.task.automationGateStopped")
              : ui("next.task.automationGateRunning");
          }
          return (
            <InfoCard
              title={ui("next.task.automationControl")}
              rows={[
                [ui("next.task.automationGate"), gateLabel],
                [
                  ui("next.task.automationTasks"),
                  ui("next.task.automationUsage", {
                    active: d.control.active_tasks,
                    waiting: d.control.waiting_tasks,
                    max: d.control.max_tasks || ui("next.task.unlimited"),
                  }),
                ],
                [
                  ui("next.task.automationTools"),
                  ui("next.task.automationToolUsage", {
                    active: d.control.active_tools,
                    max: d.control.max_tools || ui("next.task.unlimited"),
                  }),
                ],
                [ui("next.task.automationInterval"), `${d.control.min_tool_interval_ms} ms`],
              ]}
            />
          );
        }}
      </QueryState>
      {control.data?.automation_enabled ? (
        <div className="flex flex-wrap items-center gap-2">
          {control.data.control.stopped ? (
            <Button size="sm" onClick={() => void switchGlobal("resume_all")} disabled={busyControl}>
              {ui("next.task.globalResume")}
            </Button>
          ) : (
            <Button
              size="sm"
              variant="destructive"
              onClick={() => void switchGlobal("stop_all")}
              disabled={busyControl}
            >
              {ui("next.task.globalStop")}
            </Button>
          )}
          <span className="text-muted-foreground text-xs">{ui("next.task.automationControlHint")}</span>
        </div>
      ) : null}
      <QueryState query={taskList} empty={(d) => d.tasks.length === 0} emptyText={ui("next.task.hint")}>
        {(d) => (
          <div className="space-y-2">
            {d.tasks.map((t) => (
              <div key={t.id} className="flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm">
                <button
                  type="button"
                  className="font-medium"
                  onClick={() => {
                    setTaskId(t.id);
                    void load(t.id);
                  }}
                >
                  {t.title || t.id}
                </button>
                <Badge variant="outline">{t.state}</Badge>
                {t.project_id ? <Badge variant="outline">{t.project_id}</Badge> : null}
                <span className="text-muted-foreground text-xs">
                  {t.id} · {t.created_at ?? ""}
                </span>
                {["running", "pending", "waiting_approval"].includes(t.state) ? (
                  <Button
                    size="sm"
                    variant="destructive"
                    onClick={() => {
                      if (!window.confirm(ui("next.task.cancelConfirm"))) return;
                      void nextApi
                        .cancelTask(t.id)
                        .then(() => taskList.reload())
                        .catch(() => taskList.reload());
                    }}
                  >
                    {ui("next.task.cancel")}
                  </Button>
                ) : null}
                {t.state === "running" && ["queued", "running"].includes(t.automation?.status ?? "") ? (
                  <Button size="sm" variant="outline" disabled={busyTaskId === t.id} onClick={() => void pause(t.id)}>
                    {ui("next.task.pause")}
                  </Button>
                ) : null}
                {["pending", "paused"].includes(t.state) && t.automation_enabled !== false ? (
                  <Button size="sm" variant="outline" disabled={resuming} onClick={() => void resume(t.id)}>
                    {ui("next.task.resume")}
                  </Button>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </QueryState>
      <div className="flex gap-2">
        <Input value={taskId} onChange={(e) => setTaskId(e.target.value)} placeholder={ui("next.field.taskId")} />
        <Button onClick={() => load()} disabled={loading}>
          {loading ? ui("next.followup.querying") : ui("next.task.query")}
        </Button>
      </div>
      {error ? (
        <div className="rounded-lg border border-destructive/50 p-4 text-sm">
          <p className="text-destructive">{ui("next.task.queryFailed", { error })}</p>
          <p className="text-muted-foreground">{ui("next.task.notFoundNote")}</p>
        </div>
      ) : null}
      {!detail && !error ? <p className="text-muted-foreground text-sm">{ui("next.task.hint")}</p> : null}
      {detail ? (
        <div className="space-y-4">
          <InfoCard
            title={detail.task.title || detail.task.id}
            rows={[
              [ui("next.task.id"), detail.task.id],
              [ui("next.task.state"), detail.task.state],
              [ui("next.task.rounds"), String(detail.task.rounds ?? 0)],
              [ui("next.task.tokens"), String(detail.task.tokens ?? 0)],
              [ui("next.ai.cost"), String(detail.task.cost ?? 0)],
              [ui("next.task.source"), detail.task.restored ? ui("next.task.restored") : ui("next.task.inMemory")],
              ...automationRows,
            ]}
          />
          {detail.task.automation_enabled !== false && ["pending", "paused"].includes(detail.task.state) ? (
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" onClick={() => void resume(detail.task.id)} disabled={resuming}>
                {resuming ? ui("next.task.resuming") : ui("next.task.resume")}
              </Button>
              <span className="text-muted-foreground text-xs">{ui("next.task.resumeHint")}</span>
            </div>
          ) : null}
          {detail.task.automation_enabled !== false &&
          detail.task.state === "running" &&
          ["queued", "running"].includes(detail.task.automation?.status ?? "") ? (
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                onClick={() => void pause(detail.task.id)}
                disabled={busyTaskId === detail.task.id}
              >
                {ui("next.task.pause")}
              </Button>
              <span className="text-muted-foreground text-xs">{ui("next.task.pauseHint")}</span>
            </div>
          ) : null}
          <div className="space-y-2">
            <p className="font-medium text-sm">{ui("next.task.decisions", { count: detail.advice.length })}</p>
            {detail.advice.length === 0 ? (
              <p className="text-muted-foreground text-sm">{ui("next.task.decisionsEmpty")}</p>
            ) : null}
            {detail.advice.map((r) => (
              <div key={r.id} className="flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm">
                <span className="font-medium">{r.title}</span>
                <Badge variant="outline">{r.kind}</Badge>
                <RiskBadge risk={r.risk_level} />
                {r.requires_approval ? <Badge>{ui("next.pendingApproval")}</Badge> : null}
              </div>
            ))}
          </div>
          <div className="space-y-2">
            <p className="font-medium text-sm">{ui("next.task.toolAudit", { count: detail.executions.length })}</p>
            {detail.executions.length === 0 ? (
              <p className="text-muted-foreground text-sm">{ui("next.task.toolAuditEmpty")}</p>
            ) : null}
            {detail.executions.map((e, i) => (
              <div key={`${e.at}-${i}`} className="flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm">
                <span className="font-mono">{e.tool_name}</span>
                <Badge variant={e.status === "ok" ? "default" : "destructive"}>{e.status}</Badge>
                <RiskBadge risk={e.risk} />
                <span className="text-muted-foreground text-xs">
                  {e.duration_ms}ms · {e.at}
                  {e.status !== "ok" && e.reason
                    ? ` · ${ui("next.task.failureReason", { reason: e.reason })}`
                    : e.reason
                      ? ` · ${e.reason}`
                      : ""}
                  {e.evidence && e.evidence.length > 0
                    ? ` · ${ui("next.task.evidenceList", { list: e.evidence.join("、") })}`
                    : ` · ${ui("next.task.noEvidence")}`}
                </span>
                {e.raw_output ? (
                  <pre className="w-full overflow-x-auto whitespace-pre-wrap rounded bg-muted p-2 text-xs">
                    {e.raw_output}
                  </pre>
                ) : null}
              </div>
            ))}
          </div>
          <div className="space-y-2">
            <p className="font-medium text-sm">{ui("next.task.followups", { count: detail.followups.length })}</p>
            {detail.followupError ? (
              <p className="text-destructive text-sm">
                {ui("next.task.followupFailed", { error: detail.followupError })}
              </p>
            ) : detail.followups.length === 0 ? (
              <p className="text-muted-foreground text-sm">{ui("next.task.followupsEmpty")}</p>
            ) : (
              detail.followups.map((t, i) => (
                <div key={i} className="rounded-lg border p-3 text-sm">
                  {typeof t === "object" && t !== null
                    ? String(
                        (t as Record<string, unknown>).title ?? (t as Record<string, unknown>).id ?? JSON.stringify(t),
                      )
                    : String(t)}
                </div>
              ))
            )}
          </div>
          <p className="rounded-lg border p-3 text-muted-foreground text-sm">{ui("next.task.rawNote")}</p>
        </div>
      ) : null}
      <QueryState
        query={migrations}
        empty={(d) => d.migrations.length === 0}
        emptyText={ui("next.task.migrationsEmpty")}
      >
        {(d) => (
          <InfoCard
            title={ui("next.task.migrations")}
            rows={d.migrations.map(
              (m) =>
                [`${m.version} · ${m.name}`, m.applied ? ui("next.task.applied") : ui("next.task.notApplied")] as [
                  string,
                  string,
                ],
            )}
          />
        )}
      </QueryState>
    </PageShell>
  );
}
