"use client";
// 任务详情（NEXT 增强）。作者：火柴(huocai250)。按提示词 16.7 展示任务信息、AI 决策、
// 工具调用、原始输出、执行日志、证据、失败原因、后续任务（真实执行状态）。
// 写操作：创建任务（POST /api/next/tasks，创建后自动查询）、待审批决策批准/拒绝。
// 风险徽标显示等级文字；迁移清单 15s 轮询；文案走 i18n。
import { useState } from "react";

import {
  CreateTaskForm,
  InfoCard,
  PageShell,
  QueryState,
  RiskBadge,
  useNextQuery,
} from "@/components/next/next-ui";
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

export default function Page() {
  const { ui } = useUITranslation();
  const [taskId, setTaskId] = useState("");
  const [detail, setDetail] = useState<TaskDetail | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const migrations = useNextQuery(() => nextApi.migrations());
  const taskList = useNextQuery(() => nextApi.tasks());

  async function load(idOverride?: string) {
    const id = (idOverride ?? taskId).trim();
    if (!id) {
      setError(ui("next.taskIdRequired"));
      return;
    }
    setLoading(true);
    setError("");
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
    } catch (e) {
      setDetail(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }

  return (
    <PageShell title={ui("next.task.title")} desc={ui("next.task.desc")}>
      <CreateTaskForm
        onCreated={(task) => {
          setTaskId(task.id);
          void load(task.id);
        }}
      />
      <QueryState query={taskList} empty={(d) => d.tasks.length === 0} emptyText={ui("next.task.hint")}>
        {(d) => (
          <div className="space-y-2">
            {d.tasks.map((t) => (
              <div key={t.id} className="flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm">
                <button className="font-medium" onClick={() => { setTaskId(t.id); void load(t.id); }}>{t.title || t.id}</button>
                <Badge variant="outline">{t.state}</Badge>
                {t.project_id ? <Badge variant="outline">{t.project_id}</Badge> : null}
                <span className="text-muted-foreground text-xs">{t.id} · {t.created_at ?? ""}</span>
                {["running", "pending", "waiting_approval"].includes(t.state) ? (
                  <Button
                    size="sm"
                    variant="destructive"
                    onClick={() => {
                      if (!window.confirm(ui("next.task.cancelConfirm"))) return;
                      void nextApi.cancelTask(t.id).then(() => taskList.reload()).catch(() => taskList.reload());
                    }}
                  >
                    {ui("next.task.cancel")}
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
            ]}
          />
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
                  <pre className="w-full overflow-x-auto whitespace-pre-wrap rounded bg-muted p-2 text-xs">{e.raw_output}</pre>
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
