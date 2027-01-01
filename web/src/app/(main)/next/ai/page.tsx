"use client";
// AI 控制中心。作者：火柴(huocai250)。按提示词 16.1 显示：AI/Agent 状态、当前模型/Provider、
// 当前任务、Token 消耗、任务队列、执行进度、最近决策、异常信息。
// 写操作：创建任务（POST /api/next/tasks）、三大 AI 开关（POST /api/next/systems/{id}/toggle）。
// 当前模型/Provider 读后端 LLM 配置（GET /api/next/llm/config），不读 localStorage。
// 查询默认 15s 轮询实时刷新；文案走 i18n。
import { useState } from "react";

import Link from "next/link";

import {
  HealthBadge,
  InfoCard,
  PageShell,
  QueryState,
  RiskBadge,
  useAction,
  useNextQuery,
} from "@/components/next/next-ui";
import { Button } from "@/components/ui/button";
import { useUITranslation } from "@/i18n/use-ui-translation";
import type { AutoPipelineStatus } from "@/lib/next-api";
import { AI_SYSTEMS, nextApi } from "@/lib/next-api";

const STAT_KEYS = [
  "tasks",
  "surface_entries",
  "advisor_records",
  "followup_chain",
  "intranet_nodes",
  "intranet_paths",
  "cred_exposures",
  "tool_executions",
  "usage_records",
  "agent_events",
] as const;

function SystemToggle({
  id,
  defaultOn,
  serverEnabled,
  onDone,
}: {
  id: string;
  defaultOn: boolean;
  serverEnabled?: boolean;
  onDone: () => void;
}) {
  const { ui } = useUITranslation();
  const action = useAction();
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const current = enabled ?? serverEnabled ?? defaultOn;
  async function toggle() {
    const next = !current;
    const ok = await action.run(async () => {
      const r = await nextApi.toggleSystem(id, next);
      setEnabled(r.enabled);
      return ui("next.action.done", { status: r.enabled ? ui("next.enabled") : ui("next.disabled") });
    }, next);
    if (ok) onDone();
  }
  return (
    <span className="flex flex-wrap items-center gap-2">
      <Button size="sm" variant="outline" disabled={action.busy} onClick={toggle}>
        {action.busy ? ui("next.action.running") : ui(current ? "next.disable" : "next.enable")}
      </Button>
      {action.msg ? (
        <span className={`text-xs ${action.failed ? "text-destructive" : "text-muted-foreground"}`}>{action.msg}</span>
      ) : null}
    </span>
  );
}

const AUTO_PIPELINE_STATUS_KEYS: Record<string, string> = {
  running: "next.ai.autoStatusRunning",
  cancelling: "next.ai.autoStatusCancelling",
  cancelled: "next.ai.autoStatusCancelled",
  done: "next.ai.autoStatusDone",
  failed: "next.ai.autoStatusFailed",
};

function AutoPipelineRow({ pl, onDone }: { pl: AutoPipelineStatus; onDone: () => void }) {
  const { ui } = useUITranslation();
  const action = useAction();
  async function cancel() {
    await action.run(async () => {
      const r = await nextApi.cancelAutoPipeline(pl.legacy_task_id);
      onDone();
      return ui(r.status === "cancelling" ? "next.ai.autoCancelRequested" : "next.ai.autoStatusCancelled");
    }, true);
  }
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span className="font-medium">{ui("next.ai.autoTask", { id: pl.legacy_task_id })}</span>
      {pl.title ? <span className="text-muted-foreground">{pl.title}</span> : null}
      <span>{ui(AUTO_PIPELINE_STATUS_KEYS[pl.status] ?? "next.ai.autoStatusFailed")}</span>
      {pl.targets?.length ? (
        <span className="text-muted-foreground">{ui("next.ai.autoTargets", { targets: pl.targets.join(", ") })}</span>
      ) : null}
      {pl.stages?.length ? (
        <span className="text-xs">{ui("next.ai.autoStages", { stages: pl.stages.join(" → ") })}</span>
      ) : null}
      {pl.error ? <span className="text-destructive text-xs">{pl.error}</span> : null}
      {pl.stop_note ? <span className="text-muted-foreground text-xs">{pl.stop_note}</span> : null}
      {pl.status === "running" ? (
        <Button size="sm" variant="outline" disabled={action.busy} onClick={cancel}>
          {action.busy ? ui("next.action.running") : ui("next.ai.autoCancel")}
        </Button>
      ) : null}
      {action.note}
    </div>
  );
}

export default function Page() {
  const { ui } = useUITranslation();
  const stats = useNextQuery(() => nextApi.stats());
  const usage = useNextQuery(() => nextApi.usage());
  const advice = useNextQuery(() => nextApi.advice());
  const executions = useNextQuery(() => nextApi.executions());
  const llm = useNextQuery(() => nextApi.llmConfig());
  const systems = useNextQuery(() => nextApi.systems());
  const auto = useNextQuery(() => nextApi.autoPipelines());
  const nextTasks = useNextQuery(() => nextApi.tasks());

  const model = llm.data?.models.find((m) => m.id === llm.data?.defaultModelId) ?? llm.data?.models[0];
  const provider = model ? llm.data?.providers.find((p) => p.id === model.providerId) : undefined;

  return (
    <PageShell title={ui("next.ai.title")} desc={ui("next.ai.desc")}>
      <div className="space-y-2 rounded-lg border p-4">
        <p className="font-medium text-sm">{ui("next.ai.autoDispatch")}</p>
        <QueryState query={auto} empty={(d) => d.pipelines.length === 0} emptyText={ui("next.ai.autoEmpty")}>
          {(d) => (
            <div className="space-y-2">
              {d.pipelines.slice(0, 10).map((pl) => (
                <AutoPipelineRow key={pl.legacy_task_id} pl={pl} onDone={auto.reload} />
              ))}
            </div>
          )}
        </QueryState>
        <QueryState query={nextTasks} empty={(d) => d.tasks.length === 0} emptyText={ui("next.ai.nextTasksEmpty")}>
          {(d) => (
            <div className="space-y-1">
              {d.tasks.slice(-10).map((t) => (
                <div key={t.id} className="flex flex-wrap items-center gap-2 text-sm">
                  <span className="text-muted-foreground">{t.id}</span>
                  <span>{t.title}</span>
                  <span className="text-xs">{t.state}</span>
                  {t.scope?.hosts?.length ? (
                    <span className="text-muted-foreground text-xs">
                      {ui("next.ai.autoTargets", { targets: t.scope.hosts.join(", ") })}
                    </span>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </QueryState>
      </div>
      <div className="grid gap-4 md:grid-cols-3">
        {AI_SYSTEMS.map((s) => (
          <div key={s.id} className="space-y-2 rounded-lg border p-4">
            <div className="flex items-center justify-between">
              <Link className="font-medium underline" href={s.href}>
                {ui(`next.ai.system.${s.id}.name`)}
              </Link>
              <HealthBadge name={s.id} />
            </div>
            <p className="text-muted-foreground text-sm">{ui(`next.ai.system.${s.id}.desc`)}</p>
            <p className="text-xs">{s.defaultOn ? ui("next.ai.defaultOn") : ui("next.ai.defaultOff")}</p>
            <SystemToggle
              id={s.id}
              defaultOn={s.defaultOn}
              serverEnabled={systems.data?.systems.find((x) => x.id === s.id)?.enabled}
              onDone={() => {
                stats.reload();
                systems.reload();
              }}
            />
          </div>
        ))}
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        {llm.error && !llm.data ? (
          <p className="rounded-lg border border-destructive/50 p-4 text-destructive text-sm">
            {ui("next.ai.configLoadFailed", { error: llm.error })}
          </p>
        ) : (
          <InfoCard
            title={ui("next.ai.currentModel")}
            rows={[
              [
                ui("next.ai.model"),
                llm.loading && !llm.data ? ui("next.loading") : (model?.name ?? ui("next.ai.noDefaultModel")),
              ],
              [ui("next.ai.provider"), provider?.name ?? ui("next.ai.noProvider")],
            ]}
          />
        )}
        <QueryState query={usage}>
          {(u) => (
            <InfoCard
              title={ui("next.ai.tokens")}
              rows={[
                [ui("next.ai.calls"), String(u.calls)],
                [ui("next.ai.inputTokens"), String(u.input_tokens)],
                [ui("next.ai.outputTokens"), String(u.output_tokens)],
                [ui("next.ai.cost"), String(u.cost)],
              ]}
            />
          )}
        </QueryState>
      </div>
      <QueryState query={stats} empty={(d) => Object.keys(d).length === 0} emptyText={ui("next.ai.statsEmpty")}>
        {(d) => (
          <div className="grid gap-4 md:grid-cols-2">
            <InfoCard
              title={ui("next.ai.tasksQueue")}
              rows={[
                [ui("next.ai.taskTotal"), String(d.tasks ?? 0)],
                [ui("next.ai.followupChain"), String(d.followup_chain ?? 0)],
                [ui("next.ai.toolAudit"), String(d.tool_executions ?? 0)],
                [ui("next.ai.taskListNote"), ui("next.ai.taskListNoteValue")],
              ]}
            />
            <InfoCard
              title={ui("next.ai.stats")}
              rows={Object.entries(d).map(
                ([k, v]) =>
                  [(STAT_KEYS as readonly string[]).includes(k) ? ui(`next.stat.${k}`) : k, String(v)] as [
                    string,
                    string,
                  ],
              )}
            />
          </div>
        )}
      </QueryState>
      <div className="grid gap-4 md:grid-cols-2">
        <QueryState query={advice} empty={(d) => d.records.length === 0} emptyText={ui("next.ai.decisionsEmpty")}>
          {(d) => (
            <div className="space-y-2 rounded-lg border p-4">
              <p className="font-medium text-sm">{ui("next.ai.recentDecisions")}</p>
              {d.records.slice(0, 5).map((r) => (
                <div key={r.id} className="flex flex-wrap items-center gap-2 text-sm">
                  <span className="text-muted-foreground">{r.kind}</span>
                  <span>{r.title}</span>
                  <RiskBadge risk={r.risk_level} />
                </div>
              ))}
            </div>
          )}
        </QueryState>
        <QueryState query={executions} empty={(d) => d.executions.length === 0} emptyText={ui("next.ai.errorsEmpty")}>
          {(d) => {
            const bad = d.executions.filter((e) => e.status !== "ok");
            return (
              <InfoCard
                title={ui("next.ai.errors")}
                rows={
                  bad.length === 0
                    ? [[ui("next.ai.errors"), ui("next.ai.noErrors")]]
                    : bad
                        .slice(0, 5)
                        .map((e) => [e.tool_name, `${e.status}${e.reason ? `：${e.reason}` : ""}`] as [string, string])
                }
              />
            );
          }}
        </QueryState>
      </div>
    </PageShell>
  );
}
