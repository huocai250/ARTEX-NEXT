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

function ExecutionModeCard() {
  const q = useNextQuery(() => nextApi.executionMode(), []);
  const action = useAction();
  const current = q.data?.mode ?? "approval";
  async function switchTo(mode: "approval" | "scoped_auto") {
    if (mode === current) return;
    const warn =
      mode === "scoped_auto"
        ? "切换到范围内自动执行模式？\n\n目标全部在授权范围内时，HIGH 操作将自动批准并审计，不再逐项确认。CRITICAL 始终人工审批，范围外一律拒绝。\n\n请确保授权范围准确。"
        : "切换回审批模式？HIGH/CRITICAL 操作将逐项人工审批。";
    if (!window.confirm(warn)) return;
    const ok = await action.run(async () => {
      const r = await nextApi.setExecutionMode(mode);
      return r.mode === "scoped_auto" ? "已切换：范围内自动执行模式" : "已切换：审批模式";
    }, true);
    if (ok) q.reload();
  }
  return (
    <div className="space-y-3 rounded-lg border p-4">
      <p className="font-medium text-sm">执行模式</p>
      {(q.data?.modes ?? []).map((m) => (
        <div key={m.id} className="flex flex-wrap items-center justify-between gap-2 text-sm">
          <div className="min-w-0">
            <span className="font-medium">{m.name}</span>
            {current === m.id ? <span className="ml-2 text-xs">当前模式</span> : null}
            <p className="text-muted-foreground text-xs">{m.description}</p>
            <p className="text-muted-foreground text-xs">风险：{m.risk}</p>
          </div>
          <Button
            size="sm"
            variant={current === m.id ? "secondary" : "default"}
            disabled={current === m.id}
            onClick={() => switchTo(m.id as "approval" | "scoped_auto")}
          >
            {current === m.id ? "使用中" : "切换"}
          </Button>
        </div>
      ))}
      {q.error && !q.data ? <p className="text-destructive text-xs">{q.error}</p> : null}
    </div>
  );
}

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

function DiscoveryMaxHostsRow({ current, onDone }: { current?: number; onDone: () => void }) {
  const action = useAction();
  const [value, setValue] = useState("");
  const shown = value === "" && current ? String(current) : value;
  async function save() {
    const n = Number.parseInt(shown, 10);
    if (!Number.isFinite(n) || n <= 0) return;
    const ok = await action.run(async () => {
      const r = await nextApi.setDiscoveryMaxHosts(n);
      setValue(String(r.discovery_max_hosts));
      return `discovery_max_hosts=${r.discovery_max_hosts}`;
    }, true);
    if (ok) onDone();
  }
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span className="font-medium">内网发现上限</span>
      <span className="text-muted-foreground">ARTEX_NEXT_DISCOVERY_MAX_HOSTS，默认 256</span>
      <input
        type="number"
        min={1}
        max={65536}
        value={shown}
        onChange={(e) => setValue(e.target.value)}
        className="w-28 rounded-md border bg-transparent px-2 py-1"
      />
      <Button size="sm" variant="outline" disabled={action.busy} onClick={save}>
        保存
      </Button>
      {action.msg ? (
        <span className={`text-xs ${action.failed ? "text-destructive" : "text-muted-foreground"}`}>{action.msg}</span>
      ) : null}
    </div>
  );
}

function SwitchRow({
  title,
  desc,
  enabled,
  danger,
  labels,
  status,
  onToggle,
  disabled,
}: {
  title: string;
  desc: string;
  enabled?: boolean;
  danger?: boolean;
  disabled?: boolean;
  labels: { on: string; off: string };
  status?: { on: string; off: string };
  onToggle: (next: boolean) => Promise<boolean>;
}) {
  const { ui } = useUITranslation();
  const action = useAction();
  const current = enabled ?? false;
  async function toggle() {
    await action.run(async () => {
      const ok = await onToggle(!current);
      return ui("next.action.done", { status: ok ? labels.on : labels.off });
    }, !current);
  }
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-4">
      <div className="space-y-1">
        <p className="font-medium text-sm">{title}</p>
        <p className="text-muted-foreground text-sm">{desc}</p>
        <p className="text-xs">{current ? (status?.on ?? ui("next.enabled")) : (status?.off ?? ui("next.disabled"))}</p>
      </div>
      <span className="flex items-center gap-2">
        <Button
          size="sm"
          variant={danger && !current ? "destructive" : "outline"}
          disabled={action.busy || disabled}
          onClick={toggle}
        >
          {action.busy ? ui("next.action.running") : current ? labels.off : labels.on}
        </Button>
        {action.msg ? (
          <span className={`text-xs ${action.failed ? "text-destructive" : "text-muted-foreground"}`}>
            {action.msg}
          </span>
        ) : null}
      </span>
    </div>
  );
}

export default function Page() {
  const { ui } = useUITranslation();
  const stats = useNextQuery(() => nextApi.stats());
  const usage = useNextQuery(() => nextApi.usage());
  const quota = useNextQuery(() => nextApi.quota());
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
        <p className="font-medium text-sm">自动下发（任务页创建后自动配置到三大 AI，无需在此填写）</p>
        <QueryState
          query={auto}
          empty={(d) => d.pipelines.length === 0}
          emptyText="暂无自动下发记录：在「任务」里创建新任务后，这里显示攻击面/参谋/续跳下发状态"
        >
          {(d) => (
            <div className="space-y-2">
              {d.pipelines.slice(0, 10).map((pl) => (
                <div key={pl.legacy_task_id} className="flex flex-wrap items-center gap-2 text-sm">
                  <span className="font-medium">任务 #{pl.legacy_task_id}</span>
                  {pl.title ? <span className="text-muted-foreground">{pl.title}</span> : null}
                  <span>{pl.status === "running" ? "下发中" : pl.status === "done" ? "已下发" : "失败"}</span>
                  {pl.targets?.length ? (
                    <span className="text-muted-foreground">目标 {pl.targets.join(", ")}</span>
                  ) : null}
                  {pl.stages?.length ? <span className="text-xs">阶段 {pl.stages.join(" → ")}</span> : null}
                  {pl.pending_approvals ? <span className="text-xs">待审批 {pl.pending_approvals}</span> : null}
                  {pl.error ? <span className="text-destructive text-xs">{pl.error}</span> : null}
                  {pl.stop_note ? <span className="text-muted-foreground text-xs">{pl.stop_note}</span> : null}
                </div>
              ))}
            </div>
          )}
        </QueryState>
        <QueryState query={nextTasks} empty={(d) => d.tasks.length === 0} emptyText="暂无 NEXT 任务">
          {(d) => (
            <div className="space-y-1">
              {d.tasks.slice(-10).map((t) => (
                <div key={t.id} className="flex flex-wrap items-center gap-2 text-sm">
                  <span className="text-muted-foreground">{t.id}</span>
                  <span>{t.title}</span>
                  <span className="text-xs">{t.state}</span>
                  {t.scope?.hosts?.length ? (
                    <span className="text-muted-foreground text-xs">Scope {t.scope.hosts.join(", ")}</span>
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
            <p className="text-xs">
              {s.defaultOn ? ui("next.ai.defaultOn") : ui("next.ai.defaultOff")} · {ui("next.ai.quotaEvidence")}
            </p>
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
      <div className="space-y-2">
        <p className="font-medium">{ui("next.ai.switches")}</p>
        <div className="grid gap-4 md:grid-cols-3">
          <SwitchRow
            title={ui("next.ai.sessionSwitch")}
            desc={ui("next.ai.sessionSwitchDesc")}
            enabled={systems.data?.switches?.session_enabled}
            labels={{ on: ui("next.enable"), off: ui("next.disable") }}
            onToggle={async (next) => {
              const r = await nextApi.toggleSession(next);
              systems.reload();
              return r.enabled;
            }}
          />
          <SwitchRow
            title={ui("next.ai.criticalSwitch")}
            desc={ui("next.ai.criticalSwitchDesc")}
            enabled={systems.data?.switches?.critical_enabled}
            labels={{ on: ui("next.enable"), off: ui("next.disable") }}
            onToggle={async (next) => {
              const r = await nextApi.toggleCritical(next);
              systems.reload();
              return r.critical_enabled;
            }}
          />
          <SwitchRow
            title={ui("next.ai.emergency")}
            desc={ui("next.ai.emergencyDesc")}
            enabled={systems.data?.switches?.emergency_stopped}
            danger
            labels={{ on: ui("next.ai.emergencyStop"), off: ui("next.ai.emergencyResume") }}
            status={{ on: ui("next.ai.emergencyStopped"), off: ui("next.enabled") }}
            onToggle={async (next) => {
              const r = await nextApi.emergencyStop(next);
              systems.reload();
              stats.reload();
              return r.stopped;
            }}
          />
        </div>
      </div>
      <div className="space-y-2">
        <p className="font-medium">{ui("next.ai.defaultOffSwitches")}</p>
        <p className="text-muted-foreground text-sm">{ui("next.ai.defaultOffDesc")}</p>
        <div className="grid gap-4 md:grid-cols-3">
          {(systems.data?.default_off ?? []).map((sw) => (
            <SwitchRow
              key={sw.id}
              title={ui(`next.ai.off.${sw.id}`)}
              desc={`${ui(sw.default_off ? "next.ai.defaultOff" : "next.ai.defaultOn")} · ${sw.env}=${sw.default_off ? "on" : "off"}${sw.wired ? "" : " · unwired"}`}
              enabled={sw.enabled}
              disabled={!sw.toggleable}
              labels={{ on: ui("next.enable"), off: ui("next.disable") }}
              onToggle={async (next) => {
                const r = await nextApi.toggleDefaultOff(sw.id, next);
                systems.reload();
                return r.enabled;
              }}
            />
          ))}
        </div>
        <DiscoveryMaxHostsRow current={systems.data?.discovery_max_hosts} onDone={() => systems.reload()} />
      </div>
      <ExecutionModeCard />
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
                  {r.requires_approval ? <span className="text-xs">{ui("next.pendingApproval")}</span> : null}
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
      <QueryState query={quota} empty={(d) => d.quota.length === 0} emptyText={ui("next.ai.quotaEmpty")}>
        {(d) => (
          <InfoCard
            title={ui("next.ai.quota")}
            rows={d.quota
              .slice(0, 10)
              .map((r) => [`${r.task_id} · ${r.kind}`, `${r.used} / ${r.limit}`] as [string, string])}
          />
        )}
      </QueryState>
    </PageShell>
  );
}
