"use client";
// 执行模式与真实预算。作者：火柴(huocai250)。
// 两种模式都自动运行已启用工具；预算数字来自后端真实预留/结算，不使用演示数据。
import { useState } from "react";

import {
  ActionPanel,
  InfoCard,
  PageShell,
  QueryState,
  TextField,
  useAction,
  useNextQuery,
} from "@/components/next/next-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { type BudgetMode, type BudgetProfileInfo, type BudgetUsage, nextApi } from "@/lib/next-api";

function LimitCard({ profile }: { profile: BudgetProfileInfo }) {
  const { ui } = useUITranslation();
  const l = profile.limits;
  const unlimited = ui("next.execution.unlimited");
  const rows: [string, string][] = [
    [ui("next.execution.taskTokens"), l.max_tokens_per_task ? l.max_tokens_per_task.toLocaleString() : unlimited],
    [ui("next.execution.callOutput"), l.max_output_tokens ? l.max_output_tokens.toLocaleString() : unlimited],
    [
      ui("next.execution.taskCost"),
      l.max_cost_per_task ? `${l.max_cost_per_task.toFixed(2)} ${l.currency}` : unlimited,
    ],
  ];
  return <InfoCard title={profile.name} rows={rows} />;
}

function UsageCard({ usage, currency }: { usage: BudgetUsage; currency: string }) {
  const { ui } = useUITranslation();
  const rows: [string, string][] = [
    [ui("next.execution.inputTokens"), usage.input_tokens.toLocaleString()],
    [ui("next.execution.outputTokens"), usage.output_tokens.toLocaleString()],
    [ui("next.execution.reservedTokens"), usage.reserved_tokens.toLocaleString()],
    [ui("next.execution.cost"), `${usage.cost.toFixed(4)} ${currency}`],
    [ui("next.execution.calls"), `${usage.completed_calls} / ${usage.priced_calls + usage.unpriced_calls}`],
    [ui("next.execution.pricingState"), `${usage.priced_calls} / ${usage.unpriced_calls}`],
    [ui("next.execution.rejected"), String(usage.rejected_calls)],
  ];
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-mono text-sm">{usage.task_id}</p>
        <Badge variant={usage.rejected_calls > 0 ? "destructive" : "outline"}>
          {ui("next.execution.usedTokens", { n: usage.used_tokens.toLocaleString() })}
        </Badge>
      </div>
      <InfoCard title={ui("next.execution.usageDetail")} rows={rows} />
      {usage.last_reject_reason ? (
        <p className="rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-destructive text-xs">
          {ui("next.execution.lastReject")} {usage.last_reject_reason}
        </p>
      ) : null}
    </div>
  );
}

export default function Page() {
  const { ui } = useUITranslation();
  const policy = useNextQuery(() => nextApi.executionMode(), []);
  const modeAction = useAction();
  const budgetAction = useAction();
  const resetAction = useAction();
  const [resetTask, setResetTask] = useState("");

  async function chooseMode(mode: "fast" | "ultimate") {
    const ok = await modeAction.run(async () => {
      await nextApi.setExecutionMode(mode);
      return ui("next.execution.saved");
    }, true);
    if (ok) policy.reload();
  }

  async function chooseBudget(mode: BudgetMode) {
    const ok = await budgetAction.run(async () => {
      await nextApi.setExecutionMode("fast", mode);
      return ui("next.execution.saved");
    }, true);
    if (ok) policy.reload();
  }

  async function resetBudget() {
    const ok = await resetAction.run(async () => {
      await nextApi.resetBudgetUsage(resetTask.trim());
      return ui("next.execution.resetDone");
    }, true);
    if (ok) policy.reload();
  }

  return (
    <PageShell title={ui("next.execution.title")} desc={ui("next.execution.desc")}>
      <QueryState query={policy}>
        {(data) => {
          const ultimate = data.mode === "ultimate";
          const budget = data.budget;
          const selectedBudget = ultimate ? "max" : budget.mode;
          const usage = budget.usage ?? [];
          return (
            <div className="space-y-4">
              <ActionPanel title={ui("next.execution.modeTitle")} note={modeAction.note}>
                <p className="text-muted-foreground text-sm">{ui("next.execution.autoNote")}</p>
                <div className="grid gap-3 md:grid-cols-2">
                  {data.modes.map((mode) => {
                    const active = data.mode === mode.id;
                    return (
                      <button
                        key={mode.id}
                        type="button"
                        disabled={modeAction.busy}
                        onClick={() => chooseMode(mode.id)}
                        className={`rounded-2xl border p-4 text-left transition-colors disabled:opacity-60 ${
                          active
                            ? "border-primary bg-primary/5 ring-2 ring-primary/20"
                            : "border-border hover:bg-muted/40"
                        }`}
                      >
                        <div className="mb-2 flex items-center justify-between gap-2">
                          <span className="font-semibold">{mode.name}</span>
                          {active ? <Badge>{ui("next.execution.current")}</Badge> : null}
                        </div>
                        <p className="text-muted-foreground text-sm leading-relaxed">{mode.description}</p>
                        <p className="mt-2 text-muted-foreground text-xs">{mode.risk}</p>
                      </button>
                    );
                  })}
                </div>
                {ultimate ? <p className="text-muted-foreground text-xs">{ui("next.execution.ultimateHint")}</p> : null}
              </ActionPanel>

              <ActionPanel title={ui("next.execution.budgetTitle")} note={budgetAction.note}>
                <div className="grid gap-3 md:grid-cols-3">
                  {budget.profiles.map((profile) => {
                    const active = selectedBudget === profile.id;
                    return (
                      <div
                        key={profile.id}
                        className={`flex flex-col rounded-2xl border p-4 ${active ? "border-primary bg-primary/5 ring-2 ring-primary/20" : "border-border"}`}
                      >
                        <div className="mb-2 flex items-center justify-between gap-2">
                          <span className="font-semibold">{profile.name}</span>
                          {active ? <Badge>{ui("next.execution.current")}</Badge> : null}
                        </div>
                        <p className="mb-3 text-muted-foreground text-sm leading-relaxed">{profile.description}</p>
                        <div className="mb-4 flex-1">
                          <LimitCard profile={profile} />
                        </div>
                        <Button
                          variant={active ? "secondary" : "outline"}
                          disabled={modeAction.busy || budgetAction.busy || active || ultimate}
                          onClick={() => chooseBudget(profile.id)}
                        >
                          {active ? ui("next.execution.inUse") : ui("next.execution.useBudget")}
                        </Button>
                      </div>
                    );
                  })}
                </div>
                <p className="text-muted-foreground text-xs">{ui("next.execution.pricingNote")}</p>
              </ActionPanel>

              <ActionPanel title={ui("next.execution.usageTitle")} note={resetAction.note}>
                <p className="text-muted-foreground text-sm">{ui("next.execution.usageDesc")}</p>
                <div className="flex flex-wrap items-end gap-3">
                  <div className="min-w-64 flex-1">
                    <TextField
                      label={ui("next.execution.taskId")}
                      value={resetTask}
                      onChange={setResetTask}
                      placeholder={ui("next.execution.resetPlaceholder")}
                    />
                  </div>
                  <Button variant="outline" disabled={resetAction.busy} onClick={resetBudget}>
                    {resetTask.trim() ? ui("next.execution.resetTask") : ui("next.execution.resetAll")}
                  </Button>
                </div>
                {usage.length === 0 ? (
                  <p className="rounded-2xl border border-border border-dashed bg-muted/30 px-4 py-8 text-center text-muted-foreground text-sm">
                    {ui("next.execution.usageEmpty")}
                  </p>
                ) : (
                  <div className="grid gap-4 lg:grid-cols-2">
                    {usage.map((u) => (
                      <UsageCard key={u.task_id} usage={u} currency={budget.currency} />
                    ))}
                  </div>
                )}
              </ActionPanel>
            </div>
          );
        }}
      </QueryState>
    </PageShell>
  );
}
