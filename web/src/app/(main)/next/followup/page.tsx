"use client";
// AI 自动续跳。作者：火柴(huocai250)。按提示词 16.4 显示当前执行链、已完成/当前/后续任务、
// 续跳原因、任务依赖、执行结果、停止原因。写操作：续跳开关
// （POST /api/next/followup/enabled，默认开启、可显式关闭）。15s 轮询；文案走 i18n。
import { useState } from "react";

import {
  ActionPanel,
  HealthBadge,
  InfoCard,
  PageShell,
  QueryState,
  TextField,
  useAction,
  useNextQuery,
} from "@/components/next/next-ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { nextApi } from "@/lib/next-api";

export default function Page() {
  const { ui } = useUITranslation();
  const quota = useNextQuery(() => nextApi.quota());
  const stats = useNextQuery(() => nextApi.stats());
  const health = useNextQuery(() => nextApi.health("followup"));
  const action = useAction();
  const [taskId, setTaskId] = useState("");
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [chain, setChain] = useState<{ tasks: unknown[]; fingerprints: string[] } | null>(null);
  const [chainError, setChainError] = useState("");
  const [chainLoading, setChainLoading] = useState(false);

  const currentEnabled = enabled ?? health.data?.enabled ?? false;

  async function toggle(next: boolean) {
    const ok = await action.run(async () => {
      const r = await nextApi.toggleFollowup(next);
      setEnabled(r.enabled);
      return ui("next.action.done", { status: r.enabled ? ui("next.enabled") : ui("next.disabled") });
    }, next);
    if (ok) {
      health.reload();
      stats.reload();
    }
  }

  async function loadChain() {
    if (!taskId.trim()) {
      setChainError(ui("next.taskIdRequired"));
      return;
    }
    setChainLoading(true);
    setChainError("");
    setChain(null);
    try {
      setChain(await nextApi.followupChain(taskId.trim()));
    } catch (e) {
      setChainError(e instanceof Error ? e.message : String(e));
    } finally {
      setChainLoading(false);
    }
  }

  return (
    <PageShell title={ui("next.followup.title")} desc={ui("next.followup.desc")}>
      <HealthBadge name="followup" />
      <ActionPanel title={ui("next.followup.toggleTitle")} note={action.note}>
        <div className="grid gap-3 md:grid-cols-2">
          <TextField label={ui("next.field.taskIdOptional")} value={taskId} onChange={setTaskId} />
          <div className="flex items-end gap-3 pb-1 text-sm">
            <Switch
              checked={currentEnabled}
              disabled={action.busy}
              onCheckedChange={toggle}
              aria-label={ui("next.followup.title")}
            />
            <span>{currentEnabled ? ui("next.enabled") : ui("next.disabled")}</span>
          </div>
        </div>
        <p className="text-muted-foreground text-xs">{ui("next.followup.toggleNote")}</p>
      </ActionPanel>
      <div className="grid gap-4 md:grid-cols-2">
        <QueryState query={stats}>
          {(d) => (
            <InfoCard
              title={ui("next.followup.stats")}
              rows={[
                [ui("next.ai.followupChain"), String(d.followup_chain ?? 0)],
                [ui("next.ai.taskTotal"), String(d.tasks ?? 0)],
              ]}
            />
          )}
        </QueryState>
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
      </div>
      <div className="space-y-2 rounded-lg border p-4">
        <p className="font-medium text-sm">{ui("next.followup.chainTitle")}</p>
        <div className="flex gap-2">
          <Input value={taskId} onChange={(e) => setTaskId(e.target.value)} placeholder={ui("next.field.taskId")} />
          <Button onClick={loadChain} disabled={chainLoading}>
            {chainLoading ? ui("next.followup.querying") : ui("next.followup.queryChain")}
          </Button>
        </div>
        {chainError ? (
          <p className="text-destructive text-sm">{ui("next.followup.queryFailed", { error: chainError })}</p>
        ) : null}
        {chain ? (
          <div className="space-y-1 text-sm">
            <p>
              {ui("next.followup.chainSummary", { tasks: chain.tasks.length, fingerprints: chain.fingerprints.length })}
            </p>
            {chain.tasks.length === 0 ? (
              <p className="text-muted-foreground">{ui("next.followup.chainEmpty")}</p>
            ) : null}
            {chain.tasks.map((t, i) => {
              const o = (t && typeof t === "object" ? t : {}) as Record<string, unknown>;
              const pick = (...keys: string[]) => keys.map((k) => o[k]).find((v) => v !== undefined && v !== "") ?? "";
              const notReturned = ui("next.followup.notReturned");
              return (
                <div key={i} className="rounded-lg border p-3">
                  <p className="font-medium">
                    {i + 1}. {String(pick("title", "name", "id") || ui("next.followup.noTitle"))}
                  </p>
                  <p className="text-muted-foreground text-xs">
                    {ui("next.followup.chainMeta", {
                      state: String(pick("state", "status") || notReturned),
                      reason: String(pick("reason", "rationale") || notReturned),
                      depends: String(pick("depends_on", "dependencies") || notReturned),
                      result: String(pick("result", "outcome") || notReturned),
                      stop: String(pick("stop_reason", "stopped_reason") || notReturned),
                    })}
                  </p>
                </div>
              );
            })}
            <details>
              <summary className="cursor-pointer text-muted-foreground text-xs">{ui("next.followup.raw")}</summary>
              <pre className="max-h-64 overflow-auto rounded bg-muted p-2 text-xs">
                {JSON.stringify(chain, null, 2)}
              </pre>
            </details>
          </div>
        ) : null}
      </div>
      <p className="text-muted-foreground text-xs">{ui("next.followup.rule")}</p>
    </PageShell>
  );
}
