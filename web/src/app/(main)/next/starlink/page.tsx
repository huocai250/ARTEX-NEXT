"use client";
import { useEffect, useMemo, useState } from "react";

// 星链协同：节点来自 Coordinator 的真实执行回调，按轮次和因果边展示，不用演示图或模型自述补齐结果。
import Link from "next/link";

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
import { nextApi, type StarChain, type StarNode } from "@/lib/next-api";
import { groupStarRounds, outgoingStarLinks } from "@/lib/starlink-view";

function badgeVariant(status: string): "default" | "secondary" | "destructive" | "outline" {
  if (status === "failed") return "destructive";
  if (status === "running") return "default";
  if (status === "completed" || status === "succeeded") return "secondary";
  return "outline";
}

export default function Page() {
  const { ui } = useUITranslation();
  const tasks = useNextQuery(() => nextApi.tasks(), []);
  const [taskId, setTaskId] = useState("");
  const [objective, setObjective] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const action = useAction();

  useEffect(() => {
    if (taskId) return;
    const list = tasks.data?.tasks ?? [];
    const preferred = list.find((task) => task.state === "running") ?? list[0];
    if (preferred) setTaskId(preferred.id);
  }, [taskId, tasks.data]);

  const chainsQuery = useNextQuery(
    () => (taskId ? nextApi.starlinkChains(taskId) : Promise.resolve({ chains: [], running: 0 })),
    [taskId],
    1500,
  );
  const chains = chainsQuery.data?.chains ?? [];
  const active = useMemo(
    () => chains.find((chain) => chain.id === selectedId) ?? chains[0] ?? null,
    [chains, selectedId],
  );
  const selectedTask = tasks.data?.tasks.find((task) => task.id === taskId);
  const canStart = Boolean(taskId && objective.trim() && selectedTask?.state === "running" && !action.busy);

  function statusName(status: string): string {
    if (status === "running") return ui("next.starlink.running");
    if (status === "completed") return ui("next.starlink.completed");
    if (status === "failed") return ui("next.starlink.failed");
    if (status === "cancelled") return ui("next.starlink.cancelled");
    if (status === "succeeded") return ui("next.starlink.succeeded");
    return status;
  }

  function stageName(node: StarNode): string {
    if (node.kind === "tool") {
      if (node.tool) return node.tool;
      if (node.title) return node.title;
      return node.id;
    }
    switch (node.stage) {
      case "attack-surface":
        return ui("next.starlink.stage.attackSurface");
      case "advisor":
        return ui("next.starlink.stage.advisor");
      case "intranet":
        return ui("next.starlink.stage.intranet");
      case "followup":
        return ui("next.starlink.stage.followup");
      case "strategy":
        return ui("next.starlink.stage.strategy");
      case "evidence":
        return ui("next.starlink.stage.evidence");
      case "review":
        return ui("next.starlink.stage.review");
      case "report":
        return ui("next.starlink.stage.report");
      default:
        if (node.stage) return node.stage;
        if (node.title) return node.title;
        return node.id;
    }
  }

  function modeName(mode: StarChain["mode"]): string {
    if (mode === "ultimate") return ui("next.starlink.modeUltimate");
    if (mode === "fast") return ui("next.starlink.modeFast");
    return "—";
  }

  function renderNode(chain: StarChain, node: StarNode) {
    const links = outgoingStarLinks(node.id, chain.edges, chain.nodes);
    return (
      <article
        key={node.id}
        className={`rounded-2xl border p-4 ${
          node.kind === "tool" ? "border-primary/25 bg-primary/[0.03]" : "border-border bg-card"
        }`}
      >
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0">
            <div className="mb-1 flex flex-wrap items-center gap-2">
              <Badge variant="outline">
                {node.kind === "tool" ? ui("next.starlink.kindTool") : ui("next.starlink.kindStage")}
              </Badge>
              <span className="break-all font-mono text-sm">{stageName(node)}</span>
            </div>
            {node.kind === "tool" && node.title && node.title !== node.tool ? (
              <p className="break-words text-muted-foreground text-sm">{node.title}</p>
            ) : null}
            {node.target ? (
              <p className="mt-1 break-all font-mono text-muted-foreground text-xs">{node.target}</p>
            ) : null}
          </div>
          <Badge variant={badgeVariant(node.status)}>{statusName(node.status)}</Badge>
        </div>

        <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-muted-foreground text-xs">
          {node.duration_ms !== undefined ? (
            <span>
              {ui("next.starlink.duration")} {node.duration_ms} ms
            </span>
          ) : null}
          {node.events ? (
            <span>
              {ui("next.starlink.events")} {node.events}
            </span>
          ) : null}
          {node.recommendations ? (
            <span>
              {ui("next.starlink.recommendations")} {node.recommendations}
            </span>
          ) : null}
          {node.followup_tasks ? (
            <span>
              {ui("next.starlink.followupTasks")} {node.followup_tasks}
            </span>
          ) : null}
          {node.findings ? (
            <span>
              {ui("next.starlink.nodeFindings")} {node.findings}
            </span>
          ) : null}
          {node.kind === "tool" && node.execution_status ? (
            <span className="font-mono">
              {node.execution_status}
              {node.exit_code !== undefined ? ` · exit ${node.exit_code}` : ""}
              {node.output_bytes !== undefined ? ` · ${node.output_bytes} B` : ""}
            </span>
          ) : null}
        </div>
        {node.error ? (
          <p className="mt-3 break-words rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-destructive text-xs">
            {node.error}
          </p>
        ) : null}
        {links.length > 0 ? (
          <div className="mt-3 flex flex-wrap gap-1.5 border-border border-t pt-3">
            <span className="mr-1 pt-0.5 text-muted-foreground text-xs">{ui("next.starlink.outgoing")}</span>
            {links.map(({ edge, target }) => (
              <span
                key={`${edge.from}:${edge.to}:${edge.label}`}
                className="rounded-md border border-border bg-background px-2 py-1 text-xs"
              >
                {edge.label} → <span className="font-mono">{target ? stageName(target) : edge.to}</span>
              </span>
            ))}
          </div>
        ) : null}
      </article>
    );
  }

  async function start() {
    if (!taskId) {
      action.setFailed(true);
      action.setMsg(ui("next.starlink.taskRequired"));
      return;
    }
    await action.run(async () => {
      const result = await nextApi.startStarlink(taskId, objective.trim());
      setSelectedId(result.chain.id);
      chainsQuery.reload();
      return ui("next.starlink.started");
    });
  }

  async function cancel(chain: StarChain) {
    await action.run(async () => {
      const result = await nextApi.cancelStarlink(chain.id);
      setSelectedId(result.chain.id);
      chainsQuery.reload();
      return ui("next.starlink.cancelSent");
    });
  }

  return (
    <PageShell title={ui("next.starlink.title")} desc={ui("next.starlink.desc")}>
      <QueryState query={tasks}>
        {() => (
          <div className="space-y-4">
            <ActionPanel title={ui("next.starlink.startTitle")} note={action.note}>
              <div className="grid gap-3 md:grid-cols-2">
                <label className="space-y-1.5">
                  <span className="font-medium text-sm">{ui("next.starlink.task")}</span>
                  <select
                    value={taskId}
                    onChange={(event) => {
                      setTaskId(event.target.value);
                      setSelectedId(null);
                    }}
                    className="h-10 w-full rounded-lg border border-border bg-background px-3 text-sm"
                  >
                    <option value="">{ui("next.starlink.selectTask")}</option>
                    {(tasks.data?.tasks ?? []).map((task) => (
                      <option key={task.id} value={task.id}>
                        {task.title} · {task.state} · {task.id}
                      </option>
                    ))}
                  </select>
                </label>
                <TextField
                  label={ui("next.starlink.objective")}
                  value={objective}
                  onChange={setObjective}
                  placeholder={ui("next.starlink.objectivePlaceholder")}
                />
              </div>
              <p className="text-muted-foreground text-xs">{ui("next.starlink.truthNote")}</p>
              {selectedTask && selectedTask.state !== "running" ? (
                <p className="rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-sm">
                  {ui("next.starlink.notRunning")}{" "}
                  <Link href="/next/task" className="underline underline-offset-2">
                    {ui("next.starlink.openTasks")}
                  </Link>
                </p>
              ) : null}
              {!taskId && tasks.data ? (
                <p className="text-muted-foreground text-sm">
                  {ui("next.starlink.noTasks")}{" "}
                  <Link href="/next/task" className="underline underline-offset-2">
                    {ui("next.starlink.openTasks")}
                  </Link>
                </p>
              ) : null}
              <div className="flex flex-wrap items-center gap-3">
                <Button disabled={!canStart} onClick={start}>
                  {action.busy ? ui("next.action.running") : ui("next.starlink.start")}
                </Button>
                {active?.status === "running" ? (
                  <Button variant="outline" disabled={action.busy} onClick={() => cancel(active)}>
                    {ui("next.starlink.cancel")}
                  </Button>
                ) : null}
                <span className="text-muted-foreground text-xs">{ui("next.starlink.refreshNote")}</span>
              </div>
            </ActionPanel>

            <QueryState query={chainsQuery}>
              {(data) => (
                <div className="space-y-4">
                  <ActionPanel title={ui("next.starlink.historyTitle")}>
                    {data.chains.length === 0 ? (
                      <p className="rounded-2xl border border-border border-dashed bg-muted/30 px-4 py-8 text-center text-muted-foreground text-sm">
                        {ui("next.starlink.empty")}
                      </p>
                    ) : (
                      <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3">
                        {data.chains.map((chain) => (
                          <button
                            type="button"
                            key={chain.id}
                            onClick={() => setSelectedId(chain.id)}
                            className={`rounded-xl border p-3 text-left transition-colors ${
                              active?.id === chain.id
                                ? "border-primary bg-primary/5 ring-2 ring-primary/20"
                                : "border-border hover:bg-muted/40"
                            }`}
                          >
                            <div className="mb-1 flex items-center justify-between gap-2">
                              <Badge variant={badgeVariant(chain.status)}>{statusName(chain.status)}</Badge>
                              <span className="text-muted-foreground text-xs">
                                {ui("next.starlink.roundShort", { round: chain.rounds })}
                              </span>
                            </div>
                            <p className="line-clamp-2 text-sm">{chain.objective}</p>
                            <p className="mt-1 truncate font-mono text-muted-foreground text-xs">{chain.id}</p>
                          </button>
                        ))}
                      </div>
                    )}
                  </ActionPanel>

                  {active ? (
                    <>
                      <ActionPanel title={ui("next.starlink.summaryTitle")}>
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="min-w-0">
                            <p className="break-words font-medium">{active.objective}</p>
                            <p className="mt-1 break-all font-mono text-muted-foreground text-xs">{active.id}</p>
                          </div>
                          <div className="flex flex-wrap items-center gap-2">
                            <Badge variant={badgeVariant(active.status)}>{statusName(active.status)}</Badge>
                            {active.cancel_requested ? (
                              <Badge variant="outline">{ui("next.starlink.cancelRequested")}</Badge>
                            ) : null}
                          </div>
                        </div>
                        <InfoCard
                          title={ui("next.starlink.summaryTitle")}
                          rows={[
                            [ui("next.starlink.mode"), modeName(active.mode)],
                            [ui("next.starlink.rounds"), String(active.rounds ?? 0)],
                            [ui("next.starlink.nodes"), String(active.nodes?.length ?? 0)],
                            [
                              ui("next.starlink.executions"),
                              `${active.executed ?? 0} / ${active.succeeded ?? 0} / ${active.failed ?? 0}`,
                            ],
                            [ui("next.starlink.deduped"), String(active.deduped ?? 0)],
                            [ui("next.starlink.findings"), String(active.findings ?? 0)],
                            [
                              ui("next.starlink.achieved"),
                              active.achieved ? ui("next.starlink.yes") : ui("next.starlink.no"),
                            ],
                            [ui("next.starlink.stopReason"), active.stop_reason || "—"],
                          ]}
                        />
                        {active.stop_note ? (
                          <p className="break-words rounded-lg border border-border bg-muted/30 px-3 py-2 text-sm">
                            {active.stop_note}
                          </p>
                        ) : null}
                        {active.error ? (
                          <p className="break-words rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-destructive text-sm">
                            {active.error}
                          </p>
                        ) : null}
                        {active.verified_evidence && active.verified_evidence.length > 0 ? (
                          <div className="space-y-1">
                            <p className="font-medium text-sm">{ui("next.starlink.verified")}</p>
                            {active.verified_evidence.map((evidence) => (
                              <p
                                key={evidence}
                                className="break-all rounded-lg border border-emerald-500/30 bg-emerald-500/5 px-3 py-2 font-mono text-xs"
                              >
                                {evidence}
                              </p>
                            ))}
                          </div>
                        ) : null}
                      </ActionPanel>

                      {groupStarRounds(active.nodes ?? []).map((group) => (
                        <ActionPanel key={group.round} title={ui("next.starlink.roundTitle", { round: group.round })}>
                          <div className="grid gap-3 lg:grid-cols-2">
                            {group.nodes.map((node) => renderNode(active, node))}
                          </div>
                        </ActionPanel>
                      ))}
                    </>
                  ) : null}
                </div>
              )}
            </QueryState>
          </div>
        )}
      </QueryState>
    </PageShell>
  );
}
