"use client";
// 自动主链路控制台：调用真实的 /api/next/pipeline 闭环，不生成演示结果。
import { useState } from "react";

import {
  ActionPanel,
  InfoCard,
  PageShell,
  TextField,
  useAction,
} from "@/components/next/next-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { type AutoLoopResult, nextApi } from "@/lib/next-api";

export default function Page() {
  const { ui } = useUITranslation();
  const runAction = useAction();
  const cancelAction = useAction();
  const [taskId, setTaskId] = useState("");
  const [objective, setObjective] = useState("");
  const [formError, setFormError] = useState("");
  const [result, setResult] = useState<AutoLoopResult | null>(null);

  async function runLoop() {
    const id = taskId.trim();
    const goal = objective.trim();
    if (!id || !goal) {
      setFormError(ui("next.automation.required"));
      return;
    }
    setFormError("");
    setResult(null);
    await runAction.run(async () => {
      const response = await nextApi.runPipeline(id, goal);
      setResult(response);
      if (response.error) throw new Error(response.error);
      return response.achieved
        ? ui("next.automation.finishedAchieved")
        : ui("next.automation.finishedStopped");
    }, true);
  }

  async function cancelLoop() {
    const id = taskId.trim();
    if (!id) {
      setFormError(ui("next.automation.required"));
      return;
    }
    setFormError("");
    await cancelAction.run(async () => {
      await nextApi.cancelTask(id);
      return ui("next.automation.cancelSent");
    }, true);
  }

  const recovery = result?.remote_recovery;
  const evidence = result?.verified_evidence ?? [];
  const stages = result?.stages ?? [];
  const summaryRows: [string, string][] = result
    ? [
        [ui("next.automation.rounds"), String(result.rounds ?? 0)],
        [ui("next.automation.mode"), result.mode || "—"],
        [ui("next.automation.executions"), String(result.executions?.length ?? 0)],
        [ui("next.automation.deduped"), String(result.deduped ?? 0)],
        [ui("next.automation.stopReason"), result.stop_reason || "—"],
      ]
    : [];

  return (
    <PageShell title={ui("next.automation.title")} desc={ui("next.automation.desc")}>
      <ActionPanel title={ui("next.automation.formTitle")} note={runAction.note}>
        <p className="text-muted-foreground text-sm">{ui("next.automation.formDesc")}</p>
        <div className="max-w-xl">
          <TextField
            label={ui("next.automation.taskId")}
            value={taskId}
            onChange={setTaskId}
            placeholder={ui("next.automation.taskIdPlaceholder")}
          />
        </div>
        <label className="block space-y-1.5 text-sm">
          <span className="font-medium">{ui("next.automation.objective")}</span>
          <textarea
            value={objective}
            onChange={(event) => setObjective(event.target.value)}
            placeholder={ui("next.automation.objectivePlaceholder")}
            rows={3}
            className="border-input bg-background ring-offset-background placeholder:text-muted-foreground focus-visible:ring-ring w-full resize-y rounded-md border px-3 py-2 text-sm focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:outline-none"
          />
        </label>
        <div className="flex flex-wrap items-center gap-3">
          <Button onClick={runLoop} disabled={runAction.busy}>
            {runAction.busy ? ui("next.automation.running") : ui("next.automation.run")}
          </Button>
          <Button variant="outline" onClick={cancelLoop} disabled={cancelAction.busy || !taskId.trim()}>
            {ui("next.automation.cancel")}
          </Button>
        </div>
        {formError ? <p className="text-destructive text-sm">{formError}</p> : null}
        {cancelAction.note}
      </ActionPanel>

      {result ? (
        <ActionPanel title={ui("next.automation.resultTitle")}>
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={result.error ? "destructive" : result.achieved ? "default" : "outline"}>
              {result.error
                ? ui("next.automation.failed")
                : result.achieved
                  ? ui("next.automation.achieved")
                  : ui("next.automation.notAchieved")}
            </Badge>
            <span className="text-muted-foreground font-mono text-xs">{result.task_id || taskId.trim()}</span>
          </div>
          {result.error ? (
            <p className="border-destructive/30 bg-destructive/5 text-destructive rounded-xl border px-3.5 py-2.5 text-sm">
              {result.error}
            </p>
          ) : null}
          <InfoCard title={ui("next.automation.summary")} rows={summaryRows} />
          {result.stop_note ? (
            <p className="rounded-xl border px-3.5 py-2.5 text-sm">
              {ui("next.automation.stopNote")}：{result.stop_note}
            </p>
          ) : null}
          {stages.length > 0 ? (
            <div className="space-y-1.5">
              <p className="text-sm font-medium">{ui("next.automation.stages")}</p>
              <div className="flex flex-wrap gap-1.5">
                {stages.map((stage, index) => (
                  <Badge key={`${stage}-${index}`} variant="secondary">
                    {stage}
                  </Badge>
                ))}
              </div>
            </div>
          ) : null}
          <div className="space-y-1.5">
            <p className="text-sm font-medium">{ui("next.automation.evidence")}</p>
            {evidence.length === 0 ? (
              <p className="text-muted-foreground text-sm">{ui("next.automation.evidenceEmpty")}</p>
            ) : (
              <ul className="space-y-1 rounded-xl bg-muted/40 p-3 font-mono text-xs">
                {evidence.map((ref) => (
                  <li key={ref} className="break-all">
                    {ref}
                  </li>
                ))}
              </ul>
            )}
          </div>
          {recovery ? (
            <div className="space-y-2 rounded-xl border p-3.5">
              <p className="text-sm font-medium">{ui("next.automation.recovery")}</p>
              <p className="text-muted-foreground text-sm">
                {ui("next.automation.recoverySummary", {
                  attempted: recovery.attempted,
                  online: recovery.online,
                })}
              </p>
              {recovery.results
                .filter((item) => !item.online)
                .map((item) => (
                  <p key={item.id} className="text-destructive text-xs break-all">
                    {item.name || item.id} · {ui("next.automation.recoveryFailed")}
                    {item.error || "—"}
                  </p>
                ))}
            </div>
          ) : null}
        </ActionPanel>
      ) : null}
    </PageShell>
  );
}
