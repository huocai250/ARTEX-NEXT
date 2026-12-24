"use client";
// AI 自动参谋。作者：火柴(huocai250)。按提示词 16.3 显示 AI 计划、决策理由、执行顺序、
// 风险等级、人工审批。写操作：启动参谋（POST /api/next/advisor）、
// 待审批建议批准/拒绝（POST /api/next/approvals/{id}/decide）、审批队列。
// 风险徽标显示等级文字；15s 轮询；文案走 i18n。
import { useState } from "react";

import {
  ActionPanel,
  ApprovalQueue,
  HealthBadge,
  PageShell,
  QueryState,
  RiskBadge,
  TextField,
  useAction,
  useNextQuery,
} from "@/components/next/next-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { nextApi } from "@/lib/next-api";

export default function Page() {
  const { ui } = useUITranslation();
  const records = useNextQuery(() => nextApi.advice());
  const action = useAction();
  const [taskId, setTaskId] = useState("");
  const [goal, setGoal] = useState("");
  const [archiveText, setArchiveText] = useState("");

  async function run() {
    const ok = await action.run(async () => {
      const r = await nextApi.runAdvisor({ taskId, goal });
      return ui("next.action.done", { status: String(r.status ?? r.run_id ?? r.id ?? "ok") });
    });
    if (ok) records.reload();
  }

  return (
    <PageShell title={ui("next.advisor.title")} desc={ui("next.advisor.desc")}>
      <HealthBadge name="advisor" />
      <ActionPanel title={ui("next.advisor.runTitle")} note={action.note}>
        <div className="grid gap-3 md:grid-cols-2">
          <TextField label={ui("next.field.taskIdOptional")} value={taskId} onChange={setTaskId} />
          <TextField label={ui("next.field.goal")} value={goal} onChange={setGoal} />
        </div>
        <Button onClick={run} disabled={action.busy}>
          {action.busy ? ui("next.action.running") : ui("next.advisor.run")}
        </Button>
      </ActionPanel>
      <ApprovalQueue taskId={taskId.trim()} />
      {/* 第十二轮：批准档案导出/导入（整档校验，不复活已消费/过期） */}
      <ActionPanel title={ui("next.archive.title")} note={action.note}>
        <textarea
          className="min-h-24 w-full rounded-md border bg-transparent p-2 text-xs"
          value={archiveText}
          onChange={(e) => setArchiveText(e.target.value)}
          placeholder={ui("next.archive.placeholder")}
        />
        <div className="flex gap-2">
          <Button
            variant="outline"
            disabled={action.busy}
            onClick={() =>
              action.run(async () => {
                const arc = await nextApi.exportApprovalArchive();
                setArchiveText(JSON.stringify(arc, null, 2));
                return ui("next.archive.export");
              })
            }
          >
            {ui("next.archive.export")}
          </Button>
          <Button
            disabled={action.busy || !archiveText.trim()}
            onClick={() =>
              action.run(async () => {
                const arc = JSON.parse(archiveText) as Record<string, unknown>;
                if (arc.version !== 1 || !Array.isArray(arc.approvals)) {
                  throw new Error(ui("next.archive.placeholder"));
                }
                const r = await nextApi.importApprovalArchive(arc);
                return ui("next.archive.done", {
                  imported: r.imported,
                  skipped: r.skipped,
                });
              })
            }
          >
            {ui("next.archive.import")}
          </Button>
        </div>
      </ActionPanel>
      <QueryState query={records} empty={(d) => d.records.length === 0} emptyText={ui("next.advisor.empty")}>
        {(d) => (
          <div className="space-y-2">
            {[...d.records]
              .sort((a, b) => a.priority - b.priority)
              .map((r, i) => (
                <div key={r.id} className="space-y-1 rounded-lg border p-3 text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-muted-foreground">{ui("next.advisor.order", { index: i + 1 })}</span>
                    <span className="font-medium">{r.title}</span>
                    <Badge variant="outline">{r.kind}</Badge>
                    <RiskBadge risk={r.risk_level} />
                    <Badge variant="outline">{r.confidence}</Badge>
                    {r.requires_approval ? <Badge>{ui("next.pendingApproval")}</Badge> : null}
                  </div>
                  <p className="text-muted-foreground">{r.rationale}</p>
                  <p className="text-muted-foreground text-xs">
                    {ui("next.advisor.meta", {
                      priority: r.priority,
                      evidence: (r.evidence_refs ?? []).join("、") || ui("next.none"),
                    })}
                  </p>
                </div>
              ))}
          </div>
        )}
      </QueryState>
      <p className="text-muted-foreground text-xs">{ui("next.advisor.rule")}</p>
    </PageShell>
  );
}
