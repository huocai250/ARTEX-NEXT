"use client";
// AI 自动攻击面。作者：火柴(huocai250)。按提示词 16.2 显示资产列表、攻击面统计、资产关联、
// 技术栈、风险分布、历史变化、AI 分析结果。写操作：启动攻击面分析
// （POST /api/next/attack-surface）。风险徽标显示等级文字；15s 轮询；文案走 i18n。
import { useState } from "react";

import {
  ActionPanel,
  HealthBadge,
  InfoCard,
  normalizeRisk,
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
  const [taskId, setTaskId] = useState("");
  // 按任务过滤：不带 task_id 会把历史任务的旧条目（含旧降级）与新结果混排。
  const entries = useNextQuery(() => nextApi.entries(taskId.trim()), [taskId]);
  const action = useAction();
  const [scope, setScope] = useState("");
  const [goal, setGoal] = useState("");

  async function run() {
    const ok = await action.run(async () => {
      const r = await nextApi.runAttackSurface({ taskId, scope, goal });
      return ui("next.action.done", { status: String(r.status ?? r.run_id ?? r.id ?? "ok") });
    });
    if (ok) entries.reload();
  }

  return (
    <PageShell title={ui("next.surface.title")} desc={ui("next.surface.desc")}>
      <HealthBadge name="attack-surface" />
      <ActionPanel title={ui("next.surface.runTitle")} note={action.note}>
        <div className="grid gap-3 md:grid-cols-3">
          <TextField label={ui("next.field.taskIdOptional")} value={taskId} onChange={setTaskId} />
          <TextField label={ui("next.field.scope")} value={scope} onChange={setScope} />
          <TextField label={ui("next.field.goal")} value={goal} onChange={setGoal} />
        </div>
        <Button onClick={run} disabled={action.busy}>
          {action.busy ? ui("next.action.running") : ui("next.surface.run")}
        </Button>
      </ActionPanel>
      <QueryState query={entries} empty={(d) => d.entries.length === 0} emptyText={ui("next.surface.empty")}>
        {(d) => {
          const bySeverity = new Map<string, number>();
          const byConfidence = new Map<string, number>();
          const byAsset = new Map<string, number>();
          for (const e of d.entries) {
            const level = normalizeRisk(e.severity);
            bySeverity.set(level, (bySeverity.get(level) ?? 0) + 1);
            byConfidence.set(e.confidence, (byConfidence.get(e.confidence) ?? 0) + 1);
            byAsset.set(e.asset_id, (byAsset.get(e.asset_id) ?? 0) + 1);
          }
          const tech = d.entries.filter((e) => e.category === "tech");
          return (
            <div className="space-y-4">
              <div className="grid gap-4 md:grid-cols-2">
                <InfoCard
                  title={ui("next.surface.riskDist", { count: d.entries.length })}
                  rows={[...bySeverity.entries()].map(
                    ([k, v]) => [ui(`next.risk.${k}`), String(v)] as [string, string],
                  )}
                />
                <InfoCard
                  title={ui("next.surface.confidence")}
                  rows={[...byConfidence.entries()].map(([k, v]) => [k, String(v)] as [string, string])}
                />
              </div>
              <div className="grid gap-4 md:grid-cols-2">
                <InfoCard
                  title={ui("next.surface.assets", { count: byAsset.size })}
                  rows={[...byAsset.entries()].map(
                    ([k, v]) => [k, ui("next.surface.assetEntries", { count: v })] as [string, string],
                  )}
                />
                <InfoCard
                  title={ui("next.surface.techHistory")}
                  rows={[
                    ...(tech.length > 0
                      ? tech.slice(0, 8).map((e) => [e.asset_id, e.title] as [string, string])
                      : [[ui("next.surface.tech"), ui("next.surface.techEmpty")] as [string, string]]),
                    [ui("next.surface.history"), ui("next.surface.historyNote")],
                  ]}
                />
              </div>
              <p className="font-medium text-sm">{ui("next.surface.results")}</p>
              <div className="space-y-2">
                {d.entries.map((e) => (
                  <div key={e.id} className="space-y-1 rounded-lg border p-3 text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">{e.title}</span>
                      <RiskBadge risk={e.severity} />
                      <Badge variant="outline">{e.category}</Badge>
                      <Badge variant="outline">{e.confidence}</Badge>
                    </div>
                    <p className="text-muted-foreground">{e.rationale}</p>
                    <p className="text-muted-foreground text-xs">
                      {ui("next.surface.assetEvidence", {
                        asset: e.asset_id,
                        evidence: e.evidence_ref || ui("next.none"),
                        priority: e.priority,
                      })}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          );
        }}
      </QueryState>
      <p className="text-muted-foreground text-xs">{ui("next.surface.rule")}</p>
    </PageShell>
  );
}
