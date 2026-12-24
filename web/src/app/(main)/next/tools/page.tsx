"use client";
// 工具系统。作者：火柴(huocai250)。写操作：工具执行
// （POST /api/next/tools/execute，HIGH+ 后端审批门控，前端先确认）。
// 风险徽标显示等级文字；15s 轮询；文案走 i18n。
import { useState } from "react";

import {
  ActionPanel,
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
import { nextApi, type ToolDef } from "@/lib/next-api";

function ExecuteForm({ tool, onDone }: { tool: ToolDef; onDone: () => void }) {
  const { ui } = useUITranslation();
  const action = useAction();
  const [open, setOpen] = useState(false);
  const [taskId, setTaskId] = useState("");
  const [target, setTarget] = useState("");
  const [argsText, setArgsText] = useState("");

  async function execute() {
    let args: Record<string, unknown> | undefined;
    if (argsText.trim()) {
      try {
        const parsed = JSON.parse(argsText) as unknown;
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("not object");
        args = parsed as Record<string, unknown>;
      } catch {
        action.setFailed(true);
        action.setMsg(ui("next.tools.argsInvalid"));
        return;
      }
    }
    const ok = await action.run(async () => {
      const r = await nextApi.executeTool(tool.name, { taskId, target, args });
      return ui("next.action.done", { status: r.status });
    }, true);
    if (ok) onDone();
  }

  if (!open)
    return (
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
        {ui("next.tools.execute")}
      </Button>
    );
  return (
    <div className="w-full">
      <ActionPanel title={ui("next.tools.executeTitle", { name: tool.name })} note={action.note}>
        <div className="grid gap-3 md:grid-cols-3">
          <TextField label={ui("next.field.taskIdOptional")} value={taskId} onChange={setTaskId} />
          <TextField label={ui("next.field.target")} value={target} onChange={setTarget} />
          <TextField label={ui("next.field.args")} value={argsText} onChange={setArgsText} placeholder='{"port":443}' />
        </div>
        <div className="flex gap-2">
          <Button size="sm" disabled={action.busy} onClick={execute}>
            {action.busy ? ui("next.action.running") : ui("next.tools.execute")}
          </Button>
          <Button size="sm" variant="outline" onClick={() => setOpen(false)}>
            {ui("common.cancel")}
          </Button>
        </div>
      </ActionPanel>
    </div>
  );
}

export default function Page() {
  const { ui } = useUITranslation();
  const tools = useNextQuery(() => nextApi.tools());
  const executions = useNextQuery(() => nextApi.executions());
  return (
    <PageShell title={ui("next.tools.title")} desc={ui("next.tools.desc")}>
      <HealthBadge name="tools" />
      <QueryState query={tools} empty={(d) => d.tools.length === 0} emptyText={ui("next.tools.empty")}>
        {(d) => (
          <div className="space-y-2">
            {d.tools.map((t) => (
              <div
                key={t.name}
                className="flex flex-wrap items-center justify-between gap-4 rounded-lg border p-3 text-sm"
              >
                <span className="space-y-0.5">
                  <span className="font-mono">{t.name}</span>
                  {t.description ? <span className="block text-muted-foreground text-xs">{t.description}</span> : null}
                  {t.health ? <span className="block text-muted-foreground text-xs">{t.health}</span> : null}
                </span>
                <span className="flex shrink-0 flex-wrap gap-2">
                  {t.risk ? <RiskBadge risk={t.risk} /> : null}
                  <Badge variant="outline">{t.path ? ui("next.tools.installed") : t.healthy ? ui("next.tools.builtin") : ui("next.tools.notInstalled")}</Badge>
                  <Badge variant="outline">{t.healthy ? ui("next.tools.healthy") : ui("next.tools.unhealthy")}</Badge>
                  <ExecuteForm tool={t} onDone={executions.reload} />
                </span>
              </div>
            ))}
          </div>
        )}
      </QueryState>
      <div className="space-y-2">
        <p className="font-medium text-sm">{ui("next.tools.audit")}</p>
        <QueryState query={executions} empty={(d) => d.executions.length === 0} emptyText={ui("next.tools.auditEmpty")}>
          {(d) => (
            <div className="space-y-2">
              {d.executions.map((e, i) => (
                <div
                  key={`${e.task_id}-${e.at}-${i}`}
                  className="flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm"
                >
                  <span className="font-mono">{e.tool_name}</span>
                  <Badge variant={e.status === "ok" ? "default" : "destructive"}>{e.status}</Badge>
                  <RiskBadge risk={e.risk} />
                  <span className="text-muted-foreground text-xs">
                    {ui("next.tools.execMeta", { task: e.task_id })}
                    {e.target ? ` · ${ui("next.tools.execTarget", { target: e.target })}` : ""} · {e.duration_ms}ms ·{" "}
                    {e.at}
                    {e.reason ? ` · ${e.reason}` : ""}
                  </span>
                </div>
              ))}
            </div>
          )}
        </QueryState>
      </div>
    </PageShell>
  );
}
