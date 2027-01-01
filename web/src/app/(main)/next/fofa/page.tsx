"use client";
import { useState } from "react";

// FOFA 批量导入：真实检索/去重/建任务结果全部回显后端返回值，不预置目标、不伪造成功。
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
import { type FofaImportResult, nextApi } from "@/lib/next-api";

export default function Page() {
  const { ui } = useUITranslation();
  const status = useNextQuery(() => nextApi.fofaStatus(), []);
  const action = useAction();
  const [queryText, setQueryText] = useState("");
  const [page, setPage] = useState("1");
  const [pages, setPages] = useState("0");
  const [pageSize, setPageSize] = useState("100");
  const [groupSize, setGroupSize] = useState("10");
  const [result, setResult] = useState<FofaImportResult | null>(null);

  async function runImport() {
    const queries = queryText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    if (queries.length === 0) {
      action.setFailed(true);
      action.setMsg(ui("next.fofa.queriesRequired"));
      return;
    }
    const fields: [string, string][] = [
      [ui("next.fofa.page"), page],
      [ui("next.fofa.pages"), pages],
      [ui("next.fofa.pageSize"), pageSize],
      [ui("next.fofa.groupSize"), groupSize],
    ];
    const parsed: number[] = [];
    for (const [label, raw] of fields) {
      if (!/^\d+$/.test(raw.trim()) || !Number.isSafeInteger(Number(raw.trim()))) {
        action.setFailed(true);
        action.setMsg(ui("next.fofa.integerInvalid", { field: label }));
        return;
      }
      parsed.push(Number(raw.trim()));
    }
    const [pageNo, pageCount, size, group] = parsed;
    setResult(null);
    await action.run(async () => {
      const r = await nextApi.importFofa({
        queries,
        page: pageNo,
        pages: pageCount,
        page_size: size,
        group_size: group,
      });
      setResult(r);
      return ui("next.fofa.done", { received: r.received, imported: r.imported, tasks: r.tasks.length });
    });
  }

  return (
    <PageShell title={ui("next.fofa.title")} desc={ui("next.fofa.desc")}>
      <QueryState query={status}>
        {(s) => (
          <div className="space-y-4">
            <ActionPanel title={ui("next.fofa.statusTitle")}>
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant={s.configured ? "default" : "destructive"}>
                  {s.configured ? ui("next.fofa.configured") : ui("next.fofa.notConfigured")}
                </Badge>
              </div>
              <p className="text-muted-foreground text-sm">
                {ui("next.fofa.endpoint")}：<span className="font-mono text-foreground">{s.endpoint}</span>
              </p>
              <p className="text-muted-foreground text-xs">
                {ui("next.fofa.limits", {
                  queries: s.limits.max_queries,
                  pages: s.limits.max_pages,
                  size: s.limits.max_page_size,
                  targets: s.limits.max_targets,
                  group: s.limits.max_group_size,
                })}
              </p>
            </ActionPanel>

            <ActionPanel title={ui("next.fofa.formTitle")} note={action.note}>
              <div className="space-y-1">
                <label htmlFor="fofa-queries" className="font-medium text-sm">
                  {ui("next.fofa.queries")}
                </label>
                <textarea
                  id="fofa-queries"
                  className="min-h-32 w-full rounded-md border bg-transparent p-3 font-mono text-sm"
                  value={queryText}
                  onChange={(e) => setQueryText(e.target.value)}
                  placeholder={ui("next.fofa.queriesPlaceholder")}
                  spellCheck={false}
                  disabled={action.busy}
                />
              </div>
              <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
                <TextField label={ui("next.fofa.page")} value={page} onChange={setPage} />
                <TextField label={ui("next.fofa.pages")} value={pages} onChange={setPages} />
                <TextField label={ui("next.fofa.pageSize")} value={pageSize} onChange={setPageSize} />
                <TextField label={ui("next.fofa.groupSize")} value={groupSize} onChange={setGroupSize} />
              </div>
              <p className="text-muted-foreground text-xs leading-relaxed">{ui("next.fofa.hint")}</p>
              <Button onClick={runImport} disabled={action.busy || !s.configured}>
                {action.busy ? ui("next.action.running") : ui("next.fofa.import")}
              </Button>
            </ActionPanel>

            {result ? (
              <ActionPanel title={ui("next.fofa.resultTitle")}>
                <InfoCard
                  title={ui("next.fofa.resultTitle")}
                  rows={[
                    [ui("next.fofa.searchedPages"), String(result.searched_pages)],
                    [ui("next.fofa.received"), String(result.received)],
                    [ui("next.fofa.invalid"), String(result.invalid)],
                    [ui("next.fofa.duplicates"), String(result.duplicates)],
                    [ui("next.fofa.alreadyImported"), String(result.already_imported)],
                    [ui("next.fofa.newTargets"), String(result.new_targets)],
                    [ui("next.fofa.imported"), String(result.imported)],
                    [ui("next.fofa.truncated"), result.truncated ? ui("next.fofa.yes") : ui("next.fofa.no")],
                  ]}
                />
                {result.warnings.length > 0 ? (
                  <div className="space-y-1 rounded-xl border border-amber-500/40 bg-amber-500/5 p-3 text-amber-700 text-sm dark:text-amber-300">
                    <p className="font-medium">{ui("next.fofa.warningsTitle", { count: result.warnings.length })}</p>
                    <ul className="list-disc space-y-1 pl-5">
                      {result.warnings.map((warning) => (
                        <li key={warning}>{warning}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                <div className="space-y-2">
                  <p className="font-medium text-sm">{ui("next.fofa.tasksTitle", { count: result.tasks.length })}</p>
                  {result.tasks.length === 0 ? (
                    <p className="rounded-xl border border-dashed p-4 text-muted-foreground text-sm">
                      {ui("next.fofa.noTasks")}
                    </p>
                  ) : (
                    <div className="space-y-2">
                      {result.tasks.map((task) => (
                        <div key={task.id} className="rounded-xl border border-border bg-muted/20 p-3 text-sm">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-medium">{task.title}</span>
                            <Badge variant="outline">{task.id}</Badge>
                            <Badge variant="secondary">{ui("next.fofa.taskTargets", { n: task.targets.length })}</Badge>
                            <Link
                              href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
                              className="ml-auto text-primary text-xs hover:underline"
                            >
                              {ui("next.fofa.openTask")}
                            </Link>
                          </div>
                          <p className="mt-2 break-all font-mono text-muted-foreground text-xs">
                            {task.targets.join(" · ")}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </ActionPanel>
            ) : null}
          </div>
        )}
      </QueryState>
    </PageShell>
  );
}
