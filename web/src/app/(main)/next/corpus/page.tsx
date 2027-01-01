"use client";
// 知识与 PoC 语料管理。作者：火柴(huocai250)。
// 本页只读写后端持久化的资料文本：不执行 PoC、不读取本地文件、不访问目标。
// 数量目标仅反映库存条数，不代表内容经审核、可靠或实测有效。
import { useState } from "react";

import { ActionPanel, PageShell, QueryState, TextField, useAction, useNextQuery } from "@/components/next/next-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useUITranslation } from "@/i18n/use-ui-translation";
import {
  type CorpusSearchInput,
  type CorpusSearchResult,
  type CorpusStats,
  type KnowledgeCard,
  nextApi,
  type PoCRecipe,
} from "@/lib/next-api";

type CorpusKind = "knowledge" | "poc";
type CorpusEntry = KnowledgeCard | PoCRecipe;
type CorpusResults = CorpusSearchResult<CorpusEntry> & { kind: CorpusKind };

interface Filters {
  query: string;
  component: string;
  tag: string;
  cwe: string;
  cve: string;
  limit: string;
}

const EMPTY_FILTERS: Filters = { query: "", component: "", tag: "", cwe: "", cve: "", limit: "20" };

function toInput(filters: Filters, kind: CorpusKind): CorpusSearchInput {
  const input: CorpusSearchInput = { limit: Number(filters.limit) };
  const query = filters.query.trim();
  const component = filters.component.trim();
  const tag = filters.tag.trim();
  const cwe = filters.cwe.trim();
  const cve = filters.cve.trim();
  if (query) input.query = query;
  if (component) input.component = component;
  if (tag) input.tag = tag;
  // CWE 只属于知识卡，CVE 只属于 PoC 配方；切换类型时两者都会清空。
  if (kind === "knowledge" && cwe) input.cwe = cwe;
  if (kind === "poc" && cve) input.cve = cve;
  return input;
}

function kindLabel(ui: (key: string) => string, kind: CorpusKind): string {
  return ui(kind === "knowledge" ? "next.corpus.kindKnowledge" : "next.corpus.kindPoC");
}

function StatsInventory({ stats }: { stats: CorpusStats }) {
  const { ui } = useUITranslation();
  const cards: { actualKey: string; targetKey: string; count: number; target: number; met: boolean }[] = [
    {
      actualKey: "next.corpus.actualKnowledge",
      targetKey: "next.corpus.targetKnowledge",
      count: stats.knowledge_count,
      target: stats.knowledge_target,
      met: stats.knowledge_target_met,
    },
    {
      actualKey: "next.corpus.actualPoC",
      targetKey: "next.corpus.targetPoC",
      count: stats.poc_count,
      target: stats.poc_target,
      met: stats.poc_target_met,
    },
  ];
  return (
    <div className="space-y-3">
      <div className="grid gap-4 md:grid-cols-2">
        {cards.map((card) => (
          <div key={card.actualKey} className="rounded-xl border border-border/70 p-4">
            <p className="text-muted-foreground text-sm">{ui(card.actualKey)}</p>
            <p className="mt-1 font-semibold text-3xl tabular-nums">{card.count.toLocaleString()}</p>
            <div className="mt-3 flex flex-wrap items-center gap-2 text-sm">
              <span className="text-muted-foreground">
                {ui(card.targetKey)}：{card.target.toLocaleString()}
              </span>
              <Badge variant={card.met ? "default" : "secondary"}>
                {ui(card.met ? "next.corpus.targetMet" : "next.corpus.targetPending")}
              </Badge>
            </div>
          </div>
        ))}
      </div>
      <p className="text-muted-foreground text-xs">{ui("next.corpus.statsNote")}</p>
    </div>
  );
}

function DetailSection({ label, value }: { label: string; value: string }) {
  return (
    <section className="space-y-1">
      <h4 className="font-medium text-sm">{label}</h4>
      <p className="whitespace-pre-wrap break-words text-muted-foreground text-sm leading-6">{value}</p>
    </section>
  );
}

function EntryDetail({ kind, entry }: { kind: CorpusKind; entry: CorpusEntry }) {
  const { ui } = useUITranslation();
  if (kind === "knowledge") {
    const card = entry as KnowledgeCard;
    return (
      <div className="space-y-4 border-t border-border/70 pt-4">
        <DetailSection label={ui("next.corpus.summaryLabel")} value={card.summary} />
        <DetailSection label={ui("next.corpus.bodyLabel")} value={card.body} />
        {card.source ? <DetailSection label={ui("next.corpus.sourceLabel")} value={card.source} /> : null}
        {card.references?.length ? (
          <section className="space-y-1">
            <h4 className="font-medium text-sm">{ui("next.corpus.referencesLabel")}</h4>
            <ul className="space-y-1 text-muted-foreground text-sm">
              {card.references.map((ref, index) => (
                // 参考资料来自导入文本，只显示纯文本，不生成可点击链接。
                <li key={`${index}-${ref}`} className="break-all font-mono text-xs">
                  {ref}
                </li>
              ))}
            </ul>
          </section>
        ) : null}
      </div>
    );
  }
  const recipe = entry as PoCRecipe;
  return (
    <div className="space-y-4 border-t border-border/70 pt-4">
      <DetailSection label={ui("next.corpus.summaryLabel")} value={recipe.summary} />
      <DetailSection label={ui("next.corpus.verificationLabel")} value={recipe.verification} />
      {recipe.prerequisites?.length ? (
        <section className="space-y-1">
          <h4 className="font-medium text-sm">{ui("next.corpus.prerequisitesLabel")}</h4>
          <ul className="list-disc space-y-1 pl-5 text-muted-foreground text-sm leading-6">
            {recipe.prerequisites.map((item, index) => (
              <li key={`${index}-${item}`} className="break-words">
                {item}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      {recipe.affected_versions ? (
        <DetailSection label={ui("next.corpus.affectedLabel")} value={recipe.affected_versions} />
      ) : null}
      {recipe.source ? <DetailSection label={ui("next.corpus.sourceLabel")} value={recipe.source} /> : null}
      {recipe.references?.length ? (
        <section className="space-y-1">
          <h4 className="font-medium text-sm">{ui("next.corpus.referencesLabel")}</h4>
          <ul className="space-y-1 text-muted-foreground text-sm">
            {recipe.references.map((ref, index) => (
              <li key={`${index}-${ref}`} className="break-all font-mono text-xs">
                {ref}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </div>
  );
}

function ResultList({ results }: { results: CorpusResults }) {
  const { ui } = useUITranslation();
  const [expandedId, setExpandedId] = useState<string | null>(null);
  return (
    <div className="space-y-3">
      <p className="text-muted-foreground text-sm">
        {ui("next.corpus.resultsSummary", { count: results.items.length, total: results.total })}
      </p>
      <p className="rounded-xl border border-amber-500/30 bg-amber-500/5 px-3.5 py-2.5 text-sm">
        {ui("next.corpus.untrustedNote")}
      </p>
      {results.items.map((entry) => {
        const kind = results.kind;
        const expanded = expandedId === entry.id;
        const identifier = kind === "knowledge" ? (entry as KnowledgeCard).cwe : (entry as PoCRecipe).cve;
        const component = kind === "knowledge" ? (entry as KnowledgeCard).component : (entry as PoCRecipe).component;
        const category = kind === "knowledge" ? (entry as KnowledgeCard).category : undefined;
        return (
          <article key={entry.id} className="space-y-3 rounded-xl border border-border/70 p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 space-y-1">
                <h3 className="font-semibold text-base break-words">{entry.title}</h3>
                <p className="font-mono text-muted-foreground text-xs break-all">{entry.id}</p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge>{kindLabel(ui, kind)}</Badge>
                {component ? <Badge variant="outline">{component}</Badge> : null}
                {identifier ? <Badge variant="outline">{identifier}</Badge> : null}
                {category ? <Badge variant="secondary">{category}</Badge> : null}
              </div>
            </div>
            <p className="whitespace-pre-wrap break-words text-sm leading-6">{entry.summary}</p>
            <div className="flex flex-wrap gap-1.5">
              {(entry.tags ?? []).map((tag) => (
                <Badge key={tag} variant="secondary">
                  #{tag}
                </Badge>
              ))}
            </div>
            <Button
              size="sm"
              variant="outline"
              aria-expanded={expanded}
              onClick={() => setExpandedId(expanded ? null : entry.id)}
            >
              {ui(expanded ? "next.corpus.collapse" : "next.corpus.expand")}
            </Button>
            {expanded ? <EntryDetail kind={kind} entry={entry} /> : null}
          </article>
        );
      })}
    </div>
  );
}

export default function CorpusPage() {
  const { ui } = useUITranslation();
  const [kind, setKind] = useState<CorpusKind>("knowledge");
  const [draft, setDraft] = useState<Filters>(EMPTY_FILTERS);
  const [applied, setApplied] = useState<Filters>(EMPTY_FILTERS);
  const [jsonl, setJsonl] = useState("");
  const importAction = useAction();

  const stats = useNextQuery<CorpusStats>(() => nextApi.corpusStats(), []);
  const results = useNextQuery<CorpusResults>(async () => {
    const requestKind = kind;
    const input = toInput(applied, requestKind);
    if (requestKind === "knowledge") {
      const response = await nextApi.searchKnowledgeCards(input);
      return { ...response, items: response.items as CorpusEntry[], kind: requestKind };
    }
    const response = await nextApi.searchPoCRecipes(input);
    return { ...response, items: response.items as CorpusEntry[], kind: requestKind };
  }, [kind, applied]);

  function updateFilter(key: keyof Filters, value: string) {
    setDraft((previous) => ({ ...previous, [key]: value }));
  }

  function switchKind(next: CorpusKind) {
    if (next === kind) return;
    setKind(next);
    // 两种条目的标识字段不同，避免把 CWE 当成 CVE 查询。未提交的另一种导入文本也清空。
    setDraft((previous) => ({ ...previous, cwe: "", cve: "" }));
    setApplied((previous) => ({ ...previous, cwe: "", cve: "" }));
    setJsonl("");
    importAction.setMsg("");
    importAction.setFailed(false);
  }

  function search(event: React.FormEvent) {
    event.preventDefault();
    setApplied({ ...draft });
  }

  async function importCorpus(event: React.FormEvent) {
    event.preventDefault();
    if (!jsonl.trim()) {
      importAction.setFailed(true);
      importAction.setMsg(ui("next.corpus.importEmpty"));
      return;
    }
    const ok = await importAction.run(async () => {
      const response = await nextApi.importCorpus(kind, jsonl);
      if (!response.ok) throw new Error("backend did not confirm the import");
      const report = response.report;
      return ui("next.corpus.importSaved", {
        added: report.added,
        duplicates: report.duplicates,
        total: report.total,
      });
    }, true);
    if (ok) {
      setJsonl("");
      stats.reload();
      results.reload();
    }
  }

  return (
    <PageShell title={ui("next.corpus.title")} desc={ui("next.corpus.desc")}>
      <ActionPanel title={ui("next.corpus.statsTitle")}>
        <QueryState query={stats}>{(data) => <StatsInventory stats={data} />}</QueryState>
      </ActionPanel>

      <ActionPanel title={ui("next.corpus.searchTitle")}>
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-muted-foreground text-sm">{ui("next.corpus.kindLabel")}：</span>
          <Button
            size="sm"
            variant={kind === "knowledge" ? "default" : "outline"}
            aria-pressed={kind === "knowledge"}
            onClick={() => switchKind("knowledge")}
          >
            {ui("next.corpus.kindKnowledge")}
          </Button>
          <Button
            size="sm"
            variant={kind === "poc" ? "default" : "outline"}
            aria-pressed={kind === "poc"}
            onClick={() => switchKind("poc")}
          >
            {ui("next.corpus.kindPoC")}
          </Button>
        </div>
        <form className="space-y-4" onSubmit={search}>
          <div className="grid gap-3 md:grid-cols-2">
            <TextField
              label={ui("next.corpus.queryLabel")}
              value={draft.query}
              onChange={(value) => updateFilter("query", value)}
              placeholder={ui("next.corpus.queryPlaceholder")}
            />
            <TextField
              label={ui("next.corpus.componentLabel")}
              value={draft.component}
              onChange={(value) => updateFilter("component", value)}
              placeholder={ui("next.corpus.componentPlaceholder")}
            />
            <TextField
              label={ui("next.corpus.tagLabel")}
              value={draft.tag}
              onChange={(value) => updateFilter("tag", value)}
              placeholder={ui("next.corpus.tagPlaceholder")}
            />
            {kind === "knowledge" ? (
              <TextField
                label={ui("next.corpus.cweLabel")}
                value={draft.cwe}
                onChange={(value) => updateFilter("cwe", value)}
                placeholder={ui("next.corpus.cwePlaceholder")}
              />
            ) : (
              <TextField
                label={ui("next.corpus.cveLabel")}
                value={draft.cve}
                onChange={(value) => updateFilter("cve", value)}
                placeholder={ui("next.corpus.cvePlaceholder")}
              />
            )}
            <div className="space-y-1">
              <label htmlFor="corpus-limit" className="text-sm font-medium">
                {ui("next.corpus.limitLabel")}
              </label>
              <select
                id="corpus-limit"
                value={draft.limit}
                onChange={(event) => updateFilter("limit", event.target.value)}
                className="h-9 w-full rounded-lg border border-input bg-background px-3 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {["10", "20", "50", "100"].map((value) => (
                  <option key={value} value={value}>
                    {value}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <Button type="submit">{ui("next.corpus.search")}</Button>
        </form>
      </ActionPanel>

      <ActionPanel title={kind === "knowledge" ? ui("next.corpus.kindKnowledge") : ui("next.corpus.kindPoC")}>
        <QueryState query={results} empty={(data) => data.items.length === 0} emptyText={ui("next.corpus.noResults")}>
          {(data) => <ResultList results={data} />}
        </QueryState>
      </ActionPanel>

      <ActionPanel title={ui("next.corpus.importTitle")}>
        <form className="space-y-3" onSubmit={importCorpus}>
          <p className="text-muted-foreground text-sm leading-6">{ui("next.corpus.importDesc")}</p>
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <Badge>{kindLabel(ui, kind)}</Badge>
            <span className="text-muted-foreground">{ui("next.corpus.kindLabel")}</span>
          </div>
          <div className="space-y-1">
            <label htmlFor="corpus-jsonl" className="text-sm font-medium">
              {ui("next.corpus.importLabel")}
            </label>
            <textarea
              id="corpus-jsonl"
              value={jsonl}
              onChange={(event) => setJsonl(event.target.value)}
              placeholder={ui("next.corpus.importPlaceholder")}
              spellCheck={false}
              rows={10}
              className="w-full resize-y rounded-xl border border-input bg-background p-3 font-mono text-xs leading-5 outline-none focus-visible:ring-2 focus-visible:ring-ring"
            />
          </div>
          <Button type="submit" disabled={importAction.busy}>
            {importAction.busy ? ui("next.action.running") : ui("next.corpus.importAction")}
          </Button>
        </form>
        {importAction.note}
      </ActionPanel>
    </PageShell>
  );
}
