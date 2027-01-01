"use client";

// Runtime environment center. Values come from the validated server overlay;
// secrets stay write-only, and restart-class values never apply on save.
import { useCallback, useEffect, useMemo, useState } from "react";

import { PageShell } from "@/components/next/next-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { ApiError, api, type RuntimeEnvItem, type RuntimeSettingsView } from "@/lib/api";
import { cn } from "@/lib/utils";

type Draft = string | null;
type Drafts = Record<string, Draft>;
type Notice = "saved" | "discarded" | "restartRequested";

const KNOWN_KINDS = new Set(["text", "secret", "boolean", "port", "integer", "number", "address", "url", "enum"]);
const KNOWN_CATEGORIES = new Set([
  "cluster",
  "core",
  "database",
  "deploy",
  "docker",
  "gateway",
  "llm",
  "next",
  "next-egress",
  "next-llm",
  "next-scope",
  "next-tool",
  "budget",
  "fofa",
  "miansha",
  "observability",
  "proxy",
  "sandbox",
  "tool-limits",
]);
const ERROR_CODES = new Set([
  "load_failed",
  "settings_unavailable",
  "revision_conflict",
  "invalid_request",
  "request_too_large",
  "invalid_environment",
  "unauthorized",
  "settings_save_failed",
  "restart_unavailable",
  "network",
]);

function seedDrafts(items: RuntimeEnvItem[]): Drafts {
  const drafts: Drafts = {};
  for (const item of items) {
    if (!item.editable) continue;
    drafts[item.name] = item.secret ? "" : item.value;
  }
  return drafts;
}

function isChanged(item: RuntimeEnvItem, draft: Draft | undefined): boolean {
  if (!item.editable || draft === undefined) return false;
  if (draft === null) return item.overridden;
  if (item.secret) return draft.length > 0;
  return draft !== item.value;
}

function errorCode(error: unknown): string {
  if (error instanceof ApiError) return error.code ?? "settings_save_failed";
  return "network";
}

function loadFailureCode(code: string): string {
  if (code === "settings_unavailable" || code === "network") return code;
  return "load_failed";
}

function inputValueFor(item: RuntimeEnvItem, draft: Draft | undefined): string {
  if (draft === null) return item.secret ? "" : item.default;
  if (draft !== undefined) return draft;
  return item.secret ? "" : item.value;
}

function sourceBadgeKey(source: string): string {
  if (source === "override") return "environment.badge.overridden";
  if (source === "environment") return "environment.badge.sourceEnvironment";
  return "environment.badge.sourceDefault";
}

function applyBadgeKey(item: RuntimeEnvItem): string {
  if (!item.editable) {
    return item.apply === "deployment" ? "environment.badge.deployment" : "environment.badge.managed";
  }
  return item.apply === "hot" ? "environment.badge.live" : "environment.badge.restart";
}

function describeError(code: string, ui: (key: string, values?: Record<string, unknown>) => string): string {
  return ui(`environment.error.${ERROR_CODES.has(code) ? code : "settings_save_failed"}`);
}

export default function RuntimeEnvironmentPage() {
  const { ui, i18n } = useUITranslation();
  const isZh = i18n.language?.toLowerCase().startsWith("zh") ?? false;
  const [view, setView] = useState<RuntimeSettingsView | null>(null);
  const [drafts, setDrafts] = useState<Drafts>({});
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const [restartRequested, setRestartRequested] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [invalidFields, setInvalidFields] = useState<Set<string>>(new Set());
  const [notice, setNotice] = useState<Notice | null>(null);
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("all");

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    setSaveError(null);
    setNotice(null);
    setRestartRequested(false);
    setInvalidFields(new Set());
    try {
      const next = await api.environmentSettings();
      setView(next);
      setDrafts(seedDrafts(next.items ?? []));
      setCategory("all");
    } catch (error) {
      setLoadError(loadFailureCode(errorCode(error)));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const allItems = useMemo(() => view?.items ?? [], [view]);
  const categories = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of allItems) counts.set(item.category, (counts.get(item.category) ?? 0) + 1);
    return [...counts.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [allItems]);
  const visibleItems = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return allItems.filter((item) => {
      if (category !== "all" && item.category !== category) return false;
      if (!needle) return true;
      return [
        item.name,
        item.category,
        item.description,
        item.warning,
        ui(`environment.category.${KNOWN_CATEGORIES.has(item.category) ? item.category : "other"}`),
      ]
        .join(" ")
        .toLowerCase()
        .includes(needle);
    });
  }, [allItems, category, query, ui]);

  const changedItems = allItems.filter((item) => isChanged(item, drafts[item.name]));
  const dirtyCount = changedItems.length;
  const pendingCount = allItems.filter((item) => item.pending_restart).length;

  function updateDraft(name: string, value: Draft) {
    setDrafts((previous) => ({ ...previous, [name]: value }));
    setInvalidFields((previous) => {
      if (!previous.has(name)) return previous;
      const next = new Set(previous);
      next.delete(name);
      return next;
    });
    setNotice(null);
    setSaveError(null);
  }

  function discard() {
    setDrafts(seedDrafts(allItems));
    setInvalidFields(new Set());
    setSaveError(null);
    setRestartRequested(false);
    setNotice("discarded");
  }

  async function save() {
    if (!view || dirtyCount === 0 || saving) return;
    const values: Record<string, string | null> = {};
    for (const item of changedItems) values[item.name] = drafts[item.name] ?? null;
    setSaving(true);
    setSaveError(null);
    setNotice(null);
    setInvalidFields(new Set());
    try {
      const next = await api.updateEnvironmentSettings({ expected_revision: view.revision, values });
      setView(next);
      setDrafts(seedDrafts(next.items ?? []));
      setRestartRequested(false);
      setNotice("saved");
    } catch (error) {
      const code = errorCode(error);
      setSaveError(ERROR_CODES.has(code) ? code : "settings_save_failed");
      if (error instanceof ApiError && code === "invalid_environment") {
        const fields = error.params?.fields;
        if (fields && typeof fields === "object") setInvalidFields(new Set(Object.keys(fields)));
      }
    } finally {
      setSaving(false);
    }
  }

  async function restart() {
    if (restarting || pendingCount === 0) return;
    setRestarting(true);
    setSaveError(null);
    setNotice(null);
    try {
      await api.restartEnvironmentSettings();
      setRestartRequested(true);
      setNotice("restartRequested");
    } catch (error) {
      const code = errorCode(error);
      setSaveError(ERROR_CODES.has(code) ? code : "settings_save_failed");
    } finally {
      setRestarting(false);
    }
  }

  const invalidMessage = (item: RuntimeEnvItem) =>
    ui(item.secret ? "environment.field.secretInvalid" : "environment.field.invalid");

  return (
    <PageShell title={ui("environment.title")} desc={ui("environment.desc")}>
      {(loadError || (loading && !view)) && (
        <div role="alert" className="rounded-2xl border border-border bg-card p-5">
          <p className="text-sm">{loadError ? describeError(loadError, ui) : ui("environment.loading")}</p>
          {loadError ? (
            <Button className="mt-3" variant="outline" onClick={() => void load()} disabled={loading}>
              {ui("environment.retry")}
            </Button>
          ) : null}
        </div>
      )}

      {view ? (
        <div className="space-y-4">
          <section className="space-y-3 rounded-2xl border border-border bg-card p-4">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div className="min-w-64 flex-1">
                <label htmlFor="environment-search" className="mb-1.5 block font-medium text-sm">
                  {ui("environment.searchLabel")}
                </label>
                <Input
                  id="environment-search"
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder={ui("environment.searchPlaceholder")}
                  autoComplete="off"
                />
              </div>
              <Button variant="outline" onClick={() => void load()} disabled={loading || saving || restarting}>
                {loading ? ui("common.loading") : ui("environment.refresh")}
              </Button>
            </div>
            <fieldset
              className="m-0 flex min-w-0 flex-wrap gap-1.5 border-0 p-0"
              aria-label={ui("environment.searchLabel")}
            >
              {[
                ["all", ui("environment.filterAll"), allItems.length] as const,
                ...categories.map(
                  ([name, count]) =>
                    [name, ui(`environment.category.${KNOWN_CATEGORIES.has(name) ? name : "other"}`), count] as const,
                ),
              ].map(([name, label, count]) => (
                <button
                  key={name}
                  type="button"
                  aria-pressed={category === name}
                  onClick={() => setCategory(name)}
                  className={cn(
                    "rounded-full border px-4 py-2 text-sm transition-colors",
                    category === name
                      ? "border-primary bg-primary text-primary-foreground"
                      : "border-border bg-background hover:bg-muted",
                  )}
                >
                  {label}
                  <span className="ml-2 opacity-70">{count}</span>
                </button>
              ))}
            </fieldset>
            <div className="flex flex-wrap items-center justify-between gap-3 border-border border-t pt-3">
              <div className="text-muted-foreground text-xs">
                <p>{ui("environment.count", { shown: visibleItems.length, total: allItems.length })}</p>
                <p>
                  {ui("environment.revision", { revision: view.revision })}
                  {view.updated_at ? ` · ${ui("environment.updatedAt", { time: view.updated_at })}` : ""}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {dirtyCount > 0 ? (
                  <Badge variant="secondary">{ui("environment.dirty", { count: dirtyCount })}</Badge>
                ) : null}
                <Button variant="outline" onClick={discard} disabled={saving || dirtyCount === 0}>
                  {ui("environment.actions.discard")}
                </Button>
                <Button onClick={() => void save()} disabled={saving || dirtyCount === 0}>
                  {saving ? ui("environment.actions.saving") : ui("environment.actions.save")}
                </Button>
              </div>
            </div>
          </section>

          {saveError ? (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-destructive/40 bg-destructive/5 p-4 text-destructive text-sm"
            >
              <span>{describeError(saveError, ui)}</span>
              {saveError === "revision_conflict" ? (
                <Button variant="outline" onClick={() => void load()} disabled={loading}>
                  {ui("environment.refresh")}
                </Button>
              ) : null}
            </div>
          ) : null}
          {notice ? (
            <p
              role="status"
              className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4 text-emerald-800 text-sm dark:text-emerald-300"
            >
              {ui(`environment.notice.${notice}`)}
            </p>
          ) : null}

          <section
            className={cn(
              "flex flex-wrap items-center justify-between gap-4 rounded-2xl border p-4",
              pendingCount > 0 ? "border-amber-500/40 bg-amber-500/5" : "border-border bg-card",
            )}
          >
            <div className="min-w-64 flex-1 space-y-1">
              <h2 className="font-semibold">{ui("environment.panel.restartTitle")}</h2>
              <p className="text-sm">
                {pendingCount > 0
                  ? ui("environment.restartCount", { count: pendingCount })
                  : ui("environment.restartNone")}
              </p>
              <p className="text-muted-foreground text-xs">{ui("environment.restartHint")}</p>
            </div>
            <Button
              variant="outline"
              onClick={() => void restart()}
              disabled={pendingCount === 0 || saving || restarting || restartRequested}
            >
              {restarting ? ui("environment.actions.restarting") : ui("environment.actions.restart")}
            </Button>
          </section>

          <section className="space-y-3">
            <h2 className="font-semibold text-lg">
              {ui("environment.panel.variables")}{" "}
              <span className="text-muted-foreground text-sm">({visibleItems.length})</span>
            </h2>
            {visibleItems.length === 0 ? (
              <p className="rounded-2xl border border-border border-dashed bg-muted/20 p-8 text-center text-muted-foreground text-sm">
                {ui(allItems.length === 0 ? "environment.noItems" : "environment.empty")}
              </p>
            ) : (
              <div className="space-y-3">
                {visibleItems.map((item) => {
                  const draft = drafts[item.name];
                  const changed = isChanged(item, draft);
                  const invalid = invalidFields.has(item.name);
                  const categoryKey = KNOWN_CATEGORIES.has(item.category) ? item.category : "other";
                  const kindKey = KNOWN_KINDS.has(item.kind) ? item.kind : "text";
                  const inputValue = inputValueFor(item, draft);
                  const options = item.options ?? [];
                  const currentNotListed = inputValue !== "" && !options.includes(inputValue);
                  return (
                    <article
                      key={item.name}
                      className={cn(
                        "space-y-3 rounded-xl border border-border bg-card p-4",
                        changed && "border-primary/50 bg-primary/[0.02]",
                        invalid && "border-destructive/60",
                      )}
                    >
                      <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
                        <div className="min-w-0 flex-1 space-y-2">
                          <p className="break-all font-mono font-semibold text-sm">{item.name}</p>
                          <div className="flex flex-wrap gap-1.5">
                            <Badge variant="outline">{ui(`environment.category.${categoryKey}`)}</Badge>
                            <Badge variant="secondary">{ui(`environment.kind.${kindKey}`)}</Badge>
                            <Badge variant="outline">{ui(applyBadgeKey(item))}</Badge>
                            {item.overridden ? <Badge>{ui("environment.badge.overridden")}</Badge> : null}
                            {item.overridden ? null : (
                              <Badge variant="outline">{ui(sourceBadgeKey(item.source))}</Badge>
                            )}
                            {item.pending_restart ? (
                              <Badge
                                variant="outline"
                                className="border-amber-500/50 text-amber-800 dark:text-amber-300"
                              >
                                {ui("environment.badge.pending")}
                              </Badge>
                            ) : null}
                            {item.secret ? (
                              <Badge variant="secondary">
                                {ui(
                                  item.has_value ? "environment.badge.configured" : "environment.badge.notConfigured",
                                )}
                              </Badge>
                            ) : null}
                            {changed ? <Badge variant="secondary">{ui("environment.field.changed")}</Badge> : null}
                          </div>
                          {isZh && item.description ? (
                            <p className="text-muted-foreground text-sm leading-relaxed">{item.description}</p>
                          ) : null}
                          {isZh && item.warning ? (
                            <p className="text-amber-800 text-sm leading-relaxed dark:text-amber-300">{item.warning}</p>
                          ) : null}
                        </div>

                        <div className="w-full shrink-0 space-y-2 md:w-96">
                          {item.editable ? (
                            <>
                              {item.kind === "enum" && options.length > 0 ? (
                                <select
                                  aria-label={`${item.name} ${ui("environment.field.current")}`}
                                  aria-invalid={invalid}
                                  value={inputValue}
                                  onChange={(event) => updateDraft(item.name, event.target.value)}
                                  className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 aria-invalid:border-destructive"
                                >
                                  {inputValue === "" || currentNotListed ? (
                                    <option value={inputValue}>
                                      {inputValue === "" ? ui("environment.field.noValue") : inputValue}
                                    </option>
                                  ) : null}
                                  {options.map((option) => (
                                    <option key={option} value={option}>
                                      {option}
                                    </option>
                                  ))}
                                </select>
                              ) : (
                                <Input
                                  aria-label={`${item.name} ${ui("environment.field.current")}`}
                                  aria-invalid={invalid}
                                  type={item.secret ? "password" : "text"}
                                  autoComplete={item.secret ? "new-password" : "off"}
                                  spellCheck={item.secret ? false : undefined}
                                  value={inputValue}
                                  placeholder={
                                    item.secret
                                      ? ui(
                                          item.has_value
                                            ? "environment.field.secretPlaceholderSet"
                                            : "environment.field.secretPlaceholderUnset",
                                        )
                                      : undefined
                                  }
                                  onChange={(event) => updateDraft(item.name, event.target.value)}
                                  className="font-mono"
                                />
                              )}
                              {item.secret ? (
                                <p className="text-muted-foreground text-xs">{ui("environment.field.secretNote")}</p>
                              ) : null}
                              {invalid ? (
                                <p role="alert" className="text-destructive text-xs">
                                  {invalidMessage(item)}
                                </p>
                              ) : null}
                              {item.overridden && draft === null ? (
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  onClick={() => updateDraft(item.name, item.secret ? "" : item.value)}
                                >
                                  {ui("environment.field.undoReset")}
                                </Button>
                              ) : null}
                              {item.overridden && draft !== null ? (
                                <Button size="sm" variant="ghost" onClick={() => updateDraft(item.name, null)}>
                                  {ui("environment.field.resetOverride")}
                                </Button>
                              ) : null}
                            </>
                          ) : (
                            <>
                              <div className="break-all rounded-lg border border-border border-dashed bg-muted/30 p-2 font-mono text-sm">
                                {item.secret
                                  ? ui(
                                      item.has_value
                                        ? "environment.badge.configured"
                                        : "environment.badge.notConfigured",
                                    )
                                  : item.value || ui("environment.field.noValue")}
                              </div>
                              <p className="text-muted-foreground text-xs">
                                {isZh && item.read_only_reason ? item.read_only_reason : ui("environment.field.fixed")}
                              </p>
                            </>
                          )}
                        </div>
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      ) : null}
    </PageShell>
  );
}
