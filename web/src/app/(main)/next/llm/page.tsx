"use client";
// LLM 管理中心。作者：火柴(huocai250)。按提示词第九章 + 16.6 实现：
// Provider/Gateway/Model 列表与增删改、启停、默认/备用模型、Agent 模型分配、
// 模型能力、价格表、故障转移、连接测试、Token/成本（后端用量接口）。
// 配置与系统「模型接入」双向同步：sourceType=profile / apiKeyEnv=profile:<id>
// 为同步镜像，Key 只存模型接入；本页顶部概览条一眼看清同步状态/默认模型/
// 今日用量，Provider 与其模型合并成卡片逐卡测试（quick/详细），新增/编辑
// 表单与 Gateway 默认折叠。配置存后端（GET/PUT /api/next/llm/config），
// 不存浏览器 localStorage；手动 Provider 的 Key 只填环境变量名、绝不填/不
// 回显明文（9.1）；连接测试调后端真实测试（POST /api/next/llm/test）。
// 保存以服务端返回为准，失败明确提示不假成功。文案走 i18n；用量 15s 轮询。
import { useCallback, useEffect, useRef, useState } from "react";

import Link from "next/link";

import { PageShell, QueryState, useNextQuery } from "@/components/next/next-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useUITranslation } from "@/i18n/use-ui-translation";
import {
  type LlmConfig,
  type LlmGateway,
  type LlmModel,
  type LlmProvider,
  type LlmTestResult,
  nextApi,
  sanitizeLlmConfig,
  type UsageSummary,
} from "@/lib/next-api";

const ENV_NAME_RE = /^([A-Z][A-Z0-9_]*|env:[A-Z][A-Z0-9_]*|keyring:[A-Za-z0-9][A-Za-z0-9._-]*|profile:\d+)$/; // profile:<id>=模型接入同步引用
const CAPABILITIES = ["chat", "tools", "vision", "json-mode", "streaming", "reasoning"] as const;
// 第十二轮 H3：Agent 分配全 8 项（与后端默认分配一致）+ default。
const AGENTS = [
  "default",
  "attack-surface",
  "advisor",
  "strategy",
  "followup",
  "intranet",
  "evidence",
  "review",
  "report",
] as const;

const EMPTY_STATE: LlmConfig = {
  providers: [],
  gateways: [],
  models: [],
  assignments: AGENTS.map((agent) => ({ agent, modelId: "", budgetTokens: "" })),
  defaultModelId: "",
  fallbackModelId: "",
  failoverEnabled: false,
};
const uid = () => Math.random().toString(36).slice(2, 10);
const blankProvider = (): LlmProvider => ({
  id: uid(),
  name: "",
  sourceType: "official",
  protocol: "openai-compatible",
  baseUrl: "",
  apiPath: "",
  apiKeyEnv: "",
  customHeaders: "",
  timeoutSec: "60",
  retry: "2",
  concurrency: "",
  mapping: "",
  enabled: true,
});
const blankGateway = (): LlmGateway => ({
  id: uid(),
  name: "",
  kind: "relay",
  baseUrl: "",
  apiPath: "",
  authEnv: "",
  healthPath: "",
  enabled: true,
});
const blankModel = (): LlmModel => ({
  id: uid(),
  name: "",
  providerId: "",
  gatewayId: "",
  capabilities: ["chat"],
  contextWindow: "",
  inputPrice: "",
  outputPrice: "",
  cacheReadPrice: "",
  cacheWritePrice: "",
  currency: "CNY",
  priceEffectiveAt: "",
  enabled: true,
});

// 与 next-ui ActionPanel 同款卡片风格，颜色只用主题变量。
const panelCls =
  "space-y-4 rounded-2xl bg-card p-5 shadow-[0_1px_2px_rgb(15_23_42/0.05),0_4px_16px_-8px_rgb(15_23_42/0.12)] ring-1 ring-foreground/8 dark:shadow-none dark:ring-white/10";
const innerCardCls = "rounded-xl border border-border bg-muted/30 p-4";
const fmtNum = (n: number | undefined | null) =>
  n === undefined || n === null ? "—" : new Intl.NumberFormat().format(n);
const fmtSec = (ms: number | undefined | null) => (ms === undefined || ms === null ? "—" : (ms / 1000).toFixed(1));
const fmtClock = (ts: number) =>
  new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }).format(
    ts,
  );
const fmtAt = (at: string | undefined) => {
  if (!at) return "—";
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) return at;
  return new Intl.DateTimeFormat(undefined, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(d);
};
const isSynced = (p: LlmProvider) => p.sourceType === "profile" || p.apiKeyEnv.startsWith("profile:");

interface CardTest {
  busy?: "quick" | "detailed";
  result?: LlmTestResult;
  error?: string;
}

export default function Page() {
  const { ui, liveUI } = useUITranslation();
  const [state, setState] = useState<LlmConfig>(EMPTY_STATE);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [refreshedAt, setRefreshedAt] = useState<number | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [providerForm, setProviderForm] = useState<LlmProvider>(blankProvider);
  const [gatewayForm, setGatewayForm] = useState<LlmGateway>(blankGateway);
  const [modelForm, setModelForm] = useState<LlmModel>(blankModel);
  const [providerOpen, setProviderOpen] = useState(false);
  const [modelOpen, setModelOpen] = useState(false);
  const [gatewayOpen, setGatewayOpen] = useState(false);
  const [tests, setTests] = useState<Record<string, CardTest>>({});
  const [msg, setMsg] = useState("");
  const [msgFailed, setMsgFailed] = useState(false);
  const [saving, setSaving] = useState(false);
  const usage = useNextQuery(() => nextApi.usage());

  const savingRef = useRef(false);
  const stateRef = useRef(state);
  stateRef.current = state;
  const providerFormRef = useRef<HTMLDetailsElement>(null);
  const modelFormRef = useRef<HTMLDetailsElement>(null);
  const gatewayRef = useRef<HTMLDetailsElement>(null);

  // 加载/刷新配置：初始 + 15s 轮询 + 聚焦 + 手动。保存中/页面隐藏时轮询跳过；
  // 无变化不替换状态，避免整表重渲染闪烁；有变化（如模型接入切换了激活
  // 配置）才更新，默认模型随之同步。
  const load = useCallback(
    (initial: boolean, manual = false) => {
      if (!initial && savingRef.current) return Promise.resolve();
      if (!initial && !manual && document.hidden) return Promise.resolve();
      if (manual) setRefreshing(true);
      return nextApi
        .llmConfig()
        .then((config) => {
          const merged = sanitizeLlmConfig({ ...EMPTY_STATE, ...config });
          // 全 8 项 Agent 分配补齐（后端未返回的项以空模型占位展示）。
          merged.assignments = AGENTS.map(
            (agent) =>
              merged.assignments.find((a) => a.agent === agent) ?? {
                agent,
                modelId: "",
                budgetTokens: "",
              },
          );
          if (JSON.stringify(merged) !== JSON.stringify(stateRef.current)) setState(merged);
          setLoaded(true);
          setLoadError("");
          setRefreshedAt(Date.now());
        })
        .catch((e: unknown) => {
          const text = e instanceof Error ? e.message : String(e);
          if (initial) setLoadError(text);
          else if (manual) {
            setMsgFailed(true);
            setMsg(liveUI("next.llm.loadFailed", { error: text }));
          }
        })
        .finally(() => {
          if (manual) setRefreshing(false);
        });
    },
    [liveUI],
  );

  useEffect(() => {
    void load(true);
    // 定时+聚焦刷新：模型接入页切换激活后，本页默认模型自动跟随，
    // 不用手动刷新，也不会拿旧状态整表保存覆盖后端同步结果。
    const timer = setInterval(() => void load(false), 15000);
    const onFocus = () => void load(false);
    window.addEventListener("focus", onFocus);
    return () => {
      clearInterval(timer);
      window.removeEventListener("focus", onFocus);
    };
  }, [load]);

  // 保存到后端。quick（设默认/设备用/启停/Agent 下拉/故障转移）：乐观更新、
  // 不清提示条、不弹保存提示、服务端回显无变化不整表替换——点一下不闪。
  // 普通保存：服务端确认后更新，失败保留原状态并明确提示。
  async function persist(next: LlmConfig, note?: string, quick = false): Promise<boolean> {
    if (!loaded || savingRef.current) return false; // 未加载禁止保存，防空配置覆盖后端
    savingRef.current = true;
    const prev = stateRef.current;
    if (quick) {
      setState(next); // 乐观更新，徽标立即切换
    } else {
      setSaving(true);
      setMsgFailed(false);
    }
    try {
      const saved = await nextApi.saveLlmConfig(next);
      const merged = sanitizeLlmConfig({ ...EMPTY_STATE, ...saved });
      merged.assignments = AGENTS.map(
        (agent) => merged.assignments.find((a) => a.agent === agent) ?? { agent, modelId: "", budgetTokens: "" },
      );
      if (JSON.stringify(merged) !== JSON.stringify(next)) setState(merged);
      setLoaded(true);
      setLoadError("");
      setRefreshedAt(Date.now());
      if (!quick) setMsg(note ?? ui("next.llm.saved"));
      return true;
    } catch (e) {
      if (quick) setState(prev); // 失败回滚乐观更新
      setMsgFailed(true);
      setMsg(ui("next.llm.saveFailed", { error: e instanceof Error ? e.message : String(e) }));
      return false;
    } finally {
      savingRef.current = false;
      if (!quick) setSaving(false);
    }
  }
  const providerName = (id: string) =>
    state.providers.find((p) => p.id === id || p.name === id)?.name || ui("next.llm.noProviderName");
  const gatewayName = (id: string) => state.gateways.find((g) => g.id === id)?.name || ui("next.llm.noGatewayName");
  const modelName = (id: string) => state.models.find((m) => m.id === id)?.name || ui("next.llm.notSet");
  const modelsOf = (p: LlmProvider) => state.models.filter((m) => m.providerId === p.id || m.providerId === p.name);
  const orphanModels = state.models.filter(
    (m) => !state.providers.some((p) => m.providerId === p.id || m.providerId === p.name),
  );
  const syncedCount = state.providers.filter(isSynced).length;
  const defaultModel = state.models.find((m) => m.id === state.defaultModelId);

  function openForm(kind: "provider" | "model" | "gateway") {
    if (kind === "provider") setProviderOpen(true);
    if (kind === "model") setModelOpen(true);
    if (kind === "gateway") setGatewayOpen(true);
    const ref = { provider: providerFormRef, model: modelFormRef, gateway: gatewayRef }[kind];
    requestAnimationFrame(() => ref.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
  }

  async function saveProvider() {
    if (!providerForm.name.trim()) return setMsg(ui("next.llm.providerNameRequired"));
    if (providerForm.apiKeyEnv && !ENV_NAME_RE.test(providerForm.apiKeyEnv))
      return setMsg(ui("next.llm.keyEnvInvalid"));
    if (providerForm.protocol === "custom") {
      try {
        const m = JSON.parse(providerForm.mapping || "{}") as Record<string, unknown>;
        if (!m.text_path) return setMsg(ui("next.llm.mapping"));
      } catch {
        return setMsg(ui("next.llm.mapping"));
      }
    }
    if (
      providerForm.customHeaders &&
      !providerForm.customHeaders.split(",").every((h) => /^[\w-]+=(env:[A-Z][A-Z0-9_]*)$/.test(h.trim()))
    )
      return setMsg(ui("next.llm.headersInvalid"));
    const exists = state.providers.some((p) => p.id === providerForm.id);
    const ok = await persist({
      ...state,
      providers: exists
        ? state.providers.map((p) => (p.id === providerForm.id ? providerForm : p))
        : [...state.providers, providerForm],
    });
    if (ok) {
      setProviderForm(blankProvider());
      setProviderOpen(false);
    }
  }
  async function saveGateway() {
    if (!gatewayForm.name.trim()) return setMsg(ui("next.llm.gatewayNameRequired"));
    if (gatewayForm.authEnv && !ENV_NAME_RE.test(gatewayForm.authEnv)) return setMsg(ui("next.llm.authEnvInvalid"));
    const exists = state.gateways.some((g) => g.id === gatewayForm.id);
    const ok = await persist({
      ...state,
      gateways: exists
        ? state.gateways.map((g) => (g.id === gatewayForm.id ? gatewayForm : g))
        : [...state.gateways, gatewayForm],
    });
    if (ok) setGatewayForm(blankGateway());
  }
  async function saveModel() {
    if (!modelForm.name.trim()) return setMsg(ui("next.llm.modelNameRequired"));
    const exists = state.models.some((m) => m.id === modelForm.id);
    const ok = await persist({
      ...state,
      models: exists ? state.models.map((m) => (m.id === modelForm.id ? modelForm : m)) : [...state.models, modelForm],
    });
    if (ok) {
      setModelForm(blankModel());
      setModelOpen(false);
    }
  }

  // 逐卡连接测试：quick 快速测 / detailed 逐项测，结果就地显示在卡片内。
  async function runTest(key: string, providerId: string, modelId: string, mode: "quick" | "detailed") {
    setTests((t) => ({ ...t, [key]: { busy: mode } }));
    try {
      const result = await nextApi.testLlm({ providerId, modelId, mode });
      setTests((t) => ({ ...t, [key]: { result } }));
    } catch (e) {
      setTests((t) => ({ ...t, [key]: { error: e instanceof Error ? e.message : String(e) } }));
    }
  }

  const text = (label: string, value: string, onChange: (v: string) => void, placeholder = "") => (
    <div className="space-y-1">
      <Label>{label}</Label>
      <Input value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} autoComplete="off" />
    </div>
  );
  const select = (label: string, value: string, onChange: (v: string) => void, options: [string, string][]) => (
    <div className="space-y-1">
      <Label>{label}</Label>
      <select
        className="h-9 w-full rounded-md border border-input bg-transparent px-2 text-sm"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      >
        {options.map(([v, l]) => (
          <option key={v} value={v}>
            {l}
          </option>
        ))}
      </select>
    </div>
  );
  const enabledBadge = (enabled: boolean) => (
    <Badge variant={enabled ? "default" : "secondary"}>{enabled ? ui("next.enabled") : ui("next.disabled")}</Badge>
  );
  const statCard = (label: string, value: string, sub: string) => (
    <div className={innerCardCls}>
      <p className="text-muted-foreground text-xs">{label}</p>
      <p className="mt-1 truncate font-semibold text-lg tabular-nums" title={value}>
        {value}
      </p>
      <p className="mt-0.5 truncate text-muted-foreground text-xs" title={sub}>
        {sub}
      </p>
    </div>
  );

  // 测试结果就地展示：成功显示延迟（秒，1 位小数），失败显示原因；
  // detailed 另逐项列 items（通过/未通过 + 延迟 + 说明）。
  const testResult = (key: string) => {
    const t = tests[key];
    if (!t || t.busy) return null;
    if (t.error) return <p className="text-destructive text-xs">{ui("next.llm.testFailed", { error: t.error })}</p>;
    const r = t.result;
    if (!r) return null;
    return (
      <div className="space-y-1.5">
        {r.ok ? (
          <p className="text-emerald-600 text-xs dark:text-emerald-400">
            {r.model
              ? ui("next.llm.testOkModelSec", { model: r.model, seconds: fmtSec(r.latency_ms) })
              : ui("next.llm.testOkSec", { seconds: fmtSec(r.latency_ms) })}
            {r.detail ? ` · ${r.detail}` : ""}
          </p>
        ) : (
          <p className="text-destructive text-xs">
            {ui("next.llm.testFailed", { error: r.error ?? r.detail ?? "ok=false" })}
          </p>
        )}
        {r.items && r.items.length > 0 ? (
          <div className="space-y-1 rounded-lg border border-border/60 bg-card/60 p-2.5">
            <p className="font-medium text-xs">{ui("next.llm.testItemsTitle")}</p>
            {r.items.map((it, i) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: items 无唯一 id，同名项靠下标区分
              <div key={`${it.name}-${i}`} className="flex flex-wrap items-center gap-2 text-xs">
                <Badge
                  variant="outline"
                  className={
                    it.ok
                      ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                      : "border-destructive/40 bg-destructive/5 text-destructive"
                  }
                >
                  {it.ok ? ui("next.llm.testItemPass") : ui("next.llm.testItemFail")}
                </Badge>
                <span className="font-medium">{it.name || "—"}</span>
                {it.latency_ms !== undefined ? (
                  <span className="text-muted-foreground tabular-nums">
                    {ui("next.llm.latencySec", { seconds: fmtSec(it.latency_ms) })}
                  </span>
                ) : null}
                {it.detail ? <span className="text-muted-foreground">{it.detail}</span> : null}
              </div>
            ))}
          </div>
        ) : null}
      </div>
    );
  };
  const testButtons = (key: string, providerId: string, modelId: string) => (
    <>
      <Button
        size="sm"
        variant="outline"
        disabled={tests[key]?.busy !== undefined}
        onClick={() => void runTest(key, providerId, modelId, "quick")}
      >
        {tests[key]?.busy === "quick" ? ui("next.llm.testing") : ui("next.llm.testQuick")}
      </Button>
      <Button
        size="sm"
        variant="ghost"
        disabled={tests[key]?.busy !== undefined}
        onClick={() => void runTest(key, providerId, modelId, "detailed")}
      >
        {tests[key]?.busy === "detailed" ? ui("next.llm.testing") : ui("next.llm.testDetailed")}
      </Button>
    </>
  );

  // 模型行（挂在 Provider 卡片内，或未归属分组）：默认/备用徽标 + 全部操作。
  const modelRow = (m: LlmModel, provider?: LlmProvider) => (
    <div key={m.id} className="space-y-2 rounded-lg border border-border/60 bg-card/60 p-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="font-medium">{m.name}</span>
        {state.defaultModelId === m.id ? <Badge>{ui("next.llm.defaultModel")}</Badge> : null}
        {state.fallbackModelId === m.id ? <Badge variant="secondary">{ui("next.llm.fallbackModel")}</Badge> : null}
        {m.gatewayId ? <Badge variant="outline">{gatewayName(m.gatewayId)}</Badge> : null}
        {enabledBadge(m.enabled)}
        <span className="text-muted-foreground text-xs">
          {ui("next.llm.modelMeta", {
            caps: m.capabilities.join("/") || ui("next.llm.capsUnset"),
            price:
              m.inputPrice || m.outputPrice
                ? ui("next.llm.priceValue", {
                    input: m.inputPrice || "?",
                    output: m.outputPrice || "?",
                    currency: m.currency,
                  })
                : ui("next.llm.priceUnknown"),
          })}
          {m.contextWindow ? ` · ${ui("next.llm.contextWindow")} ${fmtNum(Number(m.contextWindow))}` : ""}
        </span>
      </div>
      <div className="flex flex-wrap gap-2">
        {testButtons(m.id, provider?.name ?? m.providerId, m.id)}
        <Button
          size="sm"
          variant="outline"
          disabled={saving || state.defaultModelId === m.id}
          onClick={() => void persist({ ...state, defaultModelId: m.id }, undefined, true)}
        >
          {ui("next.llm.setDefault")}
        </Button>
        <Button
          size="sm"
          variant="outline"
          disabled={saving || state.fallbackModelId === m.id}
          onClick={() => void persist({ ...state, fallbackModelId: m.id }, undefined, true)}
        >
          {ui("next.llm.setFallback")}
        </Button>
        <Button
          size="sm"
          variant="outline"
          onClick={() => {
            setModelForm(m);
            openForm("model");
          }}
        >
          {ui("next.edit")}
        </Button>
        <Button
          size="sm"
          variant="outline"
          disabled={saving}
          onClick={() =>
            void persist(
              { ...state, models: state.models.map((x) => (x.id === m.id ? { ...x, enabled: !x.enabled } : x)) },
              undefined,
              true,
            )
          }
        >
          {m.enabled ? ui("next.disable") : ui("next.enable")}
        </Button>
        <Button
          size="sm"
          variant="destructive"
          disabled={saving}
          onClick={() => {
            if (window.confirm(ui("next.llm.deleteConfirm")))
              void persist({ ...state, models: state.models.filter((x) => x.id !== m.id) });
          }}
        >
          {ui("next.delete")}
        </Button>
      </div>
      {testResult(m.id)}
    </div>
  );

  const providerCard = (p: LlmProvider) => {
    const models = modelsOf(p);
    const synced = isSynced(p);
    return (
      <div key={p.id} className={`${innerCardCls} space-y-3`}>
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="font-semibold">{p.name}</span>
          {synced ? (
            <Badge
              className="border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
              variant="outline"
            >
              {ui("next.llm.source.profile")}
            </Badge>
          ) : (
            <Badge variant="outline">{ui("next.llm.manualBadge")}</Badge>
          )}
          <Badge variant="outline">{p.protocol}</Badge>
          {enabledBadge(p.enabled)}
          <Badge variant="secondary">{ui("next.llm.modelCount", { count: models.length })}</Badge>
          <span className="ml-auto flex flex-wrap gap-2">
            {models.length === 0 ? testButtons(p.id, p.name, "") : null}
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                setProviderForm(p);
                openForm("provider");
              }}
            >
              {ui("next.edit")}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={saving}
              onClick={() =>
                void persist(
                  {
                    ...state,
                    providers: state.providers.map((x) => (x.id === p.id ? { ...x, enabled: !x.enabled } : x)),
                  },
                  undefined,
                  true,
                )
              }
            >
              {p.enabled ? ui("next.disable") : ui("next.enable")}
            </Button>
            <Button
              size="sm"
              variant="destructive"
              disabled={saving}
              onClick={() => {
                if (window.confirm(ui("next.llm.deleteConfirm")))
                  void persist({ ...state, providers: state.providers.filter((x) => x.id !== p.id) });
              }}
            >
              {ui("next.delete")}
            </Button>
          </span>
        </div>
        <p className="break-all text-muted-foreground text-xs">
          {p.baseUrl || ui("next.llm.noBaseUrl")}
          {p.apiPath ? p.apiPath : ""} ·{" "}
          {p.apiKeyEnv.startsWith("profile:")
            ? ui("next.llm.keyFromProfile", { name: p.name })
            : ui("next.llm.keyEnv", { name: p.apiKeyEnv || ui("next.llm.notFilled") })}
        </p>
        {synced ? (
          <p className="text-muted-foreground text-xs">
            {ui("next.llm.syncedNote")}{" "}
            <Link href="/system/llm" className="font-medium text-foreground underline underline-offset-2">
              {ui("next.llm.overview.goModelAccess")}
            </Link>
          </p>
        ) : null}
        {models.length === 0 ? (
          <>
            <p className="text-muted-foreground text-xs">{ui("next.llm.noModelsUnderProvider")}</p>
            {testResult(p.id)}
          </>
        ) : (
          <div className="space-y-2">{models.map((m) => modelRow(m, p))}</div>
        )}
      </div>
    );
  };

  const collapsible = (
    ref: React.RefObject<HTMLDetailsElement | null>,
    open: boolean,
    setOpen: (v: boolean) => void,
    summary: string,
    children: React.ReactNode,
  ) => (
    <details
      ref={ref}
      open={open}
      onToggle={(e) => setOpen(e.currentTarget.open)}
      className="rounded-2xl bg-card ring-1 ring-foreground/8 dark:ring-white/10"
    >
      <summary className="cursor-pointer px-5 py-4 font-semibold text-sm tracking-tight">{summary}</summary>
      <div className="space-y-4 px-5 pb-5">{children}</div>
    </details>
  );

  const usageSection = (u: UsageSummary) => {
    const byModel = u.by_model ?? [];
    const recent = u.recent ?? [];
    const allZero = u.calls === 0 && u.input_tokens === 0 && u.output_tokens === 0;
    const th = "py-2 pr-3 text-left font-medium text-muted-foreground";
    const td = "py-2 pr-3 tabular-nums";
    return (
      <section className={panelCls}>
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <p className="font-semibold text-sm tracking-tight">{ui("next.llm.usageTitle")}</p>
          {usage.updatedAt ? (
            <span className="text-muted-foreground text-xs">
              {ui("next.llm.overview.refreshed", { time: fmtClock(usage.updatedAt) })}
            </span>
          ) : null}
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {statCard(
            ui("next.llm.usage.todayCalls"),
            fmtNum(u.today_calls),
            ui("next.llm.overview.todaySub", {
              input: fmtNum(u.today_input_tokens),
              output: fmtNum(u.today_output_tokens),
            }),
          )}
          {statCard(
            ui("next.llm.usage.totalCalls"),
            fmtNum(u.calls),
            `${ui("next.llm.usage.totalTokens")} ${fmtNum(u.total_tokens ?? u.input_tokens + u.output_tokens)}`,
          )}
          {statCard(
            `${ui("next.ai.inputTokens")} / ${ui("next.ai.outputTokens")}`,
            `${fmtNum(u.input_tokens)} / ${fmtNum(u.output_tokens)}`,
            `${ui("next.llm.usage.cacheRead")} ${fmtNum(u.cache_read)} · ${ui("next.llm.usage.cacheWrite")} ${fmtNum(u.cache_write)}`,
          )}
          {statCard(
            ui("next.llm.usage.avgLatency"),
            u.avg_latency_ms ? ui("next.llm.latencySec", { seconds: fmtSec(u.avg_latency_ms) }) : "—",
            `${ui("next.llm.usage.errors")} ${fmtNum(u.errors)} · ${ui("next.llm.costEstimate")} ${
              u.cost ? u.cost.toFixed(u.cost < 1 ? 4 : 2) : "0"
            }`,
          )}
        </div>
        {allZero ? (
          <p className="rounded-xl border border-border border-dashed bg-muted/30 px-4 py-3 text-muted-foreground text-sm">
            {ui("next.llm.usage.zero")}
          </p>
        ) : null}
        <p className="text-muted-foreground text-xs">{ui("next.llm.requestLogNote")}</p>

        <div className="space-y-2">
          <p className="font-medium text-sm">{ui("next.llm.usage.byModel")}</p>
          {byModel.length === 0 ? (
            <p className="text-muted-foreground text-xs">{ui("next.llm.usage.byModelEmpty")}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-border/60 border-b">
                    <th className={th}>{ui("next.llm.usage.colModel")}</th>
                    <th className={th}>{ui("next.llm.usage.colProfile")}</th>
                    <th className={th}>{ui("next.llm.usage.colCalls")}</th>
                    <th className={th}>{ui("next.llm.usage.colInput")}</th>
                    <th className={th}>{ui("next.llm.usage.colOutput")}</th>
                    <th className={th}>{ui("next.llm.usage.colAvgLatency")}</th>
                    <th className={th}>{ui("next.llm.usage.colErrors")}</th>
                    <th className={th}>{ui("next.llm.usage.colLastAt")}</th>
                  </tr>
                </thead>
                <tbody>
                  {byModel.map((r, i) => (
                    // biome-ignore lint/suspicious/noArrayIndexKey: by_model 无唯一 id，同模型多配置靠下标区分
                    <tr key={`${r.model}-${r.profile ?? ""}-${i}`} className="border-border/60 border-b last:border-0">
                      <td className={`${td} font-medium`}>{r.model || "—"}</td>
                      <td className={td}>{r.profile || "—"}</td>
                      <td className={td}>{fmtNum(r.calls)}</td>
                      <td className={td}>{fmtNum(r.input_tokens)}</td>
                      <td className={td}>{fmtNum(r.output_tokens)}</td>
                      <td className={td}>
                        {r.avg_latency_ms ? ui("next.llm.latencySec", { seconds: fmtSec(r.avg_latency_ms) }) : "—"}
                      </td>
                      <td className={td}>{fmtNum(r.errors)}</td>
                      <td className={td}>{fmtAt(r.last_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="space-y-2">
          <p className="font-medium text-sm">{ui("next.llm.usage.recent")}</p>
          {recent.length === 0 ? (
            <p className="text-muted-foreground text-xs">{ui("next.llm.usage.recentEmpty")}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-border/60 border-b">
                    <th className={th}>{ui("next.llm.usage.colTime")}</th>
                    <th className={th}>{ui("next.llm.usage.colModel")}</th>
                    <th className={th}>{ui("next.llm.usage.colProfile")}</th>
                    <th className={th}>{ui("next.llm.usage.colWorker")}</th>
                    <th className={th}>{ui("next.llm.usage.colTokens")}</th>
                    <th className={th}>{ui("next.llm.usage.colLatency")}</th>
                    <th className={th}>{ui("next.llm.usage.colStatus")}</th>
                    <th className={th}>{ui("next.llm.usage.colSource")}</th>
                  </tr>
                </thead>
                <tbody>
                  {recent.map((r, i) => {
                    const ok = /^(ok|success|succeeded|up)$/i.test(r.status ?? "");
                    return (
                      // biome-ignore lint/suspicious/noArrayIndexKey: recent 无唯一 id，同秒同模型靠下标区分
                      <tr key={`${r.at}-${r.model}-${i}`} className="border-border/60 border-b last:border-0">
                        <td className={td}>{fmtAt(r.at)}</td>
                        <td className={`${td} font-medium`}>{r.model || "—"}</td>
                        <td className={td}>{r.profile || "—"}</td>
                        <td className={td}>{r.worker || "—"}</td>
                        <td className={td}>
                          {fmtNum(r.input_tokens)} / {fmtNum(r.output_tokens)}
                        </td>
                        <td className={td}>
                          {r.latency_ms ? ui("next.llm.latencySec", { seconds: fmtSec(r.latency_ms) }) : "—"}
                        </td>
                        <td className={td}>
                          <Badge
                            variant="outline"
                            className={
                              ok
                                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                                : "border-destructive/40 bg-destructive/5 text-destructive"
                            }
                          >
                            {ok ? ui("next.llm.usage.statusOk") : r.status || ui("next.llm.usage.statusFailed")}
                          </Badge>
                        </td>
                        <td className={td}>{r.source || "—"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>
    );
  };

  const u = usage.data;
  const providerEditing = state.providers.some((p) => p.id === providerForm.id);
  const modelEditing = state.models.some((m) => m.id === modelForm.id);
  const gatewayEditing = state.gateways.some((g) => g.id === gatewayForm.id);

  return (
    <PageShell title={ui("next.llm.title")} desc={ui("next.llm.desc")}>
      {loadError ? (
        <p className="rounded-lg border border-destructive/50 p-3 text-destructive text-sm">
          {ui("next.llm.loadFailed", { error: loadError })}
        </p>
      ) : null}
      {!loaded && !loadError ? <p className="text-muted-foreground text-sm">{ui("next.loading")}</p> : null}
      {msg ? (
        <p
          className={`rounded-xl border px-3.5 py-2.5 text-sm ${msgFailed ? "border-destructive/40 bg-destructive/5 text-destructive" : "border-emerald-500/30 bg-emerald-500/5 text-foreground"}`}
        >
          {msg}
        </p>
      ) : null}

      {/* 顶部概览条：同步状态 / 默认模型 / 规模 / 今日用量 / 刷新 */}
      <section className={panelCls}>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {statCard(
            ui("next.llm.overview.sync"),
            syncedCount > 0 ? ui("next.llm.overview.synced", { count: syncedCount }) : ui("next.llm.overview.syncNone"),
            ui("next.llm.overview.syncSub", { manual: state.providers.length - syncedCount }),
          )}
          {statCard(
            ui("next.llm.defaultModel"),
            defaultModel ? defaultModel.name : ui("next.llm.notSet"),
            defaultModel
              ? ui("next.llm.overview.defaultSub", { provider: providerName(defaultModel.providerId) })
              : ui("next.llm.modelsEmpty"),
          )}
          {statCard(
            ui("next.llm.overview.providersModels"),
            `${state.providers.length} / ${state.models.length}`,
            ui("next.llm.overview.enabledCount", { count: state.models.filter((m) => m.enabled).length }),
          )}
          {statCard(
            ui("next.llm.overview.today"),
            u
              ? `${fmtNum(u.today_calls)} / ${fmtNum((u.today_input_tokens ?? 0) + (u.today_output_tokens ?? 0))}`
              : "—",
            u
              ? ui("next.llm.overview.todaySub", {
                  input: fmtNum(u.today_input_tokens),
                  output: fmtNum(u.today_output_tokens),
                })
              : ui("next.loading"),
          )}
        </div>
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <span className="text-muted-foreground">
            {refreshedAt
              ? ui("next.llm.overview.refreshed", { time: fmtClock(refreshedAt) })
              : ui("next.llm.overview.notRefreshed")}
          </span>
          <Button
            size="sm"
            variant="outline"
            disabled={refreshing}
            onClick={() => {
              void load(false, true);
              usage.reload();
            }}
          >
            {refreshing ? ui("next.loading") : ui("next.llm.overview.refreshNow")}
          </Button>
          <Button size="sm" variant="ghost" asChild>
            <Link href="/system/llm">{ui("next.llm.overview.goModelAccess")}</Link>
          </Button>
        </div>
        {loaded && state.providers.length === 0 && state.models.length === 0 ? (
          <div className="flex flex-wrap items-center gap-3 rounded-xl border border-border border-dashed bg-muted/30 px-4 py-3 text-sm">
            <span className="text-muted-foreground">{ui("next.llm.overview.emptyGuide")}</span>
            <Button size="sm" asChild>
              <Link href="/system/llm">{ui("next.llm.overview.goModelAccess")}</Link>
            </Button>
          </div>
        ) : null}
      </section>

      {/* Provider / 模型合并卡片 */}
      <section className={panelCls}>
        <p className="font-semibold text-sm tracking-tight">
          {ui("next.llm.cardsTitle", { providers: state.providers.length, models: state.models.length })}
        </p>
        {state.providers.length === 0 ? (
          <p className="text-muted-foreground text-sm">{ui("next.llm.providersEmpty")}</p>
        ) : (
          <div className="grid gap-3 xl:grid-cols-2">{state.providers.map(providerCard)}</div>
        )}
        {orphanModels.length > 0 ? (
          <div className={`${innerCardCls} space-y-3`}>
            <p className="font-semibold text-sm">{ui("next.llm.orphanModels")}</p>
            <div className="space-y-2">{orphanModels.map((m) => modelRow(m))}</div>
          </div>
        ) : null}
      </section>

      {/* 新增/编辑 Provider（折叠） */}
      {collapsible(
        providerFormRef,
        providerOpen,
        setProviderOpen,
        providerEditing ? ui("next.llm.editProvider", { name: providerForm.name }) : ui("next.llm.addProvider"),
        <>
          {isSynced(providerForm) ? <p className="text-muted-foreground text-xs">{ui("next.llm.syncedNote")}</p> : null}
          <div className="grid gap-3 md:grid-cols-3">
            {text(
              ui("next.llm.providerName"),
              providerForm.name,
              (v) => setProviderForm({ ...providerForm, name: v }),
              ui("next.llm.providerNamePh"),
            )}
            {select(
              ui("next.llm.sourceType"),
              providerForm.sourceType,
              (v) => setProviderForm({ ...providerForm, sourceType: v }),
              [
                ["official", ui("next.llm.source.official")],
                ["relay", ui("next.llm.source.relay")],
                ["local", ui("next.llm.source.local")],
                ["enterprise", ui("next.llm.source.enterprise")],
                ...(providerForm.sourceType === "profile"
                  ? [["profile", ui("next.llm.source.profile")] as [string, string]]
                  : []),
              ],
            )}
            {select(
              ui("next.llm.protocol"),
              providerForm.protocol,
              (v) => setProviderForm({ ...providerForm, protocol: v }),
              [
                ["openai-compatible", ui("next.llm.protocol.openai")],
                ["anthropic", "Anthropic"],
                ["gemini", "Gemini"],
                ["deepseek-compatible", ui("next.llm.protocol.deepseek")],
                ["ollama", "Ollama"],
                ["azure", "Azure OpenAI"],
                ["custom", ui("next.llm.protocol.custom")],
              ],
            )}
            {text(
              ui("next.llm.baseUrl"),
              providerForm.baseUrl,
              (v) => setProviderForm({ ...providerForm, baseUrl: v }),
              ui("next.llm.baseUrlPh"),
            )}
            {text(
              ui("next.llm.apiPath"),
              providerForm.apiPath,
              (v) => setProviderForm({ ...providerForm, apiPath: v }),
              ui("next.llm.apiPathPh"),
            )}
            {text(
              ui("next.llm.keyEnvLabel"),
              providerForm.apiKeyEnv,
              (v) => setProviderForm({ ...providerForm, apiKeyEnv: v }),
              ui("next.llm.keyEnvPh"),
            )}
            {text(
              ui("next.llm.customHeaders"),
              providerForm.customHeaders,
              (v) => setProviderForm({ ...providerForm, customHeaders: v }),
              ui("next.llm.customHeadersPh"),
            )}
            {providerForm.protocol === "custom" || providerForm.mapping
              ? text(
                  ui("next.llm.mapping"),
                  providerForm.mapping,
                  (v) => setProviderForm({ ...providerForm, mapping: v }),
                  ui("next.llm.mappingPh"),
                )
              : null}
            {text(ui("next.llm.timeout"), providerForm.timeoutSec, (v) =>
              setProviderForm({ ...providerForm, timeoutSec: v }),
            )}
            {text(ui("next.llm.retry"), providerForm.retry, (v) => setProviderForm({ ...providerForm, retry: v }))}
            {text(
              ui("next.llm.concurrency"),
              providerForm.concurrency,
              (v) => setProviderForm({ ...providerForm, concurrency: v }),
              ui("next.llm.unlimitedPh"),
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => void saveProvider()} disabled={saving}>
              {saving ? ui("next.llm.saving") : ui("next.llm.saveProvider")}
            </Button>
            {providerEditing ? (
              <Button
                variant="outline"
                onClick={() => {
                  setProviderForm(blankProvider());
                  setProviderOpen(false);
                }}
              >
                {ui("next.llm.cancelEdit")}
              </Button>
            ) : null}
          </div>
        </>,
      )}

      {/* 新增/编辑模型（折叠） */}
      {collapsible(
        modelFormRef,
        modelOpen,
        setModelOpen,
        modelEditing ? ui("next.llm.editModel", { name: modelForm.name }) : ui("next.llm.addModel"),
        <>
          <div className="grid gap-3 md:grid-cols-3">
            {text(
              ui("next.llm.modelName"),
              modelForm.name,
              (v) => setModelForm({ ...modelForm, name: v }),
              ui("next.llm.modelNamePh"),
            )}
            {select(
              ui("next.llm.modelProvider"),
              modelForm.providerId,
              (v) => setModelForm({ ...modelForm, providerId: v }),
              [["", ui("next.llm.notSelected")], ...state.providers.map((p) => [p.id, p.name] as [string, string])],
            )}
            {select(
              ui("next.llm.viaGateway"),
              modelForm.gatewayId,
              (v) => setModelForm({ ...modelForm, gatewayId: v }),
              [["", ui("next.llm.direct")], ...state.gateways.map((g) => [g.id, g.name] as [string, string])],
            )}
            {text(
              ui("next.llm.contextWindow"),
              modelForm.contextWindow,
              (v) => setModelForm({ ...modelForm, contextWindow: v }),
              ui("next.llm.contextWindowPh"),
            )}
            {text(
              ui("next.llm.inputPrice"),
              modelForm.inputPrice,
              (v) => setModelForm({ ...modelForm, inputPrice: v }),
              ui("next.llm.inputPricePh"),
            )}
            {text(ui("next.llm.outputPrice"), modelForm.outputPrice, (v) =>
              setModelForm({ ...modelForm, outputPrice: v }),
            )}
            {text(ui("next.llm.cacheReadPrice"), modelForm.cacheReadPrice, (v) =>
              setModelForm({ ...modelForm, cacheReadPrice: v }),
            )}
            {text(ui("next.llm.cacheWritePrice"), modelForm.cacheWritePrice, (v) =>
              setModelForm({ ...modelForm, cacheWritePrice: v }),
            )}
            {text(ui("next.llm.currency"), modelForm.currency, (v) => setModelForm({ ...modelForm, currency: v }))}
            {text(
              ui("next.llm.priceEffectiveAt"),
              modelForm.priceEffectiveAt,
              (v) => setModelForm({ ...modelForm, priceEffectiveAt: v }),
              ui("next.llm.priceEffectiveAtPh"),
            )}
          </div>
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <span className="text-muted-foreground">{ui("next.llm.capabilities")}</span>
            {CAPABILITIES.map((c) => (
              <label key={c} className="flex items-center gap-1">
                <input
                  type="checkbox"
                  checked={modelForm.capabilities.includes(c)}
                  onChange={(e) =>
                    setModelForm({
                      ...modelForm,
                      capabilities: e.target.checked
                        ? [...modelForm.capabilities, c]
                        : modelForm.capabilities.filter((x) => x !== c),
                    })
                  }
                />
                {c}
              </label>
            ))}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => void saveModel()} disabled={saving}>
              {saving ? ui("next.llm.saving") : ui("next.llm.saveModel")}
            </Button>
            {modelEditing ? (
              <Button
                variant="outline"
                onClick={() => {
                  setModelForm(blankModel());
                  setModelOpen(false);
                }}
              >
                {ui("next.llm.cancelEdit")}
              </Button>
            ) : null}
          </div>
        </>,
      )}

      {/* Gateway（整区折叠）：列表 + 新增/编辑 */}
      {collapsible(
        gatewayRef,
        gatewayOpen,
        setGatewayOpen,
        ui("next.llm.gateways", { count: state.gateways.length }),
        <>
          <p className="text-muted-foreground text-xs">{ui("next.llm.gatewayDesc")}</p>
          {state.gateways.length === 0 ? (
            <p className="text-muted-foreground text-sm">{ui("next.llm.gatewaysEmpty")}</p>
          ) : null}
          {state.gateways.map((g) => (
            <div
              key={g.id}
              className="flex flex-wrap items-center gap-2 rounded-xl border border-border bg-muted/30 p-3.5 text-sm"
            >
              <span className="font-medium">{g.name}</span>
              <Badge variant="outline">{g.kind}</Badge>
              {enabledBadge(g.enabled)}
              <span className="text-muted-foreground text-xs">{g.baseUrl || ui("next.llm.noAddress")}</span>
              <span className="ml-auto flex gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setGatewayForm(g);
                    openForm("gateway");
                  }}
                >
                  {ui("next.edit")}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={saving}
                  onClick={() =>
                    void persist(
                      {
                        ...state,
                        gateways: state.gateways.map((x) => (x.id === g.id ? { ...x, enabled: !x.enabled } : x)),
                      },
                      undefined,
                      true,
                    )
                  }
                >
                  {g.enabled ? ui("next.disable") : ui("next.enable")}
                </Button>
                <Button
                  size="sm"
                  variant="destructive"
                  disabled={saving}
                  onClick={() => {
                    if (window.confirm(ui("next.llm.deleteConfirm")))
                      void persist({ ...state, gateways: state.gateways.filter((x) => x.id !== g.id) });
                  }}
                >
                  {ui("next.delete")}
                </Button>
              </span>
            </div>
          ))}
          <p className="font-medium text-sm">
            {gatewayEditing ? ui("next.llm.editGateway", { name: gatewayForm.name }) : ui("next.llm.addGateway")}
          </p>
          <div className="grid gap-3 md:grid-cols-3">
            {text(ui("next.llm.gatewayName"), gatewayForm.name, (v) => setGatewayForm({ ...gatewayForm, name: v }))}
            {select(ui("next.llm.gatewayKind"), gatewayForm.kind, (v) => setGatewayForm({ ...gatewayForm, kind: v }), [
              ["relay", ui("next.llm.kind.relay")],
              ["local", ui("next.llm.kind.local")],
              ["enterprise", ui("next.llm.kind.enterprise")],
              ["litellm", "LiteLLM Proxy"],
              ["ollama", "Ollama"],
              ["vllm", "vLLM"],
              ["lmstudio", "LM Studio"],
              ["llamacpp", "llama.cpp Server"],
              ["localai", "LocalAI"],
              ["custom", ui("next.llm.kind.custom")],
            ])}
            {text(
              ui("next.llm.gatewayAddress"),
              gatewayForm.baseUrl,
              (v) => setGatewayForm({ ...gatewayForm, baseUrl: v }),
              ui("next.llm.gatewayAddressPh"),
            )}
            {text(ui("next.llm.apiPath"), gatewayForm.apiPath, (v) => setGatewayForm({ ...gatewayForm, apiPath: v }))}
            {text(
              ui("next.llm.authEnv"),
              gatewayForm.authEnv,
              (v) => setGatewayForm({ ...gatewayForm, authEnv: v }),
              ui("next.llm.authEnvPh"),
            )}
            {text(
              ui("next.llm.healthPath"),
              gatewayForm.healthPath,
              (v) => setGatewayForm({ ...gatewayForm, healthPath: v }),
              ui("next.llm.healthPathPh"),
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => void saveGateway()} disabled={saving}>
              {saving ? ui("next.llm.saving") : ui("next.llm.saveGateway")}
            </Button>
            {gatewayEditing ? (
              <Button variant="outline" onClick={() => setGatewayForm(blankGateway())}>
                {ui("next.llm.cancelEdit")}
              </Button>
            ) : null}
          </div>
        </>,
      )}

      {/* Agent 分配网格 + 故障转移 */}
      <section className={panelCls}>
        <div className="space-y-1">
          <p className="font-semibold text-sm tracking-tight">{ui("next.llm.assignments")}</p>
          <p className="text-muted-foreground text-xs">{ui("next.llm.assignmentsDesc")}</p>
        </div>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {state.assignments.map((a) => (
            <div key={a.agent} className={`${innerCardCls} space-y-3`}>
              <div>
                <p className="font-medium text-sm">{ui(`next.llm.agent.${a.agent}.name`)}</p>
                <p className="text-muted-foreground text-xs">
                  {ui(`next.llm.agent.${a.agent}.desc`)} · {a.agent}
                </p>
              </div>
              {select(
                ui("next.llm.modelName"),
                a.modelId,
                (v) => {
                  void persist(
                    {
                      ...state,
                      assignments: state.assignments.map((x) => (x.agent === a.agent ? { ...x, modelId: v } : x)),
                    },
                    undefined,
                    true,
                  );
                },
                [
                  ["", `${ui("next.llm.useDefaultModel")}（${modelName(state.defaultModelId)}）`],
                  ...state.models.map((m) => [m.id, m.name] as [string, string]),
                ],
              )}
              {text(
                ui("next.llm.tokenBudget"),
                a.budgetTokens,
                (v) =>
                  setState({
                    ...state,
                    assignments: state.assignments.map((x) => (x.agent === a.agent ? { ...x, budgetTokens: v } : x)),
                  }),
                ui("next.llm.unlimitedPh"),
              )}
            </div>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-4 text-sm">
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={state.failoverEnabled}
              disabled={saving}
              onChange={(e) => void persist({ ...state, failoverEnabled: e.target.checked }, undefined, true)}
            />
            {ui("next.llm.failover", { model: modelName(state.fallbackModelId) })}
          </label>
          <Button variant="outline" disabled={saving} onClick={() => void persist(state)}>
            {saving ? ui("next.llm.saving") : ui("next.llm.saveAll")}
          </Button>
        </div>
        <p className="text-muted-foreground text-xs">{ui("next.llm.backendNote")}</p>
      </section>

      {/* 用量统计：今日/累计、缓存、延迟、错误、成本、by_model、recent */}
      <QueryState query={usage}>{(data) => usageSection(data)}</QueryState>
    </PageShell>
  );
}
