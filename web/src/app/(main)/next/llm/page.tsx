"use client";
// LLM 管理中心。作者：火柴(huocai250)。按提示词第九章 + 16.6 实现：
// Provider/Gateway/Model 列表与增删改、启停、默认/备用模型、Agent 模型分配、
// 模型能力、价格表、故障转移、连接测试、Token/成本（后端用量接口）。
// 配置存后端（GET/PUT /api/next/llm/config），不存浏览器 localStorage；
// API Key 只填环境变量名、绝不填/不回显明文（9.1）；连接测试调后端真实测试
// （POST /api/next/llm/test，后端用环境变量中的 Key 请求 Provider）。
// 保存以服务端返回为准，失败明确提示不假成功。文案走 i18n；用量 15s 轮询。
import { useEffect, useRef, useState } from "react";

import { InfoCard, PageShell, QueryState, useNextQuery } from "@/components/next/next-ui";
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
  nextApi,
  sanitizeLlmConfig,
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

export default function Page() {
  const { ui } = useUITranslation();
  const [state, setState] = useState<LlmConfig>(EMPTY_STATE);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [providerForm, setProviderForm] = useState<LlmProvider>(blankProvider);
  const [gatewayForm, setGatewayForm] = useState<LlmGateway>(blankGateway);
  const [modelForm, setModelForm] = useState<LlmModel>(blankModel);
  const [msg, setMsg] = useState("");
  const [msgFailed, setMsgFailed] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const usage = useNextQuery(() => nextApi.usage());

  const savingRef = useRef(false);
  const stateRef = useRef(state);
  stateRef.current = state;

  useEffect(() => {
    let alive = true;
    const load = (initial: boolean) => {
      if (!initial && (savingRef.current || document.hidden)) return;
      nextApi
        .llmConfig()
        .then((config) => {
          if (!alive) return;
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
          // 无变化不替换状态，避免整表重渲染闪烁；有变化（如模型接入
          // 切换了激活配置）才更新，默认模型随之同步。
          if (JSON.stringify(merged) !== JSON.stringify(stateRef.current)) setState(merged);
          setLoaded(true);
          setLoadError("");
        })
        .catch((e: unknown) => {
          if (alive && initial) setLoadError(e instanceof Error ? e.message : String(e));
        });
    };
    load(true);
    // 定时+聚焦刷新：模型接入页切换激活后，本页默认模型自动跟随，
    // 不用手动刷新，也不会拿旧状态整表保存覆盖后端同步结果。
    const timer = setInterval(() => load(false), 15000);
    const onFocus = () => load(false);
    window.addEventListener("focus", onFocus);
    return () => {
      alive = false;
      clearInterval(timer);
      window.removeEventListener("focus", onFocus);
    };
  }, []);

  // 保存到后端。quick（设默认/设备用/启停）：乐观更新、不清提示条、
  // 不弹保存提示、服务端回显无变化不整表替换——点一下不闪。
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
        (agent) =>
          merged.assignments.find((a) => a.agent === agent) ?? { agent, modelId: "", budgetTokens: "" },
      );
      if (JSON.stringify(merged) !== JSON.stringify(next)) setState(merged);
      setLoaded(true);
      setLoadError("");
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
  const providerName = (id: string) => state.providers.find((p) => p.id === id)?.name || ui("next.llm.noProviderName");
  const gatewayName = (id: string) => state.gateways.find((g) => g.id === id)?.name || ui("next.llm.noGatewayName");
  const modelName = (id: string) => state.models.find((m) => m.id === id)?.name || ui("next.llm.notSet");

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
    if (ok) setProviderForm(blankProvider());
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
    if (ok) setModelForm(blankModel());
  }

  async function testConnection() {
    const model = state.models.find((m) => m.id === state.defaultModelId) ?? state.models[0];
    if (!model) {
      setMsgFailed(true);
      setMsg(ui("next.llm.testNoModel"));
      return;
    }
    setTesting(true);
    setMsg("");
    setMsgFailed(false);
    try {
      const r = await nextApi.testLlm({ providerId: model.providerId, gatewayId: model.gatewayId, modelId: model.id });
      if (r.ok) {
        setMsg(
          ui("next.llm.testOk", {
            model: r.model ?? model.name,
            latency: r.latency_ms ?? "?",
            detail: r.detail ?? "",
          }),
        );
      } else {
        setMsgFailed(true);
        setMsg(ui("next.llm.testFailed", { error: r.error ?? r.detail ?? "ok=false" }));
      }
    } catch (e) {
      setMsgFailed(true);
      setMsg(ui("next.llm.testFailed", { error: e instanceof Error ? e.message : String(e) }));
    } finally {
      setTesting(false);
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
        className="h-9 w-full rounded-md border bg-transparent px-2 text-sm"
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
          className={`rounded-lg border p-3 text-sm ${msgFailed ? "border-destructive/50 text-destructive" : "text-muted-foreground"}`}
        >
          {msg}
        </p>
      ) : null}

      {/* Provider 列表 + 新增/编辑 */}
      <section className="space-y-3 rounded-lg border p-4">
        <p className="font-medium text-sm">{ui("next.llm.providers", { count: state.providers.length })}</p>
        {state.providers.length === 0 ? (
          <p className="text-muted-foreground text-sm">{ui("next.llm.providersEmpty")}</p>
        ) : null}
        {state.providers.map((p) => (
          <div key={p.id} className="flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm">
            <span className="font-medium">{p.name}</span>
            <Badge variant="outline">{p.sourceType === "profile" ? ui("next.llm.source.profile") : p.sourceType}</Badge>
            <Badge variant="outline">{p.protocol}</Badge>
            {enabledBadge(p.enabled)}
            <span className="text-muted-foreground text-xs">
              {p.baseUrl || ui("next.llm.noBaseUrl")} ·{" "}
              {p.apiKeyEnv.startsWith("profile:")
                ? ui("next.llm.keyFromProfile", { name: p.name })
                : ui("next.llm.keyEnv", { name: p.apiKeyEnv || ui("next.llm.notFilled") })}
            </span>
            <span className="ml-auto flex gap-2">
              <Button size="sm" variant="outline" onClick={() => setProviderForm(p)}>
                {ui("next.edit")}
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={saving}
                onClick={() =>
                  persist({
                    ...state,
                    providers: state.providers.map((x) => (x.id === p.id ? { ...x, enabled: !x.enabled } : x)),
                  }, undefined, true)
                }
              >
                {p.enabled ? ui("next.disable") : ui("next.enable")}
              </Button>
              <Button
                size="sm"
                variant="destructive"
                disabled={saving}
                onClick={() => { if (window.confirm(ui("next.llm.deleteConfirm"))) void persist({ ...state, providers: state.providers.filter((x) => x.id !== p.id) }); }}
              >
                {ui("next.delete")}
              </Button>
            </span>
          </div>
        ))}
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
        <Button onClick={saveProvider} disabled={saving}>
          {saving ? ui("next.llm.saving") : ui("next.llm.saveProvider")}
        </Button>
      </section>

      {/* Gateway 列表 + 新增/编辑 */}
      <section className="space-y-3 rounded-lg border p-4">
        <p className="font-medium text-sm">{ui("next.llm.gateways", { count: state.gateways.length })}</p>
        {state.gateways.length === 0 ? (
          <p className="text-muted-foreground text-sm">{ui("next.llm.gatewaysEmpty")}</p>
        ) : null}
        {state.gateways.map((g) => (
          <div key={g.id} className="flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm">
            <span className="font-medium">{g.name}</span>
            <Badge variant="outline">{g.kind}</Badge>
            {enabledBadge(g.enabled)}
            <span className="text-muted-foreground text-xs">{g.baseUrl || ui("next.llm.noAddress")}</span>
            <span className="ml-auto flex gap-2">
              <Button size="sm" variant="outline" onClick={() => setGatewayForm(g)}>
                {ui("next.edit")}
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={saving}
                onClick={() =>
                  persist({
                    ...state,
                    gateways: state.gateways.map((x) => (x.id === g.id ? { ...x, enabled: !x.enabled } : x)),
                  }, undefined, true)
                }
              >
                {g.enabled ? ui("next.disable") : ui("next.enable")}
              </Button>
              <Button
                size="sm"
                variant="destructive"
                disabled={saving}
                onClick={() => { if (window.confirm(ui("next.llm.deleteConfirm"))) void persist({ ...state, gateways: state.gateways.filter((x) => x.id !== g.id) }); }}
              >
                {ui("next.delete")}
              </Button>
            </span>
          </div>
        ))}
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
        <Button onClick={saveGateway} disabled={saving}>
          {saving ? ui("next.llm.saving") : ui("next.llm.saveGateway")}
        </Button>
      </section>

      {/* Model 列表 + 新增/编辑 + 能力 + 价格 */}
      <section className="space-y-3 rounded-lg border p-4">
        <p className="font-medium text-sm">{ui("next.llm.models", { count: state.models.length })}</p>
        {state.models.length === 0 ? (
          <p className="text-muted-foreground text-sm">{ui("next.llm.modelsEmpty")}</p>
        ) : null}
        {state.models.map((m) => (
          <div key={m.id} className="flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm">
            <span className="font-medium">{m.name}</span>
            <Badge variant="outline">{providerName(m.providerId)}</Badge>
            <Badge variant="outline">{gatewayName(m.gatewayId)}</Badge>
            {state.defaultModelId === m.id ? <Badge>{ui("next.llm.defaultModel")}</Badge> : null}
            {state.fallbackModelId === m.id ? <Badge variant="secondary">{ui("next.llm.fallbackModel")}</Badge> : null}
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
            </span>
            <span className="ml-auto flex gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={saving}
                onClick={() => persist({ ...state, defaultModelId: m.id }, undefined, true)}
              >
                {ui("next.llm.setDefault")}
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={saving}
                onClick={() => persist({ ...state, fallbackModelId: m.id }, undefined, true)}
              >
                {ui("next.llm.setFallback")}
              </Button>
              <Button size="sm" variant="outline" onClick={() => setModelForm(m)}>
                {ui("next.edit")}
              </Button>
              <Button
                size="sm"
                variant="destructive"
                disabled={saving}
                onClick={() => { if (window.confirm(ui("next.llm.deleteConfirm"))) void persist({ ...state, models: state.models.filter((x) => x.id !== m.id) }); }}
              >
                {ui("next.delete")}
              </Button>
            </span>
          </div>
        ))}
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
          {select(ui("next.llm.viaGateway"), modelForm.gatewayId, (v) => setModelForm({ ...modelForm, gatewayId: v }), [
            ["", ui("next.llm.direct")],
            ...state.gateways.map((g) => [g.id, g.name] as [string, string]),
          ])}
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
        <Button onClick={saveModel} disabled={saving}>
          {saving ? ui("next.llm.saving") : ui("next.llm.saveModel")}
        </Button>
      </section>

      {/* Agent 分配 + 故障转移 + 连接测试 */}
      <section className="space-y-3 rounded-lg border p-4">
        <p className="font-medium text-sm">{ui("next.llm.assignments")}</p>
        <div className="grid gap-3 md:grid-cols-2">
          {state.assignments.map((a) => (
            <div key={a.agent} className="grid grid-cols-2 gap-2">
              {select(
                ui("next.llm.agent", { agent: a.agent }),
                a.modelId,
                (v) => {
                  void persist({
                    ...state,
                    assignments: state.assignments.map((x) => (x.agent === a.agent ? { ...x, modelId: v } : x)),
                  });
                },
                [["", ui("next.llm.useDefaultModel")], ...state.models.map((m) => [m.id, m.name] as [string, string])],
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
              onChange={(e) => persist({ ...state, failoverEnabled: e.target.checked })}
            />
            {ui("next.llm.failover", { model: modelName(state.fallbackModelId) })}
          </label>
          <Button variant="outline" disabled={saving} onClick={() => persist(state)}>
            {saving ? ui("next.llm.saving") : ui("next.llm.saveAll")}
          </Button>
          <Button onClick={testConnection} disabled={testing}>
            {testing ? ui("next.llm.testing") : ui("next.llm.test")}
          </Button>
          {msg ? (
            <span className={msgFailed ? "text-destructive" : "text-muted-foreground"}>{msg}</span>
          ) : null}
        </div>
        <p className="text-muted-foreground text-xs">{ui("next.llm.backendNote")}</p>
      </section>

      {/* Token / 成本 / 请求记录 / 错误日志 */}
      <QueryState query={usage}>
        {(u) => (
          <InfoCard
            title={ui("next.llm.usageTitle")}
            rows={[
              [ui("next.llm.requests"), String(u.calls)],
              [ui("next.ai.inputTokens"), String(u.input_tokens)],
              [ui("next.ai.outputTokens"), String(u.output_tokens)],
              [ui("next.llm.costEstimate"), String(u.cost)],
            ]}
          />
        )}
      </QueryState>
      <p className="rounded-lg border p-3 text-muted-foreground text-sm">{ui("next.llm.requestLogNote")}</p>
    </PageShell>
  );
}
