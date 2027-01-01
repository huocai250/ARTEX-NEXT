// ARTEX NEXT API client（读+写）。作者：火柴(huocai250)。参考 ARTEX / ARTEX-Pro，AGPL-3.0。
// 消费后端 /api/next/*（以后端实际路由/字段为准，适配层见文件后半）。真实 fetch：
// 失败抛 NextApiError（带 HTTP 状态与后端 error 文案），不降级 mock、不编造数据、
// 不假成功（写操作以服务端返回为准）。
import { auth } from "@/lib/auth";
import {
  formatLlmCustomHeaders,
  formatLlmNumber,
  parseLlmCustomHeaders,
  parseLlmMapping,
  parseLlmNonNegativeDecimal,
  parseLlmNonNegativeInteger,
} from "./next-llm-config";

export class NextApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
  ) {
    super(message);
    this.name = "NextApiError";
  }
}

async function requestJSON<T>(method: string, url: string, body?: unknown): Promise<T> {
  const token = auth.getToken();
  const headers: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let r: Response;
  try {
    r = await fetch(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (e) {
    throw new NextApiError(`请求 ${url} 失败：${e instanceof Error ? e.message : String(e)}`, 0);
  }
  if (!r.ok) {
    let detail = "";
    try {
      const b = (await r.json()) as { error?: unknown };
      if (typeof b.error === "string" && b.error.trim()) detail = b.error.trim();
    } catch {
      // 非 JSON 错误响应：只报状态码。
    }
    throw new NextApiError(detail ? `${url} 返回 ${r.status}：${detail}` : `${url} 返回 ${r.status}`, r.status);
  }
  if (r.status === 204) return undefined as T;
  return (await r.json()) as T;
}

// 语料导入正文是 JSONL 文本，不能再被 JSON.stringify 包成一个字符串。
async function postRawText<T>(url: string, body: string): Promise<T> {
  const token = auth.getToken();
  const headers: Record<string, string> = { "Content-Type": "application/x-ndjson" };
  if (token) headers.Authorization = `Bearer ${token}`;
  let r: Response;
  try {
    r = await fetch(url, { method: "POST", headers, body });
  } catch (e) {
    throw new NextApiError(`请求 ${url} 失败：${e instanceof Error ? e.message : String(e)}`, 0);
  }
  if (!r.ok) {
    let detail = "";
    try {
      const b = (await r.json()) as { error?: unknown };
      if (typeof b.error === "string" && b.error.trim()) detail = b.error.trim();
    } catch {
      // 非 JSON 错误响应：只报状态码。
    }
    throw new NextApiError(detail ? `${url} 返回 ${r.status}：${detail}` : `${url} 返回 ${r.status}`, r.status);
  }
  return (await r.json()) as T;
}

const getJSON = <T>(url: string) => requestJSON<T>("GET", url);
const postJSON = <T>(url: string, body: unknown = {}) => requestJSON<T>("POST", url, body);

const q = (taskId: string) => (taskId ? `?task_id=${encodeURIComponent(taskId)}` : "");
const opt = (v: string | undefined) => (v?.trim() ? v.trim() : undefined);
function corpusQuery(input: CorpusSearchInput): string {
  const p = new URLSearchParams();
  for (const key of ["query", "component", "tag", "cwe", "cve"] as const) {
    const value = input[key]?.trim();
    if (value) p.set(key === "query" ? "q" : key, value);
  }
  if (input.limit !== undefined && Number.isInteger(input.limit) && input.limit > 0)
    p.set("limit", String(input.limit));
  const encoded = p.toString();
  return encoded ? `?${encoded}` : "";
}

export interface Health {
  ok: boolean;
  subsystem?: string;
  enabled?: boolean;
  store_wired?: boolean;
  count?: number;
}
export interface ToolDef {
  name: string;
  category?: string;
  description?: string;
  version?: string;
  path?: string; // 空 = 未安装（后端 ToolDef 约定）
  exec_mode?: string;
  risk?: string;
  healthy?: boolean;
  health?: string;
  params?: { name: string; type: string; required?: boolean; enum?: string[]; default?: unknown }[];
  platforms?: string[];
  arch?: string[];
  applicable_targets?: string;
  output_format?: string;
  permissions?: string;
  error_handling?: string;
  argv?: string[];
}
export interface SurfaceEntry {
  id: string;
  asset_id: string;
  category: string;
  title: string;
  severity: string;
  confidence: string;
  evidence_ref: string;
  rationale: string;
  priority: number;
}
export interface AdviceRecord {
  id: string;
  kind: string;
  title: string;
  rationale: string;
  evidence_refs?: string[];
  priority: number;
  risk_level: string;
  requires_approval: boolean;
  confidence: string;
}
export interface QuotaRow {
  task_id: string;
  kind: string;
  used: number;
  limit: number;
}
// GET /api/next/usage：旧字段 calls/input_tokens/output_tokens/cost 恒有；
// 扩展字段（total/cache/errors/avg_latency_ms/today_*/by_model/recent）
// 后端逐步接线，旧后端可能缺失，消费方一律容错（缺失按 0/空展示并注明口径）。
export interface UsageByModel {
  model: string;
  profile?: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  avg_latency_ms?: number;
  errors?: number;
  last_at?: string;
}
export interface UsageRecentCall {
  at: string;
  model: string;
  profile?: string;
  worker?: string;
  input_tokens: number;
  output_tokens: number;
  latency_ms?: number;
  status: string;
  source?: string;
}
export interface UsageSummary {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cost: number;
  total_tokens?: number;
  cache_read?: number;
  cache_write?: number;
  errors?: number;
  avg_latency_ms?: number;
  today_calls?: number;
  today_input_tokens?: number;
  today_output_tokens?: number;
  by_model?: UsageByModel[];
  recent?: UsageRecentCall[];
}
export interface TopoNode {
  id: string;
  kind: string;
  label: string;
  critical?: boolean;
  exposure?: string;
  updated_at?: string;
}
export interface TopoEdge {
  from: string;
  to: string;
  kind: string;
  evidence: string;
  confidence: string;
}
export interface AttackPath {
  id: string;
  steps?: string[];
  target: string;
  kind: string;
  risk?: string;
  feasibility?: string;
  suggestion?: string;
  status: string;
}
export interface ToolExecution {
  task_id?: string;
  execution_status?: string; // 后端 ToolResult 状态（ok|error|denied|timeout）
  tool_name: string;
  source?: string;
  target?: string;
  risk: string;
  status: string;
  reason?: string;
  evidence?: string[];
  raw_output?: string; // 原始输出完整呈现（仅凭据脱敏）
  arg_keys?: string[];
  exit_code: number;
  duration_ms: number;
  at: string;
}
export interface MigrationItem {
  version: number;
  name: string;
  applied: boolean;
}
export type TaskAutomationStatus =
  | "queued"
  | "paused"
  | "running"
  | "achieved"
  | "incomplete"
  | "failed"
  | "cancelled"
  | "stopped"
  | "already_running";
export interface TaskAutomationSnapshot {
  task_id: string;
  status: TaskAutomationStatus;
  stop_reason?: string;
  stop_note?: string;
  error?: string;
  rounds?: number;
  run_id?: string;
  resume_count?: number;
  achieved: boolean;
  started_at: string;
  finished_at?: string;
}
export interface AutomationControlSnapshot {
  stopped: boolean;
  max_tasks: number;
  active_tasks: number;
  waiting_tasks: number;
  max_tools: number;
  active_tools: number;
  min_tool_interval_ms: number;
  stopped_at_unix_millis?: number;
}
export interface AutomationControlResponse {
  control: AutomationControlSnapshot;
  automation_enabled: boolean;
}
export interface NextTask {
  id: string;
  title: string;
  project_id?: string;
  objective?: string;
  legacy_id?: string;
  state: string;
  scope?: { hosts?: string[]; domains?: string[]; cidrs?: string[]; subject?: string; record?: string };
  quota?: { max_rounds?: number; max_tokens?: number; max_cost?: number };
  rounds?: number;
  tokens?: number;
  cost?: number;
  executed_keys?: string[];
  created_at?: string;
  updated_at?: string;
  restored?: boolean;
  automation_enabled?: boolean;
  automation?: TaskAutomationSnapshot;
  auto_started?: boolean;
}
export interface NextProject {
  id: string;
  name: string;
  subject: string;
  record: string;
  scope?: NextTask["scope"];
  created_at?: string;
}
export interface AutoPipelineStatus {
  legacy_task_id: number;
  next_task_id?: string;
  title?: string;
  targets?: string[];
  status: string;
  stages?: string[];
  stop_note?: string;
  error?: string;
  pending_approvals?: number;
  executions?: number;
  mode?: string;
  rounds?: number;
  stop_reason?: string;
  achieved?: boolean;
  verified_evidence?: string[];
  started_at?: string;
  finished_at?: string;
}
export interface AutoLoopResult {
  task_id?: string;
  stages?: string[];
  executions?: unknown[];
  pending_approvals?: number;
  deduped?: number;
  stop_note?: string;
  mode?: string;
  rounds?: number;
  round_trace?: unknown[];
  stop_reason?: string;
  achieved?: boolean;
  verified_evidence?: string[];
  remote_recovery?: RemoteReconnectReport | null;
  error?: string;
  code?: string;
}
export interface RunResult {
  run_id?: string;
  id?: string;
  task_id?: string;
  status?: string;
  message?: string;
  [key: string]: unknown;
}
export interface Approval {
  id: string;
  task_id?: string;
  plan_id?: string;
  tool?: string;
  target?: string;
  risk?: string;
  status: string; // pending|approved|rejected|executed
  requested_by?: string;
  decided_by?: string;
  reason?: string;
  args_hash?: string;
  expires_at?: string;
  consumed?: boolean;
  plan?: Record<string, unknown>;
  created_at?: string;
  [key: string]: unknown;
}
export interface CreateTaskInput {
  title: string;
  target?: string;
  scope?: string;
  goal?: string;
  subject: string; // 授权主体必填（7.1）
  record: string; // 授权记录必填
  projectId?: string;
}

// LLM 管理中心配置（后端持久化；Key 字段只允许环境变量名，绝不传明文）。
export interface LlmProvider {
  id: string;
  name: string;
  sourceType: string;
  protocol: string;
  baseUrl: string;
  apiPath: string;
  apiKeyEnv: string; // 只存环境变量名
  customHeaders: string; // X-Name=env:VAR_NAME
  timeoutSec: string;
  retry: string;
  concurrency: string;
  mapping: string; // custom 异构协议声明式映射 JSON（第十二轮 H3）
  enabled: boolean;
}
export interface LlmGateway {
  id: string;
  name: string;
  kind: string;
  baseUrl: string;
  apiPath: string;
  authEnv: string; // 只存环境变量名
  healthPath: string;
  enabled: boolean;
}
export interface LlmModel {
  id: string;
  name: string;
  providerId: string;
  gatewayId: string;
  capabilities: string[];
  contextWindow: string;
  inputPrice: string;
  outputPrice: string;
  cacheReadPrice: string;
  cacheWritePrice: string;
  currency: string;
  priceEffectiveAt: string;
  enabled: boolean;
}
export interface LlmAssignment {
  agent: string;
  modelId: string;
}
export interface LlmConfig {
  providers: LlmProvider[];
  gateways: LlmGateway[];
  models: LlmModel[];
  assignments: LlmAssignment[];
  defaultModelId: string;
  fallbackModelId: string;
  failoverEnabled: boolean;
}
// POST /api/next/llm/test 逐项结果（mode=detailed 时返回 items；字段容错归一）。
export interface LlmTestItem {
  name: string;
  ok: boolean;
  latency_ms?: number;
  detail?: string;
}
export interface LlmTestResult {
  ok: boolean;
  provider?: string;
  latency_ms?: number;
  model?: string;
  detail?: string;
  error?: string;
  items?: LlmTestItem[];
}

const ENV_NAME_RE = /^([A-Z][A-Z0-9_]*|env:[A-Z][A-Z0-9_]*|keyring:[A-Za-z0-9][A-Za-z0-9._-]*|profile:\d+)$/; // profile:<id>=模型接入同步引用
// 发送前清洗：环境变量名字段不合规一律清空，杜绝明文 Key 被误传/误存。
export function sanitizeLlmConfig(s: LlmConfig): LlmConfig {
  // 后端返回可能缺字段（旧版本/空配置），运行时按数组兜底。
  const providers = Array.isArray(s.providers) ? s.providers : [];
  const gateways = Array.isArray(s.gateways) ? s.gateways : [];
  return {
    ...s,
    providers: providers.map((p) => ({
      ...p,
      apiKeyEnv: ENV_NAME_RE.test(p.apiKeyEnv || "") ? p.apiKeyEnv : "",
    })),
    gateways: gateways.map((g) => ({
      ...g,
      authEnv: !g.authEnv || ENV_NAME_RE.test(g.authEnv) ? g.authEnv : "",
    })),
    models: Array.isArray(s.models) ? s.models : [],
    assignments: Array.isArray(s.assignments) ? s.assignments : [],
  };
}

// ---- 后端字段适配（以后端实际路由/字段为准，终核对齐）----
// 后端写接口（均为 JSON，统一错误 {error: string}）：
//   POST /api/next/tasks                 {title,scope:{hosts,domains,cidrs},objective} -> {id,title,state}(201)
//   POST /api/next/tasks/{id}/start      {} -> {id,state}（分析类接口要求任务 running）
//   GET  /api/next/systems               -> {systems:[{id,enabled,wired}]}
//   POST /api/next/systems/{id}/toggle   {enabled} -> {ok,id,enabled}（三大 AI 开关）
//   POST /api/next/attack-surface        {task_id,assets:[{id,kind,target,evidence}]} -> {entries,degraded,asset_used}
//   POST /api/next/advisor               {task_id,input:{objective,entries}} -> {recommendations,degraded}
//   POST /api/next/followup/enabled      {enabled} -> {ok,enabled}
//   POST /api/next/intranet              {task_id,input:{hosts:[{id,ip|hostname,evidence}]}} -> IntranetResult
//   GET  /api/next/approvals?task_id=&status= -> {approvals: Approval[]}
//   POST /api/next/approvals/{id}/decide {approve,decided_by,reason} -> Approval
//   POST /api/next/tools/execute         {task_id,suggestion:{source,tool,target,args,evidence_refs}} -> ToolResult
//   GET  /api/next/llm/config            -> {config: BackendLlmConfig, models: string[]}
//   PUT  /api/next/llm/config            BackendLlmConfig -> {ok,models}（保存后重新 GET 回显服务端真值）
//   POST /api/next/llm/test              {provider?,model?,mode?:quick|detailed} -> {ok,provider,model,latency_ms,error?,items?}
//                                        后端用环境变量中的 Key 真实请求 Provider。

const MANUAL_EVIDENCE = "manual:operator-ui"; // 管理员在 UI 手动声明的输入，证据如实标注来源

function requireTaskId(taskId: string | undefined): string {
  const id = taskId?.trim();
  if (!id) throw new NextApiError("任务 ID 必填：先在 AI 控制中心创建任务（创建后自动启动），再填任务 ID 运行", 400);
  return id;
}

// 把用户填的目标/Scope 文本（空格/逗号分隔，可含 URL/CIDR/IP/域名）拆成后端 Scope。
function parseScopeTokens(text: string): { hosts: string[]; domains: string[]; cidrs: string[]; targets: string[] } {
  const hosts: string[] = [];
  const domains: string[] = [];
  const cidrs: string[] = [];
  const targets: string[] = [];
  for (const raw of text.split(/[\s,;，；]+/)) {
    const tok = raw.trim();
    if (!tok) continue;
    if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(tok) || (tok.includes("::") && tok.includes("/"))) {
      cidrs.push(tok);
      continue;
    }
    let host = tok;
    try {
      const u = new URL(tok.includes("://") ? tok : `//${tok}`);
      if (u.hostname) host = u.hostname;
    } catch {
      // 非 URL 形态按原文主机名处理，后端 Scope 校验兜底。
    }
    host = host.replace(/^\*\./, "").replace(/\.$/, "").toLowerCase();
    if (!host) continue;
    targets.push(host);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":") || !host.includes(".")) hosts.push(host);
    else domains.push(host);
  }
  return { hosts, domains, cidrs, targets };
}

function assetKind(host: string): string {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) return "ip";
  return host.split(".").length > 2 ? "subdomain" : "domain";
}

// ---- LLM 配置适配：UI camelCase 模型 <-> 后端 snake_case LLMConfig ----
// 后端以 provider.name / gateway.name / model.id 为键；UI 的 provider.id、
// gateway.id 在回显时即后端 name，保存时按 id->name 解析引用。
interface BackendLlmConfig {
  providers?: Record<string, unknown>[];
  gateways?: Record<string, unknown>[];
  models?: Record<string, unknown>[];
  assignments?: Record<string, unknown>[];
  default_model?: string;
  fallback_model?: string;
  failover_enabled?: boolean;
}
// 保存时保留 UI 不展示的后端字段（strategy/evidence/review/report 分配、
// capability_states、priority 等），避免管理中心一保存就丢后端配置。
let lastBackendLlm: BackendLlmConfig | null = null;

const str = (v: unknown) => (typeof v === "string" ? v : v == null ? "" : String(v));
const PROTOCOL_TO_KIND: Record<string, string> = {
  "openai-compatible": "openai",
  "deepseek-compatible": "openai",
  anthropic: "anthropic",
  gemini: "gemini",
  ollama: "ollama",
  azure: "azure",
  custom: "custom",
};

function backendToUiLlm(cfg: BackendLlmConfig): LlmConfig {
  lastBackendLlm = cfg;
  const providers: LlmProvider[] = (cfg.providers ?? []).map((p) => ({
    id: str(p.name),
    name: str(p.name),
    sourceType: str(p.source_type) || (p.gateway ? "relay" : "official"),
    protocol: str(p.protocol) || (str(p.kind) === "openai" ? "openai-compatible" : str(p.kind) || "openai-compatible"),
    baseUrl: str(p.base_url),
    apiPath: str(p.api_path),
    apiKeyEnv: str(p.api_key_env),
    customHeaders:
      p.custom_headers && typeof p.custom_headers === "object"
        ? formatLlmCustomHeaders(p.custom_headers as Record<string, unknown>)
        : "",
    timeoutSec: formatLlmNumber(p.timeout_sec),
    retry: formatLlmNumber(p.max_retries),
    concurrency: formatLlmNumber(p.max_concurrent),
    mapping: p.mapping ? JSON.stringify(p.mapping) : "",
    enabled: p.enabled !== false,
  }));
  const gateways: LlmGateway[] = (cfg.gateways ?? []).map((g) => ({
    id: str(g.id) || str(g.name),
    name: str(g.name),
    kind: str(g.kind) || "relay",
    baseUrl: str(g.base_url),
    apiPath: str(g.api_path),
    authEnv: str(g.auth_env),
    healthPath: str(g.health_path),
    enabled: g.enabled !== false,
  }));
  // 旧配置只有 provider.gateway 名、无网关实体时，合成只读条目回显（保存后落为实体）。
  for (const p of cfg.providers ?? []) {
    const gw = str(p.gateway);
    if (gw && !gateways.some((g) => g.name === gw)) {
      gateways.push({
        id: gw,
        name: gw,
        kind: "relay",
        baseUrl: "",
        apiPath: "",
        authEnv: "",
        healthPath: "",
        enabled: true,
      });
    }
  }
  const models: LlmModel[] = (cfg.models ?? []).map((m) => ({
    id: str(m.id),
    name: str(m.name) || str(m.upstream_model),
    providerId: str(m.provider),
    gatewayId: gateways.find((g) => g.name === str(m.gateway))?.id ?? str(m.gateway),
    capabilities: Array.isArray(m.capabilities) ? m.capabilities.map(str) : [],
    contextWindow: formatLlmNumber(m.context_tokens),
    inputPrice: formatLlmNumber(m.input_price_per_m),
    outputPrice: formatLlmNumber(m.output_price_per_m),
    cacheReadPrice: formatLlmNumber(m.cache_read_price_per_m),
    cacheWritePrice: formatLlmNumber(m.cache_write_price_per_m),
    currency: str(m.currency) || "CNY",
    priceEffectiveAt: str(m.price_effective_at),
    enabled: m.enabled !== false,
  }));
  const assignments: LlmAssignment[] = (cfg.assignments ?? []).map((a) => ({
    agent: str(a.agent_kind),
    modelId: str(a.model_id),
  }));
  return sanitizeLlmConfig({
    providers,
    gateways,
    models,
    assignments,
    defaultModelId: str(cfg.default_model),
    fallbackModelId: str(cfg.fallback_model),
    failoverEnabled: cfg.failover_enabled === true,
  });
}

function uiToBackendLlm(ui: LlmConfig): BackendLlmConfig {
  const clean = sanitizeLlmConfig(ui);
  const providerName = (id: string) => clean.providers.find((p) => p.id === id)?.name ?? id;
  const gatewayName = (id: string) => clean.gateways.find((g) => g.id === id)?.name ?? id;
  const prevModels = new Map((lastBackendLlm?.models ?? []).map((m) => [str(m.id), m]));
  const uiAgents = new Set(clean.assignments.map((a) => a.agent));
  const assignments: Record<string, unknown>[] = clean.assignments
    .filter((a) => a.agent && a.agent !== "default" && a.modelId)
    .map((a) => ({
      agent_kind: a.agent,
      model_id: a.modelId,
      fallbacks:
        clean.failoverEnabled && clean.fallbackModelId && clean.fallbackModelId !== a.modelId
          ? [clean.fallbackModelId]
          : undefined,
    }));
  // 保留 UI 未展示的后端分配（strategy/evidence/review/report 等）。
  for (const a of lastBackendLlm?.assignments ?? []) {
    if (!uiAgents.has(str(a.agent_kind))) assignments.push(a);
  }
  const defaultFromAssignment = clean.assignments.find((a) => a.agent === "default")?.modelId;
  return {
    providers: clean.providers.map((p) => ({
      name: p.name.trim(),
      kind: PROTOCOL_TO_KIND[p.protocol] ?? "openai",
      base_url: p.baseUrl.trim(),
      api_path: opt(p.apiPath),
      api_key_env: opt(p.apiKeyEnv),
      custom_headers: parseLlmCustomHeaders(p.customHeaders),
      mapping: parseLlmMapping(p.mapping ?? ""),
      timeout_sec: parseLlmNonNegativeInteger(p.timeoutSec),
      max_retries: parseLlmNonNegativeInteger(p.retry),
      max_concurrent: parseLlmNonNegativeInteger(p.concurrency),
      enabled: p.enabled,
      source_type: opt(p.sourceType),
      protocol: opt(p.protocol),
    })),
    gateways: clean.gateways.map((g) => ({
      id: g.id,
      name: g.name.trim(),
      kind: opt(g.kind),
      base_url: opt(g.baseUrl),
      api_path: opt(g.apiPath),
      auth_env: opt(g.authEnv),
      health_path: opt(g.healthPath),
      enabled: g.enabled,
    })),
    models: clean.models.map((m) => {
      const prev = prevModels.get(m.id) ?? {};
      return {
        ...prev, // 保留 capability_states/priority/max_output_tokens/price_estimated 等后端字段
        id: m.id,
        provider: providerName(m.providerId),
        // m.name 是显示名（如「magpie · group/never-stuck」），未改名时
        // 保留后端 upstream_model，不能把显示名当上游模型名回写污染配置。
        upstream_model: prev.upstream_model && m.name.trim() === str(prev.name) ? prev.upstream_model : m.name.trim(),
        name: m.name.trim(),
        gateway: m.gatewayId ? gatewayName(m.gatewayId) : undefined,
        context_tokens: parseLlmNonNegativeInteger(m.contextWindow),
        capabilities: m.capabilities,
        input_price_per_m: parseLlmNonNegativeDecimal(m.inputPrice) ?? 0,
        output_price_per_m: parseLlmNonNegativeDecimal(m.outputPrice) ?? 0,
        cache_read_price_per_m: parseLlmNonNegativeDecimal(m.cacheReadPrice),
        cache_write_price_per_m: parseLlmNonNegativeDecimal(m.cacheWritePrice),
        currency: opt(m.currency),
        price_effective_at: opt(m.priceEffectiveAt),
        enabled: m.enabled,
      };
    }),
    assignments,
    default_model: opt(clean.defaultModelId) ?? opt(defaultFromAssignment),
    fallback_model: opt(clean.fallbackModelId),
    failover_enabled: clean.failoverEnabled,
  };
}

export type ExecutionMode = "fast" | "ultimate";
export type BudgetMode = "saver" | "balanced" | "max";
export interface ExecutionModeOption {
  id: ExecutionMode;
  name: string;
  description: string;
  risk: string;
}
export interface BudgetLimits {
  max_tokens_per_task?: number;
  max_output_tokens?: number;
  max_cost_per_task?: number;
  currency: string;
}
export interface BudgetProfileInfo {
  id: BudgetMode;
  name: string;
  description: string;
  limits: BudgetLimits;
}
export interface BudgetUsage {
  task_id: string;
  input_tokens: number;
  output_tokens: number;
  reserved_tokens: number;
  used_tokens: number;
  cost: number;
  priced_calls: number;
  unpriced_calls: number;
  completed_calls: number;
  rejected_calls: number;
  last_reject_reason?: string;
}
export interface BudgetSnapshot {
  mode: BudgetMode;
  currency: string;
  profiles: BudgetProfileInfo[];
  usage: BudgetUsage[] | null;
}
export interface ExecutionPolicy {
  mode: ExecutionMode;
  modes: ExecutionModeOption[];
  budget: BudgetSnapshot;
}
export interface CorpusStats {
  knowledge_count: number;
  poc_count: number;
  knowledge_target: number;
  poc_target: number;
  knowledge_target_met: boolean;
  poc_target_met: boolean;
  goals_met: boolean;
}
export interface CorpusSearchInput {
  query?: string;
  component?: string;
  tag?: string;
  cwe?: string;
  cve?: string;
  limit?: number;
}
export interface KnowledgeCard {
  id: string;
  title: string;
  category: string;
  component?: string;
  cwe?: string;
  tags?: string[];
  summary: string;
  body: string;
  references?: string[];
  source?: string;
}
export interface PoCRecipe {
  id: string;
  title: string;
  cve?: string;
  component: string;
  product?: string;
  affected_versions?: string;
  tags?: string[];
  summary: string;
  verification: string;
  prerequisites?: string[];
  references?: string[];
  source?: string;
}
export interface CorpusSearchResult<T> {
  total: number;
  count: number;
  items: T[];
}
export interface CorpusImportReport {
  added: number;
  duplicates: number;
  total: number;
}
export type StarLinkStatus = "running" | "completed" | "failed" | "cancelled";
export type StarNodeStatus = "running" | "succeeded" | "failed" | "cancelled";
export interface StarNode {
  id: string;
  kind: "stage" | "tool";
  stage?: string;
  tool?: string;
  target?: string;
  title?: string;
  status: StarNodeStatus;
  round: number;
  started_at: string;
  finished_at?: string;
  duration_ms?: number;
  events?: number;
  recommendations?: number;
  followup_tasks?: number;
  findings?: number;
  evidence?: number;
  execution_status?: string;
  exit_code?: number;
  output_bytes?: number;
  error?: string;
}
export interface StarEdge {
  from: string;
  to: string;
  label: string;
}
export interface StarChain {
  id: string;
  task_id: string;
  task_title?: string;
  objective: string;
  status: StarLinkStatus;
  mode?: ExecutionMode;
  rounds: number;
  nodes: StarNode[];
  edges: StarEdge[];
  executed: number;
  succeeded: number;
  failed: number;
  deduped?: number;
  findings: number;
  achieved: boolean;
  verified_evidence?: string[];
  stop_reason?: string;
  stop_note?: string;
  error?: string;
  cancel_requested?: boolean;
  created_at: string;
  updated_at: string;
  finished_at?: string;
}
export interface StarLinkList {
  chains: StarChain[];
  running: number;
}
export interface FofaStatus {
  configured: boolean;
  email_configured: boolean;
  endpoint: string;
  limits: {
    max_queries: number;
    max_pages: number;
    max_page_size: number;
    max_targets: number;
    max_group_size: number;
    default_group_size: number;
  };
}
export interface FofaImportInput {
  queries: string[];
  page?: number;
  pages?: number;
  page_size?: number;
  group_size?: number;
}
export interface FofaTaskResult {
  id: string;
  title: string;
  targets: string[];
}
export interface FofaImportResult {
  searched_pages: number;
  received: number;
  invalid: number;
  duplicates: number;
  already_imported: number;
  new_targets: number;
  imported: number;
  truncated: boolean;
  tasks: FofaTaskResult[];
  warnings: string[];
}

export interface RemoteOperation {
  id: string;
  action: string;
  started_at: string;
  duration_ms: number;
  ok: boolean;
  exit_code?: number;
  entries?: number;
  bytes?: number;
  error?: string;
}

export interface RemoteSession {
  id: string;
  name: string;
  target: string;
  task_id?: string;
  online: boolean;
  created_at: string;
  updated_at: string;
  last_seen_at?: string;
  latency_ms?: number;
  os?: string;
  runtime?: string;
  user?: string;
  cwd?: string;
  last_error?: string;
  recent_operations?: RemoteOperation[];
}

export interface RemoteSessionList {
  sessions: RemoteSession[];
  total: number;
  online: number;
}

export interface RemoteReconnectResult {
  id: string;
  name: string;
  online: boolean;
  error?: string;
}

export interface RemoteReconnectReport {
  attempted: number;
  online: number;
  results: RemoteReconnectResult[];
}

interface RemoteRegistrationBase {
  name: string;
  target: string;
  task_id: string;
}

/**
 * 人工登记直接提交目标访问令牌；自动链路提交 webshell_generate 返回的
 * artifact_id。二者互斥，由服务端兑换为远控会话凭据；凭据不会回传给浏览器。
 */
export type RemoteRegistration = RemoteRegistrationBase &
  ({ access_token: string; artifact_id?: never } | { artifact_id: string; access_token?: never });

export interface RemoteFileEntry {
  name: string;
  type: string;
  size?: number;
  writable?: boolean;
}

export interface RemoteResult {
  ok: boolean;
  action: string;
  authenticated?: boolean;
  endpoint?: string;
  http_status?: number;
  exit_code?: number | null;
  function?: string;
  output_text?: string;
  output_base64?: string;
  output_bytes?: number;
  output_text_truncated?: boolean;
  path?: string;
  entries?: RemoteFileEntry[];
  entry_count?: number;
  data_base64?: string;
  bytes?: number;
  sha256?: string;
  text?: string;
  text_truncated?: boolean;
  bytes_written?: number;
  os?: string;
  runtime?: string;
  user?: string;
  cwd?: string;
}

export type RemoteActionInput =
  | { action: "exec"; command: string; timeout_sec?: number }
  | { action: "list"; path: string; timeout_sec?: number }
  | { action: "read"; path: string; timeout_sec?: number }
  | { action: "write"; path: string; data_base64: string; timeout_sec?: number };

export interface MianshaAgent {
  id: string;
  name: string;
  hostname: string;
  username: string;
  os: string;
  arch: string;
  version: string;
  last_seen?: string;
  online: boolean;
  pending: number;
  inflight: number;
  result_count: number;
}

export interface MianshaAgentList {
  agents: MianshaAgent[];
  total: number;
  online: number;
}

export interface MianshaCommand {
  id: string;
  action: "ping" | "info" | "exec" | "list_files" | "read_file" | "write_file" | "tcp_exchange" | "tcp_scan" | "http_request";
  task_id?: string;
  command?: string;
  path?: string;
  data_base64?: string;
  target?: string;
  ports?: string;
  max_bytes?: number;
  url?: string;
  method?: "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS";
  headers?: Record<string, string>;
  insecure_tls?: boolean;
  timeout_sec?: number;
  created_at?: string;
  attempts?: number;
  lease_until?: string;
  retry_of?: string;
}

export type MianshaCommandInput = Omit<MianshaCommand, "id" | "created_at" | "attempts" | "lease_until" | "retry_of">;

export interface MianshaResult {
  command_id: string;
  ok: boolean;
  exit_code?: number;
  output?: string;
  data_base64?: string;
  error?: string;
  received_at?: string;
  cancelled?: boolean;
}

export interface MianshaCommandView {
  id: string;
  action?: MianshaCommand["action"];
  task_id?: string;
  command?: string;
  path?: string;
  target?: string;
  ports?: string;
  max_bytes?: number;
  url?: string;
  method?: string;
  insecure_tls?: boolean;
  timeout_sec?: number;
  retry_of?: string;
  created_at?: string;
  attempts?: number;
  lease_until?: string;
  status: "pending" | "inflight" | "succeeded" | "failed" | "cancelled";
  result?: MianshaResult;
}

export interface MianshaRevocation {
  agent_id: string;
  discarded_pending: number;
  discarded_inflight: number;
  discarded_results: number;
}

export const nextApi = {
  // name 为空查 NEXT 总健康；否则查子系统健康（advisor/attack-surface/followup/intranet/tools）。
  health: (name = "") => getJSON<Health>(name ? `/api/next/${name}/health` : "/api/next/health"),
  stats: () => getJSON<Record<string, number>>("/api/next/stats"),
  quota: (taskId = "") => getJSON<{ quota: QuotaRow[] }>(`/api/next/quota${q(taskId)}`),
  usage: (taskId = "") => getJSON<UsageSummary>(`/api/next/usage${q(taskId)}`),
  entries: (taskId = "") => getJSON<{ entries: SurfaceEntry[] }>(`/api/next/attack-surface/entries${q(taskId)}`),
  advice: (taskId = "") => getJSON<{ records: AdviceRecord[] }>(`/api/next/advisor/records${q(taskId)}`),
  topology: (taskId = "") =>
    getJSON<{ nodes: TopoNode[]; edges: TopoEdge[]; paths: AttackPath[] }>(`/api/next/intranet/topology${q(taskId)}`),
  executions: (taskId = "") => getJSON<{ executions: ToolExecution[] }>(`/api/next/tools/executions${q(taskId)}`),
  migrations: () => getJSON<{ migrations: MigrationItem[] }>("/api/next/migrations"),
  tools: () => getJSON<{ tools: ToolDef[] }>("/api/next/tools"),
  systems: () =>
    getJSON<{
      systems: { id: string; enabled: boolean; wired: boolean }[];
      switches?: {
        critical_enabled: boolean;
        session_enabled: boolean;
        emergency_stopped: boolean;
        followup_enabled: boolean;
      };
      // 五项开关明示（全部默认开；session 恒开不可切换，
      // tool_exec 只管外部执行器，note 说明作用范围）。
      discovery_max_hosts?: number;
      discovery_max_hosts_env?: string;
      default_off?: {
        id: string;
        name: string;
        env: string;
        enabled: boolean;
        default_off: boolean;
        wired: boolean;
        toggleable: boolean;
        note?: string;
      }[];
    }>("/api/next/systems"),
  setDiscoveryMaxHosts: (maxHosts: number) =>
    postJSON<{ ok: boolean; discovery_max_hosts: number }>("/api/next/systems/discovery-max-hosts", {
      max_hosts: maxHosts,
    }),
  toggleDefaultOff: (id: string, enabled: boolean) =>
    postJSON<{ ok: boolean; id: string; enabled: boolean }>(
      `/api/next/systems/default-off/${encodeURIComponent(id)}/toggle`,
      { enabled },
    ),
  toggleSession: (enabled: boolean) =>
    postJSON<{ ok: boolean; enabled: boolean }>("/api/next/sessions/enabled", { enabled }),
  executionMode: () => getJSON<ExecutionPolicy>("/api/next/execution-mode"),
  setExecutionMode: (mode: ExecutionMode, budget?: BudgetMode) =>
    postJSON<ExecutionPolicy>("/api/next/execution-mode", { mode, budget, confirm: true }),
  resetBudgetUsage: (taskId = "") =>
    postJSON<{ ok: boolean; task_id: string; budget: BudgetSnapshot }>("/api/next/execution-mode/budget", {
      task_id: taskId,
    }),
  corpusStats: () => getJSON<CorpusStats>("/api/next/corpus/stats"),
  searchKnowledgeCards: (input: CorpusSearchInput = {}) =>
    getJSON<CorpusSearchResult<KnowledgeCard>>(`/api/next/corpus/knowledge${corpusQuery(input)}`),
  searchPoCRecipes: (input: CorpusSearchInput = {}) =>
    getJSON<CorpusSearchResult<PoCRecipe>>(`/api/next/corpus/poc${corpusQuery(input)}`),
  importCorpus: (kind: "knowledge" | "poc", jsonl: string) =>
    postRawText<{ ok: boolean; report: CorpusImportReport }>(
      kind === "knowledge" ? "/api/next/corpus/knowledge/import" : "/api/next/corpus/poc/import",
      jsonl,
    ),
  starlinkChains: (taskId = "") => getJSON<StarLinkList>(`/api/next/starlink${q(taskId)}`),
  starlinkChain: (id: string) => getJSON<{ chain: StarChain }>(`/api/next/starlink/${encodeURIComponent(id)}`),
  startStarlink: (taskId: string, objective: string) =>
    postJSON<{ chain: StarChain }>("/api/next/starlink/run", { task_id: taskId, objective }),
  cancelStarlink: (id: string) => postJSON<{ chain: StarChain }>(`/api/next/starlink/${encodeURIComponent(id)}/cancel`),
  remoteSessions: () => getJSON<RemoteSessionList>("/api/next/remote/sessions"),
  remoteSession: (id: string) =>
    getJSON<{ session: RemoteSession }>(`/api/next/remote/sessions/${encodeURIComponent(id)}`),
  registerRemote: (input: RemoteRegistration) =>
    postJSON<{ session: RemoteSession }>("/api/next/remote/sessions", input),
  pingRemote: (id: string) =>
    postJSON<{ session: RemoteSession }>(`/api/next/remote/sessions/${encodeURIComponent(id)}/ping`),
  reconnectRemotes: () => postJSON<RemoteReconnectReport>("/api/next/remote/reconnect"),
  offlineRemote: (id: string) =>
    postJSON<{ session: RemoteSession }>(`/api/next/remote/sessions/${encodeURIComponent(id)}/offline`),
  removeRemote: (id: string) =>
    requestJSON<{ deleted: boolean; id: string }>("DELETE", `/api/next/remote/sessions/${encodeURIComponent(id)}`),
  runRemote: (id: string, input: RemoteActionInput) =>
    postJSON<{ result: RemoteResult; session: RemoteSession }>(
      `/api/next/remote/sessions/${encodeURIComponent(id)}/actions`,
      input,
    ),
  mianshaAgents: () => getJSON<MianshaAgentList>("/api/next/miansha/agents"),
  enqueueMiansha: (agentId: string, input: MianshaCommandInput) =>
    postJSON<{ command: MianshaCommand }>("/api/next/miansha/commands", { agent_id: agentId, ...input }),
  mianshaResults: (agentId: string) =>
    getJSON<{ agent_id: string; results: MianshaResult[]; total: number }>(
      `/api/next/miansha/results?agent_id=${encodeURIComponent(agentId)}`,
    ),
  mianshaCommands: (agentId: string) =>
    getJSON<{ agent_id: string; commands: MianshaCommandView[]; total: number }>(
      `/api/next/miansha/commands?agent_id=${encodeURIComponent(agentId)}`,
    ),
  cancelMiansha: (agentId: string, commandId: string) =>
    postJSON<{ cancelled: boolean; result: MianshaResult }>("/api/next/miansha/commands/cancel", {
      agent_id: agentId,
      command_id: commandId,
    }),
  retryMiansha: (agentId: string, commandId: string) =>
    postJSON<{ command: MianshaCommand }>("/api/next/miansha/commands/retry", {
      agent_id: agentId,
      command_id: commandId,
    }),
  revokeMiansha: (agentId: string) =>
    requestJSON<MianshaRevocation>("DELETE", `/api/next/miansha/agents/${encodeURIComponent(agentId)}`),
  fofaStatus: () => getJSON<FofaStatus>("/api/next/fofa/status"),
  importFofa: (input: FofaImportInput) => postJSON<FofaImportResult>("/api/next/fofa/import", input),
  toggleCritical: (enabled: boolean) =>
    postJSON<{ ok: boolean; critical_enabled: boolean }>("/api/next/tools/critical", { enabled }),
  emergencyStop: (stop: boolean) =>
    postJSON<{ ok: boolean; stopped: boolean; cancelled_inflight: number; revoked_sessions: number }>(
      "/api/next/emergency-stop",
      { id: "global", stop },
    ),
  setSecret: (name: string, value: string) =>
    postJSON<{ ok: boolean; name: string; ref: string }>("/api/next/secrets", { name, value }),
  followupChain: (taskId: string) =>
    getJSON<{ tasks: unknown[]; fingerprints: string[] }>(
      `/api/next/followup/chain?task_id=${encodeURIComponent(taskId)}`,
    ),
  task: (id: string) => getJSON<NextTask>(`/api/next/tasks/${encodeURIComponent(id)}`),
  tasks: () => getJSON<{ tasks: NextTask[] }>("/api/next/tasks"),
  autoPipelines: () => getJSON<{ pipelines: AutoPipelineStatus[] }>("/api/next/legacy/pipelines"),
  cancelAutoPipeline: (legacyTaskId: number) =>
    postJSON<{ ok: boolean; legacy_task_id: number; status: string }>(
      `/api/next/legacy/tasks/${legacyTaskId}/pipeline/cancel`,
      {},
    ),
  cancelTask: (id: string) => postJSON<{ ok: boolean }>(`/api/next/tasks/${encodeURIComponent(id)}/cancel`, {}),
  pauseTask: (id: string) =>
    postJSON<{ ok: boolean; state: string; automation?: TaskAutomationSnapshot }>(
      `/api/next/tasks/${encodeURIComponent(id)}/pause`,
      {},
    ),
  resumeTask: (id: string) =>
    postJSON<{ ok: boolean; state: string; automation?: TaskAutomationSnapshot }>(
      `/api/next/tasks/${encodeURIComponent(id)}/resume`,
      {},
    ),
  automationControl: () => getJSON<AutomationControlResponse>("/api/next/automation/control"),
  setAutomationControl: (action: "stop_all" | "resume_all") =>
    postJSON<{ ok: boolean; control: AutomationControlSnapshot }>("/api/next/automation/control", { action }),
  startTask: (id: string) =>
    postJSON<{
      id: string;
      state: string;
      auto_started: boolean;
      automation_enabled: boolean;
      automation?: TaskAutomationSnapshot;
    }>(`/api/next/tasks/${encodeURIComponent(id)}/start`, {}),
  projects: () => getJSON<{ projects: NextProject[] }>("/api/next/projects"),
  createProject: (p: Omit<NextProject, "id">) => postJSON<NextProject>("/api/next/projects", p),
  healthDeep: () => getJSON<Record<string, unknown>>("/api/next/health/deep"),
  logsByTask: (taskId: string) =>
    getJSON<Record<string, unknown>>(`/api/next/logs?task_id=${encodeURIComponent(taskId)}`),
  gateways: () => getJSON<{ gateways: Record<string, unknown>[] }>("/api/next/llm/gateways"),
  llmLogs: (errorsOnly = false) =>
    getJSON<{ logs: Record<string, unknown>[] }>(`/api/next/llm/logs${errorsOnly ? "?errors=1" : ""}`),
  toggleModel: (id: string, enabled: boolean) =>
    postJSON<{ ok: boolean }>(`/api/next/llm/models/${encodeURIComponent(id)}/toggle`, { enabled }),
  reports: (taskId = "") => getJSON<{ reports: Record<string, unknown>[] }>(`/api/next/reports${q(taskId)}`),
  promptDebug: (taskId = "") => getJSON<{ records: Record<string, unknown>[] }>(`/api/next/prompt-debug${q(taskId)}`),
  clusterTasks: () => getJSON<{ tasks: Record<string, unknown>[] }>("/api/next/cluster/tasks"),
  runPipeline: (taskId: string, objective: string, assets: unknown[] = []) =>
    postJSON<AutoLoopResult>("/api/next/pipeline", { task_id: taskId, objective, assets }),
  followupRounds: (taskId: string, objective: string, maxRounds = 3) =>
    postJSON<Record<string, unknown>>("/api/next/followup/rounds", {
      task_id: taskId,
      objective,
      max_rounds: maxRounds,
    }),
  approvals: (taskId = "") =>
    getJSON<{ approvals: Approval[] }>(
      `/api/next/approvals?status=pending${taskId ? `&task_id=${encodeURIComponent(taskId)}` : ""}`,
    ),

  // ---- 写操作（失败抛错由 UI 明确提示，不假成功）----
  // 创建任务：目标/Scope 文本拆为后端 Scope（空 Scope 后端全拒），goal 作 objective
  // 写入共享上下文；创建后立即启动（分析类接口要求任务 running）。
  createTask: async (input: CreateTaskInput): Promise<NextTask> => {
    const scope = parseScopeTokens(`${input.target ?? ""} ${input.scope ?? ""}`);
    if (!scope.hosts.length && !scope.domains.length && !scope.cidrs.length) {
      throw new NextApiError("授权范围必填：目标/Scope 至少填一个主机、域名或 CIDR（后端空 Scope 全拒）", 400);
    }
    if (!input.subject?.trim() || !input.record?.trim()) {
      throw new NextApiError("授权主体与授权记录必填（7.1）", 400);
    }
    const created = await postJSON<NextTask>("/api/next/tasks", {
      title: input.title.trim(),
      project_id: opt(input.projectId),
      scope: {
        hosts: scope.hosts,
        domains: scope.domains,
        cidrs: scope.cidrs,
        subject: input.subject.trim(),
        record: input.record.trim(),
      },
      objective: opt(input.goal),
    });
    const started = await postJSON<{
      id: string;
      state: string;
      auto_started: boolean;
      automation_enabled: boolean;
      automation?: TaskAutomationSnapshot;
    }>(`/api/next/tasks/${encodeURIComponent(created.id)}/start`, {});
    return {
      ...created,
      state: started.state,
      auto_started: started.auto_started,
      automation_enabled: started.automation_enabled,
      automation: started.automation,
    };
  },
  toggleSystem: (id: string, enabled: boolean) =>
    postJSON<{ id: string; enabled: boolean }>(`/api/next/systems/${encodeURIComponent(id)}/toggle`, { enabled }),
  runAttackSurface: async (input: { taskId?: string; scope?: string; goal?: string }): Promise<RunResult> => {
    const taskId = requireTaskId(input.taskId);
    const { targets } = parseScopeTokens(input.scope ?? "");
    if (!targets.length) {
      throw new NextApiError("授权范围必填：填要分析的主机/域名（须在任务 Scope 内，越界后端整轮拒绝）", 400);
    }
    const r = await postJSON<Record<string, unknown>>("/api/next/attack-surface", {
      task_id: taskId,
      assets: targets.map((t, i) => ({
        id: `ui-asset-${i + 1}`,
        kind: assetKind(t),
        target: t,
        attrs: input.goal?.trim() ? { goal: input.goal.trim() } : undefined,
        evidence: MANUAL_EVIDENCE,
      })),
    });
    const entries = Array.isArray(r.entries) ? r.entries : [];
    return { ...r, task_id: taskId, status: `entries=${entries.length} degraded=${r.degraded === true}` };
  },
  runAdvisor: async (input: { taskId?: string; goal?: string }): Promise<RunResult> => {
    const taskId = requireTaskId(input.taskId);
    // 参谋要求证据输入：先取该任务已落库攻击面条目；取不到（无 PG/未跑攻击面）
    // 时不带条目，由后端共享上下文补或明确报错，不编造条目。
    let entries: SurfaceEntry[] = [];
    try {
      entries = (await nextApi.entries(taskId)).entries;
    } catch {
      entries = [];
    }
    const r = await postJSON<Record<string, unknown>>("/api/next/advisor", {
      task_id: taskId,
      input: { objective: opt(input.goal) ?? "", entries },
    });
    const recs = Array.isArray(r.recommendations) ? r.recommendations : [];
    return { ...r, task_id: taskId, status: `recommendations=${recs.length} degraded=${r.degraded === true}` };
  },
  toggleFollowup: (enabled: boolean) =>
    postJSON<{ ok: boolean; enabled: boolean }>("/api/next/followup/enabled", { enabled }),
  approve: (id: string, note?: string) =>
    postJSON<Approval>(`/api/next/approvals/${encodeURIComponent(id)}/decide`, {
      approve: true,
      decided_by: "admin",
      reason: opt(note) ?? "",
    }),
  // 第十二轮：批准档案导出/导入（后端整档校验，不复活已消费/过期）。
  exportApprovalArchive: () => getJSON<Record<string, unknown>>("/api/next/approvals/archive"),
  importApprovalArchive: (archive: Record<string, unknown>) =>
    postJSON<{ ok: boolean; imported: number; skipped: number }>("/api/next/approvals/archive", archive),
  reject: (id: string, note?: string) =>
    postJSON<Approval>(`/api/next/approvals/${encodeURIComponent(id)}/decide`, {
      approve: false,
      decided_by: "admin",
      reason: opt(note) ?? "",
    }),
  executeTool: async (
    name: string,
    input: { taskId?: string; target?: string; args?: Record<string, unknown> },
  ): Promise<ToolExecution> => {
    const taskId = requireTaskId(input.taskId);
    const r = await postJSON<Record<string, unknown>>("/api/next/tools/execute", {
      task_id: taskId,
      suggestion: {
        source: "manual",
        tool: name,
        target: opt(input.target),
        args: input.args,
        evidence_refs: [MANUAL_EVIDENCE],
      },
    });
    return { ...(r as unknown as ToolExecution), status: str(r.execution_status) || "unknown" };
  },
  analyzeIntranet: async (input: { taskId?: string; scope?: string }): Promise<RunResult> => {
    const taskId = requireTaskId(input.taskId);
    const { targets } = parseScopeTokens(input.scope ?? "");
    const r = await postJSON<Record<string, unknown>>("/api/next/intranet", {
      task_id: taskId,
      input: {
        hosts: targets.map((t, i) => ({
          id: `ui-host-${i + 1}`,
          ...(/^\d{1,3}(\.\d{1,3}){3}$/.test(t) || t.includes(":") ? { ip: t } : { hostname: t }),
          evidence: MANUAL_EVIDENCE,
        })),
      },
    });
    const nodes = Array.isArray(r.nodes) ? r.nodes : [];
    const paths = Array.isArray(r.paths) ? r.paths : [];
    return {
      ...r,
      task_id: taskId,
      status: `nodes=${nodes.length} paths=${paths.length} degraded=${r.degraded === true}`,
    };
  },

  // ---- LLM 管理中心（后端持久化 + 后端真实连接测试）----
  llmConfig: async (): Promise<LlmConfig> => {
    const r = await getJSON<{ config: BackendLlmConfig }>("/api/next/llm/config");
    return backendToUiLlm(r.config ?? {});
  },
  saveLlmConfig: async (config: LlmConfig): Promise<LlmConfig> => {
    await requestJSON<{ ok: boolean }>("PUT", "/api/next/llm/config", uiToBackendLlm(config));
    return nextApi.llmConfig(); // 以服务端落库回显为准，不假成功
  },
  testLlm: async (input: {
    providerId?: string;
    gatewayId?: string;
    modelId?: string;
    mode?: "quick" | "detailed"; // quick=默认快速测；detailed=逐项检查返回 items
  }): Promise<LlmTestResult> => {
    // 后端按 provider 名/模型 ID 选路真实请求；gatewayId 后端无单独测试入口，不传。
    const r = await postJSON<Record<string, unknown>>("/api/next/llm/test", {
      provider: opt(input.providerId),
      model: opt(input.modelId),
      mode: input.mode ?? "quick",
    });
    // items 字段名容错：name/label/key/step、ok/status、detail/message/error。
    const items = Array.isArray(r.items)
      ? (r.items as Record<string, unknown>[]).map((it) => ({
          name: str(it.name) || str(it.label) || str(it.key) || str(it.step) || str(it.check),
          ok:
            typeof it.ok === "boolean"
              ? it.ok
              : ["ok", "pass", "passed", "success", "up"].includes(str(it.status).toLowerCase()),
          latency_ms: typeof it.latency_ms === "number" ? it.latency_ms : undefined,
          detail: str(it.detail) || str(it.message) || str(it.error) || undefined,
        }))
      : undefined;
    return {
      ok: r.ok === true,
      provider: str(r.provider) || undefined,
      latency_ms: typeof r.latency_ms === "number" ? r.latency_ms : undefined,
      model: str(r.served_model) || str(r.model) || undefined,
      detail: r.served_by ? `served_by=${str(r.served_by)}` : undefined,
      error: str(r.error) || undefined,
      items,
    };
  },
};

export const AI_SYSTEMS = [
  { id: "attack-surface", href: "/next/attack-surface", defaultOn: true },
  { id: "advisor", href: "/next/advisor", defaultOn: true },
  { id: "followup", href: "/next/followup", defaultOn: true },
] as const;
