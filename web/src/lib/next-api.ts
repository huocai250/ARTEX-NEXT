// ARTEX NEXT Phase 8 typed client. Author: 火柴(huocai250). Reference: ARTEX / ARTEX-Pro.
// Consumes /api/next/* (Phase 3-7). Missing endpoints fall back to labeled mock data.
export interface Health { ok: boolean; enabled?: boolean; mock?: boolean }
export interface ToolDef { name: string; category?: string; risk: string; available?: boolean; description?: string }
async function getJSON<T>(url: string, fallback: T): Promise<T & { mock?: boolean }> {
  try {
    const r = await fetch(url);
    if (!r.ok) throw new Error(String(r.status));
    return (await r.json()) as T & { mock?: boolean };
  } catch { return { ...(fallback as object), mock: true } as T & { mock?: boolean }; }
}
export const nextApi = {
  health: (name: string) => getJSON<Health>(`/api/next/${name}/health`, { ok: false }),
  // Phase 9 查询接口（真实落库数据；失败才 mock 标注）
  stats: () => getJSON<Record<string, unknown>>("/api/next/stats", {}),
  quota: (taskId = "") => getJSON<{ quota: unknown[] }>(`/api/next/quota?task_id=${taskId}`, { quota: [] }),
  usage: (taskId = "") => getJSON<Record<string, unknown>>(`/api/next/usage?task_id=${taskId}`, {}),
  entries: (taskId = "") => getJSON<{ entries: unknown[] }>(`/api/next/attack-surface/entries?task_id=${taskId}`, { entries: [] }),
  advice: (taskId = "") => getJSON<{ records: unknown[] }>(`/api/next/advisor/records?task_id=${taskId}`, { records: [] }),
  topology: (taskId = "") => getJSON<{ nodes: unknown[]; edges: unknown[]; paths: unknown[] }>(`/api/next/intranet/topology?task_id=${taskId}`, { nodes: [], edges: [], paths: [] }),
  executions: (taskId = "") => getJSON<{ executions: unknown[] }>(`/api/next/tools/executions?task_id=${taskId}`, { executions: [] }),
  migrations: () => getJSON<{ migrations: unknown[] }>("/api/next/migrations", { migrations: [] }),
  tools: () => getJSON<{ tools: ToolDef[] }>("/api/next/tools", { tools: [
    { name: "dns_lookup", risk: "LOW", available: false }, { name: "http_probe", risk: "LOW", available: false },
    { name: "port_scan", risk: "MEDIUM", available: false }, { name: "vuln_scan", risk: "HIGH", available: false },
    { name: "lateral_validation", risk: "CRITICAL", available: false },
  ] }),
};
export const AI_SYSTEMS = [
  { id: "attack-surface", name: "AI 自动攻击面", desc: "全资产分析 · 证据锚定 · 资产回写", href: "/next/attack-surface", defaultOn: true },
  { id: "advisor", name: "AI 自动参谋", desc: "规划 / 风险 / 工具 / 调度建议，只建议不执行", href: "/next/advisor", defaultOn: true },
  { id: "followup", name: "AI 自动续跳", desc: "结果驱动后续任务，默认关闭，待审批", href: "/next/followup", defaultOn: false },
] as const;
