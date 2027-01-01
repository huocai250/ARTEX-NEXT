/**
 * Per-route document titles for every page under src/app (49 routes).
 *
 * Pages are almost all client components, so they cannot export Next
 * `metadata`; instead `PageTitle` (mounted in the root layout) resolves the
 * current pathname against this table and sets `document.title`, following
 * the active UI language. Labels mirror the sidebar navigation wording.
 * `page-titles.test.mjs` derives the route list from the filesystem and
 * fails if a page is added without a title here.
 */
export interface PageTitleLabel {
  zh: string;
  en: string;
}

export const PAGE_TITLES: Record<string, PageTitleLabel> = {
  "/": { zh: "首页", en: "Home" },
  "/login": { zh: "登录", en: "Sign in" },
  "/setup": { zh: "初始化设置", en: "Initial setup" },
  "/chat": { zh: "对话", en: "Chat" },
  "/dashboard": { zh: "仪表盘", en: "Dashboard" },
  "/function/assets": { zh: "资产", en: "Assets" },
  "/function/commands": { zh: "工具执行", en: "Tool execution" },
  "/function/findings": { zh: "发现", en: "Findings" },
  "/function/findings/case": { zh: "发现案例", en: "Finding case" },
  "/function/findings/detail": { zh: "发现详情", en: "Finding detail" },
  "/function/llm-records": { zh: "LLM 录制", en: "LLM recordings" },
  "/function/repeater": { zh: "请求重发", en: "Repeater" },
  "/function/schedules": { zh: "计划任务", en: "Scheduled tasks" },
  "/function/sync": { zh: "资产同步", en: "Asset sync" },
  "/function/tasks": { zh: "任务", en: "Tasks" },
  "/function/tasks/detail": { zh: "任务详情", en: "Task detail" },
  "/function/tasks/board": { zh: "任务看板", en: "Task board" },
  "/function/traffic": { zh: "流量", en: "Traffic" },
  "/function/workspace": { zh: "工作空间", en: "Workspace" },
  "/next/advisor": { zh: "自动参谋", en: "Auto advisor" },
  "/next/ai": { zh: "AI 控制中心", en: "AI control center" },
  "/next/attack-surface": { zh: "自动攻击面", en: "Auto attack surface" },
  "/next/corpus": { zh: "知识与 PoC 语料", en: "Knowledge & PoC corpus" },
  "/next/followup": { zh: "自动续跳", en: "Auto follow-up" },
  "/next/starlink": { zh: "星链协同", en: "StarLink orchestration" },
  "/next/execution": { zh: "执行模式与预算", en: "Execution modes & budgets" },
  "/next/automation": { zh: "自动主链路", en: "Autonomous attack loop" },
  "/next/fofa": { zh: "FOFA 批量导入", en: "FOFA batch import" },
  "/next/intranet": { zh: "内网拓扑", en: "Intranet topology" },
  "/next/llm": { zh: "LLM 管理中心", en: "LLM management" },
  "/next/remote": { zh: "远控工作台", en: "Remote sessions" },
  "/next/miansha": { zh: "MianSha 端点控制台", en: "MianSha endpoint console" },
  "/next/task": { zh: "任务详情增强", en: "Enhanced task detail" },
  "/next/tools": { zh: "工具系统", en: "Tool system" },
  "/system/agents": { zh: "Agent", en: "Agents" },
  "/system/agents/detail": { zh: "Agent 详情", en: "Agent detail" },
  "/system/intercept": { zh: "拦截规则", en: "Intercept rules" },
  "/system/intercept/approvals": { zh: "审批记录", en: "Approval records" },
  "/system/intercept/assets": { zh: "资产拦截", en: "Asset intercept" },
  "/system/llm": { zh: "模型接入", en: "Model providers" },
  "/system/logs": { zh: "日志", en: "Logs" },
  "/system/mcp": { zh: "MCP", en: "MCP" },
  "/system/notify": { zh: "通知推送", en: "Notifications" },
  "/system/proxy": { zh: "代理与出口", en: "Proxy & egress" },
  "/system/sandbox": { zh: "沙箱容器", en: "Sandbox containers" },
  "/system/settings": { zh: "系统配置", en: "System settings" },
  "/system/environment": { zh: "运行环境设置", en: "Runtime environment" },
  "/system/skills": { zh: "Skill", en: "Skills" },
  "/system/skills/market": { zh: "技能市场", en: "Skill market" },
  "/system/tools": { zh: "工具配置", en: "Tool configuration" },
};

function normalizePathname(pathname: string): string {
  if (pathname.length > 1 && pathname.endsWith("/")) return pathname.replace(/\/+$/, "");
  return pathname || "/";
}

/**
 * Resolve the document title for a pathname: exact route match first, then
 * the longest known route that prefixes the path (nested/unknown subpaths
 * keep their section title), otherwise the app-wide base title. The root
 * route is just the base title (it redirects to the task list).
 */
export function resolvePageTitle(pathname: string, language: string | undefined, baseTitle: string): string {
  const path = normalizePathname(pathname);
  if (path === "/") return baseTitle;
  let label = PAGE_TITLES[path];
  if (!label) {
    let best = "";
    for (const route of Object.keys(PAGE_TITLES)) {
      if (route !== "/" && path.startsWith(`${route}/`) && route.length > best.length) best = route;
    }
    if (best) label = PAGE_TITLES[best];
  }
  if (!label) return baseTitle;
  const text = /^en(?:-|$)/i.test(language ?? "") ? label.en : label.zh;
  return `${text} · ARTEX-NEXT`;
}
