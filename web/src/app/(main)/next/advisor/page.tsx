"use client";
import { HealthBadge, InfoCard, MockNote, PageShell } from "@/components/next/next-ui";
export default function Page() {
  return (<PageShell title="AI 自动参谋" desc="当前目标、AI 计划、决策理由、执行顺序、风险等级与人工审批">
    <HealthBadge name="advisor" />
    <div className="grid gap-4 md:grid-cols-2">
      <InfoCard title="五类建议" rows={[["plan", "任务规划（全字段 Schema）"], ["risk", "风险判断"], ["tool", "工具选择（注册表校验）"], ["schedule / hypothesis", "动态调度 / 假设清单"]]} />
      <InfoCard title="审批门控" rows={[["原则", "只建议不执行"], ["HIGH+", "强制待审批"], ["CRITICAL", "默认关闭并明示"], ["证据", "无据 / 越界 / 未注册工具拒绝"]]} />
    </div><MockNote /></PageShell>);
}
