"use client";
import { InfoCard, MockNote, PageShell } from "@/components/next/next-ui";
export default function Page() {
  return (<PageShell title="任务详情（NEXT 增强）" desc="任务信息、AI 决策、工具调用、原始输出、执行日志、证据、失败原因与后续任务">
    <div className="grid gap-4 md:grid-cols-2">
      <InfoCard title="真实执行状态" rows={[["状态机", "含 WAITING_APPROVAL 待审批"], ["工具调用", "结构化结果回填"], ["原始输出", "脱敏截断展示"], ["失败原因", "错误映射分类"]]} />
      <InfoCard title="证据与后续" rows={[["证据", "每条结论锚定证据"], ["AI 决策", "参谋建议 ID 可追溯"], ["后续任务", "续跳链查看"], ["审计", "被拒尝试同样审计"]]} />
    </div><MockNote /></PageShell>);
}
