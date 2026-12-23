"use client";
import { HealthBadge, InfoCard, MockNote, PageShell } from "@/components/next/next-ui";
export default function Page() {
  return (<PageShell title="AI 自动攻击面" desc="资产列表、攻击面统计、风险分布、历史变化与 AI 分析结果">
    <HealthBadge name="attack-surface" />
    <div className="grid gap-4 md:grid-cols-2">
      <InfoCard title="攻击面统计" rows={[["资产", "全资产去重分析"], ["结论分级", "confirmed / suspected / insufficient / false-positive"], ["证据", "无据条目拒绝并记录"], ["回写", "资产回写 + 历史"]]} />
      <InfoCard title="风险与技术栈" rows={[["风险分布", "按严重度排序"], ["技术栈", "资产关联展示"], ["探测", "默认零网络请求，可注入 Probe"], ["降级", "LLM 失败规则降级，不编造漏洞"]]} />
    </div><MockNote /></PageShell>);
}
