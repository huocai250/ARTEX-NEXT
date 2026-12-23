"use client";
import { HealthBadge, InfoCard, MockNote, PageShell } from "@/components/next/next-ui";
export default function Page() {
  return (<PageShell title="AI 自动续跳" desc="当前执行链、已完成 / 当前 / 后续任务、续跳原因与停止原因">
    <HealthBadge name="followup" />
    <div className="grid gap-4 md:grid-cols-2">
      <InfoCard title="循环控制" rows={[["默认", "关闭，显式开启"], ["配额", "落库接口"], ["去重", "指纹 + 数据库唯一约束"], ["深度", "默认上限 3，达限给停止原因"]]} />
      <InfoCard title="执行链" rows={[["生成任务", "一律待审批"], ["证据", "锚定 findings / 参谋建议"], ["恢复", "中断恢复接口 /chain"], ["降级", "confidence=insufficient 不编造"]]} />
    </div><MockNote /></PageShell>);
}
