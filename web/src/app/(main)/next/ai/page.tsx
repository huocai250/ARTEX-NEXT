"use client";
import Link from "next/link";
import { HealthBadge, InfoCard, MockNote, PageShell } from "@/components/next/next-ui";
import { AI_SYSTEMS } from "@/lib/next-api";
export default function Page() {
  return (<PageShell title="AI 控制中心" desc="三大 AI 系统状态、配额与开关；展示真实执行状态，不只显示自然语言总结">
    <div className="grid gap-4 md:grid-cols-3">{AI_SYSTEMS.map((s) => (
      <div key={s.id} className="space-y-2 rounded-lg border p-4">
        <div className="flex items-center justify-between"><Link className="font-medium underline" href={s.href}>{s.name}</Link><HealthBadge name={s.id} /></div>
        <p className="text-sm text-muted-foreground">{s.desc}</p>
        <p className="text-xs">默认：{s.defaultOn ? "开启" : "关闭（显式开启）"} · 配额落库 · 证据锚定</p>
      </div>))}</div>
    <div className="grid gap-4 md:grid-cols-2">
      <InfoCard title="当前模型 / Provider" rows={[["Provider", "见 LLM 管理中心"], ["Gateway", "选路 / 熔断 / 故障转移"], ["Token 消耗", "后端统计接口接线后显示"], ["成本", "按模型单价统计"]]} />
      <InfoCard title="任务与异常" rows={[["任务队列", "Coordinator 统一调度"], ["执行进度", "任务详情页查看真实状态"], ["最近决策", "参谋页查看证据锚定建议"], ["异常", "健康检查徽标实时反映"]]} />
    </div><MockNote /></PageShell>);
}
