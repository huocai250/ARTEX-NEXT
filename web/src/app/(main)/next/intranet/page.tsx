"use client";
import { HealthBadge, InfoCard, MockNote, PageShell } from "@/components/next/next-ui";
// Topology graph: SVG placeholder layout; real nodes/edges from /api/next/intranet after wiring.
const NODES = [{ id: "入口资产", x: 60, y: 90 }, { id: "应用服务器", x: 220, y: 50 }, { id: "数据库", x: 220, y: 140 }, { id: "域控", x: 390, y: 90 }];
export default function Page() {
  return (<PageShell title="内网攻击路径" desc="内网资产拓扑、域环境、权限关系、潜在路径与凭据风险（只分析不执行）">
    <HealthBadge name="intranet" />
    <svg viewBox="0 0 460 190" className="w-full rounded-lg border" role="img" aria-label="内网拓扑示意">
      <line x1="60" y1="90" x2="220" y2="50" stroke="currentColor" opacity=".4" /><line x1="60" y1="90" x2="220" y2="140" stroke="currentColor" opacity=".4" />
      <line x1="220" y1="50" x2="390" y2="90" stroke="currentColor" opacity=".4" /><line x1="220" y1="140" x2="390" y2="90" stroke="currentColor" opacity=".4" />
      {NODES.map((n) => (<g key={n.id}><circle cx={n.x} cy={n.y} r="16" fill="none" stroke="currentColor" /><text x={n.x} y={n.y + 32} textAnchor="middle" fontSize="11" fill="currentColor">{n.id}</text></g>))}
    </svg>
    <div className="grid gap-4 md:grid-cols-2">
      <InfoCard title="路径分析" rows={[["分级", "theoretical / confirmed-config"], ["已验证", "分析层绝不标已验证"], ["验证", "只生成待审批受控验证建议"], ["蜜罐", "启发式识别，不发探测包"]]} />
      <InfoCard title="凭据风险" rows={[["审计", "只记位置 / 类型 / 账户引用"], ["明文", "输入含明文整轮拒绝，无明文列"], ["权限", "过度授权 / 服务账户 / 委派"], ["范围", "空 Scope 全拒，越界整轮拒"]]} />
    </div><MockNote /></PageShell>);
}
