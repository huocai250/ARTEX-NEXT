"use client";
// 内网攻击路径。作者：火柴(huocai250)。按提示词 16.5 显示内网资产拓扑、域环境、资产关系、
// 网络可达性/权限关系（边）、潜在攻击路径、已验证路径、凭据风险、路径风险等级。
// 写操作：触发内网分析（POST /api/next/intranet），只分析不执行。
// 拓扑语义布局：按节点 kind 分层（入口/域 → 主机 → 服务 → 身份/凭据 → 目标/数据），
// 同层按 kind 分组纵向排列，层带标题与分组框，边带箭头；不预置假节点。
// 风险徽标显示等级文字；15s 轮询；文案走 i18n。
import { useState } from "react";

import {
  ActionPanel,
  HealthBadge,
  PageShell,
  QueryState,
  RiskBadge,
  TextField,
  useAction,
  useNextQuery,
} from "@/components/next/next-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { nextApi, type TopoNode } from "@/lib/next-api";

// kind → 层（攻击推进方向左→右）。未知 kind 进主机层并按 kind 名分组，不丢节点。
const LAYERS = ["entry", "host", "service", "identity", "target"] as const;
type Layer = (typeof LAYERS)[number];
const KIND_LAYER: Record<string, Layer> = {
  domain: "entry",
  entry: "entry",
  internet: "entry",
  external: "entry",
  gateway: "entry",
  vpn: "entry",
  host: "host",
  asset: "host",
  server: "host",
  workstation: "host",
  endpoint: "host",
  network: "host",
  subnet: "host",
  service: "service",
  port: "service",
  application: "service",
  web: "service",
  database: "target",
  data: "target",
  file: "target",
  target: "target",
  credential: "identity",
  identity: "identity",
  user: "identity",
  account: "identity",
  group: "identity",
  privilege: "identity",
};
const layerOf = (n: TopoNode): Layer => KIND_LAYER[n.kind?.toLowerCase()] ?? "host";

const COL_W = 220;
const ROW_H = 84;
const TOP = 56;

function layout(nodes: TopoNode[], ui: UITranslate) {
  const byLayer = new Map<Layer, TopoNode[]>();
  for (const n of nodes) {
    const l = layerOf(n);
    byLayer.set(l, [...(byLayer.get(l) ?? []), n]);
  }
  const present = LAYERS.filter((l) => (byLayer.get(l)?.length ?? 0) > 0);
  const pos = new Map<string, { x: number; y: number }>();
  const groups: { layer: Layer; x: number; height: number; label: string }[] = [];
  let maxRows = 1;
  present.forEach((layer, col) => {
    // 同层内按 kind 分组、组内按 label 排序，保证布局语义稳定。
    const sorted = [...(byLayer.get(layer) ?? [])].sort(
      (a, b) => a.kind.localeCompare(b.kind) || (a.label || a.id).localeCompare(b.label || b.id),
    );
    maxRows = Math.max(maxRows, sorted.length);
    sorted.forEach((n, row) => {
      pos.set(n.id, { x: 40 + col * COL_W + COL_W / 2, y: TOP + row * ROW_H + 24 });
    });
    groups.push({
      layer,
      x: 40 + col * COL_W,
      height: TOP + sorted.length * ROW_H,
      label: ui(`next.intranet.layer.${layer}`),
    });
  });
  return { pos, groups, width: 80 + Math.max(1, present.length) * COL_W, height: TOP + maxRows * ROW_H + 16 };
}

export default function Page() {
  const { ui } = useUITranslation();
  const topo = useNextQuery(() => nextApi.topology());
  const stats = useNextQuery(() => nextApi.stats());
  const action = useAction();
  const [taskId, setTaskId] = useState("");
  const [scope, setScope] = useState("");

  async function analyze() {
    const ok = await action.run(async () => {
      const r = await nextApi.analyzeIntranet({ taskId, scope });
      return ui("next.action.done", { status: String(r.status ?? r.run_id ?? r.id ?? "ok") });
    });
    if (ok) {
      topo.reload();
      stats.reload();
    }
  }

  return (
    <PageShell title={ui("next.intranet.title")} desc={ui("next.intranet.desc")}>
      <HealthBadge name="intranet" />
      <ActionPanel title={ui("next.intranet.analyzeTitle")} note={action.note}>
        <div className="grid gap-3 md:grid-cols-2">
          <TextField label={ui("next.field.taskIdOptional")} value={taskId} onChange={setTaskId} />
          <TextField label={ui("next.field.scope")} value={scope} onChange={setScope} />
        </div>
        <Button onClick={analyze} disabled={action.busy}>
          {action.busy ? ui("next.action.running") : ui("next.intranet.analyze")}
        </Button>
      </ActionPanel>
      <QueryState
        query={topo}
        empty={(d) => d.nodes.length === 0 && d.edges.length === 0 && d.paths.length === 0}
        emptyText={ui("next.intranet.empty")}
      >
        {(d) => {
          const { pos, groups, width, height } = layout(d.nodes, ui);
          return (
            <div className="space-y-4">
              {d.nodes.length > 0 ? (
                <svg
                  viewBox={`0 0 ${width} ${height}`}
                  className="w-full rounded-lg border"
                  role="img"
                  aria-label={ui("next.intranet.topologyLabel")}
                >
                  <defs>
                    <marker
                      id="next-arrow"
                      viewBox="0 0 10 10"
                      refX="9"
                      refY="5"
                      markerWidth="6"
                      markerHeight="6"
                      orient="auto-start-reverse"
                    >
                      <path d="M0,0 L10,5 L0,10 z" fill="currentColor" opacity=".5" />
                    </marker>
                  </defs>
                  {groups.map((g) => (
                    <g key={g.layer}>
                      <rect
                        x={g.x}
                        y={28}
                        width={COL_W - 16}
                        height={g.height - 12}
                        rx="10"
                        fill="none"
                        stroke="currentColor"
                        opacity=".18"
                      />
                      <text
                        x={g.x + (COL_W - 16) / 2}
                        y={20}
                        textAnchor="middle"
                        fontSize="12"
                        fontWeight="600"
                        fill="currentColor"
                      >
                        {g.label}
                      </text>
                    </g>
                  ))}
                  {d.edges.map((e, i) => {
                    const a = pos.get(e.from);
                    const b = pos.get(e.to);
                    if (!a || !b) return null;
                    return (
                      <line
                        key={i}
                        x1={a.x}
                        y1={a.y}
                        x2={b.x}
                        y2={b.y}
                        stroke="currentColor"
                        opacity=".4"
                        markerEnd="url(#next-arrow)"
                      >
                        <title>{`${e.from} → ${e.to} (${e.kind})`}</title>
                      </line>
                    );
                  })}
                  {d.nodes.map((n) => {
                    const p = pos.get(n.id);
                    if (!p) return null;
                    return (
                      <g key={n.id}>
                        <circle
                          cx={p.x}
                          cy={p.y}
                          r="16"
                          fill="none"
                          stroke="currentColor"
                          strokeWidth={n.critical ? 2.5 : 1}
                        />
                        <text x={p.x} y={p.y + 32} textAnchor="middle" fontSize="11" fill="currentColor">
                          {n.label || n.id}
                        </text>
                        <text x={p.x} y={p.y + 46} textAnchor="middle" fontSize="10" fill="currentColor" opacity=".6">
                          {n.kind}
                          {n.critical ? ` · ${ui("next.intranet.critical")}` : ""}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              ) : null}
              <div className="space-y-2">
                <p className="font-medium text-sm">
                  {ui("next.intranet.summary", { nodes: d.nodes.length, edges: d.edges.length, paths: d.paths.length })}
                </p>
                {d.nodes.map((n) => (
                  <div key={n.id} className="flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm">
                    <span className="font-medium">{n.label || n.id}</span>
                    <Badge variant="outline">{n.kind}</Badge>
                    <Badge variant="outline">{ui(`next.intranet.layer.${layerOf(n)}`)}</Badge>
                    {n.critical ? <Badge variant="destructive">{ui("next.intranet.critical")}</Badge> : null}
                    {n.exposure ? <RiskBadge risk={n.exposure} prefix={ui("next.intranet.exposure")} /> : null}
                    <span className="text-muted-foreground text-xs">{n.id}</span>
                  </div>
                ))}
                <p className="font-medium text-sm">{ui("next.intranet.relations")}</p>
                {d.nodes.filter((n) => n.kind === "domain").length === 0 ? (
                  <p className="text-muted-foreground text-sm">{ui("next.intranet.noDomain")}</p>
                ) : (
                  d.nodes
                    .filter((n) => n.kind === "domain")
                    .map((n) => (
                      <div key={n.id} className="rounded-lg border p-3 text-sm">
                        {ui("next.intranet.domain", { name: n.label || n.id })}
                      </div>
                    ))
                )}
                {d.edges.length === 0 ? (
                  <p className="text-muted-foreground text-sm">{ui("next.intranet.noEdges")}</p>
                ) : null}
                {d.edges.map((e, i) => (
                  <div key={i} className="flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm">
                    <span>
                      {e.from} → {e.to}
                    </span>
                    <Badge variant="outline">{e.kind}</Badge>
                    <Badge variant="secondary">{e.confidence}</Badge>
                    <span className="text-muted-foreground text-xs">
                      {ui("next.intranet.edgeEvidence", { evidence: e.evidence || ui("next.none") })}
                    </span>
                  </div>
                ))}
                <p className="font-medium text-sm">{ui("next.intranet.paths")}</p>
                <p className="text-muted-foreground text-xs">{ui("next.intranet.pathsNote")}</p>
                {d.paths.map((p) => (
                  <div key={p.id} className="space-y-1 rounded-lg border p-3 text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">{ui("next.intranet.pathTo", { target: p.target })}</span>
                      <Badge variant="outline">{p.kind}</Badge>
                      {p.risk ? <RiskBadge risk={p.risk} /> : null}
                      <Badge>{p.status}</Badge>
                    </div>
                    <p className="text-muted-foreground text-xs">
                      {ui("next.intranet.pathMeta", { steps: (p.steps ?? []).join(" → ") || ui("next.none") })}
                      {p.suggestion ? ` · ${ui("next.intranet.suggestion", { text: p.suggestion })}` : ""}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          );
        }}
      </QueryState>
      <QueryState query={stats}>
        {(d) => (
          <p className="rounded-lg border p-3 text-sm">
            {ui("next.intranet.credRisk", { count: d.cred_exposures ?? 0 })}
          </p>
        )}
      </QueryState>
      <p className="text-muted-foreground text-xs">{ui("next.intranet.rule")}</p>
    </PageShell>
  );
}
