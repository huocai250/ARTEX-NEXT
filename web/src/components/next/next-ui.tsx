"use client";
// ARTEX NEXT Phase 8 shared UI. Author: 火柴(huocai250).
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { nextApi } from "@/lib/next-api";

export function PageShell({ title, desc, children }: { title: string; desc: string; children: React.ReactNode }) {
  return (<div className="space-y-4 p-4">
    <div><h1 className="text-xl font-semibold">{title}</h1><p className="text-sm text-muted-foreground">{desc}</p></div>
    {children}
    <p className="text-xs text-muted-foreground">ARTEX NEXT · 作者 火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / 内网扩展版 / wpsec · AGPL-3.0</p>
  </div>);
}
export function HealthBadge({ name }: { name: string }) {
  const [s, setS] = useState("检测中");
  useEffect(() => { nextApi.health(name).then((h) => setS(h.mock ? "接口未接线（mock）" : h.ok ? "运行中" : "未运行")); }, [name]);
  return <Badge variant={s === "运行中" ? "default" : "secondary"}>{s}</Badge>;
}
export function InfoCard({ title, rows }: { title: string; rows: [string, string][] }) {
  return (<Card><CardHeader><CardTitle className="text-base">{title}</CardTitle></CardHeader>
    <CardContent className="space-y-2">{rows.map(([k, v]) => (
      <div key={k} className="flex justify-between gap-4 text-sm"><span className="text-muted-foreground">{k}</span><span className="text-right">{v}</span></div>))}
    </CardContent></Card>);
}
export function MockNote() {
  return <p className="text-xs text-amber-600">注：后端查询接口未接线时显示结构占位（mock 降级），不编造真实数据；接线后自动切换真实状态。</p>;
}
