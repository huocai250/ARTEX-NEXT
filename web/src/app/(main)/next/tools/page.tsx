"use client";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { HealthBadge, MockNote, PageShell } from "@/components/next/next-ui";
import { nextApi, type ToolDef } from "@/lib/next-api";
export default function Page() {
  const [tools, setTools] = useState<ToolDef[]>([]); const [mock, setMock] = useState(false);
  useEffect(() => { nextApi.tools().then((r) => { setTools(r.tools ?? []); setMock(!!r.mock); }); }, []);
  return (<PageShell title="工具系统" desc="工具定义、健康状态与执行审计；CRITICAL 默认关，HIGH+ 审批，参数防注入">
    <HealthBadge name="tools" />
    <div className="space-y-2">{tools.map((t) => (
      <div key={t.name} className="flex items-center justify-between rounded-lg border p-3 text-sm">
        <span className="font-mono">{t.name}</span>
        <span className="flex gap-2"><Badge variant={t.risk === "CRITICAL" ? "destructive" : "secondary"}>{t.risk}</Badge>
        <Badge variant="outline">{t.available ? "可用" : "未安装"}</Badge></span>
      </div>))}</div>
    {mock ? <MockNote /> : null}</PageShell>);
}
