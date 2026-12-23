"use client";
import { useState } from "react";
import { InfoCard, MockNote, PageShell } from "@/components/next/next-ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
export default function Page() {
  const [envName, setEnvName] = useState("");
  const [msg, setMsg] = useState("");
  return (<PageShell title="LLM 管理中心" desc="Provider / Gateway / Model 配置、连接测试、能力、Agent 分配、Token 与成本">
    <div className="grid gap-4 md:grid-cols-2">
      <InfoCard title="Provider / Gateway / Model" rows={[["协议", "OpenAI 兼容 / Anthropic / Gemini"], ["BaseURL", "不硬编码，配置注入"], ["Gateway", "选路 / 熔断 / 故障转移"], ["能力", "能力标记 + 预算守卫"]]} />
      <InfoCard title="用量" rows={[["Token", "统计接口接线后显示"], ["成本", "按模型单价"], ["错误日志", "错误映射分类"], ["Agent 分配", "Provider/Gateway/Model 分离"]]} />
    </div>
    <div className="space-y-2 rounded-lg border p-4">
      <p className="text-sm font-medium">API Key 环境变量名（只填变量名，不填明文，不回显）</p>
      <div className="flex gap-2"><Input value={envName} onChange={(e) => setEnvName(e.target.value)} placeholder="如 DEEPSEEK_API_KEY" />
      <Button onClick={() => setMsg(/^[A-Z][A-Z0-9_]*$/.test(envName) ? "格式正确，保存接口接线后生效" : "变量名须为大写字母/数字/下划线")}>连接测试</Button></div>
      {msg ? <p className="text-sm text-muted-foreground">{msg}</p> : null}
    </div><MockNote /></PageShell>);
}
