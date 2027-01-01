"use client";

import { useEffect, useMemo, useState } from "react";

import { ActionPanel, PageShell, QueryState, TextField, useAction, useNextQuery } from "@/components/next/next-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useUITranslation } from "@/i18n/use-ui-translation";
import type { MianshaCommandInput, MianshaCommandView, MianshaResult } from "@/lib/next-api";
import { nextApi } from "@/lib/next-api";
import { MIANSHA_MAX_UPLOAD_BYTES, validateMianshaUploadSize } from "@/lib/next-miansha";

type AgentAction = MianshaCommandInput["action"];

function formatTime(value?: string): string {
  if (!value) return "—";
  const time = new Date(value);
  return Number.isNaN(time.getTime()) ? "—" : time.toLocaleString();
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x2000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x2000));
  }
  return btoa(binary);
}

function textToBase64(text: string): string {
  return bytesToBase64(new TextEncoder().encode(text));
}

function decodeBase64Text(encoded: string): string | null {
  try {
    const binary = atob(encoded);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function base64ToBlob(encoded: string): Blob {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return new Blob([bytes], { type: "application/octet-stream" });
}

function downloadResult(result: MianshaResult, path: string) {
  if (!result.data_base64) return;
  const clean = path.trim().replace(/[\\/]+$/, "");
  const index = Math.max(clean.lastIndexOf("/"), clean.lastIndexOf("\\"));
  const name = clean.slice(index + 1) || "miansha-download.bin";
  const url = URL.createObjectURL(base64ToBlob(result.data_base64));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  anchor.style.display = "none";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

export default function Page() {
  const { ui } = useUITranslation();
  const agentsQuery = useNextQuery(() => nextApi.mianshaAgents(), [], 3000);
  const action = useAction();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [kind, setKind] = useState<AgentAction>("ping");
  const [command, setCommand] = useState("");
  const [path, setPath] = useState("");
  const [timeoutSec, setTimeoutSec] = useState("60");
  const [target, setTarget] = useState("");
  const [ports, setPorts] = useState("22,80,443,445,3389,5985,8080");
  const [maxBytes, setMaxBytes] = useState("65536");
  const [requestText, setRequestText] = useState("");
  const [url, setUrl] = useState("");
  const [method, setMethod] = useState<NonNullable<MianshaCommandInput["method"]>>("GET");
  const [headersJson, setHeadersJson] = useState("");
  const [insecureTls, setInsecureTls] = useState(false);
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [downloadPaths, setDownloadPaths] = useState<Record<string, string>>({});

  const agents = useMemo(() => agentsQuery.data?.agents ?? [], [agentsQuery.data]);
  const active = useMemo(() => agents.find((agent) => agent.id === selectedId) ?? null, [agents, selectedId]);
  useEffect(() => {
    if (selectedId && agents.some((agent) => agent.id === selectedId)) return;
    setSelectedId(agents[0]?.id ?? null);
  }, [agents, selectedId]);
  const activeId = active?.id ?? "";
  const commandsQuery = useNextQuery(
    () =>
      activeId
        ? nextApi.mianshaCommands(activeId)
        : Promise.resolve({ agent_id: "", commands: [] as MianshaCommandView[], total: 0 }),
    [activeId],
    2000,
  );
  const visibleCommands = commandsQuery.data?.agent_id === activeId ? commandsQuery.data.commands : [];

  function actionLabel(action?: MianshaCommandView["action"]): string {
    switch (action) {
      case "ping": return ui("next.miansha.ping");
      case "info": return ui("next.miansha.info");
      case "exec": return ui("next.miansha.exec");
      case "list_files": return ui("next.miansha.list");
      case "read_file": return ui("next.miansha.read");
      case "write_file": return ui("next.miansha.write");
      case "tcp_exchange": return ui("next.miansha.tcp");
      case "tcp_scan": return ui("next.miansha.scan");
      case "http_request": return ui("next.miansha.http");
      default: return action || "—";
    }
  }

  async function dispatch() {
    if (!active) return;
    const seconds = Number(timeoutSec);
    if (!Number.isInteger(seconds) || seconds < 1 || seconds > 300) {
      action.setFailed(true);
      action.setMsg(ui("next.miansha.timeoutInvalid"));
      return;
    }
    if (kind === "exec" && !command.trim()) {
      action.setFailed(true);
      action.setMsg(ui("next.miansha.commandRequired"));
      return;
    }
    if ((kind === "list_files" || kind === "read_file" || kind === "write_file") && !path.trim()) {
      action.setFailed(true);
      action.setMsg(ui("next.miansha.pathRequired"));
      return;
    }
    if (kind === "write_file" && !uploadFile) {
      action.setFailed(true);
      action.setMsg(ui("next.miansha.fileRequired"));
      return;
    }
    if (kind === "write_file" && uploadFile) {
      const issue = validateMianshaUploadSize(uploadFile.size);
      if (issue) {
        action.setFailed(true);
        action.setMsg(
          issue === "empty"
            ? ui("next.miansha.fileEmpty")
            : ui("next.miansha.fileTooLarge", { limit: Math.floor(MIANSHA_MAX_UPLOAD_BYTES / (1024 * 1024)) }),
        );
        return;
      }
    }
    const boundedExchange = kind === "tcp_exchange" || kind === "http_request";
    const responseLimit = Number(maxBytes);
    if (boundedExchange && (!Number.isInteger(responseLimit) || responseLimit < 1 || responseLimit > 1048576)) {
      action.setFailed(true);
      action.setMsg(ui("next.miansha.maxBytesInvalid"));
      return;
    }
    if (kind === "tcp_exchange" && !target.trim()) {
      action.setFailed(true);
      action.setMsg(ui("next.miansha.targetRequired"));
      return;
    }
    if (kind === "tcp_scan" && !target.trim()) {
      action.setFailed(true);
      action.setMsg(ui("next.miansha.scanTargetRequired"));
      return;
    }
    if (kind === "tcp_scan" && !ports.trim()) {
      action.setFailed(true);
      action.setMsg(ui("next.miansha.portsRequired"));
      return;
    }
    if (kind === "http_request" && !url.trim()) {
      action.setFailed(true);
      action.setMsg(ui("next.miansha.urlRequired"));
      return;
    }
    let requestHeaders: Record<string, string> | undefined;
    if (kind === "http_request" && headersJson.trim()) {
      try {
        const parsed: unknown = JSON.parse(headersJson);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || Object.values(parsed as Record<string, unknown>).some((value) => typeof value !== "string")) {
          throw new Error("headers must be a string map");
        }
        requestHeaders = parsed as Record<string, string>;
      } catch {
        action.setFailed(true);
        action.setMsg(ui("next.miansha.headersInvalid"));
        return;
      }
    }
    await action.run(async () => {
      const input: MianshaCommandInput = { action: kind, timeout_sec: seconds };
      if (kind === "exec") input.command = command.trim();
      if (kind === "list_files" || kind === "read_file" || kind === "write_file") input.path = path.trim();
      if (kind === "tcp_scan") {
        input.target = target.trim();
        input.ports = ports.trim();
      }
      if (boundedExchange) {
        input.max_bytes = responseLimit;
        if (kind === "tcp_exchange") {
          input.target = target.trim();
          input.data_base64 = textToBase64(requestText);
        } else {
          input.url = url.trim();
          input.method = method;
          input.headers = requestHeaders;
          input.insecure_tls = insecureTls;
          if (requestText) input.data_base64 = textToBase64(requestText);
        }
      }
      if (kind === "write_file" && uploadFile) {
        input.data_base64 = bytesToBase64(new Uint8Array(await uploadFile.arrayBuffer()));
      }
      const response = await nextApi.enqueueMiansha(active.id, input);
      if (kind === "read_file") setDownloadPaths((previous) => ({ ...previous, [response.command.id]: path.trim() }));
      agentsQuery.reload();
      commandsQuery.reload();
      return ui("next.miansha.queued", { id: response.command.id });
    });
  }

  async function cancelCommand(command: MianshaCommandView) {
    if (!active) return;
    await action.run(async () => {
      await nextApi.cancelMiansha(active.id, command.id);
      agentsQuery.reload();
      commandsQuery.reload();
      return ui("next.miansha.cancelled", { id: command.id });
    });
  }

  async function retryCommand(command: MianshaCommandView) {
    if (!active) return;
    await action.run(async () => {
      const response = await nextApi.retryMiansha(active.id, command.id);
      agentsQuery.reload();
      commandsQuery.reload();
      return ui("next.miansha.retried", { id: response.command.id, original: command.id });
    });
  }

  async function revokeAgent() {
    if (!active) return;
    const label = active.name || active.hostname || active.id;
    if (!window.confirm(ui("next.miansha.revokeConfirm", { name: label }))) return;
    await action.run(async () => {
      const summary = await nextApi.revokeMiansha(active.id);
      agentsQuery.reload();
      commandsQuery.reload();
      return ui("next.miansha.revoked", {
        id: summary.agent_id,
        pending: summary.discarded_pending,
        inflight: summary.discarded_inflight,
        results: summary.discarded_results,
      });
    });
  }

  return (
    <PageShell title={ui("next.miansha.title")} desc={ui("next.miansha.desc")}>
      <p className="rounded-2xl border border-sky-500/30 bg-sky-500/5 px-4 py-3 text-sm leading-relaxed">{ui("next.miansha.enrollHint")}</p>
      <ActionPanel title={ui("next.miansha.agents")}>
        <QueryState query={agentsQuery} empty={(data) => data.agents.length === 0} emptyText={ui("next.miansha.empty")}>
          {(data) => (
            <div className="space-y-3">
              <p className="text-muted-foreground text-xs">{ui("next.miansha.onlineCount", { online: data.online, total: data.total })}</p>
              <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3">
                {data.agents.map((agent) => (
                  <button
                    key={agent.id}
                    type="button"
                    onClick={() => setSelectedId(agent.id)}
                    className={`space-y-2 rounded-xl border p-3 text-left transition-colors ${active?.id === agent.id ? "border-primary bg-primary/5" : "border-border hover:bg-muted/40"}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-medium text-sm">{agent.name || agent.hostname || agent.id}</span>
                      <Badge variant={agent.online ? "default" : "outline"}>{ui(agent.online ? "next.miansha.online" : "next.miansha.offline")}</Badge>
                    </div>
                    <p className="truncate text-muted-foreground text-xs">{agent.hostname} · {agent.username || "—"} · {agent.os}/{agent.arch} · {agent.version || "—"}</p>
                    <p className="text-muted-foreground text-xs">{ui("next.miansha.queues", { pending: agent.pending, inflight: agent.inflight, results: agent.result_count })}</p>
                  </button>
                ))}
              </div>
            </div>
          )}
        </QueryState>
      </ActionPanel>

      {!active ? (
        <p className="rounded-2xl border border-dashed border-border px-4 py-6 text-center text-muted-foreground text-sm">{ui("next.miansha.noSelection")}</p>
      ) : (
        <>
          <ActionPanel title={ui("next.miansha.actionTitle")} note={action.note}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-muted-foreground text-xs">{ui("next.miansha.selectedEndpoint", { name: active.name || active.hostname || active.id, id: active.id })}</p>
              <Button size="sm" variant="destructive" disabled={action.busy} onClick={() => void revokeAgent()}>
                {ui("next.miansha.revoke")}
              </Button>
            </div>
            <div className="grid gap-3 md:grid-cols-3">
              <div className="space-y-1">
                <Label>{ui("next.miansha.action")}</Label>
                <select value={kind} onChange={(event) => setKind(event.target.value as AgentAction)} className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm">
                  <option value="ping">{ui("next.miansha.ping")}</option>
                  <option value="info">{ui("next.miansha.info")}</option>
                  <option value="exec">{ui("next.miansha.exec")}</option>
                  <option value="list_files">{ui("next.miansha.list")}</option>
                  <option value="read_file">{ui("next.miansha.read")}</option>
                  <option value="write_file">{ui("next.miansha.write")}</option>
                  <option value="tcp_exchange">{ui("next.miansha.tcp")}</option>
                  <option value="tcp_scan">{ui("next.miansha.scan")}</option>
                  <option value="http_request">{ui("next.miansha.http")}</option>
                </select>
              </div>
              <TextField label={ui("next.miansha.timeout")} value={timeoutSec} onChange={setTimeoutSec} />
              {kind === "tcp_exchange" || kind === "http_request" ? (
                <TextField label={ui("next.miansha.maxBytes")} value={maxBytes} onChange={setMaxBytes} />
              ) : null}
            </div>
            {kind === "exec" ? <TextField label={ui("next.miansha.command")} value={command} onChange={setCommand} placeholder="Get-Process | Select-Object -First 10" /> : null}
            {kind === "list_files" || kind === "read_file" || kind === "write_file" ? (
              <TextField label={ui("next.miansha.path")} value={path} onChange={setPath} placeholder={kind === "list_files" ? "C:\\Windows\\Temp" : "C:\\Windows\\Temp\\file.txt"} />
            ) : null}
            {kind === "write_file" ? (
              <div className="space-y-2">
                <Label>{ui("next.miansha.pickFile")}</Label>
                <Input type="file" onChange={(event) => setUploadFile(event.target.files?.[0] ?? null)} />
                {uploadFile ? <p className="text-muted-foreground text-xs">{ui("next.miansha.selectedFile", { name: uploadFile.name, size: uploadFile.size })}</p> : null}
              </div>
            ) : null}
            {kind === "tcp_exchange" ? (
              <>
                <TextField label={ui("next.miansha.target")} value={target} onChange={setTarget} placeholder="10.20.30.40:6379" />
                <div className="space-y-1">
                  <Label>{ui("next.miansha.requestBody")}</Label>
                  <textarea
                    value={requestText}
                    onChange={(event) => setRequestText(event.target.value)}
                    rows={5}
                    className="w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs"
                    placeholder="*1&#13;&#10;$4&#13;&#10;PING&#13;&#10;"
                  />
                  <p className="text-muted-foreground text-xs">{ui("next.miansha.tcpHint")}</p>
                </div>
              </>
            ) : null}
            {kind === "tcp_scan" ? (
              <>
                <TextField label={ui("next.miansha.scanTarget")} value={target} onChange={setTarget} placeholder="10.20.30.40" />
                <TextField label={ui("next.miansha.ports")} value={ports} onChange={setPorts} placeholder="22,80,443,445,3389,5985,8080,8000-8010" />
                <p className="text-muted-foreground text-xs">{ui("next.miansha.scanHint")}</p>
              </>
            ) : null}
            {kind === "http_request" ? (
              <>
                <TextField label={ui("next.miansha.url")} value={url} onChange={setUrl} placeholder="http://10.20.30.40:8080/admin" />
                <div className="grid gap-3 md:grid-cols-3">
                  <div className="space-y-1">
                    <Label>{ui("next.miansha.method")}</Label>
                    <select
                      value={method}
                      onChange={(event) => setMethod(event.target.value as NonNullable<MianshaCommandInput["method"]>)}
                      className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                    >
                      {["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].map((value) => <option key={value} value={value}>{value}</option>)}
                    </select>
                  </div>
                </div>
                <div className="space-y-1">
                  <Label>{ui("next.miansha.headers")}</Label>
                  <textarea
                    value={headersJson}
                    onChange={(event) => setHeadersJson(event.target.value)}
                    rows={3}
                    className="w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs"
                    placeholder={'{"Content-Type":"application/json","Authorization":"Bearer …"}'}
                  />
                  <p className="text-muted-foreground text-xs">{ui("next.miansha.headersHint")}</p>
                </div>
                <div className="space-y-1">
                  <Label>{ui("next.miansha.requestBody")}</Label>
                  <textarea
                    value={requestText}
                    onChange={(event) => setRequestText(event.target.value)}
                    rows={5}
                    className="w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs"
                    placeholder={'{"enabled":true}'}
                  />
                  <p className="text-muted-foreground text-xs">{ui("next.miansha.httpHint")}</p>
                </div>
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" checked={insecureTls} onChange={(event) => setInsecureTls(event.target.checked)} className="mt-1" />
                  <span>{ui("next.miansha.insecureTls")}</span>
                </label>
              </>
            ) : null}
            <Button disabled={action.busy} onClick={() => void dispatch()}>{action.busy ? ui("next.miansha.working") : ui("next.miansha.dispatch")}</Button>
          </ActionPanel>

          <ActionPanel title={ui("next.miansha.commandsTitle")}>
            <QueryState query={commandsQuery} empty={(data) => data.commands.length === 0} emptyText={ui("next.miansha.emptyCommands")}>
              {() => (
                <div className="space-y-3">
                  {visibleCommands.length === 0 ? <p className="text-muted-foreground text-sm">{ui("next.miansha.emptyCommands")}</p> : null}
                  {visibleCommands.map((command) => {
                    const result = command.result;
                    const activeCommand = command.status === "pending" || command.status === "inflight";
                    const badgeVariant = command.status === "succeeded" ? "default" : command.status === "failed" ? "destructive" : "outline";
                    const statusKey = `next.miansha.status${command.status.charAt(0).toUpperCase()}${command.status.slice(1)}`;
                    return (
                      <div key={command.id} className="space-y-2 rounded-xl border border-border p-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <Badge variant={badgeVariant}>{ui(statusKey)}</Badge>
                            <span className="font-medium text-sm">{actionLabel(command.action)}</span>
                            <code className="text-xs">{command.id}</code>
                            <span className="text-muted-foreground text-xs">{ui("next.miansha.attempts", { count: command.attempts ?? 0 })}</span>
                            {command.task_id ? <span className="text-muted-foreground text-xs">{ui("next.miansha.taskId", { id: command.task_id })}</span> : null}
                            {command.retry_of ? <span className="text-muted-foreground text-xs">{ui("next.miansha.retryOf", { id: command.retry_of })}</span> : null}
                            {result?.exit_code !== undefined ? <span className="text-muted-foreground text-xs">{ui("next.miansha.exitCode", { code: result.exit_code })}</span> : null}
                          </div>
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-muted-foreground text-xs">{formatTime(command.created_at || result?.received_at)}</span>
                            {activeCommand ? (
                              <Button size="sm" variant="outline" disabled={action.busy} onClick={() => void cancelCommand(command)}>{ui("next.miansha.cancel")}</Button>
                            ) : (
                              <Button size="sm" variant="outline" disabled={action.busy} onClick={() => void retryCommand(command)}>{ui("next.miansha.retry")}</Button>
                            )}
                          </div>
                        </div>
                        {command.status === "inflight" && command.lease_until ? (
                          <p className="text-muted-foreground text-xs">{ui("next.miansha.leaseUntil", { time: formatTime(command.lease_until) })}</p>
                        ) : null}
                        {command.command ? <pre className="max-h-24 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-muted/30 p-2 text-xs">{command.command}</pre> : null}
                        {command.path ? <p className="text-muted-foreground break-all text-xs"><code>{command.path}</code></p> : null}
                        {command.target ? <p className="text-muted-foreground break-all text-xs">{ui(command.action === "tcp_scan" ? "next.miansha.scanTarget" : "next.miansha.target")}：<code>{command.target}</code></p> : null}
                        {command.action === "tcp_scan" && command.ports ? <p className="text-muted-foreground break-all text-xs">{ui("next.miansha.ports")}：<code>{command.ports}</code></p> : null}
                        {command.url ? (
                          <p className="text-muted-foreground break-all text-xs">
                            {command.method || "GET"} <code>{command.url}</code>
                            {command.insecure_tls ? <span> · {ui("next.miansha.insecureLabel")}</span> : null}
                          </p>
                        ) : null}
                        {(command.action === "tcp_exchange" || command.action === "http_request") && command.max_bytes ? (
                          <p className="text-muted-foreground text-xs">{ui("next.miansha.maxBytesValue", { count: command.max_bytes })}</p>
                        ) : null}
                        {result ? (
                          <>
                            {result.cancelled ? <p className="text-muted-foreground text-sm">{ui("next.miansha.cancelledNote")}</p> : result.error ? <p className="text-destructive text-sm">{result.error}</p> : null}
                            {result.output ? (
                              <div className="space-y-1">
                                <p className="text-muted-foreground text-xs">{ui("next.miansha.output")}</p>
                                <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-muted/50 p-3 text-xs">{result.output}</pre>
                              </div>
                            ) : null}
                            {result.data_base64 ? (() => {
                              const decoded = decodeBase64Text(result.data_base64);
                              const preview = decoded === null ? null : decoded.length > 32768 ? decoded.slice(0, 32768) : decoded;
                              const previewTruncated = decoded !== null && decoded.length > 32768;
                              return (
                                <div className="space-y-1">
                                  {preview !== null ? (
                                    <>
                                      <p className="text-muted-foreground text-xs">{ui("next.miansha.responsePreview")}</p>
                                      <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-muted/50 p-3 text-xs">{preview}</pre>
                                      {previewTruncated ? <p className="text-muted-foreground text-xs">{ui("next.miansha.previewTruncated")}</p> : null}
                                    </>
                                  ) : (
                                    <p className="text-muted-foreground text-xs">{ui("next.miansha.binary", { size: Math.floor((result.data_base64.length * 3) / 4) })}</p>
                                  )}
                                  <Button size="sm" variant="outline" onClick={() => downloadResult(result, downloadPaths[command.id] ?? command.path ?? "")}>{ui("next.miansha.download")}</Button>
                                </div>
                              );
                            })() : null}
                            {!result.output && !result.data_base64 && !result.error && !result.cancelled ? <p className="text-muted-foreground text-xs">{ui("next.miansha.noOutput")}</p> : null}
                          </>
                        ) : <p className="text-muted-foreground text-xs">{ui("next.miansha.waiting")}</p>}
                      </div>
                    );
                  })}
                </div>
              )}
            </QueryState>
          </ActionPanel>
        </>
      )}
    </PageShell>
  );
}
