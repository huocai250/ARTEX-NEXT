"use client";

import { useEffect, useMemo, useRef, useState } from "react";

import { ActionPanel, PageShell, QueryState, TextField, useAction, useNextQuery } from "@/components/next/next-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useUITranslation } from "@/i18n/use-ui-translation";
import type { RemoteFileEntry, RemoteResult, RemoteSession } from "@/lib/next-api";
import { nextApi } from "@/lib/next-api";

const MAX_TRANSFER_BYTES = 16 * 1024 * 1024;
type CredentialMode = "token" | "artifact";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function formatTime(value?: string): string {
  if (!value) return "—";
  const time = new Date(value);
  return Number.isNaN(time.getTime()) ? "—" : time.toLocaleString();
}

function baseName(path: string): string {
  const clean = path.trim().replace(/[\\/]+$/, "");
  const index = Math.max(clean.lastIndexOf("/"), clean.lastIndexOf("\\"));
  return clean.slice(index + 1) || "download.bin";
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x2000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

function base64ToBlob(encoded: string): Blob {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return new Blob([bytes], { type: "application/octet-stream" });
}

function triggerBrowserDownload(blob: Blob, fileName: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  anchor.style.display = "none";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

export default function Page() {
  const { ui } = useUITranslation();
  const sessionsQuery = useNextQuery(() => nextApi.remoteSessions(), [], 3000);
  const registerAction = useAction();
  const action = useAction();

  const [name, setName] = useState("");
  const [target, setTarget] = useState("");
  const [token, setToken] = useState("");
  const [credentialMode, setCredentialMode] = useState<CredentialMode>("token");
  const [artifactId, setArtifactId] = useState("");
  const [taskId, setTaskId] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [tab, setTab] = useState<"command" | "files">("command");

  const [command, setCommand] = useState("");
  const [timeoutSec, setTimeoutSec] = useState("30");
  const [result, setResult] = useState<RemoteResult | null>(null);

  const [listPath, setListPath] = useState("");
  const [downloadPath, setDownloadPath] = useState("");
  const [downloadInfo, setDownloadInfo] = useState<RemoteResult | null>(null);
  const [uploadPath, setUploadPath] = useState("");
  const [uploadPick, setUploadPick] = useState<File | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  const sessions = useMemo(() => sessionsQuery.data?.sessions ?? [], [sessionsQuery.data]);
  const active = useMemo(
    () => sessions.find((session) => session.id === selectedId) ?? sessions[0] ?? null,
    [sessions, selectedId],
  );

  // Switching the selected remote clears receipts that belonged to the previous remote.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset only when the selected session id changes
  useEffect(() => {
    setResult(null);
    setDownloadInfo(null);
    setUploadPick(null);
  }, [active?.id]);

  async function reloadAfter<T>(task: () => Promise<T>): Promise<T> {
    try {
      const value = await task();
      sessionsQuery.reload();
      return value;
    } catch (error) {
      sessionsQuery.reload();
      throw error;
    }
  }

  async function register() {
    const usingArtifact = credentialMode === "artifact";
    const credential = usingArtifact ? artifactId.trim() : token.trim();
    if (!target.trim() || !credential) {
      registerAction.setFailed(true);
      registerAction.setMsg(ui(usingArtifact ? "next.remote.artifactRequired" : "next.remote.registerRequired"));
      return;
    }
    await registerAction.run(async () => {
      const common = {
        name: name.trim(),
        target: target.trim(),
        task_id: taskId.trim(),
      };
      const response = await nextApi.registerRemote(
        usingArtifact ? { ...common, artifact_id: credential } : { ...common, access_token: credential },
      );
      setSelectedId(response.session.id);
      setName("");
      setTarget("");
      setToken("");
      setArtifactId("");
      setTaskId("");
      sessionsQuery.reload();
      return ui("next.remote.registered", { name: response.session.name });
    });
  }

  async function ping(session: RemoteSession) {
    await action.run(async () => {
      const response = await reloadAfter(() => nextApi.pingRemote(session.id));
      return ui("next.remote.pingOk", {
        name: response.session.name,
        latency: response.session.latency_ms ?? 0,
      });
    });
  }

  async function reconnectOffline() {
    await action.run(async () => {
      const report = await reloadAfter(() => nextApi.reconnectRemotes());
      return ui("next.remote.reconnectDone", {
        attempted: report.attempted,
        online: report.online,
        offline: report.attempted - report.online,
      });
    });
  }

  async function disconnect(session: RemoteSession) {
    await action.run(async () => {
      const response = await reloadAfter(() => nextApi.offlineRemote(session.id));
      return ui("next.remote.offlineDone", { name: response.session.name });
    });
  }

  async function remove(session: RemoteSession) {
    await action.run(async () => {
      await reloadAfter(() => nextApi.removeRemote(session.id));
      if (selectedId === session.id) setSelectedId(null);
      return ui("next.remote.removed", { name: session.name });
    }, true);
  }

  async function sendCommand() {
    if (!active) return;
    if (!command.trim()) {
      action.setFailed(true);
      action.setMsg(ui("next.remote.commandRequired"));
      return;
    }
    const seconds = Number(timeoutSec);
    if (!Number.isInteger(seconds) || seconds < 1 || seconds > 300) {
      action.setFailed(true);
      action.setMsg(ui("next.remote.timeoutInvalid"));
      return;
    }
    await action.run(async () => {
      const response = await reloadAfter(() =>
        nextApi.runRemote(active.id, { action: "exec", command: command.trim(), timeout_sec: seconds }),
      );
      setResult(response.result);
      return ui("next.remote.commandDone");
    });
  }

  async function listFiles() {
    if (!active) return;
    const path = listPath.trim() || active.cwd || ".";
    await action.run(async () => {
      const response = await reloadAfter(() => nextApi.runRemote(active.id, { action: "list", path }));
      setResult(response.result);
      setListPath(response.result.path ?? path);
      return ui("next.remote.listDone", { count: response.result.entry_count ?? 0 });
    });
  }

  async function downloadFile() {
    if (!active) return;
    const path = downloadPath.trim();
    if (!path) {
      action.setFailed(true);
      action.setMsg(ui("next.remote.pathRequired"));
      return;
    }
    await action.run(async () => {
      const response = await reloadAfter(() => nextApi.runRemote(active.id, { action: "read", path }));
      const encoded = response.result.data_base64;
      if (!encoded) throw new Error(ui("next.remote.transferNoData"));
      const fileName = baseName(path);
      triggerBrowserDownload(base64ToBlob(encoded), fileName);
      setResult(response.result);
      setDownloadInfo(response.result);
      return ui("next.remote.downloadDone", { name: fileName, size: formatBytes(response.result.bytes ?? 0) });
    });
  }

  async function uploadFile() {
    if (!active) return;
    const path = uploadPath.trim();
    if (!path || !uploadPick) {
      action.setFailed(true);
      action.setMsg(ui("next.remote.uploadRequired"));
      return;
    }
    if (uploadPick.size > MAX_TRANSFER_BYTES) {
      action.setFailed(true);
      action.setMsg(ui("next.remote.uploadTooLarge", { size: formatBytes(MAX_TRANSFER_BYTES) }));
      return;
    }
    await action.run(async () => {
      const base64 = bytesToBase64(new Uint8Array(await uploadPick.arrayBuffer()));
      const response = await reloadAfter(() =>
        nextApi.runRemote(active.id, { action: "write", path, data_base64: base64 }),
      );
      setResult(response.result);
      setUploadPick(null);
      return ui("next.remote.uploadDone", { size: formatBytes(response.result.bytes_written ?? 0) });
    });
  }

  function operationName(value: string): string {
    if (value === "ping") return ui("next.remote.ping");
    if (value === "exec") return ui("next.remote.tabCommand");
    if (value === "list") return ui("next.remote.list");
    if (value === "read") return ui("next.remote.download");
    if (value === "write") return ui("next.remote.upload");
    return value;
  }

  function renderEntry(entry: RemoteFileEntry) {
    const directory = entry.type === "dir";
    let access = "—";
    if (entry.writable === true) access = ui("next.remote.writable");
    else if (entry.writable === false) access = ui("next.remote.readonly");
    return (
      <button
        type="button"
        key={`${entry.type}:${entry.name}`}
        onClick={() => {
          if (directory) {
            const base = result?.path ?? (listPath.trim() || active?.cwd || ".");
            const separator = base.includes("\\") && !base.includes("/") ? "\\" : "/";
            setListPath(`${base.replace(/[\\/]+$/, "")}${separator}${entry.name}`);
          } else {
            const base = result?.path ?? (listPath.trim() || active?.cwd || ".");
            const separator = base.includes("\\") && !base.includes("/") ? "\\" : "/";
            setDownloadPath(`${base.replace(/[\\/]+$/, "")}${separator}${entry.name}`);
          }
        }}
        className="grid w-full grid-cols-[minmax(0,1fr)_auto_auto_auto] items-center gap-3 rounded-lg px-3 py-2 text-left text-sm hover:bg-muted/60"
      >
        <span className={`truncate font-mono ${directory ? "font-semibold text-primary" : ""}`}>{entry.name}</span>
        <Badge variant="outline">{directory ? ui("next.remote.kindDir") : ui("next.remote.kindFile")}</Badge>
        <span className="w-20 text-right font-mono text-muted-foreground text-xs">
          {entry.size !== undefined ? formatBytes(entry.size) : "—"}
        </span>
        <span className="w-14 text-right text-muted-foreground text-xs">{access}</span>
      </button>
    );
  }

  return (
    <PageShell title={ui("next.remote.title")} desc={ui("next.remote.desc")}>
      <div className="space-y-4">
        <ActionPanel title={ui("next.remote.registerTitle")} note={registerAction.note}>
          <div className="flex flex-wrap items-center gap-3">
            <span className="font-medium text-sm">{ui("next.remote.credentialMode")}</span>
            <div className="inline-flex rounded-lg bg-muted/60 p-1">
              {(["token", "artifact"] as const).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  aria-pressed={credentialMode === mode}
                  onClick={() => setCredentialMode(mode)}
                  className={`rounded-md px-3 py-1.5 font-medium text-sm transition-colors ${
                    credentialMode === mode
                      ? "bg-background text-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {mode === "token" ? ui("next.remote.modeToken") : ui("next.remote.modeArtifact")}
                </button>
              ))}
            </div>
          </div>
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            <TextField
              label={ui("next.remote.name")}
              value={name}
              onChange={setName}
              placeholder={ui("next.remote.namePlaceholder")}
            />
            <TextField
              label={ui("next.remote.target")}
              value={target}
              onChange={setTarget}
              placeholder="https://host/path/to/artex-webshell.php"
            />
            <div className="space-y-1">
              <Label htmlFor="remote-registration-credential">
                {ui(credentialMode === "artifact" ? "next.remote.artifact" : "next.remote.token")}
              </Label>
              <Input
                id="remote-registration-credential"
                key={credentialMode}
                type="password"
                value={credentialMode === "artifact" ? artifactId : token}
                onChange={(event) =>
                  credentialMode === "artifact" ? setArtifactId(event.target.value) : setToken(event.target.value)
                }
                placeholder={ui(
                  credentialMode === "artifact" ? "next.remote.artifactPlaceholder" : "next.remote.tokenPlaceholder",
                )}
                autoComplete="new-password"
                spellCheck={false}
              />
            </div>
            <TextField
              label={ui("next.remote.taskId")}
              value={taskId}
              onChange={setTaskId}
              placeholder={ui("next.remote.taskOptional")}
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="max-w-4xl text-muted-foreground text-xs">{ui("next.remote.credentialNote")}</p>
            <Button type="button" disabled={registerAction.busy} onClick={() => void register()}>
              {registerAction.busy ? ui("next.remote.working") : ui("next.remote.register")}
            </Button>
          </div>
        </ActionPanel>

        <QueryState
          query={sessionsQuery}
          empty={(data) => data.sessions.length === 0}
          emptyText={ui("next.remote.empty")}
        >
          {(data) => (
            <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,320px)_minmax(0,1fr)]">
              <section className="space-y-3 rounded-2xl bg-card p-4 ring-1 ring-foreground/8">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="font-semibold text-sm">{ui("next.remote.sessions")}</h2>
                  <div className="flex flex-wrap items-center justify-end gap-2">
                    <Badge variant="outline">
                      {ui("next.remote.onlineCount", { online: data.online, total: data.total })}
                    </Badge>
                    {data.online < data.total ? (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={action.busy}
                        onClick={() => void reconnectOffline()}
                      >
                        {ui("next.remote.reconnectAll")}
                      </Button>
                    ) : null}
                  </div>
                </div>
                <div className="space-y-2">
                  {sessions.map((session) => {
                    const selected = active?.id === session.id;
                    return (
                      <button
                        type="button"
                        key={session.id}
                        onClick={() => setSelectedId(session.id)}
                        className={`w-full rounded-xl border p-3 text-left transition-colors ${
                          selected
                            ? "border-primary/50 bg-primary/[0.06]"
                            : "border-border bg-background hover:bg-muted/40"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="min-w-0 truncate font-medium text-sm">{session.name}</span>
                          <Badge variant={session.online ? "secondary" : "destructive"}>
                            {session.online ? ui("next.remote.online") : ui("next.remote.offline")}
                          </Badge>
                        </div>
                        <p className="mt-1 break-all font-mono text-muted-foreground text-xs">{session.target}</p>
                        <p className="mt-1 text-muted-foreground text-xs">
                          {session.runtime ?? ui("next.remote.notSeen")}
                          {session.user ? ` · ${session.user}` : ""}
                        </p>
                        {session.task_id ? (
                          <p className="mt-1 truncate font-mono text-[11px] text-muted-foreground">
                            {ui("next.remote.taskId")} {session.task_id}
                          </p>
                        ) : null}
                      </button>
                    );
                  })}
                </div>
                <p className="text-muted-foreground text-xs">{ui("next.remote.pollNote")}</p>
              </section>

              {active ? (
                <div className="min-w-0 space-y-4">
                  <section className="space-y-4 rounded-2xl bg-card p-5 ring-1 ring-foreground/8">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <h2 className="break-words font-semibold text-lg">{active.name}</h2>
                          <Badge variant={active.online ? "secondary" : "destructive"}>
                            {active.online ? ui("next.remote.online") : ui("next.remote.offline")}
                          </Badge>
                        </div>
                        <p className="mt-1 break-all font-mono text-muted-foreground text-xs">{active.target}</p>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={action.busy}
                          onClick={() => void ping(active)}
                        >
                          {ui("next.remote.ping")}
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={action.busy || !active.online}
                          onClick={() => void disconnect(active)}
                        >
                          {ui("next.remote.markOffline")}
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="destructive"
                          disabled={action.busy}
                          onClick={() => void remove(active)}
                        >
                          {ui("next.remote.remove")}
                        </Button>
                      </div>
                    </div>

                    <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                      {[
                        [ui("next.remote.runtime"), active.runtime ?? "—"],
                        [ui("next.remote.user"), active.user ?? "—"],
                        [ui("next.remote.cwd"), active.cwd ?? "—"],
                        [
                          ui("next.remote.lastSeen"),
                          active.last_seen_at
                            ? `${formatTime(active.last_seen_at)}${active.latency_ms !== undefined ? ` · ${active.latency_ms} ms` : ""}`
                            : "—",
                        ],
                      ].map(([label, value]) => (
                        <div key={label} className="min-w-0 rounded-xl border border-border bg-background p-3">
                          <p className="text-muted-foreground text-xs">{label}</p>
                          <p className="mt-1 break-words font-mono text-xs">{value}</p>
                        </div>
                      ))}
                    </div>
                    {active.task_id ? (
                      <p className="text-muted-foreground text-xs">
                        {ui("next.remote.taskId")} <span className="font-mono">{active.task_id}</span>
                      </p>
                    ) : null}
                    {active.last_error ? (
                      <p className="break-words rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-destructive text-xs">
                        {active.last_error}
                      </p>
                    ) : null}
                    {!active.online ? (
                      <p className="rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-sm">
                        {ui("next.remote.offlineHint")}
                      </p>
                    ) : null}
                    {action.note}
                  </section>

                  <section className="space-y-4 rounded-2xl bg-card p-5 ring-1 ring-foreground/8">
                    <div className="flex flex-wrap gap-1 rounded-xl bg-muted/50 p-1">
                      {(["command", "files"] as const).map((value) => (
                        <button
                          key={value}
                          type="button"
                          onClick={() => setTab(value)}
                          className={`rounded-lg px-4 py-2 font-medium text-sm transition-colors ${
                            tab === value
                              ? "bg-background text-foreground shadow-sm"
                              : "text-muted-foreground hover:text-foreground"
                          }`}
                        >
                          {value === "command" ? ui("next.remote.tabCommand") : ui("next.remote.tabFiles")}
                        </button>
                      ))}
                    </div>

                    {tab === "command" ? (
                      <div className="space-y-4">
                        <div className="space-y-1.5">
                          <Label htmlFor="remote-command">{ui("next.remote.command")}</Label>
                          <textarea
                            id="remote-command"
                            value={command}
                            onChange={(event) => setCommand(event.target.value)}
                            placeholder={ui("next.remote.commandPlaceholder")}
                            spellCheck={false}
                            className="min-h-32 w-full resize-y rounded-xl border border-border bg-background p-3 font-mono text-sm outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/30"
                          />
                        </div>
                        <div className="flex flex-wrap items-end justify-between gap-3">
                          <div className="space-y-1">
                            <Label htmlFor="remote-timeout">{ui("next.remote.timeout")}</Label>
                            <Input
                              id="remote-timeout"
                              type="number"
                              min={1}
                              max={300}
                              value={timeoutSec}
                              onChange={(event) => setTimeoutSec(event.target.value)}
                              className="w-32"
                            />
                          </div>
                          <Button
                            type="button"
                            disabled={action.busy || !command.trim()}
                            onClick={() => void sendCommand()}
                          >
                            {action.busy ? ui("next.remote.working") : ui("next.remote.execute")}
                          </Button>
                        </div>
                        <p className="text-muted-foreground text-xs">{ui("next.remote.commandNote")}</p>
                        {result?.action === "exec" ? (
                          <div className="space-y-2">
                            <div className="flex flex-wrap items-center gap-2 text-xs">
                              <span className="font-medium">{ui("next.remote.commandResult")}</span>
                              <Badge variant={result.exit_code === 0 ? "secondary" : "destructive"}>
                                {result.exit_code === null || result.exit_code === undefined
                                  ? ui("next.remote.exitUnknown")
                                  : ui("next.remote.exitCode", { code: result.exit_code })}
                              </Badge>
                              <span className="text-muted-foreground">
                                {formatBytes(result.output_bytes ?? 0)}
                                {result.function ? ` · ${result.function}` : ""}
                              </span>
                            </div>
                            {result.output_text !== undefined ? (
                              <pre className="max-h-[28rem] overflow-auto whitespace-pre-wrap break-words rounded-xl border border-border bg-zinc-950 p-4 font-mono text-xs text-zinc-100">
                                {result.output_text || ui("next.remote.emptyOutput")}
                              </pre>
                            ) : (
                              <p className="rounded-xl border border-border bg-muted/30 p-4 text-muted-foreground text-sm">
                                {ui("next.remote.binaryOutput", { size: formatBytes(result.output_bytes ?? 0) })}
                              </p>
                            )}
                            {result.output_text_truncated ? (
                              <p className="text-amber-600 text-xs dark:text-amber-400">
                                {ui("next.remote.previewTruncated")}
                              </p>
                            ) : null}
                          </div>
                        ) : null}
                      </div>
                    ) : (
                      <div className="space-y-4">
                        <div className="space-y-3 rounded-xl border border-border p-4">
                          <h3 className="font-medium text-sm">{ui("next.remote.browseTitle")}</h3>
                          <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
                            <div className="min-w-0 flex-1">
                              <TextField
                                label={ui("next.remote.directory")}
                                value={listPath}
                                onChange={setListPath}
                                placeholder={active.cwd ?? "."}
                              />
                            </div>
                            <Button
                              type="button"
                              variant="outline"
                              disabled={action.busy}
                              onClick={() => void listFiles()}
                            >
                              {ui("next.remote.list")}
                            </Button>
                          </div>
                          {result?.action === "list" ? (
                            <div className="overflow-hidden rounded-xl border border-border">
                              <div className="flex items-center justify-between gap-2 border-border border-b bg-muted/30 px-3 py-2 text-muted-foreground text-xs">
                                <span className="truncate font-mono">{result.path}</span>
                                <span>{ui("next.remote.entryCount", { count: result.entry_count ?? 0 })}</span>
                              </div>
                              <div className="max-h-80 divide-y divide-border overflow-auto">
                                {result.entries && result.entries.length > 0 ? (
                                  result.entries.map(renderEntry)
                                ) : (
                                  <p className="p-4 text-center text-muted-foreground text-sm">
                                    {ui("next.remote.directoryEmpty")}
                                  </p>
                                )}
                              </div>
                            </div>
                          ) : null}
                          <p className="text-muted-foreground text-xs">{ui("next.remote.entryClickHint")}</p>
                        </div>

                        <div className="grid gap-4 lg:grid-cols-2">
                          <div className="space-y-3 rounded-xl border border-border p-4">
                            <h3 className="font-medium text-sm">{ui("next.remote.downloadTitle")}</h3>
                            <TextField
                              label={ui("next.remote.filePath")}
                              value={downloadPath}
                              onChange={setDownloadPath}
                              placeholder={ui("next.remote.pathPlaceholder")}
                            />
                            <Button
                              type="button"
                              variant="outline"
                              disabled={action.busy || !downloadPath.trim()}
                              onClick={() => void downloadFile()}
                            >
                              {ui("next.remote.download")}
                            </Button>
                            <p className="text-muted-foreground text-xs">
                              {ui("next.remote.downloadNote", { size: formatBytes(MAX_TRANSFER_BYTES) })}
                            </p>
                            {downloadInfo?.action === "read" ? (
                              <div className="space-y-2 rounded-lg bg-muted/30 p-3 text-xs">
                                <p>
                                  <span className="text-muted-foreground">SHA-256</span>{" "}
                                  <span className="break-all font-mono">{downloadInfo.sha256}</span>
                                </p>
                                <p className="text-muted-foreground">{formatBytes(downloadInfo.bytes ?? 0)}</p>
                                {downloadInfo.text ? (
                                  <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-background p-2 font-mono">
                                    {downloadInfo.text}
                                  </pre>
                                ) : null}
                              </div>
                            ) : null}
                          </div>

                          <div className="space-y-3 rounded-xl border border-border p-4">
                            <h3 className="font-medium text-sm">{ui("next.remote.uploadTitle")}</h3>
                            <TextField
                              label={ui("next.remote.remotePath")}
                              value={uploadPath}
                              onChange={setUploadPath}
                              placeholder={ui("next.remote.uploadPlaceholder")}
                            />
                            <div className="flex flex-wrap items-center gap-2">
                              <input
                                ref={fileInput}
                                type="file"
                                className="hidden"
                                onChange={(event) => {
                                  setUploadPick(event.target.files?.[0] ?? null);
                                  event.target.value = "";
                                }}
                              />
                              <Button type="button" variant="outline" onClick={() => fileInput.current?.click()}>
                                {ui("next.remote.chooseFile")}
                              </Button>
                              <span className="min-w-0 break-all text-muted-foreground text-xs">
                                {uploadPick
                                  ? `${uploadPick.name} · ${formatBytes(uploadPick.size)}`
                                  : ui("next.remote.noFile")}
                              </span>
                            </div>
                            <Button
                              type="button"
                              disabled={action.busy || !uploadPick || !uploadPath.trim()}
                              onClick={() => void uploadFile()}
                            >
                              {ui("next.remote.upload")}
                            </Button>
                            <p className="text-muted-foreground text-xs">{ui("next.remote.uploadNote")}</p>
                          </div>
                        </div>
                      </div>
                    )}
                  </section>

                  <section className="space-y-3 rounded-2xl bg-card p-5 ring-1 ring-foreground/8">
                    <h2 className="font-semibold text-sm">{ui("next.remote.history")}</h2>
                    {active.recent_operations && active.recent_operations.length > 0 ? (
                      <div className="space-y-1.5">
                        {active.recent_operations.slice(0, 8).map((operation) => (
                          <div
                            key={operation.id}
                            className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg bg-muted/30 px-3 py-2 text-xs"
                          >
                            <Badge variant={operation.ok ? "secondary" : "destructive"}>
                              {operation.ok ? ui("next.remote.opOk") : ui("next.remote.opFailed")}
                            </Badge>
                            <span className="font-medium">{operationName(operation.action)}</span>
                            <span className="text-muted-foreground">{formatTime(operation.started_at)}</span>
                            <span className="font-mono text-muted-foreground">{operation.duration_ms} ms</span>
                            {operation.exit_code !== undefined ? (
                              <span className="font-mono">exit {operation.exit_code}</span>
                            ) : null}
                            {operation.entries ? (
                              <span>{ui("next.remote.entryCount", { count: operation.entries })}</span>
                            ) : null}
                            {operation.bytes ? <span>{formatBytes(operation.bytes)}</span> : null}
                            {operation.error ? (
                              <span className="w-full break-words text-destructive">{operation.error}</span>
                            ) : null}
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-muted-foreground text-sm">{ui("next.remote.noHistory")}</p>
                    )}
                    <p className="text-muted-foreground text-xs">{ui("next.remote.historyNote")}</p>
                  </section>
                </div>
              ) : null}
            </div>
          )}
        </QueryState>
      </div>
    </PageShell>
  );
}
