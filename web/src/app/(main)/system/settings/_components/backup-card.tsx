"use client";

import * as React from "react";

import { ArchiveRestoreIcon, DatabaseBackupIcon, DownloadIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { usePolling } from "@/hooks/use-polling";
import { localizedError } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api, type BackupStatus } from "@/lib/api";
import { fmtBytes } from "@/lib/format-bytes";
import { cn } from "@/lib/utils";

/** 恢复要先完成数据库整体替换和文件换装，再走一次正常启动；数据量大时比升级慢得多。 */
const RESTORE_TIMEOUT_MS = 15 * 60_000;

export function BackupCard() {
  const { t, liveT } = useLiveTranslation();
  const [status, setStatus] = React.useState<BackupStatus | null>(null);
  const [file, setFile] = React.useState<File | null>(null);
  const [uploading, setUploading] = React.useState(false);
  const [restarting, setRestarting] = React.useState(false);
  const [statusError, setStatusError] = React.useState<string | null>(null);
  const [dragOver, setDragOver] = React.useState(false);
  const [waitStartedAt, setWaitStartedAt] = React.useState<number | null>(null);
  const [nowMs, setNowMs] = React.useState(() => Date.now());
  const inputRef = React.useRef<HTMLInputElement>(null);

  const loadStatus = React.useCallback(async () => {
    try {
      setStatus(await api.backupStatus());
      setStatusError(null);
    } catch (e) {
      // Graceful degradation: an older backend without the backup API still
      // gets the card, with the failure stated instead of silently blank.
      setStatus(null);
      setStatusError(localizedError(e, liveT));
    }
  }, [liveT]);

  React.useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  // Elapsed-wait ticker while a restore restart is in flight.
  usePolling(() => setNowMs(Date.now()), 1000, { enabled: waitStartedAt !== null, immediate: true });

  const pickFile = (candidate: File | null | undefined) => {
    if (!candidate) return;
    const valid = candidate.size > 0 && /\.(tar\.zst|zst)$/i.test(candidate.name);
    if (!valid) {
      toast.error(t("settings.backup.invalidFile"));
      return;
    }
    setFile(candidate);
  };

  const download = async () => {
    try {
      await api.downloadBackup();
      toast.success(t("settings.backup.downloadStarted"));
    } catch (e) {
      toast.error(t("settings.backup.downloadFailedPrefix") + localizedError(e, t));
    }
  };

  // 重启期间接口连不上是预期的；以"返回本次上传对应的 restore_id 结果"为准判断新进程已就绪。
  const waitForRestore = React.useCallback(
    async (restoreId: string) => {
      setRestarting(true);
      setWaitStartedAt(Date.now());
      const deadline = Date.now() + RESTORE_TIMEOUT_MS;
      while (Date.now() < deadline) {
        const tick = Promise.withResolvers<void>();
        setTimeout(tick.resolve, 3000);
        await tick.promise;
        try {
          const next = await api.backupStatus();
          if (next.last_restore?.id === restoreId) {
            window.location.reload();
            return;
          }
        } catch {
          // 继续轮询。
        }
      }
      setRestarting(false);
      setWaitStartedAt(null);
      toast.error(liveT("settings.backup.restoreTimeout"));
    },
    [liveT],
  );

  const restore = async () => {
    if (!file) return;
    const selected = file;
    setFile(null);
    setUploading(true);
    try {
      const res = await api.restoreBackup(selected);
      setUploading(false);
      await waitForRestore(res.restore_id);
    } catch (e) {
      setUploading(false);
      toast.error(t("settings.backup.restoreFailedPrefix") + localizedError(e, t));
    }
  };

  const busy = uploading || restarting;
  const last = status?.last_restore;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <DatabaseBackupIcon className="size-4" />
          {t("settings.backup.title")}
        </CardTitle>
        <CardDescription>{t("settings.backup.help")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {last?.applied ? (
          <p className="text-xs text-muted-foreground">
            {t("settings.backup.lastRestoreOk", {
              time: new Date(last.at).toLocaleString(),
              version: last.source_version || "-",
            })}
          </p>
        ) : null}
        {last && !last.applied && last.error ? (
          <p role="alert" className="text-xs text-destructive">
            {t("settings.backup.lastRestoreFailed", { message: last.error })}
          </p>
        ) : null}
        {status?.pending && !busy ? (
          <p className="text-xs text-muted-foreground">{t("settings.backup.pending")}</p>
        ) : null}
        {last?.backup_created_at ? (
          <p className="text-xs text-muted-foreground">
            {t("settings.backup.backupCreatedAt", { time: new Date(last.backup_created_at).toLocaleString() })}
          </p>
        ) : null}
        {statusError ? (
          <p role="alert" className="text-xs text-destructive">
            {t("settings.backup.statusFailed", { message: statusError })}
          </p>
        ) : null}

        {busy ? (
          <div className="space-y-1.5">
            <Progress value={100} className="animate-pulse" />
            <p className="text-xs text-muted-foreground">
              {restarting ? t("settings.backup.restarting") : t("settings.backup.uploading")}
              {waitStartedAt !== null
                ? ` ${t("settings.backup.elapsed", { seconds: Math.max(0, Math.floor((nowMs - waitStartedAt) / 1000)) })}`
                : ""}
            </p>
          </div>
        ) : null}

        <button
          type="button"
          disabled={busy}
          onClick={() => inputRef.current?.click()}
          onDragOver={(e) => {
            e.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragOver(false);
            if (!busy) pickFile(e.dataTransfer.files?.[0]);
          }}
          className={cn(
            "rounded-md border border-dashed px-3 py-5 text-center text-xs text-muted-foreground transition-colors",
            dragOver && "border-primary bg-primary/5 text-foreground",
            busy && "pointer-events-none opacity-50",
          )}
        >
          {file
            ? t("settings.backup.selectedFile", { name: file.name, size: fmtBytes(file.size) })
            : t("settings.backup.dropHint")}
        </button>

        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={download} disabled={busy}>
            <DownloadIcon className="size-4" />
            {t("settings.backup.download")}
          </Button>
          <Button variant="outline" size="sm" onClick={() => inputRef.current?.click()} disabled={busy}>
            <ArchiveRestoreIcon className="size-4" />
            {t("settings.backup.restore")}
          </Button>
          <input
            ref={inputRef}
            type="file"
            accept=".zst,.tar.zst"
            className="hidden"
            onChange={(e) => {
              pickFile(e.target.files?.[0]);
              e.target.value = "";
            }}
          />
          <Button variant="ghost" size="sm" onClick={() => void loadStatus()} disabled={busy}>
            <RefreshCwIcon className="size-4" />
            {t("settings.backup.refreshStatus")}
          </Button>
        </div>

        <p className="text-xs text-muted-foreground">{t("settings.backup.note")}</p>
      </CardContent>

      <AlertDialog open={file !== null} onOpenChange={(open) => (open ? null : setFile(null))}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("settings.backup.confirmTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("settings.backup.confirmBody", { name: file?.name ?? "", size: fmtBytes(file?.size ?? 0) })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("settings.backup.cancel")}</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={restore}>
              {t("settings.backup.confirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
