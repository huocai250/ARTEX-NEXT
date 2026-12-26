"use client";

import { useTranslation } from "react-i18next";

import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";

/** Shared route-level loading UI for app/loading.tsx boundaries. */
export function PageLoading() {
  const { t } = useTranslation();
  return (
    <div className="mx-auto w-full max-w-[1400px] space-y-5 p-4 sm:p-6" role="status" aria-label={t("common.loading")}>
      <div className="flex items-center gap-2 text-muted-foreground text-sm">
        <Spinner />
        {t("common.loading")}
      </div>
      <Skeleton className="h-9 w-56" />
      <Skeleton className="h-40 w-full" />
      <Skeleton className="h-40 w-full" />
    </div>
  );
}

/** Shared route-level error UI for app/error.tsx boundaries. */
export function PageError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  const { t } = useTranslation();
  return (
    <div className="mx-auto flex w-full max-w-[1400px] flex-col items-start gap-3 p-4 sm:p-6" role="alert">
      <h1 className="font-semibold text-xl tracking-tight">{t("common.pageErrorTitle")}</h1>
      <p className="max-w-2xl text-muted-foreground text-sm leading-relaxed">{t("common.pageErrorBody")}</p>
      {error.message ? (
        <pre className="max-w-full overflow-auto rounded-md border bg-muted/40 px-3 py-2 font-mono text-muted-foreground text-xs">
          {error.message}
          {error.digest ? `\n digest: ${error.digest}` : ""}
        </pre>
      ) : null}
      <Button type="button" onClick={reset}>
        {t("common.retry")}
      </Button>
    </div>
  );
}
