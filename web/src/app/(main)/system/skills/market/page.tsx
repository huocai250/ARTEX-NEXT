"use client";

// Skill market (item 23). Connects to GET /api/skills/market/catalog +
// POST /api/skills/market/install when the backend provides them; until then
// the catalog request fails and the page degrades gracefully to locally
// installed skills, requested-but-missing skills, and manual .zip install
// via the existing upload API.

import * as React from "react";

import { DownloadIcon, RefreshCwIcon, SearchIcon, TriangleAlertIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { localizedError } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api, type SkillMarketItem } from "@/lib/api";
import type { MissingSkill, SkillItem } from "@/lib/types";

export default function SkillMarketPage() {
  const { t } = useLiveTranslation();
  const [catalog, setCatalog] = React.useState<SkillMarketItem[] | null>(null);
  const [catalogUnavailable, setCatalogUnavailable] = React.useState(false);
  const [installed, setInstalled] = React.useState<SkillItem[]>([]);
  const [missing, setMissing] = React.useState<MissingSkill[]>([]);
  const [query, setQuery] = React.useState("");
  const [installing, setInstalling] = React.useState<string | null>(null);
  const [uploading, setUploading] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement>(null);

  const load = React.useCallback(async () => {
    const [catalogResult, installedResult, missingResult] = await Promise.allSettled([
      api.skillMarketCatalog(),
      api.skills(),
      api.missingSkills(),
    ]);
    if (catalogResult.status === "fulfilled") {
      setCatalog(catalogResult.value);
      setCatalogUnavailable(false);
    } else {
      setCatalog([]);
      setCatalogUnavailable(true);
    }
    if (installedResult.status === "fulfilled") setInstalled(installedResult.value);
    if (missingResult.status === "fulfilled") setMissing(missingResult.value);
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const installedNames = React.useMemo(() => new Set(installed.map((skill) => skill.name)), [installed]);
  const visibleCatalog = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return (catalog ?? []).filter(
      (item) =>
        !q ||
        [item.name, item.description, item.author, ...(item.tags ?? [])]
          .filter(Boolean)
          .some((value) => String(value).toLowerCase().includes(q)),
    );
  }, [catalog, query]);

  const install = async (item: SkillMarketItem) => {
    setInstalling(item.name);
    try {
      await api.installMarketSkill(item.name);
      toast.success(t("market.installDone", { name: item.name }));
      await load();
    } catch (e) {
      toast.error(t("market.installFailed", { message: localizedError(e, t) }));
    } finally {
      setInstalling(null);
    }
  };

  const upload = async (file: File) => {
    setUploading(true);
    try {
      const result = await api.uploadSkill(file);
      toast.success(t("market.uploadDone", { name: result.name, count: result.files }));
      await load();
    } catch (e) {
      toast.error(t("market.installFailed", { message: localizedError(e, t) }));
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="flex flex-col gap-4 p-4 md:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">{t("market.title")}</h1>
          <p className="text-sm text-muted-foreground">{t("market.subtitle")}</p>
        </div>
        <div className="flex items-center gap-2">
          <div className="relative">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t("market.search")}
              className="w-64 pl-8"
              aria-label={t("market.search")}
            />
          </div>
          <Button variant="outline" size="sm" onClick={() => void load()}>
            <RefreshCwIcon className="size-4" />
            {t("market.refresh")}
          </Button>
        </div>
      </div>

      {catalog === null ? (
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Spinner className="size-4" />
          {t("market.loading")}
        </div>
      ) : null}
      {catalog !== null && catalogUnavailable ? (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <TriangleAlertIcon className="size-4 text-amber-500" />
              {t("market.unavailableTitle")}
            </CardTitle>
            <CardDescription>{t("market.unavailableBody")}</CardDescription>
          </CardHeader>
        </Card>
      ) : null}
      {catalog !== null && !catalogUnavailable && visibleCatalog.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("market.emptyCatalog")}</p>
      ) : null}
      {catalog !== null && !catalogUnavailable && visibleCatalog.length > 0 ? (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {visibleCatalog.map((item) => {
            const isInstalled = installedNames.has(item.name);
            return (
              <Card key={item.name}>
                <CardHeader>
                  <CardTitle className="flex items-center justify-between gap-2 text-base">
                    <span className="truncate">{item.name}</span>
                    {item.version ? (
                      <Badge variant="secondary">{t("market.version", { version: item.version })}</Badge>
                    ) : null}
                  </CardTitle>
                  {item.description ? (
                    <CardDescription className="line-clamp-3">{item.description}</CardDescription>
                  ) : null}
                </CardHeader>
                <CardContent className="flex flex-col gap-3">
                  <div className="flex flex-wrap gap-1.5 text-xs text-muted-foreground">
                    {item.author ? <span>{t("market.byAuthor", { author: item.author })}</span> : null}
                    {(item.tags ?? []).map((tag) => (
                      <Badge key={tag} variant="outline">
                        {tag}
                      </Badge>
                    ))}
                  </div>
                  <div>
                    {isInstalled ? (
                      <Button size="sm" variant="secondary" disabled>
                        {t("market.installed")}
                      </Button>
                    ) : null}
                    {!isInstalled && item.installable !== false ? (
                      <Button size="sm" disabled={installing !== null} onClick={() => void install(item)}>
                        <DownloadIcon className="size-4" />
                        {installing === item.name ? t("market.installing") : t("market.install")}
                      </Button>
                    ) : null}
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("market.installedTitle")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2 text-sm">
            {installed.length === 0 ? (
              <p className="text-muted-foreground">{t("market.installedEmpty")}</p>
            ) : (
              installed.map((skill) => (
                <div key={skill.name} className="flex items-center justify-between gap-2">
                  <span className="truncate font-medium">{skill.name}</span>
                  <span className="shrink-0 text-xs text-muted-foreground">
                    {t("market.calls", { count: skill.calls })}
                  </span>
                </div>
              ))
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("market.missingTitle")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2 text-sm">
            {missing.length === 0 ? (
              <p className="text-muted-foreground">{t("market.missingEmpty")}</p>
            ) : (
              missing.map((item) => (
                <div key={item.skill} className="flex items-center justify-between gap-2">
                  <span className="truncate font-medium">{item.skill}</span>
                  <span className="shrink-0 text-xs text-muted-foreground">
                    {t("market.missingCount", { count: item.calls })}
                  </span>
                </div>
              ))
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("market.uploadTitle")}</CardTitle>
            <CardDescription>{t("market.uploadBody")}</CardDescription>
          </CardHeader>
          <CardContent>
            <Button size="sm" variant="outline" disabled={uploading} onClick={() => fileRef.current?.click()}>
              <UploadIcon className="size-4" />
              {t("market.uploadButton")}
            </Button>
            <input
              ref={fileRef}
              type="file"
              accept=".zip,application/zip"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                e.target.value = "";
                if (file) void upload(file);
              }}
            />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
