"use client";

import * as React from "react";

import { usePathname } from "next/navigation";

import { useTranslation } from "react-i18next";

import { resolvePageTitle } from "@/lib/page-titles";

/**
 * Keeps `document.title` in sync with the current route and UI language.
 * Mounted once in the root layout, so it covers every page (including auth
 * and approval pages) without each client page exporting metadata.
 * Title ownership lives here — the i18n provider no longer sets it.
 */
export function PageTitle() {
  const pathname = usePathname();
  const { t, i18n } = useTranslation();
  const baseTitle = t("meta.title");
  const language = i18n.resolvedLanguage ?? i18n.language;

  React.useEffect(() => {
    document.title = resolvePageTitle(pathname, language, baseTitle);
  }, [pathname, language, baseTitle]);

  return null;
}
