"use client";

import * as React from "react";

import { LOCALE_STORAGE_KEY, resolveLocale } from "@/i18n/config";
import { createAppI18n } from "@/i18n/instance";

// Last-resort boundary for errors in the root layout itself. It replaces the
// root layout, so it must render its own <html>/<body> and cannot rely on
// app providers or global CSS — hence inline styles and a standalone i18n
// instance seeded from the saved language preference.
export default function GlobalError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  const [instance] = React.useState(createAppI18n);
  const [, setLanguageTick] = React.useState(0);

  React.useEffect(() => {
    let saved: string | null = null;
    try {
      saved = localStorage.getItem(LOCALE_STORAGE_KEY);
    } catch {
      // Storage unavailable — stay on the default language.
    }
    const locale = resolveLocale(saved);
    if (locale !== instance.language) {
      void instance.changeLanguage(locale).then(() => setLanguageTick((tick) => tick + 1));
    }
  }, [instance]);

  const t = instance.t.bind(instance);
  return (
    <html lang={resolveLocale(instance.language)}>
      <body
        style={{
          margin: 0,
          minHeight: "100vh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          fontFamily: "system-ui, -apple-system, 'Segoe UI', sans-serif",
        }}
      >
        <main style={{ maxWidth: 560, padding: 24 }}>
          <h1 style={{ fontSize: 20, margin: "0 0 8px" }}>{t("common.pageErrorTitle")}</h1>
          <p style={{ color: "#666", fontSize: 14, lineHeight: 1.6, margin: "0 0 16px" }}>
            {t("common.shellErrorBody")}
          </p>
          {error.message ? (
            <pre
              style={{
                overflow: "auto",
                background: "#f4f4f5",
                border: "1px solid #e4e4e7",
                borderRadius: 6,
                padding: "8px 12px",
                fontSize: 12,
                color: "#52525b",
              }}
            >
              {error.message}
              {error.digest ? `\ndigest: ${error.digest}` : ""}
            </pre>
          ) : null}
          <button
            type="button"
            onClick={reset}
            style={{
              marginTop: 16,
              padding: "8px 16px",
              borderRadius: 6,
              border: "1px solid #d4d4d8",
              background: "#18181b",
              color: "#fafafa",
              cursor: "pointer",
              fontSize: 14,
            }}
          >
            {t("common.retry")}
          </button>
        </main>
      </body>
    </html>
  );
}
