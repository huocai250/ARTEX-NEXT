import { createInstance, type i18n } from "i18next";
import { initReactI18next } from "react-i18next";

import { type AppLocale, DEFAULT_LOCALE, resolveLocale, SUPPORTED_LOCALES } from "./config";
import { translation as zhTranslation } from "./locales/zh-cn";

// Only the default language (zh-CN, matching the static HTML) ships in the
// first bundle. Other locales are dynamic-imported on first switch, so the
// ~300KB English bundle is not downloaded by Chinese-language sessions.
// Bundles are generated from the paired sources by
// scripts/generate-i18n-locales.mjs (npm run generate:i18n).
const localeLoaders: Record<AppLocale, () => Promise<Record<string, string>>> = {
  "zh-CN": () => Promise.resolve(zhTranslation),
  en: () => import("./locales/en").then((m) => m.translation),
};

const inFlight = new WeakMap<i18n, Map<AppLocale, Promise<void>>>();

/** Load a locale's resource bundle into the instance if not present yet. */
export function ensureLocaleLoaded(instance: i18n, locale: AppLocale): Promise<void> {
  if (instance.hasResourceBundle(locale, "translation")) return Promise.resolve();
  let pending = inFlight.get(instance);
  if (!pending) {
    pending = new Map();
    inFlight.set(instance, pending);
  }
  let load = pending.get(locale);
  if (!load) {
    load = localeLoaders[locale]()
      .then((translation) => {
        instance.addResourceBundle(locale, "translation", translation, true, true);
      })
      .finally(() => pending.delete(locale));
    pending.set(locale, load);
  }
  return load;
}

export function createAppI18n() {
  const instance = createInstance();
  void instance.use(initReactI18next).init({
    resources: { [DEFAULT_LOCALE]: { translation: zhTranslation } },
    lng: DEFAULT_LOCALE,
    fallbackLng: DEFAULT_LOCALE,
    supportedLngs: [...SUPPORTED_LOCALES],
    load: "currentOnly",
    initAsync: false,
    keySeparator: false,
    interpolation: { escapeValue: false },
    react: { useSuspense: false },
  });

  // Gate language switches on the target bundle being loaded, so callers can
  // keep using `await i18n.changeLanguage("en")` and then translate
  // synchronously. If the chunk fails to load, stay on the current language
  // instead of switching to a bundle-less locale that falls back piecemeal.
  const changeLanguage = instance.changeLanguage.bind(instance);
  instance.changeLanguage = (async (lng?: string, callback?: Parameters<i18n["changeLanguage"]>[1]) => {
    const locale = resolveLocale(lng ?? instance.language);
    try {
      await ensureLocaleLoaded(instance, locale);
    } catch {
      return instance.t;
    }
    return changeLanguage(locale, callback);
  }) as i18n["changeLanguage"];

  return instance;
}
