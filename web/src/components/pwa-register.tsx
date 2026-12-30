"use client";

import * as React from "react";

/**
 * Registers the PWA service worker (public/sw.js) in production builds only.
 * Dev is skipped so HMR never fights a cache; the worker itself never caches
 * /api responses (see sw.js), so live console data stays live.
 */
export function PwaRegister() {
  React.useEffect(() => {
    if (process.env.NODE_ENV !== "production") return;
    if (!("serviceWorker" in navigator)) return;
    const register = () => {
      navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => {
        // PWA is progressive enhancement: a failed registration (e.g. plain
        // HTTP on a LAN address) must never break the console.
      });
    };
    if (document.readyState === "complete") register();
    else window.addEventListener("load", register, { once: true });
  }, []);
  return null;
}
