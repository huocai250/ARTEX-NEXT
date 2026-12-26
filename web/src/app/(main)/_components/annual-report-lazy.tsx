"use client";

import * as React from "react";

import { OPEN_ANNUAL_REPORT_EVENT } from "./annual-report-open";

// The annual report dialog (1126 lines plus the share-card export renderer)
// is not needed for first paint: load its chunk on browser idle so its
// once-per-year auto-open check still runs, or immediately when the topbar
// button asks for it — whichever comes first.
export function AnnualReportDialogLazy() {
  const [Dialog, setDialog] = React.useState<React.ComponentType | null>(null);
  const pendingOpenRef = React.useRef(false);
  const loadingRef = React.useRef(false);
  const loadedRef = React.useRef(false);

  const load = React.useCallback(() => {
    if (loadingRef.current) return;
    loadingRef.current = true;
    void import("./annual-report-dialog")
      .then((m) => {
        loadedRef.current = true;
        setDialog(() => m.AnnualReportDialog);
      })
      .catch(() => {
        // Chunk failed (e.g. stale deploy): allow a later click to retry.
        loadingRef.current = false;
        pendingOpenRef.current = false;
      });
  }, []);

  React.useEffect(() => {
    const onOpen = () => {
      // Once loaded, the dialog's own listener handles the event directly.
      if (!loadedRef.current) pendingOpenRef.current = true;
      load();
    };
    window.addEventListener(OPEN_ANNUAL_REPORT_EVENT, onOpen);

    let idleId: number | undefined;
    let timerId: number | undefined;
    if (typeof window.requestIdleCallback === "function") {
      idleId = window.requestIdleCallback(load, { timeout: 3000 });
    } else {
      timerId = window.setTimeout(load, 2000);
    }
    return () => {
      window.removeEventListener(OPEN_ANNUAL_REPORT_EVENT, onOpen);
      if (idleId !== undefined) window.cancelIdleCallback(idleId);
      if (timerId !== undefined) window.clearTimeout(timerId);
    };
  }, [load]);

  // Replay a manual open that arrived before the dialog chunk loaded. Child
  // effects run before this parent effect, so the dialog's own listener is
  // already registered when the event is re-dispatched.
  React.useEffect(() => {
    if (Dialog && pendingOpenRef.current) {
      pendingOpenRef.current = false;
      window.dispatchEvent(new CustomEvent(OPEN_ANNUAL_REPORT_EVENT));
    }
  }, [Dialog]);

  if (!Dialog) return null;
  return <Dialog />;
}
