// Lightweight open-signal for the annual report dialog. Kept separate from
// annual-report-dialog.tsx (1126 lines + export renderer) so the topbar
// button and layout shell can reference it without pulling the dialog into
// the first bundle; the dialog itself is lazy-loaded by
// annual-report-lazy.tsx.
export const OPEN_ANNUAL_REPORT_EVENT = "artex:open-annual-report";

export function openAnnualReportDialog() {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new CustomEvent(OPEN_ANNUAL_REPORT_EVENT));
}
