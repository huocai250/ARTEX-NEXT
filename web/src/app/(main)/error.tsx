"use client";

import { PageError } from "@/components/page-boundary";

// Error boundary inside the main shell: a page crash keeps the sidebar and
// navigation usable instead of blanking the whole console.
export default function RouteError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return <PageError error={error} reset={reset} />;
}
