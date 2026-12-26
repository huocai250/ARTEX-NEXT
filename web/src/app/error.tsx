"use client";

import { PageError } from "@/components/page-boundary";

// Root error boundary: catches render errors in any route segment without a
// closer boundary, keeping the root layout (theme/i18n/toaster) alive.
export default function RouteError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return <PageError error={error} reset={reset} />;
}
