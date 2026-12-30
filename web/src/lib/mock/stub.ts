// Production stub for the mock layer (item 12).
//
// Non-mock builds alias `@/lib/mock/handler` and `@/lib/mock/task-files` to
// this module (Turbopack `resolveAlias` and the webpack fallback alike, see
// next.config.mjs). The ~280KB
// demo dataset in `data.ts`/`handler.ts` stays out of production bundles —
// verified on the emitted files by `npm run check:no-mock`. Only
// `NEXT_PUBLIC_MOCK=1` builds resolve the real modules. TypeScript still
// type-checks against the real signatures; keep the exports below in sync
// with `handler.ts` / `task-files.ts`.

import type { TaskFileListing, WorkspaceFile } from "../types";

function unavailable(): never {
  throw new Error("mock layer is not included in this build (NEXT_PUBLIC_MOCK is not set)");
}

export async function mockHandle<T>(_method: string, _rawPath: string, _body?: BodyInit | null): Promise<T> {
  return unavailable();
}

export function mockReport(_task?: string): string {
  return unavailable();
}

export function mockTaskFiles(_path = "", _all = false): TaskFileListing {
  return unavailable();
}

export function mockTaskFileRead(_path: string): WorkspaceFile {
  return unavailable();
}

export function mockTaskFileURL(_path: string, _action: string): string {
  return unavailable();
}
