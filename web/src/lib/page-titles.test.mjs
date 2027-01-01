import { PAGE_TITLES, resolvePageTitle } from "./page-titles.ts";
import assert from "node:assert/strict";
import { readdirSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const appRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "app");

// Derive routes from the filesystem: every page.tsx under src/app, with
// route groups "(main)" etc. stripped, must have a title entry.
function pageRoutes() {
  return readdirSync(appRoot, { recursive: true })
    .map((entry) => entry.toString())
    .filter((entry) => entry.endsWith(`${sep}page.tsx`) || entry === "page.tsx")
    .map((entry) => {
      const segments = relative(appRoot, join(appRoot, entry))
        .split(sep)
        .slice(0, -1)
        .filter((segment) => !/^\(.*\)$/.test(segment));
      return `/${segments.join("/")}`.replace(/\/$/, "") || "/";
    })
    .sort();
}

test("every app page route has a title (46 pages)", () => {
  const routes = pageRoutes();
  assert.equal(routes.length, 46);
  for (const route of routes) {
    assert.ok(PAGE_TITLES[route], `missing page title for ${route}`);
    assert.ok(PAGE_TITLES[route].zh && PAGE_TITLES[route].en, `empty page title for ${route}`);
  }
  assert.deepEqual(Object.keys(PAGE_TITLES).sort(), routes);
});

test("resolvePageTitle: exact, language, root, trailing slash", () => {
  const base = "ARTEX-NEXT — 自主渗透测试控制台";
  assert.equal(resolvePageTitle("/function/tasks", "zh-CN", base), "任务 · ARTEX-NEXT");
  assert.equal(resolvePageTitle("/function/tasks", "en-US", base), "Tasks · ARTEX-NEXT");
  assert.equal(resolvePageTitle("/function/schedules/", "zh-CN", base), "计划任务 · ARTEX-NEXT");
  assert.equal(resolvePageTitle("/", "zh-CN", base), base);
  assert.equal(resolvePageTitle("/login", undefined, base), "登录 · ARTEX-NEXT");
});

test("resolvePageTitle: longest-prefix fallback and unknown routes", () => {
  const base = "BASE";
  assert.equal(resolvePageTitle("/function/tasks/detail/extra", "zh-CN", base), "任务详情 · ARTEX-NEXT");
  assert.equal(resolvePageTitle("/next/remote/", "en-US", base), "Remote sessions · ARTEX-NEXT");
  assert.equal(resolvePageTitle("/system/intercept/approvals/123", "en", base), "Approval records · ARTEX-NEXT");
  assert.equal(resolvePageTitle("/no-such-page", "zh-CN", base), base);
});
