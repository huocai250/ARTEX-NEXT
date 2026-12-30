// Item 12 guard: fail if demo/mock data leaked into a production bundle.
//
// Usage: node scripts/assert-no-mock-in-bundle.mjs [outDir]   (default: out)
// Run after a non-mock `npm run build:static`. Markers are strings that only
// exist in src/lib/mock/* (dataset + canned report); finding one in the
// emitted JS means the alias in next.config.mjs stopped working.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const outDir = join(webRoot, process.argv[2] ?? "out");
const markers = ["acme_prod", "本报告由 mock 数据生成", "Read-only task file browser demo", "finding-1-step-1"];

if (!existsSync(outDir)) {
  console.error(`[no-mock] ${relative(webRoot, outDir)}/ does not exist — build first (npm run build:static)`);
  process.exit(1);
}

const files = readdirSync(outDir, { recursive: true })
  .map((entry) => join(outDir, entry.toString()))
  .filter((file) => file.endsWith(".js"));

let hits = 0;
for (const file of files) {
  const text = readFileSync(file, "utf8");
  for (const marker of markers) {
    if (text.includes(marker)) {
      console.error(`[no-mock] marker ${JSON.stringify(marker)} found in ${relative(webRoot, file)}`);
      hits += 1;
    }
  }
}

if (hits > 0) {
  console.error(`[no-mock] FAIL: ${hits} mock marker(s) in production bundle`);
  process.exit(1);
}
console.log(`[no-mock] OK: no mock markers in ${files.length} JS files under ${relative(webRoot, outDir)}/`);
