// Runs every *.test.* file under src/ with node's built-in test runner.
// Previously only test:i18n existed and it listed 8 of the 18 test files, so
// the other 10 files never ran in CI or locally unless invoked by hand.
// Discovery is recursive so new test files are picked up automatically.
import { spawn } from "node:child_process";
import { readdirSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const srcRoot = join(webRoot, "src");

const files = readdirSync(srcRoot, { recursive: true })
  .map((entry) => join(srcRoot, entry.toString()))
  .filter((file) => /\.test\.[cm]?[jt]sx?$/.test(file))
  .sort();

if (files.length === 0) {
  console.error("[test] no *.test.* files found under src/");
  process.exit(1);
}
console.log(`[test] running ${files.length} test files:`);
for (const file of files) console.log(`  ${relative(webRoot, file)}`);

const child = spawn(
  process.execPath,
  ["--experimental-strip-types", "--test", ...files.map((f) => relative(webRoot, f)), ...process.argv.slice(2)],
  {
    cwd: webRoot,
    stdio: "inherit",
  },
);
child.on("error", (err) => {
  console.error(`[test] failed to start node --test: ${err.message}`);
  process.exit(1);
});
child.on("exit", (code, signal) => {
  if (signal) {
    console.error(`[test] node --test terminated by ${signal}`);
    process.exit(1);
  }
  process.exit(code ?? 1);
});
