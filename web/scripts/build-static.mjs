// ARTEX NEXT 静态构建入口。作者：火柴(huocai250)。AGPL-3.0。
// 普通平台行为不变：NEXT_EXPORT=1 next build（Turbopack）。
// Termux / android-arm64 等 Turbopack 不支持的平台自动加 --webpack fallback。
// 手动强制：NEXT_BUILD_WEBPACK=1 npm run build:static（install.sh 失败重试走这条）。
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const { platform, arch } = process;

// Turbopack 有原生二进制的桌面平台：darwin/linux/win32（含 arm64 桌面/服务器）。
// android（Termux）无 Turbopack 支持；其余 arm64 非桌面平台同样 fallback。
const desktop = platform === "darwin" || platform === "linux" || platform === "win32";
const unsupported = platform === "android" || (arch === "arm64" && !desktop);
const forceWebpack = process.env.NEXT_BUILD_WEBPACK === "1" || process.argv.includes("--webpack");
const useWebpack = unsupported || forceWebpack;

if (useWebpack) {
  console.log(
    `[build:static] platform=${platform} arch=${arch}` +
      (forceWebpack && !unsupported ? "（NEXT_BUILD_WEBPACK=1 强制）" : "（Turbopack 不支持此平台）") +
      "，使用 --webpack 构建。",
  );
}

const nextBin = join(webRoot, "node_modules", "next", "dist", "bin", "next");
if (!existsSync(nextBin)) {
  console.error("[build:static] 未找到 node_modules/next，请先在 web/ 下执行 npm ci。");
  process.exit(1);
}

const args = [nextBin, "build", ...(useWebpack ? ["--webpack"] : []), ...process.argv.slice(2).filter((a) => a !== "--webpack")];
const child = spawn(process.execPath, args, {
  cwd: webRoot,
  stdio: "inherit",
  env: { ...process.env, NEXT_EXPORT: "1" },
});
child.on("error", (err) => {
  console.error(`[build:static] 启动 next build 失败：${err.message}`);
  process.exit(1);
});
child.on("exit", (code, signal) => {
  if (signal) {
    console.error(`[build:static] next build 被信号 ${signal} 终止。`);
    process.exit(1);
  }
  process.exit(code ?? 1);
});
