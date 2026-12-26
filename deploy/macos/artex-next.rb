# ARTEX NEXT Homebrew Formula（作者：火柴(huocai250)，AGPL-3.0）
# 本地 tap 用法：brew install --build-from-source ./deploy/macos/artex-next.rb
# 发布 tap 时把 url/sha256 换成正式 release 资产。
class ArtexNext < Formula
  desc "AI-driven authorized security assessment platform (ARTEX NEXT)"
  homepage "https://github.com/huocai250/ARTEX-NEXT"
  url "https://github.com/huocai250/ARTEX-NEXT/archive/refs/heads/main.tar.gz"
  version "0.1.0"
  license "AGPL-3.0-only"
  depends_on "go" => :build
  depends_on "node" => :build

  def install
    # 前端静态导出并内嵌进主二进制（与 Dockerfile / build.sh 同口径）：
    # 只 `go build ./cmd/artex` 不带 -tags embedui 时装出的是无 UI 的 stub，
    # 打开首页直接 404「前端未内嵌到此二进制」。node 依赖此前声明了却没用上，就是漏了这步。
    cd "web" do
      system "npm", "ci", "--no-audit", "--no-fund"
      begin
        system "npm", "run", "build:static"
      rescue BuildError
        # Turbopack 构建失败时清缓存改 --webpack 重试一次（同 deploy/build-frontend.sh）
        rm_rf [".next", "out"]
        ENV["NEXT_BUILD_WEBPACK"] = "1"
        system "npm", "run", "build:static"
      end
    end
    odie "前端构建缺 web/out/index.html，拒绝打出无 UI 二进制" unless File.exist?("web/out/index.html")

    rm_rf "server/webui/dist"
    mkdir_p "server/webui"
    cp_r "web/out", "server/webui/dist"
    odie "同步后缺 server/webui/dist/index.html" unless File.exist?("server/webui/dist/index.html")

    ENV["CGO_ENABLED"] = "0"
    system "go", "build", "-tags", "embedui", "-trimpath",
           "-ldflags", "-s -w -buildid= -X main.version=#{version}",
           "-o", bin/"artex-next", "./cmd/artex"
    system "go", "build", "-trimpath", "-ldflags", "-s -w -buildid=",
           "-o", bin/"artex-next-worker", "./cmd/artex-next-worker"
    system "go", "build", "-trimpath", "-ldflags", "-s -w -buildid=",
           "-o", bin/"artex-next-migrate", "./next/cmd/artex-next-migrate"

    # 运行时资产：Prompt 模板（next.PromptDirCandidates 认 ARTEX_NEXT_PROMPTS_DIR）
    # 与内置 skills，装到 share 下，服务与手动运行都指过去（见 service / caveats）。
    (share/"artex-next").install "prompts", "skills"
    (etc/"artex-next").mkpath
    (var/"log/artex-next").mkpath
    (var/"artex-next").mkpath
  end

  service do
    run [opt_bin/"artex-next", "-addr", ":8787", "-proxy", "127.0.0.1:8788"]
    keep_alive true
    working_dir var/"artex-next"
    environment_variables ARTEX_NEXT_PROMPTS_DIR: opt_share/"artex-next/prompts"
    log_path var/"log/artex-next/artex-next.log"
    error_log_path var/"log/artex-next/artex-next.log"
  end

  def caveats
    <<~EOS
      Web UI 已内嵌进 artex-next 二进制（-tags embedui），启动后打开 http://127.0.0.1:8787
      手动运行（非 brew services）时请带上 Prompt 模板目录，并保证 PostgreSQL 可用：
        ARTEX_NEXT_PROMPTS_DIR=#{opt_share}/artex-next/prompts artex-next -addr :8787 -proxy 127.0.0.1:8788
      内置 skills 在 #{opt_share}/artex-next/skills，数据目录建议用 #{var}/artex-next。
    EOS
  end

  test do
    assert_match "artex", shell_output("#{bin}/artex-next -h 2>&1", 0..2).downcase
    assert_path_exists share/"artex-next/prompts"
    assert_path_exists share/"artex-next/skills"
  end
end
