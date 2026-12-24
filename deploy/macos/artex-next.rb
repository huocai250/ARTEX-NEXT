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
    system "go", "build", "-o", bin/"artex-next", "./cmd/artex"
    system "go", "build", "-o", bin/"artex-next-worker", "./cmd/artex-next-worker"
    system "go", "build", "-o", bin/"artex-next-migrate", "./next/cmd/artex-next-migrate"
    (etc/"artex-next").mkpath
    (var/"log/artex-next").mkpath
  end

  service do
    run [opt_bin/"artex-next", "-addr", ":8787"]
    keep_alive true
    log_path var/"log/artex-next/artex-next.log"
    error_log_path var/"log/artex-next/artex-next.log"
  end

  test do
    assert_match "artex", shell_output("#{bin}/artex-next -h 2>&1", 0..2).downcase
  end
end
