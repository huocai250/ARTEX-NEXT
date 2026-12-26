// 第四轮 H2：Contained 真实出口管控判定。作者：火柴(huocai250)，AGPL-3.0。
package server

import "testing"

func TestLegacyContainedReal(t *testing.T) {
	s := &Server{}
	t.Setenv("ARTEX_NEXT_LEGACY_CONTAINED", "")
	if s.legacyContained() {
		t.Fatal("无沙箱+网关实跑时不应判定管控（egress 环境代理不算）")
	}
	// 已删除的旧变量不再读取：填 on 也不判定管控。
	t.Setenv("ARTEX_NEXT_LEGACY_CONTAINED", "on")
	if s.legacyContained() {
		t.Fatal("已删除的旧变量不应再判定管控")
	}
}
