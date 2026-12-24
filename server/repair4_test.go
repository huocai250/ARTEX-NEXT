// 第四轮 H2：Contained 真实出口管控判定。作者：火柴(huocai250)，AGPL-3.0。
package server

import "testing"

func TestLegacyContainedReal(t *testing.T) {
	s := &Server{}
	t.Setenv("ARTEX_NEXT_LEGACY_CONTAINED", "")
	if s.legacyContained() {
		t.Fatal("无沙箱+网关实跑时不应判定管控（egress 环境代理不算）")
	}
	t.Setenv("ARTEX_NEXT_LEGACY_CONTAINED", "on")
	if !s.legacyContained() {
		t.Fatal("显式声明外部管控应判定管控")
	}
}
