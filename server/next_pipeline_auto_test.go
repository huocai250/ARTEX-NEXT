package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// 新建任务后 AI 控制中心「暂无自动下发记录」回归：
// 流水线在前段失败（子系统未就绪）时也必须落一条 failed 记录，
// 不能只剩日志、控制中心一片空白。
func TestMaybeAutoPipelineRecordsFailure(t *testing.T) {
	s := &Server{nextSys: &nextSystem{}} // unified/coord 未就绪
	s.maybeAutoPipeline(42)
	got := s.autoStatuses()
	if len(got) != 1 {
		t.Fatalf("应有 1 条下发记录，实际 %d", len(got))
	}
	if got[0].LegacyTaskID != 42 || got[0].Status != "failed" || got[0].Error == "" {
		t.Fatalf("记录应为 failed 且带错误，实际 %+v", got[0])
	}
	if got[0].StartedAt == "" || got[0].FinishedAt == "" {
		t.Fatalf("记录应带起止时间，实际 %+v", got[0])
	}
}

// autoStatuses 空时返回非 nil 空数组（前端按 length 判空，
// JSON 必须是 [] 不是 null）。
func TestAutoStatusesEmptyNonNil(t *testing.T) {
	s := &Server{}
	if got := s.autoStatuses(); got == nil || len(got) != 0 {
		t.Fatalf("nextSys 为 nil 时应返回空数组，实际 %#v", got)
	}
	s.nextSys = &nextSystem{}
	if got := s.autoStatuses(); got == nil || len(got) != 0 {
		t.Fatalf("无记录时应返回空数组，实际 %#v", got)
	}
}

// 本地 LLM 与本地靶场同主机不同端口时，靶场目标不能被网关排除吞掉
// （实测：LLM 127.0.0.1:18098 时靶场 127.0.0.1:18099 下发 targets 为空）。
func TestDeriveTargetsKeepsLocalLabBesideLocalLLM(t *testing.T) {
	s := &Server{llmCfg: agent.Config{BaseURL: "http://127.0.0.1:18098/v1"}}
	hosts, _, targets := s.deriveTargetsFromText("对 http://127.0.0.1:18099 进行初步测试")
	if len(hosts) != 1 || hosts[0] != "127.0.0.1" || len(targets) != 1 {
		t.Fatalf("靶场目标应保留，实际 hosts=%v targets=%v", hosts, targets)
	}
	// 网关本身仍排除。
	hosts, _, _ = s.deriveTargetsFromText("对 http://127.0.0.1:18098/v1 进行测试")
	if len(hosts) != 0 {
		t.Fatalf("LLM 网关本身应排除，实际 hosts=%v", hosts)
	}
}
