package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestAutoPipelineCancelLifecycleAndOwnership(t *testing.T) {
	s := &Server{nextSys: &nextSystem{}}
	ctx, run, ok := s.beginAutoPipeline(context.Background(), 42)
	if !ok || run == nil {
		t.Fatal("first pipeline run should be admitted")
	}
	defer run.cancel()
	s.updateAutoPipelineMeta(42, "next-42", "授权测试", []string{"https://example.test"})
	if ctx.Err() != nil || s.autoStatuses()[0].Status != "running" {
		t.Fatalf("begin must publish running state: err=%v status=%+v", ctx.Err(), s.autoStatuses())
	}
	s.updateAutoPipelineMeta(42, "", "", nil)
	if st := s.autoStatuses()[0]; st.Title != "授权测试" || len(st.Targets) != 1 || st.Targets[0] != "https://example.test" {
		t.Fatalf("empty metadata must not erase known title/targets: %+v", st)
	}

	ctx2, run2, ok := s.beginAutoPipeline(context.Background(), 42)
	if ok || run2 != nil || ctx2.Err() != context.Canceled {
		t.Fatalf("duplicate run must be rejected and its unused context cancelled: ok=%v run=%v err=%v", ok, run2, ctx2.Err())
	}
	st, ok := s.cancelAutoPipeline(42)
	if !ok || st.Status != "cancelling" || ctx.Err() != context.Canceled {
		t.Fatalf("cancel must mark cancelling and cancel only execution context: ok=%v status=%+v ctx=%v", ok, st, ctx.Err())
	}
	if again, ok := s.cancelAutoPipeline(42); !ok || again.Status != "cancelling" {
		t.Fatalf("repeated cancel must be idempotent: ok=%v status=%+v", ok, again)
	}
	// A stale owner cannot overwrite or clear a newer run.
	s.finishAutoPipeline(42, run, autoPipelineStatus{Status: "cancelled", StopReason: "cancelled", FinishedAt: "finished"})
	if got := s.autoStatuses()[0]; got.Status != "cancelled" || got.StopReason != "cancelled" || got.Title != "授权测试" || len(got.Targets) != 1 {
		t.Fatalf("terminal status lost metadata or wrong state: %+v", got)
	}
	s.finishAutoPipeline(42, run, autoPipelineStatus{Status: "done"})
	if got := s.autoStatuses()[0]; got.Status != "cancelled" {
		t.Fatalf("old run overwrote terminal status: %+v", got)
	}
	if _, ok := s.cancelAutoPipeline(42); ok {
		t.Fatal("finished run must not be cancellable")
	}

	ctx3, run3, ok := s.beginAutoPipeline(context.Background(), 42)
	if !ok || ctx3.Err() != nil {
		t.Fatal("a new run should be admitted after the previous one finished")
	}
	defer run3.cancel()
	if got := s.autoStatuses()[0]; got.Status != "running" || got.FinishedAt != "" || got.StopNote != "" {
		t.Fatalf("restart must reset terminal fields: %+v", got)
	}
	s.finishAutoPipeline(42, run, autoPipelineStatus{Status: "failed"})
	if got := s.autoStatuses()[0]; got.Status != "running" {
		t.Fatalf("previous run's finish must not affect replacement: %+v", got)
	}
	s.finishAutoPipeline(42, run3, autoPipelineStatus{Status: "done"})
	if got := s.autoStatuses()[0]; got.Status != "done" {
		t.Fatalf("current run should finish normally: %+v", got)
	}
}

func TestCancelAutoPipelineHTTP(t *testing.T) {
	s := &Server{nextSys: &nextSystem{}}
	call := func(id string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/next/legacy/tasks/"+id+"/pipeline/cancel", nil)
		req.SetPathValue("id", id)
		w := httptest.NewRecorder()
		s.handleCancelAutoPipeline(w, req)
		return w
	}
	if w := call("77"); w.Code != http.StatusNotFound {
		t.Fatalf("unknown pipeline should be 404, got %d: %s", w.Code, w.Body.String())
	}
	if w := call("bad"); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid id should be 400, got %d", w.Code)
	}
	ctx, run, ok := s.beginAutoPipeline(context.Background(), 77)
	if !ok {
		t.Fatal("begin failed")
	}
	defer run.cancel()
	if w := call("77"); w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), `"status":"cancelling"`) || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("running pipeline cancel should be 202 cancelling, got %d: %s", w.Code, w.Body.String())
	}
	if ctx.Err() != context.Canceled {
		t.Fatalf("HTTP cancel did not cancel execution context: %v", ctx.Err())
	}
	if w := call("77"); w.Code != http.StatusAccepted {
		t.Fatalf("repeated cancel should remain idempotent 202, got %d", w.Code)
	}
	s.finishAutoPipeline(77, run, autoPipelineStatus{Status: "cancelled"})
	if w := call("77"); w.Code != http.StatusConflict {
		t.Fatalf("finished pipeline cancel should be 409, got %d", w.Code)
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
