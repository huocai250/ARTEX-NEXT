package next

import (
	"context"
	"sync/atomic"
	"testing"
)

// 自动流水线必须覆盖内网拓扑，且把 IntranetInput 交给 intranet handler。
func TestRunPipelineDispatchesIntranet(t *testing.T) {
	tasks := NewTaskManager(nil)
	task, err := tasks.Create("t", Scope{Domains: []string{"example.com"}}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tasks.Transition(task.ID, TaskRunning); err != nil {
		t.Fatal(err)
	}
	coord := NewCoordinator(tasks)
	coord.Hub = NewContextHub(nil)
	for _, kind := range []AgentKind{AgentAttackSurface, AgentAdvisor, AgentFollowup} {
		if err := coord.Register(kind, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
			return nil, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	var calls atomic.Int32
	if err := coord.Register(AgentIntranet, func(_ context.Context, _ *Task, in map[string]any) ([]AgentEvent, error) {
		calls.Add(1)
		if _, ok := in["intranet"].(IntranetInput); !ok {
			t.Fatalf("intranet 阶段应收到 IntranetInput: %T", in["intranet"])
		}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	res, err := coord.RunPipeline(context.Background(), task.ID, "评估", nil)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("intranet 应自动下发一次，实际 %d", calls.Load())
	}
	found := false
	for _, s := range res.Stages {
		if s == string(AgentIntranet) {
			found = true
		}
	}
	if !found {
		t.Fatalf("Stages 缺 intranet: %v", res.Stages)
	}
}
