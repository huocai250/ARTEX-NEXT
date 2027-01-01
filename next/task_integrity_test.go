package next

import (
	"errors"
	"sync"
	"testing"
)

type faultTaskStore struct {
	mu    sync.Mutex
	saved map[string]Task
	fail  bool
}

func (s *faultTaskStore) Save(t *Task) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("injected save failure")
	}
	if s.saved == nil {
		s.saved = map[string]Task{}
	}
	s.saved[t.ID] = cloneTask(t)
	return nil
}

func (s *faultTaskStore) Load(id string) (*Task, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.saved[id]
	if !ok {
		return nil, errors.New("not found")
	}
	cp := cloneTask(&t)
	return &cp, nil
}

func TestTaskManagerDeepCopiesAndRollsBackFailedCheckpoints(t *testing.T) {
	store := &faultTaskStore{}
	tasks := NewTaskManager(store)
	created, err := tasks.Create("integrity", Scope{Hosts: []string{"host.test"}}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	id := created.ID
	created.Scope.Hosts[0] = "caller-mutated.test"
	created.Automation = &TaskAutomationSnapshot{Status: TaskAutomationAchieved}
	if got, _ := tasks.Get(id); got.Scope.Hosts[0] != "host.test" || got.Automation != nil {
		t.Fatalf("create returned aliases of manager state: %+v", got)
	}
	for _, apply := range []func() error{
		func() error { return tasks.SetObjective(id, "original objective") },
		func() error { return tasks.MarkExecuted(id, "first-key") },
		func() error { return tasks.Charge(id, 10, 0.1) },
		func() error {
			return tasks.UpdateAutomation(id, TaskAutomationSnapshot{Status: TaskAutomationQueued, Rounds: 2})
		},
		func() error { return tasks.Transition(id, TaskRunning) },
	} {
		if err := apply(); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := tasks.Get(id)
	got.Scope.Hosts[0] = "mutated-copy.test"
	got.ExecutedKeys[0] = "mutated-key"
	got.Automation.Status = TaskAutomationAchieved
	listed := tasks.List()
	if len(listed) != 1 {
		t.Fatalf("listed tasks=%d", len(listed))
	}
	listed[0].ExecutedKeys[0] = "mutated-list"
	baseline, _ := tasks.Get(id)
	if baseline.Scope.Hosts[0] != "host.test" || baseline.ExecutedKeys[0] != "first-key" || baseline.Automation.Status != TaskAutomationQueued {
		t.Fatalf("returned task aliases mutable manager fields: %+v", baseline)
	}

	store.fail = true
	for name, apply := range map[string]func() error{
		"transition":      func() error { return tasks.Transition(id, TaskDone) },
		"charge":          func() error { return tasks.Charge(id, 99, 1) },
		"automation":      func() error { return tasks.UpdateAutomation(id, TaskAutomationSnapshot{Status: TaskAutomationFailed}) },
		"objective":       func() error { return tasks.SetObjective(id, "overwritten") },
		"legacy-id":       func() error { return tasks.SetLegacyID(id, "legacy-1") },
		"executed-action": func() error { return tasks.MarkExecuted(id, "second-key") },
	} {
		if err := apply(); err == nil {
			t.Fatalf("%s: injected persistence failure was not returned", name)
		}
		after, _ := tasks.Get(id)
		if after.State != baseline.State || after.Rounds != baseline.Rounds || after.Tokens != baseline.Tokens || after.Cost != baseline.Cost ||
			after.Objective != baseline.Objective || after.LegacyID != baseline.LegacyID || len(after.ExecutedKeys) != 1 ||
			after.ExecutedKeys[0] != "first-key" || after.Automation == nil || after.Automation.Status != TaskAutomationQueued {
			t.Fatalf("%s: failed save leaked into memory: %+v", name, after)
		}
	}
}
