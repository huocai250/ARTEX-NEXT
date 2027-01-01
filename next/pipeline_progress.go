package next

// PipelineProgressSink observes the real Coordinator execution path. It is
// informational only: a slow or panicking observer must never change whether
// a stage or tool runs. StarLink implements this interface to anchor graph
// nodes to actual dispatches and tool results rather than inferred progress.
type PipelineProgressSink interface {
	StageStarted(taskID string, kind AgentKind)
	StageFinished(taskID string, kind AgentKind, events []AgentEvent, err error)
	ToolStarted(taskID string, kind AgentKind, plan PlanTask)
	ToolFinished(taskID string, kind AgentKind, plan PlanTask, result ToolResult, err error)
}

func (c *Coordinator) notifyStageStarted(taskID string, kind AgentKind) {
	if c != nil && c.progress != nil {
		defer func() { _ = recover() }()
		c.progress.StageStarted(taskID, kind)
	}
}

func (c *Coordinator) notifyStageFinished(taskID string, kind AgentKind, events []AgentEvent, err error) {
	if c != nil && c.progress != nil {
		defer func() { _ = recover() }()
		c.progress.StageFinished(taskID, kind, events, err)
	}
}

func (c *Coordinator) notifyToolStarted(taskID string, kind AgentKind, plan PlanTask) {
	if c != nil && c.progress != nil {
		defer func() { _ = recover() }()
		c.progress.ToolStarted(taskID, kind, plan)
	}
}

func (c *Coordinator) notifyToolFinished(taskID string, kind AgentKind, plan PlanTask, result ToolResult, err error) {
	if c != nil && c.progress != nil {
		defer func() { _ = recover() }()
		c.progress.ToolFinished(taskID, kind, plan, result, err)
	}
}
