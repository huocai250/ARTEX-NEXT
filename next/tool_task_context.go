package next

import "context"

// toolTaskIDKey binds a tool invocation to the task that owns it. Console and
// operator calls have no bound task and keep their global management view.
type toolTaskIDKey struct{}

func withToolTaskID(ctx context.Context, taskID string) context.Context {
	if taskID == "" {
		return ctx
	}
	return context.WithValue(ctx, toolTaskIDKey{}, taskID)
}

func toolTaskIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(toolTaskIDKey{}).(string)
	return id
}
