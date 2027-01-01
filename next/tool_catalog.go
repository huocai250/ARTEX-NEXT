package next

// ToolCatalogEntry is the model-facing schema of an executable tool. Run
// callbacks and target resolvers stay inside the process and are never
// serialized to an LLM request.
type ToolCatalogEntry struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Risk        RiskLevel   `json:"risk"`
	Parameters  []ParamSpec `json:"parameters,omitempty"`
}

func toolCatalogForPlanner(registry *ToolRegistry) []ToolCatalogEntry {
	if registry == nil {
		return nil
	}
	tools := registry.List()
	out := make([]ToolCatalogEntry, 0, len(tools))
	for _, tool := range tools {
		if tool.Run == nil {
			continue
		}
		params := make([]ParamSpec, len(tool.Parameters))
		for i, p := range tool.Parameters {
			params[i] = p
			params[i].Enum = append([]string(nil), p.Enum...)
		}
		out = append(out, ToolCatalogEntry{
			Name: tool.Name, Description: tool.Description, Risk: tool.Risk, Parameters: params,
		})
	}
	return out
}
