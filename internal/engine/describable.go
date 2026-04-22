package engine

import "reconx/internal/tools"

// DescribedTool is implemented by tool runners that expose a structured
// descriptor (input/output contracts, requirements, options schema). During
// the framework migration this is an *optional* extension of ToolRunner —
// the API registry falls back to legacy toolMeta for runners that don't
// implement it yet.
//
// New tools MUST implement DescribedTool. Legacy runners should be migrated
// over time; once all of them are described, the fallback is removed.
type DescribedTool interface {
	ToolRunner
	Descriptor() tools.ToolDescriptor
}

// AsDescribedTool returns the runner's descriptor if it implements
// DescribedTool, or false otherwise. Callers use this for progressive
// migration during the transition period.
func AsDescribedTool(r ToolRunner) (tools.ToolDescriptor, bool) {
	if dt, ok := r.(DescribedTool); ok {
		return dt.Descriptor(), true
	}
	return tools.ToolDescriptor{}, false
}
