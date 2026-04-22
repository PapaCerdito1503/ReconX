package api

import (
	"net/http"

	"reconx/internal/tools"
)

// ToolRegistryEntry describes a tool with its phase and I/O metadata.
//
// Accepts / Produces are flat strings derived from the descriptor's
// Inputs / Outputs. They exist for frontend compatibility — the structured
// contract (with filters, required flags, options schema) lives in
// Descriptor.
type ToolRegistryEntry struct {
	Name       string                `json:"name"`
	Phase      int                   `json:"phase"`
	PhaseName  string                `json:"phase_name"`
	Available  bool                  `json:"available"`
	Accepts    []string              `json:"accepts"`
	Produces   []string              `json:"produces"`
	Descriptor *tools.ToolDescriptor `json:"descriptor,omitempty"`
}

// getToolRegistry returns the full tool catalog with structured descriptors.
// Every registered runner is expected to implement DescribedTool — if one
// doesn't, its entry still appears (for discoverability) but with empty
// Accepts / Produces and no Descriptor, which flags a missing migration.
func (s *Server) getToolRegistry(w http.ResponseWriter, r *http.Request) {
	registered := s.Engine.RegisteredTools()
	checkResults := s.Engine.CheckTools()
	descriptors := s.Engine.DescribedRunners()

	result := make(map[int][]ToolRegistryEntry)
	for phase, toolNames := range registered {
		for _, name := range toolNames {
			entry := ToolRegistryEntry{
				Name:      name,
				Phase:     phase,
				Available: checkResults[name] == nil,
			}

			if desc, ok := descriptors[name]; ok {
				d := desc
				entry.Descriptor = &d
				entry.PhaseName = desc.PhaseName
				entry.Accepts = acceptsFromDescriptor(desc)
				entry.Produces = producesFromDescriptor(desc)
			}

			result[phase] = append(result[phase], entry)
		}
	}

	writeJSON(w, 200, result)
}

// acceptsFromDescriptor flattens the structured Inputs into the legacy
// flat-string Accepts list the current frontend consumes.
func acceptsFromDescriptor(d tools.ToolDescriptor) []string {
	out := make([]string, 0, len(d.Inputs))
	for _, in := range d.Inputs {
		out = append(out, in.Type)
	}
	return out
}

// producesFromDescriptor flattens the structured Outputs into the legacy
// flat-string Produces list.
func producesFromDescriptor(d tools.ToolDescriptor) []string {
	out := make([]string, 0, len(d.Outputs))
	for _, o := range d.Outputs {
		out = append(out, o.Type)
	}
	return out
}
