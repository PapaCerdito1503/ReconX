package tools

import "fmt"

// EdgeStatus is the result of validating a single edge in the chain graph.
type EdgeStatus string

const (
	// EdgeValid means every required input contract of the target tool can
	// be satisfied by the source node's produces (directly or via a filter).
	EdgeValid EdgeStatus = "valid"

	// EdgeInvalid means the target has at least one required input that the
	// source cannot satisfy. The edge is rejected by the UI and the engine
	// refuses to launch the target with only this parent.
	EdgeInvalid EdgeStatus = "invalid"

	// EdgeUnrelated means the source produces nothing the target accepts,
	// but the target has no required inputs — so the edge is harmless but
	// pointless. The UI should discourage this.
	EdgeUnrelated EdgeStatus = "unrelated"
)

// EdgeValidation describes why a given edge is valid or not. Returned by
// ValidateEdge; consumers use Reasons to render tooltips and Ok to gate
// execution.
type EdgeValidation struct {
	Status  EdgeStatus
	Matched []string // input types that got satisfied by this edge
	Unmet   []string // required input types this edge left unsatisfied
	Reasons []string // human-readable explanations (Spanish) for the UI
}

// Ok reports whether execution should be permitted based on this single
// edge. Note: a chain where a target has multiple parents may aggregate
// Matched across edges — use ValidateNode for the full-node check.
func (v EdgeValidation) Ok() bool {
	return v.Status == EdgeValid
}

// ValidateEdge decides whether source feeding into target is coherent.
//
// Rules (in order):
//  1. For every required input of target: at least one of source's outputs
//     must match the contract's Type (and pass its Filter if the source
//     carries enough metadata — filter checks at runtime verify against
//     actual rows).
//  2. If source produces nothing target accepts at all, the edge is
//     Unrelated (not fatal, just useless).
//  3. If target has no required inputs (pure "produces from nothing"
//     tools like subfinder consuming only domain), any edge is EdgeValid
//     if it supplies something the tool accepts, Unrelated otherwise.
//
// The "domain" input is treated specially: the engine always has the
// workspace's domain available, so a tool that only requires "domain" is
// runnable without any parent. In that case edges supplying other types
// are EdgeUnrelated (but still allowed for future filter-by-edge uses).
func ValidateEdge(source, target ToolDescriptor) EdgeValidation {
	out := EdgeValidation{}

	matched := map[string]bool{}
	for _, in := range target.Inputs {
		for _, o := range source.Outputs {
			if o.Type == in.Type {
				matched[in.Type] = true
				break
			}
		}
	}
	for t := range matched {
		out.Matched = append(out.Matched, t)
	}

	for _, in := range target.Inputs {
		if !in.Required {
			continue
		}
		// "domain" is always provided implicitly by the workspace target.
		if in.Type == "domain" {
			continue
		}
		if !matched[in.Type] {
			out.Unmet = append(out.Unmet, in.Type)
		}
	}

	if len(out.Unmet) > 0 {
		out.Status = EdgeInvalid
		for _, t := range out.Unmet {
			out.Reasons = append(out.Reasons,
				fmt.Sprintf("%s requiere entrada de tipo %q que %s no produce.",
					target.Name, t, source.Name))
		}
		return out
	}

	if len(out.Matched) == 0 {
		out.Status = EdgeUnrelated
		out.Reasons = append(out.Reasons,
			fmt.Sprintf("%s produce %v; %s no consume ninguno de esos tipos.",
				source.Name, producedTypes(source), target.Name))
		return out
	}

	out.Status = EdgeValid
	return out
}

// ValidateNode aggregates validation across multiple parent edges feeding
// into a single target. A node runs if every required input is satisfied
// by at least one parent (or is "domain", which is implicit).
//
// parents is the ordered list of source descriptors feeding into target.
// An empty parents slice means the node is a root — it runs only if it
// has no required inputs other than "domain".
func ValidateNode(target ToolDescriptor, parents []ToolDescriptor) EdgeValidation {
	out := EdgeValidation{}
	matched := map[string]bool{}

	for _, p := range parents {
		for _, in := range target.Inputs {
			for _, o := range p.Outputs {
				if o.Type == in.Type {
					matched[in.Type] = true
					break
				}
			}
		}
	}
	for t := range matched {
		out.Matched = append(out.Matched, t)
	}

	for _, in := range target.Inputs {
		if !in.Required {
			continue
		}
		if in.Type == "domain" {
			continue
		}
		if !matched[in.Type] {
			out.Unmet = append(out.Unmet, in.Type)
		}
	}

	if len(out.Unmet) > 0 {
		out.Status = EdgeInvalid
		for _, t := range out.Unmet {
			out.Reasons = append(out.Reasons,
				fmt.Sprintf("%s necesita entrada de tipo %q. Conecta un nodo que la produzca.",
					target.Name, t))
		}
		return out
	}

	out.Status = EdgeValid
	return out
}

// producedTypes flattens the descriptor's outputs into a slice of type
// strings for error messages.
func producedTypes(d ToolDescriptor) []string {
	out := make([]string, 0, len(d.Outputs))
	for _, o := range d.Outputs {
		out = append(out, o.Type)
	}
	return out
}
