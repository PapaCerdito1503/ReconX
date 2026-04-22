// Chain validator — mirrors the Go validator in internal/tools/validator.go.
// Keeping the rules in lock-step with the backend means the UI blocks
// invalid chains BEFORE the user clicks Run, and the engine refuses the
// same chains if they somehow slip through.
//
// There is no "domain-fallback" mode here. A chain is either valid
// (every required input satisfied) or invalid. "domain" is treated as
// implicit — the workspace always provides it, so a tool that only
// requires "domain" is runnable without any parent.

import type { ToolDescriptor } from '../api/client'

export type EdgeStatus = 'valid' | 'invalid' | 'unrelated'

export interface EdgeValidation {
  status: EdgeStatus
  matched: string[]  // input types satisfied by the edge(s)
  unmet: string[]    // required input types still unsatisfied
  reasons: string[]  // Spanish explanations for tooltips / run-button disabled state
}

export function ok(v: EdgeValidation): boolean {
  return v.status === 'valid'
}

// validateEdge: is a single source → target edge coherent?
//
// Rules:
//  1. For every required input of target, source must produce a matching type.
//  2. "domain" is implicit — never counted as unmet.
//  3. If source produces nothing target accepts and target has no required
//     inputs, the edge is `unrelated` (not fatal).
export function validateEdge(
  source: ToolDescriptor,
  target: ToolDescriptor,
): EdgeValidation {
  const matched = new Set<string>()
  for (const input of target.inputs) {
    for (const out of source.outputs) {
      if (out.type === input.type) {
        matched.add(input.type)
        break
      }
    }
  }

  const unmet: string[] = []
  for (const input of target.inputs) {
    if (!input.required) continue
    if (input.type === 'domain') continue
    if (!matched.has(input.type)) unmet.push(input.type)
  }

  if (unmet.length > 0) {
    return {
      status: 'invalid',
      matched: Array.from(matched),
      unmet,
      reasons: unmet.map(
        (t) => `${target.name} requiere entrada de tipo "${t}" que ${source.name} no produce.`,
      ),
    }
  }

  if (matched.size === 0) {
    const types = source.outputs.map((o) => o.type).join(', ')
    return {
      status: 'unrelated',
      matched: [],
      unmet: [],
      reasons: [
        `${source.name} produce ${types || 'nada'}; ${target.name} no consume ninguno de esos tipos.`,
      ],
    }
  }

  return {
    status: 'valid',
    matched: Array.from(matched),
    unmet: [],
    reasons: [],
  }
}

// validateNode: does the union of parents satisfy all target's required inputs?
//
// A node with required inputs and zero satisfying parents is invalid, EVEN
// if the workspace domain is available — "domain" is the only implicit type.
export function validateNode(
  target: ToolDescriptor,
  parents: ToolDescriptor[],
): EdgeValidation {
  const matched = new Set<string>()
  for (const parent of parents) {
    for (const input of target.inputs) {
      for (const out of parent.outputs) {
        if (out.type === input.type) {
          matched.add(input.type)
          break
        }
      }
    }
  }

  const unmet: string[] = []
  for (const input of target.inputs) {
    if (!input.required) continue
    if (input.type === 'domain') continue
    if (!matched.has(input.type)) unmet.push(input.type)
  }

  if (unmet.length > 0) {
    return {
      status: 'invalid',
      matched: Array.from(matched),
      unmet,
      reasons: unmet.map(
        (t) => `${target.name} necesita entrada de tipo "${t}". Conecta un nodo que la produzca.`,
      ),
    }
  }

  return {
    status: 'valid',
    matched: Array.from(matched),
    unmet: [],
    reasons: [],
  }
}

// workspaceTargetDescriptor: synthetic descriptor for the root "Workspace
// Target" node. It produces "domain" — the single implicit type. All tools
// that require a domain must connect to it (or be a root whose required
// inputs are only "domain", in which case they use the workspace domain
// directly from the backend).
export function workspaceTargetDescriptor(): ToolDescriptor {
  return {
    name: '__workspace__',
    display_name: 'Workspace Target',
    phase: 0,
    phase_name: 'Source',
    risk: 'passive',
    inputs: [],
    outputs: [{ type: 'domain', notes: 'Root domain of the workspace.' }],
    requirements: {},
    execution: 'batch',
  }
}
