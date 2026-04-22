package tools

// ToolDescriptor is the canonical metadata record for a tool in ReconX.
// Every tool implementation should expose one via the DescribedTool interface.
// The descriptor drives:
//   - Chain validation (can A feed B?)
//   - UI rendering (option forms, input slots, risk badges)
//   - Execution planning (per-target vs batch, concurrency)
//
// Descriptors are static for the lifetime of the process — they describe the
// tool's contract, not runtime state.
type ToolDescriptor struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Phase       int    `json:"phase"`
	PhaseName   string `json:"phase_name"`

	// Risk classifies how intrusive the tool is. Used for UI warnings and
	// to gate "offensive" tools behind explicit user confirmation.
	Risk RiskLevel `json:"risk"`

	// Inputs declares everything this tool needs to run. Each contract
	// describes one *kind* of input (e.g. "urls" or "injection_points"),
	// how many are needed, and optional filters on them.
	Inputs []InputContract `json:"inputs"`

	// Outputs declares what the tool produces. The chain validator uses this
	// to decide whether a downstream tool's inputs can be satisfied.
	Outputs []OutputContract `json:"outputs"`

	// Requirements declares pre-execution checks: binary availability,
	// network access, required credentials, wordlists, etc.
	Requirements ToolRequirements `json:"requirements"`

	// Execution describes how the tool consumes its inputs at runtime.
	Execution ExecutionMode `json:"execution"`

	// OptionsSchema describes user-tunable parameters. Drives the options
	// panel in the UI and validates overrides coming from presets.
	OptionsSchema []OptionField `json:"options_schema,omitempty"`
}

// RiskLevel is an ordered classification of how intrusive a tool is.
// The chain builder uses this for warnings and can require explicit
// confirmation before running offensive or intrusive tools.
type RiskLevel string

const (
	RiskPassive    RiskLevel = "passive"    // no traffic to target (whois, crtsh)
	RiskActive     RiskLevel = "active"     // light traffic (httpx probe, subfinder DNS)
	RiskIntrusive  RiskLevel = "intrusive"  // heavy traffic, may trip WAFs (ffuf, katana deep)
	RiskOffensive  RiskLevel = "offensive"  // actively attacks (sqlmap, nuclei with exploits)
)

// ExecutionMode describes the shape of a tool's invocation pattern.
type ExecutionMode string

const (
	// ExecBatch means the tool runs once per scan with ALL inputs in a single
	// invocation (e.g., nmap -iL targets.txt). The default for most tools.
	ExecBatch ExecutionMode = "batch"

	// ExecPerTarget means the tool runs once per input item (e.g., sqlmap
	// typically runs once per injection_point). The engine loops inputs.
	ExecPerTarget ExecutionMode = "per-target"

	// ExecInteractive means the tool blocks for user input during run
	// (reserved for future use; not currently supported).
	ExecInteractive ExecutionMode = "interactive"
)

// InputContract describes one kind of input a tool accepts.
//
// The chain validator treats each contract independently:
//   - Required contracts MUST be satisfied (by an upstream node or a
//     manual/implicit source) for the tool to be runnable.
//   - Optional contracts are used if available but don't block execution.
//
// Filter lets the contract demand specific sub-shapes of the input type
// (e.g., "urls of kind=endpoint" or "subdomains where alive=true"), making
// compatibility checks more precise.
type InputContract struct {
	Type     string       `json:"type"`                // "url", "subdomain", "http_request", "injection_point", "credential", "domain"
	Required bool         `json:"required"`            // must be satisfied to run
	MinCount int          `json:"min_count,omitempty"` // minimum items (0 = any)
	Filter   *InputFilter `json:"filter,omitempty"`    // optional shape requirements
	Notes    string       `json:"notes,omitempty"`     // free text hint for the UI
}

// OutputContract describes something the tool produces. Used both for UI
// labels and for matching against downstream InputContract.Type.
type OutputContract struct {
	Type  string `json:"type"`
	Notes string `json:"notes,omitempty"` // "produces one vuln row per template match"
}

// InputFilter is an optional set of constraints on an input kind.
// All non-zero fields combine with logical AND — an item must match every
// populated field to satisfy the contract.
type InputFilter struct {
	Kinds       []string `json:"kinds,omitempty"`        // for urls: ["endpoint"], ["page", "endpoint"]
	AliveOnly   bool     `json:"alive_only,omitempty"`   // for subdomains: is_alive must be true
	MinSeverity string   `json:"min_severity,omitempty"` // for vulns: "high", "critical"
	Sources     []string `json:"sources,omitempty"`      // restrict by source tool, e.g. ["httpx"]
}

// ToolRequirements declares the pre-conditions a tool needs satisfied
// before the engine will attempt to run it.
type ToolRequirements struct {
	Binary           string   `json:"binary,omitempty"`            // exec.LookPath target; "" = internal Go tool
	RequiresInternet bool     `json:"requires_internet,omitempty"` // passive/external API tools
	RequiresAuth     bool     `json:"requires_auth,omitempty"`     // needs credentials to be useful
	Wordlists        []string `json:"wordlists,omitempty"`         // keys into config.Wordlists map
	APIKeys          []string `json:"api_keys,omitempty"`          // names of API keys in config
}

// OptionField describes one user-tunable knob the tool exposes. The UI
// renders a form from these; the engine validates overrides against them.
type OptionField struct {
	Key          string   `json:"key"`                     // "threads", "depth", "rate-limit"
	DisplayName  string   `json:"display_name"`
	Type         string   `json:"type"`                    // "int", "string", "bool", "enum", "duration"
	Default      any      `json:"default,omitempty"`
	Min          *float64 `json:"min,omitempty"`           // for numeric types
	Max          *float64 `json:"max,omitempty"`
	EnumValues   []string `json:"enum_values,omitempty"`   // for type="enum"
	Description  string   `json:"description,omitempty"`
	Advanced     bool     `json:"advanced,omitempty"`      // hide behind "show advanced" in UI
}

// HasRequiredInput returns true when the descriptor declares at least one
// required input contract. Used by the validator to decide whether a node
// can run with zero upstream connections.
func (d ToolDescriptor) HasRequiredInput() bool {
	for _, c := range d.Inputs {
		if c.Required {
			return true
		}
	}
	return false
}

// AcceptsType returns the matching InputContract for the given result type,
// or nil if the tool doesn't accept that type at all.
func (d ToolDescriptor) AcceptsType(resultType string) *InputContract {
	for i := range d.Inputs {
		if d.Inputs[i].Type == resultType {
			return &d.Inputs[i]
		}
	}
	return nil
}

// ProducesType returns true when the descriptor's outputs include the type.
func (d ToolDescriptor) ProducesType(resultType string) bool {
	for _, o := range d.Outputs {
		if o.Type == resultType {
			return true
		}
	}
	return false
}
