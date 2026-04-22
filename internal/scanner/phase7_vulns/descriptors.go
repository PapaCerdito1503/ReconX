package phase7

import (
	"reconx/internal/engine"
	"reconx/internal/tools"
)

func (n *NucleiRunner) Descriptor() tools.ToolDescriptor {
	return tools.ToolDescriptor{
		Name:        "nuclei",
		DisplayName: "Nuclei",
		Phase:       int(engine.PhaseVulns),
		PhaseName:   engine.PhaseName(engine.PhaseVulns),
		Risk:        tools.RiskOffensive,
		Inputs: []tools.InputContract{
			{
				Type:     "subdomains",
				Required: false,
				Filter:   &tools.InputFilter{AliveOnly: true},
				Notes:    "Alive hosts are expanded to http/https base URLs.",
			},
			{
				Type:     "urls",
				Required: false,
				Notes:    "Specific URLs (endpoints, pages) to probe with templates.",
			},
			{
				Type:     "credential",
				Required: false,
				Notes:    "Active auth session for authenticated templates.",
			},
		},
		Outputs: []tools.OutputContract{
			{Type: "vulnerabilities", Notes: "One row per template match, with severity."},
		},
		Requirements: tools.ToolRequirements{
			Binary:           "nuclei",
			RequiresInternet: true,
		},
		Execution: tools.ExecBatch,
		OptionsSchema: []tools.OptionField{
			{Key: "severity", DisplayName: "Severity Filter", Type: "enum",
				EnumValues: []string{"info", "low", "medium", "high", "critical"},
				Default:    "medium"},
			{Key: "templates", DisplayName: "Template Tags", Type: "string",
				Description: "Comma-separated nuclei tags (e.g. 'cve,misconfig')."},
			{Key: "concurrency", DisplayName: "Concurrency", Type: "int", Default: 25},
		},
	}
}
