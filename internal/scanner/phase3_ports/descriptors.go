package phase3

import (
	"reconx/internal/engine"
	"reconx/internal/tools"
)

var portsPhase = tools.ToolDescriptor{
	Phase:     int(engine.PhasePorts),
	PhaseName: engine.PhaseName(engine.PhasePorts),
}

func (n *NmapRunner) Descriptor() tools.ToolDescriptor {
	d := portsPhase
	d.Name = "nmap"
	d.DisplayName = "Nmap"
	d.Risk = tools.RiskActive
	d.Inputs = []tools.InputContract{
		{Type: "subdomains", Required: true, Filter: &tools.InputFilter{AliveOnly: true}},
	}
	d.Outputs = []tools.OutputContract{{Type: "ports", Notes: "Open ports with service + version fingerprints."}}
	d.Requirements = tools.ToolRequirements{Binary: "nmap"}
	d.Execution = tools.ExecBatch
	d.OptionsSchema = []tools.OptionField{
		{Key: "ports", DisplayName: "Port Range", Type: "string", Default: "top-1000",
			Description: "Nmap -p value (top-1000 | 1-65535 | 80,443)."},
		{Key: "rate", DisplayName: "Rate Limit", Type: "int", Default: 1000,
			Description: "Packets per second (--min-rate / --max-rate)."},
	}
	return d
}

func (s *ShodanRunner) Descriptor() tools.ToolDescriptor {
	d := portsPhase
	d.Name = "shodan"
	d.DisplayName = "Shodan"
	d.Risk = tools.RiskPassive
	d.Inputs = []tools.InputContract{{Type: "subdomains", Required: true}}
	d.Outputs = []tools.OutputContract{{Type: "ports"}}
	d.Requirements = tools.ToolRequirements{RequiresInternet: true, APIKeys: []string{"shodan"}}
	d.Execution = tools.ExecBatch
	return d
}

func (c *CensysRunner) Descriptor() tools.ToolDescriptor {
	d := portsPhase
	d.Name = "censys"
	d.DisplayName = "Censys"
	d.Risk = tools.RiskPassive
	d.Inputs = []tools.InputContract{{Type: "subdomains", Required: true}}
	d.Outputs = []tools.OutputContract{{Type: "ports"}}
	d.Requirements = tools.ToolRequirements{RequiresInternet: true, APIKeys: []string{"censys"}}
	d.Execution = tools.ExecBatch
	return d
}
