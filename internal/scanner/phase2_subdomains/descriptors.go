package phase2

import (
	"reconx/internal/engine"
	"reconx/internal/tools"
)

var subdomainPhase = tools.ToolDescriptor{
	Phase:     int(engine.PhaseSubdomains),
	PhaseName: engine.PhaseName(engine.PhaseSubdomains),
}

func (s *SubfinderRunner) Descriptor() tools.ToolDescriptor {
	d := subdomainPhase
	d.Name = "subfinder"
	d.DisplayName = "Subfinder"
	d.Risk = tools.RiskPassive
	d.Inputs = []tools.InputContract{{Type: "domain", Required: true}}
	d.Outputs = []tools.OutputContract{{Type: "subdomains", Notes: "Hostnames from passive sources."}}
	d.Requirements = tools.ToolRequirements{Binary: "subfinder", RequiresInternet: true}
	d.Execution = tools.ExecBatch
	d.OptionsSchema = []tools.OptionField{
		{Key: "threads", DisplayName: "Threads", Type: "int", Default: 10},
	}
	return d
}

func (a *AmassRunner) Descriptor() tools.ToolDescriptor {
	d := subdomainPhase
	d.Name = "amass"
	d.DisplayName = "Amass"
	d.Risk = tools.RiskActive
	d.Inputs = []tools.InputContract{{Type: "domain", Required: true}}
	d.Outputs = []tools.OutputContract{{Type: "subdomains"}}
	d.Requirements = tools.ToolRequirements{Binary: "amass", RequiresInternet: true}
	d.Execution = tools.ExecBatch
	return d
}

func (c *CrtshRunner) Descriptor() tools.ToolDescriptor {
	d := subdomainPhase
	d.Name = "crtsh"
	d.DisplayName = "crt.sh"
	d.Risk = tools.RiskPassive
	d.Inputs = []tools.InputContract{{Type: "domain", Required: true}}
	d.Outputs = []tools.OutputContract{{Type: "subdomains", Notes: "Hostnames from certificate transparency logs."}}
	d.Requirements = tools.ToolRequirements{RequiresInternet: true}
	d.Execution = tools.ExecBatch
	return d
}

func (p *PureDNSRunner) Descriptor() tools.ToolDescriptor {
	d := subdomainPhase
	d.Name = "puredns"
	d.DisplayName = "PureDNS"
	d.Risk = tools.RiskActive
	d.Inputs = []tools.InputContract{
		{Type: "domain", Required: true},
		{Type: "subdomains", Required: false, Notes: "Resolved against provided list if present."},
	}
	d.Outputs = []tools.OutputContract{{Type: "subdomains", Notes: "Validated live hostnames."}}
	d.Requirements = tools.ToolRequirements{Binary: "puredns", RequiresInternet: true, Wordlists: []string{"dns"}}
	d.Execution = tools.ExecBatch
	d.OptionsSchema = []tools.OptionField{
		{Key: "threads", DisplayName: "Threads", Type: "int", Default: 100},
	}
	return d
}
