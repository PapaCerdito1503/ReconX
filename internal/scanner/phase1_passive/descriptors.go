package phase1

import (
	"reconx/internal/engine"
	"reconx/internal/tools"
)

var passivePhase = tools.ToolDescriptor{
	Phase:     int(engine.PhasePassive),
	PhaseName: engine.PhaseName(engine.PhasePassive),
}

func (w *WhoisRunner) Descriptor() tools.ToolDescriptor {
	d := passivePhase
	d.Name = "whois"
	d.DisplayName = "WHOIS"
	d.Risk = tools.RiskPassive
	d.Inputs = []tools.InputContract{{Type: "domain", Required: true}}
	d.Outputs = []tools.OutputContract{{Type: "whois"}}
	d.Requirements = tools.ToolRequirements{RequiresInternet: true}
	d.Execution = tools.ExecBatch
	return d
}

func (d *DNSRunner) Descriptor() tools.ToolDescriptor {
	r := passivePhase
	r.Name = "dns"
	r.DisplayName = "DNS Records"
	r.Risk = tools.RiskPassive
	r.Inputs = []tools.InputContract{{Type: "domain", Required: true}}
	r.Outputs = []tools.OutputContract{{Type: "dns"}}
	r.Requirements = tools.ToolRequirements{RequiresInternet: true}
	r.Execution = tools.ExecBatch
	return r
}

func (w *WaybackURLsRunner) Descriptor() tools.ToolDescriptor {
	d := passivePhase
	d.Name = "waybackurls"
	d.DisplayName = "Wayback URLs"
	d.Risk = tools.RiskPassive
	d.Inputs = []tools.InputContract{{Type: "domain", Required: true}}
	d.Outputs = []tools.OutputContract{
		{Type: "historical_urls", Notes: "URLs seen historically by the Wayback Machine."},
	}
	d.Requirements = tools.ToolRequirements{Binary: "waybackurls", RequiresInternet: true}
	d.Execution = tools.ExecBatch
	return d
}

func (g *GAURunner) Descriptor() tools.ToolDescriptor {
	d := passivePhase
	d.Name = "gau"
	d.DisplayName = "GetAllURLs"
	d.Risk = tools.RiskPassive
	d.Inputs = []tools.InputContract{{Type: "domain", Required: true}}
	d.Outputs = []tools.OutputContract{
		{Type: "historical_urls", Notes: "URLs aggregated from multiple archive sources."},
	}
	d.Requirements = tools.ToolRequirements{Binary: "gau", RequiresInternet: true}
	d.Execution = tools.ExecBatch
	return d
}
