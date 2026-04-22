package phase4

import (
	"reconx/internal/engine"
	"reconx/internal/tools"
)

var fingerprintPhase = tools.ToolDescriptor{
	Phase:     int(engine.PhaseFingerprint),
	PhaseName: engine.PhaseName(engine.PhaseFingerprint),
}

func (h *HTTPXRunner) Descriptor() tools.ToolDescriptor {
	d := fingerprintPhase
	d.Name = "httpx"
	d.DisplayName = "httpx"
	d.Risk = tools.RiskActive
	d.Inputs = []tools.InputContract{{Type: "subdomains", Required: true}}
	d.Outputs = []tools.OutputContract{
		{Type: "subdomains", Notes: "Marks hosts as alive and records probed URL."},
		{Type: "urls", Notes: "Base URLs (scheme://host[:port]) for responsive targets."},
		{Type: "technologies", Notes: "Tech stack detected via Wappalyzer fingerprints."},
	}
	d.Requirements = tools.ToolRequirements{Binary: "httpx", RequiresInternet: true}
	d.Execution = tools.ExecBatch
	d.OptionsSchema = []tools.OptionField{
		{Key: "threads", DisplayName: "Threads", Type: "int", Default: 50},
		{Key: "timeout", DisplayName: "Timeout", Type: "duration", Default: "10s"},
		{Key: "follow-redirects", DisplayName: "Follow Redirects", Type: "bool", Default: true},
	}
	return d
}

func (w *WAFDetectRunner) Descriptor() tools.ToolDescriptor {
	d := fingerprintPhase
	d.Name = "waf_detect"
	d.DisplayName = "WAF Detect"
	d.Risk = tools.RiskActive
	d.Inputs = []tools.InputContract{
		{Type: "subdomains", Required: true, Filter: &tools.InputFilter{AliveOnly: true}},
	}
	d.Outputs = []tools.OutputContract{{Type: "classifications", Notes: "WAF/CDN detection flags."}}
	d.Requirements = tools.ToolRequirements{RequiresInternet: true}
	d.Execution = tools.ExecBatch
	return d
}

func (s *SSLAnalyzeRunner) Descriptor() tools.ToolDescriptor {
	d := fingerprintPhase
	d.Name = "ssl_analyze"
	d.DisplayName = "SSL Analyze"
	d.Risk = tools.RiskPassive
	d.Inputs = []tools.InputContract{
		{Type: "subdomains", Required: true, Filter: &tools.InputFilter{AliveOnly: true}},
	}
	d.Outputs = []tools.OutputContract{{Type: "classifications", Notes: "SSL grade and cert details."}}
	d.Requirements = tools.ToolRequirements{RequiresInternet: true}
	d.Execution = tools.ExecBatch
	return d
}

func (c *ClassifyRunner) Descriptor() tools.ToolDescriptor {
	d := fingerprintPhase
	d.Name = "classify"
	d.DisplayName = "Site Classifier"
	d.Risk = tools.RiskPassive
	d.Inputs = []tools.InputContract{
		{Type: "subdomains", Required: true, Filter: &tools.InputFilter{AliveOnly: true}},
	}
	d.Outputs = []tools.OutputContract{
		{Type: "classifications", Notes: "SPA/SSR/API classification and infra type."},
	}
	d.Execution = tools.ExecBatch
	return d
}
