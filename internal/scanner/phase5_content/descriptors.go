package phase5

import (
	"reconx/internal/engine"
	"reconx/internal/tools"
)

var contentPhase = tools.ToolDescriptor{
	Phase:     int(engine.PhaseContent),
	PhaseName: engine.PhaseName(engine.PhaseContent),
}

// aliveSubdomains returns an InputContract for subdomains that must be probed
// (is_alive=true). Used by every phase-5 tool that hits the target host.
func aliveSubdomains(required bool) tools.InputContract {
	return tools.InputContract{
		Type:     "subdomains",
		Required: required,
		Filter:   &tools.InputFilter{AliveOnly: true},
	}
}

func (k *KatanaRunner) Descriptor() tools.ToolDescriptor {
	d := contentPhase
	d.Name = "katana"
	d.DisplayName = "Katana"
	d.Risk = tools.RiskActive
	d.Inputs = []tools.InputContract{
		aliveSubdomains(false),
		{Type: "urls", Required: false, Notes: "Seeds crawler with known URLs."},
	}
	d.Outputs = []tools.OutputContract{
		{Type: "urls", Notes: "Crawled endpoints, assets, pages."},
		{Type: "parameters", Notes: "Query and form parameters observed during crawl."},
	}
	d.Requirements = tools.ToolRequirements{Binary: "katana", RequiresInternet: true}
	d.Execution = tools.ExecBatch
	d.OptionsSchema = []tools.OptionField{
		{Key: "depth", DisplayName: "Depth", Type: "int", Default: 3},
		{Key: "js-crawl", DisplayName: "JS Crawl", Type: "bool", Default: true},
	}
	return d
}

func (f *FFUFRunner) Descriptor() tools.ToolDescriptor {
	d := contentPhase
	d.Name = "ffuf"
	d.DisplayName = "ffuf"
	d.Risk = tools.RiskIntrusive
	d.Inputs = []tools.InputContract{
		aliveSubdomains(false),
		{Type: "urls", Required: false, Notes: "Base URLs to fuzz."},
	}
	d.Outputs = []tools.OutputContract{
		{Type: "urls", Notes: "Hits discovered via dictionary fuzzing."},
	}
	d.Requirements = tools.ToolRequirements{Binary: "ffuf", Wordlists: []string{"content"}}
	d.Execution = tools.ExecBatch
	d.OptionsSchema = []tools.OptionField{
		{Key: "threads", DisplayName: "Threads", Type: "int", Default: 40},
		{Key: "match-codes", DisplayName: "Match Status Codes", Type: "string", Default: "200,204,301,302,401,403"},
	}
	return d
}

func (f *FeroxbusterRunner) Descriptor() tools.ToolDescriptor {
	d := contentPhase
	d.Name = "feroxbuster"
	d.DisplayName = "Feroxbuster"
	d.Risk = tools.RiskIntrusive
	d.Inputs = []tools.InputContract{
		aliveSubdomains(false),
		{Type: "urls", Required: false},
	}
	d.Outputs = []tools.OutputContract{{Type: "urls"}}
	d.Requirements = tools.ToolRequirements{Binary: "feroxbuster", Wordlists: []string{"content"}}
	d.Execution = tools.ExecBatch
	return d
}

func (p *ParamSpiderRunner) Descriptor() tools.ToolDescriptor {
	d := contentPhase
	d.Name = "paramspider"
	d.DisplayName = "ParamSpider"
	d.Risk = tools.RiskPassive
	d.Inputs = []tools.InputContract{
		{Type: "domain", Required: false},
		{Type: "subdomains", Required: false},
	}
	d.Outputs = []tools.OutputContract{
		{Type: "parameters", Notes: "Parameters mined from Wayback archives."},
		{Type: "urls", Notes: "URLs carrying those parameters (stored as discovered_urls)."},
	}
	d.Requirements = tools.ToolRequirements{Binary: "paramspider", RequiresInternet: true}
	d.Execution = tools.ExecBatch
	return d
}

func (c *CMSeekRunner) Descriptor() tools.ToolDescriptor {
	d := contentPhase
	d.Name = "cmseek"
	d.DisplayName = "CMSeek"
	d.Risk = tools.RiskActive
	d.Inputs = []tools.InputContract{aliveSubdomains(true)}
	d.Outputs = []tools.OutputContract{
		{Type: "technologies", Notes: "CMS identification + version."},
	}
	d.Requirements = tools.ToolRequirements{Binary: "cmseek", RequiresInternet: true}
	d.Execution = tools.ExecBatch
	return d
}

func (g *GoWitnessRunner) Descriptor() tools.ToolDescriptor {
	d := contentPhase
	d.Name = "gowitness"
	d.DisplayName = "GoWitness"
	d.Risk = tools.RiskActive
	d.Inputs = []tools.InputContract{
		aliveSubdomains(false),
		{Type: "urls", Required: false},
	}
	d.Outputs = []tools.OutputContract{
		{Type: "screenshots", Notes: "PNG + metadata per responsive URL."},
	}
	d.Requirements = tools.ToolRequirements{Binary: "gowitness", RequiresInternet: true}
	d.Execution = tools.ExecBatch
	return d
}

func (j *JSluiceRunner) Descriptor() tools.ToolDescriptor {
	d := contentPhase
	d.Name = "jsluice"
	d.DisplayName = "jsluice"
	d.Risk = tools.RiskActive
	d.Inputs = []tools.InputContract{
		{Type: "urls", Required: true, Notes: "URLs of JS files to analyze."},
	}
	d.Outputs = []tools.OutputContract{
		{Type: "urls", Notes: "Endpoints extracted from JS."},
		{Type: "secrets", Notes: "Secrets / API keys leaked in JS."},
	}
	d.Requirements = tools.ToolRequirements{Binary: "jsluice"}
	d.Execution = tools.ExecBatch
	return d
}

func (s *SecretFinderRunner) Descriptor() tools.ToolDescriptor {
	d := contentPhase
	d.Name = "secretfinder"
	d.DisplayName = "SecretFinder"
	d.Risk = tools.RiskActive
	d.Inputs = []tools.InputContract{
		{Type: "urls", Required: true, Notes: "URLs of JS files to scan."},
	}
	d.Outputs = []tools.OutputContract{{Type: "secrets"}}
	d.Requirements = tools.ToolRequirements{Binary: "secretfinder"}
	d.Execution = tools.ExecBatch
	return d
}

func (s *StaticAnalysisRunner) Descriptor() tools.ToolDescriptor {
	d := contentPhase
	d.Name = "static-analysis"
	d.DisplayName = "Static Analysis"
	d.Risk = tools.RiskPassive
	d.Inputs = []tools.InputContract{
		aliveSubdomains(false),
		{Type: "urls", Required: false},
	}
	d.Outputs = []tools.OutputContract{
		{Type: "secrets"},
		{Type: "urls"},
		{Type: "parameters"},
	}
	d.Execution = tools.ExecBatch
	return d
}

func (d *DynamicBrowserRunner) Descriptor() tools.ToolDescriptor {
	r := contentPhase
	r.Name = "dynamic-browser"
	r.DisplayName = "Dynamic Browser"
	r.Risk = tools.RiskActive
	r.Inputs = []tools.InputContract{
		aliveSubdomains(false),
		{Type: "urls", Required: false, Notes: "Pages to render and inspect."},
	}
	r.Outputs = []tools.OutputContract{
		{Type: "html_forms", Notes: "Forms discovered at render-time."},
		{Type: "urls", Notes: "XHR / fetch endpoints observed."},
	}
	r.Requirements = tools.ToolRequirements{RequiresInternet: true}
	r.Execution = tools.ExecBatch
	return r
}
