package phase6

import (
	"reconx/internal/engine"
	"reconx/internal/tools"
)

var cloudPhase = tools.ToolDescriptor{
	Phase:     int(engine.PhaseCloud),
	PhaseName: engine.PhaseName(engine.PhaseCloud),
}

func (b *BucketEnumRunner) Descriptor() tools.ToolDescriptor {
	d := cloudPhase
	d.Name = "bucket_enum"
	d.DisplayName = "Bucket Enumeration"
	d.Risk = tools.RiskActive
	d.Inputs = []tools.InputContract{
		{Type: "domain", Required: false},
		{Type: "subdomains", Required: false},
	}
	d.Outputs = []tools.OutputContract{
		{Type: "cloud_assets", Notes: "Exposed S3 / GCS / Azure buckets."},
	}
	d.Requirements = tools.ToolRequirements{RequiresInternet: true}
	d.Execution = tools.ExecBatch
	return d
}

func (g *GitDorkRunner) Descriptor() tools.ToolDescriptor {
	d := cloudPhase
	d.Name = "gitdork"
	d.DisplayName = "GitHub Dork"
	d.Risk = tools.RiskPassive
	d.Inputs = []tools.InputContract{{Type: "domain", Required: true}}
	d.Outputs = []tools.OutputContract{
		{Type: "secrets", Notes: "Leaked secrets found via GitHub search."},
	}
	d.Requirements = tools.ToolRequirements{RequiresInternet: true, APIKeys: []string{"github"}}
	d.Execution = tools.ExecBatch
	return d
}

func (j *JSSecretsRunner) Descriptor() tools.ToolDescriptor {
	d := cloudPhase
	d.Name = "js_secrets"
	d.DisplayName = "JS Secrets"
	d.Risk = tools.RiskActive
	d.Inputs = []tools.InputContract{
		{Type: "urls", Required: true, Notes: "URLs of JS bundles to inspect."},
	}
	d.Outputs = []tools.OutputContract{{Type: "secrets"}}
	d.Requirements = tools.ToolRequirements{RequiresInternet: true}
	d.Execution = tools.ExecBatch
	return d
}
