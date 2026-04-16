package presets

import (
	"testing"
)

func TestList_AllPresetsHaveRequiredFields(t *testing.T) {
	presets := List()
	if len(presets) == 0 {
		t.Fatal("List() returned no presets")
	}
	for _, p := range presets {
		if p.Name == "" {
			t.Errorf("preset has empty Name: %+v", p)
		}
		if p.DisplayName == "" {
			t.Errorf("preset %q has empty DisplayName", p.Name)
		}
		if p.Description == "" {
			t.Errorf("preset %q has empty Description", p.Name)
		}
		if p.ToolOverrides == nil {
			t.Errorf("preset %q has nil ToolOverrides (want at least empty map)", p.Name)
		}
	}
}

func TestList_FourPresets(t *testing.T) {
	presets := List()
	if len(presets) != 4 {
		t.Errorf("expected 4 presets, got %d", len(presets))
	}
}

func TestGet_KnownPreset(t *testing.T) {
	p, ok := Get("stealth")
	if !ok {
		t.Fatal("Get(\"stealth\") returned false")
	}
	if p.Name != "stealth" {
		t.Errorf("expected Name=stealth, got %q", p.Name)
	}
	if len(p.ToolOverrides) == 0 {
		t.Error("stealth preset ToolOverrides should not be empty")
	}
}

func TestGet_UnknownPreset(t *testing.T) {
	p, ok := Get("nonexistent-preset")
	if ok {
		t.Errorf("expected false for unknown preset, got true with %+v", p)
	}
	if p.Name != "" {
		t.Errorf("expected zero-value Preset, got Name=%q", p.Name)
	}
}

func TestStealth_NucleiHasStealthFlags(t *testing.T) {
	p, ok := Get("stealth")
	if !ok {
		t.Fatal("stealth preset not found")
	}

	nuclei, ok := p.ToolOverrides["nuclei"]
	if !ok {
		t.Fatal("stealth preset has no nuclei override")
	}

	// rate_limit = 5
	if nuclei.RateLimit == nil {
		t.Fatal("nuclei.RateLimit is nil in stealth preset")
	}
	if *nuclei.RateLimit != 5 {
		t.Errorf("expected nuclei RateLimit=5, got %d", *nuclei.RateLimit)
	}

	// exclude_tags must contain "fuzz"
	excludeTags, ok := nuclei.Options["exclude_tags"]
	if !ok {
		t.Fatal("nuclei options missing exclude_tags in stealth preset")
	}
	tags, ok := excludeTags.([]any)
	if !ok {
		t.Fatalf("exclude_tags is not []any, got %T", excludeTags)
	}
	hasFuzz := false
	for _, tag := range tags {
		if s, ok := tag.(string); ok && s == "fuzz" {
			hasFuzz = true
			break
		}
	}
	if !hasFuzz {
		t.Error("stealth nuclei exclude_tags does not include \"fuzz\"")
	}
}

func TestBalanced_EmptyOverrides(t *testing.T) {
	p, ok := Get("balanced")
	if !ok {
		t.Fatal("balanced preset not found")
	}
	if len(p.ToolOverrides) != 0 {
		t.Errorf("balanced preset should have empty ToolOverrides, got %d entries", len(p.ToolOverrides))
	}
}

func TestAggressive_HighThroughput(t *testing.T) {
	p, ok := Get("aggressive")
	if !ok {
		t.Fatal("aggressive preset not found")
	}
	nuclei, ok := p.ToolOverrides["nuclei"]
	if !ok {
		t.Fatal("aggressive preset has no nuclei override")
	}
	if nuclei.RateLimit == nil || *nuclei.RateLimit != 200 {
		t.Errorf("expected nuclei RateLimit=200 in aggressive, got %v", nuclei.RateLimit)
	}
}

func TestAuthAware_KatanaDepth3(t *testing.T) {
	p, ok := Get("auth-aware")
	if !ok {
		t.Fatal("auth-aware preset not found")
	}
	katana, ok := p.ToolOverrides["katana"]
	if !ok {
		t.Fatal("auth-aware preset has no katana override")
	}
	depth, ok := katana.Options["depth"]
	if !ok {
		t.Fatal("katana options missing depth in auth-aware preset")
	}
	if depth != 3 {
		t.Errorf("expected katana depth=3 in auth-aware, got %v", depth)
	}
}
