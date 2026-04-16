package phase7

import (
	"strings"
	"testing"

	"reconx/internal/config"
)

// argsContain reports whether seq appears as a contiguous subslice of args.
// Used to assert flag+value pairs without coupling to surrounding flag order.
func argsContain(args, seq []string) bool {
	if len(seq) == 0 || len(args) < len(seq) {
		return false
	}
	for i := 0; i <= len(args)-len(seq); i++ {
		match := true
		for j := range seq {
			if args[i+j] != seq[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func TestBuildNucleiArgs_Defaults(t *testing.T) {
	args := buildNucleiArgs("/tmp/in.txt", config.ToolConfig{}, nil)

	want := []string{"-l", "/tmp/in.txt", "-jsonl", "-silent"}
	if strings.Join(args, " ") != strings.Join(want, " ") {
		t.Errorf("defaults: got %v, want %v", args, want)
	}
}

func TestBuildNucleiArgs_FullStealthConfig(t *testing.T) {
	rl := 5
	tc := config.ToolConfig{
		RateLimit: &rl,
		Options: map[string]any{
			"severity":             []any{"high", "critical"},
			"tags":                 []any{"sqli", "xss"},
			"exclude_tags":         []any{"intrusive", "fuzz"},
			"concurrency":          5,
			"bulk_size":            5,
			"timeout":              20,
			"retries":              1,
			"headers":              []any{"User-Agent: Mozilla/5.0", "X-Test: yes"},
			"disable_update_check": true,
			"no_color":             true,
		},
	}
	args := buildNucleiArgs("/tmp/in.txt", tc, nil)

	cases := [][]string{
		{"-severity", "high,critical"},
		{"-tags", "sqli,xss"},
		{"-exclude-tags", "intrusive,fuzz"},
		{"-rate-limit", "5"},
		{"-c", "5"},
		{"-bs", "5"},
		{"-timeout", "20"},
		{"-retries", "1"},
		{"-H", "User-Agent: Mozilla/5.0"},
		{"-H", "X-Test: yes"},
	}
	for _, want := range cases {
		if !argsContain(args, want) {
			t.Errorf("missing %v in args: %v", want, args)
		}
	}
	for _, flag := range []string{"-disable-update-check", "-no-color"} {
		if !argsContain(args, []string{flag}) {
			t.Errorf("missing flag %q in args: %v", flag, args)
		}
	}
}

func TestBuildNucleiArgs_BoolOptVariants(t *testing.T) {
	cases := []struct {
		name string
		v    any
		want bool
	}{
		{"bool true", true, true},
		{"bool false", false, false},
		{"string true", "true", true},
		{"string yes", "yes", true},
		{"string 1", "1", true},
		{"string false", "false", false},
		{"int (unrecognized)", 1, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tc := config.ToolConfig{Options: map[string]any{"disable_update_check": c.v}}
			args := buildNucleiArgs("/tmp/in.txt", tc, nil)
			has := argsContain(args, []string{"-disable-update-check"})
			if has != c.want {
				t.Errorf("disable_update_check=%v: got flag present=%v, want %v", c.v, has, c.want)
			}
		})
	}
}

func TestBuildNucleiArgs_StringSliceFromCSV(t *testing.T) {
	tc := config.ToolConfig{
		Options: map[string]any{
			"severity": "high,critical, info", // string with whitespace
			"tags":     []string{"a", "b"},    // typed []string
		},
	}
	args := buildNucleiArgs("/tmp/in.txt", tc, nil)
	if !argsContain(args, []string{"-severity", "high,critical,info"}) {
		t.Errorf("CSV severity not parsed: %v", args)
	}
	if !argsContain(args, []string{"-tags", "a,b"}) {
		t.Errorf("[]string tags not parsed: %v", args)
	}
}

func TestBuildNucleiArgs_RetriesZeroIsValid(t *testing.T) {
	// retries=0 means "don't retry" and is a legitimate stealth setting.
	// The arg should still be emitted (vs. retries unset which omits the flag).
	tc := config.ToolConfig{Options: map[string]any{"retries": 0}}
	args := buildNucleiArgs("/tmp/in.txt", tc, nil)
	if !argsContain(args, []string{"-retries", "0"}) {
		t.Errorf("retries=0 should still emit -retries 0, got %v", args)
	}
}

func TestBuildNucleiArgs_TemplatesPath(t *testing.T) {
	tc := config.ToolConfig{Options: map[string]any{"templates_path": "/opt/my-templates"}}
	args := buildNucleiArgs("/tmp/in.txt", tc, nil)
	if !argsContain(args, []string{"-t", "/opt/my-templates"}) {
		t.Errorf("templates_path missing: %v", args)
	}
}

func TestBuildNucleiArgs_ExtraArgsAppended(t *testing.T) {
	tc := config.ToolConfig{ExtraArgs: []string{"-debug", "-stats"}}
	args := buildNucleiArgs("/tmp/in.txt", tc, nil)
	if !argsContain(args, []string{"-debug", "-stats"}) {
		t.Errorf("ExtraArgs not appended: %v", args)
	}
}
