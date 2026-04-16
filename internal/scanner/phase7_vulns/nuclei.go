package phase7

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"reconx/internal/config"
	"reconx/internal/engine"
	"reconx/internal/httpkit"
	"reconx/internal/models"
	"reconx/internal/scanner"
	"reconx/internal/tools"
)

// NucleiRunner runs nuclei vulnerability scanner.
type NucleiRunner struct{}

func (n *NucleiRunner) Name() string         { return "nuclei" }
func (n *NucleiRunner) Phase() engine.PhaseID { return engine.PhaseVulns }
func (n *NucleiRunner) Check() error          { return tools.CheckBinary("nuclei") }

func (n *NucleiRunner) Run(ctx context.Context, input *engine.PhaseInput, sink engine.ResultSink) error {
	targets := scanner.BuildHTTPTargets(input.Subdomains, input.Classifications, input.Workspace.Domain)

	tmpDir := os.TempDir()
	inputFile := filepath.Join(tmpDir, fmt.Sprintf("reconx-nuclei-%s.txt", input.ScanJobID))
	defer os.Remove(inputFile)
	os.WriteFile(inputFile, []byte(strings.Join(targets, "\n")), 0644)

	tc := input.Config.GetToolConfig("nuclei")
	args := buildNucleiArgs(inputFile, tc, input.AuthSessions)

	sink.LogLine(ctx, "stdout", fmt.Sprintf("Running nuclei on %d targets", len(targets)))

	result, err := tools.RunToolWithProxy(ctx, "nuclei", args, input.ProxyURL, func(stream, line string) {
		sink.LogLine(ctx, stream, line)
		if stream == "stdout" {
			var entry nucleiResult
			if json.Unmarshal([]byte(line), &entry) == nil && entry.TemplateID != "" {
				n.processResult(ctx, &entry, input, sink)
			}
		}
	})
	if err != nil {
		return fmt.Errorf("running nuclei: %w", err)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("nuclei exited with code %d", result.ExitCode)
	}

	return nil
}

// buildNucleiArgs assembles the nuclei CLI invocation from the per-tool config
// and active auth sessions. Extracted so the arg construction is unit-testable
// without invoking the actual binary.
//
// Native options (under tc.Options or tc top-level) take precedence over
// equivalents the user might have stuffed into ExtraArgs, but ExtraArgs is
// still appended so power-users can pass anything the runner doesn't surface.
func buildNucleiArgs(inputFile string, tc config.ToolConfig, sessions []*httpkit.AuthSession) []string {
	args := []string{"-l", inputFile, "-jsonl", "-silent"}

	opts := tc.Options
	if opts == nil {
		opts = map[string]any{}
	}

	if vals := stringSliceOpt(opts, "severity"); len(vals) > 0 {
		args = append(args, "-severity", strings.Join(vals, ","))
	}
	if vals := stringSliceOpt(opts, "tags"); len(vals) > 0 {
		args = append(args, "-tags", strings.Join(vals, ","))
	}
	if vals := stringSliceOpt(opts, "exclude_tags"); len(vals) > 0 {
		args = append(args, "-exclude-tags", strings.Join(vals, ","))
	}

	// Stealth knobs — defaults of nuclei (concurrency=25, bulk-size=25, ~150 r/s)
	// are loud enough to trip most WAFs. Surfacing these natively so the user
	// doesn't have to guess via ExtraArgs.
	if tc.RateLimit != nil && *tc.RateLimit > 0 {
		args = append(args, "-rate-limit", fmt.Sprintf("%d", *tc.RateLimit))
	}
	if v, ok := intOpt(opts, "concurrency"); ok && v > 0 {
		args = append(args, "-c", fmt.Sprintf("%d", v))
	}
	if v, ok := intOpt(opts, "bulk_size"); ok && v > 0 {
		args = append(args, "-bs", fmt.Sprintf("%d", v))
	}
	if v, ok := intOpt(opts, "timeout"); ok && v > 0 {
		args = append(args, "-timeout", fmt.Sprintf("%d", v))
	}
	if v, ok := intOpt(opts, "retries"); ok && v >= 0 {
		args = append(args, "-retries", fmt.Sprintf("%d", v))
	}

	// Custom headers — array of "Key: Value" strings. Useful for User-Agent
	// spoofing (the nuclei default UA is fingerprinted by every commercial WAF)
	// and for one-off auth tokens not covered by AuthSession.
	for _, h := range stringSliceOpt(opts, "headers") {
		args = append(args, "-H", h)
	}

	// Boolean toggles
	if boolOpt(opts, "disable_update_check") {
		args = append(args, "-disable-update-check")
	}
	if boolOpt(opts, "no_color") {
		args = append(args, "-no-color")
	}

	// Custom templates path
	if tplPath, ok := opts["templates_path"].(string); ok && tplPath != "" {
		args = append(args, "-t", tplPath)
	}

	args = append(args, tc.ExtraArgs...)

	// Authenticated scanning: inject workspace auth headers via nuclei's -H flag.
	// CLIHeaders() returns ["-H", "K: V", "-H", ...] which nuclei's CLI understands.
	for _, sess := range sessions {
		args = append(args, sess.CLIHeaders()...)
	}

	return args
}

// stringSliceOpt extracts a []string from an option that may have arrived as
// []any (JSON/YAML loader default), []string, or a single comma-separated
// string. Empty entries are skipped.
func stringSliceOpt(opts map[string]any, key string) []string {
	v, ok := opts[key]
	if !ok {
		return nil
	}
	var out []string
	switch arr := v.(type) {
	case []any:
		for _, a := range arr {
			if s, ok := a.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	case []string:
		for _, s := range arr {
			if s != "" {
				out = append(out, s)
			}
		}
	case string:
		for _, s := range strings.Split(arr, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func intOpt(opts map[string]any, key string) (int, bool) {
	v, ok := opts[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	case string:
		var out int
		if _, err := fmt.Sscanf(n, "%d", &out); err == nil {
			return out, true
		}
	}
	return 0, false
}

func boolOpt(opts map[string]any, key string) bool {
	v, ok := opts[key]
	if !ok {
		return false
	}
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return b == "true" || b == "1" || b == "yes"
	}
	return false
}

type nucleiResult struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name        string   `json:"name"`
		Severity    string   `json:"severity"`
		Description string   `json:"description"`
		Reference   []string `json:"reference"`
		Tags        []string `json:"tags"`
	} `json:"info"`
	MatcherName string `json:"matcher-name"`
	Type        string `json:"type"`
	Host        string `json:"host"`
	Matched     string `json:"matched-at"`
	ExtractedResults []string `json:"extracted-results"`
	CurlCommand string `json:"curl-command"`
}

func (n *NucleiRunner) processResult(ctx context.Context, entry *nucleiResult, input *engine.PhaseInput, sink engine.ResultSink) {
	var subdomainID *string
	for _, sub := range input.Subdomains {
		if strings.Contains(entry.Host, sub.Hostname) {
			subdomainID = &sub.ID
			break
		}
	}

	severity := models.Severity(strings.ToLower(entry.Info.Severity))
	if severity == "" {
		severity = models.SeverityInfo
	}

	var matchedAt, description, reference, curlCmd, extracted *string
	if entry.Matched != "" {
		matchedAt = &entry.Matched
	}
	if entry.Info.Description != "" {
		description = &entry.Info.Description
	}
	if len(entry.Info.Reference) > 0 {
		refJSON, _ := json.Marshal(entry.Info.Reference)
		refStr := string(refJSON)
		reference = &refStr
	}
	if entry.CurlCommand != "" {
		curlCmd = &entry.CurlCommand
	}
	if len(entry.ExtractedResults) > 0 {
		extJSON, _ := json.Marshal(entry.ExtractedResults)
		extStr := string(extJSON)
		extracted = &extStr
	}

	url := entry.Host
	if entry.Matched != "" {
		url = entry.Matched
	}

	sink.LogLine(ctx, "stdout", fmt.Sprintf("[%s] %s: %s @ %s",
		entry.Info.Severity, entry.TemplateID, entry.Info.Name, url))

	sink.AddVulnerability(ctx, &models.Vulnerability{
		SubdomainID: subdomainID,
		TemplateID:  entry.TemplateID,
		Name:        entry.Info.Name,
		Severity:    severity,
		URL:         url,
		MatchedAt:   matchedAt,
		Description: description,
		Reference:   reference,
		CurlCommand: curlCmd,
		Extracted:   extracted,
	})
}
