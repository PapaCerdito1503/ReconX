package phase2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"reconx/internal/engine"
	"reconx/internal/httpkit"
	"reconx/internal/models"
	"reconx/internal/tools"
)

// crt.sh frequently returns 5xx when their backend is saturated. Retry a few
// times with exponential backoff before falling back to the CLI tool.
var crtshRetryBackoff = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second}

// transientCrtshError tags 5xx / network failures so the caller knows a retry
// is worth attempting. Anything else (parse error, 4xx) is considered permanent.
type transientCrtshError struct{ err error }

func (e *transientCrtshError) Error() string { return e.err.Error() }
func (e *transientCrtshError) Unwrap() error { return e.err }

// CrtshRunner discovers subdomains via crt.sh certificate transparency logs.
type CrtshRunner struct{}

func (c *CrtshRunner) Name() string         { return "crtsh" }
func (c *CrtshRunner) Phase() engine.PhaseID { return engine.PhaseSubdomains }
func (c *CrtshRunner) Check() error          { return nil } // No binary needed, uses HTTP API

func (c *CrtshRunner) Run(ctx context.Context, input *engine.PhaseInput, sink engine.ResultSink) error {
	domain := input.Workspace.Domain

	sink.LogLine(ctx, "stdout", fmt.Sprintf("Querying crt.sh for *.%s", domain))

	client := httpkit.NewClient(input.Config)

	// Try the HTTP API with retries on transient 5xx / network failures.
	// crt.sh returns 502/503 often when saturated; a few seconds later it
	// typically recovers, so retrying avoids a hard fallback to crtsher.
	var subdomains []string
	var lastErr error
	attempts := 1 + len(crtshRetryBackoff)
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			wait := crtshRetryBackoff[attempt-1]
			sink.LogLine(ctx, "stderr", fmt.Sprintf("crt.sh retry %d/%d in %s: %v", attempt, attempts-1, wait, lastErr))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		subdomains, lastErr = c.queryCrtsh(ctx, domain, client)
		if lastErr == nil {
			break
		}
		var transient *transientCrtshError
		if !errors.As(lastErr, &transient) {
			break // permanent error — don't retry
		}
	}

	if lastErr != nil {
		// HTTP API exhausted; try crtsher binary if it's installed. Otherwise
		// degrade gracefully: log a clear hint and return zero subdomains so
		// the rest of the chain still runs.
		if tools.CheckBinary("crtsher") != nil {
			sink.LogLine(ctx, "stderr", fmt.Sprintf("crt.sh API unavailable after %d attempts: %v", attempts, lastErr))
			sink.LogLine(ctx, "stderr", "crtsher binary not found in PATH (optional fallback) — skipping crtsh phase; install crtsher or retry later")
			return nil
		}
		sink.LogLine(ctx, "stderr", fmt.Sprintf("crt.sh API unavailable after %d attempts (%v), falling back to crtsher binary", attempts, lastErr))
		var err error
		subdomains, err = c.queryCrtsher(ctx, domain, sink)
		if err != nil {
			sink.LogLine(ctx, "stderr", fmt.Sprintf("crtsher also failed: %v — skipping crtsh phase", err))
			return nil
		}
	}

	seen := make(map[string]bool)
	for _, hostname := range subdomains {
		hostname = strings.TrimSpace(strings.ToLower(hostname))
		hostname = strings.TrimPrefix(hostname, "*.")
		if hostname == "" || seen[hostname] {
			continue
		}
		seen[hostname] = true

		// Only include subdomains of the target domain
		if !strings.HasSuffix(hostname, "."+domain) && hostname != domain {
			continue
		}

		sink.LogLine(ctx, "stdout", hostname)
		if err := sink.AddSubdomain(ctx, &models.Subdomain{
			Hostname: hostname,
			Source:   "crtsh",
		}); err != nil {
			return err
		}
	}

	sink.LogLine(ctx, "stdout", fmt.Sprintf("Found %d unique subdomains via crt.sh", len(seen)))
	return nil
}

func (c *CrtshRunner) queryCrtsh(ctx context.Context, domain string, client *httpkit.Client) ([]string, error) {
	url := fmt.Sprintf("https://crt.sh/?q=%%.%s&output=json", domain)

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "reconx/1.0")

	resp, err := client.Do(req)
	if err != nil {
		// Network-level errors (timeouts, connection resets) are worth retrying.
		return nil, &transientCrtshError{err: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("crt.sh returned status %d", resp.StatusCode)
		if resp.StatusCode >= 500 {
			return nil, &transientCrtshError{err: err}
		}
		return nil, err
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, &transientCrtshError{err: err}
	}

	var entries []struct {
		CommonName string `json:"common_name"`
		NameValue  string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("parsing crt.sh response: %w", err)
	}

	var subdomains []string
	for _, entry := range entries {
		// name_value can contain multiple names separated by newlines
		for _, name := range strings.Split(entry.NameValue, "\n") {
			subdomains = append(subdomains, name)
		}
		subdomains = append(subdomains, entry.CommonName)
	}

	return subdomains, nil
}

func (c *CrtshRunner) queryCrtsher(ctx context.Context, domain string, sink engine.ResultSink) ([]string, error) {
	// crtsher is a CLI tool that handles large crt.sh responses better
	var subdomains []string

	_, err := tools.RunToolWithProxy(ctx, "crtsher", []string{"-d", domain}, "", func(stream, line string) {
		sink.LogLine(ctx, stream, line)
		if stream == "stdout" {
			hostname := strings.TrimSpace(line)
			if hostname != "" {
				subdomains = append(subdomains, hostname)
			}
		}
	})
	if err != nil {
		return nil, err
	}

	return subdomains, nil
}
