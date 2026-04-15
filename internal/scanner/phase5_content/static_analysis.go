package phase5

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"reconx/internal/engine"
	"reconx/internal/httpkit"
	"reconx/internal/models"
	"reconx/internal/scanner"
)

// StaticAnalysisRunner performs deep static analysis of HTML and JS to discover
// endpoints without dynamic crawling. Pure Go implementation, no external binaries.
//
// The runner is registered once as a singleton on the engine; every Run() call
// reuses the same instance. Do NOT add mutable fields to this struct — concurrent
// Run() invocations would race. Per-scan state must be local to Run() or threaded
// through as parameters to helper methods.
type StaticAnalysisRunner struct{}

func (s *StaticAnalysisRunner) Name() string         { return "static-analysis" }
func (s *StaticAnalysisRunner) Phase() engine.PhaseID { return engine.PhaseContent }
func (s *StaticAnalysisRunner) Check() error          { return nil }

// Caps intentionally set very high — the user explicitly asked static-analysis
// to "process everything" on big SPAs. Memory ceilings and timeouts still
// protect us from pathological inputs; these numbers are a practical ceiling
// and can be lowered per-scan via tc.Options for speed runs.
const (
	maxJSFiles       = 2000              // per page
	maxJSBodyLen     = 32 * 1024 * 1024  // 32MB per JS
	maxHTMLLen       = 16 * 1024 * 1024  // 16MB per HTML
	maxSourceMapLen  = 128 * 1024 * 1024 // 128MB per source map
	maxStringLiteral = 5000              // string literals extracted per file

	defaultCrawlDepth    = 10
	defaultMaxCrawlURLs  = 10000
	defaultMaxCrawlJS    = 10000
)

type endpointMatch struct {
	url        string
	method     string // GET, POST, etc. or empty
	source     string // "js_fetch", "js_axios", "route_def", "webpack", "html_form", "graphql", "api_base", "data_attr", "source_map", "string_literal", "source_map_route"
	confidence int    // 1-100
}

func (s *StaticAnalysisRunner) Run(ctx context.Context, input *engine.PhaseInput, sink engine.ResultSink) error {
	tc := input.Config.GetToolConfig("static-analysis")
	targets := scanner.BuildHTTPTargets(input.Subdomains, input.Classifications, input.Workspace.Domain)
	client := httpkit.NewClient(input.Config)
	authSessions := input.AuthSessions

	maxDepth := getFeroxIntOption(tc, "crawl_depth", defaultCrawlDepth)
	maxCrawlURLs := getFeroxIntOption(tc, "max_crawl_urls", defaultMaxCrawlURLs)
	maxCrawlJS := getFeroxIntOption(tc, "max_crawl_js", defaultMaxCrawlJS)

	// External service discovery:
	//   Option A (default): only capture external URLs matching the interestingExternalProviders whitelist.
	//   Option B (capture_all_external=true): also capture any external URL not in the noise list.
	captureAllExternal := getFFUFBoolOption(tc, "capture_all_external", false)

	seen := make(map[string]bool)       // emitted URLs (dedup)
	analyzedJS := make(map[string]bool)  // JS files already fetched and analyzed
	crawledHTML := make(map[string]bool) // HTML pages already crawled
	totalEndpoints := 0
	totalParams := 0
	totalJS := 0
	totalCrawled := 0
	jsFetchFailed := 0
	jsSecretsFound := 0
	schemasFound := 0
	externalByProvider := map[string]int{}
	internalByCategory := map[string]int{"page": 0, "asset": 0, "endpoint": 0}

	// Allowed hosts for crawl scope (only crawl same-origin)
	allowedHosts := make(map[string]bool)
	for _, t := range targets {
		if parsed, err := url.Parse(t); err == nil {
			allowedHosts[parsed.Hostname()] = true
			// Also allow base domain
			allowedHosts[extractBaseDomain(parsed.Hostname())] = true
		}
	}

	// Collect all JS URLs from the DB (discovered by katana, ffuf, html_extract, etc.)
	// Sort at the end — the DB returns rows in insertion order which varies across
	// runs, and Go map iteration is deliberately random, so without sorting the
	// scan isn't idempotent (different runs cap at maxCrawlJS on different subsets).
	dbJSSet := make(map[string]bool)
	var dbJSURLs []string
	for _, u := range input.DiscoveredURLs {
		if isJSURL(u.URL) && !dbJSSet[u.URL] {
			dbJSSet[u.URL] = true
			dbJSURLs = append(dbJSURLs, u.URL)
		}
	}
	for _, u := range input.HistoricalURLs {
		if isJSURL(u.URL) && !dbJSSet[u.URL] {
			dbJSSet[u.URL] = true
			dbJSURLs = append(dbJSURLs, u.URL)
		}
	}
	sort.Strings(dbJSURLs)

	// Also sort targets for deterministic crawl order.
	sort.Strings(targets)

	if len(dbJSURLs) > 0 {
		sink.LogLine(ctx, "stdout", fmt.Sprintf("Found %d JS files from previous scans to analyze", len(dbJSURLs)))
	}

	// allExtractors runs all endpoint extractors on a body of code.
	allExtractors := func(body string) []endpointMatch {
		var m []endpointMatch
		m = append(m, extractFetchCalls(body)...)
		m = append(m, extractRouteDefinitions(body)...)
		m = append(m, extractWebpackChunkRoutes(body)...)
		m = append(m, extractAPIBaseURLs(body)...)
		m = append(m, extractGraphQLOps(body)...)
		return m
	}

	// Helper to analyze a single JS file and collect matches
	analyzeJS := func(jsURL string) []endpointMatch {
		if analyzedJS[jsURL] {
			return nil
		}
		if len(analyzedJS) >= maxCrawlJS {
			return nil
		}
		analyzedJS[jsURL] = true
		jsBody, err := s.fetchBody(ctx, client, jsURL, maxJSBodyLen, authSessions)
		if err != nil {
			jsFetchFailed++
			sink.LogLine(ctx, "stderr", fmt.Sprintf("JS fetch failed: %s (%v)", jsURL, err))
			return nil
		}
		totalJS++
		var matches []endpointMatch

		// Try source map reconstruction first
		sourceMapRef := extractSourceMapURL(jsBody)
		if sourceMapRef != "" {
			mapURL := resolveSourceMapURL(sourceMapRef, jsURL)
			corpus, sourceFiles, err := s.fetchAndParseSourceMap(ctx, client, mapURL, authSessions)
			if err == nil && corpus != "" {
				sink.LogLine(ctx, "stdout", fmt.Sprintf("Reconstructed %d source files from %s", len(sourceFiles), filepath.Base(mapURL)))
				matches = append(matches, allExtractors(corpus)...)
				matches = append(matches, routesFromSourcePaths(sourceFiles)...)
				jsSecretsFound += extractSecretsFromJS(ctx, sink, corpus, jsURL)
			}
		}

		matches = append(matches, allExtractors(jsBody)...)
		matches = append(matches, extractSourceMapPaths(jsBody)...)
		matches = append(matches, extractStringLiterals(jsBody)...)
		jsSecretsFound += extractSecretsFromJS(ctx, sink, jsBody, jsURL)
		schemasFound += emitEndpointSchemas(ctx, sink, jsBody, jsURL)

		return matches
	}

	// Resolve, dedup, emit matches — returns newly discovered URLs for crawling
	emitMatches := func(matches []endpointMatch, baseURL *url.URL) []string {
		var newURLs []string
		for _, m := range matches {
			rawMatch := strings.TrimSpace(m.url)
			if isTemplateOrPlaceholderString(rawMatch) {
				continue
			}
			if m.source == "string_literal" && m.confidence <= 50 && isLowSignalPath(rawMatch) {
				continue
			}

			resolved := s.resolveURL(m.url, baseURL)
			if resolved == "" {
				continue
			}
			if isTemplateOrPlaceholderString(resolved) {
				continue
			}

			// Decide source tag based on origin and URL shape:
			//   internal → "static-analysis:<page|asset|endpoint>" (category drives what's
			//              crawlable and lets downstream tools filter what to iterate on)
			//   external+whitelisted → "ext:<provider>" (option A)
			//   external+capture_all_external → "ext:unknown" (option B fallback)
			//   otherwise → skip
			var source string
			crawlable := true
			if isExternalDomain(resolved, baseURL.Host) {
				if provider, ok := classifyExternalProvider(resolved); ok {
					source = "ext:" + provider
					crawlable = false
				} else if captureAllExternal && !isKnownNoiseDomain(resolved) {
					source = "ext:unknown"
					crawlable = false
				} else {
					continue
				}
			} else {
				category := classifyURLKind(resolved, m.source)
				source = "static-analysis:" + category
				// Only pages feed the recursive crawler; assets are fetched by analyzeJS/
				// extractScriptSrcs flows; endpoints are API surfaces we don't want to hit
				// repeatedly during a static scan.
				crawlable = category == "page"
			}

			if seen[resolved] {
				continue
			}
			seen[resolved] = true

			sink.AddDiscoveredURL(ctx, &models.DiscoveredURL{
				URL:    resolved,
				Source: source,
			})
			totalEndpoints++
			if strings.HasPrefix(source, "ext:") {
				externalByProvider[source]++
			} else if strings.HasPrefix(source, "static-analysis:") {
				cat := strings.TrimPrefix(source, "static-analysis:")
				internalByCategory[cat]++
			}
			if crawlable {
				newURLs = append(newURLs, resolved)
			}

			if parsedURL, err := url.Parse(resolved); err == nil {
				for paramName := range parsedURL.Query() {
					sink.AddParameter(ctx, &models.Parameter{
						URL:       resolved,
						Name:      paramName,
						ParamType: "query",
						Source:    source,
					})
					totalParams++
				}
			}
		}
		return newURLs
	}

	// analyzePage fetches an HTML page, extracts JS and inline endpoints.
	// Returns all endpoint matches found and any JS URLs discovered.
	analyzePage := func(pageURL string, baseURL *url.URL) ([]endpointMatch, []string) {
		if crawledHTML[pageURL] {
			return nil, nil
		}
		crawledHTML[pageURL] = true
		totalCrawled++

		htmlBody, err := s.fetchBody(ctx, client, pageURL, maxHTMLLen, authSessions)
		if err != nil {
			return nil, nil
		}

		// Check if response is actually HTML (not JSON/binary)
		if !looksLikeHTML(htmlBody) {
			return nil, nil
		}

		jsURLs := s.extractScriptSrcs(htmlBody, baseURL)
		// Sort BEFORE capping — otherwise which jsURLs get dropped depends on
		// regex match order which varies across runs.
		sort.Strings(jsURLs)
		if len(jsURLs) > maxJSFiles {
			jsURLs = jsURLs[:maxJSFiles]
		}

		// Persist JS URLs as DiscoveredURL so jsluice (and other concurrent/future tools)
		// can pick them up. Previously these were fetched-and-analyzed but never recorded,
		// so every tool re-crawled HTML independently to find them.
		jsContentType := "application/javascript"
		for _, jsURL := range jsURLs {
			if !seen[jsURL] {
				seen[jsURL] = true
				sink.AddDiscoveredURL(ctx, &models.DiscoveredURL{
					URL:         jsURL,
					ContentType: &jsContentType,
					Source:      "static-analysis:asset",
				})
				totalEndpoints++
				internalByCategory["asset"]++
			}
		}

		var allMatches []endpointMatch
		allMatches = append(allMatches, extractFormActions(htmlBody)...)
		allMatches = append(allMatches, extractDataAttributes(htmlBody)...)

		for _, jsURL := range jsURLs {
			if err := ctx.Err(); err != nil {
				return allMatches, jsURLs
			}
			allMatches = append(allMatches, analyzeJS(jsURL)...)
		}

		// Inline script analysis
		allMatches = append(allMatches, extractFetchCalls(htmlBody)...)
		allMatches = append(allMatches, extractRouteDefinitions(htmlBody)...)
		allMatches = append(allMatches, extractAPIBaseURLs(htmlBody)...)
		allMatches = append(allMatches, extractGraphQLOps(htmlBody)...)
		allMatches = append(allMatches, extractStringLiterals(htmlBody)...)

		// Next.js
		nextData := extractNextData(htmlBody)
		if nextData != nil {
			sink.LogLine(ctx, "stdout", fmt.Sprintf("Found __NEXT_DATA__ (buildId=%s, page=%s)", nextData.BuildID, nextData.Page))
			allMatches = append(allMatches, nextData.toEndpoints()...)
			if nextData.BuildID != "" {
				manifestRoutes := s.fetchBuildManifest(ctx, client, baseURL, nextData.BuildID, authSessions)
				if len(manifestRoutes) > 0 {
					sink.LogLine(ctx, "stdout", fmt.Sprintf("Extracted %d routes from _buildManifest.js", len(manifestRoutes)))
					allMatches = append(allMatches, manifestRoutes...)
				}
			}
		}

		jsSecretsFound += extractSecretsFromJS(ctx, sink, htmlBody, pageURL)
		schemasFound += emitEndpointSchemas(ctx, sink, htmlBody, pageURL)

		return allMatches, jsURLs
	}

	// ──────────────────────────────────────────────────
	// Phase 1: Seed — analyze initial targets
	// ──────────────────────────────────────────────────
	var frontier []string // URLs to crawl in the next depth iteration
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}

		baseURL, err := url.Parse(target)
		if err != nil {
			continue
		}

		matches, _ := analyzePage(target, baseURL)
		newURLs := emitMatches(matches, baseURL)
		frontier = append(frontier, newURLs...)
	}

	// ──────────────────────────────────────────────────
	// Phase 2: Analyze JS files from DB
	// ──────────────────────────────────────────────────
	extraJS := 0
	for _, jsURL := range dbJSURLs {
		if analyzedJS[jsURL] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}

		parsed, err := url.Parse(jsURL)
		if err != nil {
			continue
		}

		matches := analyzeJS(jsURL)
		if len(matches) > 0 {
			baseURL := &url.URL{Scheme: parsed.Scheme, Host: parsed.Host}
			newURLs := emitMatches(matches, baseURL)
			frontier = append(frontier, newURLs...)
			extraJS++
		}
	}

	// ──────────────────────────────────────────────────
	// Phase 2.5: Pick up JS discovered by concurrent tools (katana, jsluice, ffuf)
	// ──────────────────────────────────────────────────
	if input.DB != nil && input.Workspace != nil {
		liveRows, err := input.DB.QueryContext(ctx,
			`SELECT url FROM discovered_urls
			 WHERE workspace_id = ? AND (content_type LIKE '%javascript%' OR url LIKE '%.js' OR url LIKE '%.js?%')
			 ORDER BY created_at DESC`,
			input.Workspace.ID)
		if err == nil {
			defer liveRows.Close()
			liveJS := 0
			for liveRows.Next() {
				var rawURL string
				if err := liveRows.Scan(&rawURL); err != nil {
					continue
				}
				if !analyzedJS[rawURL] && !dbJSSet[rawURL] && isJSURL(rawURL) {
					// Scope check
					if parsed, err := url.Parse(rawURL); err == nil {
						host := parsed.Hostname()
						if allowedHosts[host] || allowedHosts[extractBaseDomain(host)] {
							frontier = append(frontier, rawURL)
							liveJS++
						}
					}
				}
			}
			if liveJS > 0 {
				sink.LogLine(ctx, "stdout", fmt.Sprintf("Picked up %d new JS files from concurrent tools (katana/jsluice/ffuf)", liveJS))
			}
		}
	}

	// ──────────────────────────────────────────────────
	// Phase 3: Recursive crawl — follow discovered URLs
	// ──────────────────────────────────────────────────
	for depth := 1; depth <= maxDepth; depth++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(frontier) == 0 {
			break
		}
		// Sort the frontier so the maxCrawlURLs cap at the end of this loop
		// selects a deterministic subset across runs.
		sort.Strings(frontier)

		// Classify frontier URLs into pages to crawl and JS to analyze
		var pagesToCrawl []string
		var jsToAnalyze []string
		for _, u := range frontier {
			parsed, err := url.Parse(u)
			if err != nil {
				continue
			}
			// Scope check: only crawl allowed hosts
			host := parsed.Hostname()
			if !allowedHosts[host] && !allowedHosts[extractBaseDomain(host)] {
				continue
			}
			if isJSURL(u) {
				if !analyzedJS[u] {
					jsToAnalyze = append(jsToAnalyze, u)
				}
			} else if isCrawlableURL(u) && !crawledHTML[u] {
				pagesToCrawl = append(pagesToCrawl, u)
			}
		}

		// Cap per depth iteration
		if len(pagesToCrawl) > maxCrawlURLs {
			pagesToCrawl = pagesToCrawl[:maxCrawlURLs]
		}
		if len(jsToAnalyze) > maxCrawlJS-len(analyzedJS) {
			remaining := maxCrawlJS - len(analyzedJS)
			if remaining < 0 {
				remaining = 0
			}
			jsToAnalyze = jsToAnalyze[:remaining]
		}

		if len(pagesToCrawl) == 0 && len(jsToAnalyze) == 0 {
			break
		}

		sink.LogLine(ctx, "stdout", fmt.Sprintf(
			"Recursive crawl depth %d/%d: %d pages + %d JS to analyze",
			depth, maxDepth, len(pagesToCrawl), len(jsToAnalyze)))

		frontier = nil // reset for next depth

		// Analyze new JS files
		for _, jsURL := range jsToAnalyze {
			if err := ctx.Err(); err != nil {
				return err
			}
			parsed, err := url.Parse(jsURL)
			if err != nil {
				continue
			}
			matches := analyzeJS(jsURL)
			if len(matches) > 0 {
				baseURL := &url.URL{Scheme: parsed.Scheme, Host: parsed.Host}
				newURLs := emitMatches(matches, baseURL)
				frontier = append(frontier, newURLs...)
			}
		}

		// Crawl new pages
		for _, pageURL := range pagesToCrawl {
			if err := ctx.Err(); err != nil {
				return err
			}
			parsed, err := url.Parse(pageURL)
			if err != nil {
				continue
			}
			baseURL := &url.URL{Scheme: parsed.Scheme, Host: parsed.Host}

			matches, _ := analyzePage(pageURL, baseURL)
			newURLs := emitMatches(matches, baseURL)
			frontier = append(frontier, newURLs...)
		}

		if len(frontier) == 0 {
			sink.LogLine(ctx, "stdout", fmt.Sprintf("Recursive crawl depth %d: no new URLs discovered, stopping", depth))
			break
		}
		sink.LogLine(ctx, "stdout", fmt.Sprintf("Recursive crawl depth %d: discovered %d new URLs", depth, len(frontier)))
	}

	sink.LogLine(ctx, "stdout", fmt.Sprintf(
		"static-analysis done: %d URLs (pages=%d, assets=%d, endpoints=%d), %d params, %d secrets, %d schemas from %d JS files (%d fetch failures), %d pages crawled across %d targets (max depth %d)",
		totalEndpoints,
		internalByCategory["page"], internalByCategory["asset"], internalByCategory["endpoint"],
		totalParams, jsSecretsFound, schemasFound, totalJS, jsFetchFailed, totalCrawled, len(targets), maxDepth))
	if jsFetchFailed > 0 && jsSecretsFound == 0 {
		sink.LogLine(ctx, "stderr", fmt.Sprintf(
			"NOTE: %d JS fetches failed (often stale webpack hashes from prior scans). Consider running katana or ffuf first to refresh the JS file list, then re-run static-analysis.",
			jsFetchFailed))
	}

	if len(externalByProvider) > 0 {
		providers := make([]string, 0, len(externalByProvider))
		for p := range externalByProvider {
			providers = append(providers, p)
		}
		sort.Strings(providers)
		var parts []string
		totalExt := 0
		for _, p := range providers {
			parts = append(parts, fmt.Sprintf("%s=%d", p, externalByProvider[p]))
			totalExt += externalByProvider[p]
		}
		sink.LogLine(ctx, "stdout", fmt.Sprintf("external services found (%d): %s", totalExt, strings.Join(parts, ", ")))
	}
	return nil
}

// isJSURL returns true if the URL looks like a JavaScript file.
func isJSURL(rawURL string) bool {
	lower := strings.ToLower(rawURL)
	// Remove query string for extension check
	if idx := strings.IndexByte(lower, '?'); idx != -1 {
		lower = lower[:idx]
	}
	return strings.HasSuffix(lower, ".js") ||
		strings.HasSuffix(lower, ".mjs") ||
		strings.HasSuffix(lower, ".jsx") ||
		strings.Contains(lower, ".js?") ||
		strings.Contains(lower, "/chunks/") ||
		strings.Contains(lower, "/_next/static/")
}

// looksLikeHTML returns true if the body starts with HTML-like content.
func looksLikeHTML(body string) bool {
	trimmed := strings.TrimSpace(body)
	if len(trimmed) == 0 {
		return false
	}
	lower := strings.ToLower(trimmed[:min(500, len(trimmed))])
	return strings.Contains(lower, "<html") ||
		strings.Contains(lower, "<!doctype") ||
		strings.Contains(lower, "<head") ||
		strings.Contains(lower, "<body") ||
		strings.Contains(lower, "<script")
}

// isCrawlableURL returns true if a URL looks like an HTML page worth crawling
// (not a static asset, API endpoint returning JSON, or binary file).
func isCrawlableURL(rawURL string) bool {
	lower := strings.ToLower(rawURL)
	// Remove query string for extension check
	path := lower
	if idx := strings.IndexByte(path, '?'); idx != -1 {
		path = path[:idx]
	}
	// Remove fragment
	if idx := strings.IndexByte(path, '#'); idx != -1 {
		path = path[:idx]
	}

	// Skip static assets
	dotIdx := strings.LastIndexByte(path, '.')
	if dotIdx != -1 {
		ext := path[dotIdx:]
		if assetExtensions[ext] {
			return false
		}
		// Also skip common non-HTML extensions
		switch ext {
		case ".json", ".xml", ".pdf", ".zip", ".tar", ".gz", ".rar",
			".doc", ".docx", ".xls", ".xlsx", ".csv",
			".txt", ".log", ".env", ".yaml", ".yml", ".toml",
			".sql", ".db", ".sqlite":
			return false
		}
	}

	// Skip obvious API paths that return JSON (not HTML pages)
	// These are still valuable as discovered URLs but not worth crawling for more JS
	if strings.Contains(path, "/api/") && !strings.Contains(path, "/api-docs") {
		return false
	}

	return true
}

// fetchBody performs a GET request and returns the response body as a string,
// limited to maxLen bytes. Retries transient failures (429, 5xx, connect/read
// timeout) up to 3 attempts with exponential backoff (1s, 2s, 4s). Permanent
// failures (4xx except 429, invalid URL, scheme errors) bail immediately.
//
// authSessions is passed as a parameter rather than read from a struct field
// so concurrent Run() calls on the singleton runner don't race on it.
func (s *StaticAnalysisRunner) fetchBody(ctx context.Context, client *httpkit.Client, targetURL string, maxLen int64, authSessions []*httpkit.AuthSession) (string, error) {
	const maxAttempts = 3
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			// Backoff: 1s, 2s, 4s. Cancellable.
			wait := time.Duration(1<<uint(attempt-1)) * time.Second
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(wait):
			}
		}
		body, err, transient := s.fetchBodyOnce(ctx, client, targetURL, maxLen, authSessions)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if !transient {
			return "", err
		}
	}
	return "", lastErr
}

// fetchBodyOnce performs a single GET attempt. Returns (body, err, transient).
// `transient=true` means the caller should retry (network timeout, 429, 5xx).
func (s *StaticAnalysisRunner) fetchBodyOnce(ctx context.Context, client *httpkit.Client, targetURL string, maxLen int64, authSessions []*httpkit.AuthSession) (string, error, bool) {
	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return "", err, false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	for _, sess := range authSessions {
		sess.ApplyToRequest(req)
	}

	resp, err := client.Do(req)
	if err != nil {
		// Network-level failure — timeout, DNS, connection reset — are transient.
		// Use a stringly-typed check because net errors don't implement a common
		// "transient" interface.
		msg := err.Error()
		transient := strings.Contains(msg, "timeout") ||
			strings.Contains(msg, "connection reset") ||
			strings.Contains(msg, "connection refused") ||
			strings.Contains(msg, "EOF") ||
			strings.Contains(msg, "no such host") == false && strings.Contains(msg, "dial")
		return "", err, transient
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		// 429 (rate limit), 500, 502, 503, 504 are transient.
		transient := resp.StatusCode == 429 || resp.StatusCode >= 500
		return "", fmt.Errorf("HTTP %d", resp.StatusCode), transient
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxLen))
	if err != nil {
		// Read errors mid-body are usually transient (connection reset etc.).
		return "", err, true
	}
	return string(body), nil, false
}

// extractScriptSrcs parses HTML for <script src="..."> tags and returns absolute URLs.
func (s *StaticAnalysisRunner) extractScriptSrcs(html string, base *url.URL) []string {
	re := regexp.MustCompile(`<script[^>]+src=["']([^"']+)["']`)
	matches := re.FindAllStringSubmatch(html, -1)
	seen := make(map[string]bool)
	var urls []string
	for _, m := range matches {
		resolved := s.resolveURL(m[1], base)
		if resolved == "" || seen[resolved] {
			continue
		}
		seen[resolved] = true
		urls = append(urls, resolved)
	}
	return urls
}

// resolveURL resolves a potentially relative URL against a base URL.
// Returns empty string if the URL is invalid or useless (javascript:, mailto:, etc.).
func (s *StaticAnalysisRunner) resolveURL(raw string, base *url.URL) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "#" || raw == "/" {
		return ""
	}
	if isTemplateOrPlaceholderString(raw) {
		return ""
	}
	// Skip non-http schemes
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "mailto:") ||
		strings.HasPrefix(lower, "data:") || strings.HasPrefix(lower, "blob:") ||
		strings.HasPrefix(lower, "tel:") {
		return ""
	}

	// Handle protocol-relative URLs
	if strings.HasPrefix(raw, "//") {
		raw = base.Scheme + ":" + raw
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}

	resolved := base.ResolveReference(parsed)
	// Only keep http/https
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	return resolved.String()
}

// isExternalDomain returns true for known external/tracking domains or domains
// that don't share a suffix with the target host.
var externalDomains = []string{
	"google.com", "googleapis.com", "gstatic.com", "google-analytics.com",
	"googletagmanager.com", "googlesyndication.com", "doubleclick.net",
	"facebook.com", "facebook.net", "fbcdn.net",
	"twitter.com", "twimg.com",
	"cloudflare.com", "cdnjs.cloudflare.com",
	"jsdelivr.net", "unpkg.com",
	"jquery.com", "bootstrapcdn.com",
	"fontawesome.com", "fonts.googleapis.com",
	"youtube.com", "ytimg.com",
	"linkedin.com", "instagram.com",
	"amazon.com", "amazonaws.com",
	"hotjar.com", "intercom.io", "zendesk.com",
	"sentry.io", "segment.io", "segment.com",
	"mixpanel.com", "amplitude.com",
	"stripe.com", "paypal.com",
}

func isExternalDomain(rawURL string, targetHost string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	host := strings.ToLower(parsed.Hostname())

	for _, ext := range externalDomains {
		if host == ext || strings.HasSuffix(host, "."+ext) {
			return true
		}
	}

	// If target host is a subdomain of example.com, allow any *.example.com
	targetBase := extractBaseDomain(targetHost)
	urlBase := extractBaseDomain(host)
	return targetBase != urlBase
}

// extractBaseDomain returns the last two segments of a hostname (e.g. "example.com" from "sub.example.com").
func extractBaseDomain(host string) string {
	host = strings.ToLower(host)
	parts := strings.Split(host, ".")
	if len(parts) >= 2 {
		return parts[len(parts)-2] + "." + parts[len(parts)-1]
	}
	return host
}

// --- Extractors ---

// extractFetchCalls extracts endpoints from fetch() and axios calls.
var reFetchCalls = regexp.MustCompile(
	`(?:fetch|axios)\s*(?:\.\s*(?:get|post|put|delete|patch|head|options))?\s*\(\s*["'` + "`" + `]([^"'` + "`" + `\s]{2,})["'` + "`" + `]`,
)

var reAxiosMethods = regexp.MustCompile(
	`axios\s*\.\s*(get|post|put|delete|patch|head|options)\s*\(\s*["'` + "`" + `]([^"'` + "`" + `\s]{2,})["'` + "`" + `]`,
)

func extractFetchCalls(js string) []endpointMatch {
	var results []endpointMatch
	seen := make(map[string]bool)

	// axios with explicit method
	for _, m := range reAxiosMethods.FindAllStringSubmatch(js, -1) {
		ep := m[2]
		if seen[ep] {
			continue
		}
		seen[ep] = true
		results = append(results, endpointMatch{
			url:        ep,
			method:     strings.ToUpper(m[1]),
			source:     "js_axios",
			confidence: 85,
		})
	}

	// Generic fetch calls
	for _, m := range reFetchCalls.FindAllStringSubmatch(js, -1) {
		ep := m[1]
		if seen[ep] {
			continue
		}
		seen[ep] = true
		results = append(results, endpointMatch{
			url:        ep,
			method:     "",
			source:     "js_fetch",
			confidence: 80,
		})
	}

	return results
}

// extractRouteDefinitions extracts route paths from React Router, Express, and Next.js patterns.
var reRoutePatterns = []*regexp.Regexp{
	// React Router: path: "/...", path="/..."
	regexp.MustCompile(`path\s*[:=]\s*["'](/[^"']+)["']`),
	// Express-style: app.get("/...", ...), router.post("/...", ...)
	regexp.MustCompile(`(?:app|router)\s*\.\s*(?:get|post|put|delete|patch|all|use)\s*\(\s*["'](/[^"']+)["']`),
	// Next.js dynamic routes in chunk manifests
	regexp.MustCompile(`["'](/(?:api|pages?|app)/[^"']+)["']`),
}

func extractRouteDefinitions(js string) []endpointMatch {
	var results []endpointMatch
	seen := make(map[string]bool)

	for _, re := range reRoutePatterns {
		for _, m := range re.FindAllStringSubmatch(js, -1) {
			ep := m[1]
			if seen[ep] {
				continue
			}
			seen[ep] = true
			results = append(results, endpointMatch{
				url:        ep,
				method:     "",
				source:     "route_def",
				confidence: 70,
			})
		}
	}
	return results
}

// extractWebpackChunkRoutes extracts paths from webpack chunk manifests.
var reWebpackPatterns = []*regexp.Regexp{
	// "chunkName": "/path"
	regexp.MustCompile(`["']chunkName["']\s*:\s*["'](/[^"']+)["']`),
	// Webpack chunk map: 123: "/path"
	regexp.MustCompile(`\d+\s*:\s*["'](/[a-zA-Z][^"']{2,})["']`),
	// __webpack_require__ path references
	regexp.MustCompile(`["']\.(/[^"']+\.(?:js|mjs|jsx|ts|tsx))["']`),
}

func extractWebpackChunkRoutes(js string) []endpointMatch {
	var results []endpointMatch
	seen := make(map[string]bool)

	for _, re := range reWebpackPatterns {
		for _, m := range re.FindAllStringSubmatch(js, 100) { // limit per pattern
			ep := m[1]
			if seen[ep] {
				continue
			}
			seen[ep] = true
			results = append(results, endpointMatch{
				url:        ep,
				method:     "",
				source:     "webpack",
				confidence: 50,
			})
		}
	}
	return results
}

// extractAPIBaseURLs extracts base URL definitions from JS.
var reAPIBase = regexp.MustCompile(
	`(?:baseURL|BASE_URL|API_URL|apiEndpoint|API_BASE|api_base|apiUrl|apiBase|API_ENDPOINT|API_HOST)\s*[:=]\s*["'` + "`" + `](https?://[^"'` + "`" + `\s]+|/[^"'` + "`" + `\s]+)["'` + "`" + `]`,
)

func extractAPIBaseURLs(js string) []endpointMatch {
	var results []endpointMatch
	seen := make(map[string]bool)

	for _, m := range reAPIBase.FindAllStringSubmatch(js, -1) {
		ep := m[1]
		if seen[ep] {
			continue
		}
		seen[ep] = true
		results = append(results, endpointMatch{
			url:        ep,
			method:     "",
			source:     "api_base",
			confidence: 90,
		})
	}
	return results
}

// extractGraphQLOps extracts GraphQL query/mutation operation names and endpoints.
var reGraphQLPatterns = []*regexp.Regexp{
	// gql`query ... { or gql`mutation ... {
	regexp.MustCompile("(?:gql|graphql)\\s*`[^`]*?(query|mutation)\\s+(\\w+)"),
	// Inline: query { ... }, mutation { ... }
	regexp.MustCompile(`["']((?:query|mutation)\s+\w+\s*(?:\([^)]*\))?\s*\{)`),
	// GraphQL endpoint references
	regexp.MustCompile(`["'](/graphql[^"']*)["']`),
}

func extractGraphQLOps(js string) []endpointMatch {
	var results []endpointMatch
	seen := make(map[string]bool)

	for _, re := range reGraphQLPatterns {
		for _, m := range re.FindAllStringSubmatch(js, -1) {
			var ep string
			if len(m) > 2 && m[2] != "" {
				// Named operation: generate a synthetic graphql endpoint
				ep = "/graphql"
			} else {
				ep = m[1]
			}
			if seen[ep] {
				continue
			}
			seen[ep] = true
			results = append(results, endpointMatch{
				url:        ep,
				method:     "POST",
				source:     "graphql",
				confidence: 75,
			})
		}
	}
	return results
}

// extractFormActions extracts endpoints from <form action="..."> tags.
var reFormAction = regexp.MustCompile(`<form[^>]*\saction=["']([^"']+)["'][^>]*>`)
var reFormMethod = regexp.MustCompile(`<form[^>]*\smethod=["']([^"']+)["'][^>]*\saction=["']([^"']+)["']|<form[^>]*\saction=["']([^"']+)["'][^>]*\smethod=["']([^"']+)["']`)

func extractFormActions(html string) []endpointMatch {
	var results []endpointMatch
	seen := make(map[string]bool)

	for _, m := range reFormMethod.FindAllStringSubmatch(html, -1) {
		var method, ep string
		if m[1] != "" {
			method = strings.ToUpper(m[1])
			ep = m[2]
		} else {
			ep = m[3]
			method = strings.ToUpper(m[4])
		}
		if seen[ep] {
			continue
		}
		seen[ep] = true
		results = append(results, endpointMatch{
			url:        ep,
			method:     method,
			source:     "html_form",
			confidence: 95,
		})
	}

	// Also catch forms without explicit method (default GET)
	for _, m := range reFormAction.FindAllStringSubmatch(html, -1) {
		ep := m[1]
		if seen[ep] {
			continue
		}
		seen[ep] = true
		results = append(results, endpointMatch{
			url:        ep,
			method:     "GET",
			source:     "html_form",
			confidence: 95,
		})
	}

	return results
}

// extractDataAttributes extracts URLs from data-url, data-action, data-endpoint, data-href attributes.
var reDataAttrs = regexp.MustCompile(`data-(?:url|action|endpoint|href|api|src)\s*=\s*["']([^"']+)["']`)

func extractDataAttributes(html string) []endpointMatch {
	var results []endpointMatch
	seen := make(map[string]bool)

	for _, m := range reDataAttrs.FindAllStringSubmatch(html, -1) {
		ep := m[1]
		if seen[ep] {
			continue
		}
		seen[ep] = true
		results = append(results, endpointMatch{
			url:        ep,
			method:     "",
			source:     "data_attr",
			confidence: 80,
		})
	}
	return results
}

// extractSourceMapPaths extracts source map file paths from JS files.
var reSourceMap = regexp.MustCompile(`//[#@]\s*sourceMappingURL=(\S+)`)

func extractSourceMapPaths(js string) []endpointMatch {
	var results []endpointMatch
	seen := make(map[string]bool)

	for _, m := range reSourceMap.FindAllStringSubmatch(js, -1) {
		ep := m[1]
		// Skip data: URIs
		if strings.HasPrefix(ep, "data:") {
			continue
		}
		if seen[ep] {
			continue
		}
		seen[ep] = true
		results = append(results, endpointMatch{
			url:        ep,
			method:     "",
			source:     "source_map",
			confidence: 60,
		})
	}
	return results
}

// --- Next.js Extraction ---

// nextDataPayload holds parsed __NEXT_DATA__ fields.
type nextDataPayload struct {
	BuildID   string         `json:"buildId"`
	Page      string         `json:"page"`
	Query     map[string]any `json:"query"`
	Props     map[string]any `json:"props"`
	RuntimeConfig map[string]any `json:"runtimeConfig"`
}

// toEndpoints converts __NEXT_DATA__ fields to endpoint matches.
func (nd *nextDataPayload) toEndpoints() []endpointMatch {
	var results []endpointMatch

	// The current page is a route
	if nd.Page != "" && nd.Page != "/" {
		results = append(results, endpointMatch{
			url:        nd.Page,
			source:     "next_data",
			confidence: 95,
		})
	}

	// Extract API routes and URLs from props (recursive)
	for _, v := range extractURLsFromJSON(nd.Props) {
		results = append(results, endpointMatch{
			url:        v,
			source:     "next_data",
			confidence: 75,
		})
	}

	// Extract from runtimeConfig (often has API base URLs)
	for _, v := range extractURLsFromJSON(nd.RuntimeConfig) {
		results = append(results, endpointMatch{
			url:        v,
			source:     "next_data",
			confidence: 85,
		})
	}

	return results
}

// reNextDataScript matches <script id="__NEXT_DATA__" ...>{...}</script>
var reNextDataScript = regexp.MustCompile(`<script\s+id="__NEXT_DATA__"[^>]*>(.*?)</script>`)

// reNextDataWindow matches window.__NEXT_DATA__={...}
var reNextDataWindow = regexp.MustCompile(`__NEXT_DATA__\s*=\s*(\{.*?\})\s*[;<]`)

// extractNextData parses __NEXT_DATA__ JSON from HTML.
func extractNextData(html string) *nextDataPayload {
	var jsonStr string

	// Try <script id="__NEXT_DATA__">
	if m := reNextDataScript.FindStringSubmatch(html); m != nil {
		jsonStr = m[1]
	} else if m := reNextDataWindow.FindStringSubmatch(html); m != nil {
		jsonStr = m[1]
	}

	if jsonStr == "" {
		return nil
	}

	var nd nextDataPayload
	if err := json.Unmarshal([]byte(jsonStr), &nd); err != nil {
		return nil
	}

	return &nd
}

// extractURLsFromJSON recursively extracts path-like and URL-like strings from a JSON structure.
func extractURLsFromJSON(data map[string]any) []string {
	var results []string
	seen := make(map[string]bool)

	var walk func(v any)
	walk = func(v any) {
		switch val := v.(type) {
		case string:
			if isAPILikePath(val) && !seen[val] {
				seen[val] = true
				results = append(results, val)
			}
		case map[string]any:
			for _, child := range val {
				walk(child)
			}
		case []any:
			for _, child := range val {
				walk(child)
			}
		}
	}

	if data != nil {
		walk(data)
	}
	return results
}

// isAPILikePath returns true if a string looks like an API path or internal URL.
func isAPILikePath(s string) bool {
	if len(s) < 4 || strings.ContainsRune(s, ' ') {
		return false
	}
	// Full URL
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		// Skip common external URLs
		lower := strings.ToLower(s)
		for _, ext := range externalDomains {
			if strings.Contains(lower, ext) {
				return false
			}
		}
		return true
	}
	// Path starting with /
	if strings.HasPrefix(s, "/") && len(s) > 1 {
		// Skip static assets
		return isValidStringLiteral(s)
	}
	// API keyword paths
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "api/") || strings.HasPrefix(lower, "v1/") || strings.HasPrefix(lower, "v2/") || strings.HasPrefix(lower, "graphql")
}

// reBuildManifestRoutes matches route keys in _buildManifest.js
// Format: self.__BUILD_MANIFEST={"/":["chunks/..."],"/about":["chunks/..."],"/api/users":["chunks/..."]}
// Or: "/dashboard":[...], "/settings":[...] in the JS object
var reBuildManifestRoutes = regexp.MustCompile(`"(/[^"]*)":\s*\[`)

// fetchBuildManifest fetches /_next/static/{buildId}/_buildManifest.js and extracts all page routes.
func (s *StaticAnalysisRunner) fetchBuildManifest(ctx context.Context, client *httpkit.Client, baseURL *url.URL, buildID string, authSessions []*httpkit.AuthSession) []endpointMatch {
	manifestURL := fmt.Sprintf("%s://%s/_next/static/%s/_buildManifest.js", baseURL.Scheme, baseURL.Host, buildID)

	body, err := s.fetchBody(ctx, client, manifestURL, maxJSBodyLen, authSessions)
	if err != nil {
		return nil
	}

	return parseBuildManifest(body)
}

// parseBuildManifest extracts routes from a _buildManifest.js body.
func parseBuildManifest(body string) []endpointMatch {
	matches := reBuildManifestRoutes.FindAllStringSubmatch(body, -1)
	var results []endpointMatch
	seen := make(map[string]bool)

	for _, m := range matches {
		route := m[1]
		if route == "/" || seen[route] {
			continue
		}
		// Skip Next.js internal routes
		if strings.HasPrefix(route, "/_") {
			continue
		}
		seen[route] = true
		results = append(results, endpointMatch{
			url:        route,
			source:     "next_manifest",
			confidence: 95, // very high — these are actual app routes
		})
	}
	return results
}

// --- Source Map Reconstruction ---

// extractSourceMapURL finds the sourceMappingURL reference in JS content.
func extractSourceMapURL(js string) string {
	m := reSourceMap.FindStringSubmatch(js)
	if m == nil {
		return ""
	}
	ref := m[1]
	if strings.HasPrefix(ref, "data:") {
		return ""
	}
	return ref
}

// resolveSourceMapURL resolves a source map URL relative to the JS file URL.
func resolveSourceMapURL(mapRef, jsURL string) string {
	// Absolute URL
	if strings.HasPrefix(mapRef, "http://") || strings.HasPrefix(mapRef, "https://") {
		return mapRef
	}
	// Relative: resolve against JS file URL
	parsed, err := url.Parse(jsURL)
	if err != nil {
		return mapRef
	}
	ref, err := url.Parse(mapRef)
	if err != nil {
		return mapRef
	}
	return parsed.ResolveReference(ref).String()
}

// sourceMapJSON represents the structure of a .js.map file.
type sourceMapJSON struct {
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
}

// fetchAndParseSourceMap fetches a .js.map file, parses it, and returns:
// - corpus: all reconstructed source files joined together
// - sourceFiles: list of source file paths (for route extraction)
func (s *StaticAnalysisRunner) fetchAndParseSourceMap(ctx context.Context, client *httpkit.Client, mapURL string, authSessions []*httpkit.AuthSession) (string, []string, error) {
	body, err := s.fetchBody(ctx, client, mapURL, maxSourceMapLen, authSessions)
	if err != nil {
		return "", nil, err
	}

	var sm sourceMapJSON
	if err := json.Unmarshal([]byte(body), &sm); err != nil {
		return "", nil, fmt.Errorf("parsing source map: %w", err)
	}

	// Reconstruct corpus from sourcesContent
	var parts []string
	for i, content := range sm.SourcesContent {
		if content == "" {
			continue
		}
		var label string
		if i < len(sm.Sources) {
			label = sm.Sources[i]
		}
		parts = append(parts, fmt.Sprintf("// === Source: %s ===\n%s", label, content))
	}

	// Filter source paths (remove node_modules, webpack internals)
	var sourceFiles []string
	for _, src := range sm.Sources {
		cleaned := cleanSourcePath(src)
		if cleaned == "" {
			continue
		}
		sourceFiles = append(sourceFiles, cleaned)
	}

	return strings.Join(parts, "\n\n"), sourceFiles, nil
}

// cleanSourcePath strips webpack prefixes and filters out non-app sources.
func cleanSourcePath(src string) string {
	// Strip webpack:// and similar prefixes
	src = strings.TrimPrefix(src, "webpack:///")
	src = strings.TrimPrefix(src, "webpack://")
	src = strings.TrimPrefix(src, "webpack-internal:///")
	src = strings.TrimPrefix(src, "webpack-internal://")
	src = strings.TrimPrefix(src, "./")
	src = strings.TrimPrefix(src, "../")
	src = strings.TrimPrefix(src, "/")

	// Skip non-application sources
	lower := strings.ToLower(src)
	if strings.Contains(lower, "node_modules/") ||
		strings.Contains(lower, "__webpack/") ||
		strings.HasPrefix(lower, "webpack/") ||
		strings.HasPrefix(lower, "(webpack)/") ||
		lower == "" {
		return ""
	}

	return src
}

// routesFromSourcePaths derives URL routes from source file paths.
// E.g., "pages/api/users.ts" → "/api/users", "src/routes/dashboard.tsx" → "/dashboard"
func routesFromSourcePaths(sourceFiles []string) []endpointMatch {
	var results []endpointMatch
	seen := make(map[string]bool)

	for _, src := range sourceFiles {
		route := sourcePathToRoute(src)
		if route == "" || seen[route] {
			continue
		}
		seen[route] = true
		results = append(results, endpointMatch{
			url:        route,
			method:     "",
			source:     "source_map_route",
			confidence: 65,
		})
	}
	return results
}

// sourcePathToRoute converts a source file path to a URL route.
func sourcePathToRoute(src string) string {
	// Next.js: pages/api/users.ts → /api/users
	// Next.js: app/dashboard/page.tsx → /dashboard
	// Generic: src/routes/login.tsx → /login

	// Try known patterns
	patterns := []struct {
		prefix string
		strip  bool // strip "page" suffix for App Router
	}{
		{"pages/", false},
		{"app/", true},
		{"src/pages/", false},
		{"src/routes/", false},
		{"src/views/", false},
	}

	for _, p := range patterns {
		idx := strings.Index(src, p.prefix)
		if idx == -1 {
			continue
		}
		route := src[idx+len(p.prefix):]

		// Remove file extension
		ext := filepath.Ext(route)
		if ext != "" {
			route = route[:len(route)-len(ext)]
		}

		// Remove index/page suffixes — these map to the directory root
		route = strings.TrimSuffix(route, "/index")
		route = strings.TrimSuffix(route, "/page")
		if route == "index" || route == "page" {
			return "" // root index → skip
		}

		// Skip _app, _document, _error (Next.js internal)
		base := filepath.Base(route)
		if strings.HasPrefix(base, "_") {
			return ""
		}

		// Clean up and add leading slash
		route = "/" + route
		route = strings.ReplaceAll(route, "//", "/")

		if route == "/" {
			return ""
		}
		return route
	}

	return ""
}

// --- String Literal Extraction ---

// reStringPath matches quoted strings that look like URL paths.
var reStringPath = regexp.MustCompile(`["'](/[a-zA-Z][a-zA-Z0-9/_\-.]{2,100})["']`)

// reStringURL matches quoted full HTTP/HTTPS URLs.
var reStringURL = regexp.MustCompile(`["'](https?://[^"'\s]{5,200})["']`)

// reStringAPI matches quoted strings starting with common API keywords.
var reStringAPI = regexp.MustCompile(`["']((?:api|v[0-9]|rest|graphql|auth|oauth|admin|login|logout|register|signup|profile|settings|account|users?|posts?|comments?|search|upload|download|webhook|callback|notify|status|health)/[a-zA-Z0-9/_\-.]+)["']`)

// Asset extensions to skip in string literal extraction.
var assetExtensions = map[string]bool{
	".js": true, ".mjs": true, ".jsx": true, ".ts": true, ".tsx": true,
	".css": true, ".scss": true, ".less": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".ico": true, ".webp": true, ".avif": true,
	".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".otf": true,
	".map": true,
	".mp3": true, ".mp4": true, ".webm": true,
}

// Framework paths to skip.
var frameworkPrefixes = []string{
	"/_next/", "/__webpack/", "/node_modules/", "/static/chunks/",
	"/static/css/", "/static/media/", "/_buildManifest", "/_ssgManifest",
	"/webpack", "/favicon", "/manifest",
}

// reWebpackHash detects paths ending in hex hashes (e.g. /abc1234def5678).
var reWebpackHash = regexp.MustCompile(`/[a-f0-9]{8,}$`)

func extractStringLiterals(js string) []endpointMatch {
	var results []endpointMatch
	seen := make(map[string]bool)

	addMatch := func(ep string, confidence int) {
		if seen[ep] || len(results) >= maxStringLiteral {
			return
		}
		if !isValidStringLiteral(ep) {
			return
		}
		seen[ep] = true
		results = append(results, endpointMatch{
			url:        ep,
			source:     "string_literal",
			confidence: confidence,
		})
	}

	// Path-like strings: "/api/v1/users"
	for _, m := range reStringPath.FindAllStringSubmatch(js, -1) {
		addMatch(m[1], 50)
	}

	// Full URL strings: "https://api.example.com/v1"
	for _, m := range reStringURL.FindAllStringSubmatch(js, -1) {
		addMatch(m[1], 55)
	}

	// API keyword paths: "api/v2/products"
	for _, m := range reStringAPI.FindAllStringSubmatch(js, -1) {
		addMatch(m[1], 45)
	}

	return results
}

// isValidStringLiteral filters out noise from string literal extraction.
func isValidStringLiteral(s string) bool {
	// Too short
	if len(s) < 4 {
		return false
	}

	// Contains spaces (not a path)
	if strings.ContainsRune(s, ' ') {
		return false
	}
	// Dynamic template placeholders (e.g., ${id}, {{id}}) are not concrete routes.
	if isTemplateOrPlaceholderString(s) {
		return false
	}

	// Skip asset extensions
	lower := strings.ToLower(s)
	dotIdx := strings.LastIndexByte(lower, '.')
	if dotIdx != -1 {
		ext := lower[dotIdx:]
		if assetExtensions[ext] {
			return false
		}
	}

	// Skip framework internal paths
	for _, prefix := range frameworkPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}

	// Skip webpack hash paths
	if reWebpackHash.MatchString(lower) {
		return false
	}

	return true
}

func isTemplateOrPlaceholderString(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "${") ||
		strings.Contains(lower, "{{") ||
		strings.Contains(lower, "}}") ||
		strings.Contains(lower, "%7b") ||
		strings.Contains(lower, "%7d")
}

func isLowSignalPath(s string) bool {
	if !strings.HasPrefix(s, "/") {
		return false
	}
	trim := strings.TrimPrefix(s, "/")
	if trim == "" {
		return true
	}
	parts := strings.Split(trim, "/")
	if len(parts) == 0 {
		return true
	}
	for _, p := range parts {
		if p == "" {
			continue
		}
		// Treat dynamic segments as potentially valid.
		if strings.HasPrefix(p, ":") || strings.HasPrefix(p, "[") {
			return false
		}
		if len(p) > 1 {
			return false
		}
	}
	return true
}

// --- Secret Detection ---

type secretPattern struct {
	name     string
	re       *regexp.Regexp
	severity models.Severity
	category string // "secret", "internal_url", "auth_storage", "debug"
}

var secretPatterns = []secretPattern{
	// API keys and secrets
	{name: "AWS Access Key", re: regexp.MustCompile(`AKIA[0-9A-Z]{16}`), severity: models.SeverityCritical, category: "secret"},
	{name: "JWT Token", re: regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,}\.[A-Za-z0-9._-]{10,}`), severity: models.SeverityHigh, category: "secret"},
	{name: "Bearer Token", re: regexp.MustCompile(`[Bb]earer\s+[A-Za-z0-9\-._~+/]{20,}=*`), severity: models.SeverityHigh, category: "secret"},
	{name: "Stripe Secret Key", re: regexp.MustCompile(`sk_live_[A-Za-z0-9]{20,}`), severity: models.SeverityCritical, category: "secret"},
	{name: "Stripe Publishable Key", re: regexp.MustCompile(`pk_live_[A-Za-z0-9]{20,}`), severity: models.SeverityLow, category: "secret"},
	{name: "Generic Secret", re: regexp.MustCompile(`(?:api_key|secret_key|client_secret|private_key|access_key|auth_token|jwt_secret|api_secret)\s*[:=]\s*["']([^"']{8,})["']`), severity: models.SeverityHigh, category: "secret"},
	{name: "Private Key Block", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----`), severity: models.SeverityCritical, category: "secret"},

	// Internal URLs
	{name: "Localhost URL", re: regexp.MustCompile(`https?://localhost[:/][^"'\s]{2,}`), severity: models.SeverityMedium, category: "internal_url"},
	{name: "Internal Service URL", re: regexp.MustCompile(`https?://(?:internal|staging|dev|test|local|debug)(?:[.:/-]|$)[^"'\s]*`), severity: models.SeverityMedium, category: "internal_url"},
	{name: "IP Address URL", re: regexp.MustCompile(`https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}[^"'\s]*`), severity: models.SeverityMedium, category: "internal_url"},

	// Auth storage patterns
	{name: "localStorage Auth", re: regexp.MustCompile(`localStorage\.setItem\s*\(\s*["'](?:token|auth|session|jwt|access_token|refresh_token|id_token)[^)]*\)`), severity: models.SeverityMedium, category: "auth_storage"},
	{name: "sessionStorage Auth", re: regexp.MustCompile(`sessionStorage\.setItem\s*\(\s*["'](?:token|auth|session|jwt)[^)]*\)`), severity: models.SeverityMedium, category: "auth_storage"},
	{name: "Cookie Assignment", re: regexp.MustCompile(`document\.cookie\s*=\s*["'][^"']*(?:token|session|auth)[^"']*["']`), severity: models.SeverityMedium, category: "auth_storage"},
	{name: "CORS Credentials Include", re: regexp.MustCompile(`credentials\s*:\s*["']include["']`), severity: models.SeverityLow, category: "auth_storage"},

	// Debug artifacts
	{name: "Console Log Sensitive", re: regexp.MustCompile(`console\.log\s*\([^)]*(?:token|password|secret|key|auth|credential|session)[^)]*\)`), severity: models.SeverityMedium, category: "debug"},
	{name: "Debugger Statement", re: regexp.MustCompile(`\bdebugger\s*;`), severity: models.SeverityLow, category: "debug"},
}

// extractSecretsFromJS scans JS/HTML content for secrets and emits them via sink.
// Returns the number of secrets emitted (for caller-side diagnostics).
func extractSecretsFromJS(ctx context.Context, sink engine.ResultSink, content, sourceURL string) int {
	seen := make(map[string]bool)
	emitted := 0

	for _, sp := range secretPatterns {
		matches := sp.re.FindAllString(content, 10) // cap at 10 per pattern per file
		for _, match := range matches {
			// Dedup by pattern+match value
			key := sp.name + ":" + match
			if seen[key] {
				continue
			}
			seen[key] = true

			// Hard cap to avoid runaway matches (e.g., accidental regex that eats whole file),
			// but keep full JWTs, private keys, and long tokens intact.
			value := match
			if len(value) > 8192 {
				value = value[:8192] + "...[truncated]"
			}

			ctxStr := fmt.Sprintf("[%s] Found in %s", sp.category, sourceURL)
			sink.AddSecret(ctx, &models.Secret{
				SourceURL:  sourceURL,
				SecretType: sp.name,
				Value:      value,
				Context:    &ctxStr,
				Source:     "static-analysis",
				Severity:   sp.severity,
			})
			emitted++
		}
	}
	return emitted
}

// interestingExternalProviders lists third-party SaaS hosts worth capturing
// when static-analysis finds them in JS/HTML. Host match is a suffix check
// (so "supabase.co" matches "xyz.supabase.co"). Order matters: the first match
// wins, so put more specific entries first.
var interestingExternalProviders = []struct {
	host     string
	provider string
}{
	// BaaS / DB-as-a-service — frequently carry anon/JWT keys in the JS
	{"supabase.co", "supabase"},
	{"supabase.in", "supabase"},
	{"firebaseio.com", "firebase"},
	{"firebaseapp.com", "firebase"},
	{"firebasedatabase.app", "firebase"},
	{"cloudfunctions.net", "firebase"},
	{"hasura.app", "hasura"},
	{"hasura.io", "hasura"},
	{"mongodb.net", "mongodb-atlas"},
	{"planetscale.sh", "planetscale"},
	{"fauna.com", "faunadb"},

	// Auth providers
	{"auth0.com", "auth0"},
	{"okta.com", "okta"},
	{"oktapreview.com", "okta"},
	{"clerk.accounts.dev", "clerk"},
	{"clerk.dev", "clerk"},
	{"magic.link", "magic"},
	{"stytch.com", "stytch"},

	// Payment / billing APIs
	{"api.stripe.com", "stripe"},
	{"checkout.stripe.com", "stripe"},
	{"paddle.com", "paddle"},
	{"chargebee.com", "chargebee"},
	{"lemonsqueezy.com", "lemonsqueezy"},

	// Communication / email
	{"api.twilio.com", "twilio"},
	{"api.sendgrid.com", "sendgrid"},
	{"api.mailgun.net", "mailgun"},
	{"api.postmarkapp.com", "postmark"},
	{"api.resend.com", "resend"},

	// Analytics / feature flags that expose API endpoints
	{"api.segment.io", "segment"},
	{"api.amplitude.com", "amplitude"},
	{"api.posthog.com", "posthog"},
	{"api.launchdarkly.com", "launchdarkly"},
	{"app.launchdarkly.com", "launchdarkly"},
	{"growthbook.io", "growthbook"},

	// Search / content / CMS
	{"algolia.net", "algolia"},
	{"algolianet.com", "algolia"},
	{"typesense.net", "typesense"},
	{"meilisearch.com", "meilisearch"},
	{"sanity.io", "sanity"},
	{"contentful.com", "contentful"},
	{"ctfassets.net", "contentful"},
	{"builder.io", "builder-io"},
	{"strapi.io", "strapi"},
	{"prismic.io", "prismic"},

	// AWS services (S3, Lambda URL, CloudFront, API Gateway)
	{"s3.amazonaws.com", "aws-s3"},
	{"s3-website", "aws-s3"},
	{"execute-api", "aws-apigw"},
	{"lambda-url", "aws-lambda"},
	{"cloudfront.net", "aws-cloudfront"},
	{"amazonaws.com", "aws"}, // generic fallback for other AWS services

	// GCP / Azure
	{"appspot.com", "gcp-appspot"},
	{"run.app", "gcp-cloudrun"},
	{"azurewebsites.net", "azure-webapp"},
	{"azurestaticapps.net", "azure-static"},
	{"blob.core.windows.net", "azure-blob"},

	// PaaS / hosting
	{"vercel.app", "vercel"},
	{"netlify.app", "netlify"},
	{"netlify.com", "netlify"},
	{"herokuapp.com", "heroku"},
	{"fly.dev", "fly-io"},
	{"railway.app", "railway"},
	{"render.com", "render"},
	{"ngrok.io", "ngrok"},
	{"ngrok-free.app", "ngrok"},

	// Dev / git / CI
	{"api.github.com", "github-api"},
	{"raw.githubusercontent.com", "github-raw"},
	{"api.gitlab.com", "gitlab-api"},
	{"api.bitbucket.org", "bitbucket-api"},

	// Other recon-relevant APIs
	{"slack.com/api", "slack-api"},
	{"hooks.slack.com", "slack-webhook"},
	{"discord.com/api", "discord-api"},
	{"discordapp.com/api", "discord-api"},
	{"api.notion.com", "notion"},
	{"api.airtable.com", "airtable"},
	{"api.typeform.com", "typeform"},
	{"api.hubapi.com", "hubspot"},
	{"api.intercom.io", "intercom"},

	// Maps / geo (may expose API keys)
	{"maps.googleapis.com", "google-maps"},
	{"api.mapbox.com", "mapbox"},
}

// knownNoiseDomains are pure assets/tracking to *always* skip even in
// capture_all_external mode. Kept narrow — only obvious noise.
var knownNoiseDomains = []string{
	"google-analytics.com", "googletagmanager.com", "googlesyndication.com",
	"doubleclick.net", "gstatic.com", "fonts.googleapis.com", "fonts.gstatic.com",
	"jsdelivr.net", "unpkg.com", "jquery.com", "bootstrapcdn.com",
	"fontawesome.com", "use.typekit.net",
	"hotjar.com", "mouseflow.com", "fullstory.com", "logrocket.com",
	"sentry.io", "bugsnag.com", "newrelic.com", "datadoghq.com",
	"facebook.net", "fbcdn.net", "twimg.com", "ytimg.com",
	"cdnjs.cloudflare.com", "cdn.jsdelivr.net",
}

// classifyURLKind bucketises an internal URL into "page", "asset", or "endpoint"
// so downstream tools (and the UI) can iterate on each category independently.
//
//   - asset:    JS/CSS/images/fonts/media — things that are fetched but not navigated.
//                Also: anything under /_next/static/, /static/, /assets/, /dist/, /build/.
//   - endpoint: API surfaces. Path contains /api/, /rest/, /graphql, /v1/, /v2/, /rpc/
//                OR the match was extracted from a fetch()/axios()/XHR call (m.source
//                tells us this) OR it ends in .json.
//   - page:     everything else. Frontend routes: /, /login, /dashboard, /admin, etc.
//
// Hints from the extractor (matchSource) take precedence over URL-shape heuristics
// because something like `/users` from a fetch() is clearly an endpoint even though
// the path alone wouldn't reveal it.
func classifyURLKind(rawURL, matchSource string) string {
	switch matchSource {
	case "js_fetch", "js_axios", "graphql", "api_base":
		return "endpoint"
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "page"
	}
	path := strings.ToLower(parsed.Path)

	// Asset extensions
	if idx := strings.LastIndex(path, "."); idx != -1 {
		ext := path[idx:]
		switch ext {
		case ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx",
			".css", ".scss", ".less",
			".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp",
			".woff", ".woff2", ".ttf", ".eot", ".otf",
			".mp3", ".mp4", ".webm", ".ogg", ".wav",
			".pdf", ".zip", ".tar", ".gz",
			".map", ".wasm":
			return "asset"
		case ".json":
			// .json is usually API output; but build manifests under /_next/static/ are assets
			if strings.Contains(path, "/_next/static/") || strings.Contains(path, "/static/") {
				return "asset"
			}
			return "endpoint"
		}
	}

	// Path prefix heuristics
	if strings.HasPrefix(path, "/_next/static/") ||
		strings.HasPrefix(path, "/static/") ||
		strings.HasPrefix(path, "/assets/") ||
		strings.HasPrefix(path, "/dist/") ||
		strings.HasPrefix(path, "/build/") ||
		strings.HasPrefix(path, "/public/") {
		return "asset"
	}

	if strings.Contains(path, "/api/") ||
		strings.Contains(path, "/rest/") ||
		strings.HasPrefix(path, "/graphql") ||
		strings.Contains(path, "/graphql/") ||
		strings.Contains(path, "/rpc/") ||
		strings.Contains(path, "/v1/") ||
		strings.Contains(path, "/v2/") ||
		strings.Contains(path, "/v3/") {
		return "endpoint"
	}

	return "page"
}

// classifyExternalProvider returns the provider slug and true if the URL's host
// matches a known interesting SaaS provider (Option A whitelist).
func classifyExternalProvider(rawURL string) (string, bool) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", false
	}
	host := strings.ToLower(parsed.Hostname())
	pathed := host + parsed.Path // for matches like "slack.com/api"
	for _, p := range interestingExternalProviders {
		if strings.Contains(pathed, p.host) || strings.HasSuffix(host, p.host) || host == p.host {
			return p.provider, true
		}
	}
	return "", false
}

// isKnownNoiseDomain is the safety net for fallback B (capture_all_external): skip
// CDNs, analytics, and font/asset hosts even when capturing everything external.
func isKnownNoiseDomain(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	host := strings.ToLower(parsed.Hostname())
	for _, n := range knownNoiseDomains {
		if host == n || strings.HasSuffix(host, "."+n) {
			return true
		}
	}
	return false
}
