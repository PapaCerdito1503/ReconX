// Package classify provides a pure, data-driven URL classifier that the
// engine sink calls when persisting discovered URLs. It receives all signals
// available at write time (URL string, source tool, HTTP response metadata,
// and DB-derived flags from associated rows) and returns one of four kinds:
// "page", "asset", "endpoint", or "external".
package classify

import (
	"net/url"
	"strings"
)

// URLSignals groups every piece of information the classifier can consume.
// Fields that are not available (e.g. HasForms when no form scan ran yet)
// should be left at their zero value.
type URLSignals struct {
	URL         string
	Source      string
	ContentType string // HTTP Content-Type of the response
	StatusCode  int    // HTTP status code (0 = unknown)
	HasForms    bool   // true if html_forms rows exist for this URL
	HasSchemas  bool   // true if endpoint_schemas rows exist for this URL
	HasParams   bool   // true if parameters rows exist for this URL
}

// assetExts is the set of file extensions that unambiguously identify static
// assets. Checked against the lowercased path extension (including the dot).
var assetExts = map[string]bool{
	".js":    true,
	".mjs":   true,
	".cjs":   true,
	".css":   true,
	".scss":  true,
	".png":   true,
	".jpg":   true,
	".jpeg":  true,
	".gif":   true,
	".svg":   true,
	".webp":  true,
	".ico":   true,
	".woff":  true,
	".woff2": true,
	".ttf":   true,
	".eot":   true,
	".otf":   true,
	".mp3":   true,
	".mp4":   true,
	".webm":  true,
	".pdf":   true,
	".map":   true,
	".wasm":  true,
}

// assetPrefixes are path prefixes that identify static-asset directories.
var assetPrefixes = []string{
	"/_next/static/",
	"/static/",
	"/assets/",
	"/dist/",
	"/build/",
}

// serverSideExts are extensions that identify server-side scripts (endpoints).
var serverSideExts = map[string]bool{
	".php":    true,
	".asp":    true,
	".aspx":   true,
	".jsp":    true,
	".do":     true,
	".action": true,
	".cgi":    true,
	".pl":     true,
}

// endpointPathPatterns are substrings in URL paths that indicate API routes.
var endpointPathPatterns = []string{
	"/api/",
	"/rest/",
	"/graphql",
	"/rpc/",
	"/v1/",
	"/v2/",
	"/v3/",
}

// Classify returns the URL kind for the given signals.
// Rules are evaluated in priority order; first match wins.
//
//  1. source starts with "ext:"                                  → "external"
//  2. Asset file extension                                       → "asset"
//  3. Asset path prefix                                          → "asset"
//  4. HasForms || HasSchemas || HasParams                        → "endpoint"
//  5. Server-side script extension (.php/.asp/…)                → "endpoint"
//  6. API path pattern (/api/, /graphql, …)                     → "endpoint"
//  7. URL has query parameters                                   → "endpoint"
//  8. ContentType is application/json or application/xml        → "endpoint"
//  9. StatusCode 401/403 AND ContentType is NOT text/html       → "endpoint"
//  10. Default                                                   → "page"
func Classify(s URLSignals) string {
	// Rule 1: external source
	if strings.HasPrefix(s.Source, "ext:") {
		return "external"
	}

	// Parse the URL to extract path and query
	rawPath, hasQuery := parsedPathAndQuery(s.URL)
	pathLower := strings.ToLower(rawPath)

	// Extension (last segment after last dot, including the dot)
	ext := pathExt(pathLower)

	// Rule 2: asset extension
	if assetExts[ext] {
		return "asset"
	}

	// Rule 3: asset path prefix
	for _, prefix := range assetPrefixes {
		if strings.HasPrefix(pathLower, prefix) {
			return "asset"
		}
	}

	// Rule 4: data-driven signals
	if s.HasForms || s.HasSchemas || s.HasParams {
		return "endpoint"
	}

	// Rule 5: server-side script extension
	if serverSideExts[ext] {
		return "endpoint"
	}

	// Rule 6: API path patterns
	for _, pattern := range endpointPathPatterns {
		if strings.Contains(pathLower, pattern) {
			return "endpoint"
		}
	}

	// Rule 7: URL has query parameters (at least one key= pair)
	if hasQuery {
		return "endpoint"
	}

	// Rule 8: JSON or XML content type
	ct := strings.ToLower(s.ContentType)
	if strings.HasPrefix(ct, "application/json") || strings.HasPrefix(ct, "application/xml") {
		return "endpoint"
	}

	// Rule 9: 401/403 without HTML content type → protected API
	if (s.StatusCode == 401 || s.StatusCode == 403) && !strings.HasPrefix(ct, "text/html") {
		return "endpoint"
	}

	return "page"
}

// parsedPathAndQuery returns the lowercased path and whether the URL has at
// least one query parameter with a value (key=). Falls back to treating the
// raw URL as the path on parse error.
func parsedPathAndQuery(rawURL string) (path string, hasQuery bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL, false
	}
	path = u.Path
	// hasQuery: the RawQuery must have at least one "key=" (not a bare fragment)
	if u.RawQuery != "" && strings.Contains(u.RawQuery, "=") {
		hasQuery = true
	}
	return path, hasQuery
}

// pathExt returns the file extension of the last path segment (e.g. ".js"),
// or an empty string if there is none. Input should already be lowercased.
func pathExt(pathLower string) string {
	// Find the last segment (after the last slash)
	seg := pathLower
	if idx := strings.LastIndex(pathLower, "/"); idx >= 0 {
		seg = pathLower[idx+1:]
	}
	if idx := strings.LastIndex(seg, "."); idx >= 0 {
		return seg[idx:]
	}
	return ""
}
