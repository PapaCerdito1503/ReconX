package phase5

import (
	"context"
	"regexp"
	"strings"

	"reconx/internal/engine"
	"reconx/internal/models"
)

// emitEndpointSchemas runs the extractor over `js` and sends each discovered
// schema to the sink. Returns the number emitted (for summary logging).
// Dedups locally by (url, method, body_keys_str) so one JS file with the same
// call pattern in 3 places only emits once.
func emitEndpointSchemas(ctx context.Context, sink engine.ResultSink, js, sourceJSURL string) int {
	schemas := extractEndpointSchemas(js, sourceJSURL)
	seen := make(map[string]bool, len(schemas))
	count := 0
	for i := range schemas {
		s := &schemas[i]
		bodyFP := ""
		if keys, ok := s.BodyKeys.([]string); ok {
			bodyFP = strings.Join(keys, ",")
		}
		key := s.URL + "|" + s.Method + "|" + bodyFP + "|" + s.Framework
		if seen[key] {
			continue
		}
		seen[key] = true
		if err := sink.AddEndpointSchema(ctx, s); err == nil {
			count++
		}
	}
	return count
}

// extractEndpointSchemas scans a JS body for fetch/axios call sites and captures
// the request shape each one expects: method, body keys, query params, headers.
// Source tag in matches identifies which pattern hit (js_fetch / js_axios).
//
// Strategy: use regex to anchor the call site + URL literal, then advance past
// the URL argument and call findBalancedObject to isolate the options object.
// Within that object we reuse the same parser as extractObjectLiteralKeys to
// pull top-level keys and a couple of small regex helpers to resolve specific
// values (method string, nested body/headers objects, JSON.stringify wrappers).
//
// This is deliberately shallow — we don't follow variable bindings. If the body
// is `body: payload` where `payload` is defined elsewhere, we record that a
// body exists but leave body_keys empty. The confidence score reflects this.
func extractEndpointSchemas(js, sourceJSURL string) []models.EndpointSchema {
	var out []models.EndpointSchema
	out = append(out, extractFetchSchemas(js, sourceJSURL)...)
	out = append(out, extractAxiosExplicitSchemas(js, sourceJSURL)...)
	out = append(out, extractAxiosConfigSchemas(js, sourceJSURL)...)
	out = append(out, extractGraphQLSchemas(js, sourceJSURL)...)
	out = append(out, extractRTKQuerySchemas(js, sourceJSURL)...)
	out = append(out, extractTRPCSchemas(js, sourceJSURL)...)
	return out
}

// The leading class `(^|[^A-Za-z0-9_$.])` is a manual word-boundary that also
// excludes dot-prefixed identifiers. This prevents matches on identifiers like
// `prefetch(...)` (Next.js Link prefetch), `refetch(...)` (React Query),
// `hasFetched(...)`, `someObj.fetch(...)`, etc.
//
// URL capture groups accept quotes OR backticks. Backtick URLs (template
// literals with ${...}) are the common shape for parameterized routes — we
// capture the raw content and normalize later via normalizeTemplatePath so
// `/api/users/${id}` becomes `/api/users/{id}` (stable template for fuzzing).
//
// Char classes differ per quote type: single/double quotes can't contain that
// quote, backticks allow anything except the closing backtick (so `${x}` works).

// reFetchCall matches `fetch("url"` or `` fetch(`/api/x/${id}`) ``.
var reFetchCall = regexp.MustCompile(
	"(?:^|[^A-Za-z0-9_$.])fetch\\s*\\(\\s*(?:[\"']([^\"'\\s]{2,})[\"']|`([^`]{2,})`)",
)

// reAxiosExplicit matches `axios.METHOD("url"` or the template-literal variant.
var reAxiosExplicit = regexp.MustCompile(
	"(?:^|[^A-Za-z0-9_$.])axios\\s*\\.\\s*(get|post|put|delete|patch|head|options)\\s*\\(\\s*(?:[\"']([^\"'\\s]{2,})[\"']|`([^`]{2,})`)",
)

// reAxiosConfig matches `axios({` / `axios.request({` — full config object.
var reAxiosConfig = regexp.MustCompile(
	`(?:^|[^A-Za-z0-9_$.])axios\s*(?:\.\s*request\s*)?\(\s*\{`,
)

// pickAltGroup returns the content of whichever of two alternate capture
// groups (start/end pairs at [aStart:aEnd] and [bStart:bEnd]) actually matched.
// Used for regex patterns with `([...])|([...])` alternations where only one
// side is populated per match.
func pickAltGroup(src string, aStart, aEnd, bStart, bEnd int, normalizeTemplate bool) string {
	if aStart >= 0 {
		return src[aStart:aEnd]
	}
	if bStart >= 0 {
		if normalizeTemplate {
			return normalizeTemplatePath(src[bStart:bEnd])
		}
		return src[bStart:bEnd]
	}
	return ""
}

func extractFetchSchemas(js, sourceJSURL string) []models.EndpointSchema {
	var out []models.EndpointSchema
	for _, m := range reFetchCall.FindAllStringSubmatchIndex(js, -1) {
		// Groups: [0]=whole, [2:4]=plain URL, [4:6]=template URL.
		url := pickAltGroup(js, m[2], m[3], m[4], m[5], true)
		if url == "" {
			continue
		}
		optStart, optEnd, ok := findBalancedObject(js, m[1])
		schema := models.EndpointSchema{
			URL:         url,
			Framework:   "fetch",
			SourceJSURL: sourceJSURL,
			Confidence:  70,
		}
		if ok {
			applyOptionsToSchema(&schema, js[optStart:optEnd])
		}
		if schema.Method == "" {
			schema.Method = "GET" // fetch default
		}
		out = append(out, schema)
	}
	return out
}

func extractAxiosExplicitSchemas(js, sourceJSURL string) []models.EndpointSchema {
	var out []models.EndpointSchema
	for _, m := range reAxiosExplicit.FindAllStringSubmatchIndex(js, -1) {
		// Groups: [2:4]=method, [4:6]=plain URL, [6:8]=template URL.
		method := strings.ToUpper(js[m[2]:m[3]])
		url := pickAltGroup(js, m[4], m[5], m[6], m[7], true)
		if url == "" {
			continue
		}
		schema := models.EndpointSchema{
			URL:         url,
			Method:      method,
			Framework:   "axios",
			SourceJSURL: sourceJSURL,
			Confidence:  80,
		}
		// For methods with a body (post/put/patch), the 2nd arg is the body,
		// and the 3rd arg is the config object (with headers/params).
		// For GET/DELETE/HEAD, the 2nd arg is a config object.
		pos := m[1]
		if method == "POST" || method == "PUT" || method == "PATCH" {
			if bodyStart, bodyEnd, ok := findNextArg(js, pos); ok {
				arg := strings.TrimSpace(js[bodyStart:bodyEnd])
				schema.BodyKeys = parseBodyKeys(arg)
				// Then look for the config object after the body.
				if cfgStart, cfgEnd, okCfg := findBalancedObject(js, bodyEnd); okCfg {
					applyConfigToSchema(&schema, js[cfgStart:cfgEnd])
				}
			}
		} else {
			if cfgStart, cfgEnd, ok := findBalancedObject(js, pos); ok {
				applyConfigToSchema(&schema, js[cfgStart:cfgEnd])
			}
		}
		out = append(out, schema)
	}
	return out
}

func extractAxiosConfigSchemas(js, sourceJSURL string) []models.EndpointSchema {
	var out []models.EndpointSchema
	for _, m := range reAxiosConfig.FindAllStringIndex(js, -1) {
		// The regex ends right at the `{` char. Back up one to include it in the slice.
		openIdx := m[1] - 1
		if openIdx < 0 || js[openIdx] != '{' {
			continue
		}
		// Find the matching }.
		_, end, ok := findBalancedObject(js, openIdx)
		if !ok {
			continue
		}
		config := js[openIdx:end]
		url := extractURLField(config, "url")
		if url == "" {
			continue
		}
		schema := models.EndpointSchema{
			URL:         url,
			Framework:   "axios",
			SourceJSURL: sourceJSURL,
			Confidence:  75,
		}
		applyConfigToSchema(&schema, config)
		if schema.Method == "" {
			schema.Method = "GET"
		}
		out = append(out, schema)
	}
	return out
}

// applyOptionsToSchema pulls fields from a fetch() options object: method,
// body (may be JSON.stringify({...}) or literal {...}), headers.
func applyOptionsToSchema(s *models.EndpointSchema, opts string) {
	if m := extractStringField(opts, "method"); m != "" {
		s.Method = strings.ToUpper(m)
	}
	if raw := extractRawField(opts, "body"); raw != "" {
		s.BodyKeys = parseBodyKeys(raw)
	}
	if headersSrc := extractNestedObject(opts, "headers"); headersSrc != "" {
		s.Headers = parseHeaderMap(headersSrc)
	}
}

// applyConfigToSchema pulls fields from an axios config object: url, method,
// data (body), headers, params (query).
func applyConfigToSchema(s *models.EndpointSchema, cfg string) {
	if s.URL == "" {
		if u := extractURLField(cfg, "url"); u != "" {
			s.URL = u
		}
	}
	if m := extractStringField(cfg, "method"); m != "" {
		s.Method = strings.ToUpper(m)
	}
	if raw := extractRawField(cfg, "data"); raw != "" {
		s.BodyKeys = parseBodyKeys(raw)
	}
	if headersSrc := extractNestedObject(cfg, "headers"); headersSrc != "" {
		s.Headers = parseHeaderMap(headersSrc)
	}
	if paramsSrc := extractNestedObject(cfg, "params"); paramsSrc != "" {
		s.QueryParams = extractObjectLiteralKeys(paramsSrc)
	}
}

// parseBodyKeys handles the common body value shapes. Return value conveys
// both "what fields does the body have" AND "was the body present but opaque":
//   - JSON.stringify({...})       → keys of the inner object
//   - {...}                        → keys directly
//   - new FormData(...)            → ["<form-data>"] sentinel
//   - new URLSearchParams(...)     → ["<url-search-params>"] sentinel
//   - variable reference           → ["<unknown>"] — body exists, shape opaque
//   - JSON.stringify(variable)     → ["<unknown>"] — same
//   - empty/whitespace             → nil (no body)
//
// The sentinels are intentional so downstream (UI, nuclei, ffuf) can
// distinguish "no body expected" from "body expected but we couldn't infer
// the fields from static analysis alone".
func parseBodyKeys(expr string) []string {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil
	}
	// Unwrap JSON.stringify(...)
	if strings.HasPrefix(expr, "JSON.stringify") {
		if inner, ok := innerOfCall(expr, "JSON.stringify"); ok {
			expr = strings.TrimSpace(inner)
		}
	}
	// Constructor sentinels
	if strings.HasPrefix(expr, "new FormData") {
		return []string{"<form-data>"}
	}
	if strings.HasPrefix(expr, "new URLSearchParams") {
		return []string{"<url-search-params>"}
	}
	if strings.HasPrefix(expr, "{") {
		keys := extractObjectLiteralKeys(expr)
		if keys == nil {
			// Malformed/unbalanced object literal — opaque but body exists.
			return []string{"<unknown>"}
		}
		return keys
	}
	// Variable reference or opaque expression — body is present but we can't
	// reliably infer the shape without data-flow analysis.
	return []string{"<unknown>"}
}

func parseHeaderMap(obj string) map[string]string {
	out := map[string]string{}
	for _, k := range extractObjectLiteralKeys(obj) {
		val := extractStringField(obj, k)
		if val == "" {
			val = extractStringField(obj, strings.Trim(k, `"'`))
		}
		out[strings.Trim(k, `"'`)] = val
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// findBalancedObject locates the first `{` at or after `from`, then returns
// the [start, end) slice indices that span it plus its matching `}`.
// Respects strings, template literals, and nested braces. Returns ok=false if
// no object or braces don't balance within 64KB.
func findBalancedObject(s string, from int) (int, int, bool) {
	const maxScan = 65536
	i := from
	// Skip whitespace and commas.
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' || s[i] == ',') {
		i++
	}
	if i >= len(s) || s[i] != '{' {
		return 0, 0, false
	}
	start := i
	depth := 0
	var inStr byte
	tplExpr := 0
	end := i + maxScan
	if end > len(s) {
		end = len(s)
	}
	for ; i < end; i++ {
		c := s[i]
		if inStr != 0 {
			if c == '\\' && i+1 < end {
				i++
				continue
			}
			if inStr == '`' && c == '$' && i+1 < end && s[i+1] == '{' {
				tplExpr++
				inStr = 0
				i++
				depth++
				continue
			}
			if c == inStr {
				inStr = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			inStr = c
		case '{':
			depth++
		case '}':
			depth--
			if tplExpr > 0 {
				tplExpr--
				inStr = '`'
				continue
			}
			if depth == 0 {
				return start, i + 1, true
			}
		}
	}
	return 0, 0, false
}

// findNextArg locates the next top-level argument (up to the matching `,` or `)`)
// starting at or after `from`. Used for axios.post(url, body, config) to slice
// out the body expression. Returns [start, end) indices of the arg source.
func findNextArg(s string, from int) (int, int, bool) {
	i := from
	// Skip leading separator whitespace/comma
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' || s[i] == ',') {
		i++
	}
	start := i
	depth := 0
	var inStr byte
	end := i + 65536
	if end > len(s) {
		end = len(s)
	}
	for ; i < end; i++ {
		c := s[i]
		if inStr != 0 {
			if c == '\\' && i+1 < end {
				i++
				continue
			}
			if c == inStr {
				inStr = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			inStr = c
		case '{', '[', '(':
			depth++
		case '}', ']', ')':
			if depth == 0 {
				return start, i, start != i
			}
			depth--
		case ',':
			if depth == 0 {
				return start, i, start != i
			}
		}
	}
	return 0, 0, false
}

// extractURLField is like extractStringField but also accepts backtick
// (template-literal) URLs. Used for the `url:` field in axios configs where
// parameterized paths like `` url: `/api/users/${id}` `` are common. The
// returned value is the raw path with `${...}` normalized to `{placeholder}`.
func extractURLField(obj, name string) string {
	if s := extractStringField(obj, name); s != "" {
		return s
	}
	// Try template literal: `name: ` + backtick.
	re := regexp.MustCompile(
		"(?:[\"']" + regexp.QuoteMeta(name) + "[\"']|" + regexp.QuoteMeta(name) + ")\\s*:\\s*`([^`]*)`",
	)
	m := re.FindStringSubmatch(obj)
	if len(m) < 2 {
		return ""
	}
	return normalizeTemplatePath(m[1])
}

// extractStringField finds `name: "value"` or `name: 'value'` within an object
// literal's source and returns the unquoted value. Plain quoted strings only;
// backtick template literals are handled by extractURLField / extractRawField
// because they need normalization of `${...}` interpolations.
func extractStringField(obj, name string) string {
	re := regexp.MustCompile(
		`(?:["']` + regexp.QuoteMeta(name) + `["']|` + regexp.QuoteMeta(name) + `)\s*:\s*["']([^"']*)["']`,
	)
	m := re.FindStringSubmatch(obj)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// extractRawField returns the raw value expression for `name: <value>` — used
// when the value is not a simple string (e.g. JSON.stringify(...), object
// literal, variable reference).
func extractRawField(obj, name string) string {
	re := regexp.MustCompile(
		`(?:["']` + regexp.QuoteMeta(name) + `["']|` + regexp.QuoteMeta(name) + `)\s*:\s*`,
	)
	loc := re.FindStringIndex(obj)
	if loc == nil {
		return ""
	}
	start, end, ok := findNextArg(obj, loc[1])
	if !ok {
		return ""
	}
	return strings.TrimSpace(obj[start:end])
}

// extractNestedObject returns the source of a nested object `name: { ... }`
// if present, else "". Used for headers, params, body-as-object.
func extractNestedObject(obj, name string) string {
	raw := extractRawField(obj, name)
	if raw == "" || !strings.HasPrefix(raw, "{") {
		return ""
	}
	return raw
}

// innerOfCall returns the argument list of `funcName(...)` — i.e. the content
// between the matching parens. Used to unwrap JSON.stringify(x).
func innerOfCall(expr, funcName string) (string, bool) {
	if !strings.HasPrefix(expr, funcName) {
		return "", false
	}
	idx := len(funcName)
	// Skip whitespace.
	for idx < len(expr) && (expr[idx] == ' ' || expr[idx] == '\t') {
		idx++
	}
	if idx >= len(expr) || expr[idx] != '(' {
		return "", false
	}
	depth := 1
	start := idx + 1
	var inStr byte
	for i := start; i < len(expr); i++ {
		c := expr[i]
		if inStr != 0 {
			if c == '\\' && i+1 < len(expr) {
				i++
				continue
			}
			if c == inStr {
				inStr = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			inStr = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return expr[start:i], true
			}
		}
	}
	return "", false
}
