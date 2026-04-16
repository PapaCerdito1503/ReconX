package api

import (
	"archive/zip"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

// ---------------------------------------------------------------------------
// Column definitions & table ordering (unchanged)
// ---------------------------------------------------------------------------

var exportColumns = map[string][]string{
	"discovered_urls":   {"id", "url", "status_code", "content_type", "kind", "source", "created_at"},
	"vulnerabilities":   {"id", "template_id", "name", "severity", "url", "matched_at", "description", "reference", "curl_command", "created_at"},
	"html_forms":        {"id", "page_url", "action_url", "method", "enctype", "fields_json", "source", "created_at"},
	"endpoint_schemas":  {"id", "url", "method", "body_keys", "query_params", "headers", "framework", "operation_name", "confidence", "created_at"},
	"parameters":        {"id", "url", "name", "param_type", "source", "created_at"},
	"secrets":           {"id", "url", "secret_type", "value", "source", "created_at"},
	"subdomains":        {"id", "hostname", "ip_addresses", "is_alive", "source", "first_seen", "last_seen"},
	"ports":             {"id", "ip_address", "port", "protocol", "state", "service", "version", "created_at"},
	"technologies":      {"id", "url", "name", "version", "category", "confidence", "created_at"},
	"cloud_assets":      {"id", "provider", "name", "is_public", "created_at"},
}

var tableOrder = []string{
	"subdomains", "ports", "technologies", "discovered_urls",
	"vulnerabilities", "secrets", "html_forms", "endpoint_schemas",
	"parameters", "cloud_assets",
}

func urlFieldByTable(table string) string {
	switch table {
	case "discovered_urls", "technologies", "parameters", "secrets", "endpoint_schemas":
		return "url"
	case "html_forms":
		return "page_url"
	case "subdomains":
		return "hostname"
	default:
		return ""
	}
}

// ---------------------------------------------------------------------------
// Generic helpers
// ---------------------------------------------------------------------------

// fmtVal formats a DB value for display. Nil becomes "-".
func fmtVal(v any) string {
	if v == nil {
		return "-"
	}
	s := fmt.Sprintf("%v", v)
	if s == "<nil>" {
		return "-"
	}
	return s
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func mdEscape(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	return s
}

func htmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}

func sanitize(s string) string {
	r := strings.NewReplacer(" ", "_", "/", "_", "\\", "_", ":", "_", "*", "_", "?", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	return r.Replace(s)
}

func titleCase(s string) string {
	if len(s) == 0 {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// ---------------------------------------------------------------------------
// Form field parsing (rich)
// ---------------------------------------------------------------------------

type parsedField struct {
	Name     string
	Type     string // "text", "password", "file", "hidden", "email", "select", etc.
	Required bool
}

func parseFormFields(fieldsJSON string) []parsedField {
	var fields []map[string]any
	if err := json.Unmarshal([]byte(fieldsJSON), &fields); err != nil {
		return nil
	}
	result := make([]parsedField, 0, len(fields))
	for _, f := range fields {
		name, _ := f["name"].(string)
		typ, _ := f["type"].(string)
		req, _ := f["required"].(bool)
		if name != "" {
			result = append(result, parsedField{Name: name, Type: typ, Required: req})
		}
	}
	return result
}

func fieldNamesString(fieldsJSON string) string {
	fields := parseFormFields(fieldsJSON)
	if fields == nil {
		// Fallback: try array of strings
		var names []string
		if err := json.Unmarshal([]byte(fieldsJSON), &names); err == nil {
			return strings.Join(names, ", ")
		}
		return fieldsJSON
	}
	names := make([]string, 0, len(fields))
	for _, f := range fields {
		names = append(names, f.Name)
	}
	return strings.Join(names, ", ")
}

// parseFieldNames is kept for backward compatibility with non-report callers.
func parseFieldNames(fieldsJSON string) string {
	return fieldNamesString(fieldsJSON)
}

// ---------------------------------------------------------------------------
// Third-party asset filtering
// ---------------------------------------------------------------------------

var thirdPartyIndicators = []string{
	"node_modules/",
	"@popperjs/",
	"bootstrap/",
	"/webpack/",
	"/~/",
	"core-js/",
	"regenerator-runtime/",
	"tslib/",
	"@babel/",
	"@swc/",
	"polyfill",
	"lodash/",
	"jquery/",
}

// bareJSNames are common source-map-extracted filenames from popular libraries
// (Popper.js, Bootstrap internals). A root-level .js file matching this pattern
// is almost certainly not a real endpoint on the target.
var bareJSIndicators = []string{
	"getWindow", "getBoundingClientRect", "getComputedStyle", "getNodeName",
	"getDocumentElement", "getParentNode", "getScrollParent", "getViewportRect",
	"getDocumentRect", "getOffsetParent", "getNodeScroll", "getHTMLElementScroll",
	"getWindowScroll", "getWindowScrollBarX", "getBasePlacement", "getVariation",
	"getMainAxisFromPlacement", "getCompositeRect", "getLayoutRect", "getFreshSideObject",
	"isScrollParent", "isTableElement", "isLayoutViewport", "instanceOf",
	"computeOffsets", "rectToClientRect", "mergePaddingObject", "expandToHashMap",
	"detectOverflow", "listScrollParents", "contains",
	"dom-utils/", "base-component", "dom/data", "dom/event-handler",
	"dom/manipulator", "dom/selector-engine", "util/config", "util/index",
	"util/component-functions", "util/swipe",
}

func isThirdPartyAsset(rawURL, domain string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	// Different host entirely (CDN)
	if u.Host != "" && u.Host != domain && !strings.HasSuffix(u.Host, "."+domain) {
		return true
	}
	pathLower := strings.ToLower(u.Path)
	// Known library internal paths
	for _, indicator := range thirdPartyIndicators {
		if strings.Contains(pathLower, strings.ToLower(indicator)) {
			return true
		}
	}
	// Source-map artifact: bare JS filename at root or shallow path
	segments := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segments) <= 2 {
		lastSeg := segments[len(segments)-1]
		if strings.HasSuffix(strings.ToLower(lastSeg), ".js") || strings.HasSuffix(strings.ToLower(lastSeg), ".js.map") {
			for _, indicator := range bareJSIndicators {
				if strings.Contains(lastSeg, indicator) {
					return true
				}
			}
			// Single bare .js file at root with no path (e.g., /math.js) — likely source map artifact
			if len(segments) == 1 && !strings.Contains(lastSeg, "/") {
				base := strings.TrimSuffix(strings.TrimSuffix(lastSeg, ".map"), ".js")
				// If the basename is camelCase and short, it's likely a library internal
				if len(base) > 0 && base[0] >= 'a' && base[0] <= 'z' && !strings.Contains(base, "-") && !strings.Contains(base, "_") && len(base) < 30 {
					// Check it's not a common app file like index.js, app.js, main.js
					switch base {
					case "index", "app", "main", "config", "sw", "manifest", "service-worker":
						return false
					}
					return true
				}
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Parametric URL grouping
// ---------------------------------------------------------------------------

type urlGroup struct {
	Pattern string
	URLs    []map[string]any
	Example string
}

func isNumeric(s string) bool {
	if len(s) == 0 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isDateLike(s string) bool {
	// YYYY-MM-DD
	if len(s) == 10 && s[4] == '-' && s[7] == '-' {
		return isNumeric(s[:4]) && isNumeric(s[5:7]) && isNumeric(s[8:10])
	}
	return false
}

func classifyParamValue(v string) string {
	if isNumeric(v) {
		return "{INT}"
	}
	if isUUID(v) {
		return "{UUID}"
	}
	if isDateLike(v) {
		return "{DATE}"
	}
	if strings.Contains(v, "@") && strings.Contains(v, ".") {
		return "{EMAIL}"
	}
	return "{STR}"
}

func urlPattern(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	// Normalize path segments
	segments := strings.Split(u.Path, "/")
	for i, seg := range segments {
		if isNumeric(seg) {
			segments[i] = "{INT}"
		} else if isUUID(seg) {
			segments[i] = "{UUID}"
		}
	}
	u.Path = strings.Join(segments, "/")

	// Normalize query parameters
	params := u.Query()
	normalized := url.Values{}
	// Sort keys for consistent patterns
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		vals := params[key]
		for _, v := range vals {
			normalized.Add(key, classifyParamValue(v))
		}
	}
	u.RawQuery = normalized.Encode()
	return u.String()
}

func groupURLsByPattern(rows []map[string]any) []urlGroup {
	groups := map[string]*urlGroup{}
	var order []string

	for _, r := range rows {
		rawURL := fmtVal(r["url"])
		pat := urlPattern(rawURL)
		if g, ok := groups[pat]; ok {
			g.URLs = append(g.URLs, r)
		} else {
			groups[pat] = &urlGroup{Pattern: pat, URLs: []map[string]any{r}, Example: rawURL}
			order = append(order, pat)
		}
	}

	result := make([]urlGroup, 0, len(order))
	for _, k := range order {
		result = append(result, *groups[k])
	}
	return result
}

// ---------------------------------------------------------------------------
// Form deduplication
// ---------------------------------------------------------------------------

type uniqueForm struct {
	ActionURL string
	Method    string
	Fields    string // fields_json
	Pages     []string
	Row       map[string]any
}

func deduplicateForms(rows []map[string]any) []uniqueForm {
	seen := map[string]*uniqueForm{}
	var order []string

	for _, r := range rows {
		action := fmtVal(r["action_url"])
		method := fmtVal(r["method"])
		fieldsJSON := fmtVal(r["fields_json"])
		key := action + "|" + method + "|" + fieldsJSON

		page := fmtVal(r["page_url"])
		if uf, ok := seen[key]; ok {
			found := false
			for _, p := range uf.Pages {
				if p == page {
					found = true
					break
				}
			}
			if !found {
				uf.Pages = append(uf.Pages, page)
			}
		} else {
			seen[key] = &uniqueForm{
				ActionURL: action,
				Method:    method,
				Fields:    fieldsJSON,
				Pages:     []string{page},
				Row:       r,
			}
			order = append(order, key)
		}
	}

	result := make([]uniqueForm, 0, len(order))
	for _, k := range order {
		result = append(result, *seen[k])
	}
	return result
}

// ---------------------------------------------------------------------------
// Attack surface detection
// ---------------------------------------------------------------------------

type sensitiveParamFinding struct {
	Name     string
	URL      string
	Risk     string
	Source   string // "form-field" or "url-parameter"
}

var csrfFieldPatterns = []string{"csrf", "token", "_token", "xsrf", "authenticity_token", "requestverificationtoken", "nonce"}

var sensitiveParamMap = map[string]string{
	"role": "privilege escalation", "admin": "privilege escalation",
	"is_admin": "privilege escalation", "isadmin": "privilege escalation",
	"group": "privilege escalation", "permission": "privilege escalation",
	"status": "state manipulation", "active": "account activation bypass",
	"verified": "verification bypass", "approved": "approval bypass",
	"password": "password in parameter", "secret": "secret in parameter",
	"debug": "debug mode toggle", "test": "test mode toggle",
	"redirect": "open redirect", "return_url": "open redirect",
	"next": "open redirect", "callback": "open redirect / SSRF",
	"url": "SSRF / open redirect", "file": "file inclusion",
	"path": "path traversal", "template": "template injection",
	"cmd": "command injection", "exec": "command injection",
	"query": "injection",
}

var idorParamNames = map[string]bool{
	"id": true, "user_id": true, "uid": true, "account_id": true,
	"order_id": true, "task_id": true, "project_id": true, "file_id": true,
	"doc_id": true, "record_id": true, "invoice_id": true, "ticket_id": true,
	"op_id": true, "product_id": true, "transaction_id": true, "stage_id": true,
}

func formsWithFileUpload(forms []uniqueForm) []uniqueForm {
	var results []uniqueForm
	for _, uf := range forms {
		fields := parseFormFields(uf.Fields)
		for _, f := range fields {
			if f.Type == "file" {
				results = append(results, uf)
				break
			}
		}
	}
	return results
}

func formsMissingCSRF(forms []uniqueForm) []uniqueForm {
	var results []uniqueForm
	for _, uf := range forms {
		method := strings.ToUpper(uf.Method)
		if method != "POST" && method != "PUT" && method != "DELETE" {
			continue
		}
		fields := parseFormFields(uf.Fields)
		hasCSRF := false
		for _, f := range fields {
			nameLower := strings.ToLower(f.Name)
			for _, pat := range csrfFieldPatterns {
				if strings.Contains(nameLower, pat) {
					hasCSRF = true
					break
				}
			}
			if hasCSRF {
				break
			}
		}
		if !hasCSRF {
			results = append(results, uf)
		}
	}
	return results
}

func findIDORCandidates(urlGroups []urlGroup, params []map[string]any) []string {
	var findings []string
	// From URL groups with sequential integer patterns
	for _, g := range urlGroups {
		if len(g.URLs) >= 3 && strings.Contains(g.Pattern, "{INT}") {
			findings = append(findings, fmt.Sprintf("`%s` -- %d sequential values observed (e.g. `%s`)", g.Pattern, len(g.URLs), g.Example))
		}
	}
	// From parameters table
	seen := map[string]bool{}
	for _, p := range params {
		name := strings.ToLower(fmtVal(p["name"]))
		pURL := fmtVal(p["url"])
		key := pURL + ":" + name
		if idorParamNames[name] && !seen[key] {
			seen[key] = true
			findings = append(findings, fmt.Sprintf("Parameter `%s` on `%s`", fmtVal(p["name"]), pURL))
		}
	}
	return findings
}

func findSensitiveParams(forms []uniqueForm, params []map[string]any) []sensitiveParamFinding {
	seen := map[string]bool{}
	var results []sensitiveParamFinding

	// From form fields
	for _, uf := range forms {
		fields := parseFormFields(uf.Fields)
		for _, f := range fields {
			nameLower := strings.ToLower(f.Name)
			if risk, ok := sensitiveParamMap[nameLower]; ok {
				key := uf.ActionURL + ":" + nameLower
				if !seen[key] {
					seen[key] = true
					results = append(results, sensitiveParamFinding{
						Name: f.Name, URL: uf.ActionURL, Risk: risk, Source: "form-field",
					})
				}
			}
		}
	}
	// From URL parameters
	for _, p := range params {
		nameLower := strings.ToLower(fmtVal(p["name"]))
		pURL := fmtVal(p["url"])
		if risk, ok := sensitiveParamMap[nameLower]; ok {
			key := pURL + ":" + nameLower
			if !seen[key] {
				seen[key] = true
				results = append(results, sensitiveParamFinding{
					Name: fmtVal(p["name"]), URL: pURL, Risk: risk, Source: "url-parameter",
				})
			}
		}
	}
	return results
}

// ---------------------------------------------------------------------------
// Preprocessed report data
// ---------------------------------------------------------------------------

type attackSurfaceData struct {
	FileUploadForms []uniqueForm
	NoCSRFForms     []uniqueForm
	IDORCandidates  []string
	SensitiveParams []sensitiveParamFinding
}

func (a attackSurfaceData) Total() int {
	return len(a.FileUploadForms) + len(a.NoCSRFForms) + len(a.IDORCandidates) + len(a.SensitiveParams)
}

type processedReport struct {
	Domain          string
	Timestamp       string
	TargetURLs      []urlGroup
	ThirdPartyCount int
	UniqueForms     []uniqueForm
	TotalFormCount  int
	VulnsBySev      map[string][]map[string]any
	Highlights      attackSurfaceData
	RawTables       map[string][]map[string]any
}

func preprocessReport(domain string, allTables map[string][]map[string]any) processedReport {
	rpt := processedReport{
		Domain:    domain,
		Timestamp: time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		RawTables: allTables,
	}

	// Vulns by severity
	rpt.VulnsBySev = map[string][]map[string]any{}
	for _, v := range allTables["vulnerabilities"] {
		sev := fmtVal(v["severity"])
		rpt.VulnsBySev[sev] = append(rpt.VulnsBySev[sev], v)
	}

	// Filter third-party assets and group URLs
	var targetRows []map[string]any
	for _, r := range allTables["discovered_urls"] {
		if isThirdPartyAsset(fmtVal(r["url"]), domain) {
			rpt.ThirdPartyCount++
		} else {
			targetRows = append(targetRows, r)
		}
	}
	rpt.TargetURLs = groupURLsByPattern(targetRows)

	// Deduplicate forms
	rpt.TotalFormCount = len(allTables["html_forms"])
	rpt.UniqueForms = deduplicateForms(allTables["html_forms"])

	// Attack surface analysis
	rpt.Highlights = attackSurfaceData{
		FileUploadForms: formsWithFileUpload(rpt.UniqueForms),
		NoCSRFForms:     formsMissingCSRF(rpt.UniqueForms),
		IDORCandidates:  findIDORCandidates(rpt.TargetURLs, allTables["parameters"]),
		SensitiveParams: findSensitiveParams(rpt.UniqueForms, allTables["parameters"]),
	}

	return rpt
}

// ---------------------------------------------------------------------------
// Markdown report
// ---------------------------------------------------------------------------

func writeMarkdownReport(w io.Writer, domain string, allTables map[string][]map[string]any) {
	rpt := preprocessReport(domain, allTables)

	// Count target endpoints
	targetCount := 0
	for _, g := range rpt.TargetURLs {
		targetCount += len(g.URLs)
	}

	fmt.Fprintf(w, "# Recon Report: %s\n", rpt.Domain)
	fmt.Fprintf(w, "Generated: %s\n\n", rpt.Timestamp)

	// --- Executive Summary ---
	fmt.Fprintf(w, "## Executive Summary\n\n")
	fmt.Fprintf(w, "- **Target**: %s\n", rpt.Domain)
	fmt.Fprintf(w, "- **Subdomains**: %d\n", len(rpt.RawTables["subdomains"]))
	fmt.Fprintf(w, "- **Live endpoints**: %d", targetCount)
	if rpt.ThirdPartyCount > 0 {
		fmt.Fprintf(w, " (%d third-party assets filtered)", rpt.ThirdPartyCount)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "- **Vulnerabilities**: %d critical, %d high, %d medium, %d low\n",
		len(rpt.VulnsBySev["critical"]), len(rpt.VulnsBySev["high"]),
		len(rpt.VulnsBySev["medium"]), len(rpt.VulnsBySev["low"]))
	fmt.Fprintf(w, "- **Secrets found**: %d\n", len(rpt.RawTables["secrets"]))
	fmt.Fprintf(w, "- **HTML Forms**: %d unique", len(rpt.UniqueForms))
	if rpt.TotalFormCount != len(rpt.UniqueForms) {
		fmt.Fprintf(w, " (%d total)", rpt.TotalFormCount)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "- **Parameters**: %d\n", len(rpt.RawTables["parameters"]))
	if rpt.Highlights.Total() > 0 {
		fmt.Fprintf(w, "- **Attack surface flags**: %d\n", rpt.Highlights.Total())
	}
	fmt.Fprintln(w)

	// --- Attack Surface Highlights ---
	if rpt.Highlights.Total() > 0 {
		fmt.Fprintf(w, "## Attack Surface Highlights\n\n")

		if len(rpt.Highlights.FileUploadForms) > 0 {
			fmt.Fprintf(w, "### File Upload Forms (%d)\n\n", len(rpt.Highlights.FileUploadForms))
			fmt.Fprintf(w, "| Action | Method | File Fields | Pages |\n")
			fmt.Fprintf(w, "|--------|--------|-------------|-------|\n")
			for _, uf := range rpt.Highlights.FileUploadForms {
				fields := parseFormFields(uf.Fields)
				var fileFields []string
				for _, f := range fields {
					if f.Type == "file" {
						fileFields = append(fileFields, f.Name)
					}
				}
				fmt.Fprintf(w, "| %s | %s | %s | %s |\n",
					mdEscape(uf.ActionURL), mdEscape(uf.Method),
					mdEscape(strings.Join(fileFields, ", ")),
					mdEscape(mdFormatPages(uf.Pages)),
				)
			}
			fmt.Fprintln(w)
		}

		if len(rpt.Highlights.NoCSRFForms) > 0 {
			fmt.Fprintf(w, "### Forms Without CSRF Protection (%d)\n\n", len(rpt.Highlights.NoCSRFForms))
			fmt.Fprintf(w, "| Action | Method | Fields |\n")
			fmt.Fprintf(w, "|--------|--------|--------|\n")
			for _, uf := range rpt.Highlights.NoCSRFForms {
				fmt.Fprintf(w, "| %s | %s | %s |\n",
					mdEscape(uf.ActionURL), mdEscape(uf.Method),
					mdEscape(fieldNamesString(uf.Fields)),
				)
			}
			fmt.Fprintln(w)
		}

		if len(rpt.Highlights.IDORCandidates) > 0 {
			fmt.Fprintf(w, "### IDOR Candidates (%d)\n\n", len(rpt.Highlights.IDORCandidates))
			for _, finding := range rpt.Highlights.IDORCandidates {
				fmt.Fprintf(w, "- %s\n", finding)
			}
			fmt.Fprintln(w)
		}

		if len(rpt.Highlights.SensitiveParams) > 0 {
			fmt.Fprintf(w, "### Sensitive Parameters (%d)\n\n", len(rpt.Highlights.SensitiveParams))
			fmt.Fprintf(w, "| Parameter | URL | Risk | Source |\n")
			fmt.Fprintf(w, "|-----------|-----|------|--------|\n")
			for _, sp := range rpt.Highlights.SensitiveParams {
				fmt.Fprintf(w, "| %s | %s | %s | %s |\n",
					mdEscape(sp.Name), mdEscape(sp.URL),
					mdEscape(sp.Risk), mdEscape(sp.Source),
				)
			}
			fmt.Fprintln(w)
		}
	}

	// --- Vulnerabilities ---
	if len(rpt.RawTables["vulnerabilities"]) > 0 {
		fmt.Fprintf(w, "## Vulnerabilities\n\n")
		for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
			vulns := rpt.VulnsBySev[sev]
			if len(vulns) == 0 {
				continue
			}
			fmt.Fprintf(w, "### %s (%d)\n\n", titleCase(sev), len(vulns))
			fmt.Fprintf(w, "| Name | URL | Template | Description |\n")
			fmt.Fprintf(w, "|------|-----|----------|-------------|\n")
			for _, v := range vulns {
				fmt.Fprintf(w, "| %s | %s | %s | %s |\n",
					mdEscape(fmtVal(v["name"])),
					mdEscape(fmtVal(v["url"])),
					mdEscape(fmtVal(v["template_id"])),
					mdEscape(truncate(fmtVal(v["description"]), 80)),
				)
			}
			fmt.Fprintln(w)
		}
	}

	// --- Discovered Endpoints (grouped) ---
	if len(rpt.TargetURLs) > 0 {
		fmt.Fprintf(w, "## Discovered Endpoints (%d)\n\n", targetCount)
		fmt.Fprintf(w, "| URL | Status | Kind | Source |\n")
		fmt.Fprintf(w, "|-----|--------|------|--------|\n")
		for _, g := range rpt.TargetURLs {
			if len(g.URLs) == 1 {
				r := g.URLs[0]
				fmt.Fprintf(w, "| %s | %s | %s | %s |\n",
					mdEscape(fmtVal(r["url"])),
					fmtVal(r["status_code"]), fmtVal(r["kind"]), fmtVal(r["source"]),
				)
			} else {
				// Grouped row
				statuses := collectStatuses(g.URLs)
				sources := collectUnique(g.URLs, "source")
				kinds := collectUnique(g.URLs, "kind")
				fmt.Fprintf(w, "| %s (x%d) | %s | %s | %s |\n",
					mdEscape(g.Pattern), len(g.URLs),
					statuses, strings.Join(kinds, ", "), strings.Join(sources, ", "),
				)
			}
		}
		if rpt.ThirdPartyCount > 0 {
			fmt.Fprintf(w, "\n> **Filtered**: %d third-party/CDN assets omitted.\n", rpt.ThirdPartyCount)
		}
		fmt.Fprintln(w)
	}

	// --- HTML Forms (deduplicated) ---
	if len(rpt.UniqueForms) > 0 {
		fmt.Fprintf(w, "## HTML Forms (%d unique)\n\n", len(rpt.UniqueForms))
		fmt.Fprintf(w, "| Action | Method | Fields | Pages |\n")
		fmt.Fprintf(w, "|--------|--------|--------|-------|\n")
		for _, uf := range rpt.UniqueForms {
			fmt.Fprintf(w, "| %s | %s | %s | %s |\n",
				mdEscape(uf.ActionURL), mdEscape(uf.Method),
				mdEscape(fieldNamesString(uf.Fields)),
				mdEscape(mdFormatPages(uf.Pages)),
			)
		}
		fmt.Fprintln(w)
	}

	// --- Endpoint Schemas ---
	if len(rpt.RawTables["endpoint_schemas"]) > 0 {
		fmt.Fprintf(w, "## Endpoint Schemas (API Surface)\n\n")
		fmt.Fprintf(w, "| URL | Method | Framework | Body Keys | Query Params |\n")
		fmt.Fprintf(w, "|-----|--------|-----------|-----------|---------------|\n")
		for _, r := range rpt.RawTables["endpoint_schemas"] {
			fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n",
				mdEscape(fmtVal(r["url"])),
				fmtVal(r["method"]), fmtVal(r["framework"]),
				mdEscape(fmtVal(r["body_keys"])),
				mdEscape(fmtVal(r["query_params"])),
			)
		}
		fmt.Fprintln(w)
	}

	// --- Parameters ---
	if len(rpt.RawTables["parameters"]) > 0 {
		fmt.Fprintf(w, "## Parameters (IDOR Candidates)\n\n")
		fmt.Fprintf(w, "| URL | Parameter | Type | Source |\n")
		fmt.Fprintf(w, "|-----|-----------|------|--------|\n")
		for _, r := range rpt.RawTables["parameters"] {
			fmt.Fprintf(w, "| %s | %s | %s | %s |\n",
				mdEscape(fmtVal(r["url"])),
				fmtVal(r["name"]), fmtVal(r["param_type"]), fmtVal(r["source"]),
			)
		}
		fmt.Fprintln(w)
	}

	// --- Secrets ---
	if len(rpt.RawTables["secrets"]) > 0 {
		fmt.Fprintf(w, "## Secrets\n\n")
		fmt.Fprintf(w, "| Type | URL | Value (truncated) | Source |\n")
		fmt.Fprintf(w, "|------|-----|-------------------|--------|\n")
		for _, r := range rpt.RawTables["secrets"] {
			fmt.Fprintf(w, "| %s | %s | %s | %s |\n",
				fmtVal(r["secret_type"]),
				mdEscape(fmtVal(r["url"])),
				mdEscape(truncate(fmtVal(r["value"]), 20)),
				fmtVal(r["source"]),
			)
		}
		fmt.Fprintln(w)
	}

	// --- Subdomains ---
	if len(rpt.RawTables["subdomains"]) > 0 {
		fmt.Fprintf(w, "## Subdomains\n\n")
		fmt.Fprintf(w, "| Hostname | IPs | Alive | Source |\n")
		fmt.Fprintf(w, "|----------|-----|-------|--------|\n")
		for _, r := range rpt.RawTables["subdomains"] {
			alive := fmtVal(r["is_alive"])
			if alive == "1" {
				alive = "Yes"
			} else if alive == "0" {
				alive = "No"
			}
			fmt.Fprintf(w, "| %s | %s | %s | %s |\n",
				mdEscape(fmtVal(r["hostname"])),
				fmtVal(r["ip_addresses"]), alive, fmtVal(r["source"]),
			)
		}
		fmt.Fprintln(w)
	}

	// --- Technologies ---
	if len(rpt.RawTables["technologies"]) > 0 {
		fmt.Fprintf(w, "## Technologies\n\n")
		fmt.Fprintf(w, "| Name | Version | Category | URL |\n")
		fmt.Fprintf(w, "|------|---------|----------|-----|\n")
		for _, r := range rpt.RawTables["technologies"] {
			fmt.Fprintf(w, "| %s | %s | %s | %s |\n",
				fmtVal(r["name"]), fmtVal(r["version"]), fmtVal(r["category"]),
				mdEscape(fmtVal(r["url"])),
			)
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "---\n*Generated by ReconX*\n")
}

// mdFormatPages renders a list of pages for markdown table cells.
func mdFormatPages(pages []string) string {
	if len(pages) == 1 {
		return pages[0]
	}
	if len(pages) <= 3 {
		return strings.Join(pages, ", ")
	}
	return fmt.Sprintf("%s, %s, %s ...and %d more",
		pages[0], pages[1], pages[2], len(pages)-3)
}

// collectStatuses builds a compact summary of status codes in a URL group.
func collectStatuses(rows []map[string]any) string {
	counts := map[string]int{}
	for _, r := range rows {
		s := fmtVal(r["status_code"])
		counts[s]++
	}
	if len(counts) == 1 {
		for s := range counts {
			return s
		}
	}
	var parts []string
	for s, c := range counts {
		parts = append(parts, fmt.Sprintf("%s(x%d)", s, c))
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

// collectUnique returns the distinct non-dash values for a key across rows.
func collectUnique(rows []map[string]any, key string) []string {
	seen := map[string]bool{}
	var result []string
	for _, r := range rows {
		v := fmtVal(r[key])
		if v != "-" && !seen[v] {
			seen[v] = true
			result = append(result, v)
		}
	}
	return result
}

// ---------------------------------------------------------------------------
// HTML report
// ---------------------------------------------------------------------------

func writeHTMLReport(w io.Writer, domain string, allTables map[string][]map[string]any) {
	rpt := preprocessReport(domain, allTables)

	targetCount := 0
	for _, g := range rpt.TargetURLs {
		targetCount += len(g.URLs)
	}

	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Recon Report — %s</title>
<style>
:root{--bg:#0a0e14;--surface:#111820;--border:#1e2a3a;--text:#c5cdd8;--heading:#e6ecf2;--accent:#4fc1ff;--muted:#5a6a7a;--critical:#ff4d6a;--high:#ff8c42;--medium:#ffd866;--low:#7dd3fc;--completed:#34d399;--warn:#ff8c42}
*{margin:0;padding:0;box-sizing:border-box}
body{background:var(--bg);color:var(--text);font-family:'SF Mono',Monaco,Menlo,monospace;font-size:13px;line-height:1.6;padding:2rem;max-width:1200px;margin:0 auto}
h1{color:var(--heading);font-size:1.5rem;margin-bottom:.25rem}
h2{color:var(--heading);font-size:1.1rem;margin:2rem 0 .75rem;padding-bottom:.5rem;border-bottom:1px solid var(--border)}
h3{color:var(--muted);font-size:.85rem;text-transform:uppercase;letter-spacing:.08em;margin:1.2rem 0 .5rem}
.meta{color:var(--muted);font-size:.8rem;margin-bottom:2rem}
.stats{display:flex;flex-wrap:wrap;gap:.5rem;margin:1rem 0}
.stat{background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:.5rem 1rem}
.stat b{color:var(--heading);display:block;font-size:1.1rem}
.stat span{color:var(--muted);font-size:.75rem;text-transform:uppercase;letter-spacing:.05em}
.stat-warn b{color:var(--warn)}
table{width:100%%;border-collapse:collapse;margin:.75rem 0 1.5rem;font-size:.8rem}
th{background:var(--surface);color:var(--muted);text-align:left;padding:.5rem .75rem;border:1px solid var(--border);font-weight:600;text-transform:uppercase;letter-spacing:.05em;font-size:.7rem}
td{padding:.4rem .75rem;border:1px solid var(--border);vertical-align:top;word-break:break-all;max-width:400px}
tr:hover td{background:var(--surface)}
.sev-critical{color:var(--critical);font-weight:bold}
.sev-high{color:var(--high);font-weight:bold}
.sev-medium{color:var(--medium)}
.sev-low{color:var(--low)}
.sev-info{color:var(--muted)}
.risk-tag{display:inline-block;padding:1px 6px;border-radius:3px;font-size:.7rem;font-weight:600}
.risk-high{background:rgba(255,77,106,.15);color:var(--critical)}
.risk-medium{background:rgba(255,140,66,.15);color:var(--high)}
.risk-low{background:rgba(125,211,252,.15);color:var(--low)}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
details{margin:.5rem 0}
summary{cursor:pointer;color:var(--accent);font-size:.8rem}
.grouped{color:var(--muted);font-style:italic}
.note{color:var(--muted);font-size:.8rem;font-style:italic;margin:.5rem 0}
.footer{margin-top:3rem;padding-top:1rem;border-top:1px solid var(--border);color:var(--muted);font-size:.75rem}
</style>
</head>
<body>
<h1>Recon Report: %s</h1>
<div class="meta">Generated: %s</div>
`, htmlEscape(rpt.Domain), htmlEscape(rpt.Domain), htmlEscape(rpt.Timestamp))

	// --- Executive Summary ---
	fmt.Fprintf(w, "<h2>Executive Summary</h2>\n<div class=\"stats\">\n")
	type stat struct {
		label string
		count int
		warn  bool
	}
	stats := []stat{
		{"Subdomains", len(rpt.RawTables["subdomains"]), false},
		{"Endpoints", targetCount, false},
		{"Vulns (Critical)", len(rpt.VulnsBySev["critical"]), len(rpt.VulnsBySev["critical"]) > 0},
		{"Vulns (High)", len(rpt.VulnsBySev["high"]), len(rpt.VulnsBySev["high"]) > 0},
		{"Vulns (Medium)", len(rpt.VulnsBySev["medium"]), false},
		{"Secrets", len(rpt.RawTables["secrets"]), len(rpt.RawTables["secrets"]) > 0},
		{"Forms (unique)", len(rpt.UniqueForms), false},
		{"Parameters", len(rpt.RawTables["parameters"]), false},
	}
	if rpt.Highlights.Total() > 0 {
		stats = append(stats, stat{"Attack Flags", rpt.Highlights.Total(), true})
	}
	for _, s := range stats {
		cls := "stat"
		if s.warn {
			cls = "stat stat-warn"
		}
		fmt.Fprintf(w, "<div class=\"%s\"><b>%d</b><span>%s</span></div>\n", cls, s.count, s.label)
	}
	fmt.Fprintf(w, "</div>\n")
	if rpt.ThirdPartyCount > 0 {
		fmt.Fprintf(w, "<div class=\"note\">%d third-party/CDN assets filtered from endpoint count.</div>\n", rpt.ThirdPartyCount)
	}

	// --- Attack Surface Highlights ---
	if rpt.Highlights.Total() > 0 {
		fmt.Fprintf(w, "<h2>Attack Surface Highlights</h2>\n")

		if len(rpt.Highlights.FileUploadForms) > 0 {
			fmt.Fprintf(w, "<h3>File Upload Forms (%d)</h3>\n", len(rpt.Highlights.FileUploadForms))
			fmt.Fprintf(w, "<table><tr><th>Action</th><th>Method</th><th>File Fields</th><th>Pages</th></tr>\n")
			for _, uf := range rpt.Highlights.FileUploadForms {
				fields := parseFormFields(uf.Fields)
				var fileFields []string
				for _, f := range fields {
					if f.Type == "file" {
						fileFields = append(fileFields, f.Name)
					}
				}
				fmt.Fprintf(w, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
					htmlEscape(uf.ActionURL), htmlEscape(uf.Method),
					htmlEscape(strings.Join(fileFields, ", ")),
					htmlFormatPages(uf.Pages),
				)
			}
			fmt.Fprintf(w, "</table>\n")
		}

		if len(rpt.Highlights.NoCSRFForms) > 0 {
			fmt.Fprintf(w, "<h3>Forms Without CSRF Protection (%d)</h3>\n", len(rpt.Highlights.NoCSRFForms))
			fmt.Fprintf(w, "<table><tr><th>Action</th><th>Method</th><th>Fields</th></tr>\n")
			for _, uf := range rpt.Highlights.NoCSRFForms {
				fmt.Fprintf(w, "<tr><td>%s</td><td>%s</td><td>%s</td></tr>\n",
					htmlEscape(uf.ActionURL), htmlEscape(uf.Method),
					htmlEscape(fieldNamesString(uf.Fields)),
				)
			}
			fmt.Fprintf(w, "</table>\n")
		}

		if len(rpt.Highlights.IDORCandidates) > 0 {
			fmt.Fprintf(w, "<h3>IDOR Candidates (%d)</h3>\n<ul>\n", len(rpt.Highlights.IDORCandidates))
			for _, finding := range rpt.Highlights.IDORCandidates {
				fmt.Fprintf(w, "<li>%s</li>\n", htmlEscape(finding))
			}
			fmt.Fprintf(w, "</ul>\n")
		}

		if len(rpt.Highlights.SensitiveParams) > 0 {
			fmt.Fprintf(w, "<h3>Sensitive Parameters (%d)</h3>\n", len(rpt.Highlights.SensitiveParams))
			fmt.Fprintf(w, "<table><tr><th>Parameter</th><th>URL</th><th>Risk</th><th>Source</th></tr>\n")
			for _, sp := range rpt.Highlights.SensitiveParams {
				riskClass := "risk-medium"
				riskLower := strings.ToLower(sp.Risk)
				if strings.Contains(riskLower, "injection") || strings.Contains(riskLower, "command") || strings.Contains(riskLower, "inclusion") || strings.Contains(riskLower, "traversal") {
					riskClass = "risk-high"
				} else if strings.Contains(riskLower, "redirect") || strings.Contains(riskLower, "debug") || strings.Contains(riskLower, "test") {
					riskClass = "risk-low"
				}
				fmt.Fprintf(w, "<tr><td>%s</td><td>%s</td><td><span class=\"risk-tag %s\">%s</span></td><td>%s</td></tr>\n",
					htmlEscape(sp.Name), htmlEscape(sp.URL),
					riskClass, htmlEscape(sp.Risk), htmlEscape(sp.Source),
				)
			}
			fmt.Fprintf(w, "</table>\n")
		}
	}

	// --- Vulnerabilities ---
	if len(rpt.RawTables["vulnerabilities"]) > 0 {
		fmt.Fprintf(w, "<h2>Vulnerabilities</h2>\n")
		for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
			vulns := rpt.VulnsBySev[sev]
			if len(vulns) == 0 {
				continue
			}
			fmt.Fprintf(w, "<h3>%s (%d)</h3>\n", sev, len(vulns))
			fmt.Fprintf(w, "<table><tr><th>Name</th><th>URL</th><th>Template</th><th>Description</th></tr>\n")
			for _, v := range vulns {
				fmt.Fprintf(w, "<tr><td class=\"sev-%s\">%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
					sev,
					htmlEscape(fmtVal(v["name"])),
					htmlEscape(fmtVal(v["url"])),
					htmlEscape(fmtVal(v["template_id"])),
					htmlEscape(truncate(fmtVal(v["description"]), 120)),
				)
			}
			fmt.Fprintf(w, "</table>\n")
		}
	}

	// --- Discovered Endpoints (grouped) ---
	if len(rpt.TargetURLs) > 0 {
		fmt.Fprintf(w, "<h2>Discovered Endpoints (%d)</h2>\n", targetCount)
		fmt.Fprintf(w, "<table><tr><th>URL</th><th>Status</th><th>Kind</th><th>Source</th></tr>\n")
		for _, g := range rpt.TargetURLs {
			if len(g.URLs) == 1 {
				r := g.URLs[0]
				fmt.Fprintf(w, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
					htmlEscape(fmtVal(r["url"])),
					htmlEscape(fmtVal(r["status_code"])),
					htmlEscape(fmtVal(r["kind"])),
					htmlEscape(fmtVal(r["source"])),
				)
			} else {
				statuses := collectStatuses(g.URLs)
				sources := collectUnique(g.URLs, "source")
				kinds := collectUnique(g.URLs, "kind")
				fmt.Fprintf(w, "<tr><td><span class=\"grouped\">%s</span> (x%d)<details><summary>show URLs</summary>",
					htmlEscape(g.Pattern), len(g.URLs))
				for _, r := range g.URLs {
					fmt.Fprintf(w, "%s<br>", htmlEscape(fmtVal(r["url"])))
				}
				fmt.Fprintf(w, "</details></td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
					htmlEscape(statuses),
					htmlEscape(strings.Join(kinds, ", ")),
					htmlEscape(strings.Join(sources, ", ")),
				)
			}
		}
		fmt.Fprintf(w, "</table>\n")
		if rpt.ThirdPartyCount > 0 {
			fmt.Fprintf(w, "<div class=\"note\">%d third-party/CDN assets omitted.</div>\n", rpt.ThirdPartyCount)
		}
	}

	// --- HTML Forms (deduplicated) ---
	if len(rpt.UniqueForms) > 0 {
		fmt.Fprintf(w, "<h2>HTML Forms (%d unique)</h2>\n", len(rpt.UniqueForms))
		fmt.Fprintf(w, "<table><tr><th>Action</th><th>Method</th><th>Fields</th><th>Pages</th></tr>\n")
		for _, uf := range rpt.UniqueForms {
			fmt.Fprintf(w, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
				htmlEscape(uf.ActionURL), htmlEscape(uf.Method),
				htmlEscape(fieldNamesString(uf.Fields)),
				htmlFormatPages(uf.Pages),
			)
		}
		fmt.Fprintf(w, "</table>\n")
	}

	// --- Generic section helper for remaining tables ---
	writeSection := func(title string, table string, headers []string, keys []string) {
		rows := rpt.RawTables[table]
		if len(rows) == 0 {
			return
		}
		fmt.Fprintf(w, "<h2>%s (%d)</h2>\n<table><tr>", title, len(rows))
		for _, h := range headers {
			fmt.Fprintf(w, "<th>%s</th>", h)
		}
		fmt.Fprintf(w, "</tr>\n")
		for _, r := range rows {
			fmt.Fprintf(w, "<tr>")
			for _, k := range keys {
				val := fmtVal(r[k])
				if k == "fields_json" {
					val = fieldNamesString(val)
				}
				if k == "value" {
					val = truncate(val, 20)
				}
				if k == "is_alive" {
					switch val {
					case "1":
						val = "Yes"
					case "0":
						val = "No"
					}
				}
				fmt.Fprintf(w, "<td>%s</td>", htmlEscape(val))
			}
			fmt.Fprintf(w, "</tr>\n")
		}
		fmt.Fprintf(w, "</table>\n")
	}

	writeSection("Endpoint Schemas", "endpoint_schemas",
		[]string{"URL", "Method", "Framework", "Body Keys", "Query Params"},
		[]string{"url", "method", "framework", "body_keys", "query_params"})
	writeSection("Parameters", "parameters",
		[]string{"URL", "Parameter", "Type", "Source"},
		[]string{"url", "name", "param_type", "source"})
	writeSection("Secrets", "secrets",
		[]string{"Type", "URL", "Value", "Source"},
		[]string{"secret_type", "url", "value", "source"})
	writeSection("Subdomains", "subdomains",
		[]string{"Hostname", "IPs", "Alive", "Source"},
		[]string{"hostname", "ip_addresses", "is_alive", "source"})
	writeSection("Technologies", "technologies",
		[]string{"Name", "Version", "Category", "URL"},
		[]string{"name", "version", "category", "url"})

	fmt.Fprintf(w, "<div class=\"footer\">Generated by ReconX</div>\n</body>\n</html>\n")
}

// htmlFormatPages renders a list of pages for HTML table cells.
func htmlFormatPages(pages []string) string {
	if len(pages) == 1 {
		return htmlEscape(pages[0])
	}
	if len(pages) <= 3 {
		escaped := make([]string, len(pages))
		for i, p := range pages {
			escaped[i] = htmlEscape(p)
		}
		return strings.Join(escaped, "<br>")
	}
	var b strings.Builder
	b.WriteString(htmlEscape(pages[0]))
	b.WriteString("<br>")
	b.WriteString(htmlEscape(pages[1]))
	fmt.Fprintf(&b, "<details><summary>...and %d more</summary>", len(pages)-2)
	for _, p := range pages[2:] {
		b.WriteString(htmlEscape(p))
		b.WriteString("<br>")
	}
	b.WriteString("</details>")
	return b.String()
}

// ---------------------------------------------------------------------------
// Data querying (unchanged)
// ---------------------------------------------------------------------------

func (s *Server) queryRows(r *http.Request, wsID, table string, columns []string, scanJobID, idsStr, search string) ([]map[string]any, error) {
	cols := strings.Join(columns, ", ")
	where := "workspace_id = ?"
	args := []any{wsID}

	if scanJobID != "" {
		where += " AND scan_job_id = ?"
		args = append(args, scanJobID)
	}

	if idsStr != "" {
		ids := strings.Split(idsStr, ",")
		placeholders := make([]string, 0, len(ids))
		for _, id := range ids {
			id = strings.TrimSpace(id)
			if id != "" {
				placeholders = append(placeholders, "?")
				args = append(args, id)
			}
		}
		if len(placeholders) > 0 {
			where += " AND id IN (" + strings.Join(placeholders, ",") + ")"
		}
	}

	if search != "" {
		skipCols := map[string]bool{
			"id": true, "workspace_id": true, "scan_job_id": true,
			"port": true, "confidence": true, "status_code": true,
			"is_alive": true, "is_public": true,
		}
		var searchClauses []string
		for _, col := range columns {
			if skipCols[col] {
				continue
			}
			searchClauses = append(searchClauses, fmt.Sprintf("CAST(%s AS TEXT) LIKE ?", col))
			args = append(args, "%"+search+"%")
		}
		if len(searchClauses) > 0 {
			where += " AND (" + strings.Join(searchClauses, " OR ") + ")"
		}
	}

	query := fmt.Sprintf("SELECT %s FROM %s WHERE %s", cols, table, where)
	rows, err := s.DB.QueryContext(r.Context(), query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []map[string]any
	for rows.Next() {
		vals := make([]any, len(columns))
		ptrs := make([]any, len(columns))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make(map[string]any)
		for i, col := range columns {
			v := vals[i]
			if b, ok := v.([]byte); ok {
				row[col] = string(b)
			} else {
				row[col] = v
			}
		}
		results = append(results, row)
	}
	if results == nil {
		results = []map[string]any{}
	}
	return results, nil
}

// ---------------------------------------------------------------------------
// Format-specific writers (JSON, CSV, TXT, ZIP)
// ---------------------------------------------------------------------------

func writeJSONExport(w io.Writer, rows []map[string]any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(rows)
}

func writeCSVExport(w io.Writer, columns []string, rows []map[string]any) {
	cw := csv.NewWriter(w)
	cw.Write(columns)
	for _, row := range rows {
		record := make([]string, len(columns))
		for i, col := range columns {
			record[i] = fmtVal(row[col])
		}
		cw.Write(record)
	}
	cw.Flush()
}

func writeTXTExport(w io.Writer, rows []map[string]any, urlField string) {
	for _, row := range rows {
		if v, ok := row[urlField]; ok && v != nil {
			fmt.Fprintf(w, "%v\n", v)
		}
	}
}

func (s *Server) writeZipExport(w io.Writer, domain string, tables map[string][]map[string]any, format string) {
	zw := zip.NewWriter(w)
	defer zw.Close()

	for _, table := range tableOrder {
		rows, ok := tables[table]
		if !ok {
			continue
		}
		cols := exportColumns[table]
		ext := format
		fname := fmt.Sprintf("%s.%s", table, ext)
		f, err := zw.Create(fname)
		if err != nil {
			continue
		}
		switch format {
		case "json":
			enc := json.NewEncoder(f)
			enc.SetIndent("", "  ")
			enc.Encode(rows)
		case "csv":
			writeCSVExport(f, cols, rows)
		}
	}
}

// ---------------------------------------------------------------------------
// Export handler
// ---------------------------------------------------------------------------

func (s *Server) exportWorkspace(w http.ResponseWriter, r *http.Request) {
	wsID := chi.URLParam(r, "id")
	q := r.URL.Query()

	format := q.Get("format")
	tableType := q.Get("type")
	scanJobID := q.Get("scan_job_id")
	idsStr := q.Get("ids")
	search := q.Get("search")

	if format == "" {
		writeError(w, 400, "format is required (json, csv, txt, markdown)")
		return
	}
	if format != "json" && format != "csv" && format != "txt" && format != "markdown" && format != "html" {
		writeError(w, 400, "invalid format; use json, csv, txt, markdown, or html")
		return
	}

	var domain string
	s.DB.QueryRowContext(r.Context(), "SELECT domain FROM workspaces WHERE id = ?", wsID).Scan(&domain)
	if domain == "" {
		domain = wsID
	}

	ts := time.Now().UTC().Format("20060102-150405")

	// --- Single table export ---
	if tableType != "" {
		dbTable := frontendTypeToTable(tableType)
		cols, ok := exportColumns[dbTable]
		if !ok {
			writeError(w, 400, fmt.Sprintf("unknown type: %s", tableType))
			return
		}

		rows, err := s.queryRows(r, wsID, dbTable, cols, scanJobID, idsStr, search)
		if err != nil {
			writeError(w, 500, err.Error())
			return
		}

		fname := fmt.Sprintf("reconx-%s-%s-%s.%s", sanitize(domain), tableType, ts, format)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))

		switch format {
		case "json":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			writeJSONExport(w, rows)
		case "csv":
			w.Header().Set("Content-Type", "text/csv")
			w.WriteHeader(200)
			writeCSVExport(w, cols, rows)
		case "txt":
			urlField := urlFieldByTable(dbTable)
			if urlField == "" {
				writeError(w, 400, fmt.Sprintf("txt format is not supported for type: %s", tableType))
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(200)
			writeTXTExport(w, rows, urlField)
		case "markdown", "html":
			writeError(w, 400, "markdown/html format requires no type filter (workspace scope)")
			return
		}
		return
	}

	// --- Workspace-wide export ---
	fetchAll := func() map[string][]map[string]any {
		allTables := map[string][]map[string]any{}
		for _, tbl := range tableOrder {
			cols := exportColumns[tbl]
			rows, err := s.queryRows(r, wsID, tbl, cols, scanJobID, idsStr, search)
			if err == nil {
				allTables[tbl] = rows
			}
		}
		return allTables
	}

	switch format {
	case "markdown":
		fname := fmt.Sprintf("reconx-%s-report-%s.md", sanitize(domain), ts)
		w.Header().Set("Content-Type", "text/markdown")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
		w.WriteHeader(200)
		writeMarkdownReport(w, domain, fetchAll())

	case "html":
		fname := fmt.Sprintf("reconx-%s-report-%s.html", sanitize(domain), ts)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
		w.WriteHeader(200)
		writeHTMLReport(w, domain, fetchAll())

	case "json", "csv":
		fname := fmt.Sprintf("reconx-%s-workspace-%s.zip", sanitize(domain), ts)
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
		w.WriteHeader(200)
		s.writeZipExport(w, domain, fetchAll(), format)

	case "txt":
		writeError(w, 400, "txt format requires a specific type parameter")
		return
	}
}

func frontendTypeToTable(t string) string {
	m := map[string]string{
		"urls":             "discovered_urls",
		"discovered_urls":  "discovered_urls",
		"vulnerabilities":  "vulnerabilities",
		"html_forms":       "html_forms",
		"endpoint_schemas": "endpoint_schemas",
		"parameters":       "parameters",
		"secrets":          "secrets",
		"subdomains":       "subdomains",
		"ports":            "ports",
		"technologies":     "technologies",
		"cloud_assets":     "cloud_assets",
	}
	if v, ok := m[t]; ok {
		return v
	}
	return t
}
