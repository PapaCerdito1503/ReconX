package phase5

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	"github.com/ysmood/gson"

	"reconx/internal/engine"
	"reconx/internal/models"
	"reconx/internal/scanner"
)

// DynamicBrowserRunner renders each page in a real headless Chromium and
// extracts the live, hydrated DOM. Captures HTML <form> definitions that
// static analysis misses on SPAs (React/Vue/Angular emit forms only after JS
// runs) and inside Shadow DOM (custom elements).
type DynamicBrowserRunner struct{}

func (d *DynamicBrowserRunner) Name() string          { return "dynamic-browser" }
func (d *DynamicBrowserRunner) Phase() engine.PhaseID { return engine.PhaseContent }

func (d *DynamicBrowserRunner) Check() error {
	// Chromium is auto-downloaded by rod's launcher on first Run if missing,
	// so the tool is always considered available — failures during download
	// surface as runtime errors, not registry availability.
	return nil
}

// dynamicBrowserOpts holds the runtime knobs for a crawl. Extracted so tests
// can drive runDynamicCrawl directly without building a full PhaseInput.
type dynamicBrowserOpts struct {
	Seeds          []string
	MaxPages       int
	SameOriginOnly bool
	TimeoutPerPage time.Duration
	ExtraHeaders   map[string]string
	Cookies        []*proto.NetworkCookieParam
}

func (d *DynamicBrowserRunner) Run(ctx context.Context, input *engine.PhaseInput, sink engine.ResultSink) error {
	tc := input.Config.GetToolConfig("dynamic-browser")

	maxPages := 50
	if v, ok := getFloatOpt(tc.Options, "max_pages"); ok {
		maxPages = int(v)
	}
	sameOrigin := true
	if v, ok := tc.Options["same_origin_only"].(bool); ok {
		sameOrigin = v
	}
	timeoutPerPage := 10 * time.Second
	if s, ok := tc.Options["timeout_per_page"].(string); ok {
		if d, err := time.ParseDuration(s); err == nil {
			timeoutPerPage = d
		}
	}

	// Build seed list: workspace targets + URLs discovered upstream.
	seeds := scanner.BuildHTTPTargets(input.Subdomains, input.Classifications, input.Workspace.Domain)
	seen := make(map[string]bool, len(seeds))
	for _, s := range seeds {
		seen[s] = true
	}
	for _, u := range input.DiscoveredURLs {
		if u.URL != "" && !seen[u.URL] {
			seen[u.URL] = true
			seeds = append(seeds, u.URL)
		}
	}

	opts := dynamicBrowserOpts{
		Seeds:          seeds,
		MaxPages:       maxPages,
		SameOriginOnly: sameOrigin,
		TimeoutPerPage: timeoutPerPage,
	}

	// Auth: feed the browser's cookie jar via CDP. We must NOT use
	// Network.setExtraHTTPHeaders for this — Chromium silently strips the
	// Cookie header from that path because cookies are owned by the cookie
	// engine. Instead we use Network.setCookies (proto.NetworkSetCookies)
	// with structured params; CDP infers Domain from each cookie's URL.
	//
	// The seed URL is used as the cookie URL so Domain/Path/Secure are
	// derived correctly for the host being crawled. If the user wants a
	// cookie for a different host they can add a second auth credential.
	var cookieSeedURL string
	if len(seeds) > 0 {
		cookieSeedURL = seeds[0]
	}
	for _, sess := range input.AuthSessions {
		for _, c := range sess.Cookies() {
			cp := &proto.NetworkCookieParam{
				Name:  c.Name,
				Value: c.Value,
				URL:   cookieSeedURL,
			}
			if c.Path != "" {
				cp.Path = c.Path
			}
			if c.Domain != "" {
				cp.Domain = c.Domain
			}
			cp.Secure = c.Secure
			cp.HTTPOnly = c.HttpOnly
			opts.Cookies = append(opts.Cookies, cp)
		}
	}

	// Launch a fresh browser for this run. Re-use across seeds for speed.
	l := launcher.New().Headless(true)
	if input.ProxyURL != "" {
		l = l.Proxy(input.ProxyURL)
	}
	wsURL, err := l.Launch()
	if err != nil {
		return fmt.Errorf("launching chromium: %w", err)
	}
	browser := rod.New().ControlURL(wsURL)
	if err := browser.Connect(); err != nil {
		return fmt.Errorf("connecting to chromium: %w", err)
	}
	defer browser.Close()

	// Install cookies on the browser context before any navigation so the
	// very first request carries them. Logged so the user can verify auth
	// actually got injected (a frequent confusion vector).
	if len(opts.Cookies) > 0 {
		// Storage.setCookies (not Network.setCookies) is the browser-level API:
		// Network.setCookies only works on a target where the Network domain
		// is enabled. Storage.setCookies sets them in the default browser
		// context so every subsequent page request carries them.
		setCookies := proto.StorageSetCookies{Cookies: opts.Cookies}
		if err := setCookies.Call(browser); err != nil {
			sink.LogLine(ctx, "stderr", fmt.Sprintf("dynamic-browser: setting cookies failed: %v", err))
		} else {
			parts := make([]string, 0, len(opts.Cookies))
			for _, c := range opts.Cookies {
				vp := c.Value
				if len(vp) > 8 {
					vp = vp[:8] + "…"
				}
				parts = append(parts, fmt.Sprintf("%s=%s (host=%s)", c.Name, vp, c.URL))
			}
			sink.LogLine(ctx, "stdout", fmt.Sprintf("dynamic-browser: injected %d auth cookie(s): %s", len(opts.Cookies), strings.Join(parts, ", ")))
		}
	}

	sink.LogLine(ctx, "stdout", fmt.Sprintf("dynamic-browser: %d seeds, max_pages=%d, same_origin=%v",
		len(opts.Seeds), opts.MaxPages, opts.SameOriginOnly))

	return runDynamicCrawl(ctx, browser, opts, sink)
}

// runDynamicCrawl walks the seed graph in BFS, extracting forms from every
// page that loads. Stops at MaxPages. Returns nil even if individual pages
// fail (they're logged); only fatal browser errors abort the crawl.
func runDynamicCrawl(ctx context.Context, browser *rod.Browser, opts dynamicBrowserOpts, sink engine.ResultSink) error {
	if opts.MaxPages <= 0 {
		opts.MaxPages = 50
	}
	if opts.TimeoutPerPage <= 0 {
		opts.TimeoutPerPage = 10 * time.Second
	}

	// Shared state for the XHR interceptor across all pages in this crawl.
	seedURL := ""
	if len(opts.Seeds) > 0 {
		seedURL = opts.Seeds[0]
	}
	schemasCnt := 0
	paramsCnt := 0
	interceptor := &xhrInterceptor{
		ctx:        ctx,
		sink:       sink,
		seedURL:    seedURL,
		seenSchema: make(map[string]bool),
		seenParam:  make(map[string]bool),
		schemasCnt: &schemasCnt,
		paramsCnt:  &paramsCnt,
		maxSchemas: 200,
		maxParams:  500,
	}

	visited := make(map[string]bool)
	queue := append([]string(nil), opts.Seeds...)
	pagesDone := 0

	for len(queue) > 0 && pagesDone < opts.MaxPages {
		if err := ctx.Err(); err != nil {
			return err
		}
		current := queue[0]
		queue = queue[1:]

		norm := normalizeURL(current)
		if norm == "" || visited[norm] {
			continue
		}
		visited[norm] = true

		// Same-origin gate against the first seed.
		if opts.SameOriginOnly && len(opts.Seeds) > 0 && !sameOrigin(opts.Seeds[0], current) {
			continue
		}

		// Emit query params from the navigated URL itself (not just from XHR).
		emitNavParams(ctx, sink, current, interceptor.seenParam, interceptor.paramsCnt, interceptor.maxParams, &interceptor.mu)

		forms, links, err := visitPage(ctx, browser, current, opts, interceptor)
		pagesDone++
		if err != nil {
			sink.LogLine(ctx, "stderr", fmt.Sprintf("dynamic-browser: %s: %v", current, err))
			continue
		}
		sink.LogLine(ctx, "stdout", fmt.Sprintf("dynamic-browser visited %s (forms=%d, links=%d)", current, len(forms), len(links)))

		// Surface the visited URL so downstream tools (nuclei, ffuf,
		// static-analysis) can chain on the auth-only pages we discovered.
		// Without this, only html_forms gets populated and nothing else in
		// the pipeline knows these URLs exist.
		if err := sink.AddDiscoveredURL(ctx, &models.DiscoveredURL{
			URL:    current,
			Source: "dynamic-browser",
		}); err != nil {
			sink.LogLine(ctx, "stderr", fmt.Sprintf("dynamic-browser: AddDiscoveredURL: %v", err))
		}

		for i := range forms {
			forms[i].PageURL = current
			if err := sink.AddHTMLForm(ctx, &forms[i]); err != nil {
				sink.LogLine(ctx, "stderr", fmt.Sprintf("dynamic-browser: AddHTMLForm: %v", err))
			}
		}

		for _, link := range links {
			n := normalizeURL(link)
			if n == "" || visited[n] {
				continue
			}
			queue = append(queue, link)
		}
	}

	sink.LogLine(ctx, "stdout", fmt.Sprintf("dynamic-browser done: %d pages visited", pagesDone))
	return nil
}

// visitPage navigates, extracts forms via a JS payload that walks both the
// document and any open shadow roots, and returns same-document links for
// further BFS traversal. The interceptor captures XHR/fetch traffic during
// the page load.
func visitPage(ctx context.Context, browser *rod.Browser, target string, opts dynamicBrowserOpts, interceptor *xhrInterceptor) ([]models.HTMLForm, []string, error) {
	page, err := browser.Page(proto.TargetCreateTarget{URL: ""})
	if err != nil {
		return nil, nil, fmt.Errorf("new page: %w", err)
	}
	defer page.Close()

	if len(opts.ExtraHeaders) > 0 {
		hdrs := proto.NetworkSetExtraHTTPHeaders{Headers: proto.NetworkHeaders{}}
		for k, v := range opts.ExtraHeaders {
			hdrs.Headers[k] = gson.New(v)
		}
		_ = hdrs.Call(page)
	}

	pageCtx, cancel := context.WithTimeout(ctx, opts.TimeoutPerPage)
	defer cancel()
	page = page.Context(pageCtx)

	// Mount the XHR/fetch hijack router before navigating so we capture all
	// requests triggered by the page load and any JS that runs immediately.
	router := page.HijackRequests()
	router.MustAdd("*", interceptor.handle)
	go router.Run()
	defer router.MustStop()

	if err := page.Navigate(target); err != nil {
		return nil, nil, fmt.Errorf("navigate: %w", err)
	}
	if err := page.WaitLoad(); err != nil {
		return nil, nil, fmt.Errorf("wait load: %w", err)
	}

	out, err := page.Eval(extractFormsAndLinksJS)
	if err != nil {
		return nil, nil, fmt.Errorf("eval extract: %w", err)
	}

	var payload struct {
		Forms []rawForm `json:"forms"`
		Links []string  `json:"links"`
	}
	if err := json.Unmarshal([]byte(out.Value.Str()), &payload); err != nil {
		// out.Value may already be an object; fall back to direct parse via gson.
		raw := out.Value.String()
		if err2 := json.Unmarshal([]byte(raw), &payload); err2 != nil {
			return nil, nil, fmt.Errorf("parse extract result: %w", err)
		}
	}

	var forms []models.HTMLForm
	for _, rf := range payload.Forms {
		fields := make([]models.FormField, 0, len(rf.Fields))
		for _, ff := range rf.Fields {
			fields = append(fields, models.FormField{
				Name:        ff.Name,
				Type:        ff.Type,
				Required:    ff.Required,
				Pattern:     ff.Pattern,
				Placeholder: ff.Placeholder,
				Value:       ff.Value,
				MinLength:   ff.MinLength,
				MaxLength:   ff.MaxLength,
				Options:     ff.Options,
			})
		}
		forms = append(forms, models.HTMLForm{
			ActionURL: rf.Action,
			Method:    strings.ToUpper(rf.Method),
			Enctype:   rf.Enctype,
			Fields:    fields,
			Source:    "dynamic-browser",
		})
	}

	return forms, payload.Links, nil
}

type rawForm struct {
	Action  string     `json:"action"`
	Method  string     `json:"method"`
	Enctype string     `json:"enctype"`
	Fields  []rawField `json:"fields"`
}
type rawField struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Required    bool     `json:"required"`
	Pattern     string   `json:"pattern,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Value       string   `json:"value,omitempty"`
	MinLength   int      `json:"min_length,omitempty"`
	MaxLength   int      `json:"max_length,omitempty"`
	Options     []string `json:"options,omitempty"`
}

// extractFormsAndLinksJS is run in the page context. It collects every <form>
// reachable from the document or open shadow roots, plus all <a href> targets
// for BFS traversal. Stringified at the end so the Go side can JSON-decode
// uniformly regardless of rod version.
const extractFormsAndLinksJS = `
() => {
  const visit = (root, forms, links) => {
    if (!root) return;
    const add = (sel, fn) => {
      try { root.querySelectorAll(sel).forEach(fn); } catch (e) {}
    };
    add('form', (f) => {
      const fields = [];
      const pushField = (el) => {
        const tag = el.tagName.toLowerCase();
        // Use getAttribute for "name" so an input named "name" can't shadow it
        // via DOM named-element access on the parent form.
        const elName = el.getAttribute('name') || el.getAttribute('id') || '';
        const elType = el.getAttribute('type') || '';
        const fld = {
          name: String(elName),
          type: String((tag === 'select' || tag === 'textarea') ? tag : (elType || 'text')),
          required: el.hasAttribute && el.hasAttribute('required'),
          pattern: String(el.getAttribute('pattern') || ''),
          placeholder: String(el.getAttribute('placeholder') || ''),
          value: String((elType === 'hidden' || elType === 'text' || elType === 'email' || elType === '') ? (el.getAttribute('value') || '') : ''),
          min_length: parseInt(el.getAttribute('minlength') || '0', 10) || 0,
          max_length: parseInt(el.getAttribute('maxlength') || '0', 10) || 0,
        };
        if (tag === 'select') {
          try { fld.options = Array.from(el.options).map(o => String(o.value || '')); } catch (e) { fld.options = []; }
        }
        fields.push(fld);
      };
      try { f.querySelectorAll('input, select, textarea').forEach(pushField); } catch (e) {}
      // Read form attributes via getAttribute to avoid named-element access
      // collisions: <form><input name="action"> would otherwise make f.action
      // resolve to the input element, not the action URL.
      const rawAction = f.getAttribute('action');
      const action = rawAction != null ? new URL(rawAction, document.baseURI).toString() : document.location.href;
      forms.push({
        action: String(action || ''),
        method: String((f.getAttribute('method') || 'GET')).toUpperCase(),
        enctype: String(f.getAttribute('enctype') || ''),
        fields: fields,
      });
    });
    add('a[href]', (a) => { if (a.href) links.push(a.href); });
    // Recurse into shadow roots so web components / Lit / Stencil aren't lost.
    add('*', (el) => { if (el.shadowRoot) visit(el.shadowRoot, forms, links); });
  };
  const forms = [], links = [];
  visit(document, forms, links);
  return JSON.stringify({ forms: forms, links: links });
}
`

func sameOrigin(a, b string) bool {
	ua, err := url.Parse(a)
	if err != nil {
		return false
	}
	ub, err := url.Parse(b)
	if err != nil {
		return false
	}
	return ua.Scheme == ub.Scheme && ua.Host == ub.Host
}

// normalizeURL strips fragments and trailing slashes for visited-set keying.
// Returns "" if the URL can't be parsed (silently dropped from BFS).
func normalizeURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}

// getFloatOpt fetches a numeric option that may have come in as int, float64,
// or numeric string. YAML/JSON loaders normalize to float64 most of the time.
func getFloatOpt(opts map[string]any, key string) (float64, bool) {
	if opts == nil {
		return 0, false
	}
	v, ok := opts[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

// ---------------------------------------------------------------------------
// S2 — XHR/fetch interception
// ---------------------------------------------------------------------------

// xhrInterceptor is a per-page hijack handler. It de-duplicates observations
// and enforces per-scan caps to avoid explosions on noisy SPAs.
//
// De-dup keys:
//   - EndpointSchema: method + url (no query) + sorted body keys joined
//   - Parameter:      normalizedURL + paramName
//
// Caps (across the entire crawl, shared via pointer):
//   - maxSchemas: 200 EndpointSchemas
//   - maxParams:  500 Parameters
type xhrInterceptor struct {
	mu         sync.Mutex
	ctx        context.Context
	sink       engine.ResultSink
	seedURL    string // for same-origin check
	seenSchema map[string]bool
	seenParam  map[string]bool
	schemasCnt *int // shared pointer across pages
	paramsCnt  *int // shared pointer across pages
	maxSchemas int
	maxParams  int
}

// handle is the rod hijack handler. It is invoked from rod's internal
// goroutine so all state access must be guarded by mu.
func (x *xhrInterceptor) handle(h *rod.Hijack) {
	// Always continue the request — we never want to block the page.
	defer h.ContinueRequest(&proto.FetchContinueRequest{})

	rt := h.Request.Type()
	if rt != proto.NetworkResourceTypeXHR && rt != proto.NetworkResourceTypeFetch {
		return
	}

	rawURL := h.Request.URL().String()

	// Skip cross-origin requests when seedURL is set.
	if x.seedURL != "" && !sameOrigin(x.seedURL, rawURL) {
		return
	}

	method := strings.ToUpper(h.Request.Method())
	rawHeaders := h.Request.Headers()

	// Collect only header *names* (never values — they may contain auth tokens).
	headerNames := make(map[string]string, len(rawHeaders))
	for k := range rawHeaders {
		headerNames[k] = ""
	}

	// Extract query param names from the URL.
	paramNames := extractQueryParamNames(rawURL)

	// Parse body for JSON key extraction.
	body := h.Request.Body()
	var bodyKeys []string
	if len(body) > 0 && len(body) <= 64*1024 {
		bodyKeys = extractTopLevelJSONKeys([]byte(body))
	}

	// Build dedup key for EndpointSchema: method + URL-without-query + sorted body keys.
	u, _ := url.Parse(rawURL)
	urlNoQuery := rawURL
	if u != nil {
		u.RawQuery = ""
		u.Fragment = ""
		urlNoQuery = u.String()
	}
	schemaKey := method + "|" + urlNoQuery + "|" + strings.Join(bodyKeys, ",")

	x.mu.Lock()
	defer x.mu.Unlock()

	// Emit EndpointSchema (only if body keys present, or it's a POST/PUT/PATCH
	// — XHR with no body and no query is typically a GET with no interesting info).
	shouldEmitSchema := len(bodyKeys) > 0 || method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE"
	if shouldEmitSchema && !x.seenSchema[schemaKey] && *x.schemasCnt < x.maxSchemas {
		x.seenSchema[schemaKey] = true
		*x.schemasCnt++
		schema := &models.EndpointSchema{
			URL:       rawURL,
			Method:    method,
			BodyKeys:  bodyKeys,
			Headers:   headerNames,
			Framework: "xhr-intercepted",
			// QueryParams on the EndpointSchema: names only, not values.
			QueryParams: paramNames,
			Confidence:  95,
		}
		_ = x.sink.AddEndpointSchema(x.ctx, schema)
	}

	// Emit Parameters for query param names observed in XHR URLs.
	for _, name := range paramNames {
		paramKey := urlNoQuery + "|" + name
		if !x.seenParam[paramKey] && *x.paramsCnt < x.maxParams {
			x.seenParam[paramKey] = true
			*x.paramsCnt++
			_ = x.sink.AddParameter(x.ctx, &models.Parameter{
				URL:       rawURL,
				Name:      name,
				ParamType: "query",
				Source:    "dynamic-browser",
			})
		}
	}
}

// emitNavParams extracts query params from a navigated page URL and emits
// Parameter records. Called from the BFS loop for every page visited.
func emitNavParams(ctx context.Context, sink engine.ResultSink, rawURL string, seenParam map[string]bool, paramsCnt *int, maxParams int, mu *sync.Mutex) {
	names := extractQueryParamNames(rawURL)
	if len(names) == 0 {
		return
	}
	u, _ := url.Parse(rawURL)
	urlNoQuery := rawURL
	if u != nil {
		u.RawQuery = ""
		u.Fragment = ""
		urlNoQuery = u.String()
	}
	mu.Lock()
	defer mu.Unlock()
	for _, name := range names {
		key := urlNoQuery + "|" + name
		if !seenParam[key] && *paramsCnt < maxParams {
			seenParam[key] = true
			*paramsCnt++
			_ = sink.AddParameter(ctx, &models.Parameter{
				URL:       rawURL,
				Name:      name,
				ParamType: "query",
				Source:    "dynamic-browser",
			})
		}
	}
}

// extractTopLevelJSONKeys parses a JSON object and returns its top-level keys
// in sorted order. Returns nil if body is not a JSON object.
func extractTopLevelJSONKeys(body []byte) []string {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// extractQueryParamNames returns the sorted unique query parameter names from
// rawURL. Returns nil if the URL has no query string.
func extractQueryParamNames(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	q := u.Query()
	if len(q) == 0 {
		return nil
	}
	names := make([]string, 0, len(q))
	for k := range q {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
