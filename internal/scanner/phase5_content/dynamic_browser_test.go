package phase5

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"

	"reconx/internal/models"
)

// dynMockSink collects HTMLForm, EndpointSchema and Parameter writes for assertions.
type dynMockSink struct {
	mu              sync.Mutex
	forms           []models.HTMLForm
	urls            []models.DiscoveredURL
	endpointSchemas []models.EndpointSchema
	params          []models.Parameter
}

func (s *dynMockSink) AddSubdomain(context.Context, *models.Subdomain) error         { return nil }
func (s *dynMockSink) AddPort(context.Context, *models.Port) error                   { return nil }
func (s *dynMockSink) AddTechnology(context.Context, *models.Technology) error       { return nil }
func (s *dynMockSink) AddVulnerability(context.Context, *models.Vulnerability) error { return nil }
func (s *dynMockSink) AddDNSRecord(context.Context, *models.DNSRecord) error         { return nil }
func (s *dynMockSink) AddWhoisRecord(context.Context, *models.WhoisRecord) error     { return nil }
func (s *dynMockSink) AddHistoricalURL(context.Context, *models.HistoricalURL) error { return nil }
func (s *dynMockSink) AddScreenshot(context.Context, *models.Screenshot) error       { return nil }
func (s *dynMockSink) AddCloudAsset(context.Context, *models.CloudAsset) error       { return nil }
func (s *dynMockSink) AddSecret(context.Context, *models.Secret) error               { return nil }
func (s *dynMockSink) AddSiteClassification(context.Context, *models.SiteClassification) error {
	return nil
}
func (s *dynMockSink) LogLine(context.Context, string, string) {}

func (s *dynMockSink) AddDiscoveredURL(_ context.Context, u *models.DiscoveredURL) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.urls = append(s.urls, *u)
	return nil
}
func (s *dynMockSink) AddHTMLForm(_ context.Context, f *models.HTMLForm) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forms = append(s.forms, *f)
	return nil
}
func (s *dynMockSink) AddEndpointSchema(_ context.Context, e *models.EndpointSchema) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endpointSchemas = append(s.endpointSchemas, *e)
	return nil
}
func (s *dynMockSink) AddParameter(_ context.Context, p *models.Parameter) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.params = append(s.params, *p)
	return nil
}

// startBrowser launches a headless chromium for the test, or skips the test if
// the local environment doesn't have one available. Keeps the suite green on
// CI runners without a browser installed.
func startBrowser(t *testing.T) *rod.Browser {
	t.Helper()
	bin, has := launcher.LookPath()
	if !has {
		t.Skip("chromium not available locally — skipping dynamic_browser test")
	}
	url, err := launcher.New().Bin(bin).Headless(true).Launch()
	if err != nil {
		t.Skipf("could not launch chromium: %v", err)
	}
	browser := rod.New().ControlURL(url)
	if err := browser.Connect(); err != nil {
		t.Skipf("could not connect to chromium: %v", err)
	}
	t.Cleanup(func() { _ = browser.Close() })
	return browser
}

// servePages spins up an httptest.Server returning the given path→html map.
// The "/" path defaults to a simple landing if not provided.
func servePages(t *testing.T, pages map[string]string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	for p, body := range pages {
		body := body
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, body)
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestDynamicBrowser_SimpleForm(t *testing.T) {
	browser := startBrowser(t)
	srv := servePages(t, map[string]string{
		"/": `<html><body>
			<form action="/login" method="POST">
				<input name="user" type="text" required>
				<input name="pass" type="password" required minlength="8">
				<input name="csrf" type="hidden" value="abc123">
				<button type="submit">Go</button>
			</form>
		</body></html>`,
	})

	sink := &dynMockSink{}
	opts := dynamicBrowserOpts{
		Seeds:          []string{srv.URL + "/"},
		MaxPages:       5,
		SameOriginOnly: true,
		TimeoutPerPage: 10 * time.Second,
	}
	if err := runDynamicCrawl(context.Background(), browser, opts, sink); err != nil {
		t.Fatalf("crawl: %v", err)
	}

	if len(sink.forms) != 1 {
		t.Fatalf("expected 1 form, got %d: %+v", len(sink.forms), sink.forms)
	}
	// Also assert the visited page is emitted as DiscoveredURL so downstream
	// tools see it.
	if len(sink.urls) != 1 {
		t.Errorf("expected 1 DiscoveredURL emission, got %d", len(sink.urls))
	} else if sink.urls[0].Source != "dynamic-browser" {
		t.Errorf("expected source=dynamic-browser, got %q", sink.urls[0].Source)
	}
	f := sink.forms[0]
	if !strings.HasSuffix(f.ActionURL, "/login") {
		t.Errorf("action: %s", f.ActionURL)
	}
	if !strings.EqualFold(f.Method, "POST") {
		t.Errorf("method: %s", f.Method)
	}
	if len(f.Fields) != 3 {
		t.Fatalf("expected 3 fields, got %d: %+v", len(f.Fields), f.Fields)
	}

	byName := map[string]models.FormField{}
	for _, fld := range f.Fields {
		byName[fld.Name] = fld
	}
	if !byName["user"].Required {
		t.Error("user should be required")
	}
	if byName["pass"].MinLength != 8 {
		t.Errorf("pass min_length: %d", byName["pass"].MinLength)
	}
	if byName["csrf"].Type != "hidden" {
		t.Errorf("csrf type: %s", byName["csrf"].Type)
	}
	if byName["csrf"].Value != "abc123" {
		t.Errorf("csrf value: %s", byName["csrf"].Value)
	}
}

func TestDynamicBrowser_SelectOptions(t *testing.T) {
	browser := startBrowser(t)
	srv := servePages(t, map[string]string{
		"/": `<html><body>
			<form action="/save" method="POST">
				<select name="role">
					<option value="admin">Admin</option>
					<option value="user">User</option>
					<option value="guest">Guest</option>
				</select>
			</form>
		</body></html>`,
	})

	sink := &dynMockSink{}
	if err := runDynamicCrawl(context.Background(), browser, dynamicBrowserOpts{
		Seeds: []string{srv.URL + "/"}, MaxPages: 5, SameOriginOnly: true,
		TimeoutPerPage: 10 * time.Second,
	}, sink); err != nil {
		t.Fatalf("crawl: %v", err)
	}
	if len(sink.forms) != 1 || len(sink.forms[0].Fields) != 1 {
		t.Fatalf("unexpected: %+v", sink.forms)
	}
	role := sink.forms[0].Fields[0]
	if role.Type != "select" {
		t.Errorf("type: %s", role.Type)
	}
	got := append([]string(nil), role.Options...)
	sort.Strings(got)
	want := []string{"admin", "guest", "user"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("options: got %v want %v", got, want)
	}
}

func TestDynamicBrowser_SameOriginScope(t *testing.T) {
	browser := startBrowser(t)
	srv := servePages(t, map[string]string{
		"/": `<html><body>
			<a href="/inside">inside</a>
			<a href="https://example.com/outside">outside</a>
		</body></html>`,
		"/inside": `<html><body>
			<form action="/x" method="GET"><input name="q" type="text"></form>
		</body></html>`,
	})

	sink := &dynMockSink{}
	if err := runDynamicCrawl(context.Background(), browser, dynamicBrowserOpts{
		Seeds: []string{srv.URL + "/"}, MaxPages: 5, SameOriginOnly: true,
		TimeoutPerPage: 10 * time.Second,
	}, sink); err != nil {
		t.Fatalf("crawl: %v", err)
	}

	// /inside form should be captured (same origin); example.com must not
	// produce any form (we never navigate out of origin).
	if len(sink.forms) != 1 {
		t.Fatalf("expected 1 form (from /inside), got %d", len(sink.forms))
	}
	if !strings.Contains(sink.forms[0].PageURL, "/inside") {
		t.Errorf("expected page_url to contain /inside, got %s", sink.forms[0].PageURL)
	}
}

// TestDynamicBrowser_AuthCookieInjection proves that auth cookies set via
// proto.NetworkSetCookies actually reach the server. The fixture serves
// a public landing form when no cookie, and a different (auth-only) form
// when the right cookie is present. The runner with cookies installed
// should capture the auth-only form.
func TestDynamicBrowser_AuthCookieInjection(t *testing.T) {
	browser := startBrowser(t)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		hasAuth := false
		for _, c := range r.Cookies() {
			if c.Name == "session" && c.Value == "secret-token" {
				hasAuth = true
				break
			}
		}
		if hasAuth {
			fmt.Fprint(w, `<html><body>
				<form action="/admin" method="POST">
					<input name="admin_action" type="text">
				</form>
			</body></html>`)
		} else {
			fmt.Fprint(w, `<html><body>
				<form action="/login" method="POST">
					<input name="username" type="text">
					<input name="password" type="password">
				</form>
			</body></html>`)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// Build a cookie pointed at the test server's host so CDP attaches it.
	cookies := []*proto.NetworkCookieParam{
		{Name: "session", Value: "secret-token", URL: srv.URL + "/"},
	}

	// Cookies must be installed on the browser context BEFORE navigation, the
	// same way Run() does it. Use Storage.setCookies (browser-wide) — Network
	// .setCookies only works on a target with the Network domain enabled.
	setCookies := proto.StorageSetCookies{Cookies: cookies}
	if err := setCookies.Call(browser); err != nil {
		t.Fatalf("set cookies: %v", err)
	}

	sink := &dynMockSink{}
	if err := runDynamicCrawl(context.Background(), browser, dynamicBrowserOpts{
		Seeds: []string{srv.URL + "/"}, MaxPages: 5, SameOriginOnly: true,
		TimeoutPerPage: 10 * time.Second,
	}, sink); err != nil {
		t.Fatalf("crawl: %v", err)
	}

	if len(sink.forms) != 1 {
		t.Fatalf("expected 1 auth form, got %d: %+v", len(sink.forms), sink.forms)
	}
	if !strings.HasSuffix(sink.forms[0].ActionURL, "/admin") {
		t.Errorf("expected /admin form (proves cookie reached server), got action=%s", sink.forms[0].ActionURL)
	}
	if len(sink.forms[0].Fields) != 1 || sink.forms[0].Fields[0].Name != "admin_action" {
		t.Errorf("expected admin_action field, got %+v", sink.forms[0].Fields)
	}
}

func TestDynamicBrowser_MaxPages(t *testing.T) {
	browser := startBrowser(t)
	// Build a chain of 10 pages each linking to the next; cap at 3.
	pages := map[string]string{}
	for i := 0; i < 10; i++ {
		next := fmt.Sprintf("/p%d", i+1)
		pages[fmt.Sprintf("/p%d", i)] = fmt.Sprintf(`<html><body><a href="%s">next</a><form action="/sink%d" method="POST"><input name="x" type="text"></form></body></html>`, next, i)
	}
	pages["/p10"] = `<html><body>end</body></html>`
	srv := servePages(t, pages)

	sink := &dynMockSink{}
	if err := runDynamicCrawl(context.Background(), browser, dynamicBrowserOpts{
		Seeds: []string{srv.URL + "/p0"}, MaxPages: 3, SameOriginOnly: true,
		TimeoutPerPage: 10 * time.Second,
	}, sink); err != nil {
		t.Fatalf("crawl: %v", err)
	}

	// 3 pages visited, each contributes 1 form → exactly 3 forms.
	if len(sink.forms) != 3 {
		t.Errorf("max_pages=3 should yield 3 forms, got %d", len(sink.forms))
	}
}

// ---------------------------------------------------------------------------
// S2 tests — XHR/fetch interception
// ---------------------------------------------------------------------------

// TestDynamicBrowser_XHRBodyKeys verifies that a page-initiated fetch with a
// JSON body results in an EndpointSchema with the correct body keys, method,
// URL suffix, and framework label.
func TestDynamicBrowser_XHRBodyKeys(t *testing.T) {
	browser := startBrowser(t)

	// The page fires a fetch right after DOMContentLoaded so it happens during
	// WaitLoad. We serve a static 200 for /api/users to avoid network errors.
	srv := servePages(t, map[string]string{
		"/": `<html><body>
			<script>
			document.addEventListener('DOMContentLoaded', function() {
				fetch('/api/users', {
					method: 'POST',
					headers: {'Content-Type': 'application/json'},
					body: JSON.stringify({name: 'a', email: 'b', is_admin: true})
				}).catch(function(){});
			});
			</script>
		</body></html>`,
		"/api/users": `{"ok":true}`,
	})

	sink := &dynMockSink{}
	if err := runDynamicCrawl(context.Background(), browser, dynamicBrowserOpts{
		Seeds: []string{srv.URL + "/"}, MaxPages: 1, SameOriginOnly: true,
		TimeoutPerPage: 15 * time.Second,
	}, sink); err != nil {
		t.Fatalf("crawl: %v", err)
	}

	// Allow a brief moment for the hijack handler goroutines to finish
	// delivering their results before we read the sink.
	time.Sleep(500 * time.Millisecond)

	sink.mu.Lock()
	schemas := append([]models.EndpointSchema(nil), sink.endpointSchemas...)
	sink.mu.Unlock()

	// Find the schema for /api/users (there may be others for /api/users
	// navigation or other background fetches).
	var found *models.EndpointSchema
	for i := range schemas {
		if strings.HasSuffix(schemas[i].URL, "/api/users") && schemas[i].Method == "POST" {
			found = &schemas[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("expected EndpointSchema for POST /api/users, got %d schemas: %+v", len(schemas), schemas)
	}
	if found.Framework != "xhr-intercepted" {
		t.Errorf("Framework: got %q, want \"xhr-intercepted\"", found.Framework)
	}
	if found.Confidence != 95 {
		t.Errorf("Confidence: got %d, want 95", found.Confidence)
	}

	// BodyKeys is stored as []string — marshal/unmarshal to verify contents.
	bk, ok := found.BodyKeys.([]string)
	if !ok {
		// Try JSON round-trip (some test paths may produce json.RawMessage).
		raw, _ := json.Marshal(found.BodyKeys)
		if err := json.Unmarshal(raw, &bk); err != nil || len(bk) == 0 {
			t.Fatalf("BodyKeys: expected []string, got %T: %v", found.BodyKeys, found.BodyKeys)
		}
	}
	sort.Strings(bk)
	want := []string{"email", "is_admin", "name"}
	if strings.Join(bk, ",") != strings.Join(want, ",") {
		t.Errorf("BodyKeys: got %v, want %v", bk, want)
	}
}

// TestDynamicBrowser_QueryParamsCaptured verifies that query parameters
// present in navigated-page URLs are emitted as Parameter records.
func TestDynamicBrowser_QueryParamsCaptured(t *testing.T) {
	browser := startBrowser(t)

	srv := servePages(t, map[string]string{
		"/": `<html><body>
			<a href="/foo?bar=1&baz=2">link</a>
		</body></html>`,
		"/foo": `<html><body>searched</body></html>`,
	})

	sink := &dynMockSink{}
	// MaxPages=2 so we navigate / and then /foo?bar=1&baz=2.
	if err := runDynamicCrawl(context.Background(), browser, dynamicBrowserOpts{
		Seeds: []string{srv.URL + "/"}, MaxPages: 2, SameOriginOnly: true,
		TimeoutPerPage: 10 * time.Second,
	}, sink); err != nil {
		t.Fatalf("crawl: %v", err)
	}

	sink.mu.Lock()
	params := append([]models.Parameter(nil), sink.params...)
	sink.mu.Unlock()

	byName := make(map[string]models.Parameter)
	for _, p := range params {
		if p.ParamType == "query" {
			byName[p.Name] = p
		}
	}

	for _, want := range []string{"bar", "baz"} {
		p, ok := byName[want]
		if !ok {
			t.Errorf("expected Parameter with Name=%q, got params: %+v", want, params)
			continue
		}
		if p.ParamType != "query" {
			t.Errorf("param %q: ParamType=%q, want \"query\"", want, p.ParamType)
		}
	}
}

// TestDynamicBrowser_NoXHRForStaticAssets verifies that static asset requests
// (images) do NOT produce EndpointSchema records. The XHR interceptor must
// filter by resource type.
func TestDynamicBrowser_NoXHRForStaticAssets(t *testing.T) {
	browser := startBrowser(t)

	srv := servePages(t, map[string]string{
		"/": `<html><body>
			<img src="/logo.png" alt="logo">
		</body></html>`,
		"/logo.png": `PNG`,
	})

	sink := &dynMockSink{}
	if err := runDynamicCrawl(context.Background(), browser, dynamicBrowserOpts{
		Seeds: []string{srv.URL + "/"}, MaxPages: 1, SameOriginOnly: true,
		TimeoutPerPage: 10 * time.Second,
	}, sink); err != nil {
		t.Fatalf("crawl: %v", err)
	}

	time.Sleep(300 * time.Millisecond)

	sink.mu.Lock()
	schemas := append([]models.EndpointSchema(nil), sink.endpointSchemas...)
	sink.mu.Unlock()

	for _, s := range schemas {
		if strings.HasSuffix(s.URL, "/logo.png") {
			t.Errorf("image request produced EndpointSchema: %+v", s)
		}
	}
}
