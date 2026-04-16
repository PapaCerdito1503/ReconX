package phase5

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"reconx/internal/models"
)

func TestExtractSeedDirectories(t *testing.T) {
	ok := 200
	notFound := 404

	discovered := []models.DiscoveredURL{
		{URL: "https://example.com/admin/login", StatusCode: &ok},
		{URL: "https://example.com/admin/api/v2/users", StatusCode: &ok},
		{URL: "https://example.com/static/js/app.js", StatusCode: &ok},
		{URL: "https://example.com/nothing", StatusCode: &notFound}, // should be skipped
	}

	baseTargets := []string{"https://example.com"}

	dirs := extractSeedDirectories(baseTargets, discovered, 0)

	// Expected directories (deduplicated, excluding base target):
	// /admin/, /admin/api/, /admin/api/v2/, /static/, /static/js/
	expected := []string{
		"https://example.com/admin/",
		"https://example.com/admin/api/",
		"https://example.com/admin/api/v2/",
		"https://example.com/static/",
		"https://example.com/static/js/",
	}

	sort.Strings(dirs)
	sort.Strings(expected)

	if len(dirs) != len(expected) {
		t.Fatalf("expected %d dirs, got %d: %v", len(expected), len(dirs), dirs)
	}

	for i, d := range dirs {
		if d != expected[i] {
			t.Errorf("dirs[%d] = %q, want %q", i, d, expected[i])
		}
	}
}

func TestExtractSeedDirectories_SkipsBaseTargets(t *testing.T) {
	ok := 200
	discovered := []models.DiscoveredURL{
		{URL: "https://example.com/index.html", StatusCode: &ok},
	}
	baseTargets := []string{"https://example.com"}

	dirs := extractSeedDirectories(baseTargets, discovered, 0)

	// "/" is the base target, should be skipped — no dirs returned
	if len(dirs) != 0 {
		t.Errorf("expected 0 dirs, got %d: %v", len(dirs), dirs)
	}
}

func TestExtractSeedDirectories_Empty(t *testing.T) {
	dirs := extractSeedDirectories([]string{"https://example.com"}, nil, 0)
	if len(dirs) != 0 {
		t.Errorf("expected 0 dirs, got %d", len(dirs))
	}
}

func TestExtractSeedDirectories_Cap(t *testing.T) {
	ok := 200
	// Generate 200+ unique deep paths
	var discovered []models.DiscoveredURL
	for i := 0; i < 150; i++ {
		discovered = append(discovered, models.DiscoveredURL{
			URL:        "https://example.com/a/b/c/d/e/f/g/h/" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "/file.txt",
			StatusCode: &ok,
		})
	}

	dirs := extractSeedDirectories([]string{"https://example.com"}, discovered, 0)

	if len(dirs) > 100 {
		t.Errorf("expected cap at 100, got %d", len(dirs))
	}
}

// maxClimb=1 keeps only the immediate parent of each URL, not every ancestor
// up to /. Critical for api-fuzz mode: given /api/v1/users/123, we want to
// probe /api/v1/users/ only — not /api/v1/ or /api/ with a wordlist.
func TestExtractSeedDirectories_MaxClimb(t *testing.T) {
	ok := 200
	discovered := []models.DiscoveredURL{
		{URL: "https://example.com/api/v1/users/123", StatusCode: &ok},
	}

	dirs := extractSeedDirectories([]string{"https://example.com"}, discovered, 1)

	if len(dirs) != 1 {
		t.Fatalf("maxClimb=1: expected 1 dir, got %d: %v", len(dirs), dirs)
	}
	if dirs[0] != "https://example.com/api/v1/users/" {
		t.Errorf("expected /api/v1/users/, got %s", dirs[0])
	}
}

// maxClimb=2 keeps two levels above the file. Verifies the cap is applied
// per-URL, not globally.
func TestExtractSeedDirectories_MaxClimbTwo(t *testing.T) {
	ok := 200
	discovered := []models.DiscoveredURL{
		{URL: "https://example.com/api/v1/users/123", StatusCode: &ok},
	}

	dirs := extractSeedDirectories([]string{"https://example.com"}, discovered, 2)

	sort.Strings(dirs)
	expected := []string{
		"https://example.com/api/v1/",
		"https://example.com/api/v1/users/",
	}
	sort.Strings(expected)

	if len(dirs) != 2 {
		t.Fatalf("maxClimb=2: expected 2 dirs, got %d: %v", len(dirs), dirs)
	}
	for i := range dirs {
		if dirs[i] != expected[i] {
			t.Errorf("dirs[%d]=%q, want %q", i, dirs[i], expected[i])
		}
	}
}

func TestIsNonAPIResponse(t *testing.T) {
	cases := []struct {
		name        string
		contentType string
		url         string
		want        bool
	}{
		{"html extension", "", "https://x.com/index.html", true},
		{"js extension", "", "https://x.com/static/app.js", true},
		{"css extension", "", "https://x.com/main.css", true},
		{"png extension", "", "https://x.com/logo.png", true},
		{"svg extension", "", "https://x.com/icon.svg", true},
		{"woff2 extension", "", "https://x.com/font.woff2", true},
		{"map extension", "", "https://x.com/app.js.map", true},
		{"content-type text/html", "text/html; charset=utf-8", "https://x.com/foo", true},
		{"content-type image/png", "image/png", "https://x.com/foo", true},
		{"content-type font/woff2", "font/woff2", "https://x.com/foo", true},
		{"content-type text/css", "text/css", "https://x.com/foo", true},
		// Should NOT be filtered
		{"application/json", "application/json", "https://x.com/api/users", false},
		{"api path no extension", "", "https://x.com/api/v1/users", false},
		{"json extension", "", "https://x.com/api/config.json", false},
		{"empty", "", "https://x.com/anything", false},
		{"xml api", "application/xml", "https://x.com/api/data", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := isNonAPIResponse(c.contentType, c.url)
			if got != c.want {
				t.Errorf("isNonAPIResponse(%q, %q) = %v, want %v", c.contentType, c.url, got, c.want)
			}
		})
	}
}

// feroxMockSink mirrors ffufMockSink for capturing DiscoveredURL writes.
type feroxMockSink struct {
	urls []models.DiscoveredURL
}

func (s *feroxMockSink) AddSubdomain(context.Context, *models.Subdomain) error        { return nil }
func (s *feroxMockSink) AddPort(context.Context, *models.Port) error                  { return nil }
func (s *feroxMockSink) AddTechnology(context.Context, *models.Technology) error      { return nil }
func (s *feroxMockSink) AddVulnerability(context.Context, *models.Vulnerability) error { return nil }
func (s *feroxMockSink) AddDNSRecord(context.Context, *models.DNSRecord) error        { return nil }
func (s *feroxMockSink) AddWhoisRecord(context.Context, *models.WhoisRecord) error    { return nil }
func (s *feroxMockSink) AddHistoricalURL(context.Context, *models.HistoricalURL) error { return nil }
func (s *feroxMockSink) AddParameter(context.Context, *models.Parameter) error        { return nil }
func (s *feroxMockSink) AddScreenshot(context.Context, *models.Screenshot) error      { return nil }
func (s *feroxMockSink) AddCloudAsset(context.Context, *models.CloudAsset) error      { return nil }
func (s *feroxMockSink) AddSecret(context.Context, *models.Secret) error              { return nil }
func (s *feroxMockSink) AddSiteClassification(context.Context, *models.SiteClassification) error {
	return nil
}
func (s *feroxMockSink) AddEndpointSchema(context.Context, *models.EndpointSchema) error { return nil }
func (s *feroxMockSink) AddHTMLForm(context.Context, *models.HTMLForm) error              { return nil }
func (s *feroxMockSink) LogLine(context.Context, string, string)                          {}
func (s *feroxMockSink) AddDiscoveredURL(_ context.Context, u *models.DiscoveredURL) error {
	s.urls = append(s.urls, *u)
	return nil
}

func writeFeroxNDJSON(t *testing.T, dir string, results []feroxResult) string {
	t.Helper()
	var lines []byte
	for _, r := range results {
		// use the package-visible JSON tags; simple manual formatting keeps
		// the test independent of json.Marshal ordering.
		line := `{"url":"` + r.URL + `","status":` + itoa(r.Status) +
			`,"content_length":` + itoa(r.ContentLength) +
			`,"content_type":"` + r.ContentType + `","type":"response"}` + "\n"
		lines = append(lines, []byte(line)...)
	}
	path := filepath.Join(dir, "ferox-out.ndjson")
	if err := os.WriteFile(path, lines, 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func itoa(n int) string {
	// small helper: avoid importing strconv at the top of a test-only block.
	if n == 0 {
		return "0"
	}
	neg := false
	if n < 0 {
		neg = true
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func TestParseFeroxOutput_ApiFuzzModeFiltersAssets(t *testing.T) {
	dir := t.TempDir()
	results := []feroxResult{
		{URL: "https://x.com/api/v1/users", Status: 200, ContentType: "application/json"},
		{URL: "https://x.com/static/app.js", Status: 200, ContentType: "application/javascript"},
		{URL: "https://x.com/main.css", Status: 200, ContentType: "text/css"},
		{URL: "https://x.com/index.html", Status: 200, ContentType: "text/html"},
		{URL: "https://x.com/api/v1/config", Status: 401, ContentType: "application/json"},
	}
	path := writeFeroxNDJSON(t, dir, results)

	sink := &feroxMockSink{}
	parseFeroxOutput(context.Background(), path, "https://x.com", sink, true)

	if len(sink.urls) != 2 {
		t.Fatalf("api-fuzz mode should keep only 2 API responses, got %d: %+v", len(sink.urls), sink.urls)
	}
	kept := map[string]bool{}
	for _, u := range sink.urls {
		kept[u.URL] = true
	}
	if !kept["https://x.com/api/v1/users"] || !kept["https://x.com/api/v1/config"] {
		t.Errorf("expected both /api/v1/users and /api/v1/config kept, got %+v", kept)
	}
}

func TestParseFeroxOutput_DiscoveryModeKeepsAssets(t *testing.T) {
	dir := t.TempDir()
	results := []feroxResult{
		{URL: "https://x.com/api/v1/users", Status: 200, ContentType: "application/json"},
		{URL: "https://x.com/static/app.js", Status: 200, ContentType: "application/javascript"},
	}
	path := writeFeroxNDJSON(t, dir, results)

	sink := &feroxMockSink{}
	parseFeroxOutput(context.Background(), path, "https://x.com", sink, false)

	if len(sink.urls) != 2 {
		t.Fatalf("discovery mode should keep all 2 responses, got %d", len(sink.urls))
	}
}
