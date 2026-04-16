package classify_test

import (
	"testing"

	"reconx/internal/scanner/classify"
)

func TestClassify(t *testing.T) {
	ptr := func(i int) int { return i }
	_ = ptr // used below via literal

	tests := []struct {
		name string
		sig  classify.URLSignals
		want string
	}{
		// Rule 1: external source
		{
			name: "ext source → external",
			sig:  classify.URLSignals{URL: "ext:google.com/foo", Source: "ext:google.com"},
			want: "external",
		},
		// Rule 2: asset extension
		{
			name: "js extension → asset",
			sig:  classify.URLSignals{URL: "https://x.com/app.js", Source: "katana"},
			want: "asset",
		},
		{
			name: "css extension → asset",
			sig:  classify.URLSignals{URL: "https://x.com/styles/main.css", Source: "katana"},
			want: "asset",
		},
		{
			name: "woff2 extension → asset",
			sig:  classify.URLSignals{URL: "https://x.com/fonts/inter.woff2", Source: "katana"},
			want: "asset",
		},
		// Rule 3: asset path prefix
		{
			name: "static/ prefix → asset",
			sig:  classify.URLSignals{URL: "https://x.com/static/bundle.css", Source: "katana"},
			want: "asset",
		},
		{
			name: "_next/static/ prefix → asset",
			sig:  classify.URLSignals{URL: "https://x.com/_next/static/chunks/main.js", Source: "katana"},
			want: "asset",
		},
		{
			name: "/assets/ prefix → asset",
			sig:  classify.URLSignals{URL: "https://x.com/assets/logo.png", Source: "katana"},
			want: "asset",
		},
		// Rule 4: data-driven signals
		{
			name: "HasForms=true → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/login", Source: "katana", HasForms: true},
			want: "endpoint",
		},
		{
			name: "HasSchemas=true → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/dashboard", Source: "katana", HasSchemas: true},
			want: "endpoint",
		},
		{
			name: "HasParams=true → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/search", Source: "katana", HasParams: true},
			want: "endpoint",
		},
		// Rule 5: server-side extension
		{
			name: ".php extension → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/views/dashboard.php", Source: "katana"},
			want: "endpoint",
		},
		{
			name: ".asp extension → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/admin/panel.asp", Source: "katana"},
			want: "endpoint",
		},
		{
			name: ".jsp extension → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/app/view.jsp", Source: "katana"},
			want: "endpoint",
		},
		// Rule 6: API path patterns
		{
			name: "/api/v1/ path → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/api/v1/users", Source: "katana"},
			want: "endpoint",
		},
		{
			name: "/graphql path → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/graphql", Source: "katana"},
			want: "endpoint",
		},
		{
			name: "/rest/ path → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/rest/items", Source: "katana"},
			want: "endpoint",
		},
		// Rule 7: query params
		{
			name: "URL with query params → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/search?q=test&page=1", Source: "katana"},
			want: "endpoint",
		},
		// Rule 8: JSON/XML content type
		{
			name: "application/json content-type → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/data", Source: "katana", ContentType: "application/json"},
			want: "endpoint",
		},
		{
			name: "application/xml content-type → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/feed", Source: "katana", ContentType: "application/xml; charset=utf-8"},
			want: "endpoint",
		},
		// Rule 9: 401/403 without HTML
		{
			name: "401 without HTML content-type → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/secret", Source: "katana", StatusCode: 401, ContentType: ""},
			want: "endpoint",
		},
		{
			name: "403 with JSON content-type → endpoint",
			sig:  classify.URLSignals{URL: "https://x.com/admin", Source: "katana", StatusCode: 403, ContentType: "application/json"},
			want: "endpoint",
		},
		{
			name: "401 with text/html → page (HTML error page, not an API gate)",
			sig:  classify.URLSignals{URL: "https://x.com/secret", Source: "katana", StatusCode: 401, ContentType: "text/html; charset=utf-8"},
			want: "page",
		},
		// Rule 10: default page
		{
			name: "about page → page",
			sig:  classify.URLSignals{URL: "https://x.com/about", Source: "katana"},
			want: "page",
		},
		{
			name: "root → page",
			sig:  classify.URLSignals{URL: "https://x.com/", Source: "katana"},
			want: "page",
		},
		{
			name: "blog post → page",
			sig:  classify.URLSignals{URL: "https://x.com/blog/my-post", Source: "katana"},
			want: "page",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classify.Classify(tt.sig)
			if got != tt.want {
				t.Errorf("Classify(%+v) = %q, want %q", tt.sig, got, tt.want)
			}
		})
	}
}
