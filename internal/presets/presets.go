package presets

import "reconx/internal/config"

// Preset defines a named configuration bundle for scan tool tuning.
type Preset struct {
	Name          string                       `json:"name"`
	DisplayName   string                       `json:"display_name"`
	Description   string                       `json:"description"`
	ToolOverrides map[string]config.ToolConfig `json:"tool_overrides"`
}

func intP(v int) *int    { return &v }
func boolP(v bool) *bool { return &v }

// registry is the ordered list of built-in presets.
var registry = []Preset{
	{
		Name:        "stealth",
		DisplayName: "Stealth",
		Description: "Low-and-slow scanning optimised to stay under WAF rate limits on production targets.",
		ToolOverrides: map[string]config.ToolConfig{
			"nuclei": {
				RateLimit: intP(5),
				Options: map[string]any{
					"concurrency": 5,
					"bulk_size":   5,
					"timeout":     20,
					"retries":     1,
					"severity":    []any{"high", "critical"},
					"exclude_tags": []any{
						"fuzz", "intrusive", "panel", "tech-detect",
						"default-logins", "exposed-panels", "misconfiguration",
						"dos", "brute-force",
					},
					"headers": []any{
						"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
					},
					"disable_update_check": true,
					"no_color":             true,
				},
			},
			"ffuf": {
				Threads:   intP(5),
				RateLimit: intP(10),
				Options: map[string]any{
					"match_codes": "200,201,301,302,401,403",
				},
			},
			"feroxbuster": {
				Threads:   intP(5),
				RateLimit: intP(10),
				Options: map[string]any{
					"mode":           "api-fuzz",
					"seed_depth_cap": 1,
					"auto_tune":      true,
				},
			},
			"katana": {
				Options: map[string]any{
					"depth":      2,
					"rate_limit": 20,
				},
			},
			"dynamic-browser": {
				Options: map[string]any{
					"max_pages":        20,
					"same_origin_only": true,
					"timeout_per_page": "15s",
				},
			},
		},
	},
	{
		Name:          "balanced",
		DisplayName:   "Balanced",
		Description:   "Default settings for each tool — the starting point for most scans.",
		ToolOverrides: map[string]config.ToolConfig{},
	},
	{
		Name:        "aggressive",
		DisplayName: "Aggressive",
		Description: "Maximum throughput for testing/staging environments with no rate-limit concerns.",
		ToolOverrides: map[string]config.ToolConfig{
			"nuclei": {
				RateLimit: intP(200),
				Options: map[string]any{
					"concurrency": 50,
					"bulk_size":   50,
					"severity":    []any{"info", "low", "medium", "high", "critical"},
					"disable_update_check": true,
					"no_color":             true,
				},
			},
			"ffuf": {
				Threads:   intP(50),
				RateLimit: intP(200),
			},
			"feroxbuster": {
				Threads:   intP(50),
				RateLimit: intP(200),
				Options: map[string]any{
					"auto_tune": true,
				},
			},
			"katana": {
				Options: map[string]any{
					"depth":      4,
					"rate_limit": 300,
				},
			},
			"dynamic-browser": {
				Options: map[string]any{
					"max_pages": 200,
				},
			},
		},
	},
	{
		Name:        "auth-aware",
		DisplayName: "Auth-Aware",
		Description: "Optimised for post-login crawling — preserves session integrity while targeting auth-specific vulnerabilities.",
		ToolOverrides: map[string]config.ToolConfig{
			"nuclei": {
				RateLimit: intP(10),
				Options: map[string]any{
					"concurrency": 10,
					"bulk_size":   10,
					"severity":    []any{"medium", "high", "critical"},
					"tags": []any{
						"sqli", "xss", "idor", "bola", "ssrf", "lfi",
						"auth-bypass", "jwt", "sensitive-data", "information-disclosure",
					},
					"exclude_tags": []any{
						"default-logins", "brute-force", "fuzz",
						"login-portal", "exposed-panels",
					},
					"disable_update_check": true,
				},
			},
			"dynamic-browser": {
				Options: map[string]any{
					"max_pages":        100,
					"same_origin_only": true,
					"timeout_per_page": "20s",
				},
			},
			"katana": {
				Options: map[string]any{
					"depth":      3,
					"rate_limit": 50,
				},
			},
			"ffuf": {
				Threads:   intP(10),
				RateLimit: intP(50),
			},
			"feroxbuster": {
				Threads:   intP(10),
				RateLimit: intP(50),
				Options: map[string]any{
					"mode":           "api-fuzz",
					"seed_depth_cap": 2,
				},
			},
		},
	},
}

// List returns all presets in registry order.
func List() []Preset {
	out := make([]Preset, len(registry))
	copy(out, registry)
	return out
}

// Get returns the preset with the given name and true, or (Preset{}, false) if
// not found.
func Get(name string) (Preset, bool) {
	for _, p := range registry {
		if p.Name == name {
			return p, true
		}
	}
	return Preset{}, false
}
