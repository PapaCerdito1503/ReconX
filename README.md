# ReconX

Automated reconnaissance platform for penetration testing. Orchestrates 21+ tools across a 7-phase pipeline with both CLI and web interfaces.

## Features

- **7-phase recon pipeline** — passive OSINT → subdomain enum → port scan → fingerprint → content discovery → cloud hunting → vuln scan
- **21+ integrated tools** — subfinder, nmap, httpx, nuclei, ffuf, feroxbuster, katana, and more
- **8 preset workflows** — `full`, `quick`, `passive-only`, `aggressive`, `api-focused`, `cloud-hunt`, `subdomain-enum`, `web-audit`
- **Web UI** — React dashboard with real-time scan progress via WebSocket
- **Workspace isolation** — separate findings per target/engagement
- **Auth support** — basic, bearer, cookie, header, form login with CSRF extraction
- **Proxy & rate limiting** — HTTP/SOCKS proxy, Mullvad VPN rotation, per-host RPS control
- **Smart wordlists** — auto-selects wordlists based on site type and tech stack

## Quick Start

### Prerequisites

- Go 1.21+
- Node.js 18+ (for web UI)
- External tools: `subfinder`, `nmap`, `httpx`, `nuclei`, `ffuf`, `feroxbuster`, `katana`, `gowitness`, `waybackurls`, `gau`, `amass`, `puredns`, `paramspider`, `cmseek`

### Build

```bash
# Everything (Go binaries + web frontend)
make build-full

# Go binaries only
make build

# Check which tools are installed
./bin/reconx tools check
```

### Initialize Config

```bash
./bin/reconx config init
# Edit ~/.reconx/config.yaml with your API keys and preferences
```

### CLI Usage

```bash
# Create a workspace
reconx workspace create -d example.com -n "Example Inc"

# Run a scan with a workflow
reconx scan start -w <workspace-id> --workflow full -v

# Run specific phases
reconx scan start -w <workspace-id> --phases 1,2,3

# Re-run a single tool
reconx scan start -w <workspace-id> --tool subfinder

# Check results
reconx workspace show <workspace-id>
```

### Web UI

```bash
# Production
./bin/reconx-api
# Open http://127.0.0.1:8420

# Development (hot reload)
make dev-api   # terminal 1
make dev-web   # terminal 2
# Open http://localhost:5173
```

## Recon Pipeline

| Phase | Tools | Description |
|-------|-------|-------------|
| 1. Passive | whois, dns, waybackurls, gau | OSINT and historical data |
| 2. Subdomains | subfinder, crt.sh, amass, puredns | Subdomain enumeration |
| 3. Ports | nmap, shodan*, censys* | Port and service discovery |
| 4. Fingerprint | httpx, waf_detect, ssl_analyze, classify | Web tech and WAF detection |
| 5. Content | katana, ffuf, feroxbuster, paramspider, cmseek, gowitness, static-analysis | Crawling, fuzzing, screenshots |
| 6. Cloud | bucket_enum, gitdork, js_secrets | Cloud misconfig and secret hunting |
| 7. Vulns | nuclei | Template-based vulnerability scanning |

\* Requires API key in config

## Workflows

| Workflow | Phases | Use Case |
|----------|--------|----------|
| `full` | 1-7 | Complete recon pipeline |
| `quick` | 1-4 | Fast surface overview |
| `passive-only` | 1,2,6 | No active scanning |
| `aggressive` | 1-7 | All tools, large wordlists, max threads |
| `api-focused` | 1-5,7 | API endpoint discovery |
| `cloud-hunt` | 1,2,6 | Cloud misconfig focus |
| `subdomain-enum` | 1-2 | Subdomain discovery only |
| `web-audit` | 1-5,7 | Web app audit |

Workflows are YAML-based and fully editable. Create custom ones via the API or web UI.

## Configuration

Config lives at `~/.reconx/config.yaml` with a 3-level hierarchy: defaults → global → per-workspace.

```yaml
general:
  max_concurrent_tools: 4
  default_workflow: full
  rate_limit_per_host: 10

api_keys:
  shodan: ""
  censys_id: ""
  censys_secret: ""
  github_token: ""

proxy:
  url: ""
  mullvad_cli: false

wordlists:
  dns_standard: dns/subdomains-top1million-110000.txt
  web_standard: discovery/web_content/raft-medium-words.txt
```

## API

REST API on `:8420` with WebSocket event streaming.

```
GET/POST   /api/v1/workspaces
POST       /api/v1/workspaces/{id}/scans
GET        /api/v1/workspaces/{id}/subdomains
GET        /api/v1/workspaces/{id}/ports
GET        /api/v1/workspaces/{id}/vulnerabilities
GET        /api/v1/workspaces/{id}/secrets
GET        /api/v1/workspaces/{id}/export
WS         /api/v1/ws
```

## Project Structure

```
cmd/
  api/          API server entrypoint
  cli/          CLI entrypoint
internal/
  api/          REST handlers & WebSocket hub
  cli/          Cobra commands
  config/       YAML config loading & defaults
  db/           SQLite + migrations
  engine/       Scan orchestration & event bus
  httpkit/      HTTP client, auth, proxy, rate limiting
  models/       Data models
  scanner/      Tool implementations (phase1-7)
  tools/        Tool registry & executor
  wordlist/     Wordlist resolver & selector
  workflow/     Workflow parser & builtins
web/            React + Tailwind frontend
```

## License

Private.
