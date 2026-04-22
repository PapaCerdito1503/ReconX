// Parsers for pasted HTTP requests. Two formats supported: a cURL command
// (as Burp/Chrome DevTools export it) and a raw HTTP request (method +
// URL + headers + body, separated by blank line). Both produce the same
// ParsedRequest shape that matches the backend manual_requests contract.

export interface ParsedRequest {
  method: string
  url: string
  headers: Record<string, string>
  body?: string
  body_type?: string
}

// parseCurl handles the subset of curl flags that Burp / Chrome "Copy as
// cURL" produces: -X, -H, --data / --data-raw / --data-binary, -d, -b,
// --cookie, and the trailing URL. Quotes can be single or double and may
// span line breaks (Burp uses \ to continue lines). Unsupported flags are
// silently ignored — we accept only what's needed for replay.
export function parseCurl(input: string): ParsedRequest | null {
  const raw = input
    .replace(/\\\n/g, ' ')   // join continuations
    .replace(/\s+/g, ' ')
    .trim()

  if (!/^\s*curl\b/i.test(raw)) return null

  const tokens = tokenize(raw)
  // Drop the leading "curl"
  tokens.shift()

  const result: ParsedRequest = { method: 'GET', url: '', headers: {} }
  let urlCaptured = false

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    if (t === '-X' || t === '--request') {
      result.method = (tokens[++i] || 'GET').toUpperCase()
    } else if (t === '-H' || t === '--header') {
      const h = tokens[++i] || ''
      const idx = h.indexOf(':')
      if (idx > 0) {
        const key = h.slice(0, idx).trim()
        const value = h.slice(idx + 1).trim()
        result.headers[key] = value
      }
    } else if (t === '-b' || t === '--cookie') {
      result.headers['Cookie'] = tokens[++i] || ''
    } else if (t === '-d' || t === '--data' || t === '--data-raw' || t === '--data-binary' || t === '--data-urlencode') {
      result.body = tokens[++i] || ''
      // If method wasn't explicitly set, curl defaults to POST when there's a body.
      if (result.method === 'GET') result.method = 'POST'
    } else if (t === '--url') {
      result.url = tokens[++i] || ''
      urlCaptured = true
    } else if (!t.startsWith('-') && !urlCaptured) {
      result.url = t
      urlCaptured = true
    }
    // Any other flag (e.g. --compressed, -k, -v) is ignored.
  }

  if (!result.url) return null
  result.body_type = inferBodyType(result.headers, result.body)
  return result
}

// parseRawHTTP handles a raw HTTP request line + headers + body — the
// exact text Burp shows in the "Request" pane. Example:
//
//   POST /login HTTP/1.1
//   Host: example.com
//   Content-Type: application/json
//
//   {"user":"x"}
//
// The Host header is required to reconstruct the URL (scheme is assumed
// https unless the Host already has a scheme prefix).
export function parseRawHTTP(input: string): ParsedRequest | null {
  const lines = input.split(/\r?\n/)
  if (lines.length === 0) return null

  const firstLine = lines[0].trim()
  const match = firstLine.match(/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP\/\d\.\d\s*$/i)
  if (!match) return null

  const method = match[1].toUpperCase()
  const path = match[2]

  // Header names per RFC 7230 are tokens: ALPHA / DIGIT / any of !#$%&'*+-.^_`|~
  // We reject anything else as a header line to catch JSON/XML bodies pasted
  // without a blank separator — their content has ":" but the prefix before
  // it has characters (braces, brackets, quotes) that can't appear in a name.
  const HEADER_NAME_RE = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/

  const headers: Record<string, string> = {}
  let i = 1
  let sawBlankLine = false
  for (; i < lines.length; i++) {
    const line = lines[i]
    if (line.trim() === '') { sawBlankLine = true; i++; break }
    const idx = line.indexOf(':')
    const name = idx > 0 ? line.slice(0, idx).trim() : ''
    if (idx > 0 && HEADER_NAME_RE.test(name)) {
      headers[name] = line.slice(idx + 1).trim()
    } else {
      // Non-blank line that isn't a valid header — the user probably forgot
      // the blank line between headers and body. Fail loudly so the modal
      // surfaces the mistake instead of silently dropping the body.
      return null
    }
  }

  // If there are lines left after the header block but we never saw a blank
  // separator, the input is malformed in a way that would silently drop the
  // body. Refuse to guess.
  if (!sawBlankLine && i < lines.length) return null

  // Collapse empty trailing body to undefined so callers don't persist "" as
  // a body_type-less empty body.
  const rawBody = i < lines.length ? lines.slice(i).join('\n').trim() : ''
  const body = rawBody === '' ? undefined : rawBody

  const host = headers['Host'] || headers['host']
  if (!host) return null
  const scheme = host.includes('://') ? '' : 'https://'
  const url = scheme + host + path

  return {
    method,
    url,
    headers,
    body: body || undefined,
    body_type: inferBodyType(headers, body),
  }
}

function inferBodyType(headers: Record<string, string>, body: string | undefined): string | undefined {
  if (!body) return undefined
  const ct = (headers['Content-Type'] || headers['content-type'] || '').toLowerCase()
  if (ct.startsWith('application/json')) return 'json'
  if (ct.startsWith('application/x-www-form-urlencoded')) return 'form'
  if (ct.startsWith('multipart/form-data')) return 'multipart'
  return 'raw'
}

// tokenize splits a shell-style command string respecting single and
// double quotes. Escapes are kept intact inside strings; we do minimal
// unescaping (just backslash-space and backslash-newline).
function tokenize(input: string): string[] {
  const out: string[] = []
  let current = ''
  let quote: '"' | "'" | null = null

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]
    if (quote) {
      if (ch === quote) {
        quote = null
      } else if (ch === '\\' && i + 1 < input.length && (input[i + 1] === quote || input[i + 1] === '\\')) {
        current += input[++i]
      } else {
        current += ch
      }
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === ' ') {
      if (current) { out.push(current); current = '' }
      continue
    }
    current += ch
  }
  if (current) out.push(current)
  return out
}
