// URL classification shared across views (Recon Console table, URLs page,
// schema expansion). Mirrors the Go classifier in
// internal/scanner/phase5_content/static_analysis.go so that URLs produced by
// tools that don't tag their source (katana, ffuf, jsluice) still bucket
// correctly for UI filtering.

export type URLKind = 'page' | 'asset' | 'endpoint' | 'external'

export function classifyURL(row: { url?: string; source?: string; kind?: string }): URLKind {
  // Server-side authoritative classification takes precedence.
  if (row.kind && (['page', 'asset', 'endpoint', 'external'] as string[]).includes(row.kind)) {
    return row.kind as URLKind
  }

  // Fallback: client-side heuristic for legacy rows without a kind value.
  const source = String(row.source || '')
  if (source.startsWith('ext:')) return 'external'
  if (source === 'static-analysis:page') return 'page'
  if (source === 'static-analysis:asset') return 'asset'
  if (source === 'static-analysis:endpoint') return 'endpoint'

  const url = String(row.url || '')
  let path = ''
  try { path = new URL(url).pathname.toLowerCase() } catch { path = url.toLowerCase() }

  const ext = path.includes('.') ? path.slice(path.lastIndexOf('.')) : ''
  if ([
    '.js', '.mjs', '.cjs', '.css', '.scss',
    '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico',
    '.woff', '.woff2', '.ttf', '.eot', '.otf',
    '.mp3', '.mp4', '.webm', '.pdf', '.map', '.wasm',
  ].includes(ext)) return 'asset'

  if (path.startsWith('/_next/static/') || path.startsWith('/static/') ||
      path.startsWith('/assets/') || path.startsWith('/dist/') || path.startsWith('/build/')) return 'asset'

  if (path.includes('/api/') || path.includes('/rest/') || path.startsWith('/graphql') ||
      path.includes('/graphql/') || path.includes('/rpc/') ||
      path.includes('/v1/') || path.includes('/v2/') || path.includes('/v3/')) return 'endpoint'

  return 'page'
}

export const URL_KIND_STYLES: Record<URLKind, string> = {
  page:     'bg-accent/10 text-accent border-accent/30',
  asset:    'bg-muted/10 text-muted border-muted/30',
  endpoint: 'bg-medium/10 text-medium border-medium/30',
  external: 'bg-low/10 text-low border-low/30',
}

// safeHref returns the URL only if its scheme is safe to navigate to. URLs
// discovered via crawlers/static-analysis come from untrusted third-party JS,
// so a malicious site could plant `javascript:` / `data:` URLs that would
// execute when clicked. Returns undefined for anything unsafe so the renderer
// can fall back to plain text.
export function safeHref(raw: string | undefined | null): string | undefined {
  if (!raw) return undefined
  const s = String(raw).trim()
  if (s.startsWith('/') || s.startsWith('#') || s.startsWith('?')) return s
  if (/^https?:\/\//i.test(s)) return s
  return undefined
}
