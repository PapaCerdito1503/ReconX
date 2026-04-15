// Per-result-type filter registry used by the ChainBuilder edge popover.
// Each entry defines the tags a row of that result type can carry and how
// to compute them. When an edge has `filter: [...]`, resolveTargetsForNode
// passes only the rows whose tags intersect the filter values.
//
// To add filters for a new result type: append an entry here. The popover
// UI reads `filterRegistry[parent.resultType]` at open time — no other
// code changes needed.

import { classifyURL } from './urlClassify'

export interface FilterOption {
  value: string            // stored in edge.filter; must be unique per result type
  label: string            // shown in the popover checkbox
  colorClass?: string      // Tailwind classes for the pill (bg + text + border)
  // tagFn returns a tag string (or array) if the row matches this option,
  // else null. Non-null tag will be added to the row's tagsById entry.
  tagFn: (row: any) => string | string[] | null
}

const colors = {
  accent:    'bg-accent/10 text-accent border-accent/30',
  muted:     'bg-muted/10 text-muted border-muted/30',
  medium:    'bg-medium/10 text-medium border-medium/30',
  low:       'bg-low/10 text-low border-low/30',
  high:      'bg-high/10 text-high border-high/30',
  critical:  'bg-critical/10 text-critical border-critical/30',
  completed: 'bg-completed/10 text-completed border-completed/30',
  failed:    'bg-failed/10 text-failed border-failed/30',
}

export const filterRegistry: Record<string, FilterOption[]> = {
  // URL classification already covered by classifyURL (shared with UI pills).
  urls: [
    { value: 'page',     label: 'pages',     colorClass: colors.accent,   tagFn: (r) => classifyURL(r) === 'page' ? 'page' : null },
    { value: 'asset',    label: 'assets',    colorClass: colors.muted,    tagFn: (r) => classifyURL(r) === 'asset' ? 'asset' : null },
    { value: 'endpoint', label: 'endpoints', colorClass: colors.medium,   tagFn: (r) => classifyURL(r) === 'endpoint' ? 'endpoint' : null },
    { value: 'external', label: 'external',  colorClass: colors.low,      tagFn: (r) => classifyURL(r) === 'external' ? 'external' : null },
    { value: '2xx',      label: '2xx only',  colorClass: colors.completed, tagFn: (r) => r.status_code >= 200 && r.status_code < 300 ? '2xx' : null },
    { value: '3xx',      label: '3xx only',  colorClass: colors.medium,   tagFn: (r) => r.status_code >= 300 && r.status_code < 400 ? '3xx' : null },
  ],

  subdomains: [
    { value: 'alive', label: 'alive', colorClass: colors.completed, tagFn: (r) => r.is_alive ? 'alive' : null },
    { value: 'dead',  label: 'dead',  colorClass: colors.failed,    tagFn: (r) => !r.is_alive ? 'dead' : null },
  ],

  ports: [
    { value: 'open',  label: 'open only', colorClass: colors.completed, tagFn: (r) => (r.state === 'open' || !r.state) ? 'open' : null },
    { value: 'http',  label: 'HTTP/S',    colorClass: colors.accent,    tagFn: (r) => (r.service === 'http' || r.service === 'https' || [80, 443, 8080, 8443, 8000, 3000].includes(r.port)) ? 'http' : null },
    { value: 'ssh',   label: 'SSH',       colorClass: colors.medium,    tagFn: (r) => (r.service === 'ssh' || r.port === 22) ? 'ssh' : null },
    { value: 'db',    label: 'databases', colorClass: colors.critical,  tagFn: (r) => {
      const dbs = ['mysql', 'mariadb', 'postgres', 'postgresql', 'mongodb', 'redis', 'elasticsearch', 'cassandra', 'memcached']
      const dbPorts = [3306, 5432, 27017, 6379, 9200, 9042, 11211]
      if (dbs.includes(String(r.service).toLowerCase())) return 'db'
      if (dbPorts.includes(r.port)) return 'db'
      return null
    } },
    { value: 'admin', label: 'admin panels', colorClass: colors.high, tagFn: (r) => [8080, 8081, 8443, 9000, 9090, 10000, 7474].includes(r.port) ? 'admin' : null },
  ],

  secrets: [
    { value: 'critical', label: 'critical', colorClass: colors.critical, tagFn: (r) => r.severity === 'critical' ? 'critical' : null },
    { value: 'high',     label: 'high',     colorClass: colors.high,     tagFn: (r) => r.severity === 'high' ? 'high' : null },
    { value: 'medium',   label: 'medium',   colorClass: colors.medium,   tagFn: (r) => r.severity === 'medium' ? 'medium' : null },
    { value: 'low',      label: 'low',      colorClass: colors.low,      tagFn: (r) => r.severity === 'low' ? 'low' : null },
  ],

  parameters: [
    { value: 'query',  label: 'query',  colorClass: colors.accent, tagFn: (r) => r.param_type === 'query' ? 'query' : null },
    { value: 'body',   label: 'body',   colorClass: colors.medium, tagFn: (r) => r.param_type === 'body' ? 'body' : null },
    { value: 'header', label: 'header', colorClass: colors.low,    tagFn: (r) => r.param_type === 'header' ? 'header' : null },
  ],

  vulnerabilities: [
    { value: 'critical', label: 'critical', colorClass: colors.critical, tagFn: (r) => r.severity === 'critical' ? 'critical' : null },
    { value: 'high',     label: 'high',     colorClass: colors.high,     tagFn: (r) => r.severity === 'high' ? 'high' : null },
    { value: 'medium',   label: 'medium',   colorClass: colors.medium,   tagFn: (r) => r.severity === 'medium' ? 'medium' : null },
    { value: 'low',      label: 'low',      colorClass: colors.low,      tagFn: (r) => r.severity === 'low' ? 'low' : null },
    { value: 'info',     label: 'info',     colorClass: colors.muted,    tagFn: (r) => r.severity === 'info' ? 'info' : null },
  ],

  technologies: [
    { value: 'cms',        label: 'CMS',        colorClass: colors.accent, tagFn: (r) => String(r.category).toLowerCase().includes('cms') ? 'cms' : null },
    { value: 'framework',  label: 'frameworks', colorClass: colors.medium, tagFn: (r) => String(r.category).toLowerCase().includes('framework') ? 'framework' : null },
    { value: 'js',         label: 'JS libs',    colorClass: colors.muted,  tagFn: (r) => String(r.category).toLowerCase().includes('javascript') ? 'js' : null },
    { value: 'waf',        label: 'WAF',        colorClass: colors.high,   tagFn: (r) => String(r.category).toLowerCase().includes('waf') ? 'waf' : null },
  ],

  cloud_assets: [
    { value: 'public',  label: 'public only',  colorClass: colors.critical,  tagFn: (r) => r.is_public ? 'public' : null },
    { value: 'private', label: 'private only', colorClass: colors.completed, tagFn: (r) => !r.is_public ? 'private' : null },
    { value: 'aws',     label: 'AWS',          colorClass: colors.high,      tagFn: (r) => r.provider === 'aws' ? 'aws' : null },
    { value: 'gcp',     label: 'GCP',          colorClass: colors.low,       tagFn: (r) => r.provider === 'gcp' ? 'gcp' : null },
    { value: 'azure',   label: 'Azure',        colorClass: colors.accent,    tagFn: (r) => r.provider === 'azure' ? 'azure' : null },
  ],
}

// computeTagsForRow runs every filter predicate for `resultType` against the
// row and returns the matching tag values. Called at scan completion so
// resolveTargetsForNode doesn't re-classify per lookup.
export function computeTagsForRow(resultType: string, row: any): string[] {
  const opts = filterRegistry[resultType]
  if (!opts) return []
  const tags: string[] = []
  for (const opt of opts) {
    const t = opt.tagFn(row)
    if (Array.isArray(t)) tags.push(...t)
    else if (t) tags.push(t)
  }
  return tags
}

// Whether this result type has any filter options defined.
export function hasFiltersFor(resultType: string): boolean {
  return (filterRegistry[resultType]?.length ?? 0) > 0
}
