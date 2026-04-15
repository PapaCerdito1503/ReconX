import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import { api } from '../api/client'
import { DataTable } from '../components/DataTable'
import { SeverityBadge } from '../components/StatusBadge'

const SOURCE_LABELS: Record<string, { label: string; className: string }> = {
  'static-analysis': { label: 'static-analysis', className: 'bg-accent/10 text-accent border-accent/30' },
  'jsluice':         { label: 'jsluice',         className: 'bg-info/10 text-info border-info/30' },
  'js_secrets':      { label: 'js_secrets',      className: 'bg-warning/10 text-warning border-warning/30' },
  'secretfinder':    { label: 'secretfinder',    className: 'bg-muted/10 text-muted border-muted/30' },
  'katana':          { label: 'katana',          className: 'bg-success/10 text-success border-success/30' },
}

function SourcePill({ source }: { source: string }) {
  const cfg = SOURCE_LABELS[source] ?? { label: source || 'unknown', className: 'bg-muted/10 text-muted border-muted/30' }
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-[10px] font-mono font-semibold rounded border ${cfg.className}`}>
      {cfg.label}
    </span>
  )
}

function SecretValue({ value }: { value: string }) {
  const [copied, setCopied] = useState(false)
  if (!value) return <span className="text-muted text-xs">—</span>

  const isLegacyTruncated = value.endsWith('...') || value.endsWith('...[truncated]')

  const copy = async (e?: React.MouseEvent) => {
    e?.stopPropagation()
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      setTimeout(() => setCopied(false), 1200)
    } catch {}
  }
  return (
    <div className="flex items-start gap-2 max-w-xl">
      <code
        onClick={copy}
        title={isLegacyTruncated ? 'Click to copy (value was truncated at scan time — re-run the tool for the full secret)' : 'Click to copy'}
        className="text-critical text-xs bg-critical/5 hover:bg-critical/10 border border-critical/20 px-1.5 py-0.5 rounded break-all whitespace-pre-wrap flex-1 font-mono cursor-pointer transition"
      >
        {value}
        {isLegacyTruncated && <span className="ml-1 text-[10px] font-mono text-warning/80">[cut]</span>}
      </code>
      <button
        onClick={copy}
        title="Copy full value"
        className="shrink-0 text-[10px] font-mono px-1.5 py-0.5 rounded border border-border hover:bg-raised text-muted hover:text-heading transition"
      >
        {copied ? '✓ copied' : 'copy'}
      </button>
    </div>
  )
}

export function SecretsPage() {
  const { workspaceId } = useParams()
  const [data, setData] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [sourceFilter, setSourceFilter] = useState<string>('')

  useEffect(() => {
    if (!workspaceId) return
    api.listSecrets(workspaceId).then((res) => { setData(res.data); setTotal(res.total); setLoading(false) })
  }, [workspaceId])

  const sources = Array.from(new Set(data.map((d) => d.source).filter(Boolean))).sort()
  const filtered = sourceFilter ? data.filter((d) => d.source === sourceFilter) : data

  return (
    <div className="animate-fade-in">
      <div className="mb-6 flex items-end justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-xl font-bold text-heading">Secrets</h1>
          <p className="text-xs font-mono text-muted mt-1">
            {filtered.length}
            {sourceFilter && <span> of {total}</span>}
            {!sourceFilter && <span> found</span>}
          </p>
        </div>
        {sources.length > 1 && (
          <div className="flex items-center gap-1.5 flex-wrap">
            <span className="text-[10px] font-mono text-muted uppercase mr-1">source:</span>
            <button
              onClick={() => setSourceFilter('')}
              className={`text-[10px] font-mono px-2 py-0.5 rounded border transition ${
                sourceFilter === '' ? 'bg-accent/10 text-accent border-accent/40' : 'border-border text-muted hover:text-heading'
              }`}
            >
              all
            </button>
            {sources.map((s) => (
              <button
                key={s}
                onClick={() => setSourceFilter(s)}
                className={`text-[10px] font-mono px-2 py-0.5 rounded border transition ${
                  sourceFilter === s ? 'bg-accent/10 text-accent border-accent/40' : 'border-border text-muted hover:text-heading'
                }`}
              >
                {s}
              </button>
            ))}
          </div>
        )}
      </div>
      <DataTable loading={loading} data={filtered} emptyMessage="No secrets found yet"
        columns={[
          { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge severity={r.severity} /> },
          { key: 'source', label: 'Tool', render: (r) => <SourcePill source={r.source} /> },
          { key: 'secret_type', label: 'Type', mono: true, render: (r) => <span className="text-heading">{r.secret_type}</span> },
          { key: 'value', label: 'Value', render: (r) => <SecretValue value={r.value} /> },
          { key: 'source_url', label: 'Found in', mono: true, render: (r) => {
            // source_url is crawled from untrusted JS — only linkify http(s)
            // to avoid javascript:/data: XSS on click.
            const href = typeof r.source_url === 'string' && /^https?:\/\//i.test(r.source_url.trim())
              ? r.source_url
              : undefined
            return href ? (
              <a
                href={href}
                target="_blank"
                rel="noopener noreferrer"
                className="text-muted hover:text-accent text-xs truncate max-w-xs block underline decoration-dotted underline-offset-2"
                title={r.source_url}
              >
                {r.source_url}
              </a>
            ) : (
              <span className="text-muted text-xs truncate max-w-xs block" title="URL scheme not safe to navigate to">
                {r.source_url}
              </span>
            )
          }},
        ]}
      />
    </div>
  )
}
