import { useState, useRef, useEffect } from 'react'
import { Download } from 'lucide-react'

interface Props {
  workspaceId: string
  type?: string           // "urls", "vulnerabilities", etc. Omit for workspace-wide export
  scanJobId?: string      // filter by chain run
  selectedIds?: string[]  // manual selection
  search?: string         // current search filter
}

// Types that have a URL-like field → support TXT export
const typesWithURL = new Set([
  'urls', 'discovered_urls', 'parameters', 'secrets', 'technologies',
  'html_forms', 'subdomains', 'historical_urls',
])

export function ExportButton({ workspaceId, type, scanJobId, selectedIds, search }: Props) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  // Close dropdown on outside click
  useEffect(() => {
    if (!open) return
    function handler(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [open])

  function buildURL(format: string): string {
    const params = new URLSearchParams({ format })
    if (type) params.set('type', type)
    if (scanJobId) params.set('scan_job_id', scanJobId)
    if (selectedIds && selectedIds.length > 0) params.set('ids', selectedIds.join(','))
    if (search) params.set('search', search)
    return `/api/v1/workspaces/${workspaceId}/export?${params.toString()}`
  }

  function doExport(format: string) {
    window.location.href = buildURL(format)
    setOpen(false)
  }

  const hasTXT = !type || typesWithURL.has(type)
  const hasMarkdown = !type // workspace-wide only

  return (
    <div className="relative" ref={ref}>
      <button
        onClick={() => setOpen((v) => !v)}
        title="Export results"
        className="flex items-center gap-1.5 px-2.5 py-1 rounded text-[11px] font-mono border border-border bg-surface hover:bg-raised hover:text-heading text-muted transition-all"
      >
        <Download size={12} />
        Export
      </button>

      {open && (
        <div className="absolute right-0 top-full mt-1 z-50 w-40 bg-raised border border-border rounded-lg shadow-xl py-1 text-[11px] font-mono">
          <button
            onClick={() => doExport('json')}
            className="w-full text-left px-3 py-1.5 hover:bg-surface hover:text-heading text-text transition-colors"
          >
            JSON
          </button>
          <button
            onClick={() => doExport('csv')}
            className="w-full text-left px-3 py-1.5 hover:bg-surface hover:text-heading text-text transition-colors"
          >
            CSV
          </button>
          {hasTXT && (
            <button
              onClick={() => doExport('txt')}
              className="w-full text-left px-3 py-1.5 hover:bg-surface hover:text-heading text-text transition-colors"
            >
              TXT
            </button>
          )}
          {hasMarkdown && (
            <>
              <div className="my-1 border-t border-border" />
              <button
                onClick={() => doExport('markdown')}
                className="w-full text-left px-3 py-1.5 hover:bg-surface hover:text-heading text-text transition-colors"
              >
                Markdown report
              </button>
              <button
                onClick={() => doExport('html')}
                className="w-full text-left px-3 py-1.5 hover:bg-surface hover:text-heading text-text transition-colors"
              >
                HTML report
              </button>
            </>
          )}
        </div>
      )}
    </div>
  )
}
