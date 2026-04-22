import { useCallback, useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import { api } from '../api/client'
import { parseCurl, parseRawHTTP } from '../utils/httpParser'
import { Trash2, Plus, Check, X } from 'lucide-react'

// ManualRequestsPage lets the pentester capture HTTP requests outside the
// scanner (from Burp, cURL, browser DevTools) and store them so tools
// like sqlmap can replay them later. Two input modes: paste cURL, paste
// raw HTTP. Both parse client-side to the same payload the backend expects.

interface ManualRequestRow {
  id: string
  method: string
  url: string
  source: string
  body_type?: string
  notes?: string
  created_at: string
}

export function ManualRequestsPage() {
  const { workspaceId } = useParams()
  const [rows, setRows] = useState<ManualRequestRow[]>([])
  const [loading, setLoading] = useState(false)
  const [showAddModal, setShowAddModal] = useState(false)

  const load = useCallback(async () => {
    if (!workspaceId) return
    setLoading(true)
    try {
      const data = await api.listManualRequests(workspaceId)
      setRows(Array.isArray(data) ? data : [])
    } catch {
      setRows([])
    }
    setLoading(false)
  }, [workspaceId])

  useEffect(() => { load() }, [load])

  const handleDelete = async (id: string) => {
    if (!workspaceId) return
    if (!window.confirm('¿Eliminar esta request?')) return
    await api.deleteManualRequest(workspaceId, id)
    load()
  }

  return (
    <div className="p-4 space-y-3">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-sm font-mono text-heading">Manual Requests</h1>
          <p className="text-[10px] font-mono text-muted mt-0.5">
            Requests capturados manualmente. Se usan como entrada para sqlmap y otros tools de testing activo.
          </p>
        </div>
        <button
          onClick={() => setShowAddModal(true)}
          className="px-2.5 py-1 rounded bg-accent/15 border border-accent/25 text-accent text-[10px] font-mono hover:bg-accent/25"
        >
          <span className="inline-flex items-center gap-1"><Plus size={11} />Add Request</span>
        </button>
      </div>

      {loading ? (
        <div className="text-[10px] font-mono text-muted">Cargando…</div>
      ) : rows.length === 0 ? (
        <div className="text-[10px] font-mono text-muted/70 border border-dashed border-border rounded p-4 text-center">
          No hay requests guardados. Pega un cURL o un raw HTTP para empezar.
        </div>
      ) : (
        <table className="w-full text-[10px] font-mono border border-border">
          <thead className="bg-raised/40 text-muted">
            <tr>
              <th className="text-left px-2 py-1">Method</th>
              <th className="text-left px-2 py-1">URL</th>
              <th className="text-left px-2 py-1">Source</th>
              <th className="text-left px-2 py-1">Body</th>
              <th className="text-left px-2 py-1">Created</th>
              <th className="w-10" />
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id} className="border-t border-border hover:bg-raised/30">
                <td className="px-2 py-1 text-accent">{row.method}</td>
                <td className="px-2 py-1 text-text truncate max-w-[400px]" title={row.url}>{row.url}</td>
                <td className="px-2 py-1 text-muted">{row.source}</td>
                <td className="px-2 py-1 text-muted">{row.body_type || '—'}</td>
                <td className="px-2 py-1 text-muted">{new Date(row.created_at).toLocaleString()}</td>
                <td className="px-2 py-1">
                  <button
                    onClick={() => handleDelete(row.id)}
                    className="text-muted hover:text-failed"
                    title="Eliminar"
                  >
                    <Trash2 size={11} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {showAddModal && (
        <AddRequestModal
          workspaceId={workspaceId!}
          onClose={() => setShowAddModal(false)}
          onAdded={() => { setShowAddModal(false); load() }}
        />
      )}
    </div>
  )
}

interface ModalProps {
  workspaceId: string
  onClose: () => void
  onAdded: () => void
}

function AddRequestModal({ workspaceId, onClose, onAdded }: ModalProps) {
  const [mode, setMode] = useState<'curl' | 'raw'>('curl')
  const [text, setText] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const handleSave = async () => {
    setError(null)
    const parsed = mode === 'curl' ? parseCurl(text) : parseRawHTTP(text)
    if (!parsed) {
      setError(mode === 'curl'
        ? 'No se pudo parsear el cURL. Asegúrate de que empieza con "curl " y tiene la URL.'
        : 'No se pudo parsear el raw HTTP. Formato esperado: "METHOD /path HTTP/1.1" + headers (incluyendo Host) + línea vacía + body.')
      return
    }

    setBusy(true)
    try {
      await api.createManualRequest(workspaceId, {
        source: mode === 'curl' ? 'curl-paste' : 'burp-paste',
        method: parsed.method,
        url: parsed.url,
        headers_json: JSON.stringify(parsed.headers),
        body: parsed.body,
        body_type: parsed.body_type,
      })
      onAdded()
    } catch (e: any) {
      setError(String(e?.message || e))
    }
    setBusy(false)
  }

  return (
    <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50" onClick={onClose}>
      <div
        className="bg-surface border border-border rounded-md p-4 w-[640px] max-h-[80vh] flex flex-col gap-3"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-mono text-heading">Add Request</h2>
          <button onClick={onClose} className="text-muted hover:text-text"><X size={14} /></button>
        </div>

        <div className="flex items-center gap-2 text-[10px] font-mono">
          <button
            onClick={() => setMode('curl')}
            className={`px-2 py-0.5 rounded border ${mode === 'curl' ? 'border-accent/50 text-accent bg-accent/10' : 'border-border text-muted'}`}
          >
            cURL
          </button>
          <button
            onClick={() => setMode('raw')}
            className={`px-2 py-0.5 rounded border ${mode === 'raw' ? 'border-accent/50 text-accent bg-accent/10' : 'border-border text-muted'}`}
          >
            Raw HTTP
          </button>
          <span className="text-muted/70 ml-2">
            {mode === 'curl'
              ? 'Pega un comando cURL (p.ej. "Copy as cURL" desde Chrome DevTools o Burp).'
              : 'Pega el texto crudo del request desde Burp (línea de método + headers + body).'}
          </span>
        </div>

        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          className="flex-1 min-h-[240px] bg-deep/40 border border-border rounded p-2 font-mono text-[10px] text-text focus:outline-none focus:border-accent/50"
          placeholder={mode === 'curl'
            ? 'curl \'https://api.example.com/login\' \\\n  -X POST \\\n  -H \'Content-Type: application/json\' \\\n  --data-raw \'{"user":"x","pass":"y"}\''
            : 'POST /login HTTP/1.1\nHost: api.example.com\nContent-Type: application/json\n\n{"user":"x","pass":"y"}'}
        />

        {error && <div className="text-[10px] font-mono text-failed">{error}</div>}

        <div className="flex items-center justify-end gap-2">
          <button
            onClick={onClose}
            className="px-2.5 py-1 rounded bg-elevated border border-border text-text text-[10px] font-mono hover:border-medium/30"
          >
            Cancel
          </button>
          <button
            onClick={handleSave}
            disabled={busy || !text.trim()}
            className="px-2.5 py-1 rounded bg-accent/15 border border-accent/25 text-accent text-[10px] font-mono hover:bg-accent/25 disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <span className="inline-flex items-center gap-1"><Check size={11} />Save</span>
          </button>
        </div>
      </div>
    </div>
  )
}
