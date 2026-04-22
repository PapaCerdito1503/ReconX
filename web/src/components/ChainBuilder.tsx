import { useCallback, useEffect, useMemo, useRef, useState, type MouseEvent, type DragEvent } from 'react'
import { clsx } from 'clsx'
import { Play, Pause, RotateCcw, Link2, Trash2, Filter, RefreshCw, Plus, Minus, Maximize2, ChevronUp, ChevronDown } from 'lucide-react'
import type { ChainRunState, NodeStatus, ReconEdge, ReconNode } from '../store/reconSession'
import type { ToolDescriptor, ToolRegistryEntry } from '../api/client'
import { filterRegistry, hasFiltersFor } from '../utils/filterRegistry'
import { riskStyle } from '../utils/riskLevel'
import { NodeOptionsPanel } from './NodeOptionsPanel'
import { PresetSelector } from './PresetSelector'

interface Props {
  nodes: ReconNode[]
  edges: ReconEdge[]
  runState: ChainRunState
  tools: ToolRegistryEntry[]
  // Tells the ChainBuilder what result type each parent node produces so the
  // edge filter popover can show the right options. Derived from nodeOutputRef
  // in ReconConsolePage. Missing entry = filter badge hidden for that edge.
  parentResultType?: (nodeId: string) => string | undefined
  onAddNode: (toolName: string, x: number, y: number) => string
  onMoveNode: (nodeId: string, x: number, y: number) => void
  onRemoveNode: (nodeId: string) => void
  onConnectNodes: (from: string, to: string) => void
  onDisconnectEdge: (edgeId: string) => void
  onSetEdgeFilter?: (edgeId: string, filter: string[] | undefined) => void
  onRerunNode?: (nodeId: string) => void
  onStart: () => void
  onPause: () => void
  onResume: () => void
  onReset: () => void
  connectionHint?: string | null
  getEdgeClass?: (fromNodeId: string, toNodeId: string) => 'valid' | 'unrelated' | 'invalid'
  getToolCompatibility?: (fromNodeId: string, toToolName: string) => 'valid' | 'unrelated' | 'invalid'
  onAddToolAndLink?: (fromNodeId: string, toToolName: string) => void
  onPresetChange?: (toolOverrides: Record<string, any>) => void
  // chainHasInvalidNodes = any node in the canvas has at least one required
  // input unsatisfied. The Run button refuses to start while this is true.
  chainHasInvalidNodes?: boolean
  // nodeValidationReasons returns Spanish explanations for why a given node
  // is invalid (empty slice when valid). Rendered as a tooltip on the node.
  nodeValidationReasons?: (nodeId: string) => string[]
  // descriptorForTool is the bridge between a node's toolName and its
  // full ToolDescriptor. Used by the options panel to render the form.
  // Undefined when the runner hasn't been migrated to the new framework.
  descriptorForTool?: (toolName: string) => ToolDescriptor | null
  onNodeOptionsChange?: (nodeId: string, options: Record<string, unknown>) => void
}

const statusClass: Record<NodeStatus, string> = {
  pending: 'border-border text-muted bg-surface',
  running: 'border-running/40 text-running bg-running/10',
  completed: 'border-completed/40 text-completed bg-completed/10',
  failed: 'border-failed/40 text-failed bg-failed/10',
  blocked: 'border-medium/40 text-medium bg-medium/10',
}

export function ChainBuilder({
  nodes,
  edges,
  runState,
  tools,
  onAddNode,
  onMoveNode,
  onRemoveNode,
  onConnectNodes,
  onDisconnectEdge,
  onSetEdgeFilter,
  onRerunNode,
  parentResultType,
  onStart,
  onPause,
  onResume,
  onReset,
  connectionHint,
  getEdgeClass,
  getToolCompatibility,
  onAddToolAndLink,
  onPresetChange,
  chainHasInvalidNodes,
  nodeValidationReasons,
  descriptorForTool,
  onNodeOptionsChange,
}: Props) {
  const canvasRef = useRef<HTMLDivElement>(null)
  // Inner transformed/sized layer. All node coordinates live in its
  // un-scaled coordinate system, so getBoundingClientRect on this ref is
  // the source of truth for mouse → content conversion regardless of scroll
  // position or zoom level.
  const contentRef = useRef<HTMLDivElement>(null)
  const [draggingNode, setDraggingNode] = useState<string | null>(null)
  const [dragOffset, setDragOffset] = useState({ x: 0, y: 0 })
  const [selectedSourceNodeId, setSelectedSourceNodeId] = useState<string | null>(null)
  const [linkDragSourceId, setLinkDragSourceId] = useState<string | null>(null)
  const [hoveredTargetNodeId, setHoveredTargetNodeId] = useState<string | null>(null)
  const [pointer, setPointer] = useState<{ x: number; y: number } | null>(null)
  // Zoom state. 1 = 100%, clamped to [0.3, 2]. Pan is handled by native
  // scrollbars on the outer container (cheaper and more accessible than a
  // custom drag-to-pan implementation).
  const [zoom, setZoom] = useState(1)

  // Collapsed state persisted to localStorage so the user's preference
  // survives reloads. Collapse frees vertical space for the results/logs
  // panels below when the user is past the chain-editing phase.
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try { return localStorage.getItem('chainbuilder:collapsed') === '1' } catch { return false }
  })
  useEffect(() => {
    try { localStorage.setItem('chainbuilder:collapsed', collapsed ? '1' : '0') } catch {}
  }, [collapsed])

  // Content area sized to the bounding box of the current nodes plus a small
  // amount of drop headroom. Intentionally tight — a large padding inflates
  // the canvas (and therefore the whole section) even when nodes are clustered
  // at the top. Horizontal gets more headroom than vertical because users
  // typically chain left-to-right and need room to drop downstream tools.
  const contentBounds = useMemo(() => {
    const nodeWidth = 140
    const nodeHeight = 80
    const hPadding = 300 // room to the right for downstream drops
    const vPadding = 80  // room below for one extra row of drops
    let maxX = 600
    let maxY = 120
    for (const n of nodes) {
      if (n.x + nodeWidth > maxX) maxX = n.x + nodeWidth
      if (n.y + nodeHeight > maxY) maxY = n.y + nodeHeight
    }
    return { width: maxX + hPadding, height: maxY + vPadding }
  }, [nodes])

  // Derived canvas height — hugs the content and grows unbounded. When nodes
  // extend far down, the whole ChainBuilder section grows and the page scrolls
  // around it, instead of the canvas scrolling internally. Sibling columns
  // mirror this height so the 3-column layout stays aligned.
  // Floor of 360 keeps a usable canvas when empty.
  const canvasHeight = useMemo(() => {
    const desired = contentBounds.height * zoom + 24
    return Math.max(360, desired)
  }, [contentBounds.height, zoom])

  // Convert a mouse event's clientX/Y to content-space coordinates. Accounts
  // for scroll position AND zoom because `contentRect` reflects both.
  const toContentCoords = useCallback((e: { clientX: number; clientY: number }) => {
    const rect = contentRef.current?.getBoundingClientRect()
    if (!rect) return { x: 0, y: 0 }
    return {
      x: (e.clientX - rect.left) / zoom,
      y: (e.clientY - rect.top) / zoom,
    }
  }, [zoom])
  // Which edge's filter popover is open. Null = no popover.
  const [edgePopover, setEdgePopover] = useState<{ edgeId: string; x: number; y: number } | null>(null)
  // Currently selected graph element — drives keyboard Delete behavior.
  // Clicking a node or edge selects it; Escape or clicking canvas clears.
  const [selected, setSelected] = useState<{ kind: 'node' | 'edge'; id: string } | null>(null)

  // Keyboard shortcut: Delete / Backspace removes the selected element.
  // We listen on window with a guard that ignores events when an input/textarea
  // has focus so typing in the tool search doesn't delete the graph.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Delete' && e.key !== 'Backspace') return
      const t = e.target as HTMLElement | null
      if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.isContentEditable)) return
      if (!selected) return
      e.preventDefault()
      if (selected.kind === 'node') onRemoveNode(selected.id)
      else onDisconnectEdge(selected.id)
      setSelected(null)
    }
    const onEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { setSelected(null); setEdgePopover(null) }
    }
    window.addEventListener('keydown', onKey)
    window.addEventListener('keydown', onEsc)
    return () => {
      window.removeEventListener('keydown', onKey)
      window.removeEventListener('keydown', onEsc)
    }
  }, [selected, onRemoveNode, onDisconnectEdge])

  // Throttle pointer updates with rAF to avoid re-render on every drag pixel
  const pointerRef = useRef<{ x: number; y: number } | null>(null)
  const rafRef = useRef<number>(0)
  const updatePointerThrottled = useCallback((x: number, y: number) => {
    pointerRef.current = { x, y }
    if (!rafRef.current) {
      rafRef.current = requestAnimationFrame(() => {
        setPointer(pointerRef.current)
        rafRef.current = 0
      })
    }
  }, [])
  useEffect(() => () => { if (rafRef.current) cancelAnimationFrame(rafRef.current) }, [])

  const toolList = useMemo(() => tools.filter((t) => t.available), [tools])

  // Group the catalog by backend phase so tools with related purpose cluster
  // together (passive recon, subdomains, ports, fingerprint, content, cloud,
  // vulns). Backend already emits phase_name, so no frontend taxonomy to keep
  // in sync.
  const groupedTools = useMemo(() => {
    const groups = new Map<number, { phase: number; name: string; tools: ToolRegistryEntry[] }>()
    for (const t of toolList) {
      const g = groups.get(t.phase)
      if (g) g.tools.push(t)
      else groups.set(t.phase, { phase: t.phase, name: t.phase_name, tools: [t] })
    }
    const sorted = Array.from(groups.values()).sort((a, b) => a.phase - b.phase)
    for (const g of sorted) g.tools.sort((a, b) => a.name.localeCompare(b.name))
    return sorted
  }, [toolList])

  // Per-phase collapse state, persisted so reloads remember which sections
  // the user had closed. Stored as a comma-separated list of phase numbers.
  const [collapsedPhases, setCollapsedPhases] = useState<Set<number>>(() => {
    try {
      const raw = localStorage.getItem('chainbuilder:catalog:collapsed') || ''
      return new Set(raw.split(',').map((s) => Number(s)).filter((n) => !Number.isNaN(n)))
    } catch { return new Set() }
  })
  useEffect(() => {
    try {
      localStorage.setItem('chainbuilder:catalog:collapsed', Array.from(collapsedPhases).join(','))
    } catch {}
  }, [collapsedPhases])
  const togglePhase = useCallback((phase: number) => {
    setCollapsedPhases((prev) => {
      const next = new Set(prev)
      if (next.has(phase)) next.delete(phase)
      else next.add(phase)
      return next
    })
  }, [])
  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes])
  const suggestedTargets = useMemo(() => {
    if (!selectedSourceNodeId) return []
    return nodes
      .filter((n) => n.id !== selectedSourceNodeId)
      .filter((n) => !edges.some((e) => e.from === selectedSourceNodeId && e.to === n.id))
      .map((n) => {
        const kind = getEdgeClass?.(selectedSourceNodeId, n.id) || 'invalid'
        return { node: n, kind }
      })
      .filter((x) => x.kind !== 'invalid')
      .sort((a, b) => (a.kind === b.kind ? 0 : a.kind === 'valid' ? -1 : 1))
  }, [selectedSourceNodeId, nodes, edges, getEdgeClass])
  const globalToolSuggestions = useMemo(() => {
    if (!selectedSourceNodeId || !getToolCompatibility) return []
    const sourceTool = nodeMap.get(selectedSourceNodeId)?.toolName
    return toolList
      .filter((t) => t.name !== sourceTool)
      .map((t) => ({ tool: t, kind: getToolCompatibility(selectedSourceNodeId, t.name) }))
      .filter((x) => x.kind !== 'invalid')
      .sort((a, b) => (a.kind === b.kind ? a.tool.name.localeCompare(b.tool.name) : a.kind === 'valid' ? -1 : 1))
  }, [selectedSourceNodeId, getToolCompatibility, toolList, nodeMap])

  const beginNodeDrag = (e: MouseEvent, node: ReconNode) => {
    e.preventDefault()
    // Capture the offset between the mouse and the node's origin in content
    // space, so zoom level doesn't warp what the user grabbed.
    const mc = toContentCoords(e)
    setDraggingNode(node.id)
    setDragOffset({ x: mc.x - node.x, y: mc.y - node.y })
  }

  const handleCanvasMouseMove = (e: MouseEvent) => {
    if (!draggingNode) return
    const mc = toContentCoords(e)
    const nextX = Math.max(8, mc.x - dragOffset.x)
    const nextY = Math.max(8, mc.y - dragOffset.y)
    onMoveNode(draggingNode, nextX, nextY)
  }

  const handleCanvasMouseUp = () => {
    if (draggingNode) setDraggingNode(null)
  }

  const handlePaletteDragStart = (e: DragEvent, toolName: string) => {
    e.dataTransfer.setData('application/recon-tool', toolName)
    e.dataTransfer.effectAllowed = 'copy'
  }

  const handleOutputDragStart = (e: DragEvent, nodeId: string) => {
    setSelectedSourceNodeId(nodeId)
    setLinkDragSourceId(nodeId)
    e.dataTransfer.setData('application/recon-edge-source', nodeId)
    e.dataTransfer.effectAllowed = 'link'
  }

  const handleCanvasDrop = (e: DragEvent) => {
    e.preventDefault()
    setLinkDragSourceId(null)
    setHoveredTargetNodeId(null)
    setPointer(null)
    const toolName = e.dataTransfer.getData('application/recon-tool')
    if (toolName) {
      const mc = toContentCoords(e)
      onAddNode(toolName, Math.max(8, mc.x - 70), Math.max(8, mc.y - 28))
    }
  }

  const handleTargetDrop = (e: DragEvent, targetNodeId: string) => {
    e.preventDefault()
    setHoveredTargetNodeId(null)
    setLinkDragSourceId(null)
    setPointer(null)
    const sourceNodeId = e.dataTransfer.getData('application/recon-edge-source')
    if (!sourceNodeId || sourceNodeId === targetNodeId) return
    onConnectNodes(sourceNodeId, targetNodeId)
  }

  return (
    <div className="bg-surface border border-border rounded-lg overflow-hidden mb-3">
      <div className="px-3 py-2 border-b border-border flex items-center justify-between gap-3">
        <div className="flex items-center gap-2 min-w-0 flex-1">
          {/* Collapse toggle — minimizes the canvas area to free vertical
              space for results/logs. The header (title + controls + summary)
              stays visible so the user can still Run/Pause/Reset and see how
              big their chain is without expanding. */}
          <button
            onClick={() => setCollapsed((v) => !v)}
            className="shrink-0 p-1 rounded border border-border hover:border-accent/40 text-muted hover:text-accent"
            title={collapsed ? 'Expand canvas' : 'Collapse canvas'}
          >
            {collapsed ? <ChevronDown size={12} /> : <ChevronUp size={12} />}
          </button>
          <div className="min-w-0">
            <h3 className="text-[11px] font-mono uppercase tracking-wider text-heading">Chain Builder</h3>
            {collapsed ? (
              <p className="text-[10px] font-mono text-muted truncate">
                {nodes.length} node{nodes.length === 1 ? '' : 's'}, {edges.length} edge{edges.length === 1 ? '' : 's'} — click ▾ to edit
              </p>
            ) : (
              <p className="text-[10px] font-mono text-muted">Drag tools into canvas and link output -&gt; input</p>
            )}
            {connectionHint && !collapsed && <p className="text-[10px] font-mono text-medium mt-1">{connectionHint}</p>}
          </div>
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          {onPresetChange && (
            <PresetSelector onPresetChange={onPresetChange} />
          )}
          <button
            onClick={runState === 'paused' ? onResume : onStart}
            disabled={!!chainHasInvalidNodes && runState !== 'paused'}
            title={chainHasInvalidNodes
              ? 'La cadena tiene uno o más nodos con inputs requeridos sin satisfacer. Corrige las conexiones marcadas en rojo antes de ejecutar.'
              : undefined}
            className="px-2.5 py-1 rounded bg-accent/15 border border-accent/25 text-accent text-[10px] font-mono hover:bg-accent/25 disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <span className="inline-flex items-center gap-1">{runState === 'paused' ? <Play size={11} /> : <Play size={11} />}{runState === 'paused' ? 'Resume' : 'Run Chain'}</span>
          </button>
          <button
            onClick={onPause}
            disabled={runState !== 'running'}
            className="px-2.5 py-1 rounded bg-elevated border border-border text-text text-[10px] font-mono disabled:opacity-40"
          >
            <span className="inline-flex items-center gap-1"><Pause size={11} />Pause</span>
          </button>
          <button
            onClick={onReset}
            className="px-2.5 py-1 rounded bg-elevated border border-border text-text text-[10px] font-mono hover:border-medium/30"
          >
            <span className="inline-flex items-center gap-1"><RotateCcw size={11} />Reset</span>
          </button>
        </div>
      </div>

      {/* Full editor — 3-column grid (palette/canvas/connections). Only
          rendered when expanded so results below get vertical breathing room.
          The graph state (nodes, edges) lives in the zustand store in the
          parent, so unmounting this section doesn't destroy the chain —
          re-expanding renders exactly what was there before. */}
      {!collapsed && <>

      <div className="grid grid-cols-[220px_1fr_210px]">
        {/* Palette — outer div stretches with the grid so borders and background
            run the full canvas height when the canvas grows. Inner div holds
            the actual scrollable tool list, capped at a sane height so it
            never tries to match a tall canvas — avoiding the "tons of dead
            space between the last tool and the bottom" effect. */}
        <div className="border-r border-border">
          <div className="p-2 space-y-1 overflow-y-auto max-h-[520px]">
          <div className="text-[10px] font-mono text-muted uppercase tracking-wider px-1">Sources</div>
          <div
            draggable
            onDragStart={(e) => handlePaletteDragStart(e, '__workspace__')}
            className="px-2 py-1.5 rounded border border-accent/40 hover:border-accent/60 hover:bg-accent/5 cursor-grab active:cursor-grabbing bg-accent/[0.03]"
            title="Arrastra al canvas. Produce el dominio del workspace — conéctalo a tools que requieren 'domain'."
          >
            <div className="text-[11px] font-mono text-accent">Workspace Target</div>
            <div className="text-[9px] font-mono text-muted">produces: domain</div>
          </div>
          <div className="text-[10px] font-mono text-muted uppercase tracking-wider px-1 pt-1">Tool Catalog</div>
          {groupedTools.map((group) => {
            const isCollapsed = collapsedPhases.has(group.phase)
            return (
              <div key={group.phase} className="space-y-1">
                <button
                  onClick={() => togglePhase(group.phase)}
                  className="w-full flex items-center justify-between px-1 py-0.5 text-[9px] font-mono text-muted uppercase tracking-wider hover:text-accent"
                  title={isCollapsed ? 'Expand' : 'Collapse'}
                >
                  <span className="inline-flex items-center gap-1">
                    {isCollapsed ? <ChevronDown size={9} /> : <ChevronUp size={9} />}
                    {group.name}
                  </span>
                  <span className="text-muted/60">{group.tools.length}</span>
                </button>
                {!isCollapsed && group.tools.map((tool) => {
                  const risk = riskStyle(tool.descriptor?.risk)
                  return (
                  <div
                    key={tool.name}
                    draggable
                    onDragStart={(e) => handlePaletteDragStart(e, tool.name)}
                    className="px-2 py-1.5 rounded border border-border hover:border-accent/40 hover:bg-raised/50 cursor-grab active:cursor-grabbing"
                    title={risk ? `${tool.name} — ${risk.tooltip}` : 'Drag to canvas'}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <div className="text-[11px] font-mono text-heading truncate">{tool.name}</div>
                      {risk && (
                        <span className={clsx('text-[8px] font-mono uppercase px-1 rounded border', risk.badgeClass)}>
                          {risk.label}
                        </span>
                      )}
                    </div>
                    <div className="text-[9px] font-mono text-muted">{tool.phase_name}</div>
                  </div>
                  )
                })}
              </div>
            )
          })}
          </div> {/* end inner scroll */}
        </div>

        <div
          ref={canvasRef}
          className="relative bg-deep/30 overflow-auto"
          style={{ height: canvasHeight }}
          onClick={() => { setSelected(null); setEdgePopover(null) }}
          onMouseMove={handleCanvasMouseMove}
          onMouseUp={handleCanvasMouseUp}
          onMouseLeave={handleCanvasMouseUp}
          onWheel={(e) => {
            // Ctrl/Cmd + wheel = zoom. Plain wheel falls through to native
            // scroll (pan) so touchpad users can still navigate naturally.
            if (!(e.ctrlKey || e.metaKey)) return
            e.preventDefault()
            setZoom((z) => Math.max(0.3, Math.min(2, z - e.deltaY * 0.0015)))
          }}
          onDragOver={(e) => {
            e.preventDefault()
            const mc = toContentCoords(e)
            updatePointerThrottled(mc.x, mc.y)
          }}
          onDrop={handleCanvasDrop}
        >
          {/* Zoom controls overlay — fixed to the viewport so they're always
              reachable no matter how the canvas is scrolled. */}
          <div className="sticky top-2 left-2 z-30 inline-flex flex-col gap-0.5 bg-surface/90 border border-border rounded shadow p-0.5 w-fit"
               style={{ float: 'left' }}>
            <button
              onClick={(e) => { e.stopPropagation(); setZoom((z) => Math.min(2, z + 0.1)) }}
              className="p-1 rounded hover:bg-raised text-muted hover:text-accent"
              title="Zoom in (Ctrl+scroll)"
            >
              <Plus size={11} />
            </button>
            <button
              onClick={(e) => { e.stopPropagation(); setZoom((z) => Math.max(0.3, z - 0.1)) }}
              className="p-1 rounded hover:bg-raised text-muted hover:text-accent"
              title="Zoom out"
            >
              <Minus size={11} />
            </button>
            <button
              onClick={(e) => {
                e.stopPropagation()
                setZoom(1)
                canvasRef.current?.scrollTo({ left: 0, top: 0, behavior: 'smooth' })
              }}
              className="p-1 rounded hover:bg-raised text-muted hover:text-accent"
              title="Reset view (100%)"
            >
              <Maximize2 size={11} />
            </button>
            <div className="text-[9px] font-mono text-muted/70 text-center py-0.5">
              {Math.round(zoom * 100)}%
            </div>
          </div>

          {/* Inner layer — sized to fit existing nodes plus padding headroom.
              Avoids the dead-zone of a fixed 4000×3000 area. Grows as nodes
              move further right/down. Transform: scale applies zoom;
              coordinates stay in the un-scaled content space. */}
          <div
            ref={contentRef}
            className="relative"
            style={{
              width: contentBounds.width,
              height: contentBounds.height,
              transform: `scale(${zoom})`,
              transformOrigin: '0 0',
            }}
          >
          <svg className="absolute inset-0 w-full h-full" style={{ pointerEvents: 'none' }}>
          {edges.map((edge) => {
            const from = nodeMap.get(edge.from)
            const to = nodeMap.get(edge.to)
            if (!from || !to) return null
            const edgeClass = getEdgeClass?.(edge.from, edge.to) || 'direct'
            const x1 = from.x + 140
            const y1 = from.y + 28
            const x2 = to.x
            const y2 = to.y + 28
            const c1x = x1 + Math.max(30, (x2 - x1) / 2)
            const c2x = x2 - Math.max(30, (x2 - x1) / 2)
            const d = `M ${x1},${y1} C ${c1x},${y1} ${c2x},${y2} ${x2},${y2}`
            const colorClass =
              edgeClass === 'valid'
                ? 'text-completed/70'
                : edgeClass === 'unrelated'
                  ? 'text-medium/70'
                  : 'text-failed/70'
            const edgeTitle =
              edgeClass === 'valid'
                ? 'Conexión válida: los tipos producidos por la fuente coinciden con un input del destino.'
                : edgeClass === 'unrelated'
                  ? 'Conexión permitida pero decorativa: la fuente no produce ningún tipo que el destino consuma.'
                  : 'Conexión inválida: el destino tiene un input requerido que la fuente no produce.'
            const isSelected = selected?.kind === 'edge' && selected.id === edge.id
              return (
                <g key={edge.id} style={{ pointerEvents: 'auto' }}>
                  <title>{edgeTitle}</title>
                  {/* Invisible thick path acts as a hit target — real stroke is thin. */}
                  <path d={d} stroke="transparent" strokeWidth="14" fill="none" style={{ cursor: 'pointer' }}
                    onClick={(e) => { e.stopPropagation(); setSelected({ kind: 'edge', id: edge.id }) }}
                  />
                  <path d={d} stroke="currentColor" strokeWidth={isSelected ? '3' : '1.5'} fill="none" className={colorClass} />
                </g>
              )
            })}

            {linkDragSourceId && pointer && (() => {
              const source = nodeMap.get(linkDragSourceId)
              if (!source) return null
              const x1 = source.x + 140
              const y1 = source.y + 28
              const x2 = pointer.x
              const y2 = pointer.y
              const c1x = x1 + Math.max(30, (x2 - x1) / 2)
              const c2x = x2 - Math.max(30, (x2 - x1) / 2)
              const d = `M ${x1},${y1} C ${c1x},${y1} ${c2x},${y2} ${x2},${y2}`
              const previewKind = hoveredTargetNodeId && getEdgeClass
                ? getEdgeClass(linkDragSourceId, hoveredTargetNodeId)
                : 'valid'
              const previewClass = previewKind === 'invalid'
                ? 'text-failed/60'
                : previewKind === 'unrelated'
                  ? 'text-medium/60'
                  : 'text-completed/70'
              return <path d={d} stroke="currentColor" strokeWidth="2" strokeDasharray="5 4" fill="none" className={previewClass} />
            })()}
          </svg>

          {/* Edge midpoint filter badges — only shown when the parent's result type
              has filter options registered. Click opens a popover with type-specific
              choices (pages/assets/endpoints for URLs, alive/dead for subdomains,
              severity bands for secrets/vulns, etc.). */}
          {edges.map((edge) => {
            const from = nodeMap.get(edge.from)
            const to = nodeMap.get(edge.to)
            if (!from || !to) return null
            const parentType = parentResultType?.(edge.from)
            if (!parentType || !hasFiltersFor(parentType)) return null
            const mx = (from.x + 140 + to.x) / 2
            const my = (from.y + 28 + to.y + 28) / 2
            const filters = edge.filter || []
            const active = filters.length > 0
            return (
              <button
                key={edge.id + ':badge'}
                onClick={(e) => {
                  e.stopPropagation()
                  setSelected({ kind: 'edge', id: edge.id })
                  setEdgePopover({ edgeId: edge.id, x: mx, y: my })
                }}
                className={clsx(
                  'absolute z-10 -translate-x-1/2 -translate-y-1/2 rounded-full border text-[9px] font-mono px-1.5 py-0.5 transition',
                  active
                    ? 'bg-accent/20 text-accent border-accent/50'
                    : 'bg-deep/80 text-muted border-border hover:text-accent hover:border-accent/40',
                )}
                style={{ left: mx, top: my }}
                title={active ? `Filter: ${filters.join(', ')}` : `Filter ${parentType} passed to child`}
              >
                <span className="inline-flex items-center gap-0.5">
                  <Filter size={9} />
                  {active ? filters.length : ''}
                </span>
              </button>
            )
          })}

          {/* Context-aware filter popover: reads filterRegistry[parentType] so
              the choices match the data actually flowing through this edge. */}
          {edgePopover && (() => {
            const edge = edges.find((e) => e.id === edgePopover.edgeId)
            if (!edge) return null
            const parentType = parentResultType?.(edge.from)
            if (!parentType) return null
            const options = filterRegistry[parentType] || []
            const current = new Set(edge.filter || [])
            const toggle = (v: string) => {
              const next = new Set(current)
              if (next.has(v)) next.delete(v); else next.add(v)
              onSetEdgeFilter?.(edge.id, next.size > 0 ? Array.from(next) : undefined)
            }
            return (
              <div
                className="absolute z-20 bg-surface border border-border rounded-md shadow-lg p-2 -translate-x-1/2"
                style={{ left: edgePopover.x, top: edgePopover.y + 18, minWidth: 200 }}
                onClick={(e) => e.stopPropagation()}
              >
                <div className="text-[9px] font-mono text-muted uppercase mb-1.5 flex items-center justify-between">
                  <span>filter {parentType}</span>
                  <button onClick={() => setEdgePopover(null)} className="hover:text-accent text-[10px]">×</button>
                </div>
                <div className="flex flex-col gap-1">
                  {options.map((opt) => (
                    <label key={opt.value} className="flex items-center gap-2 text-[10px] font-mono cursor-pointer hover:text-heading">
                      <input
                        type="checkbox"
                        checked={current.has(opt.value)}
                        onChange={() => toggle(opt.value)}
                        className="accent-accent w-3 h-3"
                      />
                      <span className={`px-1 rounded border ${opt.colorClass || ''}`}>{opt.label}</span>
                    </label>
                  ))}
                </div>
                <p className="text-[9px] font-mono text-muted/60 mt-2 leading-snug">
                  {current.size === 0
                    ? `No filter: all ${parentType} from parent pass through.`
                    : `Only ${Array.from(current).join(' + ')} pass to child.`}
                </p>
              </div>
            )
          })()}

          {nodes.length === 0 && (
            <div className="absolute inset-0 flex items-center justify-center text-[11px] font-mono text-muted/60">
              Drop tools here to build your chain
            </div>
          )}

          {nodes.map((node) => {
            const isSource = selectedSourceNodeId === node.id
            const isOther = selectedSourceNodeId && !isSource
            const compatClass = isOther ? getEdgeClass?.(selectedSourceNodeId!, node.id) : undefined
            const isHovered = hoveredTargetNodeId === node.id
            const isSelectedNode = selected?.kind === 'node' && selected.id === node.id
            const invalidReasons = nodeValidationReasons?.(node.id) || []
            const isInvalid = invalidReasons.length > 0
            return (
            <div
              key={node.id}
              className={clsx(
                'absolute w-[140px] rounded-md border shadow-sm select-none transition-shadow',
                statusClass[node.status],
                isOther && compatClass === 'invalid' && 'opacity-35',
                isOther && compatClass === 'valid' && 'ring-1 ring-completed/50 bg-completed/5',
                isOther && compatClass === 'unrelated' && 'ring-1 ring-medium/50 bg-medium/5',
                isHovered && 'ring-2 ring-accent/60 shadow-md shadow-accent/20',
                isSelectedNode && 'ring-2 ring-accent shadow-md shadow-accent/30',
                // Red ring + tooltip when the node has required inputs unsatisfied
                // by its current parents. Takes precedence over the hover/select
                // rings because "can't run" is more urgent than "focused".
                isInvalid && 'ring-2 ring-failed/70',
                // Dashed outline on compatible nodes during link drag for larger visual target
                linkDragSourceId && !isSource && compatClass && compatClass !== 'invalid' && !isHovered && 'ring-1 ring-dashed ring-accent/30'
              )}
              title={isInvalid ? invalidReasons.join('\n') : undefined}
              style={{ left: node.x, top: node.y }}
              onClick={(e) => { e.stopPropagation(); setSelected({ kind: 'node', id: node.id }) }}
              // Whole-node drop zone for edge connections
              onDragOver={(e) => {
                const src = linkDragSourceId
                if (!src || src === node.id) return
                e.preventDefault()
                e.stopPropagation()
              }}
              onDragEnter={(e) => {
                if (!linkDragSourceId || linkDragSourceId === node.id) return
                e.stopPropagation()
                setHoveredTargetNodeId(node.id)
              }}
              onDragLeave={(e) => {
                // Only clear if truly leaving the node (not entering a child)
                const related = e.relatedTarget as HTMLElement | null
                if (related && (e.currentTarget as HTMLElement).contains(related)) return
                setHoveredTargetNodeId((prev) => (prev === node.id ? null : prev))
              }}
              onDrop={(e) => handleTargetDrop(e, node.id)}
            >
              <div
                className="px-2 py-1 border-b border-border/40 cursor-move flex items-center justify-between"
                onMouseDown={(ev) => beginNodeDrag(ev, node)}
              >
                <span className={clsx(
                  'text-[10px] font-mono truncate',
                  node.toolName === '__workspace__' && 'text-accent'
                )}>
                  {node.toolName === '__workspace__' ? 'Workspace Target' : node.toolName}
                </span>
                <div className="flex items-center gap-1">
                  {/* Re-run button: visible when the node finished (completed/failed) and
                      a handler is wired. Re-executes the tool with the same inputs. */}
                  {onRerunNode && (node.status === 'completed' || node.status === 'failed') && (
                    <button
                      onClick={(e) => { e.stopPropagation(); onRerunNode(node.id) }}
                      className="text-muted hover:text-accent"
                      title="Re-run this node"
                    >
                      <RefreshCw size={10} />
                    </button>
                  )}
                  <button onClick={(e) => { e.stopPropagation(); onRemoveNode(node.id) }} className="text-muted hover:text-failed" title="Remove node">
                    <Trash2 size={11} />
                  </button>
                </div>
              </div>
              <div className="px-2 py-1 text-[9px] font-mono text-muted flex items-center justify-between">
                <span>{node.status}</span>
                {typeof node.resultCount === 'number' && node.resultCount > 0 && <span>{node.resultCount}</span>}
              </div>
              <div className="px-1.5 pb-1.5 flex items-center justify-between">
                <div
                  className="w-5 h-5 rounded-full border border-border bg-elevated text-muted flex items-center justify-center"
                  title="Input (drop connection here or on node)"
                >
                  <Link2 size={10} />
                </div>
                <div
                  draggable
                  onDragStart={(ev) => handleOutputDragStart(ev, node.id)}
                  onDragEnd={() => {
                    setLinkDragSourceId(null)
                    setHoveredTargetNodeId(null)
                    setPointer(null)
                  }}
                  onClick={() => setSelectedSourceNodeId(node.id)}
                  className="w-5 h-5 rounded-full border border-accent/40 bg-accent/15 text-accent flex items-center justify-center cursor-crosshair"
                  title="Output (drag to target node)"
                >
                  <Link2 size={10} />
                </div>
              </div>
            </div>
            )
          })}
          </div> {/* end contentRef wrapper */}
        </div>

        {/* Connections panel — outer stretches to match the canvas row height
            (keeps the left border continuous). Inner scroll container caps
            its own height so long connection lists don't inflate the column. */}
        <div className="border-l border-border">
          <div className="p-2 space-y-1 overflow-y-auto max-h-[520px]">
          {/* Node options panel — visible whenever a single node is selected.
              Auto-generated from the tool's OptionsSchema; edits propagate
              to the store via onNodeOptionsChange and ship with the scan. */}
          {selected?.kind === 'node' && descriptorForTool && onNodeOptionsChange && (() => {
            const node = nodeMap.get(selected.id)
            if (!node || node.toolName === '__workspace__') return null
            const desc = descriptorForTool(node.toolName)
            if (!desc) return null
            return (
              <div className="rounded border border-border bg-raised/30 mb-2">
                <NodeOptionsPanel
                  descriptor={desc}
                  values={node.options}
                  onChange={(v) => onNodeOptionsChange(node.id, v)}
                />
              </div>
            )
          })()}
          <div className="text-[10px] font-mono text-muted uppercase tracking-wider px-1">Connections</div>
          {selectedSourceNodeId && (
            <div className="px-2 py-1.5 rounded border border-border bg-raised/30 mb-2">
              <div className="text-[10px] font-mono text-muted mb-1">Suggestions from</div>
              <div className="text-[10px] font-mono text-heading truncate mb-1">
                {nodeMap.get(selectedSourceNodeId)?.toolName || selectedSourceNodeId}
              </div>
              {suggestedTargets.length === 0 ? (
                <div className="text-[9px] font-mono text-muted/70">No compatible targets in canvas</div>
              ) : (
                <div className="space-y-1">
                  {suggestedTargets.slice(0, 8).map(({ node, kind }) => (
                    <div key={node.id} className="flex items-center justify-between gap-2" title={kind === 'valid'
                      ? 'Conexión válida: tipos compatibles entre fuente y destino.'
                      : 'Conexión permitida pero decorativa: la fuente no produce ningún tipo que el destino consuma.'}>
                      <div className="min-w-0">
                        <div className="text-[10px] font-mono text-text truncate">{node.toolName}</div>
                        <div className={clsx(
                          'text-[9px] font-mono',
                          kind === 'valid' ? 'text-completed' : 'text-medium'
                        )}>
                          {kind === 'valid' ? 'valid' : 'unrelated'}
                        </div>
                      </div>
                      <button
                        onClick={() => onConnectNodes(selectedSourceNodeId, node.id)}
                        className="text-[9px] font-mono px-1.5 py-0.5 rounded border border-border hover:border-accent/40"
                      >
                        Connect
                      </button>
                    </div>
                  ))}
                </div>
              )}

              <div className="mt-2 pt-2 border-t border-border/60">
                <div className="text-[9px] font-mono text-muted mb-1">Global tools</div>
                {globalToolSuggestions.length === 0 ? (
                  <div className="text-[9px] font-mono text-muted/70">No compatible tools available</div>
                ) : (
                  <div className="space-y-1">
                    {globalToolSuggestions.slice(0, 10).map(({ tool, kind }) => (
                      <div key={tool.name} className="flex items-center justify-between gap-2" title={kind === 'valid'
                        ? 'Conexión válida: tipos compatibles entre fuente y destino.'
                        : 'Conexión permitida pero decorativa: la fuente no produce ningún tipo que el destino consuma.'}>
                        <div className="min-w-0">
                          <div className="text-[10px] font-mono text-text truncate">{tool.name}</div>
                          <div className={clsx('text-[9px] font-mono', kind === 'valid' ? 'text-completed' : 'text-medium')}>
                            {kind === 'valid' ? 'valid' : 'unrelated'}
                          </div>
                        </div>
                        <button
                          onClick={() => selectedSourceNodeId && onAddToolAndLink?.(selectedSourceNodeId, tool.name)}
                          className="text-[9px] font-mono px-1.5 py-0.5 rounded border border-border hover:border-accent/40"
                        >
                          Add + Link
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
          {edges.length === 0 && (
            <p className="text-[10px] font-mono text-muted/60 px-1">No edges yet</p>
          )}
          {edges.map((edge) => {
            const from = nodeMap.get(edge.from)?.toolName || edge.from
            const to = nodeMap.get(edge.to)?.toolName || edge.to
            const edgeClass = getEdgeClass?.(edge.from, edge.to) || 'valid'
            const edgeLabel = edgeClass === 'valid'
              ? 'valid'
              : edgeClass === 'unrelated'
                ? 'unrelated'
                : 'invalid'
            const edgeLabelClass = edgeClass === 'valid'
              ? 'text-completed'
              : edgeClass === 'unrelated'
                ? 'text-medium'
                : 'text-failed'
            const edgeTitle = edgeClass === 'valid'
              ? 'Conexión válida: los tipos producidos por la fuente coinciden con un input del destino.'
              : edgeClass === 'unrelated'
                ? 'Conexión permitida pero decorativa: la fuente no produce ningún tipo que el destino consuma.'
                : 'Conexión inválida: el destino tiene un input requerido que la fuente no produce.'
            return (
              <div key={edge.id} className="px-2 py-1.5 rounded border border-border bg-deep/30" title={edgeTitle}>
                <div className="text-[10px] font-mono text-text truncate">{from}{' -> '}{to}</div>
                <div className={`text-[9px] font-mono mt-0.5 ${edgeLabelClass}`}>{edgeLabel}</div>
                <button
                  onClick={() => onDisconnectEdge(edge.id)}
                  className="mt-1 text-[9px] font-mono text-muted hover:text-failed"
                >
                  Remove
                </button>
              </div>
            )
          })}
          </div> {/* end inner scroll */}
        </div>
      </div>
      </>}
    </div>
  )
}
