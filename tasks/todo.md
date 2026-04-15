# Todo — Feroxbuster `api-fuzz` mode

Cada task es un slice vertical. No empezar una task hasta que sus `blocked-by`
estén done. Ver `tasks/plan.md` para contexto completo.

---

## Phase 1 — Backend switch (vertical slice completo, verificable desde CLI)

- [x] **S1. Backend `api-fuzz` mode** (sin bloqueos)
  - [x] Leer `Options["mode"]` en `feroxbuster.go:Run` — default `"discovery"`
  - [x] Leer `Options["seed_depth_cap"]` — default `0` (sin cap) / `1` cuando mode=api-fuzz
  - [x] Swap de wordlist: en `api-fuzz` usar `Selector.ForSiteType("api", tier)`; default sigue `WebWordlist`
  - [x] Respetar `tc.WordlistOverrides["web"]` en ambos modos
  - [x] Añadir parámetro `maxClimb int` a `extractSeedDirectories`; cortar el loop al llegar al cap
  - [x] Añadir parámetro `apiFuzzMode bool` a `parseFeroxOutput`; descartar vía `isNonAPIResponse`
  - [x] Nueva función `isNonAPIResponse(contentType, url string) bool`
        — extensiones: `.html/.htm/.js/.mjs/.css/.png/.jpg/.jpeg/.gif/.svg/.ico/.woff*/.map`
        — content-types: `text/html`, `text/css`, `image/*`, `font/*`
  - [x] Log inicial al arrancar el scan imprime `mode=...` y `seed depth cap=...`
  - [x] `feroxbuster_test.go` ampliado con:
    - [x] `TestExtractSeedDirectories_MaxClimb` + `_MaxClimbTwo`
    - [x] `TestIsNonAPIResponse` — tabla con 16 casos (extensión + content-type)
    - [x] `TestParseFeroxOutput_ApiFuzzModeFiltersAssets` + `_DiscoveryModeKeepsAssets`
  - [x] `go build ./...` verde
  - [x] `go test ./internal/scanner/phase5_content/...` verde
  - [ ] Verify manual CLI (comando comparativo en plan.md § Verify de S1) — pendiente para Checkpoint A

### 🚩 CHECKPOINT A — DOGFOOD CLI

- [ ] Ejecutados ambos modos (`discovery`, `api-fuzz`) contra un target real con JS analítico
- [ ] Diff cualitativo revisado: `api-fuzz` reduce ruido sin perder endpoints legítimos
- [ ] Si hay falsos positivos/negativos de `isNonAPIResponse`: ajustar antes de seguir
- [ ] Demo al usuario antes de pasar a UI

---

## Phase 2 — UI exposure

- [ ] **S2. UI: select `mode` en config drawer del tool** (blocked-by: S1 + Checkpoint A)
  - [ ] Localizado el componente que renderiza options de cada tool
  - [ ] Select con `discovery` / `api-fuzz` + tooltip explicativo
  - [ ] Input numérico `seed_depth_cap` visible solo cuando mode=api-fuzz, default 1
  - [ ] Valor del select + depth cap se incluyen en payload del POST a `/scans`
  - [ ] Scan lanzado desde UI produce mismos logs que scan equivalente por CLI
  - [ ] Manual check: DevTools → Network → body POST contiene `options.mode`

### 🚩 CHECKPOINT B — UX MANUAL EN UI

- [ ] Demo al usuario: lanzar scan en cada modo desde UI
- [ ] Control descubrible, tooltip claro
- [ ] Comportamiento matchea lo visto por CLI

---

## Phase 3 — ChainBuilder auto-preset

- [ ] **S3. Auto-preset `mode: api-fuzz` cuando edge entrante tiene `filter=['endpoint']`** (blocked-by: S2 + Checkpoint B)
  - [ ] Lógica en `ChainBuilder.tsx` o `resolveTargetsForNode` detecta el caso
  - [ ] Selección explícita del usuario (si modificó el drawer) se respeta sobre el preset
  - [ ] Badge/hint visual en el nodo ferox ("api-fuzz auto") con tooltip
  - [ ] E2E: chain `X → [filter endpoint] → feroxbuster` sin tocar config → logs muestran `mode=api-fuzz`
  - [ ] E2E: mismo setup pero con drawer cambiado a `discovery` → logs muestran `mode=discovery`

### 🚩 CHECKPOINT C — E2E CHAIN REAL

- [ ] Reproducir la chain original del bug:
      `crtsh → katana → jsluice → static-analysis → [filter endpoint] → feroxbuster`
- [ ] Resultados mayoritariamente endpoints API (o 401/403); sin `.html/.css` ni literales JS
- [ ] Diff cuantitativo vs comportamiento pre-feature documentado
- [ ] Feature lista para merge

---

## Phase 4 — Telemetría (opcional, post-ship)

- [ ] **S4. Contador de filtrados en logs/summary** (blocked-by: S3)
  - [ ] `parseFeroxOutput` cuenta descartes por `isNonAPIResponse`
  - [ ] Log final incluye `feroxbuster: filtered N non-API responses`
  - [ ] (stretch) Summary del scan expone el contador en la UI

---

## Cross-cutting verification (correr después de cada task)

- [ ] `go build ./...` verde
- [ ] `go test ./internal/scanner/phase5_content/...` verde
- [ ] `go test ./...` verde
- [ ] Comportamiento default (sin `mode` seteado) idéntico al pre-feature — ninguna chain existente cambia su output

## Rollback escape hatch

- [ ] El feature vive detrás de `Options["mode"]`; default `discovery` = sin cambio
- [ ] Borrar el auto-preset de S3 lo desactiva sin tocar backend
- [ ] No hay migración de DB
