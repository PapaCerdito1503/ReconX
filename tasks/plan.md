# Plan — Feroxbuster `targeted` / `api-fuzz` mode

> Archivo anterior (endpoint schema extraction) archivado implícitamente: ese
> feature ya está en el working tree (ver `internal/db/migrations/004_endpoint_schemas.sql`,
> `internal/models/endpoint_schema.go`, `web/src/components/EndpointSchema.tsx`).
> Este plan es el siguiente trabajo.

## Context

El usuario arma cadenas del tipo `static-analysis → [filtro endpoint] → feroxbuster`
esperando que feroxbuster **fuzzee solo debajo de los endpoints encontrados**
(ej. si se encontró `/api/v1/users/123`, probar `/api/v1/*` para descubrir más).
Hoy eso genera ruido porque feroxbuster:

1. Sube con `path.Dir()` hasta `/`, escaneando también `/api/`, `/` con wordlist completa.
2. Usa `WebWordlist` (genérica: `/admin`, `/login`, `.php`, …) en vez de una wordlist de API.
3. Reporta todo status < 400 sin distinguir HTML/assets de respuestas de API.

La idea del fix es un modo nuevo **`api-fuzz`** (seleccionable vía `ToolConfig.Options["mode"]`)
que afine los tres puntos. El modo actual (`discovery`) se mantiene como default
para no romper workflows existentes.

Referencia diagnóstica completa en `/Users/crdo/.claude/plans/parallel-humming-brooks.md`.

## Dependency graph

```
         ┌──────────────────────────────────────┐
         │ S1. Backend mode switch + wordlist   │  (foundation — todo lo de
         │     swap + seed depth cap + output   │   abajo necesita leer la
         │     filter  (vertical slice completo)│   option "mode")
         └──────────────────┬───────────────────┘
                            │
                 ── CHECKPOINT A: dogfood CLI con YAML ──
                            │
         ┌──────────────────▼───────────────────┐
         │ S2. UI: exponer "mode" en el drawer  │
         │     de config del tool feroxbuster   │
         └──────────────────┬───────────────────┘
                            │
                 ── CHECKPOINT B: UX manual en UI ──
                            │
         ┌──────────────────▼───────────────────┐
         │ S3. ChainBuilder auto-preset: si un  │
         │     edge con filter=['endpoint']     │
         │     apunta a feroxbuster, sugerir/   │
         │     activar mode=api-fuzz            │
         └──────────────────┬───────────────────┘
                            │
                 ── CHECKPOINT C: E2E chain real ──
                            │
         ┌──────────────────▼───────────────────┐
         │ S4. (opcional) Contador de resultados│
         │     filtrados visible en logs + UI   │
         └──────────────────────────────────────┘
```

S1 es un único slice vertical porque los tres cambios (wordlist, depth, output)
son todos locales a `feroxbuster.go` y ganan sentido juntos: sin wordlist API,
el cap de depth deja vacío; sin filtro de output, la wordlist API igual mete
ruido. Separarlos produciría tres slices con verificación difícil.

## Critical files

- `internal/scanner/phase5_content/feroxbuster.go` — lectura de `Options["mode"]`,
  swap de wordlist, cap de depth en `extractSeedDirectories`, filtro en `parseFeroxOutput`.
- `internal/scanner/phase5_content/feroxbuster_test.go` **(nuevo)** — tests de las tres ramas.
- `web/src/components/ChainBuilder.tsx` — hint cuando edge entrante tiene `filter=['endpoint']`.
- `web/src/pages/ReconConsolePage.tsx` o componente de tool-config drawer — exposición del `mode`.
- `internal/config/defaults.go` — documentar default `mode: discovery` (opcional).

## Existing code to reuse

- `wordlist.Selector.ForSiteType("api", tier)` — `selector.go:89-103` ya devuelve
  `wordlists.APIEndpoints` (+ `APIWild` en aggressive). **No hace falta wordlist nueva.**
- `getFeroxStringOption`, `getFeroxBoolOption`, `getFeroxIntOption` — helpers ya
  presentes en `feroxbuster.go:373-400`.
- `parseFeroxOutput` — `feroxbuster.go:315-371` es el único punto donde se persisten
  resultados al sink. El filtro de output encaja acá.
- `ToolConfig.Options map[string]any` — `config/config.go:50` ya es el canal estándar
  para opciones custom por tool.
- Diagnóstico del bug ya hecho: no es necesario replicarlo en tests; los fixtures
  se toman de URLs típicas observadas (`/api/v1/users/123`, `/static/js/main.abc.js`).

---

## Task S1 — Backend `api-fuzz` mode (VERTICAL SLICE)

**Why first:** sin el backend leyendo la option, toda UX downstream es teatro.
Este slice es verificable end-to-end **solo desde CLI + YAML**, sin UI.

**Do:**

1. En `feroxbuster.go:33` (función `Run`), leer la nueva option al principio:
   ```go
   mode := getFeroxStringOption(tc, "mode", "discovery")  // "discovery" | "api-fuzz"
   seedDepthCap := getFeroxIntOption(tc, "seed_depth_cap", 0)  // 0 = sin cap
   ```

2. **Swap de wordlist** (línea ~38):
   ```go
   if mode == "api-fuzz" {
       apiWLs := f.Selector.ForSiteType("api", tier)
       wordlists = append(wordlists, apiWLs...)
   } else {
       wordlists = append(wordlists, f.Selector.WebWordlist(tier))
   }
   ```
   Mantener la lógica de `tc.WordlistOverrides["web"]` para que el usuario pueda
   forzar su propia wordlist en cualquier modo.

3. **Cap de depth en `extractSeedDirectories`** (línea 407-449): pasar el cap
   como parámetro y dentro del loop `dir = path.Dir(dir)` contar cuántas veces
   se subió; cortar al llegar al cap.
   ```go
   func extractSeedDirectories(baseTargets []string, discoveredURLs []models.DiscoveredURL, maxClimb int) []string {
       ...
       for _, u := range discoveredURLs {
           ...
           dir := path.Dir(parsed.Path)
           climbed := 0
           for dir != "" && dir != "/" && dir != "." {
               if maxClimb > 0 && climbed >= maxClimb { break }
               ...
               dir = path.Dir(dir)
               climbed++
           }
       }
   }
   ```
   En modo `api-fuzz` el default de `seedDepthCap` pasa a `1` (solo un nivel arriba
   del endpoint); en modo `discovery` queda en `0` (sin cap, comportamiento actual).

4. **Filtro de output** en `parseFeroxOutput` (línea 315-371): aceptar un parámetro
   `apiFuzzMode bool`. Cuando está on, descartar resultados cuyo `ContentType` o
   URL sugieran asset/HTML estático:
   ```go
   if apiFuzzMode && isNonAPIResponse(r.ContentType, r.URL) {
       continue
   }
   ```
   `isNonAPIResponse` (nueva, en el mismo archivo): devuelve true si extension es
   `.html/.htm/.js/.mjs/.css/.png/.jpg/.jpeg/.gif/.svg/.ico/.woff*/.map` o si el
   `content-type` empieza con `text/html`, `text/css`, `image/`, `font/`.

5. **Propagar `mode` al log inicial** para que sea obvio en el stream del scan:
   `sink.LogLine(ctx, "stdout", fmt.Sprintf("feroxbuster mode=%s, wordlist=..., seed depth cap=%d", mode, seedDepthCap))`.

**Acceptance:**

- `go build ./...` y `go test ./internal/scanner/phase5_content/...` verdes.
- Unit test `TestExtractSeedDirectoriesCap`: dado `/api/v1/users/123`, con
  `maxClimb=1` devuelve solo `/api/v1/users/`; con `maxClimb=0` devuelve la lista
  completa hasta `/` (comportamiento actual preservado).
- Unit test `TestIsNonAPIResponse`: `.html`, `.css`, `content-type: image/png`
  devuelven true; `content-type: application/json`, URL sin extensión devuelven false.
- Unit test `TestFeroxbusterSelectsAPIWordlistInApiFuzzMode`: tabla con
  `mode="api-fuzz"` vs `"discovery"` chequeando qué wordlists ingresan al merge
  (usar fake `Selector` o expose helper).

**Verify (manual, sin UI):**
```bash
# 1. Scan en modo discovery (default) — comportamiento actual
cat > /tmp/reconx-discovery.yaml <<EOF
tools:
  feroxbuster:
    options:
      mode: discovery
EOF
./bin/reconx scan start -w <ws> --tool feroxbuster --config /tmp/reconx-discovery.yaml

# 2. Scan en modo api-fuzz
cat > /tmp/reconx-api.yaml <<EOF
tools:
  feroxbuster:
    options:
      mode: api-fuzz
      seed_depth_cap: 1
EOF
./bin/reconx scan start -w <ws> --tool feroxbuster --config /tmp/reconx-api.yaml

# 3. Comparar resultados
sqlite3 ~/.reconx/reconx.db \
  "SELECT url, content_type FROM discovered_urls WHERE source='feroxbuster' ORDER BY id DESC LIMIT 50"
# En modo api-fuzz no debería haber URLs terminando en .html/.css/.js
```

### 🚩 CHECKPOINT A — DOGFOOD CLI

Antes de pasar a S2: correr ambos modos contra un target real con JS analítico
(el mismo que exhibió el bug original). Comparar recuento de resultados y
cualitativamente: ¿el modo `api-fuzz` reduce el ruido sin perder endpoints legítimos?
Si no, ajustar `isNonAPIResponse` antes de cambiar UI.

---

## Task S2 — Exponer `mode` en UI config del tool

**Do:**

1. Localizar el drawer/panel donde se editan opciones de un tool (probablemente
   un componente cerca de `ReconConsolePage` que mapea `ToolConfig.Options`).
2. Añadir un control select con dos valores: `discovery` / `api-fuzz`, con tooltip
   explicando la diferencia (wordlist API + depth cap + filtro output).
3. Añadir un input numérico opcional `seed_depth_cap` visible solo cuando el
   modo es `api-fuzz` (default 1).
4. Persistir en el payload del job junto con el resto de `Options`.

**Acceptance:**

- El select aparece en la UI del tool feroxbuster.
- Cambiarlo a `api-fuzz` y lanzar un scan envía `options.mode = "api-fuzz"` en el POST.
- Verificación por red (DevTools → Network → ver body del POST a `/scans`).
- Scan arrancado desde UI produce mismos resultados que scan equivalente por CLI.

**Verify:**
```bash
# Lado backend: abrir logs del scan y confirmar
tail -f ~/.reconx/logs/scan-*.log | grep "feroxbuster mode="
# Debe imprimir "feroxbuster mode=api-fuzz, ..."
```

### 🚩 CHECKPOINT B — UX MANUAL EN UI

Demo al usuario: lanzar un scan desde UI en cada modo, revisar results page.
Confirmar que el control es descubrible y que el comportamiento matchea lo
que se vió por CLI en Checkpoint A.

---

## Task S3 — ChainBuilder auto-preset por edge filter

**Do:**

1. En `web/src/components/ChainBuilder.tsx` (o en `resolveTargetsForNode` en
   `ReconConsolePage.tsx:482-494`), cuando un nodo `feroxbuster` tiene un edge
   entrante con `filter` que incluye `'endpoint'`, setear por default la option
   `mode: api-fuzz` en el payload del job (sin silenciar la selección explícita
   del usuario: si ya eligió `discovery`, respetar).
2. Añadir un badge o hint visual en el nodo ferox ("api-fuzz auto") cuando el
   preset se aplica, con tooltip explicando por qué.

**Acceptance:**

- Construir chain `X → [filter endpoint] → feroxbuster` y lanzarla sin tocar la
  config de feroxbuster: los logs muestran `mode=api-fuzz`.
- Si el usuario abre el drawer y cambia a `discovery` manualmente, al lanzar se
  respeta `discovery`.

**Verify:** E2E manual en UI con una chain real + inspección de logs.

### 🚩 CHECKPOINT C — E2E CHAIN REAL

Reproducir la cadena original del reporte del usuario:
`crtsh → katana → jsluice → static-analysis → [filtro endpoint] → feroxbuster`
contra un target conocido. Confirmar que los resultados de feroxbuster ahora son
mayoritariamente endpoints de API (o 401/403 típicos), no `.html`/`.css`/literales JS.
Si el diff cualitativo es bueno, feature lista para merge.

---

## Task S4 — (opcional) Contador de filtrados

**Do:** en `parseFeroxOutput`, cuando se descarte un resultado por `isNonAPIResponse`,
incrementar un contador y al final loggearlo: `feroxbuster: filtered N non-API responses`.
Exponerlo también en el resumen del scan (event summary) si el UI lo lee.

**Acceptance:** logs muestran el contador. Telemetría útil para afinar
`isNonAPIResponse` si hay falsos positivos/negativos.

---

## Cross-cutting verification (después de cada task)

- `go build ./...` verde.
- `go test ./internal/scanner/phase5_content/...` verde.
- `go test ./...` verde (no regresiones).
- Comportamiento por defecto (sin `mode` seteado) idéntico al actual — ninguna
  chain existente debería cambiar su output.

## Rollback plan

- El feature vive detrás de `Options["mode"]`. Default `discovery` = comportamiento
  actual. Si `api-fuzz` produce problemas: no activarlo / borrar el auto-preset
  en S3. No hay migración de DB ni cambio de esquema.

## Out of scope

- Reemplazar feroxbuster por httpx / un probe tool nuevo (ya discutido, postergado).
- Persistir la topología del chain en el backend (otra discusión).
- Mejorar el clasificador `urlClassify.ts` para reducir falsos positivos aguas
  arriba (puede ser un PR aparte; este plan asume que el filtro entrega endpoints
  "lo suficientemente limpios" y se enfoca en que feroxbuster no los amplifique).
- Parameter fuzzing / fuzzing de verbos HTTP (sería un modo diferente o tool nuevo).
