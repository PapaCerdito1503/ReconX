package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"reconx/internal/presets"
)

// presetSummary is the lightweight list payload (no tool_overrides).
type presetSummary struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
}

// listPresets returns all preset summaries (name/display_name/description only).
// GET /api/v1/presets
func (s *Server) listPresets(w http.ResponseWriter, r *http.Request) {
	all := presets.List()
	out := make([]presetSummary, 0, len(all))
	for _, p := range all {
		out = append(out, presetSummary{
			Name:        p.Name,
			DisplayName: p.DisplayName,
			Description: p.Description,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// getPreset returns the full preset including tool_overrides.
// GET /api/v1/presets/{name}
func (s *Server) getPreset(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	p, ok := presets.Get(name)
	if !ok {
		writeError(w, http.StatusNotFound, "preset not found")
		return
	}
	writeJSON(w, http.StatusOK, p)
}
