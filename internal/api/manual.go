package api

import (
	"encoding/json"
	"net/http"

	"reconx/internal/models"

	"github.com/go-chi/chi/v5"
)

// ---------- Manual Requests ----------

type manualRequestPayload struct {
	Source           string  `json:"source"`
	Method           string  `json:"method"`
	URL              string  `json:"url"`
	HeadersJSON      *string `json:"headers_json,omitempty"`
	Body             *string `json:"body,omitempty"`
	BodyType         *string `json:"body_type,omitempty"`
	AuthCredentialID *string `json:"auth_credential_id,omitempty"`
	Notes            *string `json:"notes,omitempty"`
}

func (s *Server) listManualRequests(w http.ResponseWriter, r *http.Request) {
	wsID := chi.URLParam(r, "id")
	rows, err := s.DB.QueryContext(r.Context(), `
		SELECT id, workspace_id, source, method, url, headers_json, body, body_type,
		       auth_credential_id, notes, created_at
		FROM manual_requests WHERE workspace_id = ? ORDER BY created_at DESC
	`, wsID)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	defer rows.Close()

	out := make([]models.ManualRequest, 0)
	for rows.Next() {
		var m models.ManualRequest
		if err := rows.Scan(&m.ID, &m.WorkspaceID, &m.Source, &m.Method, &m.URL,
			&m.HeadersJSON, &m.Body, &m.BodyType, &m.AuthCredentialID, &m.Notes, &m.CreatedAt); err != nil {
			writeError(w, 500, err.Error())
			return
		}
		out = append(out, m)
	}
	writeJSON(w, 200, out)
}

func (s *Server) createManualRequest(w http.ResponseWriter, r *http.Request) {
	wsID := chi.URLParam(r, "id")
	var p manualRequestPayload
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeError(w, 400, "invalid JSON")
		return
	}
	if p.Method == "" || p.URL == "" {
		writeError(w, 400, "method and url are required")
		return
	}
	if p.Source == "" {
		p.Source = "manual"
	}

	id := models.NewID()
	now := models.Now()
	_, err := s.DB.ExecContext(r.Context(), `
		INSERT INTO manual_requests (id, workspace_id, source, method, url, headers_json, body,
		                             body_type, auth_credential_id, notes, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, wsID, p.Source, p.Method, p.URL, p.HeadersJSON, p.Body, p.BodyType,
		p.AuthCredentialID, p.Notes, now)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]string{"id": id})
}

func (s *Server) deleteManualRequest(w http.ResponseWriter, r *http.Request) {
	wsID := chi.URLParam(r, "id")
	reqID := chi.URLParam(r, "reqId")
	_, err := s.DB.ExecContext(r.Context(),
		`DELETE FROM manual_requests WHERE id = ? AND workspace_id = ?`, reqID, wsID)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	w.WriteHeader(204)
}

// ---------- Injection Points ----------

type injectionPointPayload struct {
	RequestID      *string `json:"request_id,omitempty"`
	URL            string  `json:"url"`
	Method         string  `json:"method"`
	Parameter      string  `json:"parameter"`
	Location       string  `json:"location"`
	SuspectedVulns *string `json:"suspected_vulns,omitempty"`
	Origin         string  `json:"origin"`
	Notes          *string `json:"notes,omitempty"`
}

func (s *Server) listInjectionPoints(w http.ResponseWriter, r *http.Request) {
	wsID := chi.URLParam(r, "id")
	rows, err := s.DB.QueryContext(r.Context(), `
		SELECT id, workspace_id, request_id, url, method, parameter, location,
		       suspected_vulns, origin, notes, created_at
		FROM injection_points WHERE workspace_id = ? ORDER BY created_at DESC
	`, wsID)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	defer rows.Close()

	out := make([]models.InjectionPoint, 0)
	for rows.Next() {
		var ip models.InjectionPoint
		if err := rows.Scan(&ip.ID, &ip.WorkspaceID, &ip.RequestID, &ip.URL, &ip.Method,
			&ip.Parameter, &ip.Location, &ip.SuspectedVulns, &ip.Origin, &ip.Notes, &ip.CreatedAt); err != nil {
			writeError(w, 500, err.Error())
			return
		}
		out = append(out, ip)
	}
	writeJSON(w, 200, out)
}

func (s *Server) createInjectionPoint(w http.ResponseWriter, r *http.Request) {
	wsID := chi.URLParam(r, "id")
	var p injectionPointPayload
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeError(w, 400, "invalid JSON")
		return
	}
	if p.URL == "" || p.Method == "" || p.Parameter == "" || p.Location == "" {
		writeError(w, 400, "url, method, parameter and location are required")
		return
	}
	if p.Origin == "" {
		p.Origin = "manual"
	}

	id := models.NewID()
	now := models.Now()
	_, err := s.DB.ExecContext(r.Context(), `
		INSERT INTO injection_points (id, workspace_id, request_id, url, method, parameter, location,
		                              suspected_vulns, origin, notes, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(workspace_id, url, method, parameter, location) DO UPDATE SET
			suspected_vulns = COALESCE(excluded.suspected_vulns, suspected_vulns),
			notes = COALESCE(excluded.notes, notes),
			request_id = COALESCE(excluded.request_id, request_id)
	`, id, wsID, p.RequestID, p.URL, p.Method, p.Parameter, p.Location,
		p.SuspectedVulns, p.Origin, p.Notes, now)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]string{"id": id})
}

func (s *Server) deleteInjectionPoint(w http.ResponseWriter, r *http.Request) {
	wsID := chi.URLParam(r, "id")
	ipID := chi.URLParam(r, "ipId")
	_, err := s.DB.ExecContext(r.Context(),
		`DELETE FROM injection_points WHERE id = ? AND workspace_id = ?`, ipID, wsID)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	w.WriteHeader(204)
}

// ---------- Annotations ----------

type annotationPayload struct {
	EntityType string  `json:"entity_type"`
	EntityID   string  `json:"entity_id"`
	Tag        *string `json:"tag,omitempty"`
	Note       *string `json:"note,omitempty"`
	Priority   *int    `json:"priority,omitempty"`
}

// listAnnotations supports optional filters via query params:
//   ?entity_type=subdomain&entity_id=xxx  — all annotations on one entity
//   ?tag=login                            — all entities tagged "login"
// No filter returns every annotation in the workspace.
func (s *Server) listAnnotations(w http.ResponseWriter, r *http.Request) {
	wsID := chi.URLParam(r, "id")
	q := r.URL.Query()
	entityType := q.Get("entity_type")
	entityID := q.Get("entity_id")
	tag := q.Get("tag")

	query := `SELECT id, workspace_id, entity_type, entity_id, tag, note, priority,
	                 created_at, updated_at
	          FROM annotations WHERE workspace_id = ?`
	args := []any{wsID}
	if entityType != "" {
		query += " AND entity_type = ?"
		args = append(args, entityType)
	}
	if entityID != "" {
		query += " AND entity_id = ?"
		args = append(args, entityID)
	}
	if tag != "" {
		query += " AND tag = ?"
		args = append(args, tag)
	}
	// SQLite treats NULL as smaller than any value, so ORDER BY priority DESC
	// puts NULLs last naturally — no NULLS LAST clause needed (or supported
	// in older SQLite builds).
	query += " ORDER BY priority DESC, updated_at DESC"

	rows, err := s.DB.QueryContext(r.Context(), query, args...)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	defer rows.Close()

	out := make([]models.Annotation, 0)
	for rows.Next() {
		var a models.Annotation
		if err := rows.Scan(&a.ID, &a.WorkspaceID, &a.EntityType, &a.EntityID,
			&a.Tag, &a.Note, &a.Priority, &a.CreatedAt, &a.UpdatedAt); err != nil {
			writeError(w, 500, err.Error())
			return
		}
		out = append(out, a)
	}
	writeJSON(w, 200, out)
}

func (s *Server) createAnnotation(w http.ResponseWriter, r *http.Request) {
	wsID := chi.URLParam(r, "id")
	var p annotationPayload
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeError(w, 400, "invalid JSON")
		return
	}
	if p.EntityType == "" || p.EntityID == "" {
		writeError(w, 400, "entity_type and entity_id are required")
		return
	}

	id := models.NewID()
	now := models.Now()
	_, err := s.DB.ExecContext(r.Context(), `
		INSERT INTO annotations (id, workspace_id, entity_type, entity_id, tag, note, priority,
		                         created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, wsID, p.EntityType, p.EntityID, p.Tag, p.Note, p.Priority, now, now)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]string{"id": id})
}

func (s *Server) deleteAnnotation(w http.ResponseWriter, r *http.Request) {
	wsID := chi.URLParam(r, "id")
	annID := chi.URLParam(r, "annId")
	res, err := s.DB.ExecContext(r.Context(),
		`DELETE FROM annotations WHERE id = ? AND workspace_id = ?`, annID, wsID)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	rowsAff, _ := res.RowsAffected()
	if rowsAff == 0 {
		writeError(w, 404, "annotation not found")
		return
	}
	w.WriteHeader(204)
}

