package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	sloghttp "github.com/samber/slog-http"
)

// Sent when a response can't be encoded; the encoding of probInternal
const internalErrorBody = `{"type":"urn:tsiam:problem:internal-error","title":"Something went wrong on the server","status":500}` + "\n"

// writeProblem sends an error response, and adds the problem's name to the request's log entry.
func (s *Server) writeProblem(w http.ResponseWriter, r *http.Request, p problem) {
	sloghttp.AddCustomAttributes(r, slog.String("problem", strings.TrimPrefix(p.Type, problemPrefix)))
	w.Header().Set("Cache-Control", "no-store")
	s.writeJSON(w, r, p.Status, "application/problem+json", p)
}

// writeJSON sends v as JSON. If v can't be encoded, it sends an internal error instead.
func (s *Server) writeJSON(w http.ResponseWriter, r *http.Request, status int, contentType string, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		s.log.ErrorContext(r.Context(), "Failed to encode a response", slog.String("path", r.URL.Path), slog.Any("error", err))
		status, contentType, body = http.StatusInternalServerError, "application/problem+json", []byte(internalErrorBody)
	} else {
		body = append(body, '\n')
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	s.writeBody(w, r, body)
}

// writeBody sends the body. It fails when the client has gone away, so the failure is logged.
func (s *Server) writeBody(w http.ResponseWriter, r *http.Request, body []byte) {
	_, err := w.Write(body)
	if err != nil {
		s.log.WarnContext(r.Context(), "Failed to send the response", slog.String("path", r.URL.Path), slog.Any("error", err))
	}
}
