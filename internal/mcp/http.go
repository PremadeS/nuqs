// HTTP+SSE and Streamable HTTP transport for remote MCP clients (e.g. Azure demo).

package mcp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const maxHTTPBodyBytes = 4 << 20 // 4 MiB

// HTTPHandler returns an http.Handler serving MCP over both classic HTTP+SSE
// (GET /sse + POST /message?session=<id>) and Streamable HTTP (POST /mcp).
func (s *Server) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /sse", s.handleSSE)
	mux.HandleFunc("POST /message", s.handleSSEMessage)
	mux.HandleFunc("POST /mcp", s.handleStreamableHTTP)
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":           "ok",
		"protocol_version": ProtocolVersion,
		"server":           "nuqs-mcp",
		"version":          s.version,
		"tools":            len(s.Tools()),
	})
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	sessionID := newSessionID()
	ch := make(chan []byte, 32)
	s.sseMu.Lock()
	s.sessions[sessionID] = ch
	s.sseMu.Unlock()
	defer func() {
		s.sseMu.Lock()
		delete(s.sessions, sessionID)
		s.sseMu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	fmt.Fprintf(w, "event: endpoint\ndata: /message?session=%s\n\n", sessionID)
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
			flusher.Flush()
		}
	}
}

func (s *Server) handleSSEMessage(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("session")
	s.sseMu.Lock()
	ch, ok := s.sessions[sessionID]
	s.sseMu.Unlock()
	if !ok {
		http.Error(w, "unknown or closed session", http.StatusNotFound)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxHTTPBodyBytes))
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	resp, hasResp := s.HandleMessage(r.Context(), body)
	if hasResp {
		select {
		case ch <- resp:
		default:
			http.Error(w, "session buffer full", http.StatusServiceUnavailable)
			return
		}
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) handleStreamableHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxHTTPBodyBytes))
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	resp, hasResp := s.HandleMessage(r.Context(), body)
	if !hasResp {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(resp)
}

func newSessionID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
