package api

import (
	"encoding/json"
	"log"
	"net/http"

	"ebpf-scanner/internal/tracer"
	"ebpf-scanner/web"
)

type Server struct {
	tracer *tracer.Tracer
}

func NewServer(t *tracer.Tracer) *Server {
	return &Server{tracer: t}
}

func (s *Server) statsHandler(w http.ResponseWriter, r *http.Request) {
	stats, err := s.tracer.GetStats()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(stats); err != nil {
		log.Printf("Failed to encode json: %v", err)
		http.Error(w, "Failed to encode response", http.StatusInternalServerError)
	}
}

func (s *Server) Run(addr string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/stats", s.statsHandler)
	fileServer := http.FileServer(http.FS(web.FS))
	mux.Handle("/", fileServer)

	log.Printf("Starting API server on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Printf("API server error: %v", err)
	}
}
