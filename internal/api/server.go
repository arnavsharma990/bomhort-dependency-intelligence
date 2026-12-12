// Package api exposes the enrichment engine over REST and serves the
// dashboard.
package api

import (
	"context"
	_ "embed"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	json "encoding/json"

	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/enrich"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/fact"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/sbom"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/signal"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/web"
)

const (
	maxRequestBytes = 2 << 20
	enrichTimeout   = 25 * time.Second
)

// demoDocument is the SBOM the dashboard loads with one click.
//
//go:embed demo.cyclonedx.json
var demoDocument []byte

// Server wires the engine, the fact store and the embedded dashboard.
type Server struct {
	engine  *enrich.Engine
	store   fact.Store
	started time.Time
	now     func() time.Time
}

// New builds the API server.
func New(engine *enrich.Engine, store fact.Store) *Server {
	return &Server{engine: engine, store: store, started: time.Now(), now: time.Now}
}

// Handler returns the routed HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/sources", s.sources)
	mux.HandleFunc("GET /api/demo", s.demo)
	mux.HandleFunc("POST /api/enrich", s.enrich)
	mux.HandleFunc("GET /api/facts", s.facts)

	mux.HandleFunc("GET /{$}", s.file("index.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /styles.css", s.file("styles.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /app.js", s.file("app.js", "text/javascript; charset=utf-8"))
	return mux
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"offline": s.engine.Offline(),
		"uptime":  time.Since(s.started).Round(time.Second).String(),
	})
}

func (s *Server) sources(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"offline": s.engine.Offline(),
		"ttl":     enrich.DefaultTTL,
		"sources": s.engine.SourceStats(),
	})
}

// demo returns the bundled SBOM the dashboard loads with one click.
func (s *Server) demo(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"input": string(demoDocument)})
}

type enrichRequest struct {
	Input string   `json:"input"`
	PURLs []string `json:"purls"`
	Kinds []string `json:"kinds"`
}

type enrichResponse struct {
	PURLs   []string        `json:"purls"`
	Signals []signal.Signal `json:"signals"`
	Facts   []fact.Fact     `json:"facts"`
	Stats   enrich.Stats    `json:"stats"`
	Offline bool            `json:"offline"`
}

func (s *Server) enrich(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	var req enrichRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}

	purls := append([]string{}, req.PURLs...)
	if strings.TrimSpace(req.Input) != "" {
		parsed, err := sbom.PURLs([]byte(req.Input))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		purls = append(purls, parsed...)
	}
	purls = normalise(purls)
	if len(purls) == 0 {
		writeError(w, http.StatusBadRequest, "no package URLs: send \"purls\" or an SBOM in \"input\"")
		return
	}

	kinds, err := parseKinds(req.Kinds)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), enrichTimeout)
	defer cancel()
	result := s.engine.Enrich(ctx, purls, kinds)

	bySubject := make(map[string][]fact.Fact, len(purls))
	for _, f := range result.Facts {
		bySubject[f.Subject] = append(bySubject[f.Subject], f)
	}
	signals := make([]signal.Signal, 0, len(result.Facts))
	for _, p := range purls {
		signals = append(signals, signal.Derive(p, bySubject[p])...)
	}
	writeJSON(w, http.StatusOK, enrichResponse{
		PURLs: purls, Signals: signals, Facts: result.Facts,
		Stats: result.Stats, Offline: s.engine.Offline(),
	})
}

func (s *Server) facts(w http.ResponseWriter, r *http.Request) {
	subject := strings.TrimSpace(r.URL.Query().Get("subject"))
	if subject == "" {
		writeError(w, http.StatusBadRequest, "subject is required")
		return
	}
	facts := s.store.FactsOf(subject)
	writeJSON(w, http.StatusOK, map[string]any{"subject": subject, "facts": facts})
}

func (s *Server) file(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		data, err := web.Assets.ReadFile(name)
		if err != nil {
			http.NotFound(w, nil)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(data)
	}
}

func parseKinds(raw []string) ([]fact.Kind, error) {
	if len(raw) == 0 {
		return fact.AllKinds, nil
	}
	known := map[fact.Kind]bool{fact.KindVersions: true, fact.KindEOL: true, fact.KindPublication: true}
	out := make([]fact.Kind, 0, len(raw))
	for _, name := range raw {
		k := fact.Kind(strings.TrimSpace(name))
		if !known[k] {
			return nil, errors.New("unknown kind " + string(k) + ": want versions, eol or publication")
		}
		out = append(out, k)
	}
	return out, nil
}

func normalise(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		log.Printf("write response: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
