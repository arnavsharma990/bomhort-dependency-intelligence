// Command server runs the Dependency Intelligence prototype: the enrichment
// engine, the REST API and the dashboard.
//
//	go run ./cmd/server -demo            recorded facts, no network
//	go run ./cmd/server -demo -offline  cache-only behaviour
//	go run ./cmd/server                 live sources (deps.dev, endoflife.date, registries)
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/api"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/enrich"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/fact"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/source"
)

func main() {
	addr := flag.String("addr", env("ADDR", "127.0.0.1:8099"), "listen address")
	demo := flag.Bool("demo", envBool("DEMO"), "serve recorded fixture facts instead of calling the network")
	offline := flag.Bool("offline", envBool("OFFLINE"), "never call a source; serve cache, mark the rest not evaluated")
	fixtures := flag.String("fixtures", env("FIXTURES", "testdata/fixtures/demo.json"), "fixture facts for -demo")
	snapshot := flag.String("snapshot", env("SNAPSHOT", "snapshot.json"), "fact snapshot file (empty disables persistence)")
	flag.Parse()

	store := fact.NewMemory(10000)
	if *snapshot != "" {
		if err := store.Load(*snapshot); err != nil {
			log.Fatalf("load snapshot: %v", err)
		}
	}

	var sources []enrich.Source
	if *demo {
		fixture, err := source.LoadFixture(*fixtures)
		if err != nil {
			log.Fatalf("load fixtures: %v", err)
		}
		sources = []enrich.Source{fixture}
		log.Printf("Sources: fixture (%s)", *fixtures)
	} else {
		sources = []enrich.Source{
			source.NewDepsDev(""),
			source.NewEOL("", source.DefaultEOLRules),
			source.NewRegistry("", ""),
		}
		log.Printf("Sources: deps.dev, endoflife.date, registry")
	}
	if *offline {
		log.Printf("Offline mode: no source will be called")
	}

	engine := enrich.New(enrich.Options{
		Store:   store,
		Sources: sources,
		Offline: *offline,
		RatePerSecond: map[string]float64{
			source.DepsDevName:  5,
			source.EOLName:      2,
			source.RegistryName: 5,
			source.FixtureName:  1000,
		},
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           api.New(engine, store).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("Dependency Intelligence listening on http://%s", *addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("serve: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("shutdown: %v", err)
	}
	if *snapshot != "" {
		if err := store.Save(*snapshot); err != nil {
			log.Printf("save snapshot: %v", err)
		} else {
			log.Printf("saved %d facts to %s", store.Len(), *snapshot)
		}
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBool(key string) bool {
	switch v := os.Getenv(key); v {
	case "1", "true", "TRUE", "yes":
		return true
	}
	return false
}
