package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	json "encoding/json"

	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/enrich"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/fact"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/signal"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/source"
)

func testHandler(t *testing.T) (http.Handler, fact.Store) {
	t.Helper()
	store := fact.NewMemory(100)
	fixture := source.NewFixture([]fact.Fact{
		{Subject: "pkg:npm/a@1.0.0", Kind: fact.KindVersions, Source: "deps.dev", Status: fact.StatusOK,
			Value: map[string]any{"versions": []string{"1.0.0", "2.0.0"}}},
		{Subject: "pkg:npm/a@1.0.0", Kind: fact.KindPublication, Source: "registry", Status: fact.StatusOK,
			Value: map[string]any{"deprecated": true, "message": "old"}},
	})
	engine := enrich.New(enrich.Options{
		Store: store, Sources: []enrich.Source{fixture}, Now: time.Now,
		Sleep: func(context.Context, time.Duration) error { return nil },
	})
	return New(engine, store).Handler(), store
}

func do(t *testing.T, h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestEnrichPURLs(t *testing.T) {
	h, _ := testHandler(t)
	rec := do(t, h, http.MethodPost, "/api/enrich", `{"purls":["pkg:npm/a@1.0.0","pkg:npm/a@1.0.0"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var body enrichResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.PURLs) != 1 {
		t.Fatalf("purls = %v, want one de-duplicated entry", body.PURLs)
	}
	// One signal per kind: versions and publication answered, EOL unsupported
	// and therefore explicit.
	if len(body.Signals) != 3 {
		t.Fatalf("signals = %d, want 3: %+v", len(body.Signals), body.Signals)
	}
	if body.Signals[0].Details["distance"] != "major" {
		t.Fatalf("distance = %v, want major", body.Signals[0].Details["distance"])
	}
	if body.Signals[1].State != signal.StateNotEvaluated {
		t.Fatalf("eol state = %s, want not_evaluated", body.Signals[1].State)
	}
}

func TestEnrichSBOMInput(t *testing.T) {
	h, _ := testHandler(t)
	sbom := `{"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/a@1.0.0"}]}`
	payload, _ := json.Marshal(map[string]any{"input": sbom})
	rec := do(t, h, http.MethodPost, "/api/enrich", string(payload))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var body enrichResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if len(body.PURLs) != 1 || body.PURLs[0] != "pkg:npm/a@1.0.0" {
		t.Fatalf("purls = %v", body.PURLs)
	}
}

func TestEnrichRejectsBadInput(t *testing.T) {
	h, _ := testHandler(t)
	if rec := do(t, h, http.MethodPost, "/api/enrich", `{`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON: status = %d, want 400", rec.Code)
	}
	if rec := do(t, h, http.MethodPost, "/api/enrich", `{"purls":[]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty purls: status = %d, want 400", rec.Code)
	}
	if rec := do(t, h, http.MethodPost, "/api/enrich", `{"purls":["pkg:npm/a@1.0.0"],"kinds":["nope"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown kind: status = %d, want 400", rec.Code)
	}
}

func TestHealthSourcesAndFacts(t *testing.T) {
	h, _ := testHandler(t)
	if rec := do(t, h, http.MethodGet, "/api/health", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("health = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, http.MethodGet, "/api/sources", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "fixture") {
		t.Fatalf("sources = %d %s", rec.Code, rec.Body.String())
	}

	// Enrich first, then read the stored facts for the subject.
	do(t, h, http.MethodPost, "/api/enrich", `{"purls":["pkg:npm/a@1.0.0"]}`)
	rec := do(t, h, http.MethodGet, "/api/facts?subject=pkg:npm/a@1.0.0", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("facts = %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"source":"deps.dev"`) {
		t.Fatalf("facts lost provenance: %s", rec.Body.String())
	}
	if rec := do(t, h, http.MethodGet, "/api/facts", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("facts without subject = %d, want 400", rec.Code)
	}
}

func TestIndexIsServed(t *testing.T) {
	h, _ := testHandler(t)
	rec := do(t, h, http.MethodGet, "/", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Dependency") {
		t.Fatalf("index = %d", rec.Code)
	}
	if rec := do(t, h, http.MethodGet, "/nope", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown path = %d, want 404", rec.Code)
	}
}
