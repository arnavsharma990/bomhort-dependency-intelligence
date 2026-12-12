package signal

import (
	"testing"
	"time"

	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/fact"
)

func TestDeriveOutdatedMajor(t *testing.T) {
	f := fact.Fact{
		Subject: "pkg:npm/a@1.0.0", Kind: fact.KindVersions, Source: "fixture", Status: fact.StatusOK,
		Value: map[string]any{"versions": []string{"1.0.0", "1.4.2", "2.0.0"}}, RetrievedAt: time.Now(),
	}
	sigs := Derive("pkg:npm/a@1.0.0", []fact.Fact{f})
	if len(sigs) != 1 {
		t.Fatalf("signals = %d, want 1", len(sigs))
	}
	sig := sigs[0]
	if sig.Details["distance"] != "major" || sig.Severity != SeverityWarning {
		t.Fatalf("signal = %+v, want a major warning", sig)
	}
	if sig.Details["latest"] != "2.0.0" {
		t.Fatalf("latest = %v, want 2.0.0", sig.Details["latest"])
	}
}

func TestDeriveEOLReachedIsCritical(t *testing.T) {
	f := fact.Fact{
		Kind: fact.KindEOL, Source: "endoflife.date", Status: fact.StatusOK,
		Value:       map[string]any{"product": "django", "cycle": "4.1", "eol": "2023-12-01", "eol_reached": true},
		RetrievedAt: time.Now(),
	}
	sig := Derive("pkg:pypi/django@4.1.0", []fact.Fact{f})[0]
	if sig.Severity != SeverityCritical {
		t.Fatalf("severity = %s, want critical for a past EOL", sig.Severity)
	}
}

func TestDerivePublicationDeprecated(t *testing.T) {
	f := fact.Fact{
		Kind: fact.KindPublication, Source: "registry", Status: fact.StatusOK,
		Value:       map[string]any{"deprecated": true, "message": "use something else"},
		RetrievedAt: time.Now(),
	}
	sig := Derive("pkg:npm/request@2.88.2", []fact.Fact{f})[0]
	if sig.Severity != SeverityWarning || sig.Details["message"] != "use something else" {
		t.Fatalf("signal = %+v, want a deprecated warning", sig)
	}
	if sig.Details["deprecated"] != true {
		t.Fatalf("details.deprecated = %v, want true (the UI badge reads it)", sig.Details["deprecated"])
	}
}

// The whole point of the "not evaluated" state: it must be visible, never
// look like a clean result.
func TestDeriveNotEvaluatedIsVisible(t *testing.T) {
	f := fact.Fact{Kind: fact.KindEOL, Source: "none", Status: fact.StatusNotEvaluated, Reason: "offline", RetrievedAt: time.Now()}
	sig := Derive("pkg:npm/a@1.0.0", []fact.Fact{f})[0]
	if sig.State != StateNotEvaluated {
		t.Fatalf("state = %s, want not_evaluated", sig.State)
	}
	if sig.Summary != "Not evaluated: offline" {
		t.Fatalf("summary = %q", sig.Summary)
	}
}
