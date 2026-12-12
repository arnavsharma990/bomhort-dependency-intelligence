// Package signal turns facts into findings a human or a policy can act on.
package signal

import (
	"fmt"
	"time"

	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/fact"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/purl"
)

// State mirrors the fact status on the finding.
type State string

const (
	StateOK           State = "ok"
	StateNegative     State = "negative"
	StateNotEvaluated State = "not_evaluated"
)

// Severity is informational, a warning, or critical (already exploitable risk
// such as past EOL).
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

// Provenance says where one fact came from and when.
type Provenance struct {
	Source      string      `json:"source"`
	Status      fact.Status `json:"status"`
	Reason      string      `json:"reason,omitempty"`
	RetrievedAt time.Time   `json:"retrieved_at"`
	ExpiresAt   time.Time   `json:"expires_at,omitempty"`
	Stale       bool        `json:"stale,omitempty"`
}

// Signal is one finding for one package.
type Signal struct {
	PURL       string         `json:"purl"`
	Kind       fact.Kind      `json:"kind"`
	Title      string         `json:"title"`
	State      State          `json:"state"`
	Severity   Severity       `json:"severity"`
	Summary    string         `json:"summary"`
	Details    map[string]any `json:"details,omitempty"`
	Provenance []Provenance   `json:"provenance"`
}

// Derive turns one package's facts into findings. Every fact yields exactly one
// signal, so "not evaluated" is visible instead of looking clean.
func Derive(subject string, facts []fact.Fact) []Signal {
	p, _ := purl.Parse(subject)
	out := make([]Signal, 0, len(facts))
	for _, f := range facts {
		sig := Signal{
			PURL:    subject,
			Kind:    f.Kind,
			State:   State(f.Status),
			Details: map[string]any{},
			Provenance: []Provenance{{
				Source: f.Source, Status: f.Status, Reason: f.Reason,
				RetrievedAt: f.RetrievedAt, ExpiresAt: f.ExpiresAt,
				Stale: f.Status == fact.StatusOK && f.Reason != "",
			}},
		}
		switch f.Kind {
		case fact.KindVersions:
			sig.Title = "Outdated component"
			deriveVersions(&sig, p, f)
		case fact.KindEOL:
			sig.Title = "End of life"
			deriveEOL(&sig, f)
		case fact.KindPublication:
			sig.Title = "Publication status"
			derivePublication(&sig, f)
		default:
			sig.Title = string(f.Kind)
			sig.Summary = f.Reason
		}
		out = append(out, sig)
	}
	return out
}

func deriveVersions(sig *Signal, p purl.PURL, f fact.Fact) {
	if f.Status != fact.StatusOK {
		sig.Severity = SeverityInfo
		sig.Summary = unresolvedSummary(f)
		return
	}
	versions := stringList(f.Value["versions"])
	latest, ok := LatestVersion(versions)
	if !ok {
		sig.Severity = SeverityInfo
		sig.Summary = "No release versions published"
		return
	}
	sig.Details["latest"] = latest
	sig.Details["published_versions"] = len(versions)
	if p.Version == "" {
		sig.State = StateNotEvaluated
		sig.Severity = SeverityInfo
		sig.Summary = "The PURL has no version, so the distance cannot be computed"
		return
	}
	sig.Details["current"] = p.Version
	distance := Distance(p.Version, latest)
	sig.Details["distance"] = distance
	switch distance {
	case "current":
		sig.Severity = SeverityInfo
		sig.Summary = "On the latest published version"
	case "patch":
		sig.Severity = SeverityInfo
		sig.Summary = fmt.Sprintf("One patch release behind: %s → %s", p.Version, latest)
	case "minor":
		sig.Severity = SeverityInfo
		sig.Summary = fmt.Sprintf("Minor versions behind: %s → %s", p.Version, latest)
	case "major":
		sig.Severity = SeverityWarning
		sig.Summary = fmt.Sprintf("Major versions behind: %s → %s", p.Version, latest)
	default:
		sig.State = StateNotEvaluated
		sig.Severity = SeverityInfo
		sig.Summary = "Versions cannot be ordered reliably, distance unknown"
	}
}

func deriveEOL(sig *Signal, f fact.Fact) {
	if f.Status != fact.StatusOK {
		sig.Severity = SeverityInfo
		sig.Summary = unresolvedSummary(f)
		return
	}
	product, _ := f.Value["product"].(string)
	cycle, _ := f.Value["cycle"].(string)
	sig.Details["product"] = product
	sig.Details["cycle"] = cycle
	if latest, ok := f.Value["latest"].(string); ok {
		sig.Details["latest"] = latest
	}
	eol, _ := f.Value["eol"].(string)
	reached, _ := f.Value["eol_reached"].(bool)
	if eol == "" {
		sig.Severity = SeverityInfo
		sig.Summary = fmt.Sprintf("%s %s has no announced end of life", product, cycle)
		return
	}
	sig.Details["eol"] = eol
	switch {
	case reached:
		sig.Severity = SeverityCritical
		sig.Summary = fmt.Sprintf("%s %s reached end of life on %s", product, cycle, eol)
	case within(eol, 90*24*time.Hour):
		sig.Severity = SeverityWarning
		sig.Summary = fmt.Sprintf("%s %s reaches end of life on %s", product, cycle, eol)
	default:
		sig.Severity = SeverityInfo
		sig.Summary = fmt.Sprintf("%s %s supported until %s", product, cycle, eol)
	}
}

func derivePublication(sig *Signal, f fact.Fact) {
	if f.Status != fact.StatusOK {
		sig.Severity = SeverityInfo
		sig.Summary = unresolvedSummary(f)
		return
	}
	if msg, ok := f.Value["message"].(string); ok && msg != "" {
		sig.Details["message"] = msg
	}
	if reason, ok := f.Value["reason"].(string); ok && reason != "" {
		sig.Details["reason"] = reason
	}
	deprecated, _ := f.Value["deprecated"].(bool)
	yanked, _ := f.Value["yanked"].(bool)
	// Kept in Details as well: the badge and summary counters read them.
	sig.Details["deprecated"] = deprecated
	sig.Details["yanked"] = yanked
	switch {
	case yanked:
		sig.Severity = SeverityWarning
		sig.Summary = "This release was yanked by the registry"
	case deprecated:
		sig.Severity = SeverityWarning
		sig.Summary = "This release is deprecated upstream"
	default:
		sig.Severity = SeverityInfo
		sig.Summary = "Actively published"
	}
}

// unresolvedSummary explains why a signal has no answer, in the fact's words.
func unresolvedSummary(f fact.Fact) string {
	if f.Status == fact.StatusNegative {
		switch f.Reason {
		case "no-cycle":
			return "No matching EOL cycle for this version"
		case "not-published":
			return "Not published on the registry"
		case "no-versions":
			return "No versions published"
		default:
			return "Nothing to report (" + f.Reason + ")"
		}
	}
	if f.Reason == "" {
		return "Not evaluated"
	}
	return "Not evaluated: " + f.Reason
}

func within(date string, d time.Duration) bool {
	t, err := time.Parse("2006-01-02", date)
	if err != nil {
		if t, err = time.Parse("2006-01", date); err != nil {
			return false
		}
	}
	return t.Before(time.Now().Add(d))
}

func stringList(v any) []string {
	switch list := v.(type) {
	case []string:
		return list
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
