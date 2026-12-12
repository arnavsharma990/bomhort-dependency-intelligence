// Package fact defines the single enrichment fact model shared by every
// source and signal.
//
// One record type instead of one table per signal: a fact is
// (subject, kind) -> value with provenance, a status and an expiry. That is
// the shape BOMHort's resolver-cache work (#489/#481) converged on, and it
// keeps negative caching, offline handling and "why is this unknown" uniform
// across ecosystems. ClickHouse cost at fleet scale is discussed in the
// README.
package fact

import "time"

// Kind is the question a fact answers.
type Kind string

const (
	// KindVersions is the published version list of a package.
	KindVersions Kind = "versions"
	// KindEOL is the lifecycle of a product cycle (endoflife.date).
	KindEOL Kind = "eol"
	// KindPublication is whether a release is deprecated or yanked (#529).
	KindPublication Kind = "publication"
)

// AllKinds is the default enrichment set, in display order.
var AllKinds = []Kind{KindVersions, KindEOL, KindPublication}

// Status is what the last evaluation of a fact produced.
type Status string

const (
	// StatusOK carries a value.
	StatusOK Status = "ok"
	// StatusNegative is a definite answer that there is nothing to report
	// ("not published", "no license upstream"). It is cacheable.
	StatusNegative Status = "negative"
	// StatusNotEvaluated means no answer exists right now: offline with no
	// cache, an unreachable source, no source for the ecosystem. It is never
	// cached as a real answer.
	StatusNotEvaluated Status = "not_evaluated"
)

// Fact is one enriched answer about one subject.
type Fact struct {
	Subject     string         `json:"subject"`
	Kind        Kind           `json:"kind"`
	Source      string         `json:"source"`
	Status      Status         `json:"status"`
	Value       map[string]any `json:"value,omitempty"`
	Reason      string         `json:"reason,omitempty"`
	RetrievedAt time.Time      `json:"retrieved_at"`
	ExpiresAt   time.Time      `json:"expires_at,omitempty"`
}

// Key is the store identity: one fact per subject and kind.
func (f Fact) Key() string { return f.Subject + "|" + string(f.Kind) }

// Expired reports whether the fact is past its TTL at now.
func (f Fact) Expired(now time.Time) bool {
	return !f.ExpiresAt.IsZero() && !now.Before(f.ExpiresAt)
}

// Cacheable reports whether the fact is a definite answer. Transient
// failures are never cached (BOMHort #481), which is why NotEvaluated has no
// place in the store.
func (f Fact) Cacheable() bool {
	return f.Status == StatusOK || (f.Status == StatusNegative && f.Reason != "")
}
