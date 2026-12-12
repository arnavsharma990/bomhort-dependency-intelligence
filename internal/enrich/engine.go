// Package enrich is the shared enrichment layer: it decides whether an answer
// comes from cache, a source, or nowhere, and records why.
package enrich

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/fact"
)

// Defaults are the prototype's policy. They are fields in Options so tests
// can shrink them and so the README can state one number per rule.
const (
	DefaultMaxAttempts = 3
	DefaultRetryBase   = 250 * time.Millisecond
	DefaultBurst       = 10
	DefaultNegativeTTL = 30 * time.Minute
)

// DefaultTTL is the refresh strategy per kind: a version list changes on
// release, an EOL cycle a few times a year, a deprecation flag rarely.
var DefaultTTL = map[fact.Kind]time.Duration{
	fact.KindVersions:    24 * time.Hour,
	fact.KindEOL:         7 * 24 * time.Hour,
	fact.KindPublication: 6 * time.Hour,
}

// Options configures an Engine. Only Store and Sources are required.
type Options struct {
	Store   fact.Store
	Sources []Source
	// Offline never calls a source: cached answers are served (marked stale
	// when expired), everything else is NotEvaluated.
	Offline bool

	Now         func() time.Time
	MaxAttempts int
	RetryBase   time.Duration
	Burst       int
	// RatePerSecond is the token budget per source name (default 5/s).
	RatePerSecond map[string]float64
	TTL           map[fact.Kind]time.Duration
	NegativeTTL   time.Duration
	// Sleep is the backoff wait; tests replace it with a no-op.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Engine enriches subjects into facts.
type Engine struct {
	store       fact.Store
	sources     []Source
	offline     bool
	now         func() time.Time
	maxAttempts int
	retryBase   time.Duration
	burst       int
	rates       map[string]float64
	ttl         map[fact.Kind]time.Duration
	negativeTTL time.Duration
	sleep       func(ctx context.Context, d time.Duration) error

	mu       sync.Mutex
	limiters map[string]*tokenBucket
	stats    map[string]*SourceStats
}

// SourceStats is the observable health of one source.
type SourceStats struct {
	Name        string      `json:"name"`
	Kinds       []fact.Kind `json:"kinds"`
	Requests    int         `json:"requests"`
	Failures    int         `json:"failures"`
	LastError   string      `json:"last_error,omitempty"`
	LastErrorAt time.Time   `json:"last_error_at,omitempty"`
}

// Stats summarises one enrichment call.
type Stats struct {
	Requests     int `json:"requests"`
	Fetches      int `json:"fetches"`
	CacheHits    int `json:"cache_hits"`
	Stale        int `json:"stale"`
	NotEvaluated int `json:"not_evaluated"`
}

// Result is one fact per (subject, kind), in request order.
type Result struct {
	Facts []fact.Fact `json:"facts"`
	Stats Stats       `json:"stats"`
}

// New builds an Engine.
func New(opts Options) *Engine {
	e := &Engine{
		store: opts.Store, sources: opts.Sources, offline: opts.Offline,
		now: opts.Now, maxAttempts: opts.MaxAttempts, retryBase: opts.RetryBase,
		burst: opts.Burst, rates: opts.RatePerSecond, ttl: opts.TTL,
		negativeTTL: opts.NegativeTTL, sleep: opts.Sleep,
		limiters: map[string]*tokenBucket{},
		stats:    map[string]*SourceStats{},
	}
	if e.store == nil {
		e.store = fact.NewMemory(0)
	}
	if e.now == nil {
		e.now = time.Now
	}
	if e.maxAttempts <= 0 {
		e.maxAttempts = DefaultMaxAttempts
	}
	if e.retryBase <= 0 {
		e.retryBase = DefaultRetryBase
	}
	if e.burst <= 0 {
		e.burst = DefaultBurst
	}
	if e.ttl == nil {
		e.ttl = DefaultTTL
	}
	if e.negativeTTL <= 0 {
		e.negativeTTL = DefaultNegativeTTL
	}
	if e.sleep == nil {
		e.sleep = sleepCtx
	}
	for _, src := range e.sources {
		e.stats[src.Name()] = &SourceStats{Name: src.Name(), Kinds: src.Kinds()}
	}
	return e
}

// Offline reports whether sources are disabled.
func (e *Engine) Offline() bool { return e.offline }

// SourceStats returns a copy of every source's counters.
func (e *Engine) SourceStats() []SourceStats {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]SourceStats, 0, len(e.sources))
	for _, src := range e.sources {
		st := *e.stats[src.Name()]
		out = append(out, st)
	}
	return out
}

// Enrich answers every (subject, kind) pair, reusing cache where it can.
func (e *Engine) Enrich(ctx context.Context, subjects []string, kinds []fact.Kind) Result {
	if len(kinds) == 0 {
		kinds = fact.AllKinds
	}
	var res Result
	seen := make(map[string]bool, len(subjects))
	for _, subject := range subjects {
		if subject == "" || seen[subject] {
			continue
		}
		seen[subject] = true
		for _, kind := range kinds {
			f, stats := e.one(ctx, subject, kind)
			res.Facts = append(res.Facts, f)
			res.Stats.Requests += stats.Requests
			res.Stats.Fetches += stats.Fetches
			res.Stats.CacheHits += stats.CacheHits
			res.Stats.Stale += stats.Stale
			res.Stats.NotEvaluated += stats.NotEvaluated
			if ctx.Err() != nil {
				return res
			}
		}
	}
	return res
}

func (e *Engine) one(ctx context.Context, subject string, kind fact.Kind) (fact.Fact, Stats) {
	var stats Stats
	now := e.now()
	cached, found := e.store.Get(subject, kind)
	if found && !cached.Expired(now) {
		stats.CacheHits++
		return cached, stats
	}

	if e.offline {
		if found {
			stats.Stale++
			stale := cached
			stale.Reason = "offline: served from cache past its TTL"
			return stale, stats
		}
		stats.NotEvaluated++
		return notEvaluated(subject, kind, "none", "offline", now), stats
	}

	f, src, err := e.fetch(ctx, subject, kind)
	stats.Requests++
	if err != nil {
		if found {
			stats.Stale++
			stale := cached
			stale.Reason = "source unavailable: " + err.Error()
			return stale, stats
		}
		stats.NotEvaluated++
		return notEvaluated(subject, kind, sourceName(src), shortReason(err), now), stats
	}
	stats.Fetches++

	f.Subject, f.Kind = subject, kind
	// Sources normally leave Source empty and the engine names them. A
	// recorded fixture may name the origin it replayed (deps.dev, ...), and
	// that provenance is more useful than "fixture".
	if src != nil && f.Source == "" {
		f.Source = src.Name()
	}
	f.RetrievedAt = now
	switch f.Status {
	case fact.StatusOK:
		f.ExpiresAt = now.Add(e.ttlFor(kind))
	case fact.StatusNegative:
		if f.Reason == "" {
			// A negative without a reason is not a definite answer.
			stats.NotEvaluated++
			return notEvaluated(subject, kind, f.Source, "unresolved", now), stats
		}
		f.ExpiresAt = now.Add(min(e.negativeTTL, e.ttlFor(kind)))
	case fact.StatusNotEvaluated:
		// A source-level "cannot evaluate" (no mapping, no data) is never cached.
		stats.NotEvaluated++
		return f, stats
	}
	e.store.Put(f)
	return f, stats
}

func (e *Engine) ttlFor(kind fact.Kind) time.Duration {
	if d, ok := e.ttl[kind]; ok && d > 0 {
		return d
	}
	return time.Hour
}

// fetch walks the sources covering kind and retries transient errors.
func (e *Engine) fetch(ctx context.Context, subject string, kind fact.Kind) (fact.Fact, Source, error) {
	var lastErr error
	var lastSrc Source
	for _, src := range e.sources {
		if !covers(src, kind) {
			continue
		}
		lastSrc = src
		for attempt := 1; attempt <= e.maxAttempts; attempt++ {
			if err := e.limiter(src.Name()).Wait(ctx); err != nil {
				return fact.Fact{}, src, err
			}
			f, err := src.Fetch(ctx, subject, kind)
			if errors.Is(err, ErrUnsupported) {
				lastErr = err
				break // try the next source
			}
			if err == nil {
				return f, src, nil
			}
			lastErr = err
			e.recordFailure(src.Name(), err)
			if attempt == e.maxAttempts || ctx.Err() != nil {
				break
			}
			if werr := e.sleep(ctx, retryDelay(attempt, e.retryBase, err)); werr != nil {
				return fact.Fact{}, src, werr
			}
		}
	}
	if lastErr == nil {
		lastErr = ErrUnsupported
	}
	return fact.Fact{}, lastSrc, lastErr
}

func (e *Engine) limiter(name string) *tokenBucket {
	e.mu.Lock()
	defer e.mu.Unlock()
	b, ok := e.limiters[name]
	if !ok {
		rate := e.rates[name]
		if rate <= 0 {
			rate = 5
		}
		b = newTokenBucket(rate, e.burst, e.now)
		e.limiters[name] = b
	}
	return b
}

func (e *Engine) recordFailure(name string, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if st, ok := e.stats[name]; ok {
		st.Failures++
		st.LastError = err.Error()
		st.LastErrorAt = e.now()
	}
}

func covers(src Source, kind fact.Kind) bool {
	for _, k := range src.Kinds() {
		if k == kind {
			return true
		}
	}
	return false
}

func notEvaluated(subject string, kind fact.Kind, source, reason string, now time.Time) fact.Fact {
	return fact.Fact{
		Subject: subject, Kind: kind, Source: source,
		Status: fact.StatusNotEvaluated, Reason: reason, RetrievedAt: now,
	}
}

func sourceName(src Source) string {
	if src == nil {
		return "none"
	}
	return src.Name()
}

// shortReason turns an error into a stable, displayable reason.
func shortReason(err error) string {
	var httpErr *HTTPError
	if errors.As(err, &httpErr) {
		return fmt.Sprintf("source-unavailable: HTTP %d", httpErr.Status)
	}
	if errors.Is(err, ErrUnsupported) {
		return "unsupported-ecosystem"
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "cancelled"
	}
	return "source-unavailable"
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
