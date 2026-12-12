package enrich

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/fact"
)

type fakeSource struct {
	name    string
	kinds   []fact.Kind
	mu      sync.Mutex
	calls   int
	respond func(call int) (fact.Fact, error)
}

func (f *fakeSource) Name() string       { return f.name }
func (f *fakeSource) Kinds() []fact.Kind { return f.kinds }
func (f *fakeSource) callCount() int     { f.mu.Lock(); defer f.mu.Unlock(); return f.calls }
func (f *fakeSource) Fetch(_ context.Context, _ string, _ fact.Kind) (fact.Fact, error) {
	f.mu.Lock()
	f.calls++
	n := f.calls
	f.mu.Unlock()
	return f.respond(n)
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func okFact() fact.Fact {
	return fact.Fact{Status: fact.StatusOK, Value: map[string]any{"latest": "2.0.0"}}
}

func testEngine(t *testing.T, c *clock, sources ...Source) *Engine {
	t.Helper()
	return New(Options{
		Store:       fact.NewMemory(100),
		Sources:     sources,
		Now:         c.now,
		MaxAttempts: 1,
		RetryBase:   time.Millisecond,
		Sleep:       func(context.Context, time.Duration) error { return nil },
	})
}

func TestCachesDefiniteAnswers(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	src := &fakeSource{name: "fake", kinds: []fact.Kind{fact.KindVersions}, respond: func(int) (fact.Fact, error) { return okFact(), nil }}
	e := testEngine(t, c, src)

	for i := 0; i < 3; i++ {
		res := e.Enrich(context.Background(), []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindVersions})
		if got := res.Facts[0].Status; got != fact.StatusOK {
			t.Fatalf("call %d: status = %s", i, got)
		}
	}
	if got := src.callCount(); got != 1 {
		t.Fatalf("source called %d times, want 1 (cached)", got)
	}
}

func TestDoesNotCacheTransientFailure(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	src := &fakeSource{name: "fake", kinds: []fact.Kind{fact.KindVersions}, respond: func(call int) (fact.Fact, error) {
		if call == 1 {
			return fact.Fact{}, &HTTPError{Source: "fake", Status: 503}
		}
		return okFact(), nil
	}}
	e := testEngine(t, c, src)
	ctx := context.Background()

	first := e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindVersions})
	if got := first.Facts[0].Status; got != fact.StatusNotEvaluated {
		t.Fatalf("first status = %s, want not_evaluated", got)
	}
	second := e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindVersions})
	if got := second.Facts[0].Status; got != fact.StatusOK {
		t.Fatalf("second status = %s, want ok (failure must not be cached)", got)
	}
	if got := src.callCount(); got != 2 {
		t.Fatalf("source called %d times, want 2", got)
	}
}

func TestRetriesTransientFailures(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	src := &fakeSource{name: "fake", kinds: []fact.Kind{fact.KindVersions}, respond: func(call int) (fact.Fact, error) {
		if call < 3 {
			return fact.Fact{}, &HTTPError{Source: "fake", Status: 502}
		}
		return okFact(), nil
	}}
	e := New(Options{
		Store: fact.NewMemory(100), Sources: []Source{src}, Now: c.now,
		MaxAttempts: 3, RetryBase: time.Millisecond,
		Sleep: func(context.Context, time.Duration) error { return nil },
	})

	res := e.Enrich(context.Background(), []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindVersions})
	if got := res.Facts[0].Status; got != fact.StatusOK {
		t.Fatalf("status = %s, want ok after retries", got)
	}
	if got := src.callCount(); got != 3 {
		t.Fatalf("source called %d times, want 3", got)
	}
}

func TestRetryStopsWhenContextEnds(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	ctx, cancel := context.WithCancel(context.Background())
	src := &fakeSource{name: "fake", kinds: []fact.Kind{fact.KindVersions}, respond: func(int) (fact.Fact, error) {
		cancel()
		return fact.Fact{}, &HTTPError{Source: "fake", Status: 503}
	}}
	e := New(Options{
		Store: fact.NewMemory(100), Sources: []Source{src}, Now: c.now,
		MaxAttempts: 5, RetryBase: time.Millisecond,
		Sleep: func(context.Context, time.Duration) error { return nil },
	})

	e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindVersions})
	if got := src.callCount(); got != 1 {
		t.Fatalf("source called %d times after cancellation, want 1", got)
	}
}

func TestNegativeAnswersAreCached(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	src := &fakeSource{name: "fake", kinds: []fact.Kind{fact.KindEOL}, respond: func(int) (fact.Fact, error) {
		return fact.Fact{Status: fact.StatusNegative, Reason: "not-published"}, nil
	}}
	e := testEngine(t, c, src)
	ctx := context.Background()
	e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindEOL})
	e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindEOL})
	if got := src.callCount(); got != 1 {
		t.Fatalf("source called %d times, want 1 (negative cached)", got)
	}
}

func TestNegativeWithoutReasonIsNotCached(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	src := &fakeSource{name: "fake", kinds: []fact.Kind{fact.KindEOL}, respond: func(int) (fact.Fact, error) {
		return fact.Fact{Status: fact.StatusNegative}, nil
	}}
	e := testEngine(t, c, src)
	ctx := context.Background()
	res := e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindEOL})
	if got := res.Facts[0].Reason; got != "unresolved" {
		t.Fatalf("reason = %q, want unresolved", got)
	}
	e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindEOL})
	if got := src.callCount(); got != 2 {
		t.Fatalf("source called %d times, want 2 (no definite answer)", got)
	}
}

func TestTTLExpiryRefetches(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	src := &fakeSource{name: "fake", kinds: []fact.Kind{fact.KindVersions}, respond: func(int) (fact.Fact, error) { return okFact(), nil }}
	e := testEngine(t, c, src)
	ctx := context.Background()
	e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindVersions})
	c.advance(DefaultTTL[fact.KindVersions] + time.Second)
	e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindVersions})
	if got := src.callCount(); got != 2 {
		t.Fatalf("source called %d times, want 2 after TTL", got)
	}
}

func TestOfflineServesCacheAndMarksTheRest(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	src := &fakeSource{name: "fake", kinds: []fact.Kind{fact.KindVersions}, respond: func(int) (fact.Fact, error) { return okFact(), nil }}
	e := testEngine(t, c, src)
	ctx := context.Background()
	e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindVersions})

	offline := New(Options{
		Store: e.store, Sources: []Source{src}, Offline: true, Now: c.now,
		Sleep: func(context.Context, time.Duration) error { return nil },
	})
	fresh := offline.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindVersions})
	if got := fresh.Facts[0].Status; got != fact.StatusOK {
		t.Fatalf("fresh cached fact in offline mode = %s, want ok", got)
	}

	c.advance(DefaultTTL[fact.KindVersions] + time.Second)
	expired := offline.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindVersions})
	if f := expired.Facts[0]; f.Status != fact.StatusOK || !strings.HasPrefix(f.Reason, "offline") {
		t.Fatalf("expired cached fact = %+v, want ok with an offline reason", f)
	}

	unknown := offline.Enrich(ctx, []string{"pkg:npm/b@1.0.0"}, []fact.Kind{fact.KindVersions})
	if f := unknown.Facts[0]; f.Status != fact.StatusNotEvaluated || f.Reason != "offline" {
		t.Fatalf("uncached fact in offline mode = %+v, want not_evaluated/offline", f)
	}
	if got := src.callCount(); got != 1 {
		t.Fatalf("source called %d times in offline mode, want 0 extra", got-1)
	}
}

func TestStaleWhenSourceFails(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	fail := false
	src := &fakeSource{name: "fake", kinds: []fact.Kind{fact.KindVersions}, respond: func(int) (fact.Fact, error) {
		if fail {
			return fact.Fact{}, &HTTPError{Source: "fake", Status: 503}
		}
		return okFact(), nil
	}}
	e := testEngine(t, c, src)
	ctx := context.Background()
	e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindVersions})

	fail = true
	c.advance(DefaultTTL[fact.KindVersions] + time.Second)
	res := e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindVersions})
	f := res.Facts[0]
	if f.Status != fact.StatusOK || !strings.HasPrefix(f.Reason, "source unavailable") {
		t.Fatalf("fact = %+v, want the stale cached value with a source reason", f)
	}
	if res.Stats.Stale != 1 {
		t.Fatalf("stale = %d, want 1", res.Stats.Stale)
	}
}

func TestSourceNotEvaluatedIsNotCached(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	src := &fakeSource{name: "fake", kinds: []fact.Kind{fact.KindEOL}, respond: func(int) (fact.Fact, error) {
		return fact.Fact{Status: fact.StatusNotEvaluated, Reason: "no-eol-mapping"}, nil
	}}
	e := testEngine(t, c, src)
	ctx := context.Background()
	res := e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindEOL})
	if got := res.Facts[0].Reason; got != "no-eol-mapping" {
		t.Fatalf("reason = %q", got)
	}
	e.Enrich(ctx, []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindEOL})
	if got := src.callCount(); got != 2 {
		t.Fatalf("source called %d times, want 2 (not evaluated is not cached)", got)
	}
}

func TestUnsupportedSourceFallsThrough(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	first := &fakeSource{name: "first", kinds: []fact.Kind{fact.KindVersions}, respond: func(int) (fact.Fact, error) {
		return fact.Fact{}, ErrUnsupported
	}}
	second := &fakeSource{name: "second", kinds: []fact.Kind{fact.KindVersions}, respond: func(int) (fact.Fact, error) {
		return okFact(), nil
	}}
	e := testEngine(t, c, first, second)

	res := e.Enrich(context.Background(), []string{"pkg:npm/a@1.0.0"}, []fact.Kind{fact.KindVersions})
	if f := res.Facts[0]; f.Status != fact.StatusOK || f.Source != "second" {
		t.Fatalf("fact = %+v, want ok from the second source", f)
	}
}

var _ = errors.Is
