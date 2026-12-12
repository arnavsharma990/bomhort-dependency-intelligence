package fact

import (
	"path/filepath"
	"testing"
	"time"
)

func testFact(subject string, kind Kind) Fact {
	return Fact{
		Subject: subject, Kind: kind, Source: "test", Status: StatusOK,
		Value: map[string]any{"v": subject}, RetrievedAt: time.Now(),
	}
}

func TestMemoryRejectsNotEvaluated(t *testing.T) {
	m := NewMemory(10)
	m.Put(Fact{Subject: "a", Kind: KindVersions, Status: StatusNotEvaluated, Reason: "offline"})
	if m.Len() != 0 {
		t.Fatalf("not-evaluated fact was stored: %d entries", m.Len())
	}
	m.Put(Fact{Subject: "a", Kind: KindVersions, Status: StatusNegative})
	if m.Len() != 0 {
		t.Fatal("negative fact without a reason was stored")
	}
	m.Put(Fact{Subject: "a", Kind: KindVersions, Status: StatusNegative, Reason: "not-published"})
	if m.Len() != 1 {
		t.Fatal("definite negative fact was not stored")
	}
}

func TestMemoryEvictsLeastRecentlyUsed(t *testing.T) {
	m := NewMemory(2)
	m.Put(testFact("a", KindVersions))
	m.Put(testFact("b", KindVersions))
	if _, ok := m.Get("a", KindVersions); !ok {
		t.Fatal("a missing")
	}
	m.Put(testFact("c", KindVersions))

	if _, ok := m.Get("b", KindVersions); ok {
		t.Error("b should have been evicted")
	}
	if _, ok := m.Get("a", KindVersions); !ok {
		t.Error("a was recently used and should survive")
	}
}

func TestMemorySnapshotRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.json")
	m := NewMemory(10)
	m.Put(testFact("a", KindVersions))
	m.Put(Fact{Subject: "a", Kind: KindEOL, Source: "test", Status: StatusNegative, Reason: "no-cycle"})
	if err := m.Save(path); err != nil {
		t.Fatal(err)
	}

	loaded := NewMemory(10)
	if err := loaded.Load(path); err != nil {
		t.Fatal(err)
	}
	if loaded.Len() != 2 {
		t.Fatalf("loaded %d facts, want 2", loaded.Len())
	}
	if f, ok := loaded.Get("a", KindEOL); !ok || f.Reason != "no-cycle" {
		t.Fatalf("negative fact lost: %+v %v", f, ok)
	}
}

func TestExpiry(t *testing.T) {
	now := time.Now()
	f := testFact("a", KindVersions)
	if f.Expired(now) {
		t.Error("zero expiry must never expire")
	}
	f.ExpiresAt = now.Add(-time.Minute)
	if !f.Expired(now) {
		t.Error("past expiry should be expired")
	}
}
