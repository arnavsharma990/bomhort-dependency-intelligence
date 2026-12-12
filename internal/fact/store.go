package fact

import (
	"container/list"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"sync"
)

// Store keeps facts between requests and across restarts.
//
// The interface is deliberately tiny so the in-memory prototype can be
// swapped for ClickHouse (one row per fact, ReplacingMergeTree on Key) without
// touching the engine.
type Store interface {
	Get(subject string, kind Kind) (Fact, bool)
	Put(f Fact)
	FactsOf(subject string) []Fact
	All() []Fact
	Len() int
}

// Memory is an LRU-bounded in-memory Store.
type Memory struct {
	mu    sync.Mutex
	max   int
	order *list.List
	items map[string]*list.Element
}

// NewMemory returns a store holding at most max facts (0 means unbounded).
func NewMemory(max int) *Memory {
	return &Memory{
		max:   max,
		order: list.New(),
		items: make(map[string]*list.Element),
	}
}

// Get returns the fact for (subject, kind), marking it recently used.
func (m *Memory) Get(subject string, kind Kind) (Fact, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	el, ok := m.items[subject+"|"+string(kind)]
	if !ok {
		return Fact{}, false
	}
	m.order.MoveToFront(el)
	return *(el.Value.(*Fact)), true
}

// Put stores a definite answer. NotEvaluated facts are dropped: there is no
// answer to remember (BOMHort #481).
func (m *Memory) Put(f Fact) {
	if !f.Cacheable() {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if el, ok := m.items[f.Key()]; ok {
		*(el.Value.(*Fact)) = f
		m.order.MoveToFront(el)
		return
	}
	m.items[f.Key()] = m.order.PushFront(&f)
	for m.max > 0 && m.order.Len() > m.max {
		oldest := m.order.Back()
		m.order.Remove(oldest)
		delete(m.items, oldest.Value.(*Fact).Key())
	}
}

// FactsOf returns every stored fact about one subject, sorted by kind.
func (m *Memory) FactsOf(subject string) []Fact {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Fact
	for _, el := range m.items {
		if f := el.Value.(*Fact); f.Subject == subject {
			out = append(out, *f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// All returns every stored fact, sorted for a stable snapshot.
func (m *Memory) All() []Fact {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Fact, 0, len(m.items))
	for _, el := range m.items {
		out = append(out, *el.Value.(*Fact))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// Len is the number of stored facts.
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.items)
}

type snapshot struct {
	Facts []Fact `json:"facts"`
}

// Save writes every fact to path (atomic rename).
func (m *Memory) Save(path string) error {
	raw, err := json.MarshalIndent(snapshot{Facts: m.All()}, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load seeds the store from a snapshot written by Save. Missing files are not
// an error: the first run simply starts empty.
func (m *Memory) Load(path string) error {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var s snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("snapshot %s: %w", path, err)
	}
	for _, f := range s.Facts {
		m.Put(f)
	}
	return nil
}
