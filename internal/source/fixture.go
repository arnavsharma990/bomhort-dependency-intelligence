package source

import (
	"context"
	"os"

	json "encoding/json"

	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/enrich"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/fact"
)

const FixtureName = "fixture"

// Fixture is an offline source backed by recorded facts. It makes the demo and
// the tests deterministic, and it is the "air-gapped snapshot" answer from the
// design: the same fact model, no network.
type Fixture struct {
	byKey map[string]fact.Fact
}

// NewFixture indexes facts by (subject, kind).
func NewFixture(facts []fact.Fact) *Fixture {
	f := &Fixture{byKey: make(map[string]fact.Fact, len(facts))}
	for _, entry := range facts {
		f.byKey[entry.Key()] = entry
	}
	return f
}

// LoadFixture reads the snapshot shape {"facts":[...]} from path.
func LoadFixture(path string) (*Fixture, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snapshot struct {
		Facts []fact.Fact `json:"facts"`
	}
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return nil, err
	}
	return NewFixture(snapshot.Facts), nil
}

func (f *Fixture) Name() string       { return FixtureName }
func (f *Fixture) Kinds() []fact.Kind { return fact.AllKinds }

// Fetch returns the recorded fact or ErrUnsupported when the fixture has none,
// so a missing recording looks like an uncovered ecosystem, never like a clean
// answer.
func (f *Fixture) Fetch(_ context.Context, subject string, kind fact.Kind) (fact.Fact, error) {
	entry, ok := f.byKey[subject+"|"+string(kind)]
	if !ok {
		return fact.Fact{}, enrich.ErrUnsupported
	}
	entry.Subject, entry.Kind = subject, kind
	// A recorded fact names the upstream it was captured from; only an
	// anonymous one is attributed to the fixture itself.
	if entry.Source == "" {
		entry.Source = FixtureName
	}
	return entry, nil
}
