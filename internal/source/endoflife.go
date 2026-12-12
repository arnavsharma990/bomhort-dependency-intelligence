package source

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	json "encoding/json"

	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/enrich"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/fact"
	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/purl"
)

const (
	EOLName        = "endoflife.date"
	DefaultEOLBase = "https://endoflife.date"
)

// EOLRule maps a PURL prefix to an endoflife.date product. Rules are data, not
// code: operators extend the table (the #510 design ships it as JSON).
type EOLRule struct {
	Match   string `json:"match"`
	Product string `json:"product"`
}

// EOL answers whether the product cycle a package belongs to is still
// supported (#510).
type EOL struct {
	baseURL string
	client  *http.Client
	rules   []EOLRule
}

// NewEOL creates the source with the given rules (see DefaultEOLRules).
func NewEOL(baseURL string, rules []EOLRule) *EOL {
	if baseURL == "" {
		baseURL = DefaultEOLBase
	}
	return &EOL{baseURL: strings.TrimRight(baseURL, "/"), client: &http.Client{Timeout: 20 * time.Second}, rules: rules}
}

func (e *EOL) Name() string       { return EOLName }
func (e *EOL) Kinds() []fact.Kind { return []fact.Kind{fact.KindEOL} }

// DefaultEOLRules is the shipped mapping table. It is intentionally small and
// honest: only entries whose package name actually identifies the product.
var DefaultEOLRules = []EOLRule{
	{Match: "pkg:golang/stdlib", Product: "go"},
	{Match: "pkg:npm/node", Product: "nodejs"},
	{Match: "pkg:pypi/django", Product: "django"},
	{Match: "pkg:pypi/flask", Product: "flask"},
	{Match: "pkg:maven/org.springframework.boot/", Product: "spring-boot"},
	{Match: "pkg:deb/", Product: "debian"},
	{Match: "pkg:apk/", Product: "alpine"},
	{Match: "pkg:rpm/", Product: "rhel"},
	{Match: "pkg:oci/", Product: "kubernetes"},
	{Match: "pkg:generic/postgresql", Product: "postgresql"},
	{Match: "pkg:generic/nginx", Product: "nginx"},
	{Match: "pkg:generic/openssl", Product: "openssl"},
}

// Fetch resolves the product for the subject, fetches its cycle list and picks
// the cycle the version belongs to.
func (e *EOL) Fetch(ctx context.Context, subject string, kind fact.Kind) (fact.Fact, error) {
	if kind != fact.KindEOL {
		return fact.Fact{}, enrich.ErrUnsupported
	}
	p, ok := purl.Parse(subject)
	if !ok {
		return fact.Fact{}, enrich.ErrUnsupported
	}
	product := e.productFor(subject)
	if product == "" {
		// The ecosystem is fine, we simply have no product mapping: a domain
		// "cannot evaluate", never cached as a clean answer.
		return fact.Fact{Status: fact.StatusNotEvaluated, Reason: "no-eol-mapping"}, nil
	}

	cycles, status, err := e.fetchProduct(ctx, product)
	if err != nil {
		return fact.Fact{}, err
	}
	if status == http.StatusNotFound {
		return fact.Fact{Status: fact.StatusNegative, Reason: "not-published"}, nil
	}

	cycle, ok := matchCycle(cycles, cycleCandidates(p))
	if !ok {
		return fact.Fact{Status: fact.StatusNegative, Reason: "no-cycle"}, nil
	}
	value := map[string]any{
		"product": product,
		"cycle":   cycle.Cycle,
		"latest":  cycle.Latest,
		"lts":     cycle.LTS,
	}
	if date, reached := cycle.eol(); date != "" {
		value["eol"] = date
		value["eol_reached"] = reached
	}
	if date, reached := cycle.support(); date != "" {
		value["support_end"] = date
		value["support_reached"] = reached
	}
	return fact.Fact{Status: fact.StatusOK, Value: value}, nil
}

// productFor returns the product of the longest matching rule.
func (e *EOL) productFor(subject string) string {
	product, best := "", 0
	for _, rule := range e.rules {
		if strings.HasPrefix(subject, rule.Match) && len(rule.Match) > best {
			product, best = rule.Product, len(rule.Match)
		}
	}
	return product
}

type eolCycle struct {
	Cycle   string          `json:"cycle"`
	Eol     json.RawMessage `json:"eol"`
	Support json.RawMessage `json:"support"`
	Latest  string          `json:"latest"`
	LTS     bool            `json:"lts"`
}

// eol decodes endoflife.date's eol field, which is a date string, true
// (already ended) or false (never).
func (c eolCycle) eol() (date string, reached bool)     { return decodeLifecycle(c.Eol) }
func (c eolCycle) support() (date string, reached bool) { return decodeLifecycle(c.Support) }

func decodeLifecycle(raw json.RawMessage) (string, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" || s == "false" {
		return "", false
	}
	if s == "true" {
		return "", true
	}
	var date string
	if err := json.Unmarshal(raw, &date); err == nil {
		return date, lifecycleReached(date)
	}
	return "", false
}

// lifecycleReached reports whether a date or cycle string is in the past.
func lifecycleReached(date string) bool {
	for _, layout := range []string{"2006-01-02", "2006-01"} {
		if t, err := time.Parse(layout, date); err == nil {
			return t.Before(time.Now())
		}
	}
	return false
}

func (e *EOL) fetchProduct(ctx context.Context, product string) ([]eolCycle, int, error) {
	target := fmt.Sprintf("%s/api/%s.json", e.baseURL, url.PathEscape(product))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "bomhort-dependency-intelligence")
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusNotFound:
		return nil, http.StatusNotFound, nil
	default:
		return nil, resp.StatusCode, &enrich.HTTPError{Source: EOLName, Status: resp.StatusCode,
			RetryAfter: retryAfter(resp), Body: readSnippet(resp.Body)}
	}
	var cycles []eolCycle
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&cycles); err != nil {
		return nil, 0, fmt.Errorf("%s: decode: %w", EOLName, err)
	}
	return cycles, http.StatusOK, nil
}

// cycleCandidates lists the cycle spellings to try, most specific first:
// "1.22.3" -> ["1.22", "1"], "12.7" -> ["12.7", "12"], "3.19.1" -> ["3.19", "3"].
func cycleCandidates(p purl.PURL) []string {
	v := p.Version
	if p.Type == "deb" || p.Type == "apk" || p.Type == "rpm" {
		if d := p.Qualifiers["distro"]; d != "" {
			if i := strings.LastIndexByte(d, '-'); i >= 0 {
				v = strings.TrimPrefix(d[i+1:], "v")
			}
		}
	}
	var parts []string
	for _, part := range strings.FieldsFunc(v, func(r rune) bool { return !(r >= '0' && r <= '9') }) {
		parts = append(parts, part)
	}
	var out []string
	for n := min(2, len(parts)); n >= 1; n-- {
		out = append(out, strings.Join(parts[:n], "."))
	}
	return out
}

func matchCycle(cycles []eolCycle, candidates []string) (eolCycle, bool) {
	for _, candidate := range candidates {
		for _, c := range cycles {
			if c.Cycle == candidate {
				return c, true
			}
		}
	}
	return eolCycle{}, false
}
