// Package source implements the external data sources the enrichment layer
// talks to. Each source owns one contract with one upstream and translates
// its answers into facts; rate limiting, retries and caching live in enrich.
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
	DepsDevName     = "deps.dev"
	DefaultDepsDev  = "https://api.deps.dev"
	maxResponseSize = 10 << 20
)

// DepsDev answers the published version list of a package (#509).
type DepsDev struct {
	baseURL string
	client  *http.Client
}

// NewDepsDev creates the source against baseURL (api.deps.dev by default).
func NewDepsDev(baseURL string) *DepsDev {
	if baseURL == "" {
		baseURL = DefaultDepsDev
	}
	return &DepsDev{baseURL: strings.TrimRight(baseURL, "/"), client: &http.Client{Timeout: 20 * time.Second}}
}

func (d *DepsDev) Name() string       { return DepsDevName }
func (d *DepsDev) Kinds() []fact.Kind { return []fact.Kind{fact.KindVersions} }

// Fetch reads GET /v3/systems/{system}/packages/{name}, following page tokens.
func (d *DepsDev) Fetch(ctx context.Context, subject string, kind fact.Kind) (fact.Fact, error) {
	if kind != fact.KindVersions {
		return fact.Fact{}, enrich.ErrUnsupported
	}
	p, ok := purl.Parse(subject)
	if !ok {
		return fact.Fact{}, enrich.ErrUnsupported
	}
	system, name, ok := depsDevTarget(p)
	if !ok {
		return fact.Fact{}, enrich.ErrUnsupported
	}

	var versions []string
	token := ""
	for page := 0; page < 10; page++ {
		target := fmt.Sprintf("%s/v3/systems/%s/packages/%s", d.baseURL, url.PathEscape(system), url.PathEscape(name))
		if token != "" {
			target += "?pageToken=" + url.QueryEscape(token)
		}
		body, next, err := d.get(ctx, target)
		if err != nil {
			return fact.Fact{}, err
		}
		versions = append(versions, body.Versions...)
		if next == "" {
			break
		}
		token = next
	}
	if len(versions) == 0 {
		return fact.Fact{Status: fact.StatusNegative, Reason: "no-versions"}, nil
	}
	return fact.Fact{Status: fact.StatusOK, Value: map[string]any{"versions": versions}}, nil
}

type depsDevPage struct {
	Versions []string
	Next     string
}

func (d *DepsDev) get(ctx context.Context, target string) (depsDevPage, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return depsDevPage{}, "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "bomhort-dependency-intelligence")
	resp, err := d.client.Do(req)
	if err != nil {
		return depsDevPage{}, "", err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusNotFound:
		return depsDevPage{}, "", nil // no versions: a definite empty answer
	default:
		return depsDevPage{}, "", &enrich.HTTPError{Source: DepsDevName, Status: resp.StatusCode,
			RetryAfter: retryAfter(resp), Body: readSnippet(resp.Body)}
	}
	var raw struct {
		Versions []struct {
			VersionKey struct {
				Version string `json:"version"`
			} `json:"versionKey"`
		} `json:"versions"`
		NextPageToken string `json:"nextPageToken"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&raw); err != nil {
		return depsDevPage{}, "", fmt.Errorf("%s: decode: %w", DepsDevName, err)
	}
	out := depsDevPage{Next: raw.NextPageToken}
	for _, v := range raw.Versions {
		if v.VersionKey.Version != "" {
			out.Versions = append(out.Versions, v.VersionKey.Version)
		}
	}
	return out, out.Next, nil
}

// depsDevTarget maps a PURL to deps.dev's system and package name.
func depsDevTarget(p purl.PURL) (system, name string, ok bool) {
	name = p.Name
	switch p.Type {
	case "npm":
		system = "npm"
		if p.Namespace != "" {
			name = p.Namespace + "/" + p.Name
		}
	case "pypi":
		system = "pypi"
	case "golang":
		system = "go"
		if p.Namespace != "" {
			name = p.Namespace + "/" + p.Name
		}
	case "maven":
		system = "maven"
		if p.Namespace != "" {
			name = p.Namespace + ":" + p.Name
		}
	case "cargo":
		system = "cargo"
	case "nuget":
		system = "nuget"
	default:
		return "", "", false
	}
	if name == "" {
		return "", "", false
	}
	return system, name, true
}

func retryAfter(resp *http.Response) time.Duration {
	if v := resp.Header.Get("Retry-After"); v != "" {
		if d, err := time.ParseDuration(v + "s"); err == nil {
			return d
		}
	}
	return 0
}

func readSnippet(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 512))
	return strings.TrimSpace(string(b))
}
