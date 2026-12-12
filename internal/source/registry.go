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
	RegistryName        = "registry"
	DefaultNPMRegistry  = "https://registry.npmjs.org"
	DefaultPyPIRegistry = "https://pypi.org/pypi"
)

// Registry answers publication status (#529): is this exact release
// deprecated (npm) or yanked (PyPI)? Both are facts the owning registry knows
// and no vulnerability database reports.
type Registry struct {
	npmURL  string
	pypiURL string
	client  *http.Client
}

// NewRegistry creates the publication-status source.
func NewRegistry(npmURL, pypiURL string) *Registry {
	if npmURL == "" {
		npmURL = DefaultNPMRegistry
	}
	if pypiURL == "" {
		pypiURL = DefaultPyPIRegistry
	}
	return &Registry{
		npmURL:  strings.TrimRight(npmURL, "/"),
		pypiURL: strings.TrimRight(pypiURL, "/"),
		client:  &http.Client{Timeout: 20 * time.Second},
	}
}

func (r *Registry) Name() string       { return RegistryName }
func (r *Registry) Kinds() []fact.Kind { return []fact.Kind{fact.KindPublication} }

// Fetch dispatches on the ecosystem: npm deprecation, PyPI yank. Other
// ecosystems have no implemented publication check yet, so they are
// unsupported rather than reported clean.
func (r *Registry) Fetch(ctx context.Context, subject string, kind fact.Kind) (fact.Fact, error) {
	if kind != fact.KindPublication {
		return fact.Fact{}, enrich.ErrUnsupported
	}
	p, ok := purl.Parse(subject)
	if !ok || p.Version == "" {
		return fact.Fact{}, enrich.ErrUnsupported
	}
	switch p.Type {
	case "npm":
		return r.fetchNPM(ctx, p)
	case "pypi":
		return r.fetchPyPI(ctx, p)
	default:
		return fact.Fact{}, enrich.ErrUnsupported
	}
}

func (r *Registry) fetchNPM(ctx context.Context, p purl.PURL) (fact.Fact, error) {
	name := p.Name
	if p.Namespace != "" {
		name = p.Namespace + "/" + p.Name
	}
	target := fmt.Sprintf("%s/%s/%s", r.npmURL, url.PathEscape(name), url.PathEscape(p.Version))
	body, status, err := r.get(ctx, target)
	if err != nil {
		return fact.Fact{}, err
	}
	if status == http.StatusNotFound {
		return fact.Fact{Status: fact.StatusNegative, Reason: "not-published"}, nil
	}
	var manifest struct {
		Deprecated string `json:"deprecated"`
	}
	if err := json.Unmarshal(body, &manifest); err != nil {
		return fact.Fact{}, fmt.Errorf("%s: decode npm manifest: %w", RegistryName, err)
	}
	return fact.Fact{Status: fact.StatusOK, Value: map[string]any{
		"deprecated": strings.TrimSpace(manifest.Deprecated) != "",
		"message":    strings.TrimSpace(manifest.Deprecated),
	}}, nil
}

func (r *Registry) fetchPyPI(ctx context.Context, p purl.PURL) (fact.Fact, error) {
	target := fmt.Sprintf("%s/%s/%s/json", r.pypiURL, url.PathEscape(p.Name), url.PathEscape(p.Version))
	body, status, err := r.get(ctx, target)
	if err != nil {
		return fact.Fact{}, err
	}
	if status == http.StatusNotFound {
		return fact.Fact{Status: fact.StatusNegative, Reason: "not-published"}, nil
	}
	var release struct {
		URLs []struct {
			Yanked       bool   `json:"yanked"`
			YankedReason string `json:"yanked_reason"`
		} `json:"urls"`
	}
	if err := json.Unmarshal(body, &release); err != nil {
		return fact.Fact{}, fmt.Errorf("%s: decode pypi release: %w", RegistryName, err)
	}
	yanked := len(release.URLs) > 0
	reason := ""
	for _, u := range release.URLs {
		if !u.Yanked {
			yanked = false
			break
		}
		if reason == "" {
			reason = u.YankedReason
		}
	}
	return fact.Fact{Status: fact.StatusOK, Value: map[string]any{
		"yanked": yanked,
		"reason": reason,
	}}, nil
}

// get returns the body of a 200 (or a 404's body) and its status.
func (r *Registry) get(ctx context.Context, target string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "bomhort-dependency-intelligence")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	switch {
	case resp.StatusCode == http.StatusOK, resp.StatusCode == http.StatusNotFound:
	case resp.StatusCode == http.StatusGone:
		// npm answers 410 for unpublished versions.
		return nil, http.StatusNotFound, nil
	default:
		return nil, resp.StatusCode, &enrich.HTTPError{Source: RegistryName, Status: resp.StatusCode,
			RetryAfter: retryAfter(resp), Body: readSnippet(resp.Body)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	return body, resp.StatusCode, err
}
