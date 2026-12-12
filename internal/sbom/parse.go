// Package sbom extracts package URLs from the document formats BOMHort
// ingests, so the prototype accepts a real SBOM, not only a hand-written PURL
// list.
package sbom

import (
	"bytes"
	"errors"
	"strings"

	json "encoding/json"
)

// PURLs reads a CycloneDX document, an SPDX 2.3 JSON document, a
// {"purls": [...]} object or a plain newline-separated PURL list, and returns
// the de-duplicated PURLs in document order.
func PURLs(input []byte) ([]string, error) {
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return nil, errors.New("empty input")
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		return fromJSON(trimmed)
	}
	return dedupe(strings.Fields(string(trimmed))), nil
}

type cdxComponent struct {
	PURL       string         `json:"purl"`
	Components []cdxComponent `json:"components"`
}

func fromJSON(raw []byte) ([]string, error) {
	// CycloneDX: components (nested), or metadata.component for the root.
	var cdx struct {
		Components []cdxComponent `json:"components"`
		Metadata   struct {
			Component cdxComponent `json:"component"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &cdx); err == nil {
		var out []string
		var walk func(c []cdxComponent)
		walk = func(components []cdxComponent) {
			for _, c := range components {
				if c.PURL != "" {
					out = append(out, c.PURL)
				}
				walk(c.Components)
			}
		}
		walk(cdx.Components)
		if cdx.Metadata.Component.PURL != "" {
			out = append(out, cdx.Metadata.Component.PURL)
		}
		if len(out) > 0 {
			return dedupe(out), nil
		}
	}

	// SPDX 2.3: packages[].externalRefs[] with referenceType purl.
	var spdx struct {
		SPDXVersion string `json:"spdxVersion"`
		Packages    []struct {
			ExternalRefs []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &spdx); err == nil && spdx.SPDXVersion != "" {
		var out []string
		for _, p := range spdx.Packages {
			for _, ref := range p.ExternalRefs {
				if strings.EqualFold(ref.ReferenceType, "purl") && ref.ReferenceLocator != "" {
					out = append(out, ref.ReferenceLocator)
				}
			}
		}
		return dedupe(out), nil
	}

	// {"purls": [...]} or a bare JSON array of strings.
	var wrapper struct {
		PURLs []string `json:"purls"`
	}
	if err := json.Unmarshal(raw, &wrapper); err == nil && len(wrapper.PURLs) > 0 {
		return dedupe(wrapper.PURLs), nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return dedupe(list), nil
	}
	return nil, errors.New("unrecognised document: want CycloneDX, SPDX JSON, {\"purls\": [...]} or a PURL list")
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
