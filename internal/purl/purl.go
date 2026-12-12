// Package purl parses the subset of Package URLs the prototype needs.
//
// It mirrors the parsing rules BOMHort uses (type, namespace, name, version,
// qualifiers), without the distro-specific query translation: enrichment here
// keys on the package identity and the version, not on OS release mapping.
package purl

import (
	"net/url"
	"strings"
)

// PURL is a parsed Package URL. Type is lower-cased; qualifier keys are
// lower-cased and values unescaped.
type PURL struct {
	Type       string
	Namespace  string
	Name       string
	Version    string
	Qualifiers map[string]string
}

// Parse reads pkg:type/namespace/name@version?qualifiers#subpath. It returns
// false for anything that is not a PURL.
func Parse(raw string) (PURL, bool) {
	var p PURL
	rest, ok := strings.CutPrefix(strings.TrimSpace(raw), "pkg:")
	if !ok {
		return p, false
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		p.Qualifiers = map[string]string{}
		for _, kv := range strings.Split(rest[i+1:], "&") {
			k, v, _ := strings.Cut(kv, "=")
			// PURL components are percent-encoded, not form-encoded.
			if dv, err := url.PathUnescape(v); err == nil {
				v = dv
			}
			p.Qualifiers[strings.ToLower(k)] = v
		}
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		v := rest[i+1:]
		if dv, err := url.PathUnescape(v); err == nil {
			v = dv
		}
		p.Version, rest = v, rest[:i]
	}
	rest = strings.Trim(rest, "/")
	typ, path, ok := strings.Cut(rest, "/")
	if !ok || typ == "" || path == "" {
		return p, false
	}
	if dp, err := url.PathUnescape(path); err == nil {
		path = dp
	}
	p.Type = strings.ToLower(typ)
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		p.Namespace, p.Name = path[:i], path[i+1:]
	} else {
		p.Name = path
	}
	return p, true
}

// PackageKey is the version-independent identity: "type/namespace/name".
func (p PURL) PackageKey() string {
	key := p.Type + "/"
	if p.Namespace != "" {
		key += strings.ToLower(p.Namespace) + "/"
	}
	return key + strings.ToLower(p.Name)
}

// String rebuilds the PURL without qualifiers or subpath.
func (p PURL) String() string {
	s := "pkg:" + p.Type + "/"
	if p.Namespace != "" {
		s += p.Namespace + "/"
	}
	s += p.Name
	if p.Version != "" {
		s += "@" + p.Version
	}
	return s
}
