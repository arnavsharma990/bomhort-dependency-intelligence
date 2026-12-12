package signal

import (
	"strconv"
	"strings"
)

// Version is a permissive numeric version: the numeric parts plus a
// pre-release flag.
//
// It is a documented approximation, not an ecosystem comparator: BOMHort has
// apk/dpkg/rpm orders and SemVer, this prototype only needs "how far behind is
// the latest release", and #509 is explicit that anything it cannot parse is
// unknown, never guessed.
type Version struct {
	Parts []uint64
	Pre   bool
}

// ParseVersion extracts numeric parts from a version string.
// "v1.2.3-rc.1" -> [1 2 3] with Pre; "1:2.3.4" -> [1 2 3 4] (the epoch counts,
// as in dpkg); "abc" -> false.
func ParseVersion(raw string) (Version, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Version{}, false
	}
	s = strings.TrimPrefix(s, "v")
	pre := false
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '-'); i >= 0 {
		pre = true
		s = s[:i]
	}
	var parts []uint64
	for _, field := range strings.FieldsFunc(s, func(r rune) bool { return r < '0' || r > '9' }) {
		n, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			continue
		}
		parts = append(parts, n)
	}
	if len(parts) == 0 {
		return Version{}, false
	}
	return Version{Parts: parts, Pre: pre}, true
}

// At returns part i, or 0 when the version has fewer parts.
func (v Version) At(i int) uint64 {
	if i < len(v.Parts) {
		return v.Parts[i]
	}
	return 0
}

// Compare orders two versions by numeric parts, then puts a pre-release below
// its release (SemVer's rule, applied to every ecosystem as a tie-breaker).
func Compare(a, b Version) int {
	for i := 0; i < max(len(a.Parts), len(b.Parts)); i++ {
		x, y := a.At(i), b.At(i)
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case a.Pre == b.Pre:
		return 0
	case a.Pre:
		return -1
	default:
		return 1
	}
}

// LatestVersion returns the highest non-pre-release version, or false when
// there is none. Pre-releases are never "newer" (#509).
func LatestVersion(versions []string) (string, bool) {
	best := ""
	var bestV Version
	for _, raw := range versions {
		v, ok := ParseVersion(raw)
		if !ok || v.Pre {
			continue
		}
		if best == "" || Compare(v, bestV) > 0 {
			best, bestV = raw, v
		}
	}
	return best, best != ""
}

// Distance classifies latest against current: "current", "patch", "minor",
// "major" or "unknown". A latest that orders below the installed version is
// unknown, not "current": the installed build may be newer than the registry.
func Distance(current, latest string) string {
	c, okC := ParseVersion(current)
	l, okL := ParseVersion(latest)
	if !okC || !okL {
		return "unknown"
	}
	if Compare(l, c) < 0 {
		return "unknown"
	}
	for i := 0; i < max(len(l.Parts), len(c.Parts)); i++ {
		if l.At(i) == c.At(i) {
			continue
		}
		switch i {
		case 0:
			return "major"
		case 1:
			return "minor"
		default:
			return "patch"
		}
	}
	// Same numeric parts: only the pre-release flag can differ, and that is
	// not a version distance.
	return "current"
}
