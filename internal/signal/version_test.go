package signal

import "testing"

func TestParseVersion(t *testing.T) {
	cases := []struct {
		in   string
		ok   bool
		pre  bool
		want []uint64
	}{
		{"v1.2.3", true, false, []uint64{1, 2, 3}},
		{"1.2.3-rc.1", true, true, []uint64{1, 2, 3}},
		{"1.2.3+build.5", true, false, []uint64{1, 2, 3}},
		{"1:2.3.4", true, false, []uint64{1, 2, 3, 4}},
		{"2.13.1", true, false, []uint64{2, 13, 1}},
		{"1.5.0.Final", true, false, []uint64{1, 5, 0}},
		{"", false, false, nil},
		{"latest", false, false, nil},
	}
	for _, tc := range cases {
		v, ok := ParseVersion(tc.in)
		if ok != tc.ok {
			t.Errorf("ParseVersion(%q) ok = %v, want %v", tc.in, ok, tc.ok)
			continue
		}
		if !ok {
			continue
		}
		if v.Pre != tc.pre {
			t.Errorf("ParseVersion(%q) pre = %v, want %v", tc.in, v.Pre, tc.pre)
		}
		for i, want := range tc.want {
			if got := v.At(i); got != want {
				t.Errorf("ParseVersion(%q)[%d] = %d, want %d", tc.in, i, got, want)
			}
		}
	}
}

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.4", -1},
		{"1.10.0", "1.9.9", 1},
		{"2.0.0", "2.0.0", 0},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0", "1.0.0-rc.1", 1},
		{"1.0", "1.0.0", 0},
	}
	for _, tc := range cases {
		a, _ := ParseVersion(tc.a)
		b, _ := ParseVersion(tc.b)
		if got := Compare(a, b); got != tc.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestLatestVersionSkipsPrereleases(t *testing.T) {
	latest, ok := LatestVersion([]string{"1.0.0", "1.2.0", "2.0.0-rc.1", "1.1.9"})
	if !ok || latest != "1.2.0" {
		t.Fatalf("LatestVersion = %q, %v; want 1.2.0", latest, ok)
	}
	if _, ok := LatestVersion([]string{"2.0.0-rc.1"}); ok {
		t.Fatal("a pre-release must not be treated as the latest release")
	}
}

func TestDistance(t *testing.T) {
	cases := []struct{ current, latest, want string }{
		{"1.2.3", "1.2.3", "current"},
		{"1.2.3", "1.2.4", "patch"},
		{"1.2.3", "1.3.0", "minor"},
		{"1.2.3", "2.0.0", "major"},
		{"2.0.0", "1.9.0", "unknown"}, // installed newer than registry: never claim outdated
		{"1.0.0-rc.1", "1.0.0", "current"},
		{"abc", "1.0.0", "unknown"},
		{"1.0.0", "", "unknown"},
	}
	for _, tc := range cases {
		if got := Distance(tc.current, tc.latest); got != tc.want {
			t.Errorf("Distance(%q, %q) = %q, want %q", tc.current, tc.latest, got, tc.want)
		}
	}
}
