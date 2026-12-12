package sbom

import "testing"

const cyclonedx = `{
  "bomFormat": "CycloneDX",
  "metadata": {"component": {"purl": "pkg:npm/root@1.0.0"}},
  "components": [
    {"purl": "pkg:npm/lodash@4.17.20"},
    {"purl": "pkg:pypi/django@4.1.0", "components": [{"purl": "pkg:pypi/asgiref@3.5.0"}]},
    {"purl": "pkg:npm/lodash@4.17.20"}
  ]
}`

const spdx = `{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {"name": "a", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:maven/org.example/a@1.0"}]},
    {"name": "b", "externalRefs": [{"referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:b"}]},
    {"name": "c", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:maven/org.example/a@1.0"}]}
  ]
}`

func TestPURLs(t *testing.T) {
	cdx, err := PURLs([]byte(cyclonedx))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"pkg:npm/lodash@4.17.20", "pkg:pypi/django@4.1.0", "pkg:pypi/asgiref@3.5.0", "pkg:npm/root@1.0.0"}
	if len(cdx) != len(want) {
		t.Fatalf("cyclonedx = %v, want %v", cdx, want)
	}
	for i := range want {
		if cdx[i] != want[i] {
			t.Fatalf("cyclonedx[%d] = %q, want %q", i, cdx[i], want[i])
		}
	}

	spdxPURLs, err := PURLs([]byte(spdx))
	if err != nil {
		t.Fatal(err)
	}
	if len(spdxPURLs) != 1 || spdxPURLs[0] != "pkg:maven/org.example/a@1.0" {
		t.Fatalf("spdx = %v", spdxPURLs)
	}

	lines, err := PURLs([]byte("pkg:npm/a@1.0\npkg:npm/b@2.0\npkg:npm/a@1.0\n"))
	if err != nil || len(lines) != 2 {
		t.Fatalf("lines = %v, %v", lines, err)
	}

	if _, err := PURLs([]byte("  ")); err == nil {
		t.Fatal("empty input should error")
	}
}
