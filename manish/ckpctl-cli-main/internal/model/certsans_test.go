package model

import "testing"

// ApplyDefaults normalizes operator-supplied SANs: trim, drop blanks, and
// de-duplicate case-insensitively while preserving the given order.
func TestApplyDefaultsNormalizesCertSANs(t *testing.T) {
	c := &Config{
		Masters: []Node{{Name: "m1", MgmtIP: "10.0.0.1"}},
		APIServerCertSANs: []string{
			"  api.dev.example.com  ", // trimmed
			"",                        // dropped
			"API.dev.EXAMPLE.com",     // case-insensitive duplicate
			"203.0.113.10",
			"   ", // whitespace-only, dropped
			"203.0.113.10",
		},
	}
	c.ApplyDefaults()

	want := []string{"api.dev.example.com", "203.0.113.10"}
	if len(c.APIServerCertSANs) != len(want) {
		t.Fatalf("got %v, want %v", c.APIServerCertSANs, want)
	}
	for i, w := range want {
		if c.APIServerCertSANs[i] != w {
			t.Errorf("SAN[%d] = %q, want %q (order must be preserved)", i, c.APIServerCertSANs[i], w)
		}
	}
}

// The common case — nothing configured — must stay nil, not become an empty
// slice, so it is omitted from the marshalled state file.
func TestApplyDefaultsLeavesCertSANsUnset(t *testing.T) {
	c := &Config{Masters: []Node{{Name: "m1", MgmtIP: "10.0.0.1"}}}
	c.ApplyDefaults()
	if c.APIServerCertSANs != nil {
		t.Errorf("expected nil, got %v", c.APIServerCertSANs)
	}
}
