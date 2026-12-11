package gather

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRpmVerCmp(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.10", "1.9", 1},
		{"1.02.206", "1.02.199", 1},
		{"1.0a", "1.0", 1},     // extra segment = newer
		{"1.0~rc1", "1.0", -1}, // tilde sorts lowest
		{"1.0~rc1", "1.0~rc2", -1},
		{"2.34", "2.34", 0},
		{"1.8.10", "1.8.9", 1},
		{"0.10.4", "0.9.9", 1},
		{"1a", "1", 1},
		{"a", "1", -1}, // numeric beats alpha
		{"007", "7", 0},
	}
	for _, c := range cases {
		if got := rpmVerCmp(c.a, c.b); got != c.want {
			t.Errorf("rpmVerCmp(%q,%q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := rpmVerCmp(c.b, c.a); got != -c.want {
			t.Errorf("rpmVerCmp(%q,%q) = %d, want %d (symmetry)", c.b, c.a, got, -c.want)
		}
	}
}

func TestEvrSatisfies(t *testing.T) {
	cases := []struct {
		have, op, want string
		ok             bool
	}{
		// the real-world breaker: image's el9_6 device-mapper vs an exact el9_7 pin
		{"9:1.02.202-6.el9_6", "=", "9:1.02.206-2.el9_7.2", false},
		{"9:1.02.206-2.el9_7.2", "=", "9:1.02.206-2.el9_7.2", true},
		// release ignored when the constraint has none
		{"0:2.34-168.el9_6", ">=", "0:2.34", true},
		{"0:2.33-1.el9", ">=", "0:2.34", false},
		// epoch dominates
		{"1:1.0-1", ">=", "0:9.9-9", true},
		{"0:9.9-9", ">=", "1:1.0-1", false},
		// plain greater-than
		{"0:1.8.10-11.el9_5", ">", "0:1.8.9-1", true},
		{"0:1.8.10-11.el9_5", "<", "0:1.8.9-1", false},
	}
	for _, c := range cases {
		if got := evrSatisfies(c.have, c.op, c.want); got != c.ok {
			t.Errorf("evrSatisfies(%q,%q,%q) = %v, want %v", c.have, c.op, c.want, got, c.ok)
		}
	}
}

func TestParseBaseline(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "base.txt")
	content := "# comment\ncurl 0:7.76.1-31.el9\nglibc (none):2.34-168.el9_6\nsocat\ngpg-pubkey (none):abc-def\n\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := parseBaseline(p)
	if err != nil {
		t.Fatal(err)
	}
	if m["curl"] != "0:7.76.1-31.el9" {
		t.Errorf("curl EVR = %q", m["curl"])
	}
	if m["glibc"] != "0:2.34-168.el9_6" {
		t.Errorf("glibc EVR = %q (want (none) normalized to 0)", m["glibc"])
	}
	if v, ok := m["socat"]; !ok || v != "" {
		t.Errorf("socat = %q,%v (want present, empty EVR)", v, ok)
	}
	if _, ok := m["gpg-pubkey"]; ok {
		t.Error("gpg-pubkey pseudo-package should be skipped")
	}
}

func TestParseRequires(t *testing.T) {
	in := `libc.so.6(GLIBC_2.34)(64bit)
device-mapper = 9:1.02.206-2.el9_7.2
rpmlib(CompressedFileNames) <= 3.0.4-1
lvm2-libs >= 2.03.32
/bin/sh
config(lvm2) = 2.03.32-2.el9_7.2
`
	got := parseRequires(in)
	if len(got) != 4 {
		t.Fatalf("got %d requires, want 4: %+v", len(got), got)
	}
	if got[0].name != "device-mapper" || got[0].op != "=" || got[0].evr != "9:1.02.206-2.el9_7.2" {
		t.Errorf("first require parsed wrong: %+v", got[0])
	}
}
