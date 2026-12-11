package oci

import (
	"strings"
	"testing"
)

// A Cloud Orbiter payload is only ever named by digest (the PlatformVersion CRD
// rejects tags), so ParseRef must not mistake the digest's own colon for a tag
// separator — the bug this guards is "…/ckp-payload@sha256" + Tag "9e1c…".
func TestParseRefDigest(t *testing.T) {
	cases := []struct {
		name                           string
		in                             string
		registry, repo, tag, digest, s string
	}{
		{
			name:     "digest ref keeps repo intact",
			in:       "10.64.78.186:5000/coredgeio/ckp-payload@sha256:9e1c5988aa",
			registry: "10.64.78.186:5000", repo: "coredgeio/ckp-payload",
			tag: "latest", digest: "sha256:9e1c5988aa",
			s: "10.64.78.186:5000/coredgeio/ckp-payload@sha256:9e1c5988aa",
		},
		{
			name:     "digest ref on docker.io",
			in:       "docker.io/coredgeio/ckp-payload@sha256:abc123",
			registry: "docker.io", repo: "coredgeio/ckp-payload",
			tag: "latest", digest: "sha256:abc123",
			s: "docker.io/coredgeio/ckp-payload@sha256:abc123",
		},
		{
			name:     "tag ref unchanged (regression guard)",
			in:       "docker.io/coredgeio/byoh-bundle-x:v1.34.3",
			registry: "docker.io", repo: "coredgeio/byoh-bundle-x",
			tag: "v1.34.3", digest: "",
			s: "docker.io/coredgeio/byoh-bundle-x:v1.34.3",
		},
		{
			name:     "bare repo defaults to docker.io:latest",
			in:       "coredgeio/pause",
			registry: "docker.io", repo: "coredgeio/pause",
			tag: "latest", digest: "",
			s: "docker.io/coredgeio/pause:latest",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := ParseRef(c.in)
			if err != nil {
				t.Fatalf("ParseRef(%q): %v", c.in, err)
			}
			if r.Registry != c.registry || r.Repo != c.repo || r.Tag != c.tag || r.Digest != c.digest {
				t.Errorf("ParseRef(%q) = %+v; want registry=%q repo=%q tag=%q digest=%q",
					c.in, r, c.registry, c.repo, c.tag, c.digest)
			}
			if got := r.String(); got != c.s {
				t.Errorf("String() = %q; want %q", got, c.s)
			}
			// The manifest URL must address the digest, not the tag.
			want := c.tag
			if c.digest != "" {
				want = c.digest
			}
			if got := r.reference(); got != want {
				t.Errorf("reference() = %q; want %q", got, want)
			}
		})
	}
}

func TestParseRefRejectsMalformedDigest(t *testing.T) {
	if _, err := ParseRef("reg.local/repo@deadbeef"); err == nil {
		t.Fatal("ParseRef accepted a digest with no algorithm prefix; want error")
	}
}

// TestParseRefAcceptsTagAndDigestTogether: "repo:tag@sha256:…" is a valid
// reference — the tag labels it, the digest pins it, and the digest wins.
//
// The tag split used to be an `else if` on the digest split, so in this form the
// tag was never removed from the name and every request went to
// /v2/<repo>:<tag>/manifests/<digest>. That 404s, from a reference that is
// perfectly legal and is exactly what a CI pipeline produces when it labels an
// artifact and pins it at once. Found in review.
func TestParseRefAcceptsTagAndDigestTogether(t *testing.T) {
	const dig = "sha256:aa11392e957e9972f15db7761102be95699488fc4e16d7d63686e66c266cdba1"
	for _, tc := range []struct{ in, registry, repo, tag string }{
		{"reg.example.com/coredgeio/ckp-payload:v1.2.3@" + dig, "reg.example.com", "coredgeio/ckp-payload", "v1.2.3"},
		{"coredgeio/ckp-payload:v1.2.3@" + dig, "docker.io", "coredgeio/ckp-payload", "v1.2.3"},
		{"localhost:5000/ckp-payload:dev@" + dig, "localhost:5000", "ckp-payload", "dev"},
		// and the plain forms must not regress
		{"reg.example.com/coredgeio/ckp-payload@" + dig, "reg.example.com", "coredgeio/ckp-payload", "latest"},
		{"reg.example.com/coredgeio/ckp-payload:v1.2.3", "reg.example.com", "coredgeio/ckp-payload", "v1.2.3"},
	} {
		r, err := ParseRef(tc.in)
		if err != nil {
			t.Errorf("%s: %v", tc.in, err)
			continue
		}
		if r.Repo != tc.repo {
			t.Errorf("%s: repo = %q, want %q — a tag left in the name makes every request 404", tc.in, r.Repo, tc.repo)
		}
		if r.Registry != tc.registry {
			t.Errorf("%s: registry = %q, want %q", tc.in, r.Registry, tc.registry)
		}
		if r.Tag != tc.tag {
			t.Errorf("%s: tag = %q, want %q", tc.in, r.Tag, tc.tag)
		}
		if strings.Contains(tc.in, "@") && r.Digest != dig {
			t.Errorf("%s: digest = %q, want %q", tc.in, r.Digest, dig)
		}
	}
}

// TestReadCappedRefusesAnOversizedBody.
//
// The digest check is what decides whether the registry's bytes are genuine,
// and it cannot run until the body has been read. Reading without a bound
// therefore contradicted the premise: a hostile or on-path registry could
// answer with an arbitrarily large body and exhaust memory on the installer
// before the digest could reject it. Refusing to write unverified bytes to disk
// had only moved the same unbounded input into RAM. Found in review.
func TestReadCappedRefusesAnOversizedBody(t *testing.T) {
	// Exactly at the limit is fine — the cap must not reject a real artifact.
	if got, err := readCapped(strings.NewReader(strings.Repeat("a", 100)), 100, "test"); err != nil {
		t.Fatalf("a body exactly at the limit was rejected: %v", err)
	} else if len(got) != 100 {
		t.Fatalf("got %d bytes, want 100", len(got))
	}
	// One byte over must fail, and say so rather than truncating: a silently
	// truncated body fails the digest check instead, which names the wrong cause.
	_, err := readCapped(strings.NewReader(strings.Repeat("a", 101)), 100, "test")
	if err == nil {
		t.Fatal("an oversized body was accepted — an unbounded read is what the cap exists to stop")
	}
	if !strings.Contains(err.Error(), "larger than") {
		t.Errorf("the error does not explain the cause: %v", err)
	}
}
