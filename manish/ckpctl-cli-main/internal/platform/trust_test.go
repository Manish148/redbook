package platform

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"os"
	"strings"
	"testing"
)

// otherKey is a syntactically valid public key that is NOT the anchor — what a
// DEV_SIGN build, or a tampered artifact, would carry.
const otherKey = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7Nv1nZ0kK7Q0N3wq0YfC1o5c0Xz9
Q0d0kQe0Q0p0V0y0Q0m0A0d0Q0s0Q0t0Q0u0Q0v0Q0w0Q0x0Q0y0Q0z0Q0A0Q0B0
-----END PUBLIC KEY-----
`

// TestUnmatchedKeyDoesNotMatchTheAnchor is the property that matters: a payload that
// carries its own signing key must never come back Verified. This is the whole
// reason the check exists — bootstrap installs that key as the cluster's trust
// root, so a payload whose key we cannot vouch for is a payload vouching for
// itself.
func TestUnmatchedKeyDoesNotMatchTheAnchor(t *testing.T) {
	v := CheckTrustAnchor([]byte(otherKey))
	if v.AnchorMatch {
		t.Error("a payload carrying a key that is NOT the release anchor was reported as verified")
	}
	if v.PayloadKeyFingerprint == v.AnchorFingerprint {
		t.Error("fingerprints collide for different keys — the log line cannot be trusted")
	}
}

// TestAnchorMatchesItself pins the positive case: the day a payload really is
// signed with the release key, it must come back Verified. Without this, a
// broken comparison that always says "not verified" would look like correct
// caution.
func TestAnchorMatchesItself(t *testing.T) {
	if v := CheckTrustAnchor(releaseTrustAnchor); !v.AnchorMatch {
		t.Error("the release anchor does not verify against itself — the comparison is broken")
	}
}

// TestVerdictIgnoresCosmeticPEMDifferences: a re-wrapped or CRLF copy of the
// same key is the same key. Comparing raw bytes would call it a mismatch and
// warn an operator about a payload that is genuinely fine.
func TestVerdictIgnoresCosmeticPEMDifferences(t *testing.T) {
	crlf := bytes.ReplaceAll(releaseTrustAnchor, []byte("\n"), []byte("\r\n"))
	if v := CheckTrustAnchor(crlf); !v.AnchorMatch {
		t.Error("CRLF line endings made the same key compare unequal")
	}
	padded := append(append([]byte("\n\n"), releaseTrustAnchor...), '\n', '\n')
	if v := CheckTrustAnchor(padded); !v.AnchorMatch {
		t.Error("surrounding blank lines made the same key compare unequal")
	}
}

// TestEmptyOrGarbageKeyDoesNotMatch: a missing or unparseable key must fail
// closed on the verdict, not accidentally equal the anchor.
func TestEmptyOrGarbageKeyDoesNotMatch(t *testing.T) {
	for name, in := range map[string][]byte{
		"empty":        {},
		"whitespace":   []byte("   \n\t "),
		"not pem":      []byte("hello"),
		"pem-ish junk": []byte("-----BEGIN PUBLIC KEY-----\nnot base64\n-----END PUBLIC KEY-----\n"),
	} {
		if v := CheckTrustAnchor(in); v.AnchorMatch {
			t.Errorf("%s key was reported verified", name)
		}
	}
}

// TestReleaseTrustAnchorIsTheDevPlaceholder is EXPECTED TO FAIL once Cloud
// Orbiter runs its signing ceremony and we copy in the production key.
//
// That failure is the point. It is the only automatic signal that the ecosystem
// has moved on, and it is the cue to (a) flip --require-release-key's
// default from off to on and (b) delete the "expected for now" paragraph in
// ReportTrust, which would otherwise keep telling operators that an unverifiable
// payload is normal long after it stopped being normal.
//
// See internal/platform/trust/README.md for the update procedure.
func TestReleaseTrustAnchorIsTheDevPlaceholder(t *testing.T) {
	blk, _ := pem.Decode(releaseTrustAnchor)
	if blk == nil {
		t.Fatal("embedded release anchor is not parseable PEM")
	}
	sum := sha256.Sum256(blk.Bytes)
	got := hex.EncodeToString(sum[:])
	if got != devPlaceholderDigest {
		t.Fatalf(`the embedded release anchor has changed (digest %s, was %s).

If Cloud Orbiter has now run its signing ceremony, this failure is the intended
signal. Do all of the following, then update devPlaceholderDigest:
  1. flip --require-release-key to default ON (cmd/ckpctl/main.go)
  2. remove the "Expected for now: ... signing ceremony" paragraph in ReportTrust
  3. record the new provenance in internal/platform/trust/README.md
If the anchor changed for any OTHER reason, that is the bug.`, got, devPlaceholderDigest)
	}
	if v := CheckTrustAnchor(releaseTrustAnchor); !v.AnchorIsDevPlaceholder {
		t.Error("AnchorIsDevPlaceholder is false while the digest still matches the dev key")
	}
}

// TestReportTrustWarnsButContinuesByDefault pins the decision taken for this
// change: warn, do not refuse. Refusing by default would break every install
// and every CI run for a condition no one can currently fix.
func TestReportTrustWarnsButContinuesByDefault(t *testing.T) {
	var buf bytes.Buffer
	err := ReportTrust(&buf, CheckTrustAnchor([]byte(otherKey)), false)
	if err != nil {
		t.Fatalf("default must not fail the install, got: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"does not carry the pinned CKP release key", "vouches for itself", "--require-release-key"} {
		if !strings.Contains(out, want) {
			t.Errorf("warning does not mention %q:\n%s", want, out)
		}
	}
}

// TestReportTrustRefusesWhenRequired pins the opt-in half.
func TestReportTrustRefusesWhenRequired(t *testing.T) {
	var buf bytes.Buffer
	err := ReportTrust(&buf, CheckTrustAnchor([]byte(otherKey)), true)
	if err == nil {
		t.Fatal("--require-release-key did not refuse an unverified payload")
	}
	if !strings.Contains(err.Error(), "REFUSED") {
		t.Errorf("refusal does not say so plainly: %v", err)
	}
}

// TestReportTrustSaysNothingAlarmingOnAMatch: a genuinely verified payload
// must not print a warning, or the warning becomes noise operators learn to skip.
func TestReportTrustSaysNothingAlarmingOnAMatch(t *testing.T) {
	var buf bytes.Buffer
	if err := ReportTrust(&buf, CheckTrustAnchor(releaseTrustAnchor), true); err != nil {
		t.Fatalf("verified payload was refused: %v", err)
	}
	if out := buf.String(); strings.Contains(out, "WARNING") || !strings.Contains(out, "carries the pinned CKP release key") {
		t.Errorf("unexpected output for a matching payload:\n%s", out)
	}
}

// TestReportTrustNeverClaimsThePayloadIsSigned is the fix for a false security
// claim, and is the reason the type and function were renamed.
//
// The check compares PUBLIC key bytes. The anchor is published in
// cloud-orbiter's repository, so anyone can copy it into a malicious payload and
// match — and the old wording ("VERIFIED — signed with the pinned CKP release
// key") told the operator the artifact's origin had been established, which it
// had not. Worse, the flag was called --require-verified-payload, so the one
// control an operator would reach for to enforce provenance promised exactly
// the property it does not deliver.
//
// Nothing this package prints may claim a signature was checked until one is.
func TestReportTrustNeverClaimsThePayloadIsSigned(t *testing.T) {
	// Both branches: a match is the dangerous one, because that is where a
	// reassuring sentence would be believed.
	for _, key := range [][]byte{releaseTrustAnchor, []byte(otherKey)} {
		var buf bytes.Buffer
		_ = ReportTrust(&buf, CheckTrustAnchor(key), false)
		out := buf.String()
		for _, forbidden := range []string{"signed with", "VERIFIED", "verified"} {
			if strings.Contains(out, forbidden) {
				t.Errorf("output claims %q, which key pinning does not establish:\n%s", forbidden, out)
			}
		}
	}
	// And the match path must say so out loud, not merely avoid the word.
	var buf bytes.Buffer
	_ = ReportTrust(&buf, CheckTrustAnchor(releaseTrustAnchor), false)
	if !strings.Contains(buf.String(), "does not check a signature") {
		t.Errorf("a match must state the limit of what was checked:\n%s", buf.String())
	}
}

// TestTrustGateRunsBeforeAnyPayloadIsApplied replaces a test that asserted the
// WRONG invariant, and so let the real bug through.
//
// The old test checked that the verdict was reported before the trust ConfigMap
// was written — true, and beside the point. By then the CRDs and the PVO
// bootstrap set (a Deployment plus a ClusterRoleBinding) had already been
// applied, so --require-release-key refused a payload whose operator was
// already running with cluster-wide RBAC. The gate has to precede the FIRST
// apply, not one particular apply.
//
// A source scan, matching this file's convention: kubectx reaches a live
// cluster, so Bootstrap cannot be run here. Weaker than executing it, but it
// catches the failure that matters — the gate moving back down the function.
func TestTrustGateRunsBeforeAnyPayloadIsApplied(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)

	for _, fn := range []struct{ name, endsAt string }{
		{"func Bootstrap(", "\nfunc Upgrade("},
		{"func Upgrade(", "\nfunc Preflight("},
	} {
		at := strings.Index(body, fn.name)
		if at < 0 {
			t.Fatalf("%s not found", fn.name)
		}
		fnBody := body[at:]
		if end := strings.Index(fnBody, fn.endsAt); end > 0 {
			fnBody = fnBody[:end]
		}
		gate := strings.Index(fnBody, "checkPayloadTrust(")
		if gate < 0 {
			t.Errorf("%s does not gate on the payload's trust root at all", fn.name)
			continue
		}
		// Every way this package puts payload content into the cluster.
		for _, apply := range []string{"applyManifest(", "seedTrustRoot(", "configurePVO(", "applyPlatformVersion(", "seedAdmin("} {
			if i := strings.Index(fnBody, apply); i >= 0 && i < gate {
				t.Errorf("%s calls %s before checkPayloadTrust — a refused payload would "+
					"already have reached the cluster", fn.name, apply)
			}
		}
	}
}

// TestTrustRootIsInstalledFromTheCheckedPayload keeps seedTrustRoot honest about
// which bytes it writes: the key must come from the payload the gate inspected,
// not be re-read from somewhere else.
func TestTrustRootIsInstalledFromTheCheckedPayload(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	seed := body[strings.Index(body, "func seedTrustRoot"):]
	if end := strings.Index(seed, "\nfunc restartPVOForTrustRoot"); end > 0 {
		seed = seed[:end]
	}
	if !strings.Contains(seed, "p.TrustRoot()") {
		t.Error("seedTrustRoot must install the payload's own trust root, which is what was checked")
	}
	if !strings.Contains(seed, "create configmap ckp-payload-trust") {
		t.Error("seedTrustRoot no longer writes the trust ConfigMap")
	}
}
