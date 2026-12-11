package oci

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// Requesting content BY digest proves only what was asked for, not what came
// back. These bytes become the platform's CRDs, RBAC, the PVO Deployment and
// the cosign trust key, so a registry — or anything on the path, which
// --registry-plain-http makes reachable — that answers with different content
// must be refused rather than reported as digest-verified.
func TestVerifyDigestRefusesSwappedContent(t *testing.T) {
	good := []byte(`{"schemaVersion":2,"layers":[]}`)
	sum := sha256.Sum256(good)
	digest := "sha256:" + hex.EncodeToString(sum[:])

	if err := verifyDigest("manifest", digest, good); err != nil {
		t.Fatalf("content matching its digest must pass: %v", err)
	}
	if err := verifyDigest("manifest", digest, []byte(`{"schemaVersion":2,"layers":[],"evil":true}`)); err == nil {
		t.Fatal("swapped content was accepted — the digest gate does nothing")
	}
	// A malformed or non-sha256 digest must fail closed, not be waved through.
	for _, bad := range []string{"", "sha256:", ":abc", "abc", "md5:d41d8cd98f00b204e9800998ecf8427e"} {
		if verifyDigest("manifest", bad, good) == nil {
			t.Errorf("digest %q was accepted; it must be refused", bad)
		}
	}
}
