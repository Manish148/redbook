package platform

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
)

// releaseTrustAnchor is cloud-orbiter's committed payload/trust/cosign.pub — the
// key a RELEASED CKP payload is signed with. Embedded rather than fetched: an
// airgapped installer cannot reach GitHub, and an anchor that whoever answers
// the network can substitute is not an anchor. See internal/platform/trust/README.md
// for provenance and for what to do after the signing ceremony.
//
//go:embed trust/ckp-release.pub
var releaseTrustAnchor []byte

// devPlaceholderDigest is the SHA-256 of the anchor as it stands today:
// cloud-orbiter's DEV stand-in, whose private half was generated and discarded,
// so nothing can sign with it. Recorded so ckpctl can tell the operator WHY a
// payload does not match — "the ecosystem has no production key yet" is a very
// different message from "this payload carries someone else's key" — and so the
// test below fails loudly the day the anchor is replaced, which is the cue to
// tighten the default from warn to refuse.
const devPlaceholderDigest = "ae11392e957e9972f15db7761102be95699488fc4e16d7d63686e66c266cdba1"

// TrustVerdict is the outcome of comparing a payload's own embedded signing key
// against the anchor ckpctl ships.
type TrustVerdict struct {
	// AnchorMatch is true when the payload's key IS the pinned release key.
	//
	// Deliberately NOT called "Verified": see CheckTrustAnchor. Matching proves
	// only that these bytes are the release key, not that this payload was
	// signed with the matching private half — the anchor is a PUBLIC key, so
	// anyone can copy it into an artifact of their own.
	AnchorMatch bool
	// AnchorIsDevPlaceholder reports that ckpctl's anchor is cloud-orbiter's
	// discarded dev key, so no payload can currently match it.
	AnchorIsDevPlaceholder bool
	// PayloadKeyFingerprint / AnchorFingerprint are short SHA-256 prefixes, for
	// a log line an operator can actually compare by eye.
	PayloadKeyFingerprint string
	AnchorFingerprint     string
}

// CheckTrustAnchor compares the signing key a payload carries against ckpctl's
// embedded release anchor.
//
// # What this does and does not establish
//
// It is a KEY-PINNING check, not a signature check. It answers "is the key this
// payload wants installed as the cluster's trust root the key we expect a real
// release to carry?" — a question ckpctl previously never asked at all. Seeding
// the cluster's trust root FROM the payload, which is what bootstrap does, means
// the artifact vouches for itself: a tampered payload supplies both the
// cluster-admin manifests and the key that would have caught them.
//
// It does NOT prove who built the payload. The anchor is a public key published
// in cloud-orbiter's repository, so an attacker can copy it into a malicious
// artifact and match. What defeats that is verifying a cosign SIGNATURE against
// the anchor, which ckpctl does not do — see the note below.
//
// So read a match as "this is the release trust root, not a per-build dev key",
// which catches the realistic mistake: a dev payload reaching a production
// cluster. Read it as nothing more.
//
// # Why no signature check yet
//
// Integrity in transit is already covered without one: the payload reference
// must be digest-pinned, and internal/oci verifies the manifest, child manifest
// and every layer against its digest, so a registry — or anything on the path
// under --registry-plain-http — cannot answer with different bytes than were
// asked for. The property a signature would add is PROVENANCE: which private
// key stands behind that digest. That needs a private key that exists, and
// cloud-orbiter has not run its signing ceremony (the anchor's private half was
// generated and discarded), so today there is nothing to verify against and
// every payload is dev-signed with a fresh per-build key. Verifying against the
// payload's own key instead would be circular — it would re-prove the digest.
//
// Signature verification is therefore owed together with the ceremony, and is
// tracked in internal/platform/trust/README.md. It is implementable with the
// standard library alone (cosign's default is ECDSA P-256 over the
// simple-signing blob attached at the sha256-<digest>.sig tag), so the
// stdlib-only invariant is not what is blocking it.
//
// Mirrors cloud-orbiter's own hack/verify-payload.sh, which makes the same
// comparison and refuses unless DEV_TRUST=1.
func CheckTrustAnchor(payloadKey []byte) TrustVerdict {
	anchor := normalizePEM(releaseTrustAnchor)
	given := normalizePEM(payloadKey)
	sum := func(b []byte) string {
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:])
	}
	anchorSum := sum(anchor)
	return TrustVerdict{
		AnchorMatch:            len(given) > 0 && bytes.Equal(anchor, given),
		AnchorIsDevPlaceholder: anchorSum == devPlaceholderDigest,
		PayloadKeyFingerprint:  short(sum(given)),
		AnchorFingerprint:      short(anchorSum),
	}
}

// normalizePEM reduces a PEM public key to its DER bytes, so a difference in
// line wrapping, trailing newline or CRLF does not read as a different key.
// Falls back to the trimmed raw bytes when the input is not parseable PEM, so a
// malformed key compares unequal rather than erroring the install out.
func normalizePEM(b []byte) []byte {
	if blk, _ := pem.Decode(b); blk != nil {
		return blk.Bytes
	}
	return bytes.TrimSpace(b)
}

func short(hexsum string) string {
	if len(hexsum) < 12 {
		return hexsum
	}
	return hexsum[:12]
}

// ReportTrust writes the verdict for an operator and reports whether the
// install should stop.
//
// Default is WARN-AND-CONTINUE, deliberately: cloud-orbiter has not run its
// signing ceremony, so EVERY payload that can be built today carries a fresh
// per-build dev key and cannot match the anchor. Refusing by default would
// break every install and every CI run for a condition nobody can currently
// fix. requirePinnedKey (--require-release-key) turns it into a refusal, for a
// release pipeline that should never accept a dev payload, and is the switch to
// flip once the ceremony lands.
//
// Every line here is worded to claim only what CheckTrustAnchor establishes:
// which key the payload carries. Nothing here says "signed".
func ReportTrust(log io.Writer, v TrustVerdict, requirePinnedKey bool) error {
	if v.AnchorMatch {
		fmt.Fprintf(log, "payload trust: this payload carries the pinned CKP release key (%s)\n", v.AnchorFingerprint)
		fmt.Fprintf(log, "  (Key pinning only — ckpctl does not check a signature, so this says which\n")
		fmt.Fprintf(log, "  trust root the payload ships, not who built it.)\n")
		return nil
	}
	if requirePinnedKey {
		return fmt.Errorf("payload trust: REFUSED — this payload carries its own signing key (%s), "+
			"not the pinned CKP release key (%s), so nothing vouches for it but itself; "+
			"--require-release-key was set. Drop that flag to install it anyway",
			v.PayloadKeyFingerprint, v.AnchorFingerprint)
	}
	fmt.Fprintf(log, "WARNING: this payload does not carry the pinned CKP release key.\n")
	fmt.Fprintf(log, "  It carries its own signing key (%s) rather than the pinned CKP release\n", v.PayloadKeyFingerprint)
	fmt.Fprintf(log, "  key (%s), and bootstrap installs THAT key as the cluster's trust root.\n", v.AnchorFingerprint)
	fmt.Fprintf(log, "  So the payload vouches for itself: a tampered artifact would arrive with\n")
	fmt.Fprintf(log, "  its own key saying it is fine, and would not be caught here.\n")
	if v.AnchorIsDevPlaceholder {
		fmt.Fprintf(log, "  Expected for now: Cloud Orbiter has not run its signing ceremony, so every\n")
		fmt.Fprintf(log, "  payload built today carries a fresh per-build dev key. Nothing can match\n")
		fmt.Fprintf(log, "  the anchor until that ceremony happens.\n")
	}
	fmt.Fprintf(log, "  Use --require-release-key to refuse instead of warning.\n")
	return nil
}
