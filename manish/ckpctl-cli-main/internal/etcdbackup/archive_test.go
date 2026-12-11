package etcdbackup

import (
	"bytes"
	"testing"
)

func TestPackUnpackRoundTrip(t *testing.T) {
	snap := bytes.Repeat([]byte{0xAB, 0x00, 0xFF}, 1000)
	pki := bytes.Repeat([]byte{0xCD, '\n'}, 500)
	const img = "registry.local:5000/etcd:3.5.16-0"

	payload, err := Pack(snap, pki, img)
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	gotSnap, gotPKI, gotImg, err := Unpack(payload)
	if err != nil {
		t.Fatalf("Unpack: %v", err)
	}
	if !bytes.Equal(gotSnap, snap) {
		t.Errorf("snapshot mismatch after round-trip")
	}
	if !bytes.Equal(gotPKI, pki) {
		t.Errorf("pki mismatch after round-trip")
	}
	if gotImg != img {
		t.Errorf("etcd image mismatch after round-trip: got %q, want %q", gotImg, img)
	}
}

// The etcd image is the one entry that's genuinely optional in Pack — a
// backup taken before this field existed, or by a caller that couldn't
// discover it, must still round-trip cleanly with an empty image, not error.
func TestPackUnpackRoundTripEmptyImage(t *testing.T) {
	payload, err := Pack([]byte("snap"), []byte("pki"), "")
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	_, _, gotImg, err := Unpack(payload)
	if err != nil {
		t.Fatalf("Unpack: %v", err)
	}
	if gotImg != "" {
		t.Errorf("etcd image = %q, want empty", gotImg)
	}
}

func TestPackRejectsEmptyInputs(t *testing.T) {
	if _, err := Pack(nil, []byte("x"), "img"); err == nil {
		t.Error("expected an error for empty snapshot")
	}
	if _, err := Pack([]byte("x"), nil, "img"); err == nil {
		t.Error("expected an error for empty pki tarball")
	}
}

func TestUnpackRejectsMissingEntries(t *testing.T) {
	// A tar with only one of the two required entries must be rejected, not
	// silently accepted as a valid (but partial) backup.
	only, err := Pack([]byte("snap"), []byte("pki"), "img")
	if err != nil {
		t.Fatal(err)
	}
	// A fixed, small prefix — not len(only)/2 — so this reliably cuts into
	// the FIRST entry's tar header (512 bytes) regardless of how many
	// entries Pack writes or how their sizes shift; halving the whole
	// payload risked landing exactly on a later entry boundary, silently
	// leaving both required entries intact and undermining what this test
	// is meant to prove.
	if _, _, _, err := Unpack(only[:100]); err == nil {
		t.Error("expected an error unpacking a truncated payload")
	}
	if _, _, _, err := Unpack([]byte("not a tar at all")); err == nil {
		t.Error("expected an error unpacking garbage input")
	}
}
