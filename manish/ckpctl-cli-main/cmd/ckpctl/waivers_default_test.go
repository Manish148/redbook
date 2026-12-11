package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// Nothing copies the reviewed set to the default path and nothing loads it
// automatically, so an operator who never went looking gets an empty waiver set
// and the known 1.1.12 scanner false positive gates their scan. The empty set
// is the right default — a deviation is an accepted risk, and ckpctl will not
// accept one on the operator's behalf because it shipped with the binary — but
// it has to be visible, and the message has to say how to get the reviewed set.
//
// The binary DOES carry it: ExampleWaivers is embedded with //go:embed, so
// --write-waivers works on a release binary at a disconnected site, which is
// the whole point of embedding it. An earlier version of this comment said a
// release binary does not contain it, which was true before the embed and
// contradicted the code afterwards (Copilot review).
//
// This goes through loadWaivers rather than asserting on a string built here,
// because what is in question is what the command produces when the file is
// absent, not what this test can type.
func TestAnAbsentWaiverFileSaysWhereTheReviewedSetIs(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "cis-waivers.conf")

	w, err := loadWaivers(missing, false, "")
	if err != nil {
		t.Fatalf("an unnamed waiver file that does not exist is not an error: %v", err)
	}
	for _, want := range []string{missing, "every FAIL gates", "--write-waivers"} {
		if !strings.Contains(w.Source, want) {
			t.Errorf("the source line does not mention %q: %s", want, w.Source)
		}
	}
	if len(w.Items) != 0 {
		t.Errorf("a missing waiver file produced %d waivers", len(w.Items))
	}

	// The other half of the same rule: a file the operator NAMED and that is
	// not there is an error, not an empty set.
	if _, err := loadWaivers(missing, true, ""); err == nil {
		t.Error("a waiver file named on the command line and missing was accepted as an empty set")
	}
}
