package main

import (
	"os"
	"strings"
	"testing"
)

// --deviations reads the local waiver file and prints it. It applies no Job and
// pulls no image, so the offline-image guard must not stand in front of it —
// refusing a read-only command on a site whose bundle omitted kube-bench
// blocked it for a reason that does not apply to it (Copilot review).
//
// Asserted on the source order rather than by running cmdCISScan, which needs a
// cluster inventory to get that far. Crude, but it fails if the guard moves
// back above the branch, which is the regression worth catching.
func TestDeviationsIsNotGatedOnTheKubeBenchImage(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)

	dev := strings.Index(s, "if deviations {")
	guard := strings.Index(s, "if err := refuseScanWithoutMirroredKubeBench(")
	if dev < 0 || guard < 0 {
		t.Fatal("cannot locate the deviations branch or the image guard in cmdCISScan")
	}
	if guard < dev {
		t.Error("the image guard runs before the --deviations branch, so a site whose bundle " +
			"omitted kube-bench cannot print its own deviation list")
	}
}
