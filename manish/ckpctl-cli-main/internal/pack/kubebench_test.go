package pack

import (
	"os"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// NGCO-337. cis-scan could not run offline at all: aquasec/kube-bench was in no
// image list and is not mirrored by `ckpctl mirror`, so on a disconnected site
// the Job had nothing to pull — while the README presented the command as an
// ordinary verification step. Confirmed against the live cluster registry
// before this change: the image was not there.
func TestBundleCarriesKubeBench(t *testing.T) {
	imgs := kubeBenchImages()
	if len(imgs) < 2 {
		t.Fatalf("bundle carries %d kube-bench tag(s); cis-scan's --image escape hatch is dead offline "+
			"unless there is something else in the registry to name", len(imgs))
	}
	seen := map[string]bool{}
	for _, i := range imgs {
		if !strings.Contains(i, "aquasec/kube-bench:") {
			t.Errorf("%q is not a path-preserving aquasec/kube-bench ref — cis.DefaultImage "+
				"resolves <registry>/aquasec/kube-bench and would not find it", i)
		}
		if seen[i] {
			t.Errorf("%q is carried twice, so there is still only one real choice", i)
		}
		seen[i] = true
	}
}

// The primary tag has to be the one cis-scan actually asks for, or the bundle
// carries images nothing uses and the scan still fails to pull.
func TestCarriedTagMatchesWhatTheScanRequests(t *testing.T) {
	want := "aquasec/kube-bench:" + model.DefaultKubeBenchTag
	for _, i := range kubeBenchImages() {
		if strings.HasSuffix(i, want) {
			return
		}
	}
	t.Errorf("the bundle does not carry %s, which is the tag cis-scan resolves by default:\n  %v",
		want, kubeBenchImages())
}

// A bundle baked with --with-kube-bench must SAY it carries kube-bench.
//
// The manifest field existed but was never assigned, so such a bundle
// serialized it as absent and could not advertise that cis-scan works offline
// from it (Copilot review).
func TestManifestAdvertisesKubeBench(t *testing.T) {
	src, err := os.ReadFile("pack.go")
	if err != nil {
		t.Skip("source not readable here")
	}
	if !strings.Contains(string(src), "WithKubeBench: o.WithKubeBench") {
		t.Error("the bundle manifest never records WithKubeBench, so a bundle baked with " +
			"--with-kube-bench cannot advertise that cis-scan works offline from it")
	}
}
