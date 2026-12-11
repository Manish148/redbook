package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/pack"
)

// stageBundleManifest writes a staged bundle manifest into a fake HOME, which
// is where ManifestFromDir looks when no directory is given.
func stageBundleManifest(t *testing.T, withKubeBench bool) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, "ckp-bundle")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"with_kube_bench":true}`
	if !withKubeBench {
		body = `{}`
	}
	if err := os.WriteFile(pack.StagedManifestPath(dir), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The manifest already knows the answer, so the operator must not pay the full
// Job timeout to be told "image pull failed?" with a question mark on it.
func TestScanRefusesWhenTheBundleCarriesNoKubeBench(t *testing.T) {
	stageBundleManifest(t, false)
	cfg := &model.Config{Registry: "10.0.1.164:5000"}

	err := refuseScanWithoutMirroredKubeBench(cfg, "", &cliFlags{})
	if err == nil {
		t.Fatal("a bundle baked without --with-kube-bench was allowed to start a Job that cannot pull")
	}
	// The refusal is only useful if it names both ways out.
	for _, want := range []string{"--with-kube-bench", "ckpctl mirror", "--image"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not name %q, so it stops the operator without telling them what to do:\n%v", want, err)
		}
	}
}

func TestScanProceedsWhenTheBundleCarriesKubeBench(t *testing.T) {
	stageBundleManifest(t, true)
	cfg := &model.Config{Registry: "10.0.1.164:5000"}

	if err := refuseScanWithoutMirroredKubeBench(cfg, "", &cliFlags{}); err != nil {
		t.Fatalf("a bundle that carries kube-bench was refused: %v", err)
	}
}

// A hand-seeded registry is a real workflow — the first CIS scan on our own
// cluster ran that way — so an explicit --image has to override the manifest.
// Without this the refusal would break the only path that works today.
func TestExplicitImageOverridesTheManifest(t *testing.T) {
	stageBundleManifest(t, false)
	cfg := &model.Config{Registry: "10.0.1.164:5000"}

	if err := refuseScanWithoutMirroredKubeBench(cfg, "10.0.1.164:5000/aquasec/kube-bench:v0.16.0", &cliFlags{}); err != nil {
		t.Fatalf("an operator who named the image they mirrored was refused anyway: %v", err)
	}
}

// Most clusters were never installed from a bundle. An absent manifest is not
// evidence that kube-bench is missing, so it must not refuse.
func TestNoManifestDoesNotRefuse(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg := &model.Config{Registry: "10.0.1.164:5000"}

	if err := refuseScanWithoutMirroredKubeBench(cfg, "", &cliFlags{}); err != nil {
		t.Fatalf("a cluster with no staged bundle was refused: %v", err)
	}
}

// Online clusters pull from the public registry; the bundle has no say.
func TestOnlineScanIsNeverRefused(t *testing.T) {
	stageBundleManifest(t, false)
	cfg := &model.Config{Online: true, Registry: "10.0.1.164:5000"}

	if err := refuseScanWithoutMirroredKubeBench(cfg, "", &cliFlags{}); err != nil {
		t.Fatalf("an online scan was refused on the strength of a bundle manifest: %v", err)
	}
}

// A custom staging directory must still be found.
//
// `bundle install --dir` puts bundle.json where the operator asked, so probing
// only ~/ckp-bundle treated the manifest as absent and skipped the guard —
// leaving exactly the 240s pull failure it exists to prevent (Copilot review).
func TestCustomBundleDirIsFoundFromState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	// A staging dir that is deliberately NOT the default.
	staged := filepath.Join(home, "srv", "ckp-v4")
	if err := os.MkdirAll(staged, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pack.StagedManifestPath(staged), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// cis-scan reads the state from the working directory.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	defer os.Chdir(wd)
	state := `{"completed":{},"bundle_dir":` + strconv.Quote(staged) + `}`
	if err := os.WriteFile("ckpctl-state.json", []byte(state), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &model.Config{Registry: "10.0.1.164:5000"}
	if err := refuseScanWithoutMirroredKubeBench(cfg, "", &cliFlags{}); err == nil {
		t.Fatal("the manifest in a custom --dir was not found, so the guard was skipped")
	}
}

// `--image=` sets the flag without naming an image.
//
// The guard used to ask only whether the flag had been TYPED, so an empty value
// — or an environment expansion that came back empty — waved the scan through
// while Scan quietly substituted its own default. The operator had taken on
// nothing, and the guard skipped the exact case it exists for (Copilot review).
func TestBlankImageDoesNotBypassTheGuard(t *testing.T) {
	stageBundleManifest(t, false)
	cfg := &model.Config{Registry: "10.0.1.164:5000"}

	err := refuseScanWithoutMirroredKubeBench(cfg, "   ", &cliFlags{})
	if err == nil {
		t.Fatal("an empty --image bypassed the guard; Scan then falls back to the default image the bundle does not carry")
	}
	// And the refusal has to name the image that would actually have been
	// pulled — it printed an empty string before, since the default is resolved
	// inside Scan.
	if !strings.Contains(err.Error(), "aquasec/kube-bench") {
		t.Errorf("the refusal does not name the image it is refusing:\n%v", err)
	}
	if !strings.Contains(err.Error(), "10.0.1.164:5000") {
		t.Errorf("the refusal does not name the registry it would have pulled from:\n%v", err)
	}
}

// `bundle install --state <path>` records BundleDir in the state file the
// operator chose. Reading only ./ckpctl-state.json missed it whenever --state
// and --dir were both customised.
func TestCustomStatePathIsUsedToFindTheBundle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	staged := filepath.Join(home, "srv", "ckp-v4")
	if err := os.MkdirAll(staged, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pack.StagedManifestPath(staged), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	defer os.Chdir(wd)
	// Deliberately NOT the default name.
	if err := os.WriteFile("prod-cluster.json",
		[]byte(`{"completed":{},"bundle_dir":`+strconv.Quote(staged)+`}`), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &model.Config{Registry: "10.0.1.164:5000"}
	if err := refuseScanWithoutMirroredKubeBench(cfg, "", &cliFlags{state: "prod-cluster.json"}); err == nil {
		t.Fatal("the bundle recorded in a custom --state file was not found, so the guard was skipped")
	}
	// A command that never registers --state must keep the historical default.
	if got := stateFileOf(&cliFlags{}); got != "ckpctl-state.json" {
		t.Errorf("an unset --state resolved to %q, not the historical default", got)
	}
}
