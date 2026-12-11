package addon

import (
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// TestVeleroValuesHasRequiredPlugin pins a real gap caught by rendering the
// REAL chart (registry-1.docker.io/coredgehelm/velero:11.4.0, `helm pull`/
// `helm template`, verified live 2026-08-12, not guessed): its own
// values.yaml says "At least one plugin provider image is required" and
// ships NONE by default — the whole initContainers block is commented out.
// Without this, `ckpctl velero install` would produce a Deployment that
// rolls out successfully (Registry["velero"].Checks only confirms that) but
// can never reach a configured backup storage location — no object-store
// provider is compiled in.
func TestVeleroValuesHasRequiredPlugin(t *testing.T) {
	online := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: true}
	rendered, err := renderTemplate("velero", veleroValues, online, resolve(online), Options{})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, want := range []string{
		"initContainers:",
		"velero-plugin-for-aws",
		"mountPath: /target",
		"name: plugins",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("veleroValues missing required plugin initContainer piece %q:\n%s", want, rendered)
		}
	}
}

// TestVeleroValuesImagesRedirectOffline pins the other gap the same real
// chart render caught: the chart pulls docker.io/velero/velero and its
// kubectl CRD-install hook (docker.io/bitnamilegacy/kubectl) directly, with
// no coredgeio mirror and no redirection built in — confirmed via the
// rendered manifest, not assumed. Offline, both (and the plugin image) must
// host-swap to the local registry the same way Rook/KubeVirt/Kube-OVN
// already do via .Img, or bundle install fails to pull them.
func TestVeleroValuesImagesRedirectOffline(t *testing.T) {
	online := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: true}
	offline := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: false, Registry: "registry.local:5000"}

	on, err := renderTemplate("velero", veleroValues, online, resolve(online), Options{})
	if err != nil {
		t.Fatalf("online render: %v", err)
	}
	for _, want := range []string{
		"repository: docker.io/velero/velero",
		"image: docker.io/velero/velero-plugin-for-aws:v1.13.1",
		"repository: docker.io/bitnamilegacy/kubectl",
		`tag: "1.33"`, // pinned, not derived from the live cluster's k8s version — see veleroValues' doc comment
	} {
		if !strings.Contains(on, want) {
			t.Errorf("online render must keep upstream hosts, missing %q:\n%s", want, on)
		}
	}

	off, err := renderTemplate("velero", veleroValues, offline, resolve(offline), Options{})
	if err != nil {
		t.Fatalf("offline render: %v", err)
	}
	for _, want := range []string{
		"repository: registry.local:5000/velero/velero",
		"image: registry.local:5000/velero/velero-plugin-for-aws:v1.13.1",
		"repository: registry.local:5000/bitnamilegacy/kubectl",
	} {
		if !strings.Contains(off, want) {
			t.Errorf("offline render must host-swap ALL THREE images (main, plugin, kubectl hook) to the local registry, missing %q:\n%s", want, off)
		}
	}
	if strings.Contains(off, "docker.io") {
		t.Errorf("offline render must not reference docker.io anywhere:\n%s", off)
	}
}

// TestVeleroVersionsMatchBundleMirror guards against the online catalog's
// pinned versions (this file) and the offline bundle mirror's
// (internal/pack --with-velero -> internal/mirror, gated by
// model.DefaultVeleroImageTag/DefaultVeleroPluginTag) drifting apart — same
// shape as TestMetricsServerVersionMatchesBundleMirror. veleroValues' image
// tag lines are hand-typed template text, not Go-templated off the
// constants, so this test is what actually catches the two moving apart —
// a bake-time mismatch would silently produce a bundle that stages the
// WRONG image tag, so an airgapped `ckpctl velero install` pulls a chart
// referencing a tag never mirrored into the local registry.
func TestVeleroVersionsMatchBundleMirror(t *testing.T) {
	if got := Registry["velero"].Version; got != model.DefaultVeleroChartVersion {
		t.Errorf("velero catalog Version = %q, want model.DefaultVeleroChartVersion %q", got, model.DefaultVeleroChartVersion)
	}
	if !strings.Contains(veleroValues, "tag: "+model.DefaultVeleroImageTag) {
		t.Errorf("veleroValues server image tag out of sync with model.DefaultVeleroImageTag %q:\n%s", model.DefaultVeleroImageTag, veleroValues)
	}
	if !strings.Contains(veleroValues, "velero-plugin-for-aws:"+model.DefaultVeleroPluginTag) {
		t.Errorf("veleroValues plugin image tag out of sync with model.DefaultVeleroPluginTag %q:\n%s", model.DefaultVeleroPluginTag, veleroValues)
	}
	if !strings.Contains(veleroValues, `tag: "`+model.DefaultVeleroKubectlTag+`"`) {
		t.Errorf("veleroValues kubectl image tag out of sync with model.DefaultVeleroKubectlTag %q:\n%s", model.DefaultVeleroKubectlTag, veleroValues)
	}
}

// TestPowerstoreCheckMatchesRealDeploymentName pins a real bug found live:
// the post-install Check referenced deploy/powerstore-controller, but the
// csi-powerstore chart names its controller Deployment <release name>-
// controller (release name is spec.ID) — confirmed via `kubectl -n
// dell-powerstore get deploy` against a real install, not guessed. With the
// wrong name, the check can never pass — it fails with "deployment not
// found", not a real readiness timeout — even given fully correct --values
// and a working array, so the add-on install could never be reported as
// successful under any circumstances.
func TestPowerstoreCheckMatchesRealDeploymentName(t *testing.T) {
	spec := Registry["powerstore"]
	wantDeploy := "deploy/" + spec.ID + "-controller"
	found := false
	for _, c := range spec.Checks {
		if strings.Contains(c, wantDeploy) {
			found = true
		}
	}
	if !found {
		t.Errorf("powerstore Checks must reference %q (the chart's real Deployment name), got %v", wantDeploy, spec.Checks)
	}
}

// TestPowerstoreNoWait pins the other half of the same live-reproduced
// failure: without a real array's connection details in --values (no sane
// default — same as trident/lightbits), the driver container fatally exits
// at startup, which the Checks step already catches in well under 300s.
// Without NoWait, `helm install --wait` blocks for its own separate 15m
// timeout first, on an outcome already decided within seconds — verified
// live (killed a real install attempt still blocked inside helm's own wait
// after several minutes, before this fix).
func TestPowerstoreNoWait(t *testing.T) {
	if !Registry["powerstore"].NoWait {
		t.Error("powerstore must set NoWait — helm's own --wait duplicates and outlasts the Checks step for no benefit here")
	}
}
