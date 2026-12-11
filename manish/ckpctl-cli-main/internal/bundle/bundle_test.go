package bundle

import (
	"strings"
	"testing"
)

// TestControlPlaneImages1351 guards the offline-mirror gate for CKP 1.35.1.
// The 1.35.1 manifest entry originally lacked etcd/coredns/pause, which made
// ControlPlaneImages return (nil,false) — mirror.Run then aborted copying
// NOTHING, so an offline 1.35.1 deploy was impossible. This asserts the aux
// triple is pinned (exact tags verified against kubeadm release-1.35) and that
// the full control-plane + aux + BYOH set now enumerates for both OS families.
func TestControlPlaneImages1351(t *testing.T) {
	const reg = "reg.local:5000/coredgeio"
	for _, os := range []string{OSUbuntu, OSRHEL} {
		refs, ok := ControlPlaneImages(os, "1.35.1", reg)
		if !ok {
			t.Fatalf("ControlPlaneImages(%s, 1.35.1) not ok — aux triple missing from manifest.json", os)
		}
		want := []string{
			reg + "/pause:3.10.1",
			reg + "/etcd:3.6.6-0",
			reg + "/coredns:v1.13.1",
			reg + "/kube-apiserver:v1.35.1",
		}
		for _, w := range want {
			if !contains(refs, w) {
				t.Errorf("%s: ControlPlaneImages missing %q; got %v", os, w, refs)
			}
		}
	}
	// RHEL must resolve the RedHat BYOH bundle image (not the Ubuntu one).
	refs, _ := ControlPlaneImages(OSRHEL, "1.35.1", reg)
	if !contains(refs, reg+"/byoh-bundle-red_hat_enterprise_linux_9_x86-64_k8s:v1.35.1") {
		t.Errorf("RHEL 1.35.1 BYOH bundle ref missing; got %v", refs)
	}
}

// TestControlPlaneImages1356RC guards the pre-release case: the 1.35.6 entry
// pins tag "v1.35.6-rc1", and the control-plane component images must use THAT
// tag (not a bare "v1.35.6", which 404s in the registry for an rc build).
func TestControlPlaneImages1356RC(t *testing.T) {
	const reg = "reg.local:5000/coredgeio"
	refs, ok := ControlPlaneImages(OSRHEL, "1.35.6", reg)
	if !ok {
		t.Fatal("ControlPlaneImages(1.35.6) not ok — 1.35.6 entry missing from manifest.json")
	}
	for _, w := range []string{
		reg + "/kube-apiserver:v1.35.6-rc1",
		reg + "/kube-proxy:v1.35.6-rc1",
		reg + "/byoh-bundle-red_hat_enterprise_linux_9_x86-64_k8s:v1.35.6-rc1",
	} {
		if !contains(refs, w) {
			t.Errorf("ControlPlaneImages(1.35.6) missing %q; got %v", w, refs)
		}
	}
	// must NOT emit the bare-version tag that 404s.
	if contains(refs, reg+"/kube-apiserver:v1.35.6") {
		t.Errorf("ControlPlaneImages(1.35.6) emitted bare v1.35.6 tag (404s for rc build); got %v", refs)
	}
}

// TestCalicoOperatorManifest guards the offline-CNI fallback: cniCalico (the
// upstream/public deploy path) applies these embedded manifests instead of
// fetching operator-crds.yaml/tigera-operator.yaml from GitHub, so a GitHub
// outage (e.g. a 503) can't fail the cni phase for a pinned version. Each
// embedded version must actually contain the CRDs + the operator Deployment,
// not just be present.
func TestCalicoOperatorManifest(t *testing.T) {
	for _, ver := range []string{"v3.29.1", "v3.30.5", "v3.30.6"} {
		manifest, ok := CalicoOperatorManifest(ver)
		if !ok {
			t.Fatalf("CalicoOperatorManifest(%s) not ok — no embedded manifest", ver)
		}
		s := string(manifest)
		if !strings.Contains(s, "kind: CustomResourceDefinition") {
			t.Errorf("%s: embedded manifest missing CRDs", ver)
		}
		if !strings.Contains(s, "kind: Deployment") || !strings.Contains(s, "name: tigera-operator") {
			t.Errorf("%s: embedded manifest missing the tigera-operator Deployment", ver)
		}
	}
	if _, ok := CalicoOperatorManifest("v99.99.99"); ok {
		t.Error("CalicoOperatorManifest(v99.99.99) should not be ok — no such version embedded")
	}
}

// TestGunzipRejectsGarbageInput: gunzip must return a clear error, not
// panic, on input that isn't valid gzip — CalicoOperatorManifest relies on
// this to fall back to (nil, false) rather than crash a deploy if a future
// embed ever got packaged wrong.
func TestGunzipRejectsGarbageInput(t *testing.T) {
	if _, err := gunzip([]byte("not gzip data")); err == nil {
		t.Error("expected an error decompressing non-gzip data, got nil")
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
