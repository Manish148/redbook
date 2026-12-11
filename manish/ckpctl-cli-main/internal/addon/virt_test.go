package addon

import (
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// TestVirtCRRender proves the KubeVirt/CDI CR templates parse and that the
// image-registry redirect + useEmulation toggle behave online vs offline.
func TestVirtCRRender(t *testing.T) {
	online := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: true}
	offline := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: false, Registry: "registry.local:5000"}

	kvOnline, err := renderTemplate("kubevirt", kubevirtCR, online, resolve(online), Options{UseEmulation: false})
	if err != nil {
		t.Fatalf("kubevirt CR render (online): %v", err)
	}
	if !strings.Contains(kvOnline, "imageRegistry: quay.io/kubevirt") {
		t.Errorf("expected upstream registry online, got:\n%s", kvOnline)
	}
	if !strings.Contains(kvOnline, "useEmulation: false") {
		t.Errorf("expected useEmulation: false, got:\n%s", kvOnline)
	}

	kvOffline, err := renderTemplate("kubevirt", kubevirtCR, offline, resolve(offline), Options{UseEmulation: true})
	if err != nil {
		t.Fatalf("kubevirt CR render (offline): %v", err)
	}
	if !strings.Contains(kvOffline, "imageRegistry: registry.local:5000/kubevirt") {
		t.Errorf("expected host-swapped path-preserved registry offline, got:\n%s", kvOffline)
	}
	if !strings.Contains(kvOffline, "useEmulation: true") {
		t.Errorf("expected useEmulation: true, got:\n%s", kvOffline)
	}

	cdiRendered, err := renderTemplate("cdi", cdiCR, online, resolve(online), Options{})
	if err != nil {
		t.Fatalf("cdi CR render: %v", err)
	}
	if !strings.Contains(cdiRendered, "kind: CDI") || !strings.Contains(cdiRendered, "name: cdi") {
		t.Errorf("unexpected cdi CR content:\n%s", cdiRendered)
	}
	if strings.Contains(cdiRendered, "namespace:") {
		t.Errorf("CDI CR must be cluster-scoped (no namespace), got:\n%s", cdiRendered)
	}
}

// TestRedirectManifestImages proves the plain-string prefix swap preserves the
// upstream repo path offline and is a no-op online, matching renderCtx.Img.
func TestRedirectManifestImages(t *testing.T) {
	manifest := "image: quay.io/kubevirt/virt-operator:v1.8.0\nvalue: quay.io/kubevirt/virt-operator:v1.8.0\n"

	online := regCtx{Offline: false, ImageReg: "docker.io"}
	if got := redirectManifestImages(manifest, "quay.io/kubevirt", online); got != manifest {
		t.Errorf("online redirect should be a no-op, got:\n%s", got)
	}

	offline := regCtx{Offline: true, ImageReg: "registry.local:5000"}
	got := redirectManifestImages(manifest, "quay.io/kubevirt", offline)
	if strings.Contains(got, "quay.io") {
		t.Errorf("offline redirect should remove all quay.io refs, got:\n%s", got)
	}
	if strings.Count(got, "registry.local:5000/kubevirt/virt-operator:v1.8.0") != 2 {
		t.Errorf("expected both image refs host-swapped preserving path, got:\n%s", got)
	}
}

// TestVirtCatalogRegistered proves cdi/kubevirt are wired into the shared
// Registry with the manifest-mode fields set (no Chart — Helm-only would be a
// framework misuse for these, since they have no official chart).
func TestVirtCatalogRegistered(t *testing.T) {
	for _, id := range []string{"cdi", "kubevirt"} {
		spec, ok := Registry[id]
		if !ok {
			t.Fatalf("Registry[%q] not found", id)
		}
		if spec.Chart != "" {
			t.Errorf("%s: expected manifest mode (empty Chart), got Chart=%q", id, spec.Chart)
		}
		if len(spec.Manifests) == 0 {
			t.Errorf("%s: expected at least one embedded manifest", id)
		}
		if strings.TrimSpace(spec.CR) == "" {
			t.Errorf("%s: expected a CR template", id)
		}
	}
}

// TestKubevirtGatesAndOverride pins the default feature-gate set and the
// site-supplied virt-controller override: absent -> no customizeComponents at
// all (stock upstream operands); present -> ONLY virt-controller patched via
// the official customizeComponents mechanism.
func TestKubevirtGatesAndOverride(t *testing.T) {
	online := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: true}

	stock, err := renderTemplate("kubevirt", kubevirtCR, online, resolve(online), Options{})
	if err != nil {
		t.Fatalf("render stock: %v", err)
	}
	for _, gate := range []string{"- Snapshot", "- HotplugVolumes", "- VMLiveUpdateFeatures", "- ExpandDisks"} {
		if !strings.Contains(stock, gate) {
			t.Errorf("default CR missing feature gate %s", gate)
		}
	}
	if strings.Contains(stock, "customizeComponents") {
		t.Errorf("stock CR must not carry customizeComponents:\n%s", stock)
	}

	patched, err := renderTemplate("kubevirt", kubevirtCR, online, resolve(online),
		Options{VirtControllerImage: "docker.io/coredgeio/virt-controller:v1.8.0-hotplug-migration-fix"})
	if err != nil {
		t.Fatalf("render patched: %v", err)
	}
	for _, want := range []string{"customizeComponents", "resourceName: virt-controller", `"image":"docker.io/coredgeio/virt-controller:v1.8.0-hotplug-migration-fix"`} {
		if !strings.Contains(patched, want) {
			t.Errorf("patched CR missing %q in:\n%s", want, patched)
		}
	}
}
