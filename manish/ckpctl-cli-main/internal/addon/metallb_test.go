package addon

import (
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// TestMetallbValuesImages guards the metallb catalog fix: we install the OFFICIAL
// upstream chart (metallb.github.io), so controller/speaker are stock upstream images
// (quay.io/metallb) online and host-swapped to the local registry offline — NOT the
// coredgeio flatten, which never published those two images. The upstream chart has
// no host-ip-config, so the Coredge-only metallb-tools image must NOT appear. It also
// asserts the Prometheus CRs are disabled, since a base CKP cluster has no operator CRDs.
func TestMetallbValuesImages(t *testing.T) {
	online := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: true}
	offline := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: false, Registry: "registry.local:5000"}

	on, err := renderTemplate("metallb", metallbValues, online, resolve(online), Options{})
	if err != nil {
		t.Fatalf("metallb values render (online): %v", err)
	}
	for _, want := range []string{
		"repository: quay.io/metallb/controller",
		"repository: quay.io/metallb/speaker",
		"tag: v0.15.3",
	} {
		if !strings.Contains(on, want) {
			t.Errorf("online metallb values missing %q, got:\n%s", want, on)
		}
	}
	if strings.Contains(on, "coredgeio/metallb-controller") || strings.Contains(on, "coredgeio/metallb-speaker") {
		t.Errorf("online: controller/speaker must use quay.io/metallb/<name>, not the coredgeio flatten:\n%s", on)
	}
	// Upstream chart has no host-ip-config template — the Coredge metallb-tools image
	// must be gone, or the offline bundle would need an image it never installs.
	if strings.Contains(on, "metallb-tools") || strings.Contains(on, "hostIPConfig") {
		t.Errorf("metallb values must not reference the Coredge host-ip-config/metallb-tools (upstream chart has none):\n%s", on)
	}
	for _, want := range []string{"serviceMonitor:\n    enabled: false", "prometheusRule:\n    enabled: false"} {
		if !strings.Contains(on, want) {
			t.Errorf("online: expected Prometheus CR disabled (%q), got:\n%s", want, on)
		}
	}

	off, err := renderTemplate("metallb", metallbValues, offline, resolve(offline), Options{})
	if err != nil {
		t.Fatalf("metallb values render (offline): %v", err)
	}
	for _, want := range []string{
		"repository: registry.local:5000/metallb/controller",
		"repository: registry.local:5000/metallb/speaker",
	} {
		if !strings.Contains(off, want) {
			t.Errorf("offline metallb values missing host-swapped %q, got:\n%s", want, off)
		}
	}
}
