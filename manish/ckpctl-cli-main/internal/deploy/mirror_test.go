package deploy

import (
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// TestContainerdMirrorUpstreamAliases proves the offline containerd config
// mirrors the common upstream registries to the LOCAL registry (so image refs
// that were never rewritten to the local host — e.g. Rook's CSI imageSet or the
// snapshot-controller — still resolve offline) and writes the registry DNS alias.
func TestContainerdMirrorUpstreamAliases(t *testing.T) {
	d := &Deployer{Cfg: &model.Config{
		Registry:       "registry.ckp.local:5000",
		RegistryPlain:  true,
		RegistryName:   "registry.ckp.local",
		RegistryNodeIP: "10.0.0.11",
	}}
	got := d.containerdMirrorBlock()

	// DNS alias into /etc/hosts — the values are in shell variables for injection safety.
	if !strings.Contains(got, "REGNODEIP='10.0.0.11'") || !strings.Contains(got, "REGNAME='registry.ckp.local'") {
		t.Errorf("missing /etc/hosts alias variables, got:\n%s", got)
	}
	// The local registry + each upstream host mirrored to it (plain http).
	for _, host := range []string{"registry.ckp.local:5000", "quay.io", "registry.k8s.io", "docker.io", "gcr.io"} {
		if !strings.Contains(got, "certs.d/'"+host+"'/hosts.toml") {
			t.Errorf("missing certs.d mirror for %q, got:\n%s", host, got)
		}
	}
	if !strings.Contains(got, `server = "http://registry.ckp.local:5000"`) {
		t.Errorf("upstream mirrors must point at the local registry over http, got:\n%s", got)
	}
}

// TestContainerdMirrorPublicNoop proves the public docker.io path emits no mirror.
func TestContainerdMirrorPublicNoop(t *testing.T) {
	d := &Deployer{Cfg: &model.Config{Registry: "docker.io/coredgeio"}}
	if got := d.containerdMirrorBlock(); !strings.Contains(got, "no local registry mirror") {
		t.Errorf("public registry should emit no mirror, got:\n%s", got)
	}
}
