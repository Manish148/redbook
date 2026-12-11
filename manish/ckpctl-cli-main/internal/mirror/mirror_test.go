package mirror

import (
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/oci"
)

// TestNormalizeDockerLibrary verifies that the delta mirror expands bare Docker Hub
// official names to library/* (the v2 API requires it) while leaving two-segment
// Docker repos and other registries untouched — so dest paths stay resolvable.
func TestNormalizeDockerLibrary(t *testing.T) {
	cases := []struct{ in, wantReg, wantRepo string }{
		{"postgres:16", "docker.io", "library/postgres"},
		{"mongo:7", "docker.io", "library/mongo"},
		{"busybox:1.36", "docker.io", "library/busybox"},
		{"traefik:v3.0", "docker.io", "library/traefik"},
		{"minio/minio:latest", "docker.io", "minio/minio"},          // already namespaced
		{"openfga/openfga:v1.15.1", "docker.io", "openfga/openfga"}, // already namespaced
		{"ghcr.io/example-org/platform/api:latest", "ghcr.io", "example-org/platform/api"},
		{"registry.coredge.io/cdc/coredgeio/etcd:3.6.5-0", "registry.coredge.io", "cdc/coredgeio/etcd"},
	}
	for _, c := range cases {
		r, err := oci.ParseRef(c.in)
		if err != nil {
			t.Fatalf("ParseRef(%q): %v", c.in, err)
		}
		got := normalizeDockerLibrary(r)
		if got.Registry != c.wantReg || got.Repo != c.wantRepo {
			t.Errorf("normalizeDockerLibrary(%q) = %s/%s; want %s/%s", c.in, got.Registry, got.Repo, c.wantReg, c.wantRepo)
		}
	}
}

// TestRunMetricsServerTagRequired pins that a WithMetricsServer mirror with no
// tag fails fast, BEFORE any registry I/O (K8sVersion is a real pinned version so
// bundle.ControlPlaneImages succeeds; the empty-tag check runs before the network
// loop) — catches a regression that would silently mirror nothing / hang dialing
// a bogus registry instead of erroring immediately.
func TestRunMetricsServerTagRequired(t *testing.T) {
	err := Run(Options{
		K8sVersion:        "1.35.6",
		To:                "unreachable.invalid:5000",
		WithMetricsServer: true,
		MetricsServerVer:  "3.13.0",
		// MetricsServerTag intentionally empty
	})
	if err == nil || !strings.Contains(err.Error(), "MetricsServerTag") {
		t.Fatalf("Run() with empty MetricsServerTag = %v; want an error naming MetricsServerTag", err)
	}
}

// TestCoredgeHelmBase pins the image-registry -> helm-chart-repo mapping the Calico
// chart mirror relies on. The default (no --from) source is docker.io/coredgeio, whose
// sibling helm repo is docker.io/coredgehelm — so a plain `bundle create --cni calico`
// mirrors the tigera-operator chart from the public Coredge helm repo. A --from CKP
// registry maps the same way, keeping any project prefix (cdc).
func TestCoredgeHelmBase(t *testing.T) {
	cases := []struct{ in, want string }{
		{"docker.io/coredgeio", "docker.io/coredgehelm"},                             // default source (no --from)
		{"registry.coredge.io/cdc/coredgeio", "registry.coredge.io/cdc/coredgehelm"}, // --from CKP
		{"myreg:5000/coredgeio", "myreg:5000/coredgehelm"},                           // local/private
		{"docker.io/coredgeio/", "docker.io/coredgehelm"},                            // trailing slash tolerated
	}
	for _, c := range cases {
		if got := coredgeHelmBase(c.in); got != c.want {
			t.Errorf("coredgeHelmBase(%q) = %q; want %q", c.in, got, c.want)
		}
	}
}
