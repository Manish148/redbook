package oci

import (
	"os"
	"testing"
)

// TestLivePullManifest hits Docker Hub for the real CKP bundle manifest. Network
// test: run with CKP_LIVE=1 (skipped otherwise so the normal suite stays hermetic).
func TestLivePullManifest(t *testing.T) {
	if os.Getenv("CKP_LIVE") == "" {
		t.Skip("set CKP_LIVE=1 to run the live Docker Hub pull test")
	}
	ref, err := ParseRef("docker.io/coredgeio/byoh-bundle-ubuntu_20.04.1_x86-64_k8s:v1.34.3")
	if err != nil {
		t.Fatal(err)
	}
	if ref.Registry != "docker.io" || ref.apiHost() != "registry-1.docker.io" {
		t.Fatalf("bad ref parse: %+v (apiHost %s)", ref, ref.apiHost())
	}
	c := New(Creds{})
	m, _, err := c.fetchManifest(ref)
	if err != nil {
		t.Fatalf("fetchManifest: %v", err)
	}
	if len(m.Layers) == 0 {
		t.Fatalf("expected layers, got none (manifest mediaType=%s)", m.MediaType)
	}
	var total int64
	for i, l := range m.Layers {
		t.Logf("layer[%d] %s %d bytes", i, l.MediaType, l.Size)
		total += l.Size
	}
	t.Logf("config=%s, %d layers, ~%d MB total", m.Config.MediaType, len(m.Layers), total/(1024*1024))
}
