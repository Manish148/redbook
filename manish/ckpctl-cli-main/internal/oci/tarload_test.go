package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// writeTar builds a tar file on disk from name->content pairs (order preserved).
func writeTar(t *testing.T, files [][2]string) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f[1])); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	p := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func gzipped(t *testing.T, b []byte) string {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	gw.Write(b)
	gw.Close()
	return buf.String()
}

// legacySaveTar fabricates a legacy `docker save` archive: manifest.json +
// config json + one plain-tar layer + one gzipped layer.
func legacySaveTar(t *testing.T, repoTag string) (path string, cfg, l1, l2 string) {
	t.Helper()
	cfg = `{"architecture":"amd64","os":"linux"}`
	l1 = "plain-layer-bytes"
	l2 = gzipped(t, []byte("gzipped-layer-bytes"))
	man := `[{"Config":"abc.json","RepoTags":["` + repoTag + `"],"Layers":["l1/layer.tar","l2/layer.tar"]}]`
	return writeTar(t, [][2]string{
		{"abc.json", cfg},
		{"l1/layer.tar", l1},
		{"l2/layer.tar", l2},
		{"manifest.json", man},
	}), cfg, l1, l2
}

// ociLayoutTar fabricates a modern `docker save` archive: index.json +
// blobs/sha256/* + the compat manifest.json.
func ociLayoutTar(t *testing.T, repoTag string) (path string, manifestRaw string) {
	t.Helper()
	cfg := `{"architecture":"amd64","os":"linux"}`
	layer := "oci-layer-bytes"
	m := map[string]any{
		"schemaVersion": 2,
		"mediaType":     mtOCIManifest,
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digestOf([]byte(cfg)), "size": len(cfg)},
		"layers":        []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digestOf([]byte(layer)), "size": len(layer)}},
	}
	mb, _ := json.Marshal(m)
	idx := map[string]any{
		"schemaVersion": 2,
		"mediaType":     mtOCIIndex,
		"manifests": []any{map[string]any{
			"mediaType": mtOCIManifest, "digest": digestOf(mb), "size": len(mb),
			"annotations": map[string]string{"io.containerd.image.name": repoTag},
		}},
	}
	ib, _ := json.Marshal(idx)
	hex := func(d string) string { return d[len("sha256:"):] }
	return writeTar(t, [][2]string{
		{"index.json", string(ib)},
		{"oci-layout", `{"imageLayoutVersion":"1.0.0"}`},
		{"blobs/sha256/" + hex(digestOf([]byte(cfg))), cfg},
		{"blobs/sha256/" + hex(digestOf([]byte(layer))), layer},
		{"blobs/sha256/" + hex(digestOf(mb)), string(mb)},
		{"manifest.json", `[{"Config":"blobs/sha256/` + hex(digestOf([]byte(cfg))) + `","RepoTags":["` + repoTag + `"],"Layers":["blobs/sha256/` + hex(digestOf([]byte(layer))) + `"]}]`},
	}), string(mb)
}

func TestPushTarLegacy(t *testing.T) {
	// The recorded repo tag carries a registry host — it must be dropped: the
	// tag names the image, the destination registry says where it goes.
	path, cfg, l1, l2 := legacySaveTar(t, "ckp-repo.internal:5000/kubevirt/virt-controller:v1.8.0-ismp-v5")
	reg := newMockReg()
	srv := httptest.NewServer(reg.handler())
	defer srv.Close()

	got, err := PushTar(path, NewWithOptions(Options{Plain: true}), Ref{Registry: host(srv.URL)})
	if err != nil {
		t.Fatal(err)
	}
	if got.Repo != "kubevirt/virt-controller" || got.Tag != "v1.8.0-ismp-v5" {
		t.Fatalf("ref = %s/%s:%s, want kubevirt/virt-controller:v1.8.0-ismp-v5", got.Registry, got.Repo, got.Tag)
	}
	for _, b := range []string{cfg, l1, l2} {
		if _, ok := reg.blobs[digestOf([]byte(b))]; !ok {
			t.Fatalf("blob %s not pushed", digestOf([]byte(b)))
		}
	}
	raw, ok := reg.manifests["v1.8.0-ismp-v5"]
	if !ok {
		t.Fatal("manifest not pushed under the tag")
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.Config.Digest != digestOf([]byte(cfg)) {
		t.Fatalf("config digest %s, want %s", m.Config.Digest, digestOf([]byte(cfg)))
	}
	if len(m.Layers) != 2 {
		t.Fatalf("layers = %d, want 2", len(m.Layers))
	}
	if m.Layers[0].MediaType != "application/vnd.oci.image.layer.v1.tar" {
		t.Fatalf("plain layer mediaType = %s", m.Layers[0].MediaType)
	}
	if m.Layers[1].MediaType != "application/vnd.oci.image.layer.v1.tar+gzip" {
		t.Fatalf("gzip layer mediaType = %s", m.Layers[1].MediaType)
	}
	if reg.mts["v1.8.0-ismp-v5"] != mtOCIManifest {
		t.Fatalf("manifest content-type = %s", reg.mts["v1.8.0-ismp-v5"])
	}
}

func TestPushTarOCILayoutPreservesManifest(t *testing.T) {
	path, wantManifest := ociLayoutTar(t, "quay.io/kubevirt/virt-controller:v1.8.0")
	reg := newMockReg()
	srv := httptest.NewServer(reg.handler())
	defer srv.Close()

	got, err := PushTar(path, NewWithOptions(Options{Plain: true}), Ref{Registry: host(srv.URL)})
	if err != nil {
		t.Fatal(err)
	}
	if got.Repo != "kubevirt/virt-controller" || got.Tag != "v1.8.0" {
		t.Fatalf("ref = %s:%s", got.Repo, got.Tag)
	}
	// Digest preservation: the manifest bytes inside the archive are re-PUT
	// verbatim, so the pushed image keeps the digest it was built with.
	if string(reg.manifests["v1.8.0"]) != wantManifest {
		t.Fatalf("manifest bytes changed:\n got %s\nwant %s", reg.manifests["v1.8.0"], wantManifest)
	}
}

func TestPushTarExplicitRefWins(t *testing.T) {
	path, _, _, _ := legacySaveTar(t, "something/else:old")
	reg := newMockReg()
	srv := httptest.NewServer(reg.handler())
	defer srv.Close()

	got, err := PushTar(path, NewWithOptions(Options{Plain: true}),
		Ref{Registry: host(srv.URL), Repo: "kubevirt/virt-controller", Tag: "v1.8.0-ismp-v5"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Repo != "kubevirt/virt-controller" || got.Tag != "v1.8.0-ismp-v5" {
		t.Fatalf("ref = %s:%s, want the explicit override", got.Repo, got.Tag)
	}
	if _, ok := reg.manifests["v1.8.0-ismp-v5"]; !ok {
		t.Fatal("manifest not pushed under the explicit tag")
	}
}

func TestPushTarRejectsTraversal(t *testing.T) {
	path := writeTar(t, [][2]string{{"../evil", "x"}})
	if _, err := PushTar(path, NewWithOptions(Options{Plain: true}), Ref{Registry: "localhost:1"}); err == nil {
		t.Fatal("expected an error for a path-traversal member")
	}
}

func TestPushTarNotAnImageArchive(t *testing.T) {
	path := writeTar(t, [][2]string{{"README", "hello"}})
	if _, err := PushTar(path, NewWithOptions(Options{Plain: true}), Ref{Registry: "localhost:1"}); err == nil {
		t.Fatal("expected an error for a non-image tarball")
	}
}

func TestPushTarCorruptBlobDetected(t *testing.T) {
	// OCI layout whose layer blob content does not match its digest path.
	cfg := `{"os":"linux"}`
	layer := "layer-bytes"
	m := map[string]any{
		"schemaVersion": 2, "mediaType": mtOCIManifest,
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digestOf([]byte(cfg)), "size": len(cfg)},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digestOf([]byte(layer)), "size": len(layer)}},
	}
	mb, _ := json.Marshal(m)
	idx := map[string]any{"schemaVersion": 2, "manifests": []any{map[string]any{"mediaType": mtOCIManifest, "digest": digestOf(mb), "size": len(mb)}}}
	ib, _ := json.Marshal(idx)
	hex := func(d string) string { return d[len("sha256:"):] }
	path := writeTar(t, [][2]string{
		{"index.json", string(ib)},
		{"blobs/sha256/" + hex(digestOf([]byte(cfg))), cfg},
		{"blobs/sha256/" + hex(digestOf([]byte(layer))), "TAMPERED"},
		{"blobs/sha256/" + hex(digestOf(mb)), string(mb)},
	})
	reg := newMockReg()
	srv := httptest.NewServer(reg.handler())
	defer srv.Close()
	_, err := PushTar(path, NewWithOptions(Options{Plain: true}),
		Ref{Registry: host(srv.URL), Repo: "a/b", Tag: "t"})
	if err == nil {
		t.Fatal("expected a digest-mismatch error for the tampered blob")
	}
}
