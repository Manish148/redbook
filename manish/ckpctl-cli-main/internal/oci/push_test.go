package oci

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// mockReg is a minimal in-memory OCI registry: enough of the v2 API to serve an
// image (src) and accept a push (dst), so Copy can be exercised end-to-end with
// no network and no docker.
type mockReg struct {
	blobs     map[string][]byte
	manifests map[string][]byte
	mts       map[string]string
	up        map[string][]byte // upload session -> accumulated (monolithic)
	nextUp    int
}

func newMockReg() *mockReg {
	return &mockReg{blobs: map[string][]byte{}, manifests: map[string][]byte{}, mts: map[string]string{}, up: map[string][]byte{}}
}

func digestOf(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func (m *mockReg) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/v2/" || p == "/v2":
			w.WriteHeader(200)
		case strings.Contains(p, "/blobs/uploads/"):
			if r.Method == http.MethodPost {
				m.nextUp++
				id := fmt.Sprintf("u%d", m.nextUp)
				w.Header().Set("Location", "/v2/upload/"+id)
				w.WriteHeader(http.StatusAccepted)
			}
		case strings.HasPrefix(p, "/v2/upload/"): // monolithic PUT with ?digest=
			if r.Method == http.MethodPut {
				body, _ := io.ReadAll(r.Body)
				dig := r.URL.Query().Get("digest")
				m.blobs[dig] = body
				w.WriteHeader(http.StatusCreated)
			}
		case strings.Contains(p, "/blobs/"):
			dig := p[strings.LastIndex(p, "/")+1:]
			b, ok := m.blobs[dig]
			if !ok {
				w.WriteHeader(404)
				return
			}
			if r.Method == http.MethodHead {
				w.Header().Set("Content-Length", fmt.Sprint(len(b)))
				w.WriteHeader(200)
				return
			}
			w.Write(b)
		case strings.Contains(p, "/manifests/"):
			ref := p[strings.LastIndex(p, "/")+1:]
			if r.Method == http.MethodPut {
				body, _ := io.ReadAll(r.Body)
				m.manifests[ref] = body
				m.mts[ref] = r.Header.Get("Content-Type")
				w.WriteHeader(http.StatusCreated)
				return
			}
			b, ok := m.manifests[ref]
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("Content-Type", m.mts[ref])
			w.Write(b)
		default:
			w.WriteHeader(404)
		}
	})
}

func host(url string) string { return strings.TrimPrefix(url, "http://") }

// TestLiveCopyPause copies the real (tiny, ~318kB) pause image from
// docker.io/coredgeio into an in-process registry: validates real upstream pull
// (token + index resolution + blobs) composing with the push protocol. Network
// test; run with CKP_LIVE=1.
func TestLiveCopyPause(t *testing.T) {
	if os.Getenv("CKP_LIVE") == "" {
		t.Skip("set CKP_LIVE=1 to run the live copy test")
	}
	dst := newMockReg()
	dsrv := httptest.NewServer(dst.handler())
	defer dsrv.Close()

	sc := New(Creds{}) // https + token for docker.io
	dc := NewWithOptions(Options{Plain: true})
	srcRef, _ := ParseRef("docker.io/coredgeio/pause:3.10.1")
	dstRef, _ := ParseRef(host(dsrv.URL) + "/coredgeio/pause:3.10.1")

	if err := Copy(sc, srcRef, dc, dstRef); err != nil {
		t.Fatalf("live Copy: %v", err)
	}
	if len(dst.manifests["3.10.1"]) == 0 {
		t.Fatalf("manifest not pushed")
	}
	if len(dst.blobs) < 2 { // config + at least one layer
		t.Fatalf("expected >=2 blobs pushed, got %d", len(dst.blobs))
	}
	t.Logf("pushed pause: manifest %d bytes, %d blobs", len(dst.manifests["3.10.1"]), len(dst.blobs))
}

func TestCopyImage(t *testing.T) {
	// Build a synthetic image in the src registry: config blob + 1 layer + manifest.
	src := newMockReg()
	config := []byte(`{"architecture":"amd64","os":"linux"}`)
	layer := []byte("not-really-a-tar-but-bytes-are-copied-verbatim")
	cfgDig, layDig := digestOf(config), digestOf(layer)
	src.blobs[cfgDig] = config
	src.blobs[layDig] = layer
	man := manifest{
		MediaType: mtDockerManifest,
		Config:    descriptor{MediaType: "application/vnd.docker.container.image.v1+json", Digest: cfgDig, Size: int64(len(config))},
		Layers:    []descriptor{{MediaType: "application/vnd.docker.image.rootfs.diff.tar.gzip", Digest: layDig, Size: int64(len(layer))}},
	}
	manBytes, _ := json.Marshal(man)
	src.manifests["v1.0"] = manBytes
	src.mts["v1.0"] = mtDockerManifest

	dst := newMockReg()
	ssrv := httptest.NewServer(src.handler())
	defer ssrv.Close()
	dsrv := httptest.NewServer(dst.handler())
	defer dsrv.Close()

	sc := NewWithOptions(Options{Plain: true})
	dc := NewWithOptions(Options{Plain: true})
	srcRef, _ := ParseRef(host(ssrv.URL) + "/coredgeio/demo:v1.0")
	dstRef, _ := ParseRef(host(dsrv.URL) + "/local/demo:v1.0")

	if err := Copy(sc, srcRef, dc, dstRef); err != nil {
		t.Fatalf("Copy: %v", err)
	}

	// dst must now hold both blobs (by digest) and the manifest.
	if string(dst.blobs[cfgDig]) != string(config) {
		t.Errorf("config blob not copied")
	}
	if string(dst.blobs[layDig]) != string(layer) {
		t.Errorf("layer blob not copied")
	}
	if string(dst.manifests["v1.0"]) != string(manBytes) {
		t.Errorf("manifest not copied verbatim")
	}

	// Re-copy must be a no-op-ish success (blobs already exist -> skipped).
	if err := Copy(sc, srcRef, dc, dstRef); err != nil {
		t.Fatalf("idempotent Copy: %v", err)
	}
}

// TestResolveManifestMediaType covers how a manifest's re-PUT Content-Type is
// decided — in particular the Helm-chart case (no embedded mediaType, non-image
// config) that must NOT be defaulted to the Docker schema2 type (which the
// registry rejects as MANIFEST_INVALID).
func TestResolveManifestMediaType(t *testing.T) {
	cases := []struct {
		name   string
		m      manifest
		header string
		want   string
	}{
		{
			name:   "helm chart: empty embedded, OCI header",
			m:      manifest{Config: descriptor{MediaType: "application/vnd.cncf.helm.config.v1+json"}},
			header: "application/vnd.oci.image.manifest.v1+json",
			want:   mtOCIManifest,
		},
		{
			name:   "helm chart: empty embedded, junk header -> infer OCI from cncf config",
			m:      manifest{Config: descriptor{MediaType: "application/vnd.cncf.helm.config.v1+json"}},
			header: "application/json",
			want:   mtOCIManifest,
		},
		{
			name:   "docker image: embedded wins",
			m:      manifest{MediaType: mtDockerManifest, Config: descriptor{MediaType: "application/vnd.docker.container.image.v1+json"}},
			header: "application/json",
			want:   mtDockerManifest,
		},
		{
			name:   "oci image: embedded wins over header",
			m:      manifest{MediaType: mtOCIManifest, Config: descriptor{MediaType: "application/vnd.oci.image.config.v1+json"}},
			header: mtDockerManifest,
			want:   mtOCIManifest,
		},
		{
			name:   "header with charset is trimmed",
			m:      manifest{},
			header: "application/vnd.docker.distribution.manifest.v2+json; charset=utf-8",
			want:   mtDockerManifest,
		},
		{
			name:   "no embedded, no header, docker config -> docker default",
			m:      manifest{Config: descriptor{MediaType: "application/vnd.docker.container.image.v1+json"}},
			header: "",
			want:   mtDockerManifest,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveManifestMediaType(tc.m, tc.header); got != tc.want {
				t.Fatalf("resolveManifestMediaType = %q, want %q", got, tc.want)
			}
		})
	}
}
