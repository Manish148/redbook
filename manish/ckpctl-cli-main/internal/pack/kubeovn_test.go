package pack

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

// TestExtractImageRefs pins the image-discovery regex against a realistic
// excerpt of `helm template kube-ovn/kube-ovn` output (captured 2026-08-09):
// repeated image: lines (one per container) must dedupe to the underlying
// image set, and non-image YAML (a bare "image:" schema description field with
// no ref) must not produce a false match.
func TestExtractImageRefs(t *testing.T) {
	manifest := `
data:
  image: docker.io/kubeovn/vpc-nat-gateway:v1.16.2
---
              image:
                description: |-
                  some CRD schema field named "image", not an image ref
      - name: hostpath-init
        image: docker.io/kubeovn/kube-ovn:v1.16.2
        imagePullPolicy: IfNotPresent
      - name: install-cni
        image: docker.io/kubeovn/kube-ovn:v1.16.2
        imagePullPolicy: IfNotPresent
      - name: cni-server
        image: docker.io/kubeovn/kube-ovn:v1.16.2
        imagePullPolicy: IfNotPresent
`
	got := extractImageRefs(manifest)
	want := []string{"docker.io/kubeovn/kube-ovn:v1.16.2", "docker.io/kubeovn/vpc-nat-gateway:v1.16.2"}
	if len(got) != len(want) {
		t.Fatalf("extractImageRefs() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("extractImageRefs()[%d] = %q, want %q (full: %v)", i, got[i], want[i], got)
		}
	}
}

// TestExtractImageRefsEmpty pins the empty case (used by fetchKubeOVNChart to
// fail loudly instead of silently shipping a bundle with zero Kube-OVN images).
func TestExtractImageRefsEmpty(t *testing.T) {
	if got := extractImageRefs("kind: Namespace\nmetadata:\n  name: kube-system\n"); len(got) != 0 {
		t.Errorf("extractImageRefs(no images) = %v, want empty", got)
	}
}

// TestShouldFetchKubeOVN pins the auto-fetch gate: it must run ONLY for
// --cni kubeovn, and MUST be skippable — a bake box with no network to
// kubeovn.github.io has no other way to use the documented --charts/--images
// fallback. (A --charts chart of the operator's own Kube-OVN build is a
// SEPARATE case, handled by findKubeOVNChart below, not this gate — this
// function alone doesn't know whether one is already staged.)
func TestShouldFetchKubeOVN(t *testing.T) {
	cases := []struct {
		cni  string
		skip bool
		want bool
	}{
		{"kubeovn", false, true},
		{"kubeovn", true, false},
		{"calico", false, false},
		{"calico", true, false},
		{"none", false, false},
	}
	for _, c := range cases {
		if got := shouldFetchKubeOVN(c.cni, c.skip); got != c.want {
			t.Errorf("shouldFetchKubeOVN(%q, %v) = %v, want %v", c.cni, c.skip, got, c.want)
		}
	}
}

// writeTestChart builds a real, minimal gzipped-tar Helm chart at dir/filename
// with the given Chart.yaml name/version fields — the same shape a real
// `helm pull`/`helm package` output has (<name>/Chart.yaml at the tar root).
// chartInternalName lets a test deliberately mismatch it against filename,
// which is the exact scenario findKubeOVNChart's content-based detection
// exists to handle correctly (an earlier, filename-only version of this
// function could not).
func writeTestChart(t *testing.T, dir, filename, chartInternalName, version string) {
	t.Helper()
	f, err := os.Create(filepath.Join(dir, filename))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()

	content := "name: " + chartInternalName + "\nversion: " + version + "\napiVersion: v2\n"
	hdr := &tar.Header{
		Name: chartInternalName + "/Chart.yaml",
		Mode: 0o644,
		Size: int64(len(content)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
}

// TestFindKubeOVNChart pins the CONTENT-based detection this PR's review
// fixes lean on: detecting an operator-supplied Kube-OVN chart already
// staged via --charts (so the auto-fetch skips itself instead of
// overwriting it or duplicating a manifest entry) and recovering its actual
// version (so the manifest doesn't claim the default version when a
// --no-kubeovn-fetch bake carries a different one) — by reading each .tgz's
// own Chart.yaml, NOT by matching the filename against a kube-ovn-<ver>.tgz
// pattern. An earlier filename-only version of this function missed a
// chart under any other name entirely (e.g. a renamed/repackaged fork),
// letting the auto-fetch silently shadow it instead of skipping — this test
// specifically covers that case (the "mismatched filename" one below).
func TestFindKubeOVNChart(t *testing.T) {
	dir := t.TempDir()
	writeTestChart(t, dir, "metallb-0.15.3.tgz", "metallb", "0.15.3")
	writeTestChart(t, dir, "kube-ovn-v1.16.2.tgz", "kube-ovn", "v1.16.2")
	writeTestChart(t, dir, "my-site-fork.tgz", "kube-ovn", "v1.16.2-hotfix1")

	cases := []struct {
		name        string
		chartNames  []string
		wantName    string
		wantVersion string
		wantFound   bool
	}{
		{"no kube-ovn chart present", []string{"metallb-0.15.3.tgz"}, "", "", false},
		{"conventionally-named chart", []string{"metallb-0.15.3.tgz", "kube-ovn-v1.16.2.tgz"}, "kube-ovn-v1.16.2.tgz", "v1.16.2", true},
		{"mismatched filename — content still detected", []string{"my-site-fork.tgz"}, "my-site-fork.tgz", "v1.16.2-hotfix1", true},
		{"empty list", nil, "", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotName, gotVersion, gotFound := findKubeOVNChart(dir, c.chartNames)
			if gotName != c.wantName || gotVersion != c.wantVersion || gotFound != c.wantFound {
				t.Errorf("findKubeOVNChart(%v) = (%q, %q, %v), want (%q, %q, %v)",
					c.chartNames, gotName, gotVersion, gotFound, c.wantName, c.wantVersion, c.wantFound)
			}
		})
	}
}

// TestFindKubeOVNChartSkipsUnparseable pins that a chart which fails to
// parse (corrupt archive, missing Chart.yaml) is treated as "not a Kube-OVN
// chart" rather than aborting the whole bake — a malformed OTHER --charts
// entry shouldn't block Kube-OVN detection.
func TestFindKubeOVNChartSkipsUnparseable(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "garbage.tgz"), []byte("not a real tgz"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeTestChart(t, dir, "kube-ovn-v1.16.2.tgz", "kube-ovn", "v1.16.2")

	name, version, found := findKubeOVNChart(dir, []string{"garbage.tgz", "kube-ovn-v1.16.2.tgz"})
	if !found || name != "kube-ovn-v1.16.2.tgz" || version != "v1.16.2" {
		t.Errorf("findKubeOVNChart with a corrupt entry present = (%q, %q, %v), want (\"kube-ovn-v1.16.2.tgz\", \"v1.16.2\", true)", name, version, found)
	}
}

// TestChartYAMLField pins the minimal line-anchored scalar extraction —
// deliberately not a real YAML parser (stdlib-only project) — against
// realistic Chart.yaml shapes: quoted values, extra whitespace, and fields
// that must NOT match (indented / not top-level).
func TestChartYAMLField(t *testing.T) {
	yamlText := "apiVersion: v2\nname: kube-ovn\nversion: \"1.16.2\"\ndescription: |-\n  some text with a version: 9.9.9 line inside it\n  name: not-a-real-field\n"
	if got := chartYAMLField(yamlText, "name"); got != "kube-ovn" {
		t.Errorf("chartYAMLField(name) = %q, want kube-ovn", got)
	}
	if got := chartYAMLField(yamlText, "version"); got != "1.16.2" {
		t.Errorf("chartYAMLField(version) = %q, want 1.16.2 (quotes stripped)", got)
	}
	if got := chartYAMLField(yamlText, "nonexistent"); got != "" {
		t.Errorf("chartYAMLField(nonexistent) = %q, want empty", got)
	}
}

// TestDecideKubeOVNAction pins the FULL decision matrix — this exact
// composition (not shouldFetchKubeOVN or findKubeOVNChart alone) is where
// three successive review rounds found real bugs (auto-fetch overwriting a
// supplied chart, the manifest recording the wrong version when the fetch
// was skipped), so every combination is covered directly rather than left
// to be exercised only via the untestable full Create().
func TestDecideKubeOVNAction(t *testing.T) {
	cases := []struct {
		name             string
		cni              string
		skipFetch        bool
		alreadyHaveChart bool
		want             kubeOVNAction
	}{
		{"not kubeovn at all", "calico", false, false, kubeOVNNoop},
		{"not kubeovn, even with a stray chart present", "calico", false, true, kubeOVNNoop},
		{"fetch enabled, nothing staged -> fetch", "kubeovn", false, false, kubeOVNFetch},
		{"fetch enabled, chart already staged -> skip fetch, use existing", "kubeovn", false, true, kubeOVNSkipUseExisting},
		{"fetch disabled, chart staged -> use existing", "kubeovn", true, true, kubeOVNUseExisting},
		{"fetch disabled, nothing staged -> warn", "kubeovn", true, false, kubeOVNWarnMissing},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := decideKubeOVNAction(c.cni, c.skipFetch, c.alreadyHaveChart); got != c.want {
				t.Errorf("decideKubeOVNAction(%q, skip=%v, haveChart=%v) = %v, want %v", c.cni, c.skipFetch, c.alreadyHaveChart, got, c.want)
			}
		})
	}
}
