package addon

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

func TestImgRedirect(t *testing.T) {
	off := renderCtx{offline: true, localHost: "reg.local:5000"}
	on := renderCtx{offline: false}

	cases := []struct {
		in, want string
	}{
		// host swapped, upstream path preserved
		{"quay.io/ceph/ceph:v19.2.4", "reg.local:5000/ceph/ceph:v19.2.4"},
		{"registry.k8s.io/sig-storage/csi-provisioner", "reg.local:5000/sig-storage/csi-provisioner"},
		// a BARE registry host (redirect prefix) is swapped wholesale, never appended
		{"registry.k8s.io", "reg.local:5000"},
		{"quay.io", "reg.local:5000"},
		// a bare image name (docker library style) is appended
		{"busybox", "reg.local:5000/busybox"},
	}
	for _, c := range cases {
		if got := off.Img(c.in); got != c.want {
			t.Errorf("offline Img(%q) = %q, want %q", c.in, got, c.want)
		}
		if got := on.Img(c.in); got != c.in {
			t.Errorf("online Img(%q) = %q, want unchanged", c.in, got)
		}
	}
}

func TestRedirectManifestImagesBareHost(t *testing.T) {
	manifest := "image: registry.k8s.io/sig-storage/snapshot-controller:v8.4.0\n"
	got := redirectManifestImages(manifest, "registry.k8s.io", regCtx{Offline: true, ImageReg: "reg.local:5000"})
	want := "image: reg.local:5000/sig-storage/snapshot-controller:v8.4.0\n"
	if got != want {
		t.Errorf("redirect = %q, want %q", got, want)
	}
	if strings.Contains(got, "reg.local:5000/registry.k8s.io") {
		t.Error("bare-host prefix was appended instead of swapped")
	}
}

// TestDeleteRefusal pins the RefuseDeleteIfExists contract: empty check
// output means the delete proceeds (nil), any non-whitespace output means
// refuse — added after a live-cluster review (PR #71) found `addon delete
// multus` silently destroying every NetworkAttachmentDefinition cluster-wide.
func TestDeleteRefusal(t *testing.T) {
	if err := deleteRefusal("multus", ""); err != nil {
		t.Errorf("empty check output should not refuse, got %v", err)
	}
	if err := deleteRefusal("multus", "   \n  "); err != nil {
		t.Errorf("whitespace-only check output should not refuse, got %v", err)
	}
	err := deleteRefusal("multus", "kube-system  my-nad  2026-08-19T00:00:00Z")
	if err == nil {
		t.Fatal("non-empty check output should refuse, got nil")
	}
	if !strings.Contains(err.Error(), "multus") || !strings.Contains(err.Error(), "--force") {
		t.Errorf("refusal error should name the add-on and mention --force, got %q", err.Error())
	}
}

func TestErrTail(t *testing.T) {
	// helm puts progress first and the real error last — errTail must keep the
	// last lines (the cause), unlike firstLine which hid it behind "Pulled: ...".
	var b []byte
	for i := 0; i < 30; i++ {
		b = append(b, []byte("Pulled: reg/chart:1.0\n")...)
	}
	in := string(b) + "Error: Service \"keycloak\" is invalid: nodePort forbidden\n"
	got := errTail(in)
	if !strings.Contains(got, "nodePort forbidden") {
		t.Fatalf("errTail dropped the real error: %q", got)
	}
	if n := strings.Count(got, "\n"); n > 15 {
		t.Fatalf("errTail returned too many lines: %d", n)
	}
	if got2 := errTail("single line"); got2 != "single line" {
		t.Fatalf("errTail(single) = %q", got2)
	}
}

// TestSpecVersionResolution proves the k8s-minor auto-selection (cinder's
// VersionByK8s, mirroring the ansible cinder_csi_version logic): override wins,
// mapped minors resolve, unmapped minors fall back to the pinned default.
func TestSpecVersionResolution(t *testing.T) {
	cinder := Registry["cinder-csi"]
	cases := []struct{ override, k8s, want string }{
		{"", "1.35.1-00", "2.35.0"},
		{"", "1.35.1", "2.35.0"},
		{"", "1.34.3", "2.34.1"},
		{"", "1.33.7", "2.33.1"},
		{"", "1.28.3", "2.33.1"},
		{"", "1.36.0", "2.35.0"},       // unmapped future minor -> pinned default
		{"", "", "2.35.0"},             // unknown k8s (standalone install) -> pinned default
		{"2.31.2", "1.35.1", "2.31.2"}, // explicit --addon-version always wins
	}
	for _, c := range cases {
		if got := specVersion(cinder, c.override, c.k8s); got != c.want {
			t.Errorf("specVersion(override=%q, k8s=%q) = %q, want %q", c.override, c.k8s, got, c.want)
		}
	}
	if got := k8sMinor("1.35.1-00"); got != "1.35" {
		t.Errorf("k8sMinor(1.35.1-00) = %q", got)
	}
	if got := k8sMinor("junk"); got != "" {
		t.Errorf("k8sMinor(junk) = %q, want empty", got)
	}
}

// TestCinderValuesPerVersion proves the sidecar/plugin tags track the RESOLVED
// chart version exactly like the ansible template's conditionals.
func TestCinderValuesPerVersion(t *testing.T) {
	cfg := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: true}
	rc := resolve(cfg)
	cases := []struct {
		chartVer string
		want     []string
	}{
		{"2.33.1", []string{"v4.7.0", "v5.1.0", "v8.1.0", "v1.12.0", "v2.14.0", "v2.12.0", "v1.33.1"}},
		{"2.34.1", []string{"v4.10.0", "v5.3.0", "v8.3.0", "v1.14.0", "v2.17.0", "v2.15.0", "v1.34.1"}},
		{"2.35.0", []string{"v4.10.0", "v5.3.0", "v8.4.0", "v1.14.0", "v2.17.0", "v2.15.0", "v1.35.0"}},
	}
	for _, c := range cases {
		rendered, err := renderTemplate("cinder-csi", cinderCSIValues, cfg, rc, Options{Version: c.chartVer})
		if err != nil {
			t.Fatalf("render cinder values @%s: %v", c.chartVer, err)
		}
		for _, w := range c.want {
			if !strings.Contains(rendered, w) {
				t.Errorf("chart %s: missing tag %s in:\n%s", c.chartVer, w, rendered)
			}
		}
		// UPSTREAM images only — coredgeio has no cinder-csi-plugin repo at all
		// (live ImagePullBackOff, 2026-07-13).
		if !strings.Contains(rendered, "registry.k8s.io/provider-os/cinder-csi-plugin") || strings.Contains(rendered, "coredgeio") {
			t.Errorf("chart %s: cinder must use upstream registry.k8s.io images, never coredgeio:\n%s", c.chartVer, rendered)
		}
	}
}

// TestMetricsServerVersionMatchesBundleMirror guards against the two metrics-server
// version pins drifting apart: the online addon install (this catalog entry) and the
// offline bundle mirror (internal/pack -> internal/mirror, gated by
// model.DefaultMetricsServerChartVersion) must request the SAME chart version, or an
// airgapped `bundle install` stages a chart the online-authored addon.go can't find
// (or vice versa).
func TestMetricsServerVersionMatchesBundleMirror(t *testing.T) {
	if got := Registry["metrics-server"].Version; got != model.DefaultMetricsServerChartVersion {
		t.Errorf("metrics-server catalog Version = %q, want model.DefaultMetricsServerChartVersion %q", got, model.DefaultMetricsServerChartVersion)
	}
	if !strings.Contains(metricsServerValues, "tag: "+model.DefaultMetricsServerImageTag) {
		t.Errorf("metricsServerValues image tag out of sync with model.DefaultMetricsServerImageTag %q:\n%s", model.DefaultMetricsServerImageTag, metricsServerValues)
	}
}

// TestParityCatalogRegistered pins the catalog entries added for k8s-ansible
// parity and the shape that makes each work.
func TestParityCatalogRegistered(t *testing.T) {
	for _, name := range []string{"ingress-nginx", "metrics-server", "cert-manager", "snapshot-controller"} {
		if _, ok := Registry[name]; !ok {
			t.Errorf("catalog entry %q missing", name)
		}
	}
	sc := Registry["snapshot-controller"]
	if sc.Chart != "" || len(sc.Manifests) != 5 {
		t.Errorf("snapshot-controller must be manifest-mode with 5 manifests, got chart=%q manifests=%d", sc.Chart, len(sc.Manifests))
	}
	if ing := Registry["ingress-nginx"]; ing.UpstreamHelmRepo == "" {
		t.Error("ingress-nginx must be an UPSTREAM chart (community ingress-nginx), not coredgehelm")
	}
}

// TestIngressNginxValuesOffline proves the controller image registry host-swaps
// to the local mirror offline and the multi-arch digest pin is dropped.
func TestIngressNginxValuesOffline(t *testing.T) {
	offline := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: false, Registry: "registry.local:5000"}
	rendered, err := renderTemplate("ingress-nginx", ingressNginxValues, offline, resolve(offline), Options{})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(rendered, "registry: registry.local:5000") {
		t.Errorf("expected local registry offline, got:\n%s", rendered)
	}
	if !strings.Contains(rendered, `digest: ""`) {
		t.Errorf("expected digest cleared, got:\n%s", rendered)
	}
}

// TestProtectedNamespace pins the namespaces `addon delete` must never remove
// (nfs-csi, metrics-server and snapshot-controller install INTO kube-system).
func TestProtectedNamespace(t *testing.T) {
	for _, ns := range []string{"kube-system", "kube-public", "kube-node-lease", "default"} {
		if !protectedNamespace(ns) {
			t.Errorf("%s must be protected", ns)
		}
	}
	for _, ns := range []string{"cinder", "ingress-nginx", "rook-ceph", "cert-manager"} {
		if protectedNamespace(ns) {
			t.Errorf("%s must NOT be protected", ns)
		}
	}
}

// TestOpenebsValuesUpstreamImages pins the openebs image sourcing: UPSTREAM
// openebs/… images (docker.io/coredgeio hosts none of them — live
// ImagePullBackOff), host-swapped offline; lvm/zfs/mayastor engines off
// (hostpath-only contract); pre-upgrade hook uses the chart's `repo` key and
// the relocated bitnamilegacy/kubectl (bitnami/kubectl was purged).
func TestOpenebsValuesUpstreamImages(t *testing.T) {
	online := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: true}
	rendered, err := renderTemplate("openebs", openebsValues, online, resolve(online), Options{})
	if err != nil {
		t.Fatalf("render online: %v", err)
	}
	for _, want := range []string{"registry: docker.io/", "repository: openebs/provisioner-localpv", "openebs/linux-utils", "repo: bitnamilegacy/kubectl", "lvm:"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("online values missing %q in:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "coredgeio") {
		t.Errorf("openebs must not reference coredgeio (images not hosted there):\n%s", rendered)
	}

	offline := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: false, Registry: "registry.local:5000"}
	rendered, err = renderTemplate("openebs", openebsValues, offline, resolve(offline), Options{})
	if err != nil {
		t.Fatalf("render offline: %v", err)
	}
	if !strings.Contains(rendered, "registry: registry.local:5000/") {
		t.Errorf("offline values must host-swap to the local registry:\n%s", rendered)
	}
}

// TestNfsCSIValuesUpstreamImages pins the nfs-csi image sourcing: UPSTREAM
// registry.k8s.io/sig-storage/… images (docker.io/coredgeio hosts none of them
// — live ImagePullBackOff on every one of nfsplugin/csi-provisioner/
// csi-snapshotter/livenessprobe/csi-node-driver-registrar, confirmed against
// the real registries, not assumed), host-swapped offline — same bug class as
// cinder/openebs, just not previously fixed here.
func TestNfsCSIValuesUpstreamImages(t *testing.T) {
	// Options.Version must be the RESOLVED chart version, matching what
	// runHelmRelease actually feeds the template (oRender.Version = version,
	// after specVersion resolves an --addon-version override or the Spec's
	// own default "v4.9.0") — a bare Options{} leaves ChartVersion empty,
	// which no longer matches "v4.9.0" now that the tags are conditional on
	// it (see TestNfsCSIValuesAddonVersionOverrideOmitsTags below for why).
	online := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: true}
	rendered, err := renderTemplate("nfs-csi", nfsCSIValues, online, resolve(online), Options{Version: "v4.9.0"})
	if err != nil {
		t.Fatalf("render online: %v", err)
	}
	for _, want := range []string{
		"baseRepo: registry.k8s.io",
		"repository: registry.k8s.io/sig-storage/nfsplugin",
		"tag: v4.9.0",
		"repository: registry.k8s.io/sig-storage/csi-provisioner",
		"tag: v5.0.2",
		"repository: registry.k8s.io/sig-storage/csi-snapshotter",
		"tag: v8.0.1",
		"repository: registry.k8s.io/sig-storage/livenessprobe",
		"tag: v2.13.1",
		"repository: registry.k8s.io/sig-storage/csi-node-driver-registrar",
		"tag: v2.11.1",
		"repository: registry.k8s.io/sig-storage/snapshot-controller",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("online values missing %q in:\n%s", want, rendered)
		}
	}
	// snapshot-controller and csi-snapshotter both pin v8.0.1 — the loop
	// above's Contains checks can't distinguish "present once" from
	// "present for the right image", so count it explicitly.
	if n := strings.Count(rendered, "tag: v8.0.1"); n != 2 {
		t.Errorf("expected tag: v8.0.1 exactly twice (csiSnapshotter + externalSnapshotter), got %d in:\n%s", n, rendered)
	}
	if strings.Contains(rendered, "coredgeio") {
		t.Errorf("nfs-csi must not reference coredgeio (images not hosted there):\n%s", rendered)
	}

	offline := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: false, Registry: "registry.local:5000"}
	rendered, err = renderTemplate("nfs-csi", nfsCSIValues, offline, resolve(offline), Options{Version: "v4.9.0"})
	if err != nil {
		t.Fatalf("render offline: %v", err)
	}
	if !strings.Contains(rendered, "baseRepo: registry.local:5000") || !strings.Contains(rendered, "repository: registry.local:5000/sig-storage/nfsplugin") {
		t.Errorf("offline values must host-swap to the local registry:\n%s", rendered)
	}
}

// TestNfsCSIValuesAddonVersionOverrideOmitsTags pins the fix for a real gap
// found in review: the tags above are only verified correct for chart
// v4.9.0. `addon install/upgrade nfs-csi --addon-version <other>` resolves
// through specVersion and renders with that other .ChartVersion — forcing
// v4.9.0's tags onto a different chart version would mix it with the wrong
// sidecars. Every tag line must be OMITTED (not present at all) so Helm
// falls through to that other chart's own bundled defaults; repository
// lines (which only control WHERE images come from, not which version)
// must still be present and host-swapped regardless.
func TestNfsCSIValuesAddonVersionOverrideOmitsTags(t *testing.T) {
	online := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: true}
	rendered, err := renderTemplate("nfs-csi", nfsCSIValues, online, resolve(online), Options{Version: "v4.10.0"})
	if err != nil {
		t.Fatalf("render with an overridden chart version: %v", err)
	}
	if strings.Contains(rendered, "tag:") {
		t.Errorf("expected no tag: lines at all for an overridden chart version (v4.9.0's tags must not leak onto it):\n%s", rendered)
	}
	for _, want := range []string{
		"repository: registry.k8s.io/sig-storage/nfsplugin",
		"repository: registry.k8s.io/sig-storage/csi-provisioner",
		"repository: registry.k8s.io/sig-storage/csi-snapshotter",
		"repository: registry.k8s.io/sig-storage/livenessprobe",
		"repository: registry.k8s.io/sig-storage/csi-node-driver-registrar",
		"repository: registry.k8s.io/sig-storage/snapshot-controller",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("repository lines must still render for an overridden chart version, missing %q in:\n%s", want, rendered)
		}
	}
}

// TestMonitoringPrometheusConfigReloaderUpstreamImage pins the fix for a
// live-caught bug (NGCO ticket, 2026-08-20): coredgeio/prometheus-config-
// reloader does not exist (confirmed via the registry API — 401/
// UNAUTHORIZED, same probe method as nfs-csi's sig-storage images), so
// installing monitoring left the prometheus-server pod stuck ImagePullBackOff
// even though its main prometheus container's image was fine — the
// config-reload sidecar runs INSIDE that same pod. Its real home is
// quay.io/prometheus-operator, not coredgeio.
func TestMonitoringPrometheusConfigReloaderUpstreamImage(t *testing.T) {
	online := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: true}
	rendered, err := renderTemplate("monitoring", monitoringValues, online, resolve(online), Options{})
	if err != nil {
		t.Fatalf("render online: %v", err)
	}
	if !strings.Contains(rendered, "repository: quay.io/prometheus-operator/prometheus-config-reloader") {
		t.Errorf("online values must source prometheus-config-reloader from quay.io, not coredgeio:\n%s", rendered)
	}
	if strings.Contains(rendered, "coredgeio/prometheus-config-reloader") {
		t.Errorf("prometheus-config-reloader must not reference coredgeio (image not hosted there):\n%s", rendered)
	}
	// The main prometheus server image DOES exist on coredgeio (confirmed
	// live) and must stay mirrored there — this test guards only the one
	// broken sidecar image, not a wholesale "never coredgeio" rule for this
	// chart the way openebs' test above does.
	if !strings.Contains(rendered, "repository: docker.io/coredgeio/prometheus\n") {
		t.Errorf("expected the main prometheus-server image to stay coredgeio-mirrored:\n%s", rendered)
	}

	offline := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: false, Registry: "registry.local:5000"}
	rendered, err = renderTemplate("monitoring", monitoringValues, offline, resolve(offline), Options{})
	if err != nil {
		t.Fatalf("render offline: %v", err)
	}
	if !strings.Contains(rendered, "repository: registry.local:5000/prometheus-operator/prometheus-config-reloader") {
		t.Errorf("offline values must host-swap prometheus-config-reloader to the local registry, path preserved:\n%s", rendered)
	}
}

// Same class of bug as TestMonitoringPrometheusConfigReloaderUpstreamImage: coredgeio never hosted these three.
func TestMonitoringKubeStateMetricsNodeExporterPromtailUpstreamImages(t *testing.T) {
	online := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: true}
	rendered, err := renderTemplate("monitoring", monitoringValues, online, resolve(online), Options{})
	if err != nil {
		t.Fatalf("render online: %v", err)
	}
	for _, want := range []string{
		"registry: registry.k8s.io\n    repository: kube-state-metrics/kube-state-metrics",
		"registry: quay.io\n    repository: prometheus/node-exporter",
		"registry: docker.io\n    repository: grafana/promtail",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("online values missing %q:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "coredgeio/kube-state-metrics") || strings.Contains(rendered, "coredgeio/node-exporter") || strings.Contains(rendered, "coredgeio/promtail") {
		t.Errorf("kube-state-metrics/node-exporter/promtail must not reference coredgeio (images not hosted there):\n%s", rendered)
	}

	offline := &model.Config{Masters: []model.Node{{Name: "m1"}}, Online: false, Registry: "registry.local:5000"}
	rendered, err = renderTemplate("monitoring", monitoringValues, offline, resolve(offline), Options{})
	if err != nil {
		t.Fatalf("render offline: %v", err)
	}
	for _, want := range []string{
		"registry: registry.local:5000\n    repository: kube-state-metrics/kube-state-metrics",
		"registry: registry.local:5000\n    repository: prometheus/node-exporter",
		"registry: registry.local:5000\n    repository: grafana/promtail",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("offline values must host-swap to the local registry, path preserved, missing %q:\n%s", want, rendered)
		}
	}
}

// Live-caught: with no default StorageClass, grafana/prometheus/loki sit Pending until the 5-minute rollout check times out.
func TestMonitoringPreCheckRequiresDefaultStorageClass(t *testing.T) {
	spec := Registry["monitoring"]
	if !strings.Contains(spec.PreCheck, "grep -q '(default)'") {
		t.Errorf("monitoring PreCheck missing the default-StorageClass check:\n%s", spec.PreCheck)
	}
	for _, pvc := range []string{"grafana", "prometheus-server", "storage-loki-0"} {
		if !strings.Contains(spec.PreCheck, pvc) {
			t.Errorf("monitoring PreCheck must check PVC %q is actually Bound before skipping (a helm-release-exists shortcut is wrong: NoWait means a failed first attempt still leaves a \"deployed\" release with Pending PVCs, and it would bypass the check forever after):\n%s", pvc, spec.PreCheck)
		}
	}
	if strings.Contains(spec.PreCheck, "helm status") {
		t.Error("must not use helm release existence as the skip signal - NoWait means \"deployed\" doesn't mean the PVCs are actually Bound")
	}
	if strings.Contains(spec.PreCheck, "--values") {
		t.Errorf("PreCheck cannot see --values (it's plain shell, evaluated before Helm ever runs) - don't advertise it as a working escape hatch:\n%s", spec.PreCheck)
	}
	// Review found the refusal named only "install a StorageClass" - wrong advice for an operator
	// who already has one or more, just none marked default.
	if !strings.Contains(spec.PreCheck, "is-default-class=true") {
		t.Errorf("PreCheck's refusal must also name marking an existing StorageClass default, not only installing a new one:\n%s", spec.PreCheck)
	}
}

func TestPreCheckFailureIsFatal(t *testing.T) {
	cases := []struct {
		name                    string
		warnable                bool
		code                    int
		userValues, extraValues string
		want                    bool
	}{
		{"policy refusal, no values supplied: fatal", true, preCheckPolicyExitCode, "", "", true},
		{"policy refusal, UserValues supplied: not fatal", true, preCheckPolicyExitCode, "/tmp/values.yaml", "", false},
		{"policy refusal, ExtraValues supplied: not fatal", true, preCheckPolicyExitCode, "", "/tmp/extra.yaml", false},
		{"policy refusal, both supplied: not fatal", true, preCheckPolicyExitCode, "/tmp/values.yaml", "/tmp/extra.yaml", false},
		{"non-policy failure, no values supplied: fatal", true, 1, "", "", true},
		{"non-policy failure, UserValues supplied: still fatal", true, 1, "/tmp/values.yaml", "", true},
		{"spec did not opt in: fatal even on policy code with values", false, preCheckPolicyExitCode, "/tmp/values.yaml", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			spec := Spec{PreCheckWarn: c.warnable}
			res := runner.Result{Code: c.code}
			o := Options{UserValues: c.userValues, ExtraValues: c.extraValues}
			if got := preCheckFailureIsFatal(spec, res, o); got != c.want {
				t.Errorf("preCheckFailureIsFatal(%+v, %+v, %+v) = %v, want %v", spec, res, o, got, c.want)
			}
		})
	}
}

// fakeSSHPreCheckRun stubs `ssh` on PATH to exit with a fixed code - no real network dependency.
func fakeSSHPreCheckRun(t *testing.T, sshExitCode int, o Options) (logOutput string, err error) {
	t.Helper()
	return fakeSSHPreCheckRunSpec(t, Spec{ID: "test-addon", Chart: "test-chart", Namespace: "test-ns", PreCheck: "true", PreCheckWarn: true}, sshExitCode, o)
}

func fakeSSHPreCheckRunSpec(t *testing.T, spec Spec, sshExitCode int, o Options) (logOutput string, err error) {
	t.Helper()
	dir := t.TempDir()
	if werr := os.WriteFile(filepath.Join(dir, "ssh"), []byte(fmt.Sprintf("#!/bin/sh\nexit %d\n", sshExitCode)), 0o755); werr != nil {
		t.Fatal(werr)
	}
	origPath := os.Getenv("PATH")
	t.Cleanup(func() { os.Setenv("PATH", origPath) })
	os.Setenv("PATH", dir+":"+origPath)

	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}}}
	run := runner.New(cfg)
	var buf bytes.Buffer
	run.Log = &buf
	o.Action = Install
	o.Log = &buf
	err = Run(spec, cfg, run, o)
	return buf.String(), err
}

func TestPreCheckPolicyRefusalBlocksWithoutUserValues(t *testing.T) {
	_, err := fakeSSHPreCheckRun(t, preCheckPolicyExitCode, Options{})
	if err == nil || !strings.Contains(err.Error(), "pre-check") {
		t.Fatalf("expected a fatal pre-check error, got: %v", err)
	}
}

func TestPreCheckPolicyRefusalWarnsWithUserValues(t *testing.T) {
	logOutput, err := fakeSSHPreCheckRun(t, preCheckPolicyExitCode, Options{UserValues: "/tmp/whatever.yaml"})
	if err != nil && strings.Contains(err.Error(), "pre-check") {
		t.Fatalf("pre-check must not be fatal once UserValues is set, got: %v", err)
	}
	if !strings.Contains(logOutput, "WARN") {
		t.Errorf("expected a WARN in the log, got:\n%s", logOutput)
	}
}

// A spec that never set PreCheckWarn must never downgrade, even on the shared policy exit code with --values set.
func TestPreCheckPolicyCodeStaysFatalWhenSpecDidNotOptIn(t *testing.T) {
	spec := Spec{ID: "test-addon", Chart: "test-chart", Namespace: "test-ns", PreCheck: "true"}
	logOutput, err := fakeSSHPreCheckRunSpec(t, spec, preCheckPolicyExitCode, Options{UserValues: "/tmp/whatever.yaml"})
	if err == nil || !strings.Contains(err.Error(), "pre-check") {
		t.Fatalf("expected a fatal pre-check error for a non-opted-in spec, got: %v", err)
	}
	if strings.Contains(logOutput, "WARN") {
		t.Errorf("a non-opted-in spec must not be downgraded to a WARN:\n%s", logOutput)
	}
}

// A genuine command/infra failure must never be downgraded, even with --values set - only the policy refusal may.
func TestPreCheckInfraFailureStaysFatalEvenWithUserValues(t *testing.T) {
	logOutput, err := fakeSSHPreCheckRun(t, 1, Options{UserValues: "/tmp/whatever.yaml"})
	if err == nil || !strings.Contains(err.Error(), "pre-check") {
		t.Fatalf("expected a fatal pre-check error even with UserValues set, got: %v", err)
	}
	if strings.Contains(logOutput, "WARN") {
		t.Errorf("a genuine command failure must not be logged as a WARN and continue:\n%s", logOutput)
	}
}

// runPreCheckWithFakeKubectl actually executes monitoring's PreCheck script against a stub
// kubectl on PATH, so these prove real behavior instead of just asserting on the script text.
func runPreCheckWithFakeKubectl(t *testing.T, fakeKubectl string) (stderr string, exitCode int) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte("#!/bin/sh\n"+fakeKubectl), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", "set -e\n"+Registry["monitoring"].PreCheck)
	cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH")}
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("unexpected exec error: %v", err)
	}
	return errBuf.String(), code
}

// A review pass found the check swallowed every kubectl error (2>/dev/null) as "no default
// StorageClass" - an unreachable API server or broken auth got the wrong diagnostic.
func TestMonitoringPreCheckSurfacesRealKubectlFailures(t *testing.T) {
	stderr, code := runPreCheckWithFakeKubectl(t, `echo "Unable to connect to the server: dial tcp: i/o timeout" >&2; exit 1`)
	if code == 0 || code == preCheckPolicyExitCode {
		t.Fatalf("expected a non-zero, non-policy exit when kubectl itself fails (must stay fatal even with --values), got %d", code)
	}
	if !strings.Contains(stderr, "Unable to connect to the server") {
		t.Errorf("expected the real kubectl error surfaced, got stderr:\n%s", stderr)
	}
	if strings.Contains(stderr, "needs a default StorageClass") {
		t.Errorf("must not show the generic StorageClass message when kubectl itself failed, not when there's genuinely no default class:\n%s", stderr)
	}
}

func TestMonitoringPreCheckStillRefusesWithNoDefaultClass(t *testing.T) {
	stderr, code := runPreCheckWithFakeKubectl(t, `echo "No resources found"; exit 0`)
	if code != preCheckPolicyExitCode {
		t.Fatalf("expected the policy exit code %d (required for the --values WARN downgrade), got %d", preCheckPolicyExitCode, code)
	}
	if !strings.Contains(stderr, "needs a default StorageClass") {
		t.Errorf("expected the StorageClass message, got stderr:\n%s", stderr)
	}
}

func TestMonitoringPreCheckPassesWithDefaultClass(t *testing.T) {
	stderr, code := runPreCheckWithFakeKubectl(t, `echo "openebs-hostpath (default)   openebs.io/local   Retain"; exit 0`)
	if code != 0 {
		t.Errorf("expected success with a default StorageClass present, got exit %d, stderr:\n%s", code, stderr)
	}
}

// No default class, but all PVCs already Bound - the actual upgrade-safety path, argument-sensitive fake kubectl.
func TestMonitoringPreCheckPassesWhenPVCsAlreadyBound(t *testing.T) {
	stderr, code := runPreCheckWithFakeKubectl(t, `case "$*" in
  "get storageclass") echo "No resources found"; exit 0 ;;
  *"get pvc"*) echo "Bound" ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 99 ;;
esac`)
	if code != 0 {
		t.Errorf("expected success when all PVCs are already Bound even with no default class, got exit %d, stderr:\n%s", code, stderr)
	}
}

// A stderr warning alongside real success (a kubeconfig/credential-plugin notice is common) must not fail the Bound comparison.
func TestMonitoringPreCheckToleratesStderrWarningsOnSuccess(t *testing.T) {
	_, code := runPreCheckWithFakeKubectl(t, `case "$*" in
  "get storageclass") echo "No resources found"; exit 0 ;;
  *"get pvc"*) echo "Warning: some deprecation notice" >&2; echo "Bound" ;;
esac`)
	if code != 0 {
		t.Errorf("expected success despite the stderr warning, got exit %d", code)
	}
}

// A review pass found PreCheck's ordering was only verified within the spec string itself, not
// against Run's real execution order - ensureHelm can download+install Helm (network, host
// mutation) before a later-running check ever gets to refuse. Assert against the real trace.
func TestPreCheckRunsBeforeEnsureHelm(t *testing.T) {
	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}}, DryRun: true}
	var buf bytes.Buffer
	run := runner.New(cfg)
	run.Log = &buf

	spec := Spec{ID: "test-addon", Chart: "test-chart", Namespace: "test-ns", PreCheck: "echo PRECHECK-MARKER"}
	if err := Run(spec, cfg, run, Options{Action: Install, Log: &buf}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	trace := buf.String()
	precheckPos := strings.Index(trace, "PRECHECK-MARKER")
	ensureHelmPos := strings.Index(trace, "command -v helm")
	if precheckPos == -1 || ensureHelmPos == -1 {
		t.Fatalf("expected both PreCheck and ensureHelm in the trace:\n%s", trace)
	}
	if precheckPos > ensureHelmPos {
		t.Errorf("PreCheck must run before ensureHelm (which can download+install Helm), got PreCheck at %d, ensureHelm at %d:\n%s", precheckPos, ensureHelmPos, trace)
	}
}

// TestResolveOnlineByohDefault pins the live-caught online/offline resolution
// bug: a plain online --byoh deploy carries Registry=DefaultCKPRegistry
// (ApplyDefaults) with Online=false — that is NOT a local mirror. Treating it
// as one host-swapped every upstream add-on image onto docker.io
// (ImagePullBackOff on the cinder online validation).
func TestResolveOnlineByohDefault(t *testing.T) {
	byohOnline := &model.Config{BYOH: true, Registry: model.DefaultCKPRegistry}
	if rc := resolve(byohOnline); rc.Offline {
		t.Fatalf("public default registry %q must resolve as ONLINE, got offline (localHost %s)", model.DefaultCKPRegistry, rc.ImageReg)
	}
	airgap := &model.Config{BYOH: true, Registry: "192.168.10.5:5000/coredgeio", RegistryPlain: true}
	rc := resolve(airgap)
	if !rc.Offline || rc.ImageReg != "192.168.10.5:5000" {
		t.Fatalf("real local mirror must resolve as OFFLINE with its host, got offline=%v host=%s", rc.Offline, rc.ImageReg)
	}
	// and the render context built from the online default must NOT host-swap
	rendered, err := renderTemplate("cinder-csi", cinderCSIValues, byohOnline, resolve(byohOnline), Options{Version: "2.35.0"})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(rendered, "registry.k8s.io/provider-os/cinder-csi-plugin") || strings.Contains(rendered, "docker.io/sig-storage") {
		t.Errorf("online byoh render must keep upstream hosts:\n%s", rendered)
	}
}

// TestRunLayersUserValuesAndExtraValuesAsSeparateFlags pins a real fix: a
// caller supplying BOTH Options.UserValues and Options.ExtraValues (e.g.
// `ckpctl velero install`'s own generated S3 config plus an operator's
// --values) must get TWO separate Helm -f flags, not one file with the
// second's content concatenated onto the first's — concatenating two YAML
// documents that share a top-level key (e.g. both set `configuration:`)
// makes the second wholesale REPLACE the first's key instead of letting
// Helm's real deep-merge combine them, silently dropping unrelated sibling
// fields (verified live against a real Velero-shaped values file: an
// operator override of just `configuration.logLevel` wiped out
// `configuration.backupStorageLocation` entirely under concatenation).
func TestRunLayersUserValuesAndExtraValuesAsSeparateFlags(t *testing.T) {
	uv, err := os.CreateTemp(t.TempDir(), "uservalues-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uv.WriteString("configuration:\n  backupStorageLocation: [{name: default}]\n"); err != nil {
		t.Fatal(err)
	}
	uv.Close()

	ev, err := os.CreateTemp(t.TempDir(), "extravalues-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ev.WriteString("configuration:\n  logLevel: debug\n"); err != nil {
		t.Fatal(err)
	}
	ev.Close()

	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}}, DryRun: true}
	var buf bytes.Buffer
	run := runner.New(cfg)
	run.Log = &buf

	spec := Spec{ID: "test-addon", Chart: "test-chart", Namespace: "test-ns"}
	opts := Options{Action: Install, UserValues: uv.Name(), ExtraValues: ev.Name(), Log: &buf}
	if err := Run(spec, cfg, run, opts); err != nil {
		t.Fatalf("Run: %v", err)
	}

	trace := buf.String()
	if !strings.Contains(trace, "-uservalues.yaml") {
		t.Errorf("expected a separate -f for UserValues, trace:\n%s", trace)
	}
	if !strings.Contains(trace, "-extravalues.yaml") {
		t.Errorf("expected a separate -f for ExtraValues, trace:\n%s", trace)
	}
	if !strings.Contains(trace, "-f /tmp/ckp-addon-test-addon-uservalues.yaml -f /tmp/ckp-addon-test-addon-extravalues.yaml") {
		t.Errorf("expected TWO separate -f flags in that order (not one concatenated file), trace:\n%s", trace)
	}
}

// TestValuesFilesUploadedPrivateAndCleanedUp pins a real security gap a
// review pass caught: uploaded values files can carry real secrets (an
// operator's --values, or ckpctl's own generated backend credentials — e.g.
// `ckpctl velero install`'s S3 access/secret key) but were uploaded at 0644
// (world-readable) and never cleaned up — left in /tmp on the bootstrap
// master indefinitely, readable by any local user, not just root. Both are
// fixed: 0600, and a best-effort `rm -f` after the install regardless of its
// own success/failure.
func TestValuesFilesUploadedPrivateAndCleanedUp(t *testing.T) {
	uv, err := os.CreateTemp(t.TempDir(), "uservalues-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uv.WriteString("credentials:\n  secretContents:\n    cloud: |\n      [default]\n      aws_secret_access_key = supersecret\n"); err != nil {
		t.Fatal(err)
	}
	uv.Close()

	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}}, DryRun: true}
	var buf bytes.Buffer
	run := runner.New(cfg)
	run.Log = &buf

	spec := Spec{ID: "test-addon", Chart: "test-chart", Namespace: "test-ns"}
	opts := Options{Action: Install, UserValues: uv.Name(), Log: &buf}
	if err := Run(spec, cfg, run, opts); err != nil {
		t.Fatalf("Run: %v", err)
	}

	trace := buf.String()
	if !strings.Contains(trace, "mode 0600") {
		t.Errorf("expected the uploaded values file to be mode 0600 (root-only), trace:\n%s", trace)
	}
	if strings.Contains(trace, "mode 0644") {
		t.Errorf("values file must never be world-readable (0644), trace:\n%s", trace)
	}
	if !strings.Contains(trace, "rm -f") || !strings.Contains(trace, "ckp-addon-test-addon-uservalues.yaml") {
		t.Errorf("expected a cleanup rm -f for the uploaded values file, trace:\n%s", trace)
	}
	// Cleanup must run AFTER the install, not before (an early rm would
	// delete the file helm still needs to read).
	installIdx := strings.Index(trace, "helm upgrade --install")
	cleanupIdx := strings.Index(trace, "sudo bash -c 'rm -f")
	if installIdx == -1 || cleanupIdx == -1 || cleanupIdx < installIdx {
		t.Errorf("expected cleanup to run AFTER the helm install, trace:\n%s", trace)
	}
}

// Every operator-supplied value in the chart-registry login must be shell-quoted.
//
// The username and password were; the HOST was not. It is no less
// operator-supplied — it comes from --registry, or a cluster config's registry
// field — and it lands in a script this code runs as root on the bootstrap
// node, so a value carrying a semicolon or a backtick ran as a root command
// before helm was ever invoked. Reported in review.
func TestTheChartRegistryLoginQuotesEveryOperatorValue(t *testing.T) {
	for _, field := range []string{"host", "user", "pass"} {
		rc := regCtx{HelmReg: "reg.example.com", User: "u", Pass: "p"}
		const payload = `x; touch /tmp/pwned; echo `
		switch field {
		case "host":
			rc.HelmReg = payload
		case "user":
			rc.User = payload
		case "pass":
			rc.Pass = payload
		}
		line := helmRegistryLogin(rc, "")

		// The injected text must survive only INSIDE single quotes. Bare, it is
		// a command separator the root shell would act on.
		if strings.Contains(line, "; touch /tmp/pwned") && !strings.Contains(line, `'x; touch /tmp/pwned; echo '`) {
			t.Errorf("%s reaches the root shell unquoted, so a registry value can run commands:\n  %s",
				field, strings.TrimSpace(line))
		}
	}

	// And the ordinary case still produces a usable command.
	plain := helmRegistryLogin(regCtx{HelmReg: "reg.example.com", User: "u", Pass: "p"}, "")
	for _, want := range []string{"helm registry login", "'reg.example.com'", "-u 'u'", "-p 'p'"} {
		if !strings.Contains(plain, want) {
			t.Errorf("the normal login line lost %q:\n  %s", want, strings.TrimSpace(plain))
		}
	}
}

// EVERY operator-controlled value reaching the root shell must be quoted, not
// just the one that was reported.
//
// The first fix quoted the host inside the login line and left the same value
// embedded in the chart reference on the very next line — emitted unquoted into
// a script that runs as root on the bootstrap node. Fixing the instance and
// missing its twin is the shape this repository keeps re-finding, so this walks
// every generated line rather than the one that was wrong. Reported in review.
func TestNoOperatorValueReachesTheRootShellUnquoted(t *testing.T) {
	// SPACE-FREE payload. The first version of this test used one containing
	// spaces and passed on unquoted code: resolve() truncates the registry at
	// the first space, so the string it searched for never appeared anywhere. A
	// shell needs no spaces to run a second command, and neither does this test.
	const payload = `evil.example.com;id`
	cfg := &model.Config{
		Masters:  []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}},
		Registry: payload,
		RegUser:  "u",
		RegPass:  "p",
		DryRun:   true,
	}
	rc := resolve(cfg)
	rc.User, rc.Pass = "u", "p"
	if !strings.Contains(rc.HelmReg, ";id") {
		t.Fatalf("the payload did not survive into the registry context (%q) — this test would "+
			"pass on any code at all", rc.HelmReg)
	}

	for _, id := range []string{"metrics-server", "rook-ceph", "ingress-nginx"} {
		spec, ok := Registry[id]
		if !ok {
			continue
		}
		// The VERSION carries a payload too, not just the registry. The first
		// version of this test passed a clean "1.0.0", so unquoting
		// --addon-version did not make it fail — the same gap that let three
		// review rounds each fix one value and miss the next.
		for _, line := range strings.Split(installScript(spec, rc, `1.0.0;id`, "-f "+sh(`/tmp/x;id.yaml`)), "\n") {
			for _, field := range strings.Fields(line) {
				if strings.Contains(field, ";id") && !strings.HasPrefix(field, "'") {
					t.Errorf("%s: an operator-supplied registry reaches the root shell unquoted:\n  %s",
						id, strings.TrimSpace(line))
				}
			}
		}
	}
}

// The ad-hoc --chart and delete paths carry operator input too.
//
// The class sweep covered installScript and missed three more sites in this
// same file: RunChart's status line, and the two helm-uninstall lines, whose
// Spec is built straight from argv on the ad-hoc path
// (Spec{ID: o.Name, Namespace: ns}). Fixing the reported instance and leaving
// its siblings is what turned one finding into four review rounds, so this
// walks the scripts those paths generate as well. Reported in review.
func TestTheAdHocAndDeletePathsQuoteOperatorInput(t *testing.T) {
	const payload = `x;id`
	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}, DryRun: true}
	var trace strings.Builder
	run := runner.New(cfg)
	run.Log = &trace

	// Exactly the Spec the ad-hoc delete path builds from argv.
	_ = runDelete(Spec{ID: payload, Namespace: payload}, cfg, resolve(cfg),
		Options{Action: Delete}, cfg.Masters[0], run, io.Discard)

	got := trace.String()
	if !strings.Contains(got, ";id") {
		t.Fatalf("the payload never reached the delete script — this test would pass on any "+
			"code at all:\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") {
		if strings.Contains(outsideSingleQuotesAddon(line), ";id") {
			t.Errorf("an ad-hoc release name reaches the root shell unquoted:\n  %s",
				strings.TrimSpace(line))
		}
	}
}

// TestRunDeleteIncludesWebhookPurge: NGCO-534 — a chart-managed admission
// webhook that outlives its own add-on's uninstall breaks every later
// matching object patch cluster-wide (kubeadm's node label/taint included),
// not just this add-on's own resources; runDelete must actually run
// spec.WebhookPurge, not just CRDPurge.
func TestRunDeleteIncludesWebhookPurge(t *testing.T) {
	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}, DryRun: true}
	var trace strings.Builder
	run := runner.New(cfg)
	run.Log = &trace

	spec := Spec{ID: "longhorn", Namespace: "longhorn-system", WebhookPurge: `kubectl get validatingwebhookconfigurations -o name | grep -i longhorn | xargs -r kubectl delete`}
	_ = runDelete(spec, cfg, resolve(cfg), Options{Action: Delete}, cfg.Masters[0], run, io.Discard)

	if !strings.Contains(trace.String(), spec.WebhookPurge) {
		t.Errorf("expected runDelete's script to include spec.WebhookPurge, got:\n%s", trace.String())
	}
}

// TestRunDeleteWebhookPurgeRunsBeforeHelmUninstall: NGCO-534 (Copilot
// review) — if webhook cleanup ran AFTER helm removed the release (and its
// Service), an interruption between the two steps would leave the exact
// dangling-webhook state this PR exists to prevent. Must run first.
func TestRunDeleteWebhookPurgeRunsBeforeHelmUninstall(t *testing.T) {
	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}, DryRun: true}
	var trace strings.Builder
	run := runner.New(cfg)
	run.Log = &trace

	spec := Spec{ID: "longhorn", Namespace: "longhorn-system", WebhookPurge: `echo purging-webhooks-marker`}
	_ = runDelete(spec, cfg, resolve(cfg), Options{Action: Delete}, cfg.Masters[0], run, io.Discard)

	traced := trace.String()
	webhookIdx := strings.Index(traced, "purging-webhooks-marker")
	helmIdx := strings.Index(traced, "helm uninstall")
	if webhookIdx == -1 || helmIdx == -1 {
		t.Fatalf("expected both the webhook purge and helm uninstall in the script, got:\n%s", traced)
	}
	if webhookIdx > helmIdx {
		t.Errorf("expected the webhook purge to run BEFORE helm uninstall (which removes the Service), got it after:\n%s", traced)
	}
}

// TestRunDeleteWebhookPurgeRunsAgainAfterHelmUninstall: the runtime that
// creates these webhooks (e.g. longhorn-manager) is still alive during the
// FIRST purge -- only helm uninstall tears it down, so a reconciliation in
// that window can recreate what was just purged. Must re-purge once the
// runtime itself is gone too (Copilot review).
func TestRunDeleteWebhookPurgeRunsAgainAfterHelmUninstall(t *testing.T) {
	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}, DryRun: true}
	var trace strings.Builder
	run := runner.New(cfg)
	run.Log = &trace

	spec := Spec{ID: "longhorn", Namespace: "longhorn-system", WebhookPurge: `echo purging-webhooks-marker`}
	_ = runDelete(spec, cfg, resolve(cfg), Options{Action: Delete}, cfg.Masters[0], run, io.Discard)

	traced := trace.String()
	if got := strings.Count(traced, "purging-webhooks-marker"); got < 2 {
		t.Fatalf("expected the webhook purge to run twice (before AND after helm uninstall), got %d occurrence(s):\n%s", got, traced)
	}
	firstIdx := strings.Index(traced, "purging-webhooks-marker")
	helmIdx := strings.Index(traced, "helm uninstall")
	lastIdx := strings.LastIndex(traced, "purging-webhooks-marker")
	if !(firstIdx < helmIdx && helmIdx < lastIdx) {
		t.Errorf("expected one purge before helm uninstall and one after, got:\n%s", traced)
	}
}

// TestLonghornSpecPurgesItsOwnWebhooks: NGCO-534 — pins the actual longhorn
// Spec's WebhookPurge, not just the generic wiring, since Longhorn manages
// its ValidatingWebhookConfiguration/MutatingWebhookConfiguration itself
// (not via the Helm release), so plain `helm uninstall` never removes them.
func TestLonghornSpecPurgesItsOwnWebhooks(t *testing.T) {
	spec := Registry["longhorn"]
	if spec.WebhookPurge == "" {
		t.Fatal("longhorn's Spec has no WebhookPurge -- its admission webhook survives uninstall and breaks every later Node-patch cluster-wide once the Service it points at is gone (NGCO-534)")
	}
	for _, want := range []string{"validatingwebhookconfigurations", "mutatingwebhookconfigurations", "longhorn"} {
		if !strings.Contains(spec.WebhookPurge, want) {
			t.Errorf("expected longhorn's WebhookPurge to reference %q, got: %s", want, spec.WebhookPurge)
		}
	}
}

// webhookPurgeFake sets up a fake kubectl (with real per-config, per-index
// webhook state, mutated by "patch"/"delete" the same way the real API
// server would be) on PATH for the duration of the test, seeded from cfgs:
// each entry is "kind__configname" -> a fixture of "webhookname:namespace"
// lines (namespace empty for a URL-based entry). Returns the state dir (to
// inspect what survived) and the file "delete <kind> <name>" calls are
// logged to.
func webhookPurgeFake(t *testing.T, cfgs map[string]string) (stateDir, deletedFile, patchedFile string) {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		`if [ "$1" = "get" ]; then` + "\n" +
		`  if [ "$3" = "-o" ]; then` + "\n" +
		`    ls "$STATE_DIR" 2>/dev/null | grep "^${2}__" | sed "s/^${2}__//; s/\.state$//"` + "\n" +
		`    exit 0` + "\n" +
		`  fi` + "\n" +
		`  STATE="$STATE_DIR/${2}__${3}.state"` + "\n" +
		`  case "$5" in` + "\n" +
		`    *'webhooks[*].name}') [ -f "$STATE" ] && awk -F: '{printf "%s ", $1}' "$STATE"; exit 0 ;;` + "\n" +
		`    *'clientConfig.service.namespace}'*)` + "\n" +
		`      idx=$(echo "$5" | sed -n 's/.*webhooks\[\([0-9]*\)\].*/\1/p')` + "\n" +
		`      [ -f "$STATE" ] && awk -F: -v i="$idx" 'NR-1==i {print $2}' "$STATE"` + "\n" +
		`      exit 0 ;;` + "\n" +
		`  esac` + "\n" +
		`  exit 1` + "\n" +
		`fi` + "\n" +
		`if [ "$1" = "patch" ]; then` + "\n" +
		`  echo "${2}__${3}" >> "$PATCHED_FILE"` + "\n" +
		`  STATE="$STATE_DIR/${2}__${3}.state"` + "\n" +
		`  idx=$(echo "$5" | sed -n 's#.*/webhooks/\([0-9]*\).*#\1#p')` + "\n" +
		`  awk -F: -v i="$idx" 'NR-1!=i' "$STATE" > "$STATE.tmp"; mv "$STATE.tmp" "$STATE"` + "\n" +
		`  exit 0` + "\n" +
		`fi` + "\n" +
		`if [ "$1" = "delete" ]; then` + "\n" +
		`  echo "$3" >> "$DELETED_FILE"` + "\n" +
		`  rm -f "$STATE_DIR/${2}__${3}.state"` + "\n" +
		`  exit 0` + "\n" +
		`fi` + "\n" +
		`exit 1` + "\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	stateDir = t.TempDir()
	for cfg, fixture := range cfgs {
		if err := os.WriteFile(filepath.Join(stateDir, cfg+".state"), []byte(fixture), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	deletedFile = filepath.Join(t.TempDir(), "deleted")
	patchedFile = filepath.Join(t.TempDir(), "patched")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("STATE_DIR", stateDir)
	t.Setenv("DELETED_FILE", deletedFile)
	t.Setenv("PATCHED_FILE", patchedFile)
	return stateDir, deletedFile, patchedFile
}

func readFileOrEmpty(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatal(err)
	}
	return string(b)
}

// TestLonghornWebhookPurgeTargetsByNamespaceNotName: NGCO-534 (Copilot
// review) — the purge must select webhook ENTRIES by their backing
// Service's namespace (longhorn-system), not by a substring of the webhook
// config's OWN name, or it could delete an unrelated add-on's webhook that
// merely has "longhorn" somewhere in its name.
func TestLonghornWebhookPurgeTargetsByNamespaceNotName(t *testing.T) {
	// "totally-unrelated-name" has no "longhorn" substring but its one entry
	// IS in longhorn-system -- must be purged (config deleted, its only
	// entry gone). "name-with-longhorn-in-it" has the substring but its
	// entry points elsewhere -- must survive untouched.
	_, deletedFile, patchedFile := webhookPurgeFake(t, map[string]string{
		"validatingwebhookconfigurations__totally-unrelated-name":   "validator.a.io:longhorn-system\n",
		"validatingwebhookconfigurations__name-with-longhorn-in-it": "validator.b.io:kube-system\n",
	})

	cmd := exec.Command("bash", "-c", Registry["longhorn"].WebhookPurge)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("WebhookPurge script failed: %v\n%s", err, out)
	}

	got := readFileOrEmpty(t, deletedFile)
	if !strings.Contains(got, "totally-unrelated-name") {
		t.Errorf("expected the longhorn-system-backed webhook to be deleted despite its name, got deleted=%q", got)
	}
	if strings.Contains(got, "name-with-longhorn-in-it") {
		t.Errorf("expected the kube-system-backed webhook to survive despite its name containing 'longhorn', got deleted=%q", got)
	}
	// NGCO-534 (Copilot review): a config with EVERY entry removed must be
	// deleted directly, never patched down to an empty webhooks array first.
	if got := readFileOrEmpty(t, patchedFile); strings.Contains(got, "totally-unrelated-name") {
		t.Errorf("expected a wholly-longhorn config to be deleted directly, not patched first, got patched=%q", got)
	}
}

// TestLonghornWebhookPurgeRemovesOnlyTheMatchingEntryInAMixedConfig: NGCO-534
// (Copilot review) — a single config can hold several independent entries.
// Only the longhorn-system one must be removed (via a JSON patch on that
// specific index); the config itself must survive with its other entries
// intact, not be deleted wholesale.
func TestLonghornWebhookPurgeRemovesOnlyTheMatchingEntryInAMixedConfig(t *testing.T) {
	stateDir, deletedFile, _ := webhookPurgeFake(t, map[string]string{
		"validatingwebhookconfigurations__mixed-cfg": "validator.longhorn.io:longhorn-system\nvalidator.urlbased.io:\nvalidator.unrelated.io:kube-system\n",
		"validatingwebhookconfigurations__pure-cfg":  "validator.longhorn2.io:longhorn-system\n",
	})

	cmd := exec.Command("bash", "-c", Registry["longhorn"].WebhookPurge)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("WebhookPurge script failed: %v\n%s", err, out)
	}

	deleted := readFileOrEmpty(t, deletedFile)
	if strings.Contains(deleted, "mixed-cfg") {
		t.Errorf("expected mixed-cfg itself to survive (it still has other entries), got deleted=%q", deleted)
	}
	if !strings.Contains(deleted, "pure-cfg") {
		t.Errorf("expected pure-cfg (wholly longhorn-system) to be fully deleted, got deleted=%q", deleted)
	}

	remaining := readFileOrEmpty(t, filepath.Join(stateDir, "validatingwebhookconfigurations__mixed-cfg.state"))
	if strings.Contains(remaining, "validator.longhorn.io") {
		t.Errorf("expected validator.longhorn.io to have been removed from mixed-cfg, got remaining=%q", remaining)
	}
	if !strings.Contains(remaining, "validator.urlbased.io") || !strings.Contains(remaining, "validator.unrelated.io") {
		t.Errorf("expected the other two entries to survive untouched, got remaining=%q", remaining)
	}
}

// TestLonghornWebhookPurgeURLBasedEntryDoesNotHideMixedOwnership: NGCO-534
// (Copilot review) — a URL-based entry (clientConfig.url, no Service at
// all) must not be silently invisible to the per-entry scan: a config with
// one longhorn-system entry and one URL-based entry is still mixed
// ownership, and only the longhorn entry may be removed.
func TestLonghornWebhookPurgeURLBasedEntryDoesNotHideMixedOwnership(t *testing.T) {
	stateDir, deletedFile, _ := webhookPurgeFake(t, map[string]string{
		"validatingwebhookconfigurations__url-and-longhorn": "validator.longhorn.io:longhorn-system\nvalidator.urlbased.io:\n",
	})

	cmd := exec.Command("bash", "-c", Registry["longhorn"].WebhookPurge)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("WebhookPurge script failed: %v\n%s", err, out)
	}

	deleted := readFileOrEmpty(t, deletedFile)
	if strings.Contains(deleted, "url-and-longhorn") {
		t.Errorf("expected the config to survive (its URL-based entry is unrelated to longhorn), got deleted=%q", deleted)
	}
	remaining := readFileOrEmpty(t, filepath.Join(stateDir, "validatingwebhookconfigurations__url-and-longhorn.state"))
	if strings.Contains(remaining, "validator.longhorn.io") {
		t.Errorf("expected validator.longhorn.io to have been removed, got remaining=%q", remaining)
	}
	if !strings.Contains(remaining, "validator.urlbased.io") {
		t.Errorf("expected the URL-based entry to survive, got remaining=%q", remaining)
	}
}

// And the ad-hoc INSTALL path, whose status line was the site actually
// reported. Its helm invocation was quoted while the echo beside it was not,
// so a release name like `x"; id; echo "` still ran as root. Covered
// separately from the delete path because they build different scripts and the
// delete test did not reach this one. Reported in review.
func TestTheAdHocInstallStatusLineQuotesOperatorInput(t *testing.T) {
	const payload = `x;id`
	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}, DryRun: true}
	var trace strings.Builder
	run := runner.New(cfg)
	run.Log = &trace

	_ = RunChart(cfg, run, ChartOptions{
		Action: Install, Name: payload, Chart: "oci://reg.example.com/charts/c",
		Namespace: payload, Version: `1.0.0;id`, Log: io.Discard,
	})

	got := trace.String()
	if !strings.Contains(got, ";id") {
		t.Fatalf("the payload never reached the generated script — this test would pass on any "+
			"code at all:\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") {
		if strings.Contains(outsideSingleQuotesAddon(line), ";id") {
			t.Errorf("an ad-hoc value reaches the root shell unquoted:\n  %s", strings.TrimSpace(line))
		}
	}
}

// outsideSingleQuotesAddon returns what a shell would treat as syntax rather
// than literal text: everything not inside a single-quoted span.
func outsideSingleQuotesAddon(line string) string {
	var out strings.Builder
	inQuote := false
	for _, r := range line {
		if r == '\'' {
			inQuote = !inQuote
			continue
		}
		if !inQuote {
			out.WriteRune(r)
		}
	}
	return out.String()
}
