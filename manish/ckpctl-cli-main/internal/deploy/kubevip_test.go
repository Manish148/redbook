package deploy

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// TestInstallKubeVIPManifestInjectsComponentLabel: kube-vip's own generated
// manifest carries no labels, so -l component=kube-vip never matches unless
// injected. Runs the real sed transformation, not just a substring check.
func TestInstallKubeVIPManifestInjectsComponentLabel(t *testing.T) {
	cfg := &model.Config{
		Masters: []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
		VIP:     "10.0.0.100",
		KubeVIP: model.KubeVIP{Image: "registry.local:5000/coredgeio/kube-vip", Version: "v1.1.1"},
	}
	var buf bytes.Buffer
	run := runner.New(&model.Config{DryRun: true})
	run.Log = &buf
	d := &Deployer{Cfg: cfg, Run: run, Log: &buf}
	if err := d.installKubeVIPManifest(cfg.Masters[0], false); err != nil {
		t.Fatalf("installKubeVIPManifest: %v", err)
	}
	traced := buf.String()

	// Verify the sed commands are present in the script.
	for _, want := range []string{
		"namespace: kube-system",
		"labels:",
		"component: kube-vip",
	} {
		if !strings.Contains(traced, want) {
			t.Errorf("expected %q in the traced manifest-generation script:\n%s", want, traced)
		}
	}

	// Execute the actual sed transformation to verify it produces valid YAML
	// with the correct label in the correct indentation.
	fixtureManifest := `apiVersion: v1
kind: Pod
metadata:
  name: kube-vip
  namespace: kube-system
spec:
  containers:
  - name: kube-vip
`

	// Apply the first sed: replace admin.conf with super-admin.conf (a no-op for this fixture)
	cmd := exec.Command("sed", "s#path: /etc/kubernetes/admin.conf#path: /etc/kubernetes/super-admin.conf#")
	cmd.Stdin = strings.NewReader(fixtureManifest)
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("first sed failed: %v", err)
	}

	// Apply the second sed: inject labels after namespace line using the production sed command
	cmd = exec.Command("sed", kubeVIPLabelSedCmd)
	cmd.Stdin = strings.NewReader(string(output))
	output, err = cmd.Output()
	if err != nil {
		t.Fatalf("second sed failed: %v", err)
	}

	result := string(output)

	// Verify the labels section exists and is correctly placed after namespace.
	// The output should contain the namespace line, then labels, then component.
	lines := strings.Split(result, "\n")
	var namespaceIdx, labelsIdx, componentIdx int
	found := [3]bool{}

	for i, line := range lines {
		if strings.Contains(line, "namespace: kube-system") {
			namespaceIdx = i
			found[0] = true
		}
		if strings.Contains(line, "labels:") && strings.HasPrefix(line, "  labels:") {
			labelsIdx = i
			found[1] = true
		}
		if strings.Contains(line, "component: kube-vip") && strings.HasPrefix(line, "    component:") {
			componentIdx = i
			found[2] = true
		}
	}

	if !found[0] {
		t.Errorf("transformed manifest missing 'namespace: kube-system' line:\n%s", result)
	}
	if !found[1] {
		t.Errorf("transformed manifest missing '  labels:' line (correct indentation):\n%s", result)
	}
	if !found[2] {
		t.Errorf("transformed manifest missing '    component: kube-vip' line (correct indentation):\n%s", result)
	}

	// Verify ordering: namespace comes before labels comes before component
	if found[0] && found[1] && labelsIdx <= namespaceIdx {
		t.Errorf("labels section must come after namespace line: namespace at line %d, labels at line %d", namespaceIdx, labelsIdx)
	}
	if found[1] && found[2] && componentIdx <= labelsIdx {
		t.Errorf("component line must come after labels: labels at line %d, component at line %d", labelsIdx, componentIdx)
	}
}

// TestInstallKubeVIPManifestPassesImageFlag: kube-vip's generator hardcodes
// ghcr.io/kube-vip/kube-vip unless invoked with --image, so it must be passed
// (a prior sed-rewrite-after-the-fact approach never matched).
func TestInstallKubeVIPManifestPassesImageFlag(t *testing.T) {
	cfg := &model.Config{
		Masters: []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
		VIP:     "10.0.0.100",
		KubeVIP: model.KubeVIP{Image: "registry.local:5000/coredgeio/kube-vip", Version: "v1.1.1"},
	}
	var buf bytes.Buffer
	run := runner.New(&model.Config{DryRun: true})
	run.Log = &buf
	d := &Deployer{Cfg: cfg, Run: run, Log: &buf}
	if err := d.installKubeVIPManifest(cfg.Masters[0], false); err != nil {
		t.Fatalf("installKubeVIPManifest: %v", err)
	}
	traced := buf.String()

	if !strings.Contains(traced, `--image "$IMAGE"`) {
		t.Errorf("expected the kube-vip manifest generator to be invoked with --image \"$IMAGE\" so its output already carries the mirrored image, got:\n%s", traced)
	}
	if strings.Contains(traced, "REPLACE=") || strings.Contains(traced, "$REPLACE") {
		t.Errorf("expected no REPLACE-based sed rewrite (it never matches kube-vip's hardcoded ghcr.io/kube-vip output), got:\n%s", traced)
	}
}

// TestInstallKubeVIPManifestReplacesAtomically: install/cp truncate the
// destination in place (not atomic); $TMP must be staged next to $MANIFEST
// and replaced with mv (rename(2)) instead.
func TestInstallKubeVIPManifestReplacesAtomically(t *testing.T) {
	cfg := &model.Config{
		Masters: []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
		VIP:     "10.0.0.100",
		KubeVIP: model.KubeVIP{Image: "registry.local:5000/coredgeio/kube-vip", Version: "v1.1.1"},
	}
	var buf bytes.Buffer
	run := runner.New(&model.Config{DryRun: true})
	run.Log = &buf
	d := &Deployer{Cfg: cfg, Run: run, Log: &buf}
	if err := d.installKubeVIPManifest(cfg.Masters[0], false); err != nil {
		t.Fatalf("installKubeVIPManifest: %v", err)
	}
	traced := buf.String()

	if !strings.Contains(traced, "mktemp /etc/kubernetes/manifests/.kube-vip.yaml.") {
		t.Errorf("expected $TMP to be staged inside /etc/kubernetes/manifests (same filesystem as $MANIFEST, required for an atomic rename) as a dot-prefixed file (so kubelet's directory watcher ignores it mid-write), got:\n%s", traced)
	}
	if !strings.Contains(traced, `mv -f "$TMP" "$MANIFEST"`) {
		t.Errorf("expected the manifest to be replaced with mv (rename(2), atomic on the same filesystem), got:\n%s", traced)
	}
	if strings.Contains(traced, "install -m") {
		t.Errorf("expected no `install` replace (it truncates/writes the destination in place by default, not an atomic rename — an I/O failure mid-write could still corrupt an otherwise-healthy $MANIFEST), got:\n%s", traced)
	}
}

// runKubeVIPManifestFreshnessCheck runs the real production constant against
// a fixture and reports whether it fell through (mismatch) or exited early
// (already correct).
func runKubeVIPManifestFreshnessCheck(t *testing.T, manifestPath, image string) (fellThrough bool, output string) {
	t.Helper()
	// Most callers only care about label/image; the kubeconfig half has its own
	// tests below. super-admin.conf is what an initialising master wants.
	return runKubeVIPFreshnessWithKC(t, manifestPath, image, "super-admin.conf")
}

func runKubeVIPFreshnessWithKC(t *testing.T, manifestPath, image, wantKC string) (fellThrough bool, output string) {
	t.Helper()
	script := fmt.Sprintf(`set -euo pipefail
MANIFEST=%s
IMAGE=%s
WANT_KC=%s
%s
echo FELL_THROUGH
`, shq(manifestPath), shq(image), shq(wantKC), kubeVIPManifestFreshnessCheck)

	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("freshness check script failed: %v\n%s", err, out)
	}
	output = string(out)
	return strings.Contains(output, "FELL_THROUGH"), output
}

// TestKubeVIPManifestFreshnessCheckFallsThroughOnMismatch: a mismatch must
// fall through without deleting/modifying the existing file — a failure
// later in regeneration must not tear down a working manifest.
func TestKubeVIPManifestFreshnessCheckFallsThroughOnMismatch(t *testing.T) {
	image := "registry.local:5000/coredgeio/kube-vip:v1.1.1"
	fixture := `apiVersion: v1
kind: Pod
metadata:
  name: kube-vip
  namespace: kube-system
  labels:
    component: kube-vip
spec:
  containers:
  - name: kube-vip
    image: ghcr.io/kube-vip/kube-vip:v1.1.1
`
	dir := t.TempDir()
	manifestPath := dir + "/kube-vip.yaml"
	if err := os.WriteFile(manifestPath, []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	fellThrough, out := runKubeVIPManifestFreshnessCheck(t, manifestPath, image)
	if !fellThrough {
		t.Errorf("expected the check to fall through to regeneration for a mismatched image, got:\n%s", out)
	}

	got, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("expected the mismatched manifest to still exist (the check must not delete it — only a validated `install` should ever replace it), got: %v", err)
	}
	if string(got) != fixture {
		t.Errorf("expected the check to leave the existing (wrong) manifest byte-for-byte untouched — it only decides whether to fall through, the caller's later atomic install is what replaces it — got:\n%s", got)
	}
}

func TestKubeVIPManifestFreshnessCheckSkipsWhenAlreadyCorrect(t *testing.T) {
	image := "registry.local:5000/coredgeio/kube-vip:v1.1.1"
	fixture := `apiVersion: v1
kind: Pod
metadata:
  name: kube-vip
  namespace: kube-system
  labels:
    component: kube-vip
spec:
  containers:
  - name: kube-vip
    image: ` + image + `
  volumes:
  - hostPath:
      path: /etc/kubernetes/super-admin.conf
    name: kubeconfig
`
	dir := t.TempDir()
	manifestPath := dir + "/kube-vip.yaml"
	if err := os.WriteFile(manifestPath, []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	fellThrough, out := runKubeVIPManifestFreshnessCheck(t, manifestPath, image)
	if fellThrough {
		t.Errorf("expected the check to exit early (skip) when the manifest is already correct, got:\n%s", out)
	}
}

// The fixtures below carry the expected hostPath kubeconfig deliberately. The
// freshness check now regenerates on EITHER a wrong image or a wrong bootstrap
// kubeconfig, so a fixture without one falls through for the kubeconfig reason
// and says nothing at all about registry normalization (NGCO-596 + NGCO-668).
//
// TestKubeVIPManifestFreshnessCheckNormalizesDockerHubHost: NGCO-668 — the
// on-disk manifest and the freshly configured image can name the SAME
// Docker Hub image via either docker.io/ or index.docker.io/; treating that
// as a mismatch regenerated (and restarted) the kube-vip static pod on
// every otherwise-unchanged node add/remove.
func TestKubeVIPManifestFreshnessCheckNormalizesDockerHubHost(t *testing.T) {
	for _, tc := range []struct {
		name          string
		actual, image string
	}{
		{"actual index.docker.io, configured docker.io", "index.docker.io/coredgeio/kube-vip:v1.1.1", "docker.io/coredgeio/kube-vip:v1.1.1"},
		{"actual docker.io, configured index.docker.io", "docker.io/coredgeio/kube-vip:v1.1.1", "index.docker.io/coredgeio/kube-vip:v1.1.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := `apiVersion: v1
kind: Pod
metadata:
  name: kube-vip
  namespace: kube-system
  labels:
    component: kube-vip
spec:
  containers:
  - name: kube-vip
    image: ` + tc.actual + `
  volumes:
  - hostPath:
      path: /etc/kubernetes/super-admin.conf
    name: kubeconfig
`
			dir := t.TempDir()
			manifestPath := dir + "/kube-vip.yaml"
			if err := os.WriteFile(manifestPath, []byte(fixture), 0o644); err != nil {
				t.Fatalf("write fixture: %v", err)
			}

			fellThrough, out := runKubeVIPManifestFreshnessCheck(t, manifestPath, tc.image)
			if fellThrough {
				t.Errorf("expected docker.io/ and index.docker.io/ to be treated as the same registry (no regeneration), got:\n%s", out)
			}
		})
	}
}

// TestKubeVIPManifestFreshnessCheckNormalizationIsAnchored: NGCO-668 (Copilot
// review) — the docker.io/index.docker.io normalization must only strip a
// LEADING registry host, not any occurrence of that substring elsewhere in
// the reference, or two genuinely distinct non-Docker-Hub images could be
// wrongly treated as equal.
func TestKubeVIPManifestFreshnessCheckNormalizationIsAnchored(t *testing.T) {
	actual := "quay.io/index.docker.io/coredgeio/kube-vip:v1"
	configured := "quay.io/docker.io/coredgeio/kube-vip:v1"
	fixture := `apiVersion: v1
kind: Pod
metadata:
  name: kube-vip
  namespace: kube-system
  labels:
    component: kube-vip
spec:
  containers:
  - name: kube-vip
    image: ` + actual + `
  volumes:
  - hostPath:
      path: /etc/kubernetes/super-admin.conf
    name: kubeconfig
`
	dir := t.TempDir()
	manifestPath := dir + "/kube-vip.yaml"
	if err := os.WriteFile(manifestPath, []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	fellThrough, out := runKubeVIPManifestFreshnessCheck(t, manifestPath, configured)
	if !fellThrough {
		t.Errorf("expected these two DISTINCT images (index.docker.io/ appears mid-path, not as the registry host) to be treated as a real mismatch, got:\n%s", out)
	}
}

// TestKubeVIPManifestImageDetectionIsExactNotSubstring: "v1.1.1" is a
// substring of "v1.1.10", so the image comparison must be exact.
func TestKubeVIPManifestImageDetectionIsExactNotSubstring(t *testing.T) {
	configuredImage := "docker.io/coredgeio/kube-vip:v1.1.1"
	fixture := `apiVersion: v1
kind: Pod
metadata:
  name: kube-vip
  namespace: kube-system
  labels:
    component: kube-vip
spec:
  containers:
  - name: kube-vip
    image: docker.io/coredgeio/kube-vip:v1.1.10
`
	dir := t.TempDir()
	manifestPath := dir + "/kube-vip.yaml"
	if err := os.WriteFile(manifestPath, []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	fellThrough, out := runKubeVIPManifestFreshnessCheck(t, manifestPath, configuredImage)
	if !fellThrough {
		t.Errorf("expected a mismatched tag (manifest has v1.1.10, configured v1.1.1) to fall through to regeneration, got:\n%s — a substring match would wrongly skip here since v1.1.1 is a prefix of v1.1.10", out)
	}
}

// TestKubeVIPManifestLabelDetectionIsAnchoredNotSubstring: "component:
// kube-vip" is a substring of "component: kube-vip-old", so the label check
// must be anchored.
func TestKubeVIPManifestLabelDetectionIsAnchoredNotSubstring(t *testing.T) {
	image := "docker.io/coredgeio/kube-vip:v1.1.1"
	fixture := `apiVersion: v1
kind: Pod
metadata:
  name: kube-vip
  namespace: kube-system
  labels:
    component: kube-vip-old
spec:
  containers:
  - name: kube-vip
    image: ` + image + `
`
	dir := t.TempDir()
	manifestPath := dir + "/kube-vip.yaml"
	if err := os.WriteFile(manifestPath, []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	fellThrough, out := runKubeVIPManifestFreshnessCheck(t, manifestPath, image)
	if !fellThrough {
		t.Errorf("expected a mismatched label value (component: kube-vip-old, not the real component: kube-vip) to fall through to regeneration, got:\n%s — an unanchored substring match would wrongly skip here", out)
	}
}

// TestWaitAPIReachableDoesNotRequireLocalVIP: leader election can legitimately
// put the VIP on a peer, so this must not wait for VIP to appear on the
// bootstrap's own interface (unlike waitKubeVIP, used only at initial
// bootstrap where there is no peer yet).
func TestWaitAPIReachableDoesNotRequireLocalVIP(t *testing.T) {
	var buf bytes.Buffer
	run := runner.New(&model.Config{DryRun: true})
	run.Log = &buf
	d := &Deployer{Cfg: &model.Config{VIP: "10.0.0.100"}, Run: run, Log: &buf}
	node := model.Node{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}
	if err := d.waitAPIReachable(node); err != nil {
		t.Fatalf("waitAPIReachable: %v", err)
	}
	traced := buf.String()

	if !strings.Contains(traced, "get --raw=/healthz") {
		t.Errorf("expected waitAPIReachable to poll the API directly, got:\n%s", traced)
	}
	if strings.Contains(traced, "ip -o addr show") {
		t.Errorf("expected no local-interface VIP check (that requires the bootstrap to hold leadership, wrong for a resumed retry where a peer may legitimately hold it), got:\n%s", traced)
	}
}

func TestKubeVIPModeFlag(t *testing.T) {
	for in, want := range map[string]string{"": "--arp", "arp": "--arp", "ARP": "--arp", "bgp": "--bgp"} {
		got, err := kubeVIPModeFlag(in)
		if err != nil {
			t.Fatalf("mode %q: %v", in, err)
		}
		if got != want {
			t.Errorf("mode %q -> %q, want %q", in, got, want)
		}
	}
	if _, err := kubeVIPModeFlag("garbage"); err == nil {
		t.Error("expected error for unsupported mode")
	}
}

func TestGenerateInitConfig(t *testing.T) {
	cfg := &model.Config{
		Masters:     []model.Node{{Name: "cp-1", MgmtIP: "10.0.0.1", NodeIP: "192.168.1.1"}},
		VIP:         "192.168.1.100",
		K8sVersion:  "1.34.3",
		Registry:    "registry.local:5000",
		PodCIDR:     "10.244.0.0/16",
		ServiceCIDR: "10.96.0.0/12",
	}
	cfg.ApplyDefaults()
	k8s, _ := model.ParseK8sVersion(cfg.K8sVersion)
	out := GenerateInitConfig(cfg, k8s)

	must := []string{
		"kubeadm.k8s.io/v1beta4",                   // 1.34 -> v1beta4
		"imageRepository: registry.local:5000",     // airgap mirror
		"controlPlaneEndpoint: 192.168.1.100:6443", // the VIP
		"advertiseAddress: 192.168.1.1",            // cluster-VLAN advertise IP
		"podSubnet: 10.244.0.0/16",
		"serviceSubnet: 10.96.0.0/12",
		"- name: node-ip", // v1beta4 list-form extraArgs
		"value: \"192.168.1.1\"",
		"cgroupDriver: systemd",
	}
	for _, m := range must {
		if !strings.Contains(out, m) {
			t.Errorf("kubeadm config missing %q\n---\n%s", m, out)
		}
	}
}

func TestGenerateInitConfigBeta3(t *testing.T) {
	cfg := &model.Config{
		Masters:    []model.Node{{Name: "cp-1", MgmtIP: "10.0.0.1"}},
		K8sVersion: "1.28.3",
		Registry:   "reg:5000",
	}
	cfg.ApplyDefaults()
	k8s, _ := model.ParseK8sVersion(cfg.K8sVersion)
	out := GenerateInitConfig(cfg, k8s)
	if !strings.Contains(out, "kubeadm.k8s.io/v1beta3") {
		t.Errorf("1.28 should use v1beta3:\n%s", out)
	}
	// v1beta3 uses map-form extraArgs, not list-form.
	if strings.Contains(out, "- name: node-ip") {
		t.Errorf("v1beta3 should not use list-form extraArgs:\n%s", out)
	}
	if !strings.Contains(out, "node-ip: \"10.0.0.1\"") {
		t.Errorf("v1beta3 map-form node-ip missing:\n%s", out)
	}
}

func TestGenerateInitConfigOnlineNoVIP(t *testing.T) {
	// 1 master, no VIP, --online: controlPlaneEndpoint should be the master's own
	// IP and imageRepository should default to the public upstream.
	cfg := &model.Config{
		Masters:    []model.Node{{Name: "master-1", MgmtIP: "10.1.0.4"}},
		Workers:    []model.Node{{MgmtIP: "10.1.0.5"}},
		K8sVersion: "1.34.3",
		Online:     true,
		CNI:        model.CNICalico,
	}
	cfg.ApplyDefaults()
	if cfg.Registry != model.PublicImageRegistry {
		t.Fatalf("online registry default = %q, want %q", cfg.Registry, model.PublicImageRegistry)
	}
	if cfg.KubeVIPEnabled() {
		t.Error("kube-vip must be disabled for single-master no-VIP")
	}
	k8s, _ := model.ParseK8sVersion(cfg.K8sVersion)
	out := GenerateInitConfig(cfg, k8s)
	for _, m := range []string{
		"imageRepository: registry.k8s.io",
		"controlPlaneEndpoint: 10.1.0.4:6443",
		"advertiseAddress: 10.1.0.4",
	} {
		if !strings.Contains(out, m) {
			t.Errorf("kubeadm config missing %q\n---\n%s", m, out)
		}
	}
}

func TestBYOHDefaultsAndImageRepo(t *testing.T) {
	cfg := &model.Config{
		Masters:    []model.Node{{Name: "master-1", MgmtIP: "10.1.0.4"}},
		Workers:    []model.Node{{MgmtIP: "10.1.0.5"}},
		K8sVersion: "1.34.3",
		BYOH:       true,
		CNI:        model.CNICalico,
	}
	cfg.ApplyDefaults()
	if cfg.Registry != model.DefaultCKPRegistry {
		t.Errorf("BYOH registry default = %q, want %q", cfg.Registry, model.DefaultCKPRegistry)
	}
	// BYOHImage stays empty by design — the embedded bundle manifest owns it.
	if cfg.BYOHImage != "" {
		t.Errorf("BYOHImage should stay empty (manifest owns it), got %q", cfg.BYOHImage)
	}
	k8s, _ := model.ParseK8sVersion(cfg.K8sVersion)
	out := GenerateInitConfig(cfg, k8s)
	if !strings.Contains(out, "imageRepository: docker.io/coredgeio") {
		t.Errorf("BYOH kubeadm config should pull images from the CKP registry:\n%s", out)
	}
}

func TestValidPhase(t *testing.T) {
	if !ValidPhase("control-plane-init") {
		t.Error("control-plane-init should be valid")
	}
	if ValidPhase("nope") {
		t.Error("nope should be invalid")
	}
}

// NGCO-596. The bootstrap kubeconfig must be one the kubeadm verb about to run
// actually writes before it starts the kubelet.
//
// `kubeadm join --control-plane` never writes super-admin.conf — it is an
// init-only artefact — so naming it on a joining master left the path missing
// at kubelet-start, the runtime created a directory there, and every later
// `kubeadm upgrade node` on that master died on it.
func TestBootstrapKubeconfigDiffersForJoinAndInit(t *testing.T) {
	v135 := model.K8sVer{Major: 1, Minor: 35, Patch: 6}
	if got := kubeVIPBootstrapKubeconfig(false, v135); got != "super-admin.conf" {
		t.Errorf("an initialising master should bootstrap on super-admin.conf, got %q", got)
	}
	if got := kubeVIPBootstrapKubeconfig(true, v135); got != "admin.conf" {
		t.Errorf("a JOINING master must not reference super-admin.conf — kubeadm join never "+
			"creates it, and the missing path becomes a directory. Got %q", got)
	}
}

// The rendered manifest is what lands on disk, so check the manifest, not the
// helper. A joining master's hostPath must never say super-admin.conf.
func TestJoiningMasterManifestNeverReferencesSuperAdmin(t *testing.T) {
	// kube-vip's real output shape: a volumeMount whose key is mountPath, and a
	// hostPath whose key is path. Only the second may be rewritten.
	fixture := `spec:
  containers:
  - name: kube-vip
    volumeMounts:
    - mountPath: /etc/kubernetes/admin.conf
      name: kubeconfig
  volumes:
  - hostPath:
      path: /etc/kubernetes/admin.conf
    name: kubeconfig
`
	for _, tc := range []struct {
		joining bool
		want    string
	}{
		{false, "super-admin.conf"},
		{true, "admin.conf"},
	} {
		// The production sed, with the production substitution.
		expr := "s#path: /etc/kubernetes/admin.conf#path: /etc/kubernetes/" +
			kubeVIPBootstrapKubeconfig(tc.joining, model.K8sVer{Major: 1, Minor: 35, Patch: 6}) + "#"
		cmd := exec.Command("sed", expr)
		cmd.Stdin = strings.NewReader(fixture)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("sed failed: %v", err)
		}
		got := string(out)

		if !strings.Contains(got, "path: /etc/kubernetes/"+tc.want+"\n") {
			t.Errorf("joining=%v: hostPath is not %s:\n%s", tc.joining, tc.want, got)
		}
		if tc.joining && strings.Contains(got, "super-admin.conf") {
			t.Errorf("a joining master's manifest names super-admin.conf, which kubeadm join "+
				"never creates:\n%s", got)
		}
		// The volumeMount must survive untouched — the container still reads
		// /etc/kubernetes/admin.conf whatever the host file is called.
		if !strings.Contains(got, "mountPath: /etc/kubernetes/admin.conf") {
			t.Errorf("joining=%v: the volumeMount was rewritten as well as the hostPath:\n%s", tc.joining, got)
		}
	}
}

// requireGNUSedInPlace skips when the local sed is BSD.
//
// The production script uses GNU `sed -i EXPR FILE`, which is right for the
// nodes (Linux) and unusable on macOS, where -i takes a mandatory suffix. The
// test runs the real script rather than a rewritten copy, so it can only run
// where that form works. It runs for real in CI; this skip exists so a macOS
// run says why it did nothing instead of quietly passing.
func requireGNUSedInPlace(t *testing.T) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(f, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("sed", "-i", "s#x#y#", f).Run(); err != nil {
		t.Skip("local sed does not accept GNU-style `sed -i EXPR FILE`; this test needs GNU sed (it runs in CI)")
	}
}

// The swap has to move BOTH bootstrap kubeconfigs onto admin-localhost.conf.
//
// Run against real manifests rather than grepping the script: the previous
// version asserted that "super-admin.conf" and "admin.conf" appear in the
// script text, and both appear in its explanatory comments — so it passed
// whatever the executable part did (Copilot review).
func TestSwapHandlesBothBootstrapKubeconfigs(t *testing.T) {
	requireGNUSedInPlace(t)
	for _, from := range []string{"super-admin.conf", "admin.conf"} {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "kube-vip.yaml")
		if err := os.WriteFile(manifest, []byte(kubeVIPManifestFixture("img:v1", from)), 0o644); err != nil {
			t.Fatal(err)
		}
		admin := filepath.Join(dir, "admin.conf")
		if err := os.WriteFile(admin, []byte("server: https://10.0.0.1:6443\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// The real script, with the absolute paths pointed at the temp tree.
		script := strings.NewReplacer(
			"/etc/kubernetes/manifests/kube-vip.yaml", manifest,
			"ADMIN=/etc/kubernetes/admin.conf", "ADMIN="+admin,
			"LOCAL=/etc/kubernetes/admin-localhost.conf", "LOCAL="+filepath.Join(dir, "admin-localhost.conf"),
		).Replace(swapKubeVIPScript())
		out, err := exec.Command("bash", "-c", script).CombinedOutput()
		if err != nil {
			t.Fatalf("from %s: swap failed: %v\n%s", from, err, out)
		}

		got, rerr := os.ReadFile(manifest)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if !strings.Contains(string(got), "path: /etc/kubernetes/admin-localhost.conf") {
			t.Errorf("from %s: the hostPath was not swapped onto admin-localhost.conf:\n%s", from, got)
		}
		if strings.Contains(string(got), "path: /etc/kubernetes/"+from) {
			t.Errorf("from %s: the old hostPath is still there:\n%s", from, got)
		}
		// The volumeMount must survive: the container still reads
		// /etc/kubernetes/admin.conf whatever the host file is called.
		if !strings.Contains(string(got), "mountPath: /etc/kubernetes/admin.conf") {
			t.Errorf("from %s: the volumeMount was rewritten too:\n%s", from, got)
		}
		if !strings.Contains(string(out), "swapped kube-vip kubeconfig: "+from) {
			t.Errorf("from %s: the swap is not reported: %s", from, out)
		}
	}
}

// Re-running must be a no-op — this runs after every init and every join.
func TestSwapIsIdempotent(t *testing.T) {
	requireGNUSedInPlace(t)
	dir := t.TempDir()
	manifest := filepath.Join(dir, "kube-vip.yaml")
	if err := os.WriteFile(manifest, []byte(kubeVIPManifestFixture("img:v1", "admin-localhost.conf")), 0o644); err != nil {
		t.Fatal(err)
	}
	admin := filepath.Join(dir, "admin.conf")
	if err := os.WriteFile(admin, []byte("server: https://10.0.0.1:6443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := strings.NewReplacer(
		"/etc/kubernetes/manifests/kube-vip.yaml", manifest,
		"ADMIN=/etc/kubernetes/admin.conf", "ADMIN="+admin,
		"LOCAL=/etc/kubernetes/admin-localhost.conf", "LOCAL="+filepath.Join(dir, "admin-localhost.conf"),
	).Replace(swapKubeVIPScript())
	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("second run failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "already on admin-localhost.conf") {
		t.Errorf("a second run did not recognise the manifest as already swapped: %s", out)
	}
}

// kubeVIPManifestFixture is what kube-vip actually emits, reduced to the parts
// the freshness check reads: the label, the image, and the hostPath.
func kubeVIPManifestFixture(image, kubeconfig string) string {
	return `apiVersion: v1
kind: Pod
metadata:
  name: kube-vip
  namespace: kube-system
  labels:
    component: kube-vip
spec:
  containers:
  - name: kube-vip
    image: ` + image + `
    volumeMounts:
    - mountPath: /etc/kubernetes/admin.conf
      name: kubeconfig
  volumes:
  - hostPath:
      path: /etc/kubernetes/` + kubeconfig + `
    name: kubeconfig
`
}

// A manifest left by the OLD code still points at super-admin.conf. On a
// joining master the freshness check must NOT accept it just because the label
// and image happen to match — that skips regeneration and keeps the exact
// broken bootstrap path this branch exists to remove (Copilot review).
func TestStaleSuperAdminManifestIsRegeneratedOnAJoiningMaster(t *testing.T) {
	const image = "reg.local:5000/coredgeio/kube-vip:v1.1.1"
	dir := t.TempDir()
	p := dir + "/kube-vip.yaml"
	// Same image, same label — only the kubeconfig is stale.
	if err := os.WriteFile(p, []byte(kubeVIPManifestFixture(image, "super-admin.conf")), 0o644); err != nil {
		t.Fatal(err)
	}

	fellThrough, out := runKubeVIPFreshnessWithKC(t, p, image, "admin.conf")
	if !fellThrough {
		t.Fatalf("a manifest still pointing at super-admin.conf was accepted on a joining master, "+
			"so it is never regenerated and the invalid path survives:\n%s", out)
	}
	if !strings.Contains(out, "super-admin.conf") || !strings.Contains(out, "admin.conf") {
		t.Errorf("the regeneration message does not say what was found and what was wanted:\n%s", out)
	}
}

// The converse: a node that already finished sits on admin-localhost.conf after
// the swap. Regenerating it back onto a bootstrap kubeconfig would undo a
// completed step, so that has to be accepted.
func TestCompletedNodeOnAdminLocalhostIsNotRegenerated(t *testing.T) {
	const image = "reg.local:5000/coredgeio/kube-vip:v1.1.1"
	dir := t.TempDir()
	p := dir + "/kube-vip.yaml"
	if err := os.WriteFile(p, []byte(kubeVIPManifestFixture(image, "admin-localhost.conf")), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, wantKC := range []string{"admin.conf", "super-admin.conf"} {
		fellThrough, out := runKubeVIPFreshnessWithKC(t, p, image, wantKC)
		if fellThrough {
			t.Errorf("a completed node (admin-localhost.conf) was regenerated back onto %s:\n%s", wantKC, out)
		}
	}
}

// And the matching case must still skip: a joining master whose manifest
// already points at admin.conf is correct and must not be rewritten.
func TestCorrectJoiningManifestIsLeftAlone(t *testing.T) {
	const image = "reg.local:5000/coredgeio/kube-vip:v1.1.1"
	dir := t.TempDir()
	p := dir + "/kube-vip.yaml"
	if err := os.WriteFile(p, []byte(kubeVIPManifestFixture(image, "admin.conf")), 0o644); err != nil {
		t.Fatal(err)
	}

	fellThrough, out := runKubeVIPFreshnessWithKC(t, p, image, "admin.conf")
	if fellThrough {
		t.Errorf("a correct joining manifest was regenerated needlessly:\n%s", out)
	}
}

// NGCO-596, second half (Copilot review). super-admin.conf did not exist before
// kubeadm v1.29 — the constant SuperAdminKubeConfigFileName appears on
// release-1.29 and nowhere on release-1.28 — and ckpctl still publishes a 1.28.3
// bundle. Naming it on a 1.28 bootstrap master reproduces the exact failure this
// branch removes: the path is never written, the runtime creates a directory
// there, and kubeadm is broken on that node from then on.
func TestBootstrapKubeconfigAvoidsSuperAdminBeforeK8s129(t *testing.T) {
	for _, tc := range []struct {
		ver  string
		want string
	}{
		{"1.28.3", "admin.conf"},
		{"1.29.0", "super-admin.conf"},
		{"1.35.6", "super-admin.conf"},
	} {
		t.Run(tc.ver, func(t *testing.T) {
			v, err := model.ParseK8sVersion(tc.ver)
			if err != nil {
				t.Fatalf("parse %s: %v", tc.ver, err)
			}
			if got := kubeVIPBootstrapKubeconfig(false, v); got != tc.want {
				t.Errorf("an initialising master on %s should bootstrap on %s, got %q",
					tc.ver, tc.want, got)
			}
			// A joining master never references super-admin.conf on any version.
			if got := kubeVIPBootstrapKubeconfig(true, v); got != "admin.conf" {
				t.Errorf("a joining master on %s got %q, want admin.conf", tc.ver, got)
			}
		})
	}
}

// The rendered manifest is what lands on disk, so assert on the real script.
// An unknown/absent version must not fall back to super-admin.conf: we cannot
// tell whether the file exists, and a placeholder directory is permanent while
// a pre-RBAC 403 against admin.conf is transient and retried.
func TestRenderedManifestPicksTheKubeconfigForTheConfiguredVersion(t *testing.T) {
	for _, tc := range []struct {
		name, ver, want, reject string
	}{
		{"1.28 init", "1.28.3", "admin.conf", "super-admin.conf"},
		{"1.35 init", "1.35.6", "super-admin.conf", ""},
		{"unset version", "", "admin.conf", "super-admin.conf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &model.Config{
				Masters:    []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
				VIP:        "10.0.0.100",
				K8sVersion: tc.ver,
				KubeVIP:    model.KubeVIP{Image: "registry.local:5000/coredgeio/kube-vip", Version: "v1.1.1"},
			}
			var buf bytes.Buffer
			run := runner.New(&model.Config{DryRun: true})
			run.Log = &buf
			d := &Deployer{Cfg: cfg, Run: run, Log: &buf}
			if err := d.installKubeVIPManifest(cfg.Masters[0], false); err != nil {
				t.Fatalf("installKubeVIPManifest: %v", err)
			}
			// The dry-run trace carries the script shell-quoted, so compare
			// against a copy with the quoting removed.
			traced := buf.String()
			plain := strings.NewReplacer("'", "", `\`, "").Replace(traced)
			if !strings.Contains(plain, "WANT_KC="+tc.want+"\n") {
				t.Errorf("the freshness check does not want %s on %q:\n%s", tc.want, tc.ver, traced)
			}
			// The WHOLE expression, not just the replacement: on 1.28 the two
			// halves are both admin.conf, so matching the replacement alone
			// would pass no matter what the code did.
			wantSed := "s#path: /etc/kubernetes/admin.conf#path: /etc/kubernetes/" + tc.want + "#"
			if !strings.Contains(plain, wantSed) {
				t.Errorf("the hostPath rewrite is not %q on %q:\n%s", wantSed, tc.ver, traced)
			}
			if tc.reject != "" && strings.Contains(traced, tc.reject) {
				t.Errorf("the manifest still names %s on %q, which kubeadm never writes there:\n%s",
					tc.reject, tc.ver, traced)
			}
		})
	}
}
