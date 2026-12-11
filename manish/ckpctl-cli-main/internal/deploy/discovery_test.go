package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// liveNodesFixture is a trimmed but realistic `kubectl get nodes -o json`
// shape: two masters (node-role.kubernetes.io/control-plane present, one
// with an extra Hostname address to prove InternalIP is picked specifically,
// not just "the first address"), one worker, and one node mid-join with no
// InternalIP reported yet at all.
const liveNodesFixture = `{
  "items": [
    {
      "metadata": {
        "name": "master-1",
        "labels": {"node-role.kubernetes.io/control-plane": "", "kubernetes.io/hostname": "master-1"}
      },
      "status": {
        "addresses": [
          {"type": "InternalIP", "address": "10.0.0.1"},
          {"type": "Hostname", "address": "master-1"}
        ]
      }
    },
    {
      "metadata": {
        "name": "master-2",
        "labels": {"node-role.kubernetes.io/control-plane": ""}
      },
      "status": {
        "addresses": [{"type": "InternalIP", "address": "10.0.0.2"}]
      }
    },
    {
      "metadata": {
        "name": "worker-1",
        "labels": {"kubernetes.io/hostname": "worker-1"}
      },
      "status": {
        "addresses": [{"type": "InternalIP", "address": "10.0.0.3"}]
      }
    },
    {
      "metadata": {
        "name": "worker-2-joining",
        "labels": {}
      },
      "status": {
        "addresses": [{"type": "Hostname", "address": "worker-2-joining"}]
      }
    }
  ]
}`

func TestParseLiveNodesRoleAndIP(t *testing.T) {
	masters, workers, _, err := parseLiveNodes(liveNodesFixture)
	if err != nil {
		t.Fatalf("parseLiveNodes: %v", err)
	}
	if len(masters) != 2 {
		t.Fatalf("masters = %+v, want 2 (node-role.kubernetes.io/control-plane present)", masters)
	}
	if len(workers) != 1 {
		t.Fatalf("workers = %+v, want 1 (worker-2-joining has no InternalIP and must be skipped)", workers)
	}
	byName := map[string]string{}
	for _, m := range masters {
		byName[m.Name] = m.MgmtIP
	}
	if byName["master-1"] != "10.0.0.1" {
		t.Errorf("master-1 IP = %q, want 10.0.0.1 (must pick InternalIP specifically, not the Hostname address)", byName["master-1"])
	}
	if byName["master-2"] != "10.0.0.2" {
		t.Errorf("master-2 IP = %q, want 10.0.0.2", byName["master-2"])
	}
	if workers[0].Name != "worker-1" || workers[0].MgmtIP != "10.0.0.3" {
		t.Errorf("worker = %+v, want worker-1 @ 10.0.0.3", workers[0])
	}
}

// TestParseLiveNodesSkipsNodeWithNoInternalIP: a node mid-join (kubelet
// registered but no InternalIP reported yet) must never be usable as a
// cordon/drain/remove target — it's not a real, addressable member yet.
func TestParseLiveNodesSkipsNodeWithNoInternalIP(t *testing.T) {
	masters, workers, _, err := parseLiveNodes(liveNodesFixture)
	if err != nil {
		t.Fatalf("parseLiveNodes: %v", err)
	}
	all := append(append([]model.Node{}, masters...), workers...)
	for _, n := range all {
		if n.Name == "worker-2-joining" {
			t.Fatal("a node with no reported InternalIP must not appear in the discovered topology at all")
		}
	}
}

// splitIPFixture reproduces a real cluster topology hit live 2026-08-17:
// masters reachable for SSH only via a floating/management IP distinct from
// the internal advertise IP kubelet actually reports. master-split carries
// the mgmtIPAnnotation recording its real SSH IP; master-legacy has none, as
// if joined by a ckpctl build from before this fix existed.
const splitIPFixture = `{
  "items": [
    {
      "metadata": {
        "name": "master-split",
        "labels": {"node-role.kubernetes.io/control-plane": ""},
        "annotations": {"ckpctl.io/mgmt-ip": "172.16.105.109"}
      },
      "status": {
        "addresses": [{"type": "InternalIP", "address": "10.0.3.56"}]
      }
    },
    {
      "metadata": {
        "name": "master-legacy",
        "labels": {"node-role.kubernetes.io/control-plane": ""}
      },
      "status": {
        "addresses": [{"type": "InternalIP", "address": "10.0.3.57"}]
      }
    }
  ]
}`

// TestParseLiveNodesPrefersMgmtIPAnnotationOverInternalIP pins the fix for a
// real bug found live 2026-08-17: --seed discovery had no way to know a
// node's actual SSH-reachable address on a cluster deployed with
// --master-node-ips/--worker-node-ips (mgmt IP != advertise IP) — it could
// only guess MgmtIP == InternalIP, which is simply wrong there, silently
// pointing runner.Sudo (always node.MgmtIP, never NodeIP) at an address
// unreachable from outside the cluster's own internal network. The fix:
// every node's real MgmtIP is annotated onto its own Node object as it
// joins (annotateMgmtIPs); parseLiveNodes must read that back in preference
// to InternalIP, and separately record InternalIP as NodeIP (it's always
// correct as the advertise address — kubelet reported it itself).
func TestParseLiveNodesPrefersMgmtIPAnnotationOverInternalIP(t *testing.T) {
	masters, _, guessed, err := parseLiveNodes(splitIPFixture)
	if err != nil {
		t.Fatalf("parseLiveNodes: %v", err)
	}
	byName := map[string]model.Node{}
	for _, m := range masters {
		byName[m.Name] = m
	}
	split := byName["master-split"]
	if split.MgmtIP != "172.16.105.109" {
		t.Errorf("master-split MgmtIP = %q, want the annotated floating IP 172.16.105.109, not the InternalIP", split.MgmtIP)
	}
	if split.NodeIP != "10.0.3.56" {
		t.Errorf("master-split NodeIP = %q, want the InternalIP 10.0.3.56 (advertise address is always correct)", split.NodeIP)
	}
	if got := split.AdvertiseIP(); got != "10.0.3.56" {
		t.Errorf("master-split AdvertiseIP() = %q, want 10.0.3.56 — the join/etcd advertise address must stay internal even though MgmtIP is now the floating IP", got)
	}
	for _, name := range guessed {
		if name == "master-split" {
			t.Errorf("guessed = %v, must NOT include master-split — it has a recorded annotation, this isn't a guess", guessed)
		}
	}
}

// TestParseLiveNodesFallsBackToInternalIPWithoutAnnotation: a cluster joined
// by a ckpctl build from before mgmtIPAnnotation existed has no annotation
// at all — discovery must degrade to the old (best-effort, correct whenever
// mgmt IP == advertise IP) behavior, never error or drop the node.
func TestParseLiveNodesFallsBackToInternalIPWithoutAnnotation(t *testing.T) {
	masters, _, guessed, err := parseLiveNodes(splitIPFixture)
	if err != nil {
		t.Fatalf("parseLiveNodes: %v", err)
	}
	byName := map[string]model.Node{}
	for _, m := range masters {
		byName[m.Name] = m
	}
	legacy := byName["master-legacy"]
	if legacy.MgmtIP != "10.0.3.57" {
		t.Errorf("master-legacy MgmtIP = %q, want the InternalIP fallback 10.0.3.57 (no annotation present)", legacy.MgmtIP)
	}
	// The fallback must be reported, not silent — this is the fix for the PR
	// review finding that "no log when the guess fires" turned the normal
	// case (any pre-#62 cluster) into an invisible landmine.
	found := false
	for _, name := range guessed {
		if name == "master-legacy" {
			found = true
		}
	}
	if !found {
		t.Errorf("guessed = %v, want it to include master-legacy (no annotation, MgmtIP was guessed)", guessed)
	}
}

func TestParseLiveNodesErrorsOnZeroMasters(t *testing.T) {
	_, _, _, err := parseLiveNodes(`{"items":[{"metadata":{"name":"worker-1","labels":{}},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.3"}]}}]}`)
	if err == nil {
		t.Fatal("expected an error when live discovery finds zero control-plane nodes")
	}
}

func TestParseLiveNodesErrorsOnInvalidJSON(t *testing.T) {
	if _, _, _, err := parseLiveNodes("not json"); err == nil {
		t.Fatal("expected an error on invalid JSON")
	}
}

// realKubeVIPManifest is a real generated kube-vip static pod manifest,
// captured live 2026-08-17 (internal/deploy/kubevip.go's own template
// output) — it MUST list several env vars before "address" (vip_arp comes
// first with value "true"), which is exactly what makes the naive "grab the
// first value: line" extraction wrong.
const realKubeVIPManifest = `apiVersion: v1
kind: Pod
metadata:
  name: kube-vip
  namespace: kube-system
spec:
  containers:
  - args:
    - manager
    env:
    - name: vip_arp
      value: "true"
    - name: port
      value: "6443"
    - name: vip_interface
      value: ens3
    - name: address
      value: 10.0.0.100
    - name: prometheus_server
      value: :2112
    image: docker.io/coredgeio/kube-vip:v1.1.1
`

// TestVIPProbeScriptExtractsTheRightValue pins a real bug caught and fixed
// during review, BEFORE it ever shipped, 2026-08-17: the manifest has one
// "value:" line per env var, and vip_arp's ("true") always appears before
// address's — a naive `grep -m1 'value:'` would silently return "true" as
// the "VIP", not 10.0.0.100. This runs the actual probe script (the same
// text DiscoverClusterMetadata sends over SSH) locally via bash against a
// real captured manifest, so it exercises the genuine extraction logic, not
// just a description of it.
func TestVIPProbeScriptExtractsTheRightValue(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available in this environment")
	}
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "kube-vip.yaml")
	if err := os.WriteFile(manifestPath, []byte(realKubeVIPManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	// vipProbeScript() hardcodes the real manifest path (correct for
	// production — the file always lives there); point THIS run at the temp
	// fixture instead, same script otherwise.
	script := strings.ReplaceAll(vipProbeScript(), "/etc/kubernetes/manifests/kube-vip.yaml", manifestPath)
	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("script failed: %v\noutput: %s", err, out)
	}
	got := strings.TrimSpace(string(out))
	if got != "10.0.0.100" {
		t.Errorf("vipProbeScript extracted %q, want the real VIP 10.0.0.100 (not vip_arp's \"true\" or any other env var's value)", got)
	}
}

// TestVIPProbeScriptNoManifestMeansNoVIP: a masters-only or no-kube-vip
// cluster has no manifest at all — the probe must return empty, not error,
// so DiscoverClusterMetadata correctly treats "no VIP" as normal rather than
// a failure.
func TestVIPProbeScriptNoManifestMeansNoVIP(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available in this environment")
	}
	script := strings.ReplaceAll(vipProbeScript(), "/etc/kubernetes/manifests/kube-vip.yaml", filepath.Join(t.TempDir(), "does-not-exist.yaml"))
	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("script failed: %v\noutput: %s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "" {
		t.Errorf("expected empty output when no kube-vip manifest exists, got %q", got)
	}
}
