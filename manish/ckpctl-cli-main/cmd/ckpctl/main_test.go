package main

import (
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/deploy"
	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/pack"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// captureStderr redirects os.Stderr for the duration of fn and returns
// everything written to it — the dry-run runner traces every SSH command it
// WOULD run here, which is the only way to assert what a command actually
// touches without a live target.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fn()
	w.Close()
	os.Stderr = orig
	return <-done
}

// TestAddonOrdering proves the post-deploy install order always lands
// rook-ceph before cdi before kubevirt (DataVolume/StorageClass dependency),
// regardless of the order --addons/the prereq form listed them in, while
// preserving relative order among unrelated add-ons (stable sort).
func TestAddonOrdering(t *testing.T) {
	cases := [][]string{
		{"kubevirt", "cdi", "rook-ceph"},
		{"monitoring", "kubevirt", "metallb", "cdi", "rook-ceph"},
		{"rook-ceph", "cdi", "kubevirt"}, // already-correct order stays correct
		{"metallb", "longhorn"},          // no ordering constraint among these
	}
	for _, addons := range cases {
		ordered := append([]string(nil), addons...)
		sort.SliceStable(ordered, func(i, j int) bool { return addonWeight(ordered[i]) < addonWeight(ordered[j]) })

		pos := map[string]int{}
		for i, name := range ordered {
			pos[name] = i
		}
		if r, ok1 := pos["rook-ceph"]; ok1 {
			if c, ok2 := pos["cdi"]; ok2 && r >= c {
				t.Errorf("input %v: rook-ceph (pos %d) must come before cdi (pos %d), got %v", addons, r, c, ordered)
			}
			if k, ok2 := pos["kubevirt"]; ok2 && r >= k {
				t.Errorf("input %v: rook-ceph (pos %d) must come before kubevirt (pos %d), got %v", addons, r, k, ordered)
			}
		}
		if c, ok1 := pos["cdi"]; ok1 {
			if k, ok2 := pos["kubevirt"]; ok2 && c >= k {
				t.Errorf("input %v: cdi (pos %d) must come before kubevirt (pos %d), got %v", addons, c, k, ordered)
			}
		}
		if len(ordered) != len(addons) {
			t.Errorf("input %v: ordering changed the addon count, got %v", addons, ordered)
		}
	}
}

// TestTrailingArgsRejected pins the space-separated-node-list guard: flag
// parsing stops at the first bare value, so leftover args must be named as the
// cause instead of surfacing as a baffling downstream error.
func TestTrailingArgsRejected(t *testing.T) {
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	if err := fs.Parse([]string{"--masters", "10.0.0.1", "10.0.0.2", "--k8s-version", "1.35.6"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	_, err := buildConfig(fs, c)
	if err == nil || !strings.Contains(err.Error(), "10.0.0.2") || !strings.Contains(err.Error(), "COMMA") {
		t.Fatalf("expected unexpected-argument error naming the stray value, got: %v", err)
	}
}

// TestBundleInstallExternalLB pins the `bundle install --no-kube-vip` wiring.
// bundle install builds its config inline (not via buildConfig), so this locks
// that --no-kube-vip flips a multi-master cluster onto the external-LB path
// (kube-vip disabled, ExternalLB true) exactly like `deploy --no-kube-vip` —
// the fix for the customer whose one-shot install silently died because
// bundle install had no such flag. A --vip WITHOUT --no-kube-vip must default
// to kube-vip serving the VIP.
func TestBundleInstallExternalLB(t *testing.T) {
	st := &pack.Staged{
		NodeIP:      "10.0.0.1",
		RegistryRef: "10.0.0.1:5000/coredgeio",
		AptRepoURL:  "http://10.0.0.1:8080",
		Manifest:    pack.Manifest{K8sVersion: "1.35.6", OS: "rhel", CNI: "calico", CalicoVer: "v3.30.6"},
	}
	masters := "10.0.0.1,10.0.0.2,10.0.0.3"

	// --no-kube-vip: the VIP is served by an external LB.
	ext := buildBundleInstallConfig(st, masters, "10.0.0.4", "10.0.0.9", "cloud-user", "", "pw", true)
	if ext.KubeVIP.Enabled == nil || *ext.KubeVIP.Enabled {
		t.Error("--no-kube-vip must disable kube-vip on bundle install")
	}
	if !ext.ExternalLB() {
		t.Error("--no-kube-vip + --vip must put the cluster on the external-LB path (ExternalLB true)")
	}
	if ext.ControlPlaneEndpoint() != "10.0.0.9:6443" {
		t.Errorf("control-plane endpoint = %q, want the external LB VIP 10.0.0.9:6443", ext.ControlPlaneEndpoint())
	}

	// default (no --no-kube-vip): kube-vip serves the VIP on the masters.
	kv := buildBundleInstallConfig(st, masters, "10.0.0.4", "10.0.0.9", "cloud-user", "", "pw", false)
	if !kv.KubeVIPEnabled() {
		t.Error("a --vip without --no-kube-vip must default to kube-vip (KubeVIPEnabled true)")
	}
	if kv.ExternalLB() {
		t.Error("without --no-kube-vip the cluster must NOT be on the external-LB path")
	}
}

// A masters-only (0-worker) HA cluster is not "single node", so ScheduleOnMaster
// is NOT implied — the CLI flag is the only way to make workloads/CoreDNS
// schedulable there. Guards the 3-master/0-worker cloud scenario (Azure).
func TestScheduleOnMasterFlag(t *testing.T) {
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	if err := fs.Parse([]string{
		"--masters", "10.20.1.6,10.20.1.8,10.20.1.7",
		"--vip", "10.20.1.4", "--no-kube-vip",
		"--schedule-workload-to-master",
		"--k8s-version", "1.35.6", "--os", "ubuntu",
	}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if !cfg.ScheduleOnMaster {
		t.Error("--schedule-workload-to-master should set ScheduleOnMaster")
	}
	if !cfg.Schedulable() {
		t.Error("a masters-only cluster with the flag must be Schedulable()")
	}
	if cfg.KubeVIP.Enabled == nil || *cfg.KubeVIP.Enabled {
		t.Error("--no-kube-vip should disable kube-vip")
	}
	if cfg.ControlPlaneEndpoint() != "10.20.1.4:6443" {
		t.Errorf("control-plane endpoint = %q, want the external LB VIP 10.20.1.4:6443", cfg.ControlPlaneEndpoint())
	}
	// Sanity: without the flag, the same topology is NOT schedulable.
	fs2 := flag.NewFlagSet("deploy", flag.ContinueOnError)
	c2 := &cliFlags{}
	registerCommon(fs2, c2)
	_ = fs2.Parse([]string{"--masters", "10.20.1.6,10.20.1.8,10.20.1.7", "--vip", "10.20.1.4", "--k8s-version", "1.35.6", "--os", "ubuntu"})
	cfg2, err := buildConfig(fs2, c2)
	if err != nil {
		t.Fatalf("buildConfig(no flag): %v", err)
	}
	if cfg2.Schedulable() {
		t.Error("masters-only WITHOUT the flag must not be Schedulable() — else the gap is silent")
	}
}

// TestNodeAddMergesWithState proves NGCO-204 is fixed: `node add --workers <new>`
// must ADD the new node as worker-2 (preserving the existing worker-1 from
// state), not re-use the worker-1 identity. buildConfig replaces the worker list
// with just the new IP (and would name it worker-1); mergeAddedNodes restores the
// saved cluster and numbers the addition worker-2.
func TestNodeAddMergesWithState(t *testing.T) {
	t.Chdir(t.TempDir())
	state := `{
      "completed": {"validate": true, "workers-join": true},
      "k8s_version": "1.35.6",
      "vip": "192.168.109.18",
      "config": {
        "masters": [
          {"name":"master-1","mgmt_ip":"192.168.109.50","role":"master"},
          {"name":"master-2","mgmt_ip":"192.168.109.40","role":"master"},
          {"name":"master-3","mgmt_ip":"192.168.109.23","role":"master"}
        ],
        "workers": [
          {"name":"worker-1","mgmt_ip":"192.168.109.48","role":"worker"}
        ],
        "vip":"192.168.109.18","k8s_version":"1.35.6","os":"ubuntu","byoh":true,"cni":"calico"
      }
    }`
	if err := os.WriteFile("ckpctl-state.json", []byte(state), 0o644); err != nil {
		t.Fatal(err)
	}

	fs := flag.NewFlagSet("node add", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	if err := fs.Parse([]string{"--workers", "192.168.109.59"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if err := mergeAddedNodes(fs, c, cfg); err != nil {
		t.Fatalf("mergeAddedNodes: %v", err)
	}

	if len(cfg.Masters) != 3 {
		t.Fatalf("masters = %d, want 3 (saved masters must survive node add)", len(cfg.Masters))
	}
	if len(cfg.Workers) != 2 {
		t.Fatalf("workers = %d, want 2 (existing worker-1 + new worker-2)", len(cfg.Workers))
	}
	byIP := map[string]string{}
	for _, w := range cfg.Workers {
		byIP[w.MgmtIP] = w.Name
	}
	if byIP["192.168.109.48"] != "worker-1" {
		t.Errorf("existing worker .48 = %q, want worker-1", byIP["192.168.109.48"])
	}
	if byIP["192.168.109.59"] != "worker-2" {
		t.Errorf("new worker .59 = %q, want worker-2 (NGCO-204)", byIP["192.168.109.59"])
	}
}

// TestNodeAddAppliesMasterNodeIPs pins a real bug found live 2026-08-16:
// `node add --masters <floating-ip> --master-node-ips <internal-ip>` on a
// cluster with a saved ckpctl-state.json silently dropped --master-node-ips
// for the newly added master — appendNewNodes rebuilt it as bare
// `model.Node{MgmtIP: ip}` with no NodeIP, discarding what buildConfig had
// already set moments earlier, so AdvertiseIP() fell back to the floating
// IP. On a real cloud VM that floating IP isn't a local address at all
// (never bound to the guest NIC), so kubeadm generated an etcd static pod
// that tried to bind its peer listener to it and etcd fatal'd with "cannot
// assign requested address" — the join silently produced a broken master.
// Also covers the same bug for --workers/--worker-node-ips.
// TestSubtractRemovedOnlyDropsActuallyRemovedNodes pins a real bug found by
// Copilot review, 2026-08-17: node remove's inventory persistence used to
// blindly set d.Cfg.Masters/Workers to resolveNodeTargets' remainingMasters/
// remainingWorkers, computed from --remove BEFORE RemoveNodes ever ran —
// assuming every named target was actually removed. Once RemoveNodes started
// gating on drain/Ceph-rebalance/etcd-member-removal failures (skipping the
// rest of that node's pipeline entirely, leaving it fully present in the
// live cluster), that assumption became false: a node whose safety gate
// failed would still get silently dropped from ckpctl-state.json, even
// though `kubectl get nodes` still lists it. subtractRemoved fixes this by
// reconciling against RemoveNodes' own returned removed set instead.
func TestSubtractRemovedOnlyDropsActuallyRemovedNodes(t *testing.T) {
	all := []model.Node{
		{Name: "master-2", MgmtIP: "10.0.0.2", Role: model.RoleMaster},
		{Name: "worker-1", MgmtIP: "10.0.0.3", Role: model.RoleWorker},
		{Name: "worker-2", MgmtIP: "10.0.0.4", Role: model.RoleWorker},
	}
	// Simulate: --remove named worker-1 and worker-2, but worker-1's drain
	// failed (RemoveNodes skipped it, so it's NOT in removed) while worker-2
	// was actually removed.
	removed := []model.Node{{Name: "worker-2", MgmtIP: "10.0.0.4", Role: model.RoleWorker}}
	got := subtractRemoved(all, removed)
	if len(got) != 2 {
		t.Fatalf("subtractRemoved = %+v, want 2 nodes (master-2 and worker-1, since worker-1's removal was gated/skipped)", got)
	}
	byIP := map[string]bool{}
	for _, n := range got {
		byIP[n.MgmtIP] = true
	}
	if !byIP["10.0.0.2"] {
		t.Error("master-2 (never targeted) must survive")
	}
	if !byIP["10.0.0.3"] {
		t.Error("worker-1 (targeted, but its removal was gated/skipped) must NOT be dropped from inventory")
	}
	if byIP["10.0.0.4"] {
		t.Error("worker-2 (actually removed) must be dropped from inventory")
	}
}

func TestNodeAddAppliesMasterNodeIPs(t *testing.T) {
	t.Chdir(t.TempDir())
	state := `{
      "completed": {"validate": true, "workers-join": true},
      "k8s_version": "1.35.6",
      "vip": "10.0.0.100",
      "config": {
        "masters": [
          {"name":"master-1","mgmt_ip":"172.16.105.109","node_ip":"10.0.3.56","role":"master"},
          {"name":"master-2","mgmt_ip":"172.16.105.215","node_ip":"10.0.1.192","role":"master"}
        ],
        "workers": [],
        "vip":"10.0.0.100","k8s_version":"1.35.6","os":"ubuntu","byoh":true,"cni":"kubeovn"
      }
    }`
	if err := os.WriteFile("ckpctl-state.json", []byte(state), 0o644); err != nil {
		t.Fatal(err)
	}

	fs := flag.NewFlagSet("node add", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	if err := fs.Parse([]string{"--masters", "172.16.105.41", "--master-node-ips", "10.0.2.14"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if err := mergeAddedNodes(fs, c, cfg); err != nil {
		t.Fatalf("mergeAddedNodes: %v", err)
	}

	if len(cfg.Masters) != 3 {
		t.Fatalf("masters = %d, want 3 (2 existing + 1 new)", len(cfg.Masters))
	}
	var added model.Node
	found := false
	for _, m := range cfg.Masters {
		if m.MgmtIP == "172.16.105.41" {
			added, found = m, true
		}
	}
	if !found {
		t.Fatalf("new master 172.16.105.41 not present in merged masters: %+v", cfg.Masters)
	}
	if added.NodeIP != "10.0.2.14" {
		t.Errorf("new master's NodeIP = %q, want %q (--master-node-ips silently dropped)", added.NodeIP, "10.0.2.14")
	}
	if got := added.AdvertiseIP(); got != "10.0.2.14" {
		t.Errorf("new master's AdvertiseIP() = %q, want the internal IP 10.0.2.14, not the floating mgmt IP", got)
	}
	// existing masters' node_ip must survive untouched.
	for _, m := range cfg.Masters {
		switch m.Name {
		case "master-1":
			if m.NodeIP != "10.0.3.56" {
				t.Errorf("existing master-1 NodeIP got clobbered: %q", m.NodeIP)
			}
		case "master-2":
			if m.NodeIP != "10.0.1.192" {
				t.Errorf("existing master-2 NodeIP got clobbered: %q", m.NodeIP)
			}
		}
	}
}

// TestNodeAddRejectsStateWithoutInventory: a present-but-inventory-less state
// file must fail node add loudly rather than silently falling back to the
// worker-1 collision (Copilot review on PR #41).
func TestNodeAddRejectsStateWithoutInventory(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("ckpctl-state.json", []byte(`{"completed":{"validate":true}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := flag.NewFlagSet("node add", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	if err := fs.Parse([]string{"--workers", "10.0.0.9"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if err := mergeAddedNodes(fs, c, cfg); err == nil {
		t.Fatal("expected an error when ckpctl-state.json has no inventory snapshot, got nil")
	}
}

// --cluster-config is documented as accepting "the same shape as
// ckpctl-state.json". It did not: the state file wraps the cluster config under
// a "config" key, and unmarshalling it straight into Config produced an EMPTY
// config that failed much later with "no master in the cluster config" —
// pointing the operator at the file rather than at the parse.
//
// Hit for real on the Azure QA cluster while following the flag's own help.
func TestClusterConfigAcceptsBothShapes(t *testing.T) {
	dir := t.TempDir()
	bare := filepath.Join(dir, "bare.json")
	state := filepath.Join(dir, "ckpctl-state.json")

	nodes := `"masters":[{"name":"m1","mgmt_ip":"10.0.0.1","node_ip":"10.0.0.1","role":"master"}]`
	if err := os.WriteFile(bare, []byte(`{`+nodes+`,"ssh_user":"ubuntu"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte(`{"completed":{"validate":true},"config":{`+nodes+`,"ssh_user":"ubuntu"}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	for name, path := range map[string]string{"bare config": bare, "deploy state file": state} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		c := &cliFlags{}
		registerCommon(fs, c)
		if err := fs.Parse([]string{"--cluster-config", path}); err != nil {
			t.Fatalf("%s: parse flags: %v", name, err)
		}
		cfg, err := buildConfig(fs, c)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(cfg.Masters) != 1 || cfg.Masters[0].MgmtIP != "10.0.0.1" {
			t.Errorf("%s: expected one master 10.0.0.1, got %+v", name, cfg.Masters)
		}
	}
}

// A file that parses but yields no cluster must say so at the point of reading,
// not several steps later.
func TestClusterConfigRejectsEmptyResult(t *testing.T) {
	p := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(p, []byte(`{"k8s_version":"1.35.6"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	_ = fs.Parse([]string{"--cluster-config", p})
	if _, err := buildConfig(fs, c); err == nil {
		t.Fatal("a cluster-config with no masters was accepted; want an error naming the file")
	}
}

// --apiserver-cert-extra-sans must accept BOTH comma-separated and repeated
// forms (kubeadm's own flag is comma-separated; --dns here is repeatable, so
// operators will reach for either), and reach the config in order.
func TestAPIServerCertExtraSANsFlag(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"comma-separated", []string{"--apiserver-cert-extra-sans", "api.dev.example.com,203.0.113.10"}},
		{"repeated", []string{"--apiserver-cert-extra-sans", "api.dev.example.com", "--apiserver-cert-extra-sans", "203.0.113.10"}},
		{"mixed with blanks", []string{"--apiserver-cert-extra-sans", " api.dev.example.com , ", "--apiserver-cert-extra-sans", "203.0.113.10"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
			c := &cliFlags{}
			registerCommon(fs, c)
			args := append([]string{"--masters", "10.20.1.6", "--k8s-version", "1.35.6", "--os", "ubuntu"}, tc.args...)
			if err := fs.Parse(args); err != nil {
				t.Fatalf("parse: %v", err)
			}
			cfg, err := buildConfig(fs, c)
			if err != nil {
				t.Fatalf("buildConfig: %v", err)
			}
			want := []string{"api.dev.example.com", "203.0.113.10"}
			if len(cfg.APIServerCertSANs) != len(want) {
				t.Fatalf("got %v, want %v", cfg.APIServerCertSANs, want)
			}
			for i, w := range want {
				if cfg.APIServerCertSANs[i] != w {
					t.Errorf("SAN[%d] = %q, want %q", i, cfg.APIServerCertSANs[i], w)
				}
			}
		})
	}

	// Omitting the flag must leave it unset, not empty-but-present.
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	if err := fs.Parse([]string{"--masters", "10.20.1.6", "--k8s-version", "1.35.6", "--os", "ubuntu"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if len(cfg.APIServerCertSANs) != 0 {
		t.Errorf("expected no SANs without the flag, got %v", cfg.APIServerCertSANs)
	}
}

// fourMasterTwoWorkerCfg reproduces the reported incident's topology: a
// 4-master cluster (master-4 at 10.10.1.19, the node the operator actually
// wanted to remove) plus 2 workers.
func fourMasterTwoWorkerCfg() *model.Config {
	return &model.Config{
		Masters: []model.Node{
			{Name: "master-1", MgmtIP: "10.10.1.16", Role: model.RoleMaster},
			{Name: "master-2", MgmtIP: "10.10.1.17", Role: model.RoleMaster},
			{Name: "master-3", MgmtIP: "10.10.1.18", Role: model.RoleMaster},
			{Name: "master-4", MgmtIP: "10.10.1.19", Role: model.RoleMaster},
		},
		Workers: []model.Node{
			{Name: "worker-1", MgmtIP: "10.10.1.3", Role: model.RoleWorker},
			{Name: "worker-2", MgmtIP: "10.10.1.4", Role: model.RoleWorker},
		},
	}
}

// TestResolveNodeTargetsByIPTargetsOnlyThatMaster pins the original reported
// bug (`ckpctl node delete --masters 10.10.1.19` deleted both workers
// instead of master-4) at the level the fix now lives: matching --remove
// against the full topology must select exactly the named node, nothing else.
func TestResolveNodeTargetsByIPTargetsOnlyThatMaster(t *testing.T) {
	cfg := fourMasterTwoWorkerCfg()
	targets, remainingMasters, remainingWorkers, err := resolveNodeTargets("10.10.1.19", cfg.Masters, cfg.Workers)
	if err != nil {
		t.Fatalf("resolveNodeTargets: %v", err)
	}
	if len(targets) != 1 || targets[0].MgmtIP != "10.10.1.19" {
		t.Fatalf("targets = %+v, want exactly master-4", targets)
	}
	if len(remainingMasters) != 3 {
		t.Fatalf("remainingMasters = %+v, want the 3 masters not targeted", remainingMasters)
	}
	if len(remainingWorkers) != 2 {
		t.Fatalf("remainingWorkers = %+v, want both original workers untouched — this is the exact bug being fixed", remainingWorkers)
	}
}

// TestResolveNodeTargetsByName proves node names work as --remove
// identifiers too, not just IPs.
func TestResolveNodeTargetsByName(t *testing.T) {
	cfg := fourMasterTwoWorkerCfg()
	targets, _, _, err := resolveNodeTargets("master-4", cfg.Masters, cfg.Workers)
	if err != nil {
		t.Fatalf("resolveNodeTargets: %v", err)
	}
	if len(targets) != 1 || targets[0].Name != "master-4" {
		t.Fatalf("targets = %+v, want master-4", targets)
	}
}

// TestResolveNodeTargetsMixed proves the realistic multi-node cleanup case:
// targeting a master and a worker in the same call only matches those two.
func TestResolveNodeTargetsMixed(t *testing.T) {
	cfg := fourMasterTwoWorkerCfg()
	targets, remainingMasters, remainingWorkers, err := resolveNodeTargets("master-4,worker-1", cfg.Masters, cfg.Workers)
	if err != nil {
		t.Fatalf("resolveNodeTargets: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("targets = %+v, want master-4 and worker-1", targets)
	}
	if len(remainingMasters) != 3 {
		t.Fatalf("remainingMasters = %+v, want 3 (master-4 targeted)", remainingMasters)
	}
	if len(remainingWorkers) != 1 || remainingWorkers[0].Name != "worker-2" {
		t.Fatalf("remainingWorkers = %+v, want worker-2 only", remainingWorkers)
	}
}

// TestResolveNodeTargetsWorker proves targeting a worker never touches any
// master.
func TestResolveNodeTargetsWorker(t *testing.T) {
	cfg := fourMasterTwoWorkerCfg()
	targets, remainingMasters, remainingWorkers, err := resolveNodeTargets("10.10.1.3", cfg.Masters, cfg.Workers)
	if err != nil {
		t.Fatalf("resolveNodeTargets: %v", err)
	}
	if len(targets) != 1 || targets[0].MgmtIP != "10.10.1.3" {
		t.Fatalf("targets = %+v, want exactly worker-1", targets)
	}
	if len(remainingMasters) != 4 {
		t.Fatalf("remainingMasters = %+v, want all 4 masters untouched", remainingMasters)
	}
	if len(remainingWorkers) != 1 || remainingWorkers[0].MgmtIP != "10.10.1.4" {
		t.Fatalf("remainingWorkers = %+v, want worker-2 only", remainingWorkers)
	}
}

// TestResolveNodeTargetsRejectsUnknownID: a typo'd/stale --remove value must
// fail loudly, not silently act on nothing.
func TestResolveNodeTargetsRejectsUnknownID(t *testing.T) {
	cfg := fourMasterTwoWorkerCfg()
	_, _, _, err := resolveNodeTargets("10.10.1.99", cfg.Masters, cfg.Workers)
	if err == nil || !strings.Contains(err.Error(), "10.10.1.99") {
		t.Fatalf("expected an error naming the unmatched id, got: %v", err)
	}
}

// TestResolveNodeTargetsRejectsEmpty: omitting --remove entirely must be a
// hard error.
func TestResolveNodeTargetsRejectsEmpty(t *testing.T) {
	cfg := fourMasterTwoWorkerCfg()
	if _, _, _, err := resolveNodeTargets("", cfg.Masters, cfg.Workers); err == nil {
		t.Fatal("expected an error when --remove is empty")
	}
}

// TestResolveNodeTargetsDedupesSameNodeByIPAndName proves listing the same
// node twice (once by IP, once by name) doesn't double-count it as a target.
func TestResolveNodeTargetsDedupesSameNodeByIPAndName(t *testing.T) {
	cfg := fourMasterTwoWorkerCfg()
	targets, _, _, err := resolveNodeTargets("master-4,10.10.1.19", cfg.Masters, cfg.Workers)
	if err != nil {
		t.Fatalf("resolveNodeTargets: %v", err)
	}
	if len(targets) != 1 {
		t.Fatalf("targets = %+v, want exactly one (deduped)", targets)
	}
}

// TestCheckMasterRemovalSafetyRejectsMultipleMasters: removing more than one
// master in a single call must be refused — a live etcd health probe only
// ever runs ONCE, up front, so a second removal in the same batch is never
// re-verified against the quorum the first one just changed. Confirmed live
// before this fix: --remove master-2,master-3 on a 3-master cluster went
// straight from 3 masters to 1 in one call with a single upfront health
// check and no re-check in between.
func TestCheckMasterRemovalSafetyRejectsMultipleMasters(t *testing.T) {
	cfg := &model.Config{
		Masters: []model.Node{
			{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster},
			{Name: "master-2", MgmtIP: "10.0.0.2", Role: model.RoleMaster},
			{Name: "master-3", MgmtIP: "10.0.0.3", Role: model.RoleMaster},
		},
	}
	targets := []model.Node{cfg.Masters[1], cfg.Masters[2]} // master-2 AND master-3 in one call
	_, err := checkMasterRemovalSafety(nil, cfg.Masters, targets, []model.Node{cfg.Masters[0]})
	if err == nil || !strings.Contains(err.Error(), "one at a time") {
		t.Fatalf("expected an error refusing to remove 2 masters in one call, got: %v", err)
	}
}

// TestNodeRemoveRejectsMultipleMastersEndToEnd is the same case through
// cmdNode itself.
func TestNodeRemoveRejectsMultipleMastersEndToEnd(t *testing.T) {
	t.Chdir(t.TempDir())
	state := `{
      "completed": {"validate": true},
      "config": {
        "masters": [
          {"name":"master-1","mgmt_ip":"10.0.0.1","role":"master"},
          {"name":"master-2","mgmt_ip":"10.0.0.2","role":"master"},
          {"name":"master-3","mgmt_ip":"10.0.0.3","role":"master"}
        ],
        "workers": [{"name":"worker-1","mgmt_ip":"10.0.0.9","role":"worker"}],
        "k8s_version":"1.35.6","os":"ubuntu","byoh":true,"cni":"calico"
      }
    }`
	if err := os.WriteFile("ckpctl-state.json", []byte(state), 0o644); err != nil {
		t.Fatal(err)
	}
	withYESConfirmed(t, func() {
		err := cmdNode([]string{"remove", "--remove", "master-2,master-3", "--dry-run"})
		if err == nil || !strings.Contains(err.Error(), "one at a time") {
			t.Fatalf("expected an error refusing to remove 2 masters in one call, got: %v", err)
		}
	})
}

// TestCheckMasterRemovalSafetyRejectsOnlyMaster: removing a cluster's only
// master must be refused outright — this is your literal "single master and
// worker" question, answered.
func TestCheckMasterRemovalSafetyRejectsOnlyMaster(t *testing.T) {
	allMasters := []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}}
	targets := allMasters
	_, err := checkMasterRemovalSafety(nil, allMasters, targets, nil)
	if err == nil || !strings.Contains(err.Error(), "only master") {
		t.Fatalf("expected an error refusing to remove the cluster's only master, got: %v", err)
	}
}

// TestCheckMasterRemovalSafetyNoOpForWorkersOnly: targeting only workers
// must never trigger the master-removal checks (no etcd probe, no error).
func TestCheckMasterRemovalSafetyNoOpForWorkersOnly(t *testing.T) {
	cfg := fourMasterTwoWorkerCfg()
	targets := []model.Node{cfg.Workers[0]}
	// d is nil here: if this ever tried to call d.EtcdHealthy, it would panic
	// rather than silently pass — proving the early return actually fires.
	if _, err := checkMasterRemovalSafety(nil, cfg.Masters, targets, cfg.Masters); err != nil {
		t.Fatalf("expected no error (and no etcd probe at all) for a workers-only removal, got: %v", err)
	}
}

// TestReachabilityResultAllReachable pins the trivial case: no unreachable
// names means no refusal, no acknowledged list — regardless of ack.
func TestReachabilityResultAllReachable(t *testing.T) {
	for _, ack := range []bool{false, true} {
		names, err := reachabilityResult(nil, nil, ack)
		if err != nil || names != nil {
			t.Errorf("ack=%v: reachabilityResult(nil, nil, %v) = (%v, %v), want (nil, nil)", ack, ack, names, err)
		}
	}
}

// TestReachabilityResultRefusesWithoutAck pins the DEFAULT (ack=false)
// behavior found to have zero test coverage in review: an unreachable target
// refuses the whole operation outright, naming the target and explaining
// both possible causes (a guessed MgmtIP, or a genuinely dead machine) —
// the latter pointing at --node-unreachable as the way past it.
func TestReachabilityResultRefusesWithoutAck(t *testing.T) {
	names, err := reachabilityResult([]string{"worker-3"}, []string{"worker-3 (10.10.1.9): dial timeout"}, false)
	if names != nil {
		t.Errorf("expected no names returned on refusal, got %v", names)
	}
	if err == nil {
		t.Fatal("expected a refusal error, got nil")
	}
	for _, want := range []string{"worker-3", "refusing before any destructive step", "--node-unreachable"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal error missing %q:\n%s", want, err.Error())
		}
	}
}

// TestReachabilityResultAckProceeds pins the fix for the dead-node bug found
// in review: with ack=true (--node-unreachable), an unreachable target no
// longer refuses — its name is returned instead, for the caller to fold into
// the confirmation prompt (removal still proceeds; only kubeadm reset, the
// one step that needs the target itself, is skipped for it).
func TestReachabilityResultAckProceeds(t *testing.T) {
	names, err := reachabilityResult([]string{"master-2"}, []string{"master-2 (10.10.1.4): dial timeout"}, true)
	if err != nil {
		t.Fatalf("expected ack=true to proceed, got error: %v", err)
	}
	if len(names) != 1 || names[0] != "master-2" {
		t.Errorf("expected [master-2] returned so the caller can warn about it, got %v", names)
	}
}

// TestBuildNodeWarningNamesEveryTarget pins that the confirmation warning is
// always specific (node names/IPs/roles), never a generic "are you sure?" —
// per your explicit ask that the operator sees exactly what's affected.
func TestBuildNodeWarningNamesEveryTarget(t *testing.T) {
	targets := []model.Node{
		{Name: "master-4", MgmtIP: "10.10.1.19", Role: model.RoleMaster},
		{Name: "worker-1", MgmtIP: "10.10.1.3", Role: model.RoleWorker},
	}
	for _, sub := range []string{"cordon", "uncordon", "drain", "remove"} {
		w := buildNodeWarning(sub, targets)
		for _, want := range []string{"master-4", "10.10.1.19", "worker-1", "10.10.1.3"} {
			if !strings.Contains(w, want) {
				t.Errorf("%s warning missing %q:\n%s", sub, want, w)
			}
		}
	}
	if !strings.Contains(buildNodeWarning("remove", targets), "CANNOT BE UNDONE") {
		t.Error("remove's warning must make the irreversibility explicit")
	}
}

// TestConfirmDestructiveRefusesWithoutATerminal pins a real bug found by
// Copilot review, 2026-08-17: confirmDestructive used to read straight from
// os.Stdin, which is trivially satisfied by `printf 'YES\n' | ckpctl node
// remove ...` — completely defeating the interactive prompt (piped stdin
// broke the guarantee just as thoroughly as a flag would have). The fix opens
// /dev/tty explicitly instead of using os.Stdin, so it now requires an ACTUAL
// controlling terminal when the prompt path is taken (skip=false). `go test`
// has none, which is exactly what this test exploits: with confirmReader left
// at its nil production default, confirmDestructive must fail fast with a
// clear "no controlling terminal" error, not hang waiting for input that
// redirected stdin (this test binary's own) could otherwise satisfy.
func TestConfirmDestructiveRefusesWithoutATerminal(t *testing.T) {
	// This test only means anything when NO real terminal is attached to the
	// test process (the normal case for CI / automated `go test` runs) — if
	// one genuinely is (a developer running `go test` directly in their own
	// terminal), exercising the real /dev/tty path would block on real
	// keyboard input instead of erroring, hanging the test run. Skip rather
	// than risk that.
	if tty, err := os.Open("/dev/tty"); err == nil {
		tty.Close()
		t.Skip("a real controlling terminal is attached to this test run; skipping to avoid blocking on real input")
	}
	old := confirmReader
	confirmReader = nil // force the /dev/tty production path
	defer func() { confirmReader = old }()
	err := confirmDestructive("test warning", false)
	if err == nil {
		t.Fatal("expected an error when there is no controlling terminal to confirm on, got nil")
	}
	if !strings.Contains(err.Error(), "controlling terminal") {
		t.Errorf("error = %q, want it to explain the missing controlling terminal", err.Error())
	}
}

// TestConfirmDestructiveRequiresExactYES proves the interactive gate (skip=
// false): only the literal "YES" proceeds — this test drives it via a fake
// reader (confirmReader), the only input the production /dev/tty path can be
// substituted with for testing.
func TestConfirmDestructiveRequiresExactYES(t *testing.T) {
	cases := []struct {
		input string
		want  bool // true = should proceed (no error)
	}{
		{"YES\n", true},
		{"yes\n", false},
		{"y\n", false},
		{"\n", false},
		{"", false},
	}
	for _, c := range cases {
		old := confirmReader
		confirmReader = strings.NewReader(c.input)
		err := confirmDestructive("test warning", false)
		confirmReader = old
		if c.want && err != nil {
			t.Errorf("input %q: expected to proceed, got error: %v", c.input, err)
		}
		if !c.want && err == nil {
			t.Errorf("input %q: expected an abort error, got nil (confirmDestructive must never accept anything but exact \"YES\")", c.input)
		}
	}
}

// TestConfirmDestructiveSkip proves --yes (skip=true) proceeds without
// reading any confirmation input at all — confirmReader is left at its nil
// production default and no real terminal is required, unlike the skip=false
// path above — AND that the warning is still printed even though nothing
// reads it back: skip must not turn confirmDestructive into a silent no-op,
// only skip the part that waits on a human.
func TestConfirmDestructiveSkip(t *testing.T) {
	old := confirmReader
	confirmReader = nil
	defer func() { confirmReader = old }()
	var err error
	out := captureStderr(t, func() {
		err = confirmDestructive("test warning", true)
	})
	if err != nil {
		t.Errorf("skip=true: expected to proceed without confirmation, got error: %v", err)
	}
	if !strings.Contains(out, "test warning") {
		t.Errorf("skip=true: expected the warning to still be printed, got stderr: %q", out)
	}
}

// TestNodeRejectsMastersWorkersFlags calls cmdNode with the EXACT reported
// invocation (`ckpctl node delete --masters 10.10.1.19`, now `remove`) end to
// end, and confirms every non-add subcommand rejects --masters/--workers
// outright instead of silently misreading them — the guard fires before
// buildConfig/any runner is constructed, so this needs no live SSH target.
func TestNodeRejectsMastersWorkersFlags(t *testing.T) {
	for _, sub := range []string{"cordon", "uncordon", "drain", "remove"} {
		t.Run(sub, func(t *testing.T) {
			t.Chdir(t.TempDir())
			err := cmdNode([]string{sub, "--masters", "10.10.1.19"})
			if err == nil {
				t.Fatalf("node %s: expected an error; the original bug is this invocation silently acting on the wrong nodes", sub)
			}
			if !strings.Contains(err.Error(), "--remove") {
				t.Fatalf("node %s: expected the error to point at --remove, got: %v", sub, err)
			}
		})
	}
}

// TestNodeAddRejectsYesFlag proves --yes is refused on `node add` rather than
// silently accepted-but-ignored: add is purely additive and never calls
// confirmDestructive, so a caller passing --yes there (thinking it does
// something) deserves an error, not silent acceptance.
func TestNodeAddRejectsYesFlag(t *testing.T) {
	t.Chdir(t.TempDir())
	err := cmdNode([]string{"add", "--masters", "10.10.1.19", "--yes"})
	if err == nil {
		t.Fatal("node add --yes: expected an error; add has no confirmation prompt for --yes to skip")
	}
	if !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("node add --yes: expected the error to mention --yes, got: %v", err)
	}
}

// TestNodeRequiresSeedOrStateWhenTargeting: with no ckpctl-state.json and no
// --seed, cordon/uncordon/drain/remove must fail with a clear, specific
// error rather than silently acting on an empty/zero-value topology.
func TestNodeRequiresSeedOrStateWhenTargeting(t *testing.T) {
	for _, sub := range []string{"cordon", "uncordon", "drain", "remove"} {
		t.Run(sub, func(t *testing.T) {
			t.Chdir(t.TempDir())
			err := cmdNode([]string{sub, "--remove", "10.10.1.19"})
			if err == nil || !strings.Contains(err.Error(), "--seed") {
				t.Fatalf("node %s: expected an error pointing at --seed, got: %v", sub, err)
			}
		})
	}
}

// TestNodeClusterConfigSkipsSeedRequirement: NGCO-670 — --cluster-config alone must satisfy the seed/state check even with no local ckpctl-state.json.
func TestNodeClusterConfigSkipsSeedRequirement(t *testing.T) {
	for _, sub := range []string{"cordon", "uncordon", "drain", "remove"} {
		t.Run(sub, func(t *testing.T) {
			t.Chdir(t.TempDir())
			stateDir := t.TempDir()
			statePath := filepath.Join(stateDir, "ckpctl-state.json")
			state := `{"config": {"masters": [{"name":"master-1","mgmt_ip":"10.10.1.16","role":"master"}], "workers": [{"name":"worker-1","mgmt_ip":"10.10.1.3","role":"worker"}], "k8s_version":"1.35.6","os":"ubuntu","byoh":true,"cni":"calico"}}`
			if err := os.WriteFile(statePath, []byte(state), 0o644); err != nil {
				t.Fatal(err)
			}
			withYESConfirmed(t, func() {
				err := cmdNode([]string{sub, "--cluster-config", statePath, "--remove", "worker-1", "--dry-run"})
				if err != nil {
					t.Fatalf("cmdNode %s --cluster-config %s: %v", sub, statePath, err)
				}
			})
		})
	}
}

// Override path is covered separately below (TestSeedConflictsWithState) since it needs a real SSH target here.
func TestNodeSeedConflictsWithStateRequiresOverride(t *testing.T) {
	for _, sub := range []string{"cordon", "uncordon", "drain", "remove"} {
		t.Run(sub+"/no override", func(t *testing.T) {
			t.Chdir(t.TempDir())
			writeTestClusterState(t)
			err := cmdNode([]string{sub, "--remove", "10.10.1.16", "--seed", "10.10.1.99"})
			if err == nil || !strings.Contains(err.Error(), "--seed-override") {
				t.Fatalf("node %s: expected an error pointing at --seed-override, got: %v", sub, err)
			}
		})
	}
}

func TestAddSeedIgnored(t *testing.T) {
	if !addSeedIgnored("ckpctl-state.json", "10.10.1.99") {
		t.Error("want true: state file present and --seed given")
	}
	if addSeedIgnored("", "10.10.1.99") {
		t.Error("want false: no state file, nothing to ignore")
	}
	if addSeedIgnored("ckpctl-state.json", "") {
		t.Error("want false: no --seed given")
	}
}

func TestSeedOverrideHasNoEffect(t *testing.T) {
	if !seedOverrideHasNoEffect("", true) {
		t.Error("want true: override given but no --seed to override anything with")
	}
	if seedOverrideHasNoEffect("10.10.1.99", true) {
		t.Error("want false: --seed given, override has something to act on")
	}
	if seedOverrideHasNoEffect("", false) {
		t.Error("want false: override not even given")
	}
}

func TestAddUsesLiveDiscovery(t *testing.T) {
	cases := []struct {
		name                             string
		statePath, prereq, clusterConfig string
		seed                             string
		override, want                   bool
	}{
		{"no state at all: must discover", "", "", "", "", false, true},
		{"state present, no seed: merge onto state", "ckpctl-state.json", "", "", "", false, false},
		{"state present, seed given, no override: seed ignored, merge onto state", "ckpctl-state.json", "", "", "10.10.1.99", false, false},
		{"state present, seed given, override: discover live", "ckpctl-state.json", "", "", "10.10.1.99", true, true},
		{"override with no seed: no effect, still merges", "ckpctl-state.json", "", "", "", true, false},
		{"no state but --prereq given: prereq supplies topology, merge path", "", "form.yaml", "", "", false, false},
		{"no state but --cluster-config given: same, merge path", "", "", "ckp.json", "", false, false},
		{"no state, seed AND override given: still just the plain discovery path", "", "", "", "10.10.1.99", true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := addUsesLiveDiscovery(c.statePath, c.prereq, c.clusterConfig, c.seed, c.override)
			if got != c.want {
				t.Errorf("addUsesLiveDiscovery(%q,%q,%q,%q,%v) = %v, want %v",
					c.statePath, c.prereq, c.clusterConfig, c.seed, c.override, got, c.want)
			}
		})
	}
}

// A state-less --seed --seed-override isn't overriding anything - found by review.
func TestAddSeedOverrideConfirmed(t *testing.T) {
	if addSeedOverrideConfirmed("", "10.10.1.99", true) {
		t.Error("want false: no state file means nothing was overridden")
	}
	if !addSeedOverrideConfirmed("ckpctl-state.json", "10.10.1.99", true) {
		t.Error("want true: state file present, seed given, override given")
	}
	if addSeedOverrideConfirmed("ckpctl-state.json", "10.10.1.99", false) {
		t.Error("want false: override not given")
	}
	if addSeedOverrideConfirmed("ckpctl-state.json", "", true) {
		t.Error("want false: no --seed given")
	}
}

func TestSeedConflictsWithState(t *testing.T) {
	if err := seedConflictsWithState("remove", "ckpctl-state.json", false); err == nil || !strings.Contains(err.Error(), "--seed-override") {
		t.Fatalf("expected a refusal naming --seed-override, got: %v", err)
	}
	if err := seedConflictsWithState("remove", "ckpctl-state.json", true); err != nil {
		t.Fatalf("--seed-override=true must let it through, got: %v", err)
	}
	if err := seedConflictsWithState("remove", "", false); err != nil {
		t.Fatalf("no state file means nothing to conflict with, got: %v", err)
	}
}

// TestDetectStatePath covers the three cases cmdNode/cmdUninstall both rely
// on: no file (not an error — the normal case for a fresh directory), a
// present file (used), and an explicit --prereq/--cluster-config (state file
// ignored — the operator named a different source of truth). Extracted from
// what used to be inline, duplicated logic in cmdNode (and, before issue
// #75's fix, MISSING entirely from cmdUninstall) specifically so this is
// independently testable without needing a full command run.
func TestDetectStatePath(t *testing.T) {
	t.Run("no file", func(t *testing.T) {
		t.Chdir(t.TempDir())
		got, err := detectStatePath(&cliFlags{})
		if err != nil || got != "" {
			t.Errorf("detectStatePath() = (%q, %v), want (\"\", nil)", got, err)
		}
	})
	t.Run("file present", func(t *testing.T) {
		t.Chdir(t.TempDir())
		writeTestClusterState(t)
		got, err := detectStatePath(&cliFlags{})
		if err != nil || got != "ckpctl-state.json" {
			t.Errorf("detectStatePath() = (%q, %v), want (\"ckpctl-state.json\", nil)", got, err)
		}
	})
	t.Run("explicit --cluster-config ignores a present state file", func(t *testing.T) {
		t.Chdir(t.TempDir())
		writeTestClusterState(t)
		got, err := detectStatePath(&cliFlags{clusterConfig: "some-other-cluster.json"})
		if err != nil || got != "" {
			t.Errorf("detectStatePath() = (%q, %v), want (\"\", nil) when --cluster-config is set", got, err)
		}
	})
	t.Run("explicit --prereq ignores a present state file", func(t *testing.T) {
		t.Chdir(t.TempDir())
		writeTestClusterState(t)
		got, err := detectStatePath(&cliFlags{prereq: "form.yaml"})
		if err != nil || got != "" {
			t.Errorf("detectStatePath() = (%q, %v), want (\"\", nil) when --prereq is set", got, err)
		}
	})
}

// TestUninstallCheckpointPath pins the fix for a gap Copilot found in review
// of issue #75's original fix: with an explicit --cluster-config/--prereq,
// detectStatePath returns "", so a local ckpctl-state.json from an earlier
// plain `ckpctl deploy` in this directory was left untouched by uninstall,
// reproducing the exact stale-checkpoint bug for that input path.
// uninstallCheckpointPath takes no cliFlags at all — deliberately, since
// unlike detectStatePath it must never suppress finding the file based on
// how this invocation's inventory was described; that property is proven
// end to end by TestUninstallClearsCheckpointsWithClusterConfigFlag below,
// which actually sets --cluster-config on a real cmdUninstall call.
func TestUninstallCheckpointPath(t *testing.T) {
	t.Run("no file", func(t *testing.T) {
		t.Chdir(t.TempDir())
		got, err := uninstallCheckpointPath("ckpctl-state.json")
		if err != nil || got != "" {
			t.Errorf("uninstallCheckpointPath() = (%q, %v), want (\"\", nil)", got, err)
		}
	})
	t.Run("file present", func(t *testing.T) {
		t.Chdir(t.TempDir())
		writeTestClusterState(t)
		got, err := uninstallCheckpointPath("ckpctl-state.json")
		if err != nil || got != "ckpctl-state.json" {
			t.Errorf("uninstallCheckpointPath() = (%q, %v), want (\"ckpctl-state.json\", nil)", got, err)
		}
	})
	// Pins the gap Copilot found in a later re-review: deploy already
	// supports an arbitrary checkpoint via `deploy --state custom.json`, so
	// uninstall must resolve that SAME custom file, not always the literal
	// default "ckpctl-state.json" — otherwise a cluster deployed with a
	// custom --state gets reset while custom.json still claims every phase
	// done, and the next deploy using that state silently no-ops.
	t.Run("custom --state path", func(t *testing.T) {
		t.Chdir(t.TempDir())
		if err := os.WriteFile("custom.json", []byte(`{"completed":{"validate":true}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := uninstallCheckpointPath("custom.json")
		if err != nil || got != "custom.json" {
			t.Errorf("uninstallCheckpointPath(%q) = (%q, %v), want (%q, nil)", "custom.json", got, err, "custom.json")
		}
		// The default filename sitting alongside it must NOT be picked up
		// instead — proves the custom path is actually used, not just
		// accepted and ignored.
		got, err = uninstallCheckpointPath("ckpctl-state.json")
		if err != nil || got != "" {
			t.Errorf("uninstallCheckpointPath(%q) = (%q, %v), want (\"\", nil): the default filename doesn't exist here, only custom.json does", "ckpctl-state.json", got, err)
		}
	})
}

// TestUninstallClearsCheckpointsWithClusterConfigFlag exercises cmdUninstall
// end to end with --cluster-config set AND a local ckpctl-state.json
// present. It proves the "nothing touched -> nothing changes" boundary only
// (a real, unreachable node means resetScript never actually ran anywhere,
// so Uninstall intentionally performs no mutation or save) — it does NOT
// and cannot prove --state was actually threaded into deploy.New, since the
// same preserved-file assertions below would equally pass if statePath had
// been empty (caught in a Copilot re-review). That specific wiring claim is
// proven directly, deterministically, and without needing a reachable SSH
// target by TestUninstallResolvesRealStatePath below, which inspects the
// Deployer's loaded State immediately after construction, before any
// network call.
//
// Deliberately NOT --dry-run: dry-run never calls saveState (see
// TestUninstallWiresUpStatePath's own doc comment), so it can't prove
// anything actually got written to disk. A single master at an RFC 5737
// TEST-NET-1 address (never routable) makes the SSH attempt fail
// predictably rather than hang — but that also means this specific node is
// never actually touched (pure transport failure), so per
// resetNodeWasTouched (internal/deploy/lifecycle.go) nothing gets mutated
// or persisted here; this test checks the file is left exactly as it was,
// not cleared. See internal/deploy's
// TestUninstallPreservesStateOnTotalConnectivityFailure for the direct,
// non-cluster-config-specific version of this same "nothing touched ->
// nothing changes" behavior.
func TestUninstallClearsCheckpointsWithClusterConfigFlag(t *testing.T) {
	t.Chdir(t.TempDir())
	writeTestClusterState(t)

	cc := &model.Config{
		K8sVersion: "1.35.6",
		SSHUser:    "ubuntu",
		SSHKey:     "/dev/null",
		Masters:    []model.Node{{Name: "master-1", MgmtIP: "192.0.2.1", Role: model.RoleMaster}},
	}
	b, err := json.MarshalIndent(cc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("cluster-config.json", b, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := cmdUninstall([]string{"--yes", "--cluster-config", "cluster-config.json"}); err == nil {
		t.Fatal("expected cmdUninstall to report the unreachable node's reset failure, got nil")
	}

	// The single node here always fails via pure SSH transport failure
	// (unreachable by construction), so nothing was ever actually touched —
	// per resetNodeWasTouched, Uninstall must leave the local checkpoint
	// file exactly as writeTestClusterState wrote it, not clear it, and
	// must not persist anything new (the file's mtime-worth content is
	// still the original). That the file is still readable and still
	// carries its original Completed entries IS the proof --cluster-config
	// didn't cause cmdUninstall to skip past the local file some other way
	// (e.g. erroring before ever calling uninstallCheckpointPath) — a
	// completely different code path would either error out earlier or
	// leave no file at all, not this exact original content.
	raw, err := os.ReadFile("ckpctl-state.json")
	if err != nil {
		t.Fatalf("read ckpctl-state.json: %v", err)
	}
	var st deploy.State
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("parse ckpctl-state.json: %v", err)
	}
	if !st.Completed["validate"] || !st.Completed["workers-join"] {
		t.Errorf("expected the local checkpoint file's original Completed entries preserved (nothing was touched), got %v", st.Completed)
	}
	if st.DestroyedAt != "" {
		t.Errorf("expected DestroyedAt to stay unset when every node failed (nothing was touched), got %q", st.DestroyedAt)
	}
}

// TestUninstallResolvesRealStatePath closes the gap
// TestUninstallClearsCheckpointsWithClusterConfigFlag cannot: it proves
// --state (and --cluster-config, and their combination) actually reach
// deploy.New with a real, correctly-resolved StatePath, without needing a
// reachable SSH target to exercise it — there is no fake/local SSH server
// anywhere in this test suite (checked directly), and Uninstall's own
// mutation/save is gated on a node actually being reset, so no amount of
// waiting on a real network call would make that mutation observable
// either. Instead it calls the exact two functions cmdUninstall itself
// calls — uninstallCheckpointPath then deploy.New — and inspects the
// resulting Deployer's State immediately, before any node is ever
// contacted: if statePath had resolved to "" instead of the real file
// (the exact bug class this whole PR fixes), State.Completed would come
// back from a FRESH, empty State (see deploy.loadState) instead of the
// real on-disk checkpoints below, which is a real, deterministic,
// zero-flakiness difference to assert on.
func TestUninstallResolvesRealStatePath(t *testing.T) {
	cfg := &model.Config{
		K8sVersion: "1.35.6",
		SSHUser:    "ubuntu",
		SSHKey:     "/dev/null",
		Masters:    []model.Node{{Name: "master-1", MgmtIP: "192.0.2.1", Role: model.RoleMaster}},
	}
	run := runner.New(cfg)

	t.Run("default --state, no --cluster-config", func(t *testing.T) {
		t.Chdir(t.TempDir())
		writeTestClusterState(t)
		statePath, err := uninstallCheckpointPath("ckpctl-state.json")
		if err != nil {
			t.Fatal(err)
		}
		d, err := deploy.New(cfg, run, statePath, "", io.Discard, nil)
		if err != nil {
			t.Fatal(err)
		}
		if d.StatePath != "ckpctl-state.json" {
			t.Errorf("Deployer.StatePath = %q, want %q", d.StatePath, "ckpctl-state.json")
		}
		if !d.State.Completed["validate"] || !d.State.Completed["workers-join"] {
			t.Errorf("expected the real on-disk checkpoints loaded into State.Completed, got %v — statePath was not correctly threaded into deploy.New", d.State.Completed)
		}
	})

	// The exact scenario TestUninstallClearsCheckpointsWithClusterConfigFlag
	// exercises end to end but can't verify internally: --cluster-config
	// describing the teardown target must NOT stop uninstallCheckpointPath
	// from still finding and threading through the local checkpoint file.
	t.Run("default --state WITH --cluster-config set", func(t *testing.T) {
		t.Chdir(t.TempDir())
		writeTestClusterState(t)
		statePath, err := uninstallCheckpointPath("ckpctl-state.json")
		if err != nil {
			t.Fatal(err)
		}
		d, err := deploy.New(cfg, run, statePath, "", io.Discard, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !d.State.Completed["validate"] || !d.State.Completed["workers-join"] {
			t.Errorf("expected the local checkpoint file still found/threaded with --cluster-config set, got %v", d.State.Completed)
		}
	})

	// A cluster deployed with `deploy --state custom.json` must have THAT
	// file resolved and threaded, not the unrelated default filename sitting
	// alongside it — the gap a later Copilot re-review actually found.
	t.Run("custom --state path", func(t *testing.T) {
		t.Chdir(t.TempDir())
		if err := os.WriteFile("custom.json", []byte(`{"completed":{"cni":true}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		writeTestClusterState(t) // an unrelated default-named file sits alongside it
		statePath, err := uninstallCheckpointPath("custom.json")
		if err != nil {
			t.Fatal(err)
		}
		d, err := deploy.New(cfg, run, statePath, "", io.Discard, nil)
		if err != nil {
			t.Fatal(err)
		}
		if d.StatePath != "custom.json" {
			t.Errorf("Deployer.StatePath = %q, want %q", d.StatePath, "custom.json")
		}
		if !d.State.Completed["cni"] || d.State.Completed["validate"] {
			t.Errorf("expected custom.json's own checkpoints loaded, not the unrelated default file's, got %v", d.State.Completed)
		}
	})
}

// TestInfoRefusesDestroyedState pins where the DestroyedAt refusal actually
// belongs: cmdInfo, not the shared deploy.LoadConfigFromState every command
// relies on for its day-2 fallback. An earlier version put the refusal in
// LoadConfigFromState itself, which broke `ckpctl deploy` re-runs after
// `ckpctl uninstall` (caught in review) — this proves `info --state` still
// refuses correctly at its own call site.
//
// Deliberately does NOT also call cmdInfo on a live (non-destroyed) state
// here: cmdInfo's --state branch never threads --dry-run into the loaded
// Config (only buildConfig's default path does that — a separate, pre-
// existing gap, out of scope for this PR), so a live state would attempt
// real SSH against writeTestClusterState's fake IPs. The refusal path is
// safe to test directly because it returns before any of that — Config is
// never even loaded when DestroyedAt is set.
func TestInfoRefusesDestroyedState(t *testing.T) {
	t.Chdir(t.TempDir())
	writeTestClusterState(t)

	raw, err := os.ReadFile("ckpctl-state.json")
	if err != nil {
		t.Fatal(err)
	}
	var st deploy.State
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	st.DestroyedAt = "2026-08-24T00:00:00Z"
	b, err := json.MarshalIndent(&st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("ckpctl-state.json", b, 0o644); err != nil {
		t.Fatal(err)
	}

	err = cmdInfo([]string{"--state", "ckpctl-state.json"})
	if err == nil {
		t.Fatal("expected cmdInfo to refuse a state file with DestroyedAt set, got nil")
	}
	if !strings.Contains(err.Error(), "torn down") {
		t.Errorf("expected the error to explain the cluster was torn down, got: %v", err)
	}
}

// TestInfoImplicitFallbackRefusesDestroyedState pins the gap in the fix
// above that Copilot caught on re-review: `ckpctl info` with NO --state
// flag at all still silently reads the same local ckpctl-state.json,
// through buildConfig's own fallback — the first pass only checked the
// explicit --state branch. Same safe-to-test-directly reasoning as
// TestInfoRefusesDestroyedState: the refusal returns before buildConfig
// (and therefore before any live SSH) ever runs.
func TestInfoImplicitFallbackRefusesDestroyedState(t *testing.T) {
	t.Chdir(t.TempDir())
	writeTestClusterState(t)

	raw, err := os.ReadFile("ckpctl-state.json")
	if err != nil {
		t.Fatal(err)
	}
	var st deploy.State
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	st.DestroyedAt = "2026-08-24T00:00:00Z"
	b, err := json.MarshalIndent(&st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("ckpctl-state.json", b, 0o644); err != nil {
		t.Fatal(err)
	}

	err = cmdInfo(nil)
	if err == nil {
		t.Fatal("expected bare `ckpctl info` (no --state) to refuse a destroyed local state, got nil")
	}
	if !strings.Contains(err.Error(), "torn down") {
		t.Errorf("expected the error to explain the cluster was torn down, got: %v", err)
	}
}

// TestInfoExplicitInventorySkipsLocalDestroyedCheck ensures `ckpctl info` does
// not require ./ckpctl-state.json when explicit inventory is passed on the
// command line.
func TestInfoExplicitInventorySkipsLocalDestroyedCheck(t *testing.T) {
	t.Chdir(t.TempDir()) // deliberately no ckpctl-state.json
	err := cmdInfo([]string{
		"--masters", "10.0.0.1",
		"--workers", "10.0.0.2",
		"--k8s-version", "1.35.6",
		"--dry-run",
	})
	if err != nil && strings.Contains(err.Error(), "ckpctl-state.json") {
		t.Fatalf("explicit inventory should not read local state file: %v", err)
	}
}

// TestUninstallWiresUpStatePath pins issue #75 at the cmdUninstall entry
// point: before the fix, deploy.New was always called with StatePath ""
// regardless of a real ckpctl-state.json sitting right there, so Uninstall
// had nothing to clear/persist checkpoints into — the file's stale "every
// phase done" map survived a teardown untouched. --dry-run avoids needing
// live SSH targets; it does NOT exercise saveState's actual disk write
// (dry-run deliberately never persists — see internal/deploy's own
// TestUninstallClearsCheckpointsEvenOnResetFailure for that), only that
// cmdUninstall runs cleanly end to end with a real state file present and
// --yes given.
func TestUninstallWiresUpStatePath(t *testing.T) {
	t.Chdir(t.TempDir())
	writeTestClusterState(t)
	if err := cmdUninstall([]string{"--yes", "--dry-run"}); err != nil {
		t.Fatalf("cmdUninstall --yes --dry-run: %v", err)
	}
}

// writeTestClusterState writes the fourMasterTwoWorkerCfg topology as
// ckpctl-state.json in the current directory (call inside a
// t.Chdir(t.TempDir()) test).
func writeTestClusterState(t *testing.T) {
	t.Helper()
	state := `{
      "completed": {"validate": true, "workers-join": true},
      "k8s_version": "1.35.6",
      "vip": "10.10.1.10",
      "config": {
        "masters": [
          {"name":"master-1","mgmt_ip":"10.10.1.16","role":"master"},
          {"name":"master-2","mgmt_ip":"10.10.1.17","role":"master"},
          {"name":"master-3","mgmt_ip":"10.10.1.18","role":"master"},
          {"name":"master-4","mgmt_ip":"10.10.1.19","role":"master"}
        ],
        "workers": [
          {"name":"worker-1","mgmt_ip":"10.10.1.3","role":"worker"},
          {"name":"worker-2","mgmt_ip":"10.10.1.4","role":"worker"}
        ],
        "vip":"10.10.1.10","k8s_version":"1.35.6","os":"ubuntu","byoh":true,"cni":"calico"
      }
    }`
	if err := os.WriteFile("ckpctl-state.json", []byte(state), 0o644); err != nil {
		t.Fatal(err)
	}
}

// withYESConfirmed swaps confirmReader for the duration of fn, so cmdNode's
// interactive confirmDestructive prompt sees a "YES" without a real terminal.
func withYESConfirmed(t *testing.T, fn func()) {
	t.Helper()
	old := confirmReader
	confirmReader = strings.NewReader("YES\n")
	defer func() { confirmReader = old }()
	fn()
}

// withConfirmDenied mirrors withYESConfirmed with an answer that is NOT the
// literal "YES" — proves a caller's confirmDestructive gate actually blocks
// on the exact word rather than any non-empty input.
func withConfirmDenied(t *testing.T, fn func()) {
	t.Helper()
	old := confirmReader
	confirmReader = strings.NewReader("no\n")
	defer func() { confirmReader = old }()
	fn()
}

// TestNodeCordonUncordonDrainRemoveEndToEnd exercises the full WORKING path
// for each of the four guarded subcommands through cmdNode itself (flag
// parsing -> buildConfig -> resolveNodeTargets -> confirmDestructive -> the
// deploy-layer call), complementing TestNodeRejectsMastersWorkersFlags
// (only the rejected old-flag path) and TestNodeRequiresSeedOrStateWhenTargeting
// (only the missing-topology path). Targets master-4 — the exact node from
// the original incident — to prove master targeting itself now works end to
// end for every verb, not just workers. --dry-run avoids needing a live SSH
// target or real etcd (checkMasterRemovalSafety skips its live health probe
// under DryRun — see its doc comment).
func TestNodeCordonUncordonDrainRemoveEndToEnd(t *testing.T) {
	for _, sub := range []string{"cordon", "uncordon", "drain", "remove"} {
		t.Run(sub, func(t *testing.T) {
			t.Chdir(t.TempDir())
			writeTestClusterState(t)
			withYESConfirmed(t, func() {
				if err := cmdNode([]string{sub, "--remove", "10.10.1.19", "--dry-run"}); err != nil {
					t.Fatalf("cmdNode %s --remove 10.10.1.19: %v", sub, err)
				}
			})
		})
	}
}

// TestNodeYesFlagSkipsConfirmation proves --yes reaches confirmDestructive's
// skip path through the full cmdNode flag-parsing chain, not just the unit
// test on confirmDestructive itself: it deliberately does NOT wrap the call
// in withYESConfirmed, so confirmReader stays at its nil production default —
// if --yes were silently ignored, this would try to open /dev/tty and fail
// with "no controlling terminal" in the test environment instead of
// succeeding.
func TestNodeYesFlagSkipsConfirmation(t *testing.T) {
	for _, sub := range []string{"cordon", "uncordon", "drain", "remove"} {
		t.Run(sub, func(t *testing.T) {
			t.Chdir(t.TempDir())
			writeTestClusterState(t)
			if err := cmdNode([]string{sub, "--remove", "10.10.1.19", "--dry-run", "--yes"}); err != nil {
				t.Fatalf("cmdNode %s --remove 10.10.1.19 --yes: %v", sub, err)
			}
		})
	}
}

// TestNodeOnlyRemoveProbesTargetReachability pins a real bug caught by
// self-review after the pre-flight reachability fix landed: cordon,
// uncordon, and drain run entirely via `kubectl <verb> <name>` FROM a
// master (see CordonNodes/UncordonNodes/drainNode in internal/deploy/
// lifecycle.go) -- none of them ever open an SSH connection to a target's
// own MgmtIP. Only remove's final step (kubeadm reset) runs ON the target
// directly. Gating ALL FOUR subcommands on target reachability (the first
// version of this fix did) would refuse an otherwise-working cordon of a
// node whose MgmtIP happens to be wrong -- the exact scenario the fix
// exists to catch, just applied somewhere it breaks a working case instead
// of protecting a broken one. Asserted via the dry-run trace: worker-1's
// IP must never appear as an SSH target for cordon/uncordon/drain, only for
// remove.
func TestNodeOnlyRemoveProbesTargetReachability(t *testing.T) {
	const workerIP = "10.10.1.3" // worker-1 in writeTestClusterState's fixture
	for _, sub := range []string{"cordon", "uncordon", "drain", "remove"} {
		t.Run(sub, func(t *testing.T) {
			t.Chdir(t.TempDir())
			writeTestClusterState(t)
			var out string
			withYESConfirmed(t, func() {
				out = captureStderr(t, func() {
					if err := cmdNode([]string{sub, "--remove", "worker-1", "--dry-run"}); err != nil {
						t.Fatalf("cmdNode %s --remove worker-1: %v", sub, err)
					}
				})
			})
			// Scan only the SSH-connection trace lines (`[dry-run] ssh ...`),
			// not confirmDestructive's own warning text, which names the
			// target's IP in its human-readable description ("worker-1
			// (10.10.1.3, worker)") without ever connecting to it.
			targetProbed := false
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, "[dry-run] ssh ") && strings.Contains(line, workerIP) {
					targetProbed = true
					break
				}
			}
			if sub == "remove" {
				if !targetProbed {
					t.Errorf("%s: expected the target's MgmtIP (%s) to be SSHed (reset runs on it directly), got:\n%s", sub, workerIP, out)
				}
			} else if targetProbed {
				t.Errorf("%s: target's MgmtIP (%s) must never be SSHed directly -- %s runs entirely via kubectl through a master, got:\n%s", sub, workerIP, sub, out)
			}
		})
	}
}

// TestNodeRemoveRejectsWithoutConfirmation proves that without --yes, only
// the interactive prompt (/dev/tty in production) reading the literal "YES"
// lets the command proceed — anything else, including this injected "no", aborts.
func TestNodeRemoveRejectsWithoutConfirmation(t *testing.T) {
	t.Chdir(t.TempDir())
	writeTestClusterState(t)
	old := confirmReader
	confirmReader = strings.NewReader("no\n")
	defer func() { confirmReader = old }()
	if err := cmdNode([]string{"remove", "--remove", "worker-1", "--dry-run"}); err == nil {
		t.Fatal("expected an error when the operator does not confirm with YES")
	}
}

// TestNodeRejectsEmptyMastersInventory: a corrupted/hand-edited
// ckpctl-state.json with an empty masters list must fail with a clear error,
// not panic on driver := d.Cfg.Masters[0] with an out-of-range index.
func TestNodeRejectsEmptyMastersInventory(t *testing.T) {
	t.Chdir(t.TempDir())
	state := `{
      "completed": {"validate": true},
      "config": {
        "masters": [],
        "workers": [{"name":"worker-1","mgmt_ip":"10.0.0.2","role":"worker"}],
        "k8s_version":"1.35.6","os":"ubuntu","byoh":true,"cni":"calico"
      }
    }`
	if err := os.WriteFile("ckpctl-state.json", []byte(state), 0o644); err != nil {
		t.Fatal(err)
	}
	err := cmdNode([]string{"cordon", "--remove", "worker-1", "--dry-run"})
	if err == nil || !strings.Contains(err.Error(), "no masters") {
		t.Fatalf("expected a clear error about the empty masters inventory, got: %v", err)
	}
}

// TestNodeRemoveRejectsOnlyMasterEndToEnd is your literal "single master and
// worker" question, exercised through cmdNode itself: a one-master cluster
// must refuse to remove that master, even with a valid --remove and YES.
func TestNodeRemoveRejectsOnlyMasterEndToEnd(t *testing.T) {
	t.Chdir(t.TempDir())
	state := `{
      "completed": {"validate": true},
      "config": {
        "masters": [{"name":"master-1","mgmt_ip":"10.0.0.1","role":"master"}],
        "workers": [{"name":"worker-1","mgmt_ip":"10.0.0.2","role":"worker"}],
        "k8s_version":"1.35.6","os":"ubuntu","byoh":true,"cni":"calico"
      }
    }`
	if err := os.WriteFile("ckpctl-state.json", []byte(state), 0o644); err != nil {
		t.Fatal(err)
	}
	withYESConfirmed(t, func() {
		err := cmdNode([]string{"remove", "--remove", "master-1", "--dry-run"})
		if err == nil || !strings.Contains(err.Error(), "only master") {
			t.Fatalf("expected an error refusing to remove the cluster's only master, got: %v", err)
		}
	})
}

// The --reg-pass environment fallback must live in buildConfig, not in one
// command.
//
// registerCommon installs that flag's help text — including the sentence
// promising CKP_REG_PASSWORD — for deploy, mirror, addon, upgrade and the rest.
// A fallback read only inside cmdRegistryAuth meant every other command
// advertised an escape it silently ignored, and `deploy` in particular needs it:
// it authenticates to fetch the bundle and writes containerd auth during
// baseline, so a pipeline building a cluster on a private registry has nowhere
// else to put the password. Reported in review.
func TestRegPassFallbackIsInTheCommonConfigPath(t *testing.T) {
	t.Setenv("CKP_REG_PASSWORD", "from-the-environment")

	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := &cliFlags{}
	registerCommon(fs, c)
	if err := fs.Parse([]string{"--masters", "10.20.1.6", "--k8s-version", "1.35.6", "--os", "ubuntu"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if cfg.RegPass != "from-the-environment" {
		t.Errorf("deploy did not pick up CKP_REG_PASSWORD (got %q) — the flag's own help text "+
			"promises it, and a private-registry deploy has nowhere else to put the password", cfg.RegPass)
	}

	// An explicit flag still wins, or an operator cannot override a stale
	// environment variable.
	fs2 := flag.NewFlagSet("deploy", flag.ContinueOnError)
	fs2.SetOutput(io.Discard)
	c2 := &cliFlags{}
	registerCommon(fs2, c2)
	if err := fs2.Parse([]string{"--masters", "10.20.1.6", "--k8s-version", "1.35.6",
		"--os", "ubuntu", "--reg-pass", "from-the-flag"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg2, err := buildConfig(fs2, c2)
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if cfg2.RegPass != "from-the-flag" {
		t.Errorf("the environment overrode an explicit --reg-pass (got %q)", cfg2.RegPass)
	}
}

// And the commands that never build a Config must honour it too.
//
// The fallback above lives in buildConfig, which `mirror` does not call — it
// read the flag field straight into the source credentials, so the shared help
// text promised CKP_REG_PASSWORD and mirror ignored it: an operator with a
// private CKP registry got anonymous pulls and a 401 they had no way to explain.
// Fixing the commands that build a Config and leaving the ones that do not is
// the same defect found twice, so this checks the path mirror actually uses.
// Reported in review.
func TestCommandsWithoutAConfigStillHonourTheRegistryEnvironment(t *testing.T) {
	t.Setenv("CKP_REG_PASSWORD", "from-the-environment")

	fs := flag.NewFlagSet("mirror", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := &cliFlags{}
	registerCommon(fs, c)
	if err := fs.Parse([]string{"--reg-user", "u"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := c.srcCreds(fs)
	if got.Pass != "from-the-environment" {
		t.Errorf("mirror pulls with password %q, not the one in CKP_REG_PASSWORD — the flag help "+
			"promises the variable and this is the path mirror uses", got.Pass)
	}
	if got.User != "u" {
		t.Errorf("the username was lost: %q", got.User)
	}

	// The flag still wins over a stale variable.
	fs2 := flag.NewFlagSet("mirror", flag.ContinueOnError)
	fs2.SetOutput(io.Discard)
	c2 := &cliFlags{}
	registerCommon(fs2, c2)
	if err := fs2.Parse([]string{"--reg-pass", "from-the-flag"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := c2.srcCreds(fs2); got.Pass != "from-the-flag" {
		t.Errorf("the environment overrode an explicit --reg-pass (got %q)", got.Pass)
	}
}

// An explicitly empty --reg-pass must not be filled in from the environment.
//
// The fallback tested the VALUE, so it could not tell an omitted flag from one
// that was given and empty. A pipeline running `--reg-pass "$SECRET"` with
// SECRET unset — the ordinary way that goes wrong — silently pulled whatever
// stale credential was in the environment, and never reached the empty-password
// refusal this change exists for. Reported in review.
func TestAnExplicitlyEmptyRegPassIsNotFilledInFromTheEnvironment(t *testing.T) {
	t.Setenv("CKP_REG_PASSWORD", "a-different-and-stale-password")

	// buildConfig's path, which deploy and registry-auth use.
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := &cliFlags{}
	registerCommon(fs, c)
	if err := fs.Parse([]string{"--masters", "10.20.1.6", "--k8s-version", "1.35.6",
		"--os", "ubuntu", "--reg-pass", ""}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if cfg.RegPass != "" {
		t.Errorf("an empty --reg-pass was replaced with %q from the environment — the operator "+
			"passed a flag and got a different credential, and the empty-password refusal never "+
			"fires", cfg.RegPass)
	}

	// And the path mirror uses, which has no Config.
	fs2 := flag.NewFlagSet("mirror", flag.ContinueOnError)
	fs2.SetOutput(io.Discard)
	c2 := &cliFlags{}
	registerCommon(fs2, c2)
	if err := fs2.Parse([]string{"--reg-user", "u", "--reg-pass", ""}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := c2.srcCreds(fs2); got.Pass != "" {
		t.Errorf("mirror pulled with %q instead of the empty password it was given", got.Pass)
	}

	// Omitting the flag entirely still reaches the environment — that is the
	// whole point of the fallback.
	fs3 := flag.NewFlagSet("mirror", flag.ContinueOnError)
	fs3.SetOutput(io.Discard)
	c3 := &cliFlags{}
	registerCommon(fs3, c3)
	if err := fs3.Parse([]string{"--reg-user", "u"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := c3.srcCreds(fs3); got.Pass != "a-different-and-stale-password" {
		t.Errorf("an omitted --reg-pass no longer reaches CKP_REG_PASSWORD (got %q)", got.Pass)
	}
}

// A password from a config file must survive the environment fallback.
//
// The fallback replaced the resolved value whenever --reg-pass was not typed, so
// a password supplied by --prereq or --cluster-config was thrown away: empty
// with no variable set, and silently swapped for a different credential with one
// set. The environment is the last resort, not an override. Reported in review.
func TestAConfigFilePasswordSurvivesTheEnvironmentFallback(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cluster.json")
	body := `{"masters":[{"name":"m1","mgmt_ip":"10.20.1.6"}],"k8s_version":"1.35.6",` +
		`"os":"ubuntu","reg_pass":"from-the-config-file"}`
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	load := func() *model.Config {
		t.Helper()
		fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		c := &cliFlags{}
		registerCommon(fs, c)
		if err := fs.Parse([]string{"--cluster-config", cfgPath}); err != nil {
			t.Fatalf("parse: %v", err)
		}
		cfg, err := buildConfig(fs, c)
		if err != nil {
			t.Fatalf("buildConfig: %v", err)
		}
		return cfg
	}

	// No variable at all: the config's password must not be erased.
	t.Setenv("CKP_REG_PASSWORD", "")
	if got := load().RegPass; got != "from-the-config-file" {
		t.Errorf("the config file's password became %q — a deploy that had a credential now has "+
			"none, and every pull goes out anonymous", got)
	}

	// A variable set as well: the config file still wins, because the
	// environment is a fallback for when nothing supplied one.
	t.Setenv("CKP_REG_PASSWORD", "from-the-environment")
	if got := load().RegPass; got != "from-the-config-file" {
		t.Errorf("the environment overrode the config file (got %q) — the machines are given a "+
			"different credential than the one the config names", got)
	}
}

// Every command that names the bundled OS packages must name the SAME list, and
// take it from one place.
//
// It had drifted: defaultPackages gained iptables (a hard dependency of the
// kubelet package) and openssl (the kubelet-serving CSR approver decodes each
// request with it and fails closed without it), while gather-debs and
// gather-rpms went on advertising "socat,conntrack". An operator following the
// documented command built a repo missing both, and the failure surfaces much
// later -- as "nothing provides iptables" during an offline install, or as
// every CIS deploy leaving its CSRs pending (Copilot review).
//
// The REAL command is run, with no --packages, and what it says it is gathering
// is read off its own trace. Rebuilding the FlagSet here instead would assert
// on this test's copy of the default and stay green while the command drifted
// again -- the failure shape this repo has already been bitten by.
func TestTheGatherCommandsDefaultToTheBundledPackageList(t *testing.T) {
	for _, tc := range []struct {
		label string
		run   func([]string) error
		os    string
	}{
		{"gather-debs", cmdGatherDebs, model.OSUbuntu},
		{"gather-rpms", cmdGatherRpms, model.OSRHEL},
	} {
		t.Run(tc.label, func(t *testing.T) {
			t.Chdir(t.TempDir())
			// The gather itself needs apt/dnf and will fail here; the trace is
			// written before it is reached, which is all this reads.
			out := captureStderr(t, func() { _ = tc.run(nil) })

			want := strings.Join(pack.DefaultPackages(tc.os), ",")
			for _, must := range []string{"iptables", "openssl"} {
				if !strings.Contains(want, must) {
					t.Fatalf("the bundle no longer carries %s, which the offline install "+
						"needs; this test is now checking the wrong thing", must)
				}
			}
			if !strings.Contains(out, "=== "+tc.label+": "+want+" ") {
				t.Errorf("%s gathers something other than the list the bundle carries (%s):\n%s",
					tc.label, want, out)
			}
		})
	}
}

// --deviations must not publish a document that reports on "Kubernetes 0.0.0".
//
// The version was parsed with the error discarded, so a k8s_version the config
// carries but nobody can read produced the zero value, and the resolution then
// described a cluster that does not exist -- in a document written to be cited
// (Rakesh review). Absent stays legitimate; unreadable does not.
func TestTheDeviationsPathSeparatesAnAbsentVersionFromAnUnreadableOne(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	if strings.Contains(body, "k8s, _ := model.ParseK8sVersion(cfg.K8sVersion)") {
		t.Fatal("the parse error is discarded again, so an unreadable k8s_version is printed " +
			"into the deviation document as Kubernetes 0.0.0")
	}
	if !strings.Contains(body, "cannot say \"+\n\t\t\t\t\"which CIS benchmark it was written against") {
		t.Error("an unreadable k8s_version no longer fails the command")
	}
	if !strings.Contains(body, `strings.TrimSpace(cfg.K8sVersion) != ""`) {
		t.Error("the absent case is no longer exempted, so --deviations now fails on a config " +
			"that simply never named a version -- which nothing validates and this command does not need")
	}
}
