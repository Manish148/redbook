package validate

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

func TestEtcdHealthScriptShape(t *testing.T) {
	s := etcdHealthScript()
	for _, want := range []string{
		"ctr -n k8s.io run --rm --net-host",
		"endpoint health",
		"etcdctl",         // plain argv, never wrapped in `sh -c` (the etcd image has no shell — see internal/deploy/clusterbackup.go)
		`gsub(/"/,"",$2)`, // strips a YAML-double-quoted image scalar — see renderEtcdManifest's doc comment
	} {
		if !strings.Contains(s, want) {
			t.Errorf("health script missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, `sh -c`) {
		t.Error("health script must never wrap the ctr command in sh -c (the etcd image has no shell)")
	}
}

// TestEtcdHealthScriptImageExtractionHandlesQuotedManifest actually RUNS the
// script's grep+awk image-extraction pipeline (not just checks it as
// template text) against a fixture manifest in renderEtcdManifest's
// YAML-double-quoted form — the permanent state of a Path-C-bootstrapped
// node's etcd.yaml, since kubeadm never rewrites a static pod manifest
// after init. Found in review: without gsub, $IMG ends up carrying literal
// quote characters, which ctr then rejects as an invalid image reference —
// every subsequent preflight probe on that node would fail.
func TestEtcdHealthScriptImageExtractionHandlesQuotedManifest(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "etcd.yaml")
	content := "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: etcd\n    image: \"docker.io/coredgeio/etcd:3.6.6-0\"\n"
	if err := os.WriteFile(manifest, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	// The exact extraction line from etcdHealthScript, with the fixture path
	// substituted for the real /etc/kubernetes/manifests/etcd.yaml.
	extract := fmt.Sprintf(`grep -E '^\s+image:' %s | head -1 | awk '{gsub(/"/,"",$2); print $2}'`, manifest)
	out, err := exec.Command("bash", "-c", extract).Output()
	if err != nil {
		t.Fatalf("extraction pipeline failed: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "docker.io/coredgeio/etcd:3.6.6-0" {
		t.Errorf("extracted image = %q, want the ref with quotes stripped", got)
	}
}

func TestRestoreReportRestorePath(t *testing.T) {
	m := func(n string) model.Node { return model.Node{Name: n} }
	tests := []struct {
		name string
		r    RestoreReport
		want string
	}{
		{"all reachable", RestoreReport{Reachable: []model.Node{m("m1"), m("m2"), m("m3")}}, "in-place"},
		{"some unreachable", RestoreReport{Reachable: []model.Node{m("m1")}, Unreachable: []model.Node{m("m2"), m("m3")}}, "single-survivor"},
		{"none reachable", RestoreReport{Unreachable: []model.Node{m("m1"), m("m2"), m("m3")}}, "bootstrap"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.r.RestorePath(); got != tt.want {
				t.Errorf("RestorePath() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRestoreReportNeedsForce(t *testing.T) {
	m := model.Node{Name: "m1"}
	healthy := RestoreReport{Reachable: []model.Node{m}, QuorumHealthy: true}
	if !healthy.NeedsForce() {
		t.Error("a fully-reachable, quorum-healthy cluster should require --force")
	}
	unreachable := RestoreReport{Reachable: []model.Node{m}, Unreachable: []model.Node{{Name: "m2"}}, QuorumHealthy: true}
	if unreachable.NeedsForce() {
		t.Error("a partially-unreachable cluster should NOT require --force")
	}
	unhealthy := RestoreReport{Reachable: []model.Node{m}, QuorumHealthy: false}
	if unhealthy.NeedsForce() {
		t.Error("a reachable-but-unhealthy cluster should NOT require --force")
	}
}

// Under DryRun, every SSH probe "succeeds" (traces, returns no error), so
// the preflight always resolves to every master reachable + healthy — a
// genuine, useful testable property (not a value-dependent-flow limitation
// like SnapshotEtcdDirect's), since this function only checks err == nil,
// never parses captured stdout content.
func TestClusterBackupRestorePreflightDryRun(t *testing.T) {
	cfg := &model.Config{Masters: []model.Node{
		{Name: "m1", MgmtIP: "10.0.0.1"}, {Name: "m2", MgmtIP: "10.0.0.2"}, {Name: "m3", MgmtIP: "10.0.0.3"},
	}}
	run := runner.New(&model.Config{DryRun: true})
	report := ClusterBackupRestorePreflight(cfg, run)
	if len(report.Reachable) != 3 || len(report.Unreachable) != 0 {
		t.Errorf("expected all 3 masters reachable under dry-run, got reachable=%d unreachable=%d", len(report.Reachable), len(report.Unreachable))
	}
	if !report.QuorumHealthy {
		t.Error("expected QuorumHealthy=true under dry-run")
	}
	if report.RestorePath() != "in-place" {
		t.Errorf("expected in-place path under dry-run, got %q", report.RestorePath())
	}
}

// TestWithPreflightTimeout pins the fix for a real DR-stalling bug: left at
// the shared Runner's default (CmdTimeout<=0, meaning 20 minutes per
// command), a hung/wedged master's reachability + etcd-health probes could
// stall a restore decision for close to an hour. Also proves the cap never
// LOOSENS an already-shorter timeout a caller explicitly set, and never
// mutates the original Runner (a shallow copy) — other callers sharing that
// *Runner for the rest of the restore command still get the normal timeout.
func TestWithPreflightTimeout(t *testing.T) {
	cases := []struct {
		name string
		in   time.Duration
		want time.Duration
	}{
		{"unset (0) is capped down to the preflight bound", 0, preflightCmdTimeout},
		{"longer than the bound is capped down", 20 * time.Minute, preflightCmdTimeout},
		{"already shorter than the bound is left alone", 5 * time.Second, 5 * time.Second},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			orig := &runner.Runner{CmdTimeout: c.in}
			got := withPreflightTimeout(orig)
			if got.CmdTimeout != c.want {
				t.Errorf("withPreflightTimeout(CmdTimeout=%v).CmdTimeout = %v, want %v", c.in, got.CmdTimeout, c.want)
			}
			if orig.CmdTimeout != c.in {
				t.Errorf("withPreflightTimeout mutated the original Runner: CmdTimeout now %v, want unchanged %v", orig.CmdTimeout, c.in)
			}
		})
	}
}

// quorumThreshold pins etcd's own raft majority rule directly — the fix for
// a real bug found in review: QuorumHealthy used to come from a SINGLE
// node's own local etcd health (reachable[0] only), so that one node having
// a transient hiccup — unrelated to whether the rest of the cluster has a
// healthy quorum — reported the whole cluster unhealthy, which let
// NeedsForce silently skip the --force gate on a perfectly healthy cluster.
// The fix requires a majority of the ORIGINAL total masters to individually
// report healthy; this test pins the exact threshold for that majority.
func TestQuorumThreshold(t *testing.T) {
	cases := map[int]int{0: 1, 1: 1, 2: 2, 3: 2, 4: 3, 5: 3, 7: 4}
	for total, want := range cases {
		if got := quorumThreshold(total); got != want {
			t.Errorf("quorumThreshold(%d) = %d, want %d", total, got, want)
		}
	}
}
