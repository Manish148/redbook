package deploy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// Canary selection: default = first worker; a count takes the first N (capped);
// a name or IP picks that worker. A selector that matches NOTHING (typo'd node
// name, zero/negative count) must ERROR — silently proceeding without a canary
// removes the safety step the operator explicitly asked for.
func TestPickCanaries(t *testing.T) {
	ws := []model.Node{
		{Name: "worker-1", MgmtIP: "10.0.0.1", Role: model.RoleWorker},
		{Name: "worker-2", MgmtIP: "10.0.0.2", Role: model.RoleWorker},
		{Name: "worker-3", MgmtIP: "10.0.0.3", Role: model.RoleWorker},
	}
	if got, err := pickCanaries(ws, ""); err != nil || len(got) != 1 || got[0].Name != "worker-1" {
		t.Errorf("default canary = %v (err %v), want [worker-1]", got, err)
	}
	if got, err := pickCanaries(ws, "2"); err != nil || len(got) != 2 || got[1].Name != "worker-2" {
		t.Errorf("count canary = %v (err %v), want first 2", got, err)
	}
	if got, err := pickCanaries(ws, "9"); err != nil || len(got) != 3 {
		t.Errorf("over-count canary = %v (err %v), want all 3 (capped)", got, err)
	}
	if got, err := pickCanaries(ws, "worker-2"); err != nil || len(got) != 1 || got[0].Name != "worker-2" {
		t.Errorf("by-name canary = %v (err %v), want [worker-2]", got, err)
	}
	if got, err := pickCanaries(ws, "10.0.0.3"); err != nil || len(got) != 1 || got[0].Name != "worker-3" {
		t.Errorf("by-ip canary = %v (err %v), want [worker-3]", got, err)
	}
	if _, err := pickCanaries(ws, "nope"); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("unknown canary must error naming the selector, got err %v", err)
	}
	if _, err := pickCanaries(ws, "0"); err == nil {
		t.Error("zero-count canary must error (use --no-canary to skip)")
	}
	if _, err := pickCanaries(ws, "-1"); err == nil {
		t.Error("negative-count canary must error")
	}
	if got, err := pickCanaries(nil, ""); err != nil || got != nil {
		t.Errorf("no workers = %v (err %v), want nil, nil", got, err)
	}
}

// Demo-review point 1+2: the version gates claimed in the demo, pinned.
// Same-version and downgrade targets are rejected on a forward run; a
// multi-minor jump is rejected with the "one hop per minor" guidance; major
// changes are rejected outright. Rollback reverses the direction: the target
// must be OLDER, and at most one minor down.
func TestCheckVersionSkew(t *testing.T) {
	v := func(maj, min, pat int) model.K8sVer { return model.K8sVer{Major: maj, Minor: min, Patch: pat} }
	cases := []struct {
		name     string
		cur, tgt model.K8sVer
		rollback bool
		wantErr  string // "" = allowed
	}{
		{"patch hop ok", v(1, 35, 1), v(1, 35, 6), false, ""},
		{"one minor ok", v(1, 34, 3), v(1, 35, 6), false, ""},
		{"same version, uniform cluster, is a no-op", v(1, 35, 6), v(1, 35, 6), false, "every node is already running"},
		{"downgrade rejected (points at rollback)", v(1, 35, 6), v(1, 35, 1), false, "ckpctl upgrade rollback"},
		{"two-minor jump rejected, names the next hop", v(1, 33, 7), v(1, 35, 6), false, "v1.34.x"},
		{"major change rejected", v(1, 35, 6), v(2, 0, 0), false, "major version"},
		{"rollback one minor ok", v(1, 35, 6), v(1, 34, 3), true, ""},
		{"rollback patch ok", v(1, 35, 6), v(1, 35, 1), true, ""},
		{"rollback to same, uniform, is a no-op", v(1, 35, 6), v(1, 35, 6), true, "nothing to roll back"},
		{"rollback to newer explains the direction", v(1, 35, 1), v(1, 35, 6), true, "only moves backwards"},
		{"rollback two minors names the next hop", v(1, 35, 6), v(1, 33, 7), true, "v1.34.x"},
	}
	for _, c := range cases {
		err := checkVersionSkew(c.cur, c.cur, c.tgt, c.rollback)
		if c.wantErr == "" {
			if err != nil {
				t.Errorf("%s: unexpected error %v", c.name, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: error %v, want it to contain %q", c.name, err, c.wantErr)
		}
	}
}

// Demo-review point 3: "etcd backup will not suffice — you need manifests and
// keys as well." The backup script must capture the etcd snapshot AND the pki
// dir, static-pod manifests and admin.conf, and must take the snapshot from
// the etcd pod on the SAME node the files are moved on.
func TestEtcdBackupScriptCoversConfigAndKeys(t *testing.T) {
	s := etcdBackupScript("/var/lib/ckpctl-backups/20260811-000000", "master-1")
	for _, want := range []string{
		"snapshot save",
		"etc/kubernetes/pki",
		"etc/kubernetes/manifests",
		"etc/kubernetes/admin.conf",
		"--field-selector spec.nodeName=master-1",
		"etcd-snapshot.db",
		"kubernetes-config.tgz",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("backup script missing %q:\n%s", want, s)
		}
	}
}

// Rakesh review #2: kubeadm's documented order is upgrade kubeadm -> run the
// upgrade -> upgrade kubelet/kubectl. Installing the whole set up front put a
// kubelet NEWER than its own apiserver on the node, outside the supported skew
// (kubelet may lag the apiserver, never lead it). The package install must
// therefore be narrowable, and the second step must carry kubelet+kubectl and
// restart kubelet.
func TestKubePkgSetNarrowsTheInstall(t *testing.T) {
	d := &Deployer{Cfg: &model.Config{OS: "ubuntu"}, k8s: model.K8sVer{Major: 1, Minor: 35, Patch: 6}}
	// default (deploy path) = all three
	if got := d.kubePkgSet(); len(got) != 3 {
		t.Errorf("default kube package set = %v, want all three", got)
	}
	all := d.kubePkgInstallBlock()
	for _, want := range []string{"kubeadm.deb", "kubelet.deb", "kubectl.deb"} {
		if !strings.Contains(all, want) {
			t.Errorf("deploy install block missing %q", want)
		}
	}
	// narrowed: kubeadm only — kubelet/kubectl must NOT be installed or held yet
	d.kubePkgs = []string{"kubeadm"}
	only := d.kubePkgInstallBlock()
	if !strings.Contains(only, "kubeadm.deb") {
		t.Errorf("kubeadm-only block must install kubeadm:\n%s", only)
	}
	for _, unwanted := range []string{"kubelet.deb", "kubectl.deb"} {
		if strings.Contains(only, unwanted) {
			t.Errorf("kubeadm-only block must not touch %q:\n%s", unwanted, only)
		}
	}
	// the second half installs kubelet+kubectl and restarts kubelet
	d.kubePkgs = nil
	step := d.kubePkgStepScript([]string{"kubelet", "kubectl"})
	for _, want := range []string{"kubelet.deb", "kubectl.deb", "systemctl restart kubelet", "SHORT=1.35.6", "DEST=/tmp/$SHORT"} {
		if !strings.Contains(step, want) {
			t.Errorf("kubelet/kubectl step missing %q:\n%s", want, step)
		}
	}
	if strings.Contains(step, "kubeadm.deb") {
		t.Errorf("second step must not reinstall kubeadm:\n%s", step)
	}
	// the field must not leak into later calls
	if len(d.kubePkgs) != 0 {
		t.Errorf("kubePkgStepScript leaked state: %v", d.kubePkgs)
	}
}

// Rakesh review #3: kubeadm's procedure drains the node before upgrading it.
// Workers already did; masters went straight from install to kubelet restart,
// killing (rather than evicting) any workload on a schedulable master with no
// PDB handling at all. Both paths must use the same drain.
func TestDrainScript(t *testing.T) {
	s := drainScript("master-2", 3*time.Minute)
	for _, want := range []string{
		"kubectl cordon master-2",
		"kubectl drain master-2",
		"--ignore-daemonsets",
		"--delete-emptydir-data",
		"--timeout=3m0s",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("drain script missing %q:\n%s", want, s)
		}
	}
}

// Rakesh review #1: the config backup carries both CA private keys and
// admin.conf, so neither the tarball nor its directory may be world-readable.
func TestEtcdBackupScriptIsNotWorldReadable(t *testing.T) {
	s := etcdBackupScript("/var/lib/ckpctl-backups/20260811-000000", "master-1")
	if !strings.Contains(s, "umask 077") {
		t.Errorf("backup script must set umask 077 before creating the dir/tarball:\n%s", s)
	}
	if !strings.Contains(s, "chmod 700") || !strings.Contains(s, "go-rwx") {
		t.Errorf("backup script must also chmod the dir/contents (umask misses pre-existing dirs):\n%s", s)
	}
}

// Rakesh review #7: CKP kubelets report "-ckp", but an rc bundle reports
// something like "-rc1-ckp". Demanding an exact "-ckp" suffix failed the LAST
// phase of an upgrade that had otherwise fully succeeded. The match must
// accept any suffix after the target version, while still requiring Ready.
func TestPostValidateVersionMatchAcceptsRCSuffixes(t *testing.T) {
	script := postValidateScriptFor(model.K8sVer{Major: 1, Minor: 35, Patch: 6})
	if strings.Contains(script, "-ckp=True") {
		t.Errorf("post-validate must not hardcode the -ckp suffix (rc bundles report -rcN-ckp):\n%s", script)
	}
	if !strings.Contains(script, `=v1.35.6[^=]*=True$`) {
		t.Errorf("post-validate must match <target><any suffix> and require Ready:\n%s", script)
	}
}

// Rakesh review #6: --from must actually redo the nodes it names. Clearing
// only the phase checkpoint left NodesDone set, so a forced re-run skipped
// exactly the nodes it was invoked to redo.
func TestClearNodesDone(t *testing.T) {
	d := &Deployer{
		Cfg: &model.Config{
			Masters: []model.Node{{Name: "master-1"}, {Name: "master-2"}},
			Workers: []model.Node{{Name: "worker-1"}, {Name: "worker-2"}},
		},
		State: &State{Upgrade: &UpgradeState{NodesDone: map[string]bool{
			"master-1": true, "master-2": true, "worker-1": true, "worker-2": true,
		}}},
	}
	d.clearNodesDone(d.Cfg.Workers)
	nd := d.State.Upgrade.NodesDone
	if nd["worker-1"] || nd["worker-2"] {
		t.Error("worker marks must be cleared")
	}
	if !nd["master-1"] || !nd["master-2"] {
		t.Error("master marks must be untouched when only workers are cleared")
	}
	d.clearNodesDone(d.Cfg.Masters)
	if len(nd) != 0 {
		t.Errorf("all marks should be gone, got %v", nd)
	}
	// nil-safe
	(&Deployer{Cfg: &model.Config{}, State: &State{}}).clearNodesDone(nil)
}

// Pins the fix for a live-hit race: installing the target packages restarts
// kubelet (and so the local apiserver), and `kubeadm upgrade apply` run
// immediately after got a 403 on its first kubeadm-config read — RBAC
// bootstrap policy had not reconciled yet — which kubeadm treats as FATAL.
// The gate must poll the exact read kubeadm makes, with that master's own
// admin.conf, bounded, and fail loudly on timeout.
func TestWaitKubeadmConfigScript(t *testing.T) {
	s := waitKubeadmConfigScript()
	for _, want := range []string{
		"-n kube-system get configmap kubeadm-config",
		"--kubeconfig /etc/kubernetes/admin.conf",
		"seq 1 60",
		"timeout:",
		"exit 1",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("kubeadm-config wait script missing %q:\n%s", want, s)
		}
	}
}

// The per-node success bar: Ready AND kubelet at the target version, with a
// bounded wait and a deadline error that names node + wanted version.
func TestWaitNodeVersionScript(t *testing.T) {
	s := waitNodeVersionScript("worker-2", "v1.35.6")
	for _, want := range []string{
		"kubectl get node worker-2",
		"kubeletVersion",
		`case "$V" in v1.35.6*)`,
		`[ "$R" = "True" ]`,
		"timeout: worker-2",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("waitNodeVersionScript missing %q", want)
		}
	}
}

// unpin must release BOTH pin mechanisms deploy uses (apt-mark hold AND
// dpkg set-selections on Ubuntu; dnf/yum versionlock on RHEL).
func TestUnpinScript(t *testing.T) {
	u := unpinScript(false)
	for _, want := range []string{"dpkg --set-selections", "apt-mark unhold"} {
		if !strings.Contains(u, want) {
			t.Errorf("ubuntu unpin missing %q", want)
		}
	}
	r := unpinScript(true)
	if !strings.Contains(r, "versionlock delete") {
		t.Errorf("rhel unpin missing versionlock delete")
	}
}

// Upgrade phase checkpoints live in their own section: state round-trips with
// deploy checkpoints intact, and status/history render from the same file.
func TestUpgradeStateRoundTripAndStatus(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ckpctl-state.json")
	st := &State{
		Completed:  map[string]bool{"baseline": true},
		K8sVersion: "1.35.1",
		Upgrade: &UpgradeState{
			From: "v1.35.1", To: "v1.35.6",
			Completed:  map[string]bool{UpPhaseValidate: true, UpPhaseEtcdBackup: true},
			NodesDone:  map[string]bool{"master-1": true},
			BackupPath: "master-1:/var/lib/ckpctl-backups/x",
			StartedAt:  "2026-08-06T00:00:00Z",
		},
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := loadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Upgrade == nil || got.Upgrade.To != "v1.35.6" || !got.Upgrade.Completed[UpPhaseEtcdBackup] {
		t.Fatalf("upgrade section did not round-trip: %+v", got.Upgrade)
	}
	if !got.Completed["baseline"] {
		t.Fatal("deploy checkpoints must survive alongside the upgrade section")
	}

	status, err := UpgradeStatusString(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"v1.35.1 -> v1.35.6", "etcd-backup", "done", "master-1", "rollback anchor"} {
		if !strings.Contains(status, want) {
			t.Errorf("status missing %q in:\n%s", want, status)
		}
	}

	// finished upgrade -> history renders, no in-flight section.
	st.UpgradeHistory = []UpgradeRecord{{From: "v1.35.1", To: "v1.35.6", StartedAt: "s", FinishedAt: "f", Result: "completed"}}
	st.Upgrade = nil
	b, _ = json.MarshalIndent(st, "", "  ")
	os.WriteFile(path, b, 0o644)
	hist, err := UpgradeHistoryString(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hist, "completed") || !strings.Contains(hist, "v1.35.6") {
		t.Errorf("history missing record:\n%s", hist)
	}
	status, _ = UpgradeStatusString(path)
	if !strings.Contains(status, "no upgrade in flight") {
		t.Errorf("status should report no upgrade in flight:\n%s", status)
	}
}

// The kubeadm target must be the bundle's release tag (like kubernetesVersion
// at init), and CKP builds need force + pre-release allowances.
func TestKubeadmTargetAndFlags(t *testing.T) {
	d := &Deployer{Cfg: &model.Config{BYOH: true, OS: "ubuntu"}}
	// 1.35.6 is pinned to a pre-release tag in the embedded manifest.
	tag := d.kubeadmTarget(model.K8sVer{Major: 1, Minor: 35, Patch: 6})
	if !strings.HasPrefix(tag, "v1.35.6") {
		t.Errorf("kubeadmTarget = %q, want v1.35.6[-suffix] from the manifest", tag)
	}
	d.Cfg.BYOHTag = "v9.9.9-custom"
	if got := d.kubeadmTarget(model.K8sVer{Major: 1, Minor: 35, Patch: 6}); got != "v9.9.9-custom" {
		t.Errorf("BYOHTag override ignored: %q", got)
	}
	if f := kubeadmApplyFlags("v1.35.6-rc1"); !strings.Contains(f, "--force") || !strings.Contains(f, "--allow-release-candidate-upgrades") {
		t.Errorf("pre-release flags wrong: %q", f)
	}
	if f := kubeadmApplyFlags("v1.35.6"); strings.Contains(f, "--allow-release") {
		t.Errorf("plain tag must not get rc allowances: %q", f)
	}
}

// RollbackTarget resolves the previous version: in-flight From first, else the
// last recorded run's From; a state with no upgrades errors.
func TestRollbackTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s.json")
	write := func(st *State) {
		b, _ := json.Marshal(st)
		os.WriteFile(path, b, 0o644)
	}

	write(&State{Upgrade: &UpgradeState{From: "v1.35.1", To: "v1.35.6"}})
	if got, _ := RollbackTarget(path); got != "v1.35.1" {
		t.Errorf("in-flight rollback target = %q, want v1.35.1", got)
	}
	// An in-flight ROLLBACK resumes toward its own target, not its From
	// (hit live: a paused rollback would have re-targeted the version it
	// was rolling away from).
	write(&State{Upgrade: &UpgradeState{From: "v1.35.6", To: "v1.35.1", Rollback: true}})
	if got, _ := RollbackTarget(path); got != "v1.35.1" {
		t.Errorf("paused-rollback resume target = %q, want v1.35.1 (its To)", got)
	}
	write(&State{UpgradeHistory: []UpgradeRecord{
		{From: "v1.34.3", To: "v1.35.1", Result: "completed"},
		{From: "v1.35.1", To: "v1.35.6", Result: "completed"},
	}})
	if got, _ := RollbackTarget(path); got != "v1.35.1" {
		t.Errorf("history rollback target = %q, want v1.35.1 (last record)", got)
	}
	// After a completed rollback, a further bare rollback has no target
	// (hit live: it re-targeted the version just rolled away from).
	write(&State{UpgradeHistory: []UpgradeRecord{
		{From: "v1.35.1", To: "v1.35.6", Result: "completed"},
		{From: "v1.35.6", To: "v1.35.1", Result: "rolled-back"},
	}})
	if _, err := RollbackTarget(path); err == nil {
		t.Error("post-rollback state must error — nothing further to roll back to")
	}
	write(&State{})
	if _, err := RollbackTarget(path); err == nil {
		t.Error("empty state must error — nothing to roll back to")
	}
}

// The etcd snapshot is taken by `kubectl exec` into an etcd pod and the file is
// then moved on the BOOT MASTER, so the pod must be the one running there.
// Selecting items[0] happened to work only while the boot master sorted first
// among the etcd pods (Copilot review).
func TestEtcdBackupSelectsBootMasterPod(t *testing.T) {
	d := &Deployer{
		Cfg: &model.Config{BYOH: true, OS: "ubuntu", Masters: []model.Node{
			{Name: "cp-b", MgmtIP: "10.0.0.2", Role: model.RoleMaster},
			{Name: "cp-a", MgmtIP: "10.0.0.1", Role: model.RoleMaster},
		}},
		Run: runner.New(&model.Config{DryRun: true}), Log: io.Discard,
		// the phase is only ever reached with the in-flight section present
		State: &State{Completed: map[string]bool{}, Upgrade: &UpgradeState{To: "v1.35.6", Completed: map[string]bool{}, NodesDone: map[string]bool{}}},
	}
	boot, _ := d.Cfg.Bootstrap()
	if boot.Name != "cp-b" {
		t.Fatalf("test setup: boot master should be cp-b, got %s", boot.Name)
	}
	var buf bytes.Buffer
	d.Log = &buf
	d.Run.Log = &buf // dry-run traces go to the runner's log, not the deployer's
	if err := d.upgradeEtcdBackup(boot, model.K8sVer{Major: 1, Minor: 35, Patch: 6}, &UpgradeOptions{}); err != nil {
		t.Fatalf("dry-run backup: %v", err)
	}
	got := buf.String()
	if !strings.Contains(got, "spec.nodeName=cp-b") {
		t.Errorf("backup did not pin the etcd pod to the boot master:\n%s", got)
	}
	if !strings.Contains(got, "no etcd pod running on cp-b") {
		t.Errorf("backup does not fail loudly when the boot master has no etcd pod:\n%s", got)
	}
}

// A hand-edited or partial state file can carry an upgrade section without the
// `completed` map; writing to a nil map panics (Copilot review).
func TestUpgradeResumeWithNilCompletedMap(t *testing.T) {
	d := &Deployer{
		Cfg: &model.Config{BYOH: true, OS: "ubuntu", K8sVersion: "1.35.6",
			Masters: []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}}},
		Run:   runner.New(&model.Config{DryRun: true}),
		State: &State{Upgrade: &UpgradeState{To: "v1.35.6", StartedAt: "x"}}, // Completed and NodesDone nil
		Log:   io.Discard,
	}
	// Must not panic when a phase records itself; pause early so the in-flight
	// section is still there to inspect (a completed run clears it).
	if err := d.Upgrade(UpgradeOptions{Target: "1.35.6", NoCanary: true, PauseAfter: UpPhaseValidate}); err != nil {
		t.Fatalf("dry-run upgrade with nil maps: %v", err)
	}
	if d.State.Upgrade == nil || d.State.Upgrade.Completed == nil || d.State.Upgrade.NodesDone == nil {
		t.Fatal("checkpoint maps were not initialised on resume")
	}
	if !d.State.Upgrade.Completed[UpPhaseValidate] {
		t.Error("the validate phase was not recorded in the resumed checkpoint")
	}
}

// --pause-after must stop at the named phase even when that phase is already
// complete. On a resumed run it usually IS complete, and skipping the pause
// check silently carried on into the control-plane roll (hit live).
func TestPauseAfterHonouredForCompletedPhase(t *testing.T) {
	d := &Deployer{
		Cfg: &model.Config{BYOH: true, OS: "ubuntu", K8sVersion: "1.35.6",
			Masters: []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}}},
		Run: runner.New(&model.Config{DryRun: true}),
		Log: io.Discard,
		State: &State{Upgrade: &UpgradeState{
			To: "v1.35.6", StartedAt: "x",
			// validate + etcd-backup already done, as after an earlier paused run
			Completed: map[string]bool{UpPhaseValidate: true, UpPhaseEtcdBackup: true},
			NodesDone: map[string]bool{},
		}},
	}
	d.Run.Log = io.Discard
	if err := d.Upgrade(UpgradeOptions{Target: "1.35.6", PauseAfter: UpPhaseEtcdBackup}); err != nil {
		t.Fatalf("resume with --pause-after: %v", err)
	}
	if d.State.Upgrade == nil {
		t.Fatal("run completed instead of pausing — the control plane would have rolled")
	}
	if d.State.Upgrade.Completed[UpPhaseControlPlane] {
		t.Error("ran past the pause point into control-plane-upgrade")
	}
}

// A run refused by validate is a request that never happened, not an upgrade.
// Recording it poisons the rollback anchor: RollbackTarget walks history
// backwards for the most recent `from`, so a refused same-version attempt
// (from == to) becomes the target and the operator is told there is "nothing to
// roll back to" while a good anchor sits one record earlier.
//
// Hit live: a completed v1.35.1 -> v1.35.6 upgrade followed by two rejected
// re-runs left `ckpctl upgrade rollback` aiming at v1.35.6 on a healthy
// cluster, escapable only by hand-editing the state file.
func TestRollbackTargetIgnoresNoOpHistoryRecords(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s.json")
	b, _ := json.Marshal(&State{
		K8sVersion: "1.35.6",
		UpgradeHistory: []UpgradeRecord{
			{From: "v1.35.1", To: "v1.35.6", Result: "completed"},
			{From: "v1.35.6", To: "v1.35.6", Result: "failed:upgrade-validate"},
			{From: "v1.35.6", To: "v1.35.6", Result: "failed:upgrade-validate"},
		},
	})
	os.WriteFile(path, b, 0o644)

	got, err := RollbackTarget(path)
	if err != nil {
		t.Fatalf("RollbackTarget errored on history containing refused attempts: %v", err)
	}
	if got != "v1.35.1" {
		t.Errorf("RollbackTarget = %q, want v1.35.1 — no-op (from==to) records must not become the anchor", got)
	}
}

// Both the control-plane and the worker path must clear kubeadm's timestamped
// scratch directories before invoking it, or a resumed run dies with "could
// not create timestamp directory: file exists". The first cut of this fix
// covered only masters and the failure promptly reappeared on worker-1.
func TestClearKubeadmScratchCoversBothPaths(t *testing.T) {
	if s := clearKubeadmScratch(); !strings.Contains(s, "rm -rf /etc/kubernetes/tmp/kubeadm-kubelet-config-*") {
		t.Errorf("clearKubeadmScratch must remove kubeadm scratch dirs, got:\n%s", s)
	}
	src, err := os.ReadFile("upgrade.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(src), "clearKubeadmScratch()"); n < 3 {
		t.Errorf("clearKubeadmScratch referenced %d times; expected the definition plus BOTH the control-plane and worker call sites", n)
	}
}

// The cleanup glob must NOT be `kubeadm-*`. /etc/kubernetes/tmp also holds
// kubeadm's own rollback material, which `kubeadm upgrade apply` restores from
// when it fails partway:
//
//	kubeadm-backup-etcd-<ts>        kubeadm-backup-manifests-<ts>
//
// A broad wildcard would delete the recovery path on every node before every
// upgrade — trading a resumability bug for a much worse one. This test runs the
// generated glob against a directory laid out like a real master and asserts
// the backups survive.
func TestClearKubeadmScratchPreservesKubeadmBackups(t *testing.T) {
	dir, err := os.MkdirTemp("", "ckpctl-kubeadm-tmp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	// Exactly what a master carries after a kubeadm upgrade apply.
	names := []string{
		"kubeadm-backup-etcd-2026-08-13-09-20-51",
		"kubeadm-backup-manifests-2026-08-13-09-20-51",
		"kubeadm-kubelet-config-2026-08-13-09-22-51",
	}
	for _, n := range names {
		if err := os.Mkdir(filepath.Join(dir, n), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Run the generated cleanup against the sandbox rather than /etc/kubernetes.
	script := strings.ReplaceAll(clearKubeadmScratch(), "/etc/kubernetes/tmp", dir)
	if out, err := exec.Command("bash", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("cleanup script failed: %v\n%s", err, out)
	}

	for _, n := range names {
		_, statErr := os.Stat(filepath.Join(dir, n))
		mustSurvive := strings.HasPrefix(n, "kubeadm-backup-")
		if mustSurvive && statErr != nil {
			t.Errorf("%s was deleted — that is kubeadm's own rollback material for a failed upgrade apply", n)
		}
		if !mustSurvive && statErr == nil {
			t.Errorf("%s survived — it is the scratch dir that blocks a retry and must be cleared", n)
		}
	}
}

// A validate refusal is only "pristine" when nothing durable exists yet. A
// resumed run that already completed etcd-backup still has an EMPTY NodesDone,
// so keying the suppression on NodesDone alone would discard the recorded
// BackupPath — throwing away the rollback anchor while a real snapshot sits on
// disk (Copilot review). The snapshot's existence is what makes the run worth
// remembering.
func TestValidateRefusalPreservesBackupAnchor(t *testing.T) {
	cases := []struct {
		name       string
		nodesDone  map[string]bool
		backupPath string
		wantKept   bool // true = the in-flight section (and its BackupPath) survives
	}{
		{"pristine refusal, nothing done", map[string]bool{}, "", false},
		{"snapshot already taken", map[string]bool{}, "master-1:/var/lib/ckpctl-backups/20260813-090000", true},
		{"nodes already upgraded", map[string]bool{"master-1": true}, "", true},
		{"both", map[string]bool{"master-1": true}, "master-1:/var/lib/ckpctl-backups/x", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			up := &UpgradeState{NodesDone: c.nodesDone, BackupPath: c.backupPath}
			// Mirrors the predicate in Upgrade()'s failure path.
			pristine := len(up.NodesDone) == 0 && strings.TrimSpace(up.BackupPath) == ""
			if kept := !pristine; kept != c.wantKept {
				t.Errorf("in-flight section kept = %v, want %v (NodesDone=%v BackupPath=%q)",
					kept, c.wantKept, c.nodesDone, c.backupPath)
			}
		})
	}

	// And the predicate must actually read BackupPath in the source, not just
	// NodesDone — this is the part that regressed.
	src, err := os.ReadFile("upgrade.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "refusedBeforeAnyWork") || !strings.Contains(string(src), "up.BackupPath") {
		t.Error("the validate-refusal predicate must consider up.BackupPath, or a resumed run loses its rollback anchor")
	}
}

// NGCO-405 (QA): `ckpctl upgrade` to the version already running announced the
// run, opened the upgrade-validate phase and swept every node for passwordless
// sudo — six SSH round trips — before refusing. The refusal itself was correct;
// the cost and the noise were not.
//
// The invariant is an ORDER, and ordering is not observable from the outside
// without a fake runner (runner.runExec is unexported, so internal/deploy
// cannot swap it). Until that seam exists, assert the order structurally: the
// version query must precede the whole-cluster sudo sweep inside
// upgradeValidate. A reorder is exactly the regression this guards.
func TestUpgradeValidateChecksVersionBeforeSweepingNodes(t *testing.T) {
	src, err := os.ReadFile("upgrade.go")
	if err != nil {
		t.Fatalf("read upgrade.go: %v", err)
	}
	body := string(src)
	start := strings.Index(body, "func (d *Deployer) upgradeValidate(")
	if start < 0 {
		t.Fatal("upgradeValidate not found")
	}
	fn := body[start:]
	if end := strings.Index(fn, "\nfunc "); end > 0 {
		fn = fn[:end]
	}

	version := strings.Index(fn, "d.liveClusterVersion(boot)")
	skew := strings.Index(fn, "checkVersionSkew(current, highest, target")
	sweep := strings.Index(fn, `"sudo -n true"`)
	if version < 0 || skew < 0 || sweep < 0 {
		t.Fatalf("expected all three steps in upgradeValidate (version=%d skew=%d sweep=%d)", version, skew, sweep)
	}
	if version > sweep || skew > sweep {
		t.Error("upgradeValidate sweeps every node for sudo before establishing the " +
			"upgrade is even valid; the version check is one read-only query and must come first (NGCO-405)")
	}
}

// The same fast-fail must NOT fire on a resume. liveClusterVersion reports the
// LOWEST version across nodes, so an upgrade whose nodes are all done but whose
// post-validate has not run yet reads as current == target. Gating that on the
// skew check would strand a nearly finished upgrade with no way to complete it,
// because the phase checkpoint — not the live version — decides what is left.
func TestFastFailIsScopedToFreshRuns(t *testing.T) {
	src, err := os.ReadFile("upgrade.go")
	if err != nil {
		t.Fatalf("read upgrade.go: %v", err)
	}
	body := string(src)
	start := strings.Index(body, "func (d *Deployer) Upgrade(")
	if start < 0 {
		t.Fatal("Upgrade not found")
	}
	fn := body[start:]
	if end := strings.Index(fn, "\n// Init or resume"); end > 0 {
		fn = fn[:end]
	}
	guard := strings.Index(fn, "d.State.Upgrade == nil")
	early := strings.Index(fn, "d.liveClusterVersion(boot)")
	if early < 0 {
		t.Skip("no early version gate in Upgrade(); nothing to scope")
	}
	if guard < 0 || guard > early {
		t.Error("the early version gate is not scoped to fresh runs — a resumed upgrade " +
			"whose nodes are all at the target would be refused instead of finishing post-validate")
	}
}

// NGCO-410 (QA): "upgrade fails during cluster-state discovery and etcd-backup
// with API discovery NotFound despite healthy Kubernetes API".
//
// Every kubectl reaching a node runs under `sudo bash -c` as ROOT, but the
// kubeconfig is installed into the SSH USER's home (/home/<user>/.kube/config)
// and never into root's. With no KUBECONFIG set, kubectl falls back to
// client-go's legacy default of http://localhost:8080 — which on a CKP master
// is our own offline package repo, so it gets a 404 from a plain file server
// and reports it as an API-discovery error.
//
// PACKAGE-WIDE, not upgrade.go only. This fault has now been found three times
// in three different files: one call site had --kubeconfig bolted on after it
// failed live, then twenty-two in upgrade.go, then waitAPIHealthyScript in
// restore.go (Rakesh review on #74). Guarding one file at a time is how the
// fourth one reaches the field. Every builder in the package that emits a
// kubectl command is listed here.
//
// Adding a builder that runs kubectl without a kubeconfig fails this test. If
// you add one that legitimately cannot use admin.conf, say so here rather than
// deleting the entry.
func TestNoScriptRunsKubectlWithoutAKubeconfig(t *testing.T) {
	target, err := model.ParseK8sVersion("1.35.6")
	if err != nil {
		t.Fatal(err)
	}
	scripts := map[string]string{
		// upgrade.go
		"etcdBackupScript":        etcdBackupScript("/var/lib/ckpctl-backups/x", "master-1"),
		"postValidateScriptFor":   postValidateScriptFor(target),
		"drainScript":             drainScript("worker-1", 3*time.Minute),
		"waitKubeadmConfigScript": waitKubeadmConfigScript(),
		"waitNodeVersionScript":   waitNodeVersionScript("worker-1", "v1.35.6"),
		"uncordonScript":          uncordonScript("worker-1"),
		"etcdHealthScript":        etcdHealthScript(),
		"clusterVersionScript":    clusterVersionScript(),
		"clearKubeadmScratch":     clearKubeadmScratch(),
		"unpinScript":             unpinScript(false),
		// restore.go — the instance Rakesh found
		"waitAPIHealthyScript":    waitAPIHealthyScript(3),
		"stopControlPlaneScript":  stopControlPlaneScript(),
		"startControlPlaneScript": startControlPlaneScript(),
		"restoreMemberScript": restoreMemberScript("reg:5000/etcd:3.6.6-0", "master-1",
			"10.0.1.164", "master-1=https://10.0.1.164:2380"),
		// lifecycle.go
		"resetScript":               resetScript(false, false, ""),
		"migrateVMsScript":          migrateVMsScript("worker-1"),
		"cephNamespaceCheckScript":  cephNamespaceCheckScript(),
		"localStorageWarningScript": localStorageWarningScript("worker-1"),
		// discovery.go
		"osProbeScript":  osProbeScript(),
		"vipProbeScript": vipProbeScript(),
		// hardening.go / audit.go
		"hardeningNodeScript": hardeningNodeScript(),
		"auditPrepScript":     auditPrepScript(auditPolicyYAML()),
	}
	for name, script := range scripts {
		if !runsKubectlCommand(script) {
			continue // nothing to guarantee
		}
		if strings.Contains(script, "KUBECONFIG=/etc/kubernetes/admin.conf") ||
			strings.Contains(script, "--kubeconfig /etc/kubernetes/admin.conf") {
			continue
		}
		t.Errorf("%s runs kubectl without naming a kubeconfig — as root under sudo it "+
			"resolves /root/.kube/config, which ckpctl never creates, then falls back to "+
			"localhost:8080 (our own package repo) and 404s (NGCO-410):\n%s", name, script)
	}
}

// The builder guard above only sees scripts that ARE builders. Two kubectl
// commands were written inline with fmt.Sprintf and so were invisible to it —
// the guard looked complete while covering less than it appeared to (Copilot
// review). Extracting them into builders fixes today; this stops tomorrow.
//
// A source scan for "which prefix governs this kubectl" does NOT work here:
// these scripts are built with fmt.Sprintf, so the prefix constant appears in
// the argument list AFTER the script body, and "nearest preceding identifier"
// is meaningless. (Tried it; it flagged every line inside a correct script.)
//
// The invariant that IS sound: onNodePATH sets PATH only, so it may be used
// exclusively by scripts that need no cluster credential. There are four, and
// they are listed here. Anyone adding a fifth has to come to this test and say
// which it is — and if theirs runs kubectl, it belongs on onNodeKubectl instead.
//
// The fourth is clearKubeconfigPlaceholderDirs (NGCO-596). It is not a kubeadm
// command, but it does not talk to the apiserver either: it only rmdir's local
// paths under /etc/kubernetes. Giving it onNodeKubectl would export a KUBECONFIG
// it never reads, and on a joined master super-admin.conf is one of the very
// paths it is inspecting.
func TestOnNodePATHIsUsedOnlyByKubeadmOnlyScripts(t *testing.T) {
	src, err := os.ReadFile("upgrade.go")
	if err != nil {
		t.Fatalf("read upgrade.go: %v", err)
	}
	var uses []string
	for _, line := range strings.Split(string(src), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.Contains(trimmed, "onNodePATH") ||
			strings.HasPrefix(trimmed, "//") ||
			strings.Contains(trimmed, "const onNodeKubectl") {
			continue
		}
		uses = append(uses, trimmed)
		if strings.Contains(trimmed, "kubectl ") {
			t.Errorf("this script runs kubectl through onNodePATH, which sets no KUBECONFIG — "+
				"as root under sudo that resolves /root/.kube/config, which ckpctl never creates "+
				"(NGCO-410). Use onNodeKubectl:\n  %s", trimmed)
		}
	}
	const wantNoCredential = 4 // kubeadm upgrade plan; upgrade apply/node on a master; upgrade node on a worker; clearKubeconfigPlaceholderDirs
	if len(uses) != wantNoCredential {
		t.Errorf("onNodePATH is used %d times, expected %d (the scripts that need no cluster credential).\n"+
			"If you added one: does it run kubectl? Then it needs onNodeKubectl. If it is kubeadm-only, "+
			"bump the constant.\nfound:\n  %s", len(uses), wantNoCredential, strings.Join(uses, "\n  "))
	}
}

// Copilot (High) on #74: liveClusterVersion returns the OLDEST kubelet version,
// so min == target does NOT mean the cluster reached the requested state. Nodes
// at v1.35.1 and v1.35.6 with target v1.35.1 hit the no-op branch and the CLI
// exited 0 — reporting success for a state that was never reached.
//
// Rewording the message was not enough; the exit code was wrong. NothingToDo
// now requires the cluster to be uniform.
func TestMixedClusterIsNotReportedAsNothingToDo(t *testing.T) {
	v := func(maj, min, pat int) model.K8sVer { return model.K8sVer{Major: maj, Minor: min, Patch: pat} }

	// Oldest node is on the target, but the cluster is NOT uniform.
	err := checkVersionSkew(v(1, 35, 1), v(1, 35, 6), v(1, 35, 1), false)
	if _, ok := AsNothingToDo(err); ok {
		t.Fatal("a mixed cluster was reported as nothing-to-do — the CLI would exit 0 " +
			"for a requested state it never reached")
	}
	e, ok := AsRefusal(err)
	if !ok {
		t.Fatalf("expected a Refusal for a mixed cluster, got %T: %v", err, err)
	}
	if !strings.Contains(e.Msg, "not uniform") {
		t.Errorf("the refusal should say the cluster is not uniform, got %q", e.Msg)
	}

	// Same versions, but uniform: that IS a no-op.
	if _, ok := AsNothingToDo(checkVersionSkew(v(1, 35, 1), v(1, 35, 1), v(1, 35, 1), false)); !ok {
		t.Error("a uniform cluster already on the target must still be NothingToDo")
	}

	// Rollback takes the same distinction.
	if _, ok := AsRefusal(checkVersionSkew(v(1, 35, 1), v(1, 35, 6), v(1, 35, 1), true)); !ok {
		t.Error("a mixed cluster must not be nothing-to-roll-back either")
	}
}

// NGCO-405 follow-up: the refusal was correct but PRESENTED as a crash — a
// FAILURE SUMMARY, a transcript path and manual-recovery advice, none of which
// applied because nothing had been attempted. Refusals are typed so the CLI can
// say what actually happened.
func TestVersionRefusalsAreTypedAndReadable(t *testing.T) {
	v := func(maj, min, pat int) model.K8sVer { return model.K8sVer{Major: maj, Minor: min, Patch: pat} }

	t.Run("same version on a uniform cluster is nothing to do", func(t *testing.T) {
		err := checkVersionSkew(v(1, 35, 1), v(1, 35, 1), v(1, 35, 1), false)
		e, ok := AsNothingToDo(err)
		if !ok {
			t.Fatalf("must be NothingToDo so the CLI can exit 0, got %T: %v", err, err)
		}
		if !strings.Contains(e.Msg, "every node is already running") {
			t.Errorf("message should state the cluster is already there, got %q", e.Msg)
		}
		if e.Hint == "" {
			t.Error("a no-op should point at the way out (rollback)")
		}
		for _, bad := range []string{"failed", "error"} {
			if strings.Contains(strings.ToLower(e.Error()), bad) {
				t.Errorf("message still reads as a failure (%q): %s", bad, e.Error())
			}
		}
	})

	t.Run("older target is a refusal with a way forward", func(t *testing.T) {
		e, ok := AsRefusal(checkVersionSkew(v(1, 35, 6), v(1, 35, 6), v(1, 35, 1), false))
		if !ok {
			t.Fatal("downgrade-by-upgrade must be a Refusal")
		}
		if !strings.Contains(e.Hint, "rollback") {
			t.Errorf("hint should name the command that does work, got %q", e.Hint)
		}
	})

	t.Run("multi-minor jump names the intermediate version", func(t *testing.T) {
		e, ok := AsRefusal(checkVersionSkew(v(1, 34, 3), v(1, 34, 3), v(1, 36, 0), false))
		if !ok {
			t.Fatal("multi-minor jump must be a Refusal")
		}
		// "one minor per hop" without naming WHICH version leaves the operator
		// to work it out.
		if !strings.Contains(e.Hint, "v1.35") {
			t.Errorf("hint should name the next hop (v1.35.x), got %q", e.Hint)
		}
	})

	t.Run("refusals survive the phase-error wrapping", func(t *testing.T) {
		// The phase loop wraps errors as "phase %s failed: %w", so the CLI only
		// sees the refusal through errors.As. If that regressed, every refusal
		// would silently revert to the FAILURE SUMMARY path.
		wrapped := fmt.Errorf("phase %s failed: %w", UpPhaseValidate,
			checkVersionSkew(v(1, 35, 1), v(1, 35, 1), v(1, 35, 1), false))
		if _, ok := AsNothingToDo(wrapped); !ok {
			t.Error("a wrapped NothingToDo is no longer detectable — the CLI would print a FAILURE SUMMARY")
		}
		if !IsClean(wrapped) {
			t.Error("IsClean must see through the phase wrapper")
		}
	})

	t.Run("a real failure is not mistaken for a refusal", func(t *testing.T) {
		if IsClean(fmt.Errorf("kubeadm upgrade apply: exit 1")) {
			t.Error("an ordinary error must keep the FAILURE SUMMARY path")
		}
	})
}

// runsKubectlCommand reports whether a script actually INVOKES kubectl, as
// opposed to merely naming it.
//
// "kubectl" appears in these scripts in two unrelated roles: the command, and
// the Debian/RPM PACKAGE unpinned alongside kubeadm and kubelet
// (`apt-mark unhold kubeadm kubelet kubectl`). A naive substring match flags
// unpinScript, which runs no kubectl at all and has no business carrying a
// kubeconfig — a false positive that would push someone to "fix" it by adding
// one, or worse, to loosen the guard.
//
// So require kubectl to be followed by something only an invocation has: a flag
// or a verb.
func runsKubectlCommand(script string) bool {
	verbs := []string{
		"-n ", "-A ", "--raw", "--kubeconfig", "-o ", "-l ",
		"get ", "apply ", "delete ", "create ", "patch ", "label ", "annotate ",
		"drain ", "cordon ", "uncordon ", "taint ", "exec ", "wait ", "rollout ",
		"version", "api-resources", "config ",
	}
	for _, line := range strings.Split(script, "\n") {
		idx := strings.Index(line, "kubectl ")
		if idx < 0 {
			continue
		}
		rest := line[idx+len("kubectl "):]
		for _, v := range verbs {
			if strings.HasPrefix(rest, v) {
				return true
			}
		}
	}
	return false
}

// Copilot (High, round 3) on #74: the `uniform` flag was too weak a summary of
// the cluster spread. It rejected a mixed cluster only when target == oldest.
//
// The hole: nodes at v1.35.1 and v1.35.6, target v1.35.3. That is newer than
// the oldest node, so every guard passed and it read as an ordinary patch
// upgrade — and the later phases would install v1.35.3 on EVERY node, silently
// downgrading the v1.35.6 one. An upgrade must never move a node backwards.
//
// Tracking the newest version subsumes uniformity (uniform == oldest equals
// newest) and closes this.
func TestUpgradeNeverDowngradesANodeThatIsAhead(t *testing.T) {
	v := func(maj, min, pat int) model.K8sVer { return model.K8sVer{Major: maj, Minor: min, Patch: pat} }

	t.Run("target between oldest and newest is refused", func(t *testing.T) {
		// Copilot's exact example.
		err := checkVersionSkew(v(1, 35, 1), v(1, 35, 6), v(1, 35, 3), false)
		e, ok := AsRefusal(err)
		if !ok {
			t.Fatalf("v1.35.3 against a v1.35.1/v1.35.6 spread must be refused — it would "+
				"downgrade the v1.35.6 node. Got %T: %v", err, err)
		}
		if !strings.Contains(e.Msg, "downgrade") {
			t.Errorf("the refusal should say it would downgrade a node, got %q", e.Msg)
		}
		// The operator needs to know what the spread actually is.
		if !strings.Contains(e.Hint, "v1.35.6") {
			t.Errorf("hint should name the newest version present, got %q", e.Hint)
		}
	})

	t.Run("target at the newest version is allowed", func(t *testing.T) {
		// Same spread, but asking for v1.35.6 only moves the laggard forward.
		if err := checkVersionSkew(v(1, 35, 1), v(1, 35, 6), v(1, 35, 6), false); err != nil {
			t.Errorf("upgrading a mixed cluster UP to its newest version is legitimate: %v", err)
		}
	})

	t.Run("target beyond the newest is allowed", func(t *testing.T) {
		if err := checkVersionSkew(v(1, 35, 1), v(1, 35, 6), v(1, 35, 9), false); err != nil {
			t.Errorf("upgrading past the spread is legitimate: %v", err)
		}
	})

	t.Run("uniform cluster is unaffected", func(t *testing.T) {
		if err := checkVersionSkew(v(1, 35, 1), v(1, 35, 1), v(1, 35, 6), false); err != nil {
			t.Errorf("ordinary patch upgrade on a uniform cluster must still work: %v", err)
		}
	})
}

// --skip-validation must bypass the early version gate, not just the phase.
//
// The flag is the documented escape hatch for forcing a roll past validation.
// Before the early gate existed, the skew test lived only inside
// upgradeValidate, which the flag skips — so the hatch worked. Adding the check
// to Upgrade() without honouring the flag quietly closed it: an operator who
// deliberately reached for the override found the command refusing anyway, with
// no way through short of editing the state file (opencode review).
func TestSkipValidationBypassesTheEarlyVersionGate(t *testing.T) {
	src, err := os.ReadFile("upgrade.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)

	gate := "if d.State.Upgrade == nil && !d.Run.DryRun"
	i := strings.Index(body, gate)
	if i < 0 {
		t.Fatal("the early version gate is gone; if that is deliberate, delete this test with it")
	}
	line := body[i : strings.Index(body[i:], "\n")+i]
	// The NEGATED term, not just the name. Asserting only that
	// "opt.SkipValidation" appears would pass for "&& opt.SkipValidation" — the
	// exact inversion, which would gate ONLY when the operator asked to skip
	// (Copilot review).
	if !strings.Contains(line, "!opt.SkipValidation") {
		t.Errorf("the early gate does not bypass on --skip-validation, so the escape hatch is closed:\n  %s", line)
	}
}
