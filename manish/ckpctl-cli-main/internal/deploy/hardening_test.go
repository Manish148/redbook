package deploy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// NGCO-341. applyNodeHardening ran from exactly one place — the deploy's
// post-validate phase — and nothing re-applied it afterwards, even though an
// upgrade rewrites the files those controls govern: `kubeadm upgrade apply`
// moves new static-pod manifests into /etc/kubernetes/manifests and renews the
// control-plane kubeconfigs, and the kubelet install rewrites
// /var/lib/kubelet/config.yaml.
//
// These tests protect an INVARIANT. They do not regress a demonstrated 0644
// transition, and it would be dishonest to imply otherwise: measured live on a
// v1.35.6 CIS cluster mid-upgrade, kubeadm rewrote every one of those files and
// wrote all of them at 0600. The 0644 behaviour the ticket describes is older
// kubeadm and does not reproduce on the versions we ship.
//
// What is worth pinning is the property: after an upgrade or a rollback, on a
// CIS cluster, the file modes are asserted rather than assumed — on every node,
// and loudly if a file that exists is at the wrong mode.

// hardeningTestDeployer wires the Deployer's log and the Runner's DryRun script
// trace into one buffer. They are separate io.Writers and the script trace goes
// to the Runner's, so a test asserting on script content against only d.Log is
// silently checking an empty buffer (same trap documented in lifecycle_test.go).
func hardeningTestDeployer(buf *bytes.Buffer, hardening string) (*Deployer, model.Node) {
	boot := model.Node{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}
	run := runner.New(&model.Config{DryRun: true})
	run.Log = buf
	d := &Deployer{
		Cfg: &model.Config{
			Hardening: hardening,
			Masters: []model.Node{
				boot,
				{Name: "master-2", MgmtIP: "10.0.0.2", Role: model.RoleMaster},
			},
			Workers: []model.Node{
				{Name: "worker-1", MgmtIP: "10.0.0.11", Role: model.RoleWorker},
			},
		},
		Run:   run,
		State: newState(),
		Log:   buf,
	}
	return d, boot
}

// The regression itself: after an upgrade, a CIS cluster must have its node
// hardening re-applied. Before the fix this produced no hardening step at all.
func TestUpgradePostValidateReAppliesNodeHardeningForCIS(t *testing.T) {
	var buf bytes.Buffer
	d, boot := hardeningTestDeployer(&buf, model.HardeningCIS)

	if err := d.upgradePostValidate(boot, model.K8sVer{Major: 1, Minor: 35, Patch: 6}, &UpgradeOptions{}); err != nil {
		t.Fatalf("upgradePostValidate: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "node hardening applied") {
		t.Fatalf("CIS upgrade did not re-apply node hardening.\n--- trace ---\n%s", out)
	}
}

// The other direction of the gate. A baseline cluster never asked for these
// controls, and silently applying them on upgrade would be a surprise change of
// file modes on someone else's cluster.
func TestUpgradePostValidateSkipsHardeningForBaseline(t *testing.T) {
	var buf bytes.Buffer
	d, boot := hardeningTestDeployer(&buf, model.HardeningBaseline)

	if err := d.upgradePostValidate(boot, model.K8sVer{Major: 1, Minor: 35, Patch: 6}, &UpgradeOptions{}); err != nil {
		t.Fatalf("upgradePostValidate: %v", err)
	}

	if out := buf.String(); strings.Contains(out, "node hardening applied") {
		t.Fatalf("baseline cluster had CIS node hardening applied on upgrade.\n--- trace ---\n%s", out)
	}
}

// A rollback runs the same kubeadm machinery pointed at the older version, so
// it rewrites the same files and the same invariant has to hold afterwards.
// (The tested rollback also preserved 0600 — the point is the assertion, not a
// drift anyone has observed.) The call therefore has to sit ABOVE the
// `if opt.Rollback` early return — this test fails if it is ever
// moved below it.
func TestRollbackAlsoReAppliesNodeHardeningForCIS(t *testing.T) {
	var buf bytes.Buffer
	d, boot := hardeningTestDeployer(&buf, model.HardeningCIS)

	opt := &UpgradeOptions{Rollback: true}
	if err := d.upgradePostValidate(boot, model.K8sVer{Major: 1, Minor: 35, Patch: 1}, opt); err != nil {
		t.Fatalf("upgradePostValidate(rollback): %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "node hardening applied") {
		t.Fatalf("rollback did not re-apply node hardening — is the call below the opt.Rollback return?\n--- trace ---\n%s", out)
	}
}

// Hardening is per-node, so the re-apply has to reach every node, not just the
// bootstrap master it was driven from. Workers run kubelet too, and
// `kubeadm upgrade node` rewrites their config.yaml exactly the same way.
func TestUpgradeHardeningReachesEveryNode(t *testing.T) {
	var buf bytes.Buffer
	d, boot := hardeningTestDeployer(&buf, model.HardeningCIS)

	if err := d.upgradePostValidate(boot, model.K8sVer{Major: 1, Minor: 35, Patch: 6}, &UpgradeOptions{}); err != nil {
		t.Fatalf("upgradePostValidate: %v", err)
	}

	out := buf.String()
	for _, n := range d.Cfg.AllNodes() {
		if !strings.Contains(out, n.Name) {
			t.Errorf("node %s never had hardening re-applied after the upgrade", n.Name)
		}
	}
}

// The reason the re-apply is needed at all: these are the paths kubeadm rewrites
// during an upgrade. If a control is ever dropped from the script, the re-apply
// still runs but stops actually fixing the drift, which would be a silent
// regression of this ticket rather than a loud one.
func TestNodeHardeningCoversWhatKubeadmUpgradeRewrites(t *testing.T) {
	script := hardeningNodeScript()
	// These are the paths an upgrade rewrites: the kubelet install rewrites
	// config.yaml, and the control-plane upgrade re-renders the manifests, the
	// pki and the kubeconfigs. Modes are re-asserted afterwards, not assumed.
	for _, want := range []string{
		"/var/lib/kubelet/config.yaml",
		"/etc/kubernetes/manifests",
		"/etc/kubernetes/pki",
		"10-kubeadm.conf",
		"scheduler.conf",
		"controller-manager.conf",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("hardeningNodeScript no longer covers %s — an upgrade will leave it at kubeadm's default mode", want)
		}
	}
}

// The script is run twice on any CIS cluster that gets upgraded (once at deploy,
// again at every upgrade and rollback), so it has to be safe to re-run. Every
// action is guarded by an existence test and swallows failure, which is what
// makes the second run a no-op on a node where nothing drifted.
func TestNodeHardeningScriptIsIdempotent(t *testing.T) {
	script := hardeningNodeScript()
	// No `set -e`: a missing path on a worker (etcd, pki, manifests are
	// master-only) must not abort the rest of the controls.
	if strings.Contains(script, "set -e\n") || strings.Contains(script, "set -eu") {
		t.Error("hardeningNodeScript must not abort on the first missing path — master-only paths are absent on workers")
	}
	for _, guard := range []string{"[ -d /var/lib/etcd ]", "[ -d /etc/cni/net.d ]", "[ -d /etc/kubernetes/pki ]"} {
		if !strings.Contains(script, guard) {
			t.Errorf("missing existence guard %s — re-running on a worker would error", guard)
		}
	}
}

// The verification block is the answer to a Copilot finding: every chmod in the
// script above it is `|| true`, so before this existed applyNodeHardening
// returned nil whether or not the modes were actually corrected, and the
// upgrade was recorded complete either way. "We ran the hardening" and "the
// modes are correct" are different claims, and only the second is worth
// anything to an auditor.
//
// These run the real script against a temporary tree via CKPCTL_HARDENING_ROOT,
// rather than asserting on its text — a string check would not have caught the
// original problem either.

func runVerify(t *testing.T, root string) (int, string) {
	t.Helper()
	cmd := exec.Command("bash", "-c", hardeningVerifyScript())
	cmd.Env = append(os.Environ(), "CKPCTL_HARDENING_ROOT="+root)
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running verify script: %v", err)
	}
	return code, string(out)
}

// A file at the wrong mode must fail the step, not be reported as success.
func TestHardeningVerifyFailsOnAWrongMode(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "var/lib/kubelet"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(root, "var/lib/kubelet/config.yaml")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// os.WriteFile applies the process umask, so the mode above is a request,
	// not a result: under umask 077 this file lands at 0600 and the fixture
	// stops being wrong-moded at all. Reproduced — the test then FAILS rather
	// than passing quietly, but either way it is not testing what it says.
	// chmod after creation is unaffected by umask (Copilot review).
	if err := os.Chmod(f, 0o644); err != nil {
		t.Fatal(err)
	}

	code, out := runVerify(t, root)
	if code == 0 {
		t.Fatalf("a 0644 kubelet config was reported as compliant\n%s", out)
	}
	if !strings.Contains(out, "is 644, want 600") {
		t.Errorf("failure does not name the offending mode, so the operator cannot act on it:\n%s", out)
	}
}

// The same file at the right mode must pass.
func TestHardeningVerifyPassesOnCorrectModes(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "var/lib/kubelet"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(root, "var/lib/kubelet/config.yaml")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f, 0o600); err != nil { // umask-independent, see above
		t.Fatal(err)
	}

	if code, out := runVerify(t, root); code != 0 {
		t.Fatalf("compliant tree reported as failing (exit %d):\n%s", code, out)
	}
}

// A worker has no etcd, no pki and no manifests. Absent paths are the normal
// case there and must not be mistaken for a violation — if they were, this
// would fail every worker in the cluster.
func TestHardeningVerifyIgnoresAbsentPaths(t *testing.T) {
	if code, out := runVerify(t, t.TempDir()); code != 0 {
		t.Fatalf("an empty tree (the worker case) was reported as non-compliant (exit %d):\n%s", code, out)
	}
}

// Every violation should be reported in one pass, not one per run — an operator
// fixing these one round-trip at a time on five nodes is the bad version.
func TestHardeningVerifyReportsEveryViolationAtOnce(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/kubernetes/manifests"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"etcd.yaml", "kube-apiserver.yaml"} {
		f := filepath.Join(root, "etc/kubernetes/manifests", n)
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f, 0o644); err != nil { // see the umask note above
			t.Fatal(err)
		}
	}

	code, out := runVerify(t, root)
	if code == 0 {
		t.Fatal("two 0644 manifests were reported as compliant")
	}
	for _, n := range []string{"etcd.yaml", "kube-apiserver.yaml"} {
		if !strings.Contains(out, n) {
			t.Errorf("%s missing from the report — violations are not batched:\n%s", n, out)
		}
	}
}

// A mode we cannot READ must be reported, not waved through — the same mistake
// as above, one level down: if stat fails and we return "fine", the step
// reports success for a file it never actually checked. Mutation testing showed
// this branch was unreachable by the other tests.
//
// Staged by running with no `stat` on PATH, which is the realistic way to reach
// it: a minimal image without GNU or BSD stat. Removing search permission on
// the parent does NOT reach it — `[ -e ]` fails there too, so the file reads as
// absent, which is the worker case and correctly ignored.
func TestHardeningVerifyReportsAnUnreadableMode(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/kubernetes"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Mode 600: compliant. The point is that we must still not claim so when we
	// could not actually read it.
	if err := os.WriteFile(filepath.Join(root, "etc/kubernetes/admin.conf"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("bash", "-c", hardeningVerifyScript())
	cmd.Env = append(os.Environ(), "CKPCTL_HARDENING_ROOT="+root, "PATH="+t.TempDir())
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("with no stat available the tree was reported as compliant:\n%s", out)
	}
	if !strings.Contains(string(out), "could not be read") {
		t.Errorf("report does not say the mode was unreadable, so the cause is unclear:\n%s", out)
	}
}

// A path containing a space must still be checked.
//
// The verifier used to walk the PKI directory with an unquoted $(find ...),
// which splits on whitespace. A governed file named "custom cert.crt" became
// two paths that do not exist; want_mode skipped both silently and the node
// reported compliant for a file nothing had looked at — the same silent-success
// shape this whole block exists to remove (Copilot review).
func TestHardeningVerifyChecksPathsContainingSpaces(t *testing.T) {
	root := t.TempDir()
	pki := filepath.Join(root, "etc/kubernetes/pki")
	if err := os.MkdirAll(pki, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(pki, "custom cert.crt")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f, 0o644); err != nil { // umask-independent
		t.Fatal(err)
	}

	code, out := runVerify(t, root)
	if code == 0 {
		t.Fatalf("a 0644 certificate whose name contains a space was reported as compliant\n%s", out)
	}
	if !strings.Contains(out, "custom cert.crt") {
		t.Errorf("the offending path is not named in the report, so the operator cannot find it:\n%s", out)
	}
}

// Every failing node must be reported in one pass.
//
// applyNodeHardening used to return on the first node that failed, so a
// five-node cluster could need five fix-and-resume cycles — which sits badly
// next to a verify script that goes to real trouble to name every offending
// path on a node at once (Rakesh review).
func TestHardeningFailureNamesEveryFailingNode(t *testing.T) {
	err := hardeningFailureSummary([]string{
		"master-1: /etc/kubernetes/admin.conf is 644, want 600",
		"worker-2: /var/lib/kubelet/config.yaml is 644, want 600",
	}, 5)
	if err == nil {
		t.Fatal("failures on two nodes produced no error")
	}
	for _, want := range []string{"master-1", "worker-2", "2 of 5"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("summary omits %q — the operator cannot see the full list in one go:\n%v", want, err)
		}
	}
	if hardeningFailureSummary(nil, 5) != nil {
		t.Error("no failures must produce no error")
	}
}

// The roll completed; the record has to say so even when the controls could not
// be asserted afterwards.
//
// The first version returned straight out of post-validate on a hardening
// failure, so nothing was recorded while the cluster was fully upgraded: the
// state file still named the old version, State.Upgrade was still non-nil, and
// no history row existed. `upgrade status` then showed an in-flight upgrade
// that was not, a rollback was offered for a roll that had succeeded, and any
// other upgrade was refused as "already in flight" — recoverable only by
// hand-editing the state file, which is precisely the case this failure exists
// for (Rakesh review).
func TestOutcomeIsRecordedEvenWhenHardeningFails(t *testing.T) {
	var buf bytes.Buffer
	d, _ := hardeningTestDeployer(&buf, model.HardeningCIS)
	d.State.Upgrade = &UpgradeState{From: "v1.35.1", To: "v1.35.6", StartedAt: nowStamp()}

	target := model.K8sVer{Major: 1, Minor: 35, Patch: 6}
	err := d.finishUpgrade(target, false, nil, fmt.Errorf("admin.conf is 644, want 600"))

	if err == nil {
		t.Fatal("a hardening failure must still fail the command")
	}
	if d.State.Upgrade != nil {
		t.Error("State.Upgrade left non-nil: `upgrade status` would report an in-flight upgrade that finished, " +
			"and the next upgrade would be refused as already in flight")
	}
	if len(d.State.UpgradeHistory) != 1 {
		t.Fatalf("history rows = %d, want 1 — the completed roll left no record", len(d.State.UpgradeHistory))
	}
	if got := d.State.UpgradeHistory[0].Result; got != "completed" {
		t.Errorf("recorded result = %q, want \"completed\": the roll did complete", got)
	}
	if !strings.Contains(err.Error(), "completed") {
		t.Errorf("the error does not say the roll completed, so it reads as an upgrade failure:\n%v", err)
	}
}

// Same for a rollback, which takes the other branch.
func TestRollbackOutcomeIsRecordedEvenWhenHardeningFails(t *testing.T) {
	var buf bytes.Buffer
	d, _ := hardeningTestDeployer(&buf, model.HardeningCIS)
	d.State.Upgrade = &UpgradeState{From: "v1.35.6", To: "v1.35.1", StartedAt: nowStamp(), Rollback: true}

	err := d.finishUpgrade(model.K8sVer{Major: 1, Minor: 35, Patch: 1}, true, nil, fmt.Errorf("boom"))
	if err == nil {
		t.Fatal("a hardening failure must still fail the command")
	}
	if d.State.Upgrade != nil {
		t.Error("State.Upgrade left non-nil after a rollback that completed")
	}
	if len(d.State.UpgradeHistory) != 1 || d.State.UpgradeHistory[0].Result != "rolled-back" {
		t.Errorf("rollback not recorded: %+v", d.State.UpgradeHistory)
	}
}

// The happy path must stay clean: no error, and the outcome recorded once.
func TestSuccessfulHardeningRecordsAndReturnsNil(t *testing.T) {
	var buf bytes.Buffer
	d, _ := hardeningTestDeployer(&buf, model.HardeningCIS)
	d.State.Upgrade = &UpgradeState{From: "v1.35.1", To: "v1.35.6", StartedAt: nowStamp()}

	if err := d.finishUpgrade(model.K8sVer{Major: 1, Minor: 35, Patch: 6}, false, nil, nil); err != nil {
		t.Fatalf("clean run returned an error: %v", err)
	}
	if len(d.State.UpgradeHistory) != 1 {
		t.Errorf("history rows = %d, want 1", len(d.State.UpgradeHistory))
	}
}

// The same guarantee, driven through the real call site rather than
// finishUpgrade directly.
//
// This is the test that actually pins the ordering: the earlier ones call
// finishUpgrade themselves, so they keep passing even if upgradePostValidate
// goes back to returning the hardening error early — which was the bug.
func TestPostValidateRecordsTheOutcomeWhenHardeningFails(t *testing.T) {
	var buf bytes.Buffer
	d, boot := hardeningTestDeployer(&buf, model.HardeningCIS)
	d.State.Upgrade = &UpgradeState{From: "v1.35.1", To: "v1.35.6", StartedAt: nowStamp()}
	d.hardenFn = func() error { return fmt.Errorf("admin.conf is 644, want 600") }

	err := d.upgradePostValidate(boot, model.K8sVer{Major: 1, Minor: 35, Patch: 6}, &UpgradeOptions{})

	if err == nil {
		t.Fatal("post-validate returned nil despite the controls not being asserted")
	}
	if d.State.Upgrade != nil {
		t.Error("the roll completed but State.Upgrade is still set — `upgrade status` would report " +
			"an in-flight upgrade that finished, and the next upgrade would be refused")
	}
	if len(d.State.UpgradeHistory) != 1 {
		t.Fatalf("history rows = %d, want 1 — a completed roll left no record", len(d.State.UpgradeHistory))
	}
}

// A failing `find` must not read as "no certificates are wrong".
//
// The PKI sweep ran inside a process substitution, which hides find's exit
// status. If find were missing or the directory untraversable, the loop body
// never ran, BAD stayed empty, and the node reported "applied and verified"
// with every certificate unchecked — the same silent-success shape as the rest
// of this block (Copilot review).
//
// Staged with no `find` on PATH, the realistic way to reach it.
func TestHardeningVerifyReportsAFailedPKISweep(t *testing.T) {
	root := t.TempDir()
	pki := filepath.Join(root, "etc/kubernetes/pki")
	if err := os.MkdirAll(pki, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(pki, "apiserver.crt")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f, 0o600); err != nil {
		t.Fatal(err)
	}

	// Break ONLY find. Emptying PATH also removed mktemp, so the script took the
	// "no secure temporary file" branch and this test never exercised the
	// failed-find path it claims to protect — a regression ignoring find's
	// status would still have passed (Copilot review).
	bin := t.TempDir()
	stub := filepath.Join(bin, "find")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", hardeningVerifyScript())
	cmd.Env = append(os.Environ(), "CKPCTL_HARDENING_ROOT="+root, "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("a PKI directory that could not be listed was reported as compliant:\n%s", out)
	}
	if !strings.Contains(string(out), "could not be listed") {
		t.Errorf("the failed find is not reported as such:\n%s", out)
	}
}

// An absent PKI directory is the worker case and must stay silent.
func TestHardeningVerifyIgnoresAbsentPKIDirectory(t *testing.T) {
	if code, out := runVerify(t, t.TempDir()); code != 0 {
		t.Fatalf("a node with no PKI directory was reported as non-compliant (exit %d):\n%s", code, out)
	}
}

// The verifier must fail closed if it cannot create a secure temp file.
//
// The first version fell back to a predictable /tmp/...$$ name. This script
// runs as root, so a local user who pre-creates that path as a symlink turns
// the redirection into "root truncates a file of my choosing". runner.go
// carries this exact lesson a few files away — a $$-based scratch name replaced
// by mktemp for the same reason — and it was reintroduced here (Copilot review).
func TestHardeningVerifyHasNoPredictableTempFallback(t *testing.T) {
	// Strip comments: the rationale below the fix NAMES $$, and matching that
	// would fail on prose rather than on code.
	var code []string
	for _, l := range strings.Split(hardeningVerifyScript(), "\n") {
		if t := strings.TrimSpace(l); t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		code = append(code, l)
	}
	script := strings.Join(code, "\n")
	if strings.Contains(script, "$$") {
		t.Error("the verifier builds a temp path from $$, which is predictable and " +
			"symlink-attackable by a local user against a root-run script")
	}
	if !strings.Contains(hardeningVerifyScript(), "certificates were NOT checked") {
		t.Error("a mktemp failure does not report that the certificates went unchecked")
	}
}

// The full violation list must survive the CLI, not just the script.
//
// sudoStep echoes stdout in full but passes stderr through errWithStderr, which
// truncates to three lines. With the report on stderr, a node with more than
// two offending paths lost the rest — so "every violation in one pass" was true
// of the script and false of what the operator saw (Copilot review).
func TestViolationReportGoesToStdoutNotTruncatedStderr(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/kubernetes/manifests")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// More than the three lines errWithStderr would keep.
	names := []string{"etcd.yaml", "kube-apiserver.yaml", "kube-scheduler.yaml", "kube-controller-manager.yaml"}
	for _, n := range names {
		f := filepath.Join(dir, n)
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.Command("bash", "-c", hardeningVerifyScript())
	cmd.Env = append(os.Environ(), "CKPCTL_HARDENING_ROOT="+root)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("four 0644 manifests were reported as compliant")
	}

	for _, n := range names {
		if !strings.Contains(stdout.String(), n) {
			t.Errorf("%s is missing from STDOUT, where sudoStep echoes in full:\n%s", n, stdout.String())
		}
	}
	if strings.Count(stderr.String(), "\n") > 3 {
		t.Errorf("stderr carries more than errWithStderr keeps, so part of it is dropped:\n%s", stderr.String())
	}
}

// A symlinked governed path must be judged by its target, not by the link.
//
// /var/lib/etcd pointing at a dedicated disk is an ordinary production layout.
// The mutation half chmods through the link while the verify half read the
// link itself, so the target was corrected to 700 and then compared as the
// link's own 0777: every CIS deploy and upgrade on such a node failed, forever,
// with nothing the operator could chmod to make it pass (Rakesh review).
func TestHardeningVerifyFollowsSymlinkedPaths(t *testing.T) {
	root := t.TempDir()
	disk := filepath.Join(root, "mnt", "etcd-disk")
	if err := os.MkdirAll(disk, 0o700); err != nil {
		t.Fatal(err)
	}
	// MkdirAll applies the umask, so ask for the mode explicitly.
	if err := os.Chmod(disk, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "var", "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(disk, filepath.Join(root, "var", "lib", "etcd")); err != nil {
		t.Fatal(err)
	}

	code, out := runVerify(t, root)
	if code != 0 {
		t.Fatalf("a symlink to a correctly-moded directory was reported as a violation, "+
			"which no chmod can clear:\nexit %d\n%s", code, out)
	}
}

// A symlink must not launder a wrong mode either: the target is what the
// control governs, so a link to a 0755 directory has to fail.
func TestHardeningVerifyReportsAWrongModeThroughASymlink(t *testing.T) {
	root := t.TempDir()
	disk := filepath.Join(root, "mnt", "etcd-disk")
	if err := os.MkdirAll(disk, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(disk, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "var", "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(disk, filepath.Join(root, "var", "lib", "etcd")); err != nil {
		t.Fatal(err)
	}

	code, out := runVerify(t, root)
	if code == 0 {
		t.Fatalf("a symlink to a 0755 etcd directory passed; dereferencing must not "+
			"turn the check off:\n%s", out)
	}
	if !strings.Contains(out, "is 755, want 700") {
		t.Errorf("the report does not name the target's real mode:\n%s", out)
	}
}

// applyNodeHardening's LOOP, not its reporting helper.
//
// hardeningFailureSummary is tested on its own above, which covers the message
// but not the loop that feeds it — reverting the body to `return err` on the
// first failing node left the whole suite green. This drives the real loop
// through a stub `ssh` on PATH that fails for two of the three nodes, so a
// regression to fail-fast reports one node instead of two (Rakesh review).
func TestNodeHardeningCollectsFailuresFromEveryNode(t *testing.T) {
	bin := t.TempDir()
	// Fails for master-2 and worker-1, succeeds for master-1, so a fail-fast
	// loop would stop at master-2 and never learn about worker-1.
	script := "#!/bin/sh\nfor a in \"$@\"; do\n  case \"$a\" in\n    *10.0.0.2|*10.0.0.11) echo \"wrong mode\" >&2; exit 1 ;;\n  esac\ndone\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	var buf bytes.Buffer
	d, _ := hardeningTestDeployer(&buf, "cis")
	// DryRun short-circuits before exec, which would make every node succeed
	// and this test assert nothing.
	d.Run.DryRun = false

	err := d.applyNodeHardening()
	if err == nil {
		t.Fatal("two failing nodes produced no error")
	}
	for _, want := range []string{"master-2", "worker-1", "2 of 3"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the loop stopped early or lost a node: %q missing from\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "master-1") {
		t.Errorf("master-1 succeeded but is reported as failing:\n%v", err)
	}
}

// A symlinked PKI root must be swept, not silently skipped.
//
// find defaults to -P, which does not descend into a symlinked STARTING path:
// it matches nothing and exits 0. The `[ -d ]` guard above it follows the link,
// so the sweep looked like it ran while every certificate underneath kept its
// mode and the node reported "applied and verified" (Copilot review).
//
// Same failure shape as the stat/chmod asymmetry this branch already fixed, one
// directory up: something follows the link and something else does not.
func TestHardeningVerifySweepsASymlinkedPKIDirectory(t *testing.T) {
	root := t.TempDir()
	disk := filepath.Join(root, "mnt", "pki-disk")
	if err := os.MkdirAll(disk, 0o755); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(disk, "apiserver.crt")
	if err := os.WriteFile(cert, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The mode the control exists to catch. Set explicitly: WriteFile applies
	// the umask, so 0644 there is a request rather than a result.
	if err := os.Chmod(cert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "etc", "kubernetes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(disk, filepath.Join(root, "etc", "kubernetes", "pki")); err != nil {
		t.Fatal(err)
	}

	code, out := runVerify(t, root)
	if code == 0 {
		t.Fatalf("a 0644 certificate under a symlinked pki directory passed — the sweep "+
			"reported success having looked at nothing:\n%s", out)
	}
	if !strings.Contains(out, "apiserver.crt is 644, want 600") {
		t.Errorf("the certificate under the symlinked root is not named in the report:\n%s", out)
	}
}

// The mutation half has to follow the same link, or the verify half reports a
// violation nothing ever tried to correct.
func TestPKISweepFollowsTheStartingPathOnBothSides(t *testing.T) {
	script := hardeningNodeScript()
	// Two mutation sweeps (crt, key) plus the verify sweep.
	if got := strings.Count(script, "find -H"); got < 3 {
		t.Errorf("only %d of the 3 pki sweeps follow a symlinked starting path; "+
			"the ones that do not match nothing and exit 0", got)
	}
}

// CIS 4.1.1: the kubelet SERVICE FILE, not only its drop-in.
//
// The hardening tightened 10-kubeadm.conf and left the unit itself at the
// packaged 0644. That is what the first live CIS scan reported as a FAIL, and
// it was a hole in our own controls rather than a scanner artefact — which is
// why it was the one failure deliberately left unwaived.
func TestKubeletServiceUnitIsHardened(t *testing.T) {
	script := hardeningNodeScript()
	for _, unit := range []string{
		"/etc/systemd/system/kubelet.service",
		"/usr/lib/systemd/system/kubelet.service",
		// Leading space deliberately: "/lib/systemd/system/kubelet.service" is
		// a SUBSTRING of the /usr/lib path, so an unanchored search here passes
		// whether or not /lib is covered and proves nothing.
		" /lib/systemd/system/kubelet.service",
	} {
		// Both halves: setting it without asserting it is what let 4.1.1 sit
		// unnoticed through every deploy until a scanner looked.
		if strings.Count(script, unit+" ") < 2 && strings.Count(script, unit+"\n") < 1 {
			t.Errorf("%s does not appear in both the mutation and verify halves", unit)
		}
	}
}

// A host that is not merged-/usr keeps the packaged unit ONLY under /lib, and
// that is the copy the scanner reads: the kube-bench Job mounts /lib/systemd,
// never /usr/lib/systemd. Covering /usr/lib alone leaves 4.1.1 failing on a
// 20.04 host upgraded from 18.04 while this script reports success.
func TestVerifyFailsOnA644KubeletUnitOnANonMergedUsrHost(t *testing.T) {
	root := t.TempDir()
	unit := filepath.Join(root, "lib", "systemd", "system")
	if err := os.MkdirAll(unit, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(unit, "kubelet.service")
	if err := os.WriteFile(p, []byte("[Unit]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	// No /usr/lib copy at all — this is the layout the /usr/lib-only sweep
	// silently skips.
	if _, err := os.Stat(filepath.Join(root, "usr", "lib", "systemd", "system", "kubelet.service")); !os.IsNotExist(err) {
		t.Fatalf("fixture is wrong: a /usr/lib copy exists, so this would pass for the wrong reason")
	}

	code, out := runVerify(t, root)
	if code == 0 {
		t.Fatalf("a 0644 /lib/systemd/system/kubelet.service passed verification; "+
			"CIS 4.1.1 fails on this host and the hardening claims success:\n%s", out)
	}
	if !strings.Contains(out, "/lib/systemd/system/kubelet.service is 644, want 600") {
		t.Errorf("the report does not name the unit file and its mode:\n%s", out)
	}
}

// The verify half must actually fail on a 0644 unit file, which is the state
// the live scan found.
func TestVerifyFailsOnA644KubeletUnit(t *testing.T) {
	root := t.TempDir()
	unit := filepath.Join(root, "usr", "lib", "systemd", "system")
	if err := os.MkdirAll(unit, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(unit, "kubelet.service")
	if err := os.WriteFile(p, []byte("[Unit]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// WriteFile applies the umask, so set the mode the scan actually found.
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}

	code, out := runVerify(t, root)
	if code == 0 {
		t.Fatalf("a 0644 kubelet.service passed verification — this is the exact "+
			"state CIS 4.1.1 failed on:\n%s", out)
	}
	if !strings.Contains(out, "kubelet.service is 644, want 600") {
		t.Errorf("the report does not name the unit file and its mode:\n%s", out)
	}
}

// The two CIS post-steps of an upgrade are INDEPENDENT and both must run.
//
// The first version chained them — file controls only if the certificate
// approval succeeded — so a CSR listing failure skipped the file hardening
// entirely. finishUpgrade then records the upgrade as complete, and since there
// is no standalone hardening command, those controls could not be retried until
// the next deploy or upgrade (Copilot review).
func TestUpgradeRunsBothCISPostStepsEvenWhenCertificatesFail(t *testing.T) {
	bin := t.TempDir()
	// An ssh that fails only the certificate-approval script, recognised by a
	// string unique to it, and succeeds for everything else.
	script := "#!/bin/sh\nfor a in \"$@\"; do\n  case \"$a\" in\n    *'certificate approve'*) echo 'boom' >&2; exit 1 ;;\n  esac\ndone\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	var buf bytes.Buffer
	d, boot := hardeningTestDeployer(&buf, model.HardeningCIS)
	d.Run.DryRun = false // or nothing reaches exec and both "succeed"
	hardened := false
	d.hardenFn = func() error { hardened = true; return nil }

	err := d.upgradePostValidate(boot, model.K8sVer{Major: 1, Minor: 35, Patch: 6}, &UpgradeOptions{})

	if !hardened {
		t.Error("the file controls were skipped because the certificate approval failed; " +
			"they are independent, and after this the upgrade is recorded complete with no way to retry them")
	}
	if err == nil {
		t.Error("the certificate failure was swallowed")
	}
	// And the diagnostic has to point at the right remedy: calling a
	// certificate failure "the CIS file controls" sends the operator hunting
	// for a file at the wrong mode.
	if err != nil && !strings.Contains(err.Error(), "approve-kubelet-certs") {
		t.Errorf("the error does not name the command that clears pending certificates:\n%v", err)
	}
}

// A node joined on day 2 must get the same CIS post-steps a fresh deploy gives
// its nodes.
//
// The README said node add approved kubelet serving certificates and nothing
// did: AddNodes joined, labelled, annotated, saved state and stopped. On a
// cluster whose apiserver verifies kubelet certificates (1.2.5), the new node
// therefore went Ready with `kubectl logs` and `exec` broken against it until
// somebody noticed (Copilot review).
func TestNodeAddRunsTheCISPostStepsOnACISCluster(t *testing.T) {
	for _, tc := range []struct {
		name      string
		hardening string
		wantSteps bool
	}{
		{"cis", model.HardeningCIS, true},
		{"baseline", model.HardeningBaseline, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// nodeJoined asks the BOOTSTRAP node over a real ssh — it is
			// sudoCaptureReal, and with requireBootHealthy set a dry run no
			// longer forgives the failure, so without a stub AddNodes now
			// stops at the first node and never reaches the post-steps.
			// An ssh that always says yes puts it on the nothing-to-join path.
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "ssh"),
				[]byte("#!/bin/sh\necho yes\nexit 0\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

			var buf bytes.Buffer
			d, _ := hardeningTestDeployer(&buf, tc.hardening)
			d.Cfg.SSHUser = "root"
			d.Cfg.K8sVersion = "1.35.6"
			d.State.Completed = map[string]bool{}
			d.Run.DryRun = false // or nothing reaches exec and nodeJoined says "no"
			// Nothing new to join — which is also the RETRY case: the inventory
			// is saved before the post-steps, so a run that failed in them
			// leaves every node already joined. The retry must still reach
			// them (Copilot review).
			if err := d.AddNodes(); err != nil {
				t.Logf("AddNodes returned %v (the join half is not what this test drives)", err)
			}

			out := buf.String()
			got := strings.Contains(out, "approve kubelet serving certificates")
			if got != tc.wantSteps {
				t.Errorf("certificate approval ran=%v, want %v on a %s cluster.\n--- trace ---\n%s",
					got, tc.wantSteps, tc.hardening, out)
			}
		})
	}
}

// The retry path specifically: everything already joined, and the CIS post
// steps must still run.
//
// AddNodes saves the enlarged inventory BEFORE the post-steps, so a run that
// joined a node and then failed in them leaves nothing left to join. The early
// return used to fire before reaching the work that failed — and with no
// standalone hardening command, those controls were then unreachable until the
// next deploy or upgrade (Copilot review).
func TestNodeAddRetryStillRunsTheCISPostSteps(t *testing.T) {
	bin := t.TempDir()
	// nodeJoined asks each node whether /etc/kubernetes/kubelet.conf exists and
	// looks for "yes". An ssh that always says yes puts AddNodes on the
	// nothing-to-join path — which is exactly the state a failed post-step
	// leaves behind.
	if err := os.WriteFile(filepath.Join(bin, "ssh"),
		[]byte("#!/bin/sh\necho yes\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	var buf bytes.Buffer
	d, _ := hardeningTestDeployer(&buf, model.HardeningCIS)
	d.Cfg.SSHUser = "root"
	d.Cfg.K8sVersion = "1.35.6"
	d.State.Completed = map[string]bool{}
	d.Run.DryRun = false // or nothing reaches exec and nodeJoined says "no"

	if err := d.AddNodes(); err != nil {
		t.Fatalf("retry with everything already joined failed: %v\n%s", err, buf.String())
	}

	out := buf.String()
	if !strings.Contains(out, "no new nodes to add") {
		t.Fatalf("this test needs the nothing-to-join path; trace was:\n%s", out)
	}
	for _, want := range []string{"approve kubelet serving certificates", "node file-permission hardening"} {
		if !strings.Contains(out, want) {
			t.Errorf("a retry with everything already joined skipped %q, so it can never be "+
				"re-run.\n--- trace ---\n%s", want, out)
		}
	}
}

// The retry path must WAIT, not just run.
//
// This branch is reached precisely when a previous run joined a node and then
// failed — very often failing in the wait itself. Passing no wait list made the
// retry perform one empty sweep and report success, so the second run undid the
// fail-closed behaviour the first one provided and the operator was told the
// node was fine (Copilot review).
func TestNodeAddRetryWaitsForTheInventoryNodes(t *testing.T) {
	bin := t.TempDir()
	capture := filepath.Join(bin, "cmds")
	// Says "yes" so nodeJoined puts AddNodes on the nothing-to-join path, and
	// records what it was asked to run so the wait list can be read back.
	if err := os.WriteFile(filepath.Join(bin, "ssh"),
		[]byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> "+capture+"\necho yes\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	var buf bytes.Buffer
	d, _ := hardeningTestDeployer(&buf, model.HardeningCIS)
	d.Cfg.SSHUser = "root"
	d.Cfg.K8sVersion = "1.35.6"
	d.State.Completed = map[string]bool{}
	d.Run.DryRun = false

	if err := d.AddNodes(); err != nil {
		t.Fatalf("retry with everything already joined failed: %v\n%s", err, buf.String())
	}
	if !strings.Contains(buf.String(), "no new nodes to add") {
		t.Fatalf("this test needs the nothing-to-join path; trace was:\n%s", buf.String())
	}

	b, err := os.ReadFile(capture)
	if err != nil {
		t.Fatalf("nothing was run over ssh: %v", err)
	}
	// The script is carried inside sudo bash -c '...', so its own single quotes
	// arrive as '\'' — read the rest of the line rather than trying to unpick
	// that.
	m := regexp.MustCompile(`WAIT_NODES=(.*)`).FindStringSubmatch(string(b))
	if m == nil {
		t.Fatal("the retry ran no kubelet certificate approval at all")
	}
	var missing []string
	for _, want := range []string{"master-1", "master-2", "worker-1"} {
		if !strings.Contains(m[1], want) {
			missing = append(missing, want)
		}
	}
	if len(missing) == 3 {
		t.Fatalf("the retry approved with an EMPTY wait list, so one sweep that approves "+
			"nothing reports success and the node stays unreachable: %s", m[1])
	}
	if len(missing) > 0 {
		t.Errorf("the retry does not wait for %v, which are in the inventory: %s", missing, m[1])
	}
}

// The two post-join steps are INDEPENDENT. Chaining them meant a CSR this
// approver refuses — a node with a bad SAN, say — also left that node's file
// modes unasserted, and left them that way forever: the enlarged inventory is
// saved before the post steps, so every retry comes back to the same place and
// fails at the same point, and there is no standalone hardening command to
// reach the file controls with (Copilot review).
func TestNodeAddHardensEvenWhenCSRApprovalFails(t *testing.T) {
	bin := t.TempDir()
	capture := filepath.Join(bin, "cmds")
	// Says "yes" so AddNodes takes the nothing-to-join path, records everything
	// it is asked to run, and fails ONLY the certificate approval.
	stub := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + capture + "\n" +
		"case \"$*\" in\n" +
		"  *WAIT_NODES*) echo 'ERROR: refusing to approve'; exit 1 ;;\n" +
		"esac\necho yes\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	var buf bytes.Buffer
	d, _ := hardeningTestDeployer(&buf, model.HardeningCIS)
	d.Cfg.SSHUser = "root"
	d.Cfg.K8sVersion = "1.35.6"
	d.State.Completed = map[string]bool{}
	d.Run.DryRun = false

	err := d.AddNodes()
	if err == nil {
		t.Fatalf("a failed certificate approval was not reported at all:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "no new nodes to add") {
		t.Fatalf("this test needs the nothing-to-join path; trace was:\n%s", buf.String())
	}

	b, rerr := os.ReadFile(capture)
	if rerr != nil {
		t.Fatalf("nothing was run over ssh: %v", rerr)
	}
	if !strings.Contains(string(b), "node hardening applied") {
		t.Fatalf("the file controls never ran because the approval failed first, so a node "+
			"with an unapprovable request stays unhardened indefinitely:\n--- error ---\n%v", err)
	}
	// Neither failure may hide the other.
	if !strings.Contains(err.Error(), "kubelet") && !strings.Contains(err.Error(), "certificate") {
		t.Errorf("the approval failure was lost from the reported error: %v", err)
	}
}

// The two CIS post-steps fail for unrelated reasons and have unrelated remedies:
// a pending certificate is cleared by a command that exists, an unasserted file
// mode has to wait for a later deploy or upgrade. finishUpgrade was handed the
// JOINED error and the certificate error, so it could not see whether the file
// half had failed at all, and a certificate-only failure was still told to wait
// for a later run to re-assert file controls that were never broken.
func TestEachPostStepFailureIsSentToItsOwnRemedy(t *testing.T) {
	certOnly := "`ckpctl cis approve-kubelet-certs`"
	fileOnly := "no standalone re-assert command exists for the file controls"

	for _, tc := range []struct {
		name           string
		csrErr, fileEr error
		wantCert       bool
		wantFile       bool
	}{
		{"certificate only", fmt.Errorf("csr csr-1 still pending"), nil, true, false},
		{"file controls only", nil, fmt.Errorf("admin.conf is 644, want 600"), false, true},
		{"both", fmt.Errorf("csr csr-1 still pending"), fmt.Errorf("admin.conf is 644, want 600"), true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			d, _ := hardeningTestDeployer(&buf, model.HardeningCIS)
			d.State.Upgrade = &UpgradeState{From: "v1.35.1", To: "v1.35.6", StartedAt: nowStamp()}

			err := d.finishUpgrade(model.K8sVer{Major: 1, Minor: 35, Patch: 6}, false, tc.csrErr, tc.fileEr)
			if err == nil {
				t.Fatal("a failed CIS post-step must still fail the command")
			}
			if got := strings.Contains(err.Error(), certOnly); got != tc.wantCert {
				t.Errorf("mentions the certificate remedy = %v, want %v:\n%v", got, tc.wantCert, err)
			}
			if got := strings.Contains(err.Error(), fileOnly); got != tc.wantFile {
				t.Errorf("mentions the file-control remedy = %v, want %v:\n%v", got, tc.wantFile, err)
			}
			// Whichever half failed, its own message has to survive to the operator.
			for _, want := range []error{tc.csrErr, tc.fileEr} {
				if want != nil && !strings.Contains(err.Error(), want.Error()) {
					t.Errorf("the underlying failure %q is not reported:\n%v", want, err)
				}
			}
		})
	}
}
