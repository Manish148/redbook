package deploy

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// TestResetScriptPurge pins the uninstall --purge-packages contract (failed
// silently on every byoh node before): unpin the packages our own deploy holds
// BEFORE removing them, tear down the tarball-installed containerd (it is not
// a package), never swallow the purge result, and verify what's left on PATH.
func TestResetScriptPurge(t *testing.T) {
	ubuntu := resetScript(true, false, "")
	for _, want := range []string{
		"apt-mark unhold",            // deploy holds the debs; plain remove refuses
		"dpkg --set-selections",      // clears the set-selections hold too
		"apt-get purge -y",           //
		"WARN: package purge failed", // failure is reported, not swallowed
		"/usr/local/bin/containerd",  // byoh containerd = tarball under /, not a package
		"/var/lib/containerd",        //
		"still on PATH after purge",  // post-purge verification
	} {
		if !strings.Contains(ubuntu, want) {
			t.Errorf("ubuntu purge script missing %q", want)
		}
	}
	rhel := resetScript(true, true, "")
	for _, want := range []string{"versionlock delete", "dnf remove -y", "/usr/local/bin/containerd"} {
		if !strings.Contains(rhel, want) {
			t.Errorf("rhel purge script missing %q", want)
		}
	}
	if plain := resetScript(false, false, ""); strings.Contains(plain, "apt-get purge") || strings.Contains(plain, "/usr/local/bin/containerd") {
		t.Error("non-purge reset must not remove packages or the runtime")
	}
}

// TestResetScriptPurgeListIsDynamic pins a real bug found live 2026-08-17: a
// BYOH node's .deb bundle only ever apt-installs kubeadm/kubelet/kubectl —
// cri-tools/kubernetes-cni/containerd.io are never apt packages there
// (containerd ships as a tarball, the other two aren't in the bundle at
// all). The old script hardcoded ALL SIX into one `apt-get purge`, which
// fails ATOMICALLY on the first name apt doesn't recognize ("E: Unable to
// locate package cri-tools") — purging NOTHING, not even the three packages
// that really were installed. The unconditional `rm -f` further down then
// deleted those binaries directly anyway, leaving dpkg's own database still
// claiming them "ii" (installed) while the files were gone — so the next
// `node add`'s `apt-get install` trusted that database, said "already the
// newest version", skipped reinstalling, and the node could never actually
// rejoin. Verified live: `command -v kubeadm` came back empty right after a
// `--purge-packages` removal, and the following `node add` failed baseline.
// The fix only purges packages the package manager actually has installed,
// so a subset succeeding never depends on an unrelated package's presence.
func TestResetScriptPurgeListIsDynamic(t *testing.T) {
	ubuntu := resetScript(true, false, "")
	for _, want := range []string{
		`dpkg -s "$p" 2>/dev/null | grep -q`, // membership check, not a hardcoded list
		"PURGE_PKGS=",
		`if [ -n "$PURGE_PKGS" ]`, // purge only runs (and only fails) for what's actually there
	} {
		if !strings.Contains(ubuntu, want) {
			t.Errorf("ubuntu purge script missing %q:\n%s", want, ubuntu)
		}
	}
	// The literal old hardcoded list must be gone — it's precisely what made
	// one absent package fail the whole purge for the ones that DID exist.
	if strings.Contains(ubuntu, "apt-get purge -y kubeadm kubelet kubectl cri-tools kubernetes-cni containerd.io") {
		t.Error("purge command must not hardcode the full package list — one absent package must not block purging the rest")
	}
	rhel := resetScript(true, true, "")
	for _, want := range []string{`rpm -q "$p"`, "PURGE_PKGS="} {
		if !strings.Contains(rhel, want) {
			t.Errorf("rhel purge script missing %q:\n%s", want, rhel)
		}
	}
	if strings.Contains(rhel, "dnf remove -y kubeadm kubelet kubectl cri-tools kubernetes-cni") {
		t.Error("rhel purge command must not hardcode the full package list either")
	}
}

// TestResetScriptClearsCommandHashBeforeVerifying pins a real bug found live
// 2026-08-17, right alongside TestResetScriptPurgeListIsDynamic: the same
// shell that runs this whole script already invoked `kubeadm reset` and
// `crictl rm -af`/`rmp -af` earlier in the SAME script, before the purge
// block ever runs. Bash caches a resolved command's path in its hash table
// the first time it's invoked in a session, so the later `command -v kubeadm`
// / `command -v crictl` verification returned stale hits for binaries that
// had genuinely just been deleted a few lines above — a false "still on PATH
// after purge" warning even on a fully successful purge (verified live: dpkg
// showed a clean uninstall and no file existed at any checked path, yet the
// script still warned). `hash -r` right before the check forces a fresh
// lookup.
func TestResetScriptClearsCommandHashBeforeVerifying(t *testing.T) {
	script := resetScript(true, false, "")
	hashPos := strings.Index(script, "hash -r")
	checkPos := strings.Index(script, `for b in kubeadm kubelet kubectl containerd ctr crictl runc`)
	if hashPos == -1 {
		t.Fatalf("purge script missing `hash -r` before the post-purge PATH check:\n%s", script)
	}
	if checkPos == -1 {
		t.Fatalf("purge script missing the post-purge PATH check itself:\n%s", script)
	}
	if hashPos >= checkPos {
		t.Errorf("`hash -r` must run BEFORE the command -v verification loop, got hash at %d, check at %d", hashPos, checkPos)
	}
}

// TestResetScriptRemovesKubeVIPVIP pins the fix for a real bug (NGCO — "ckpctl
// uninstall does not remove kube-vip virtual IP from control-plane node"):
// kube-vip binds the VIP directly to whichever interface it's leading from via
// netlink, and neither kubeadm reset nor stopping kubelet nor deleting the
// static pod manifest ever touches that — confirmed live, a plain `ckpctl
// uninstall` left the VIP on the interface (`ip addr` showed it `scope global
// deprecated`) even though the kube-vip container and manifest were both
// already gone. resetScript must emit a script that finds whichever interface
// currently holds the configured VIP and removes it — and must NOT emit any
// VIP-handling code at all when no VIP is configured (nothing to remove, and
// an empty `ip addr del /32` would be a real command-injection-shaped bug).
func TestResetScriptRemovesKubeVIPVIP(t *testing.T) {
	withVIP := resetScript(false, false, "192.168.109.18")
	for _, want := range []string{
		"192.168.109.18",
		`ip -o addr show to "$VIP"`,
		"ip addr del",
		"still present",
	} {
		if !strings.Contains(withVIP, want) {
			t.Errorf("reset script with a configured VIP missing %q:\n%s", want, withVIP)
		}
	}

	noVIP := resetScript(false, false, "")
	for _, unwanted := range []string{"ip addr del", "VIP_IFACE"} {
		if strings.Contains(noVIP, unwanted) {
			t.Errorf("reset script with NO configured VIP must not reference %q at all:\n%s", unwanted, noVIP)
		}
	}
}

// TestResetScriptVIPMatchIsSemanticNotTextual pins the fix for two real gaps
// review passes caught with a textual (Go/awk-side) match against the VIP:
//  1. ckpctl never configures kube-vip's CIDR (no --cidr passed anywhere, no
//     CIDR field on model.KubeVIP) — an exact "$VIP/32" (or /128) match is a
//     silent trap if the real prefix is ever anything else: VIP_IFACE
//     resolves empty and the whole block is skipped with NO warning.
//  2. --vip validates via net.ParseIP (model.IsIP), which accepts
//     non-canonical IPv6 spellings (e.g. 2001:0DB8::1) that the kernel
//     reports back in a different, canonical form (2001:db8::1) — any
//     textual prefix/suffix construction in Go or awk against the raw
//     configured string would never match a differently-spelled-but-equal
//     address.
//
// Both are solved the same way: never build a prefix/suffix string ourselves
// — hand the raw VIP to `ip addr show to`, which matches by parsed address
// value, not by text, the same looseness waitKubeVIP already relies on with
// its own `inet <vip>/` grep (kubevip.go) rather than a hardcoded suffix.
func TestResetScriptVIPMatchIsSemanticNotTextual(t *testing.T) {
	s := resetScript(false, false, "10.0.0.100")
	for _, unwanted := range []string{"/32", "/128", "VIP_SUFFIX", "VIP_MATCH", "VIP_PREFIX", "substr("} {
		if strings.Contains(s, unwanted) {
			t.Errorf("reset script must not do its own textual prefix/suffix matching (%q found) — must defer to `ip addr show to` for parsed-value matching:\n%s", unwanted, s)
		}
	}
	if !strings.Contains(s, `ip -o addr show to "$VIP"`) {
		t.Errorf("expected the script to match via `ip addr show to \"$VIP\"`, got:\n%s", s)
	}
}

// TestResetScriptTrimsVIPConsistently pins that a VIP value with stray
// whitespace is trimmed BEFORE being embedded in the script, not just at the
// empty-check gate — trimming only the gate while embedding the raw value
// would make the prefix match never hit a real "inet <addr>/<cidr>" field,
// silently reproducing the original bug with zero warning.
func TestResetScriptTrimsVIPConsistently(t *testing.T) {
	s := resetScript(false, false, "  10.0.0.100  ")
	if strings.Contains(s, "  10.0.0.100  ") {
		t.Errorf("expected the VIP to be trimmed before embedding, got:\n%s", s)
	}
	if !strings.Contains(s, "VIP='10.0.0.100'") {
		t.Errorf("expected the trimmed VIP to be embedded, got:\n%s", s)
	}
}

// TestResetScriptHandlesIPv6VIP pins that an IPv6 VIP (valid per
// internal/validate's model.IsIP, which accepts either family) is found too —
// the prefix match works for both families with no family-specific ip flags,
// since `ip -o addr show` lists inet and inet6 lines by default and the
// address is in the same field ($4) for both.
func TestResetScriptHandlesIPv6VIP(t *testing.T) {
	s := resetScript(false, false, "2001:db8::1")
	if !strings.Contains(s, "2001:db8::1") {
		t.Errorf("reset script with an IPv6 VIP missing the VIP value:\n%s", s)
	}
}

// TestResetScriptVerifiesVIPRemoval pins the bug report's explicit
// requirement to "verify the VIP is no longer assigned before reporting
// uninstall success" — the script must re-check after ip addr del, not just
// trust its exit code, AND that failed verification must affect the script's
// own exit code (not just print a log line) so it actually surfaces through
// sudoStep's error return instead of being silently buried in stdout.
func TestResetScriptVerifiesVIPRemoval(t *testing.T) {
	s := resetScript(false, false, "10.0.0.100")
	for _, want := range []string{"VIP_REMOVAL_FAILED", "still present", "removed VIP", "exit 1"} {
		if !strings.Contains(s, want) {
			t.Errorf("reset script missing post-removal verification %q:\n%s", want, s)
		}
	}
}

// TestResetScriptCapturesDelErrorForDiagnosis pins a review-pass fix: `ip addr
// del`'s stderr used to be discarded (2>/dev/null), so a failed removal's WARN
// could only say "it is still present" with no cause (permission, wrong
// device, address already gone). Capturing it and echoing it in the WARN
// branch makes the one failure this script exists to detect diagnosable.
func TestResetScriptCapturesDelErrorForDiagnosis(t *testing.T) {
	s := resetScript(false, false, "10.0.0.100")
	for _, want := range []string{"VIP_DEL_ERR", "ip addr del:"} {
		if !strings.Contains(s, want) {
			t.Errorf("reset script missing ip addr del error capture %q:\n%s", want, s)
		}
	}
}

// TestResetScriptVIPFailureIsNotPersistedToDisk pins the fix for a real gap a
// review pass caught: the failed-removal flag must be a shell variable scoped
// to this one script invocation, not a file under /tmp — a fixed, persistent
// marker path would let a stale leftover from an earlier interrupted run (SSH
// dropped before the final check-and-cleanup ran) or another local user fail
// a LATER, unrelated, otherwise-successful reset — including one with no VIP
// configured at all, since the tail check runs unconditionally.
func TestResetScriptVIPFailureIsNotPersistedToDisk(t *testing.T) {
	for _, purge := range []bool{false, true} {
		for _, vip := range []string{"", "10.0.0.100"} {
			s := resetScript(purge, false, vip)
			if strings.Contains(s, "/tmp/ckp-vip-removal-failed") || strings.Contains(s, "touch /tmp") {
				t.Errorf("reset(purge=%v, vip=%q) must not persist removal-failure state to a file:\n%s", purge, vip, s)
			}
		}
	}
}

// TestResetScriptVIPRemovalRunsAfterTeardown pins the ordering this fix's
// safety depends on: the VIP-removal block must run AFTER kubelet is stopped
// and containers are force-removed, not before — otherwise kube-vip could
// still be running and re-add the VIP the instant this script deletes it.
// strings.Contains alone (used by the other tests here) can't catch a
// reordering regression; only position comparison can.
func TestResetScriptVIPRemovalRunsAfterTeardown(t *testing.T) {
	s := resetScript(false, false, "10.0.0.100")
	stopIdx := strings.Index(s, "systemctl stop kubelet")
	crictlIdx := strings.Index(s, "crictl rm -af")
	vipIdx := strings.Index(s, "VIP_REMOVAL_FAILED")
	if stopIdx == -1 || crictlIdx == -1 || vipIdx == -1 {
		t.Fatalf("expected all three markers present in script:\n%s", s)
	}
	if vipIdx < stopIdx || vipIdx < crictlIdx {
		t.Errorf("VIP removal must run after kubelet stop and container force-removal, to avoid kube-vip re-adding the VIP mid-teardown:\n%s", s)
	}
}

// TestResetScriptQuotesVIP pins that the VIP value is shell-quoted, not
// spliced in raw — defense in depth even though model.Config.VIP is
// validated elsewhere as a real IP address before it ever reaches here.
func TestResetScriptQuotesVIP(t *testing.T) {
	s := resetScript(false, false, "10.0.0.100")
	if !strings.Contains(s, "VIP='10.0.0.100'") {
		t.Errorf("expected the VIP to be single-quoted in the script, got:\n%s", s)
	}
}

// TestResetScriptCleansState pins the teardown-thoroughness contract (so an
// uninstall + redeploy on the same nodes starts blank — no hidden state):
// EVEN in the non-purge path, reset must scrub the registry mirror config, the
// registry-name /etc/hosts alias (tagged "# ckpctl-registry" by baseline), and
// kubelet state — unmounting pod/ceph mounts first so the rm can't hit a busy
// mount. This holds for both the plain and the purge scripts.
func TestResetScriptCleansState(t *testing.T) {
	for _, purge := range []bool{false, true} {
		s := resetScript(purge, false, "")
		for _, want := range []string{
			"/etc/containerd/certs.d/*", // registry mirror config
			"# ckpctl-registry",         // the /etc/hosts alias marker baseline writes
			"/var/lib/kubelet",          // kubelet state gone even without --purge-packages
			"/proc/mounts",              // discover mounts to release before rm
			"umount -l",                 // lazy-unmount so a busy pod/ceph mount can't block
			"ctr -n k8s.io containers",  // containerd-level orphans crictl can't see
			"link-netns cni-",           // kube-ovn's randomly-named per-pod veths
		} {
			if !strings.Contains(s, want) {
				t.Errorf("reset(purge=%v) missing state-scrub %q", purge, want)
			}
		}
	}
}

// ip link del silently fails on OVS-owned devices (ovn0/br-int/mirror0); the script must fall back to ovs-dpctl.
func TestResetScriptRemovesOrphanedOVSDatapath(t *testing.T) {
	s := resetScript(false, false, "")
	for _, want := range []string{
		`ip link show ovs-system`,      // gate: no-op when there's no OVS datapath at all
		`ctr -n k8s.io images ls -q`,   // find whatever kube-ovn image is already local
		`grep -m1 'kubeovn/kube-ovn:'`, // works with an airgap-mirrored tag too, not just docker.io
		`ovs-dpctl del-dp ovs-system`,  // removes ovn0/br-int/mirror0 in one shot via the kernel datapath
		`--net-host --privileged`,      // ovs-dpctl needs the host's network namespace + CAP_NET_ADMIN
	} {
		if !strings.Contains(s, want) {
			t.Errorf("reset script missing OVS datapath cleanup %q:\n%s", want, s)
		}
	}
	// Must run after (not replace) the ip-link-del loop above.
	linkDelIdx := strings.Index(s, "ovn0 genev_sys_6081")
	dpctlIdx := strings.Index(s, "ovs-dpctl del-dp")
	if linkDelIdx == -1 || dpctlIdx == -1 || linkDelIdx > dpctlIdx {
		t.Errorf("expected the ovs-dpctl cleanup after the ip-link-del loop, got linkDelIdx=%d dpctlIdx=%d", linkDelIdx, dpctlIdx)
	}
}

// externalLBTestConfig builds a minimal ExternalLB config (VIP set, kube-vip
// explicitly disabled) with one surviving master and one worker to remove —
// enough for RemoveNodes/Uninstall to run to completion under DryRun with no
// real SSH.
func externalLBTestConfig() *model.Config {
	cfg := &model.Config{
		VIP:     "10.0.0.100",
		Masters: []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
		Workers: []model.Node{{Name: "worker-1", MgmtIP: "10.0.0.2", Role: model.RoleWorker}},
	}
	disabled := false
	cfg.KubeVIP.Enabled = &disabled
	return cfg
}

// TestRemoveNodesLogsWhenVIPCleanupSkipped and TestUninstallLogsWhenVIPCleanupSkipped
// pin a real gap a review pass caught: --no-kube-vip/--kube-vip on a day-2
// command always overrides whatever was persisted at deploy time (the
// documented CLI-flag precedence) — if it disagrees with how the cluster was
// actually deployed, KubeVIPManagedVIP silently returns "" and resetScript
// skips VIP cleanup entirely. That must not be silent: RemoveNodes/Uninstall
// log a NOTE explaining why, so an operator who passed the wrong flag has a
// trail to find instead of a VIP that's mysteriously still there afterward.
func TestRemoveNodesLogsWhenVIPCleanupSkipped(t *testing.T) {
	var buf bytes.Buffer
	cfg := externalLBTestConfig()
	d := &Deployer{Cfg: cfg, Run: runner.New(&model.Config{DryRun: true}), Log: &buf}
	if _, err := d.RemoveNodes(cfg.Masters[0], cfg.Workers, false); err != nil {
		t.Fatalf("RemoveNodes: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"NOTE", "10.0.0.100", "ExternalLB"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected a NOTE about skipped VIP cleanup mentioning %q, got log:\n%s", want, out)
		}
	}
}

func TestUninstallLogsWhenVIPCleanupSkipped(t *testing.T) {
	var buf bytes.Buffer
	d := &Deployer{Cfg: externalLBTestConfig(), Run: runner.New(&model.Config{DryRun: true}), Log: &buf}
	if err := d.Uninstall(false); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"NOTE", "10.0.0.100", "ExternalLB"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected a NOTE about skipped VIP cleanup mentioning %q, got log:\n%s", want, out)
		}
	}
}

// TestRemoveNodesNoNoteWhenKubeVIPOwnsVIP pins the other side: no NOTE (and no
// silent skip) when kube-vip genuinely does own the VIP — the log addition
// must not fire on the normal, working path.
func TestRemoveNodesNoNoteWhenKubeVIPOwnsVIP(t *testing.T) {
	var buf bytes.Buffer
	cfg := &model.Config{
		VIP:     "10.0.0.100",
		Masters: []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
		Workers: []model.Node{{Name: "worker-1", MgmtIP: "10.0.0.2", Role: model.RoleWorker}},
	}
	d := &Deployer{Cfg: cfg, Run: runner.New(&model.Config{DryRun: true}), Log: &buf}
	if _, err := d.RemoveNodes(cfg.Masters[0], cfg.Workers, false); err != nil {
		t.Fatalf("RemoveNodes: %v", err)
	}
	if out := buf.String(); strings.Contains(out, "NOTE") {
		t.Errorf("expected no skip-NOTE when kube-vip owns the VIP, got log:\n%s", out)
	}
}

// TestUninstallRemovesClusterBackupTimer pins a real gap found in review:
// unlike DeleteNodes (which tears the timer down per departing master),
// Uninstall never called RemoveBackupTimer at all -- a full `ckpctl
// uninstall` left the systemd timer enabled, the pushed ckpctl binary, the
// operator's GPG pubkey, and ClusterBackupS3EnvPath (a 0600 file holding the
// S3 secret key in CLEARTEXT) on every master the operator believes is
// fully decommissioned. The timer keeps firing forever on a host with no
// etcd/kubelet, and the credential is exfiltratable from a "torn down"
// machine.
func TestUninstallRemovesClusterBackupTimer(t *testing.T) {
	var buf bytes.Buffer
	cfg := &model.Config{
		Masters: []model.Node{
			{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster},
			{Name: "master-2", MgmtIP: "10.0.0.2", Role: model.RoleMaster},
		},
		Workers: []model.Node{{Name: "worker-1", MgmtIP: "10.0.0.3", Role: model.RoleWorker}},
	}
	run := runner.New(&model.Config{DryRun: true})
	run.Log = &buf
	d := &Deployer{Cfg: cfg, Run: run, Log: &buf}
	if err := d.Uninstall(false); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"remove cluster-backup timer from master-1", "remove cluster-backup timer from master-2", "systemctl disable"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected the cluster-backup timer to be removed from every master, want %q in log:\n%s", want, out)
		}
	}
}

// TestPersistInventoryWritesRemainingNodes pins the companion fix to the
// node-delete targeting bug (a --masters IP meant to remove one master
// instead deleted every worker, because DeleteNodes never touched the state
// file at all): cmd/ckpctl's cmdNode now hands PersistInventory the FULL
// remaining inventory after a successful delete, so ckpctl-state.json stops
// listing nodes that no longer exist for a later day-2 command to trip over.
func TestPersistInventoryWritesRemainingNodes(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "ckpctl-state.json")
	cfg := &model.Config{
		K8sVersion: "1.35.6",
		VIP:        "10.0.0.100",
		Masters:    []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
		Workers:    []model.Node{{Name: "worker-1", MgmtIP: "10.0.0.2", Role: model.RoleWorker}},
	}
	d := &Deployer{
		Cfg:       cfg,
		Run:       runner.New(&model.Config{DryRun: false}),
		State:     newState(),
		StatePath: statePath,
		Log:       &bytes.Buffer{},
	}
	if err := d.PersistInventory(); err != nil {
		t.Fatalf("PersistInventory: %v", err)
	}
	b, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatalf("parse state: %v", err)
	}
	if st.Config == nil || len(st.Config.Masters) != 1 || st.Config.Masters[0].MgmtIP != "10.0.0.1" {
		t.Fatalf("persisted masters = %+v, want exactly master-1", st.Config)
	}
	if len(st.Config.Workers) != 1 || st.Config.Workers[0].MgmtIP != "10.0.0.2" {
		t.Fatalf("persisted workers = %+v, want exactly worker-1", st.Config.Workers)
	}
}

// TestUninstallClearsDeployCheckpoints pins the fix for issue #75: Uninstall
// used to never touch d.State at all, so a stale "every phase done"
// checkpoint map survived a teardown untouched — a following `ckpctl deploy`
// read it, skipped every phase, and reported DEPLOY COMPLETE against a
// cluster that had just been destroyed. An in-flight Upgrade checkpoint is
// equally meaningless once every node has been reset, so that must clear
// too. DryRun (matching this file's other Uninstall test): saveState()
// deliberately never persists under dry-run, so this checks only the
// in-memory State — the on-disk write path is covered separately by
// TestUninstallClearsCheckpointsEvenOnResetFailure, which isn't dry-run.
func TestUninstallClearsDeployCheckpoints(t *testing.T) {
	cfg := &model.Config{
		K8sVersion: "1.35.6",
		Masters:    []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
		Workers:    []model.Node{{Name: "worker-1", MgmtIP: "10.0.0.2", Role: model.RoleWorker}},
	}
	d := &Deployer{
		Cfg: cfg,
		Run: runner.New(&model.Config{DryRun: true}),
		State: &State{
			Completed: map[string]bool{
				"validate": true, "baseline": true, "control-plane-init": true,
				"control-plane-join": true, "workers-join": true, "cni": true,
				"post-validate": true, "stores": true,
			},
			Upgrade:       &UpgradeState{From: "1.34.3", To: "1.35.6", StartedAt: "2026-08-19T00:00:00Z"},
			ClusterBackup: &ClusterBackupState{ScheduleInstalled: true, Interval: "24h", S3Bucket: "ckp-backups"},
		},
		StatePath: filepath.Join(t.TempDir(), "ckpctl-state.json"),
		Log:       &bytes.Buffer{},
	}
	if err := d.Uninstall(false); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if len(d.State.Completed) != 0 {
		t.Errorf("expected d.State.Completed empty after Uninstall, got %v", d.State.Completed)
	}
	if d.State.Upgrade != nil {
		t.Errorf("expected d.State.Upgrade cleared after Uninstall, got %+v", d.State.Upgrade)
	}
	// Caught in review: #54 added ClusterBackup to State after this branch
	// was written, and Uninstall never learned to clear it — the systemd
	// timer gets torn down (RemoveBackupTimer) but the state object claimed
	// a schedule still existed, which a later `node add` would trust and
	// try to download a pubkey/S3 env off a host that was just reset.
	if d.State.ClusterBackup.ScheduleInstalled {
		t.Errorf("expected ClusterBackup.ScheduleInstalled cleared after Uninstall, got %+v", d.State.ClusterBackup)
	}
	if d.State.ClusterBackup.Interval != "" || d.State.ClusterBackup.S3Bucket != "" {
		t.Errorf("expected ClusterBackup interval/bucket cleared after Uninstall, got %+v", d.State.ClusterBackup)
	}
	if d.State.DestroyedAt == "" {
		t.Error("expected DestroyedAt set after Uninstall, got empty")
	}
}

// TestUninstallLeavesClusterBackupNilWhenNeverSet proves the clear is
// guarded on ClusterBackup already being non-nil: a cluster that never had
// a backup schedule installed shouldn't gain an empty ClusterBackup block
// in its state file just from being uninstalled.
func TestUninstallLeavesClusterBackupNilWhenNeverSet(t *testing.T) {
	cfg := &model.Config{
		K8sVersion: "1.35.6",
		Masters:    []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
	}
	d := &Deployer{
		Cfg:       cfg,
		Run:       runner.New(&model.Config{DryRun: true}),
		State:     &State{Completed: map[string]bool{"validate": true}},
		StatePath: filepath.Join(t.TempDir(), "ckpctl-state.json"),
		Log:       &bytes.Buffer{},
	}
	if err := d.Uninstall(false); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if d.State.ClusterBackup != nil {
		t.Errorf("expected ClusterBackup to stay nil when never set, got %+v", d.State.ClusterBackup)
	}
}

// TestUninstallPreservesStateOnTotalConnectivityFailure covers the on-disk
// path (not dry-run, unlike TestUninstallClearsDeployCheckpoints above) for
// the OTHER boundary: every node unreachable (pure SSH transport failure,
// resetScript never actually ran anywhere). Nothing was touched, so the
// cluster may still be fully live — Completed/Upgrade/DestroyedAt/
// ClusterBackup must all stay exactly as they were, and the state file
// must not even be written (nothing changed to persist). Uninstall's own
// error (reset failed) must still surface, though — that's a real,
// separate problem from whether any state got mutated.
//
// This inverts what an earlier version of this test asserted: it used to
// expect Completed/Upgrade cleared unconditionally "even on reset
// failure," which was itself the bug a later Copilot re-review caught —
// unconditional clearing on PURE connectivity loss discarded a possibly
// still-live cluster's real checkpoints. See resetNodeWasTouched and its
// own direct unit test below for the exact boundary this covers; this
// test proves Uninstall's wiring actually respects it end to end.
func TestUninstallPreservesStateOnTotalConnectivityFailure(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "ckpctl-state.json")
	cfg := &model.Config{
		K8sVersion: "1.35.6",
		// 192.0.2.1 is RFC 5737 TEST-NET-1: reserved, never routable, so
		// this can't accidentally hit a real SSH server in whatever
		// environment runs the test.
		Masters: []model.Node{{Name: "master-1", MgmtIP: "192.0.2.1", Role: model.RoleMaster}},
	}
	// ConnectTimeout is converted via .Seconds() and truncated to an int
	// (sshBaseArgs) — anything under 1s rounds to 0 and silently falls back
	// to the 15s default, so this must be a full second, not less.
	d := &Deployer{
		Cfg: cfg,
		Run: &runner.Runner{ConnectTimeout: 1 * time.Second},
		State: &State{
			Completed:     map[string]bool{"validate": true},
			Upgrade:       &UpgradeState{From: "1.34.3", To: "1.35.6"},
			ClusterBackup: &ClusterBackupState{ScheduleInstalled: true, Interval: "24h", S3Bucket: "ckp-backups"},
		},
		StatePath: statePath,
		Log:       &bytes.Buffer{},
	}
	err := d.Uninstall(false)
	if err == nil {
		t.Fatal("expected Uninstall to report the reset failure, got nil")
	}
	if !strings.Contains(err.Error(), "reset failed") {
		t.Errorf("expected a reset-failed error, got: %v", err)
	}
	if len(d.State.Completed) != 1 || !d.State.Completed["validate"] {
		t.Errorf("expected Completed preserved when nothing was touched, got %v", d.State.Completed)
	}
	if d.State.Upgrade == nil {
		t.Error("expected Upgrade preserved when nothing was touched, got nil")
	}
	if d.State.DestroyedAt != "" {
		t.Errorf("expected DestroyedAt to stay unset when nothing was touched, got %q", d.State.DestroyedAt)
	}
	if !d.State.ClusterBackup.ScheduleInstalled {
		t.Error("expected ClusterBackup preserved when nothing was touched, got ScheduleInstalled=false")
	}

	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Errorf("expected the state file to never be written (nothing changed to persist), stat = %v", err)
	}
}

// TestResetNodeWasTouched pins the exact boundary a Copilot re-review
// caught: resetFailed alone (any non-nil err) can't tell "ssh never
// reached the node" apart from "ssh reached it, the destructive reset ran,
// but the script's own final check — e.g. a lingering VIP — failed." Only
// the former means the cluster wasn't touched. Real infrastructure would
// be needed to produce a genuine non-255 remote exit through actual ssh
// (this environment has none reachable), so this exercises the pure
// decision function directly instead of end to end.
func TestResetNodeWasTouched(t *testing.T) {
	cases := []struct {
		name string
		code int
		err  error
		want bool
	}{
		{"success: code 0, no error", 0, nil, true},
		{"ssh transport failure: code 255", 255, errors.New("exit 255: ssh: connect to host 192.0.2.1 port 22: Operation timed out"), false},
		{"remote script ran and failed its own check: code 1", 1, errors.New("exit 1: WARN: attempted to remove VIP but it is still present"), true},
		{"remote script ran and failed some other way: code 2", 2, errors.New("exit 2: command not found"), true},
		// A further Copilot re-review caught this: code stays at its zero
		// value (never a real remote exit code, since cmd.Run() only
		// returns a non-nil error for either a non-zero exit or one of
		// these two cases) when the local ssh invocation itself failed
		// before ever reaching the node — the ssh binary missing, or a
		// context-deadline timeout. Both are controller-side failures, not
		// evidence the reset script ran; treating code 0 as "touched" here
		// (the pre-fix behavior) could clear checkpoints and mark a fully
		// live cluster destroyed off nothing more than a missing local
		// binary.
		{"local ssh invocation itself failed to start: code 0, non-nil error", 0, errors.New("exec: \"ssh\": executable file not found in $PATH"), false},
		{"local timeout before any real exit code: code 0, non-nil error", 0, errors.New("command timed out after 20m0s"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := resetNodeWasTouched(c.code, c.err); got != c.want {
				t.Errorf("resetNodeWasTouched(%d, %v) = %v, want %v", c.code, c.err, got, c.want)
			}
		})
	}
}

// nodeLifecycleTestDeployer wires BOTH the Deployer's own log (d.logf, used
// for WARN/NOTE lines) and the Runner's log (where DryRun's script trace
// actually goes — a separate io.Writer, defaulting to os.Stderr, easy to
// miss) into the same buffer, so a test asserting on script content isn't
// silently checking an empty buffer.
func nodeLifecycleTestDeployer(buf *bytes.Buffer) (*Deployer, model.Node, []model.Node) {
	boot := model.Node{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}
	targets := []model.Node{{Name: "worker-1", MgmtIP: "10.0.0.2", Role: model.RoleWorker}}
	run := runner.New(&model.Config{DryRun: true})
	run.Log = buf
	d := &Deployer{
		Cfg: &model.Config{Masters: []model.Node{boot}, Workers: targets},
		Run: run,
		Log: buf,
	}
	return d, boot, targets
}

// TestAnnotateMgmtIPsScript pins annotateMgmtIPs' actual command — the write
// side of the mgmtIPAnnotation fix (see discovery_test.go for the read
// side): every node's MgmtIP must land on its own Node object, shell-quoted,
// idempotently (--overwrite), driven from boot.
func TestAnnotateMgmtIPsScript(t *testing.T) {
	var buf bytes.Buffer
	d, boot, targets := nodeLifecycleTestDeployer(&buf)
	if err := d.annotateMgmtIPs(boot, targets); err != nil {
		t.Fatalf("annotateMgmtIPs: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"KUBECONFIG=/etc/kubernetes/admin.conf",
		"kubectl annotate node",
		"worker-1",
		"ckpctl.io/mgmt-ip=",
		"10.0.0.2",
		"--overwrite",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// A departing MASTER must have the cluster-backup timer torn down (best-
// effort, so it never blocks an otherwise-clean node delete) — the plan's
// explicit requirement that timer coverage not silently degrade as the
// master set changes.
func TestRemoveNodesRemovesClusterBackupTimerFromDepartingMaster(t *testing.T) {
	var buf bytes.Buffer
	boot := model.Node{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}
	target := model.Node{Name: "master-2", MgmtIP: "10.0.0.2", Role: model.RoleMaster}
	cfg := &model.Config{
		VIP:     "10.0.0.100",
		Masters: []model.Node{boot, target},
	}
	run := runner.New(&model.Config{DryRun: true})
	run.Log = &buf // share the buffer: the actual ssh command trace goes through Run.Log, not d.Log
	d := &Deployer{Cfg: cfg, Run: run, Log: &buf}
	if _, err := d.RemoveNodes(boot, []model.Node{target}, false); err != nil {
		t.Fatalf("RemoveNodes: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "remove cluster-backup timer from master-2") {
		t.Errorf("expected the departing master's cluster-backup timer to be removed, got:\n%s", out)
	}
	if !strings.Contains(out, "systemctl disable") {
		t.Errorf("expected the disable script to be traced, got:\n%s", out)
	}
}

// Workers never get the cluster-backup timer installed (only masters run
// etcd) — RemoveNodes must not waste an SSH round trip pretending to remove
// something that was never there.
func TestRemoveNodesDoesNotTouchClusterBackupTimerForWorker(t *testing.T) {
	var buf bytes.Buffer
	d, boot, targets := nodeLifecycleTestDeployer(&buf)
	if _, err := d.RemoveNodes(boot, targets, false); err != nil {
		t.Fatalf("RemoveNodes: %v", err)
	}
	if out := buf.String(); strings.Contains(out, "cluster-backup timer") {
		t.Errorf("expected no cluster-backup timer step for a worker-only removal, got:\n%s", out)
	}
}

// TestAnnotateMgmtIPsNoOpForEmptyList: called with zero nodes (e.g. AddNodes
// when every requested node was already joined), it must not run any SSH
// step at all.
func TestAnnotateMgmtIPsNoOpForEmptyList(t *testing.T) {
	var buf bytes.Buffer
	d, boot, _ := nodeLifecycleTestDeployer(&buf)
	if err := d.annotateMgmtIPs(boot, nil); err != nil {
		t.Fatalf("annotateMgmtIPs: %v", err)
	}
	if out := buf.String(); strings.Contains(out, "kubectl annotate") {
		t.Errorf("expected no annotate command for an empty node list, got:\n%s", out)
	}
}

// TestCordonNodesScript pins the actual command CordonNodes runs: `kubectl
// cordon`, driven from boot, with an explicit KUBECONFIG (onNodeKubectl) —
// kubectl run directly under `sudo bash -c` cannot reliably find
// /root/.kube/config on its own.
func TestCordonNodesScript(t *testing.T) {
	var buf bytes.Buffer
	d, boot, targets := nodeLifecycleTestDeployer(&buf)
	if err := d.CordonNodes(boot, targets); err != nil {
		t.Fatalf("CordonNodes: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"KUBECONFIG=/etc/kubernetes/admin.conf", "kubectl cordon worker-1"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "kubectl drain") || strings.Contains(out, "kubeadm reset") {
		t.Error("cordon must never drain or reset anything")
	}
}

// TestUncordonNodesScript mirrors TestCordonNodesScript for the reverse op.
func TestUncordonNodesScript(t *testing.T) {
	var buf bytes.Buffer
	d, boot, targets := nodeLifecycleTestDeployer(&buf)
	if err := d.UncordonNodes(boot, targets); err != nil {
		t.Fatalf("UncordonNodes: %v", err)
	}
	if out := buf.String(); !strings.Contains(out, "kubectl uncordon worker-1") {
		t.Errorf("missing kubectl uncordon in:\n%s", out)
	}
}

// TestMigrateVMsScriptActuallyCreatesAMigration is the direct answer to "does
// this really migrate the VM, or just warn about it": pins that
// migrateVMsScript emits a REAL `kubectl create -f -` against a
// VirtualMachineInstanceMigration object (the actual KubeVirt API action
// that triggers a live migration) — not merely an echoed warning line the
// way warnLocalStorage's node-local-storage check deliberately is. This
// bypasses the DryRun blind spot documented on migrateVMs: under --dry-run
// the live "is KubeVirt installed" probe always reads back empty, so a test
// built only around a *Deployer would never reach this script at all.
func TestMigrateVMsScriptActuallyCreatesAMigration(t *testing.T) {
	s := migrateVMsScript("worker-1")
	for _, want := range []string{
		"kubectl create -f -", // the real API call — not just echo
		"kind: VirtualMachineInstanceMigration",
		"vmiName: $name",
		`awk -v node="worker-1"`, // filters by the node actually being drained
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in migrateVMsScript output:\n%s", want, s)
		}
	}
}

// TestMigrateVMsScriptFailurePropagatesAsRealError pins a bug found by
// actually EXECUTING this script against a fake kubectl (not just reading
// it): a failed/timed-out migration used to leave the script exiting 0
// regardless. sudoStep only echoes a step's stderr — where this script's own
// "WARN: migration ... failed" lines are written — when the step's exit code
// is non-zero, so a failed live migration would previously produce NO error
// and NO visible warning anywhere, and the node would still go on to be
// drained and removed. Confirmed live: exit code was 0 on a failed migration
// before this fix, 1 after it. Also requires process substitution
// (`< <(...)`) rather than a trailing pipe into `while read` — bash runs a
// piped while loop's body in a subshell, so a failure flag set inside a
// `... | while read` would silently vanish the moment the loop ends; process
// substitution keeps the loop in the same shell, where FAILED=1 actually
// survives to the exit check after it.
func TestMigrateVMsScriptFailurePropagatesAsRealError(t *testing.T) {
	s := migrateVMsScript("worker-1")
	for _, want := range []string{"FAILED=1", "exit 1", "< <(echo \"$VMIS\")"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, `echo "$VMIS" | while read`) {
		t.Error("must not pipe into `while read` — that runs the loop body in a subshell, silently dropping the FAILED flag")
	}
}

// TestMigrateVMsScriptWaitsForRealCompletion pins that the script doesn't
// just fire the migration and move on — it polls the migration OBJECT's own
// .status.phase and only proceeds once the API reports Succeeded or Failed,
// so "migrated" in the log means the API actually confirmed it, not that the
// create call merely didn't error.
func TestMigrateVMsScriptWaitsForRealCompletion(t *testing.T) {
	s := migrateVMsScript("worker-1")
	for _, want := range []string{
		"kubectl get vmim", // polls the VirtualMachineInstanceMigration object itself
		".status.phase",
		"Succeeded)",
		"Failed)",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q (completion polling) in:\n%s", want, s)
		}
	}
}

// TestDrainNodeScriptPropagatesDrainExitCode pins a real bug found by
// Copilot review, 2026-08-17: `set +e` followed by an unconditional trailing
// `echo "drained ..."` meant the drain script's own last command always
// succeeded, so it always exited 0 regardless of whether `kubectl drain`
// itself timed out or refused (e.g. an unsatisfiable PDB) — sudoStep would
// report success, and RemoveNodes would proceed straight into deleting and
// resetting a node whose workloads were never actually evicted. The fix
// captures drain's own exit code and re-propagates it as the script's exit
// code, echoing to stderr (not the unconditional success line) on failure.
func TestDrainNodeScriptPropagatesDrainExitCode(t *testing.T) {
	var buf bytes.Buffer
	d, boot, targets := nodeLifecycleTestDeployer(&buf)
	if err := d.drainNode(boot, targets[0]); err != nil {
		t.Fatalf("drainNode: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"RC=$?",
		`if [ $RC -eq 0 ]; then echo "drained worker-1"; else echo "WARN: drain worker-1 failed (exit $RC)" >&2; fi`,
		"exit $RC",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// TestDrainNodesScript pins that DrainNodes cordons, checks for KubeVirt
// (migrateVMs' CRD probe) before assuming there's nothing to migrate, then
// drains — and that nothing is ever deleted or reset.
func TestDrainNodesScript(t *testing.T) {
	var buf bytes.Buffer
	d, boot, targets := nodeLifecycleTestDeployer(&buf)
	if err := d.DrainNodes(boot, targets); err != nil {
		t.Fatalf("DrainNodes: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"kubectl cordon worker-1",
		"virtualmachineinstances.kubevirt.io", // migrateVMs' KubeVirt-installed probe
		"kubectl drain worker-1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "kubectl delete node") || strings.Contains(out, "kubeadm reset") {
		t.Error("drain must never delete the node object or reset it")
	}
}

// fakeKubectlOnPath writes an executable shell stub named "kubectl" to a
// temp dir and returns an *exec.Cmd Env slice with that dir prepended to
// PATH — used to run one of this file's real scripts (via `bash -c`,
// locally, no SSH) against controlled, realistic kubectl behavior, so a test
// exercises the ACTUAL logic instead of just describing it. behavior is
// injected verbatim as the stub's body.
func fakeKubectlOnPath(t *testing.T, behavior string) []string {
	t.Helper()
	dir := t.TempDir()
	stub := "#!/bin/sh\n" + behavior
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	return append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
}

// TestCephNamespaceCheckScriptTreatsAbsentNamespaceAsNoCeph pins a real bug
// caught LIVE, before merge, 2026-08-17: the fix for Copilot's "Ceph query
// masks real failures" finding initially used a plain `kubectl get ns
// rook-ceph`, which exits 1 (a genuine error, per sudoCapture) when the
// namespace doesn't exist — the EXPECTED case on the large majority of
// clusters. Live-tested against a real 3-master cluster with no Ceph
// installed, that version hard-refused to remove ANY node at all, worse
// than the silent-bypass bug it was meant to fix. --ignore-not-found is
// what actually makes "no such namespace" exit 0 with empty output instead
// of erroring. Runs the REAL script (not a description of it) via a fake
// kubectl stub reproducing kubectl's genuine exit-code behavior for both
// cases.
func TestCephNamespaceCheckScriptTreatsAbsentNamespaceAsNoCeph(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available in this environment")
	}
	if !strings.Contains(cephNamespaceCheckScript(), "--ignore-not-found") {
		t.Fatal("cephNamespaceCheckScript must pass --ignore-not-found — without it this exact command exits 1 (a real error) when Ceph simply isn't installed")
	}
	// Fake kubectl mimicking real kubectl's genuine behavior for a MISSING
	// namespace: with --ignore-not-found, empty stdout + exit 0; without it,
	// an error message on stderr + exit 1 (reproducing the live-caught bug
	// if this script regresses to the old form).
	fakeKubectl := `case "$*" in
  *"--ignore-not-found"*) exit 0 ;;
  *) echo "Error from server (NotFound): namespaces \"rook-ceph\" not found" >&2; exit 1 ;;
esac`
	// cephNamespaceCheckCmd, not cephNamespaceCheckScript: the full script's
	// own onNodePATH preamble hardcodes /usr/local/bin (etc.) BEFORE
	// whatever a test prepends to PATH, so a real kubectl installed there
	// (common on a developer machine) would win over any fake stub — this
	// bit exactly, caught while writing this test, 2026-08-17. Testing the
	// bare command directly sidesteps that fight entirely.
	cmd := exec.Command("bash", "-c", cephNamespaceCheckCmd)
	cmd.Env = fakeKubectlOnPath(t, fakeKubectl)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cephNamespaceCheckScript failed against a cluster with NO rook-ceph namespace (the common case) — this must exit 0, not error: %v\noutput: %s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "" {
		t.Errorf("expected empty output for a missing namespace, got %q", got)
	}
}

// TestLocalStoragePVCheckWarningReachesStdout pins a real bug found in PR
// review: the warning used `echo ... >&2`, but sudoStep only ever echoes a
// script's STDOUT when it exits 0 (which this script always does — it's
// advisory, never blocking). The warning was therefore silently discarded on
// every single node-local PV found. Runs the REAL script against a fake
// kubectl returning one PV with hostname nodeAffinity matching the target
// node, and asserts the warning is on stdout, not merely absent from stderr.
func TestLocalStoragePVCheckWarningReachesStdout(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available in this environment")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available in this environment")
	}
	fakeKubectl := `cat <<'JSON'
{"items":[{"metadata":{"name":"pvc-mongo-local"},"spec":{"nodeAffinity":{"required":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"In","values":["worker-2"]}]}]}}}}]}
JSON
`
	cmd := exec.Command("bash", "-c", localStoragePVCheckCmd("worker-2"))
	cmd.Env = fakeKubectlOnPath(t, fakeKubectl)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("localStoragePVCheckCmd: %v (stderr: %s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "pvc-mongo-local") {
		t.Errorf("stdout = %q, want it to contain the node-local PV warning (sudoStep only ever surfaces stdout on success)", stdout.String())
	}
	if strings.Contains(stderr.String(), "pvc-mongo-local") {
		t.Error("the warning landed on stderr, not stdout — sudoStep would silently discard it on the success path this script always takes")
	}
}

// TestRemoveNodesScript pins RemoveNodes' full sequence and ordering: drain
// (cordon + KubeVirt check + evict) -> node-local-storage warning check ->
// Ceph-OSD rebalance check -> delete from the API -> kubeadm reset. Order
// matters: reset must never run before the drain/rebalance checks that are
// supposed to make it safe.
func TestRemoveNodesScript(t *testing.T) {
	var buf bytes.Buffer
	d, boot, targets := nodeLifecycleTestDeployer(&buf)
	if _, err := d.RemoveNodes(boot, targets, false); err != nil {
		t.Fatalf("RemoveNodes: %v", err)
	}
	out := buf.String()
	steps := []string{
		"kubectl cordon worker-1",             // drainNode
		"virtualmachineinstances.kubevirt.io", // migrateVMs
		"kubectl drain worker-1",              // drainNode
		"nodeAffinity",                        // warnLocalStorage
		"get ns rook-ceph",                    // waitForCephRebalance's namespace-existence gate
		"kubectl delete node worker-1",        // API delete
		"kubeadm reset",                       // resetScript, on the target itself
		"ensure node object removed worker-1", // final unconditional cleanup
	}
	// waitForCephRebalance's OWN OSD query ("rook-ceph-osd") never appears
	// here: like migrateVMs' "is KubeVirt installed" probe, its "does the
	// rook-ceph namespace exist" probe always reads back empty under
	// --dry-run (DryRun's SSH layer never actually connects), so the Go-level
	// branch always takes the "no Ceph installed" early return before ever
	// reaching the OSD query — this is the SAME documented DryRun blind spot
	// as migrateVMs, not a new gap. A real cluster still runs the query for
	// real; a script-content test for it would need the same "call the
	// script-building logic directly, bypassing the live Deployer" approach
	// migrateVMsScript's own tests use.
	positions := make([]int, len(steps))
	for i, want := range steps {
		pos := strings.Index(out, want)
		if pos == -1 {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
		positions[i] = pos
	}
	for i := 1; i < len(positions); i++ {
		if positions[i] < positions[i-1] {
			t.Errorf("step %q ran before %q, wrong order:\n%s", steps[i], steps[i-1], out)
		}
	}
}

// TestRemoveNodesRemovesEtcdMemberForMaster pins the fix for a real bug found
// live 2026-08-16: removing a master left its etcd raft membership orphaned
// forever (kubeadm reset only wipes the departing node's OWN local etcd data,
// never tells the surviving members to drop it) — `etcdctl member list` kept
// showing the removed, unreachable master as a full voting member, silently
// skewing quorum arithmetic for the life of the cluster. Asserts the new
// `etcdctl member remove` step runs, matches the target by its peer URL, is
// driven from BOOT's etcd pod (not the departing node's, which won't exist by
// the time this matters), and lands strictly between the API delete and the
// target's own kubeadm reset.
func TestRemoveNodesRemovesEtcdMemberForMaster(t *testing.T) {
	var buf bytes.Buffer
	boot := model.Node{Name: "master-1", MgmtIP: "10.0.0.1", NodeIP: "10.0.0.1", Role: model.RoleMaster}
	target := model.Node{Name: "master-2", MgmtIP: "10.0.0.2", NodeIP: "10.0.0.2", Role: model.RoleMaster}
	run := runner.New(&model.Config{DryRun: true})
	run.Log = &buf
	d := &Deployer{
		Cfg: &model.Config{Masters: []model.Node{boot, target}},
		Run: run,
		Log: &buf,
	}
	if _, err := d.RemoveNodes(boot, []model.Node{target}, false); err != nil {
		t.Fatalf("RemoveNodes: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"remove etcd member for master-2",
		"https://10.0.0.2:2380", // the peer URL used to match master-2's member entry
		`member remove "$MEMBER_ID"`,
		`$4==peer {print $1}`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "grep master-2") {
		t.Errorf("member selection must not grep by node name:\n%s", out)
	}
	del := strings.Index(out, "kubectl delete node master-2")
	etcd := strings.Index(out, "remove etcd member for master-2")
	reset := strings.Index(out, "kubeadm reset")
	if del == -1 || etcd == -1 || reset == -1 {
		t.Fatalf("could not locate all three steps in:\n%s", out)
	}
	// etcd-member-remove now runs FIRST, gating the destructive steps after
	// it (Copilot review, 2026-08-17): resetting/API-deleting a master whose
	// etcd membership couldn't be confirmed removed would leave the
	// surviving cluster with a stale voting member while everything else
	// LOOKS cleanly gone — the old order (API-delete, then etcd-member-remove,
	// then reset) had no way to stop mid-pipeline on that specific failure.
	if !(etcd < del && del < reset) {
		t.Errorf("wrong order: want etcd-member-remove < API-delete < kubeadm-reset, got positions %d, %d, %d", etcd, del, reset)
	}
	// the etcd member remove step must run FROM boot (the surviving master, at
	// 10.0.0.1), not from the departing node itself (10.0.0.2) — its own etcd
	// pod won't exist by the time this matters.
	if !strings.Contains(out, "10.0.0.1: ETCD_POD=") {
		t.Error("expected the etcd member remove step to be driven from boot (10.0.0.1), not the departing node")
	}
	if strings.Contains(out, "10.0.0.2: ETCD_POD=") {
		t.Error("etcd member remove step must not run on the departing node itself")
	}
}

// TestRemoveNodesSkipsEtcdMemberForWorker: workers don't run etcd, so
// removing one must never attempt an etcdctl member remove at all.
func TestRemoveNodesSkipsEtcdMemberForWorker(t *testing.T) {
	var buf bytes.Buffer
	d, boot, targets := nodeLifecycleTestDeployer(&buf)
	if _, err := d.RemoveNodes(boot, targets, false); err != nil {
		t.Fatalf("RemoveNodes: %v", err)
	}
	if out := buf.String(); strings.Contains(out, "etcdctl member") {
		t.Errorf("worker removal must not touch etcd membership:\n%s", out)
	}
}

// TestRemoveNodesRejectsEmptyTargets: calling RemoveNodes with no targets at
// all is a caller bug, not a silent no-op.
func TestRemoveNodesRejectsEmptyTargets(t *testing.T) {
	var buf bytes.Buffer
	d, boot, _ := nodeLifecycleTestDeployer(&buf)
	if _, err := d.RemoveNodes(boot, nil, false); err == nil {
		t.Fatal("expected an error when RemoveNodes is given zero targets")
	}
}

// runDanglingAdmissionWebhookCheck runs the real production constant against
// a fake kubectl on PATH (vwc/mwc are the fake `get validatingwebhook.../
// mutatingwebhook... -o jsonpath=...` output; existingSvcs are "ns/name"
// pairs the fake `get svc` treats as found) and reports whether it refused.
func runDanglingAdmissionWebhookCheck(t *testing.T, vwc, mwc string, existingSvcs []string) (refused bool, stderr string) {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		`if [ "$1" = "get" ] && [ "$2" = "validatingwebhookconfigurations" ]; then printf '%s' "$FAKE_VWC"; exit 0; fi` + "\n" +
		`if [ "$1" = "get" ] && [ "$2" = "mutatingwebhookconfigurations" ]; then printf '%s' "$FAKE_MWC"; exit 0; fi` + "\n" +
		`if [ "$1" = "get" ] && [ "$2" = "svc" ]; then ns="$4"; name="$5"; case "$FAKE_SVCS" in *" $ns/$name "*) printf 'service/%s' "$name" ;; esac; exit 0; fi` + "\n" +
		`exit 1` + "\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_VWC", vwc)
	t.Setenv("FAKE_MWC", mwc)
	t.Setenv("FAKE_SVCS", " "+strings.Join(existingSvcs, " ")+" ")

	cmd := exec.Command("bash", "-c", danglingAdmissionWebhookCheck)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	err := cmd.Run()
	return err != nil, stderrBuf.String()
}

// TestDanglingAdmissionWebhookCheckCatchesMissingService: NGCO-534 — this is
// the exact reported failure mode: longhorn's ValidatingWebhookConfiguration
// survived its own uninstall, but longhorn-admission-webhook (the Service it
// points at) didn't, and every later node-labeling patch was refused deep
// inside kubeadm.
func TestDanglingAdmissionWebhookCheckCatchesMissingService(t *testing.T) {
	refused, stderr := runDanglingAdmissionWebhookCheck(t,
		"longhorn-webhook|validator.longhorn.io=longhorn-system/longhorn-admission-webhook \n", "", nil)
	if !refused {
		t.Fatal("expected the check to refuse when the webhook's backing Service is missing")
	}
	if !strings.Contains(stderr, "longhorn-system/longhorn-admission-webhook") {
		t.Errorf("expected the error to name the missing service, got: %s", stderr)
	}
	if !strings.Contains(stderr, "longhorn-webhook") {
		t.Errorf("expected the error to name the WEBHOOK CONFIG itself (not just its Service), so the operator knows what to delete, got: %s", stderr)
	}
	if !strings.Contains(stderr, "validator.longhorn.io") {
		t.Errorf("expected the error to name the SPECIFIC webhook entry (a config can hold several), got: %s", stderr)
	}
}

// TestDanglingAdmissionWebhookCheckPassesWhenServiceExists: a webhook whose
// Service is genuinely present must not be flagged.
func TestDanglingAdmissionWebhookCheckPassesWhenServiceExists(t *testing.T) {
	refused, stderr := runDanglingAdmissionWebhookCheck(t,
		"longhorn-webhook|validator.longhorn.io=longhorn-system/longhorn-admission-webhook \n", "",
		[]string{"longhorn-system/longhorn-admission-webhook"})
	if refused {
		t.Errorf("expected no refusal when the Service exists, got: %s", stderr)
	}
}

// TestDanglingAdmissionWebhookCheckIgnoresURLBasedWebhooks: a webhook
// configured via clientConfig.url (no in-cluster Service at all) renders as
// bare "/" through the jsonpath range — must be skipped, not treated as a
// missing service named "".
func TestDanglingAdmissionWebhookCheckIgnoresURLBasedWebhooks(t *testing.T) {
	refused, stderr := runDanglingAdmissionWebhookCheck(t, "url-based-webhook|some.webhook.name=/ \n", "", nil)
	if refused {
		t.Errorf("expected a URL-based webhook (no service) to be skipped, got: %s", stderr)
	}
}

// TestDanglingAdmissionWebhookCheckCoversMutatingToo: the same failure mode
// applies to MutatingWebhookConfiguration, not just Validating.
func TestDanglingAdmissionWebhookCheckCoversMutatingToo(t *testing.T) {
	refused, stderr := runDanglingAdmissionWebhookCheck(t, "", "some-mutator|mutator.example.io=some-ns/some-svc \n", nil)
	if !refused {
		t.Error("expected a dangling MutatingWebhookConfiguration to be caught too")
	}
	if !strings.Contains(stderr, "some-ns/some-svc") || !strings.Contains(stderr, "some-mutator") {
		t.Errorf("expected the error to name both the missing service and the webhook config, got: %s", stderr)
	}
}

// TestDanglingAdmissionWebhookCheckNamesEachConfigOnMultipleDangling: with
// several webhook configs registered, the diagnostic must let the operator
// tell which specific one(s) to remove, not just report generic Service
// paths they can't map back to a config (Copilot review).
func TestDanglingAdmissionWebhookCheckNamesEachConfigOnMultipleDangling(t *testing.T) {
	vwc := "cfg-a|validator.a.io=longhorn-system/svc-a-missing \ncfg-b|validator.b.io=kube-system/kube-dns \n"
	refused, stderr := runDanglingAdmissionWebhookCheck(t, vwc, "", []string{"kube-system/kube-dns"})
	if !refused {
		t.Fatal("expected a refusal since cfg-a's Service is missing")
	}
	if !strings.Contains(stderr, "cfg-a") {
		t.Errorf("expected the dangling cfg-a to be named, got: %s", stderr)
	}
	if strings.Contains(stderr, "cfg-b") {
		t.Errorf("cfg-b's Service exists -- it must not be named as dangling, got: %s", stderr)
	}
}

// TestDanglingAdmissionWebhookCheckNamesTheSpecificEntryInAMixedConfig: NGCO-534
// (Copilot review) — a single config can hold multiple independent webhook
// entries; the diagnostic must name the ONE that's actually dangling, not
// just the config, since deleting the whole object (per the old advice)
// would also remove a healthy, unrelated entry.
func TestDanglingAdmissionWebhookCheckNamesTheSpecificEntryInAMixedConfig(t *testing.T) {
	vwc := "mixed-cfg|validator.longhorn.io=longhorn-system/svc-missing validator.other.io=kube-system/kube-dns \n"
	refused, stderr := runDanglingAdmissionWebhookCheck(t, vwc, "", []string{"kube-system/kube-dns"})
	if !refused {
		t.Fatal("expected a refusal since one entry's Service is missing")
	}
	if !strings.Contains(stderr, "validator.longhorn.io") {
		t.Errorf("expected the dangling entry validator.longhorn.io to be named, got: %s", stderr)
	}
	if strings.Contains(stderr, "validator.other.io") {
		t.Errorf("validator.other.io's Service exists -- it must not be named as dangling, got: %s", stderr)
	}
}

// TestDanglingAdmissionWebhookCheckPassesWithNoWebhooks: the common case
// (nothing registered) must not false-positive.
func TestDanglingAdmissionWebhookCheckPassesWithNoWebhooks(t *testing.T) {
	refused, stderr := runDanglingAdmissionWebhookCheck(t, "", "", nil)
	if refused {
		t.Errorf("expected no refusal with zero webhook configs, got: %s", stderr)
	}
}

// failurePolicy: Ignore can't block anything even with a missing Service (rakeshkotian_coredge review).
func TestDanglingAdmissionWebhookCheckSkipsIgnoreFailurePolicy(t *testing.T) {
	refused, stderr := runDanglingAdmissionWebhookCheck(t,
		"kubevirt-webhook|virt.kubevirt.io=kubevirt/virt-api@Ignore \n", "", nil)
	if refused {
		t.Errorf("expected a failurePolicy: Ignore webhook to be skipped even with a missing Service, got: %s", stderr)
	}
}

// An empty failurePolicy defaults to Fail per the API and must still block.
func TestDanglingAdmissionWebhookCheckTreatsEmptyFailurePolicyAsBlocking(t *testing.T) {
	refused, _ := runDanglingAdmissionWebhookCheck(t,
		"longhorn-webhook|validator.longhorn.io=longhorn-system/longhorn-admission-webhook@ \n", "", nil)
	if !refused {
		t.Error("expected an empty failurePolicy to still count as blocking")
	}
}

// TestDanglingAdmissionWebhookCheckAbortsOnQueryFailure: NGCO-534 (Copilot
// review) — a `kubectl get` failure (RBAC, API timeout) was previously
// swallowed by `2>/dev/null | sort -u`, which discards kubectl's own exit
// code and leaves the loop with zero targets -- silently reporting "clean"
// when the check actually couldn't verify anything. Must abort instead.
func TestDanglingAdmissionWebhookCheckAbortsOnQueryFailure(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		`if [ "$1" = "get" ] && [ "$2" = "validatingwebhookconfigurations" ]; then echo "Error from server (Forbidden): webhookconfigurations.admissionregistration.k8s.io is forbidden" >&2; exit 1; fi` + "\n" +
		`exit 1` + "\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	cmd := exec.Command("bash", "-c", danglingAdmissionWebhookCheck)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	err := cmd.Run()
	if err == nil {
		t.Fatalf("expected the check to abort when it cannot list webhook configs, got no error; stderr: %s", stderrBuf.String())
	}
	if !strings.Contains(stderrBuf.String(), "unable to list") {
		t.Errorf("expected the error to explain the query itself failed (not just report 'clean'), got: %s", stderrBuf.String())
	}
}

// TestDanglingAdmissionWebhookCheckAbortsOnServiceQueryFailure: NGCO-534
// (Copilot review) — a Service lookup that fails for a reason OTHER than
// genuine NotFound (API timeout, auth failure) was being treated as
// "Service missing" and told the operator to delete a webhook that's
// actually fine. Must abort instead of reporting a false dangling webhook.
func TestDanglingAdmissionWebhookCheckAbortsOnServiceQueryFailure(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		`if [ "$1" = "get" ] && [ "$2" = "validatingwebhookconfigurations" ]; then printf 'longhorn-webhook|longhorn-system/longhorn-admission-webhook \n'; exit 0; fi` + "\n" +
		`if [ "$1" = "get" ] && [ "$2" = "mutatingwebhookconfigurations" ]; then exit 0; fi` + "\n" +
		`if [ "$1" = "get" ] && [ "$2" = "svc" ]; then echo "Unable to connect to the server: dial tcp: i/o timeout" >&2; exit 1; fi` + "\n" +
		`exit 1` + "\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	cmd := exec.Command("bash", "-c", danglingAdmissionWebhookCheck)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	err := cmd.Run()
	if err == nil {
		t.Fatalf("expected the check to abort when it cannot verify the Service, got no error; stderr: %s", stderrBuf.String())
	}
	out := stderrBuf.String()
	if !strings.Contains(out, "unable to check Service") {
		t.Errorf("expected the error to explain the Service query itself failed, got: %s", out)
	}
	if strings.Contains(out, "dangling admission webhook") {
		t.Errorf("a Service query failure must not be reported as a dangling webhook (that tells the operator to delete valid config), got: %s", out)
	}
}

// TestWithPreservedPasswordRestoresAfterClearing: NGCO-534 (Copilot review)
// — EnsureKeyAuth clears Runner.Password on success (internal/runner/
// keybootstrap.go), so AddNodes' boot-only preflight bootstrap was silently
// consuming the password before the wider bootstrap that actually needs it
// for the new candidate node(s). withPreservedPassword must restore it
// regardless of what fn did to it.
func TestWithPreservedPasswordRestoresAfterClearing(t *testing.T) {
	r := &runner.Runner{Password: "secret"}
	err := WithPreservedPassword(r, func() error {
		r.Password = "" // simulates EnsureKeyAuth's own clearing on success
		return nil
	})
	if err != nil {
		t.Fatalf("withPreservedPassword: %v", err)
	}
	if r.Password != "secret" {
		t.Errorf("expected Password restored to %q, got %q", "secret", r.Password)
	}
}

// TestWithPreservedPasswordRestoresEvenOnError: a failing fn must not leave
// the password cleared either -- the caller may want to retry or the error
// path may still need it.
func TestWithPreservedPasswordRestoresEvenOnError(t *testing.T) {
	r := &runner.Runner{Password: "secret"}
	err := WithPreservedPassword(r, func() error {
		r.Password = ""
		return errors.New("boom")
	})
	if err == nil {
		t.Fatal("expected the error from fn to propagate")
	}
	if r.Password != "secret" {
		t.Errorf("expected Password restored to %q even on error, got %q", "secret", r.Password)
	}
}
