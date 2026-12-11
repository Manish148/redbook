package deploy

// Rolling, resumable Kubernetes upgrade for BYOH clusters — the day-2 half of
// the offline distribution story. Reuses the exact
// plumbing a fresh deploy uses: fetchBundle pulls the TARGET version's signed
// BYOH bundle, baselineBYOHNode installs its kubeadm/kubelet/kubectl (+
// containerd) on a node, and the same state file checkpoints every phase and
// every worker so an interrupted run resumes where it stopped.
//
//	upgrade-validate -> etcd-backup -> control-plane-upgrade ->
//	workers-canary -> workers-upgrade -> post-validate
//
// Control-plane masters go serially (boot master first, `kubeadm upgrade
// apply`; the rest `kubeadm upgrade node`). Workers roll one at a time behind
// a cordon+drain, canary first: after the canary worker(s) the run PAUSES so
// the operator can inspect, then re-running the same command continues.

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/bundle"
	"github.com/coredgeio/ckpctl/internal/model"
)

// NOTE: onNodeKubectl (PATH + explicit KUBECONFIG) is defined in discovery.go.
// It arrived on main in #62 for the node-lifecycle work, whose author hit the
// same fallback from the other side: on a host with no root kubeconfig kubectl
// drops to client-go's legacy default and fails with
// "dial tcp 127.0.0.1:8080: connect: connection refused".
//
// NGCO-410 is the same fault with a louder symptom — on a CKP master port 8080
// is our own offline package repo, so instead of connection-refused kubectl
// got a 404 from a plain file server and reported it as an API-discovery
// error. Two people finding this independently is the argument for the guard
// test below rather than fixing call sites one at a time.

// Upgrade phase names, in execution order (kept in UpgradeState.Completed,
// separate from the deploy checkpoint so the two never collide).
const (
	UpPhaseValidate     = "upgrade-validate"
	UpPhaseEtcdBackup   = "etcd-backup"
	UpPhaseControlPlane = "control-plane-upgrade"
	UpPhaseCanary       = "workers-canary"
	UpPhaseWorkers      = "workers-upgrade"
	UpPhasePost         = "post-validate"
)

// UpgradeOrder is the canonical upgrade phase sequence.
var UpgradeOrder = []string{
	UpPhaseValidate,
	UpPhaseEtcdBackup,
	UpPhaseControlPlane,
	UpPhaseCanary,
	UpPhaseWorkers,
	UpPhasePost,
}

// ValidUpgradePhase reports whether name is a known upgrade phase.
func ValidUpgradePhase(name string) bool {
	for _, p := range UpgradeOrder {
		if p == name {
			return true
		}
	}
	return false
}

// UpgradeState is the in-flight upgrade checkpoint, stored inside the deploy
// state file. Cleared (moved to UpgradeHistory) when the upgrade completes.
type UpgradeState struct {
	From       string          `json:"from"`
	To         string          `json:"to"`
	Completed  map[string]bool `json:"completed"`
	NodesDone  map[string]bool `json:"nodes_done,omitempty"` // nodes (masters + workers) already upgraded
	BackupPath string          `json:"backup_path,omitempty"`
	Rollback   bool            `json:"rollback,omitempty"` // this in-flight roll IS a rollback
	StartedAt  string          `json:"started_at"`
	UpdatedAt  string          `json:"updated_at,omitempty"`
}

// UpgradeRecord is one finished upgrade, appended to State.UpgradeHistory and
// served by `ckpctl upgrade history`.
type UpgradeRecord struct {
	From       string `json:"from"`
	To         string `json:"to"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
	Result     string `json:"result"` // completed | failed:<phase>
	BackupPath string `json:"backup_path,omitempty"`
}

// UpgradeOptions tune the roll.
type UpgradeOptions struct {
	Target         string // required: target k8s version (e.g. 1.35.6)
	Canary         string // worker name/IP or a count; "" = first worker
	NoCanary       bool   // skip the canary pause (fully unattended)
	DrainTimeout   time.Duration
	PauseAfter     string // stop cleanly after this phase
	SkipEtcdBackup bool
	SkipValidation bool
	From           string // force re-run from this phase

	// Rollback flips the roll's direction: Target is the version to go BACK
	// to (the previous version). Same phases and per-node flow, with the skew
	// check reversed, no new etcd backup (the forward upgrade's anchor is the
	// point of this), and no canary. The result is recorded as "rolled-back".
	Rollback bool
}

// errUpgradePaused is the internal clean-stop signal (canary pause /
// --pause-after). It surfaces as a normal exit, not a failure.
var errUpgradePaused = fmt.Errorf("upgrade paused")

// Upgrade runs the phased rolling upgrade to opt.Target.
func (d *Deployer) Upgrade(opt UpgradeOptions) error {
	if !d.Cfg.BYOH {
		return fmt.Errorf("upgrade currently supports BYOH clusters only (deployed with --byoh)")
	}
	target, err := model.ParseK8sVersion(opt.Target)
	if err != nil {
		return fmt.Errorf("invalid target --k8s-version: %w", err)
	}
	if opt.DrainTimeout <= 0 {
		opt.DrainTimeout = 5 * time.Minute
	}
	if err := d.Run.EnsureKeyAuth(d.Cfg.AllNodes()); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	boot, ok := d.Cfg.Bootstrap()
	if !ok {
		return fmt.Errorf("no master in the inventory (run from the deploy folder, or pass --masters)")
	}

	// The bundle machinery keys on d.k8s: from here on every fetchBundle /
	// baselineBYOHNode call operates on the TARGET version's artifacts.
	d.k8s = target
	d.Cfg.K8sVersion = strings.TrimPrefix(target.String(), "v")

	// Refuse a no-op (or an unsupported hop) before a checkpoint is created, the
	// banner is printed, or the phase machinery starts. That is what this saves.
	//
	// It does NOT save the per-node sudo sweep: inside upgradeValidate the
	// version check already runs before that loop and returns on a refusal, so
	// the sweep is never reached either way. (Both changes landed together in
	// #74; the reordering is the half that fixed NGCO-405.)
	//
	// Cost of reaching here: liveClusterVersion SSHes to `boot` only.
	// EnsureKeyAuth above is a no-op unless --ssh-password was supplied; with a
	// password it probes every node and may install keys before this gate can
	// refuse. Moving the gate above it would not help — the version read needs
	// SSH to boot, so it would just fail and the gate would silently skip.
	//
	// A failure to READ the version is not fatal: the cluster may be
	// mid-recovery, and upgradeValidate reports that case with a better error.
	//
	// Fresh runs only. On a RESUME the phase checkpoint decides what still needs
	// doing, and the cluster may legitimately already be at the target with only
	// post-validate outstanding — liveClusterVersion reports the LOWEST version
	// across nodes, so that reads as current == target. Gating a resume on it
	// would strand a nearly finished upgrade with no way to complete it.
	//
	// And --skip-validation MUST bypass it: that flag is the documented escape
	// hatch, the skew test used to live only in upgradeValidate which the flag
	// skips, and adding it here without the flag quietly closed the hatch
	// (opencode review).
	if d.State.Upgrade == nil && !d.Run.DryRun && !opt.SkipValidation {
		if current, highest, err := d.liveClusterVersion(boot); err == nil {
			if err := checkVersionSkew(current, highest, target, opt.Rollback); err != nil {
				return err
			}
		}
	} else if opt.SkipValidation {
		d.logf("    --skip-validation: not checking version skew before the roll")
	}

	// Init or resume the upgrade checkpoint.
	up := d.State.Upgrade
	if up != nil && up.To != target.String() {
		if !opt.Rollback {
			return fmt.Errorf("an upgrade to %s is already in flight (started %s) — finish it, run `ckpctl upgrade rollback`, or clear the `upgrade` section from the state file to abandon it", up.To, up.StartedAt)
		}
		// Rolling back an in-flight upgrade: record the abandoned attempt,
		// then start the rollback checkpoint fresh.
		d.State.UpgradeHistory = append(d.State.UpgradeHistory, UpgradeRecord{
			From: up.From, To: up.To, StartedAt: up.StartedAt,
			FinishedAt: nowStamp(), Result: "abandoned:rollback", BackupPath: up.BackupPath,
		})
		d.State.Upgrade, up = nil, nil
	}
	if up == nil {
		up = &UpgradeState{To: target.String(), Rollback: opt.Rollback, Completed: map[string]bool{}, NodesDone: map[string]bool{}, StartedAt: nowStamp()}
		d.State.Upgrade = up
	}
	// Both maps are written below, and a hand-edited or partial state file can
	// carry the section with either key missing — a write to a nil map panics
	// (Copilot review).
	if up.Completed == nil {
		up.Completed = map[string]bool{}
	}
	if up.NodesDone == nil {
		up.NodesDone = map[string]bool{}
	}
	if opt.From != "" && !ValidUpgradePhase(opt.From) {
		return fmt.Errorf("invalid --from %q; upgrade phases: %s", opt.From, strings.Join(UpgradeOrder, ", "))
	}
	// A bad --canary selector must fail HERE, before any phase runs — caught
	// only at the workers-canary phase it would abort the run with the masters
	// already rolled to the new version.
	if !opt.NoCanary && !opt.Rollback {
		if _, err := pickCanaries(d.Cfg.Workers, opt.Canary); err != nil {
			return err
		}
	}

	verb := "UPGRADE"
	if opt.Rollback {
		verb = "ROLLBACK"
	}
	if d.Run.DryRun {
		d.logf("=== %s (dry-run) — no changes will be made ===", verb)
	} else {
		d.logf("=== %s -> %s ===", verb, target)
	}

	phases := []struct {
		name string
		fn   func(model.Node, model.K8sVer, *UpgradeOptions) error
	}{
		{UpPhaseValidate, d.upgradeValidate},
		{UpPhaseEtcdBackup, d.upgradeEtcdBackup},
		{UpPhaseControlPlane, d.upgradeControlPlane},
		{UpPhaseCanary, d.upgradeCanary},
		{UpPhaseWorkers, d.upgradeWorkers},
		{UpPhasePost, d.upgradePostValidate},
	}
	forcing := false
	for _, p := range phases {
		if opt.From == p.name {
			forcing = true
			// Clearing the phase checkpoint is not enough: the per-node
			// NodesDone map is consulted inside the control-plane and worker
			// phases, so a forced re-run skipped exactly the nodes it was
			// invoked to redo. Drop the node marks for the phases being
			// forced, which is what "force a re-run from here" means
			// (Rakesh review).
			switch p.name {
			case UpPhaseControlPlane:
				d.clearNodesDone(d.Cfg.Masters)
				d.clearNodesDone(d.Cfg.Workers)
			case UpPhaseCanary, UpPhaseWorkers:
				d.clearNodesDone(d.Cfg.Workers)
			}
		}
		skipped := true
		switch {
		case up.Completed[p.name] && !forcing:
			d.logf("--- phase %-22s [skip] (done)", p.name)
		case p.name == UpPhaseValidate && opt.SkipValidation:
			d.logf("--- phase %-22s [skip] (--skip-validation)", p.name)
			// From is normally set inside upgradeValidate. Skipping the phase
			// wholesale left it empty, so the history record carried a blank
			// From and a later bare `upgrade rollback` resolved against some
			// other run's version. --skip-validation is meant to bypass the
			// GATE, not to lose the rollback anchor (Rakesh review).
			if strings.TrimSpace(up.From) == "" {
				if cur, _, err := d.liveClusterVersion(boot); err != nil {
					d.logf("    WARN: could not read the running version for the rollback anchor: %v", err)
				} else {
					up.From = cur.String()
					d.logf("    recorded current version %s as the rollback anchor", up.From)
				}
			}
			up.Completed[p.name] = true
		case p.name == UpPhaseEtcdBackup && opt.SkipEtcdBackup:
			d.logf("--- phase %-22s [skip] (--skip-etcd-backup)", p.name)
			up.Completed[p.name] = true
		// A rollback takes no NEW etcd backup (restoring to the forward
		// upgrade's anchor is the whole point) and needs no canary.
		case opt.Rollback && (p.name == UpPhaseEtcdBackup || p.name == UpPhaseCanary):
			d.logf("--- phase %-22s [skip] (rollback)", p.name)
			up.Completed[p.name] = true
		default:
			skipped = false
		}
		if skipped {
			// --pause-after must stop here even when the phase did not run:
			// on a RESUMED run the named phase is usually already complete, and
			// an operator asking to stop after it means "do not go past it".
			// Falling through instead silently rolled the control plane (hit
			// live: `--pause-after etcd-backup` on a resume ran the whole
			// upgrade).
			if opt.PauseAfter == p.name {
				_ = d.saveState()
				d.logf("=== %s PAUSED after %s (--pause-after) — re-run the same command to continue ===", verb, p.name)
				return nil
			}
			continue
		}
		d.logf("--- phase %-22s [run]", p.name)
		start := time.Now()
		if err := p.fn(boot, target, &opt); err != nil {
			if err == errUpgradePaused {
				// The pause is intentional and the phase's work IS done — mark it
				// complete so the resume continues FORWARD. (Hit live: an unmarked
				// canary re-drained and re-upgraded the same worker on every
				// resume, pausing again each time.)
				up.Completed[p.name] = true
				up.UpdatedAt = nowStamp()
				_ = d.saveState()
				d.logf("=== %s PAUSED after %s — inspect, then re-run the same command to continue ===", verb, p.name)
				return nil
			}
			// A run rejected by VALIDATE touched nothing, so it is not an
			// upgrade that happened — it is a request that was refused. Do NOT
			// write it to the history: RollbackTarget resolves the rollback
			// anchor by walking history backwards for the most recent `from`,
			// so a refused same-version attempt records from == to and then
			// becomes the rollback target. Hit live: a completed
			// v1.35.1 -> v1.35.6 upgrade followed by two rejected re-runs left
			// `ckpctl upgrade rollback` aiming at v1.35.6 — the version the
			// cluster was already on — with "nothing to roll back to", while a
			// valid v1.35.1 anchor sat one record earlier.
			// One predicate, evaluated once: the same condition was previously
			// written twice — once negated — which is an easy way to edit one
			// and forget the other (Copilot review).
			// "Pristine" means nothing durable exists yet: no node upgraded AND
			// no etcd snapshot taken. NodesDone alone is not enough — a resumed
			// run that already completed etcd-backup still has an empty
			// NodesDone, so a forced validate failure would discard the
			// recorded BackupPath while a real snapshot sits on disk, throwing
			// away the rollback anchor (Copilot review). A run holding a
			// snapshot has done work worth remembering.
			refusedBeforeAnyWork := p.name == UpPhaseValidate &&
				len(up.NodesDone) == 0 &&
				strings.TrimSpace(up.BackupPath) == ""
			if refusedBeforeAnyWork {
				// Nothing was touched, so also clear the in-flight section or
				// it wedges the next attempt (hit live: a rejected
				// same-version target left "upgrade to X in flight", and every
				// later run — even with a correct target — errored with
				// "already in flight" until the operator hand-edited the state
				// file).
				d.State.Upgrade = nil
				_ = d.saveState()
			} else {
				// Any later phase DID do work: record it, and keep the
				// in-flight section because the resume needs it.
				_ = d.recordUpgradeResult("failed:" + p.name) // already failing; the phase error is what matters
			}
			return fmt.Errorf("phase %s failed: %w", p.name, err)
		}
		up.Completed[p.name] = true
		up.UpdatedAt = nowStamp()
		if err := d.saveState(); err != nil {
			return fmt.Errorf("save state after %s: %w", p.name, err)
		}
		d.logf("    phase %-22s done (%s)", p.name, time.Since(start).Round(time.Millisecond))
		if opt.PauseAfter == p.name {
			d.logf("=== %s PAUSED after %s (--pause-after) — re-run the same command to continue ===", verb, p.name)
			return nil
		}
	}
	return nil
}

// recordUpgradeResult appends the history record and, on completion, clears
// the in-flight section + bumps the state's cluster version.
func (d *Deployer) recordUpgradeResult(result string) error {
	up := d.State.Upgrade
	if up == nil {
		return nil
	}
	d.State.UpgradeHistory = append(d.State.UpgradeHistory, UpgradeRecord{
		From: up.From, To: up.To, StartedAt: up.StartedAt,
		FinishedAt: nowStamp(), Result: result, BackupPath: up.BackupPath,
	})
	if result == "completed" || result == "rolled-back" {
		d.State.K8sVersion = strings.TrimPrefix(up.To, "v")
		if d.State.Config != nil {
			d.State.Config.K8sVersion = d.State.K8sVersion
		}
		d.State.Upgrade = nil
	}
	// The save error is RETURNED, not discarded. finishUpgrade tells the operator
	// the roll "is recorded"; if the write failed — a full disk is the obvious
	// case — that claim is false and the on-disk state stays in flight, which is
	// the very trap finishUpgrade exists to avoid (Copilot review).
	return d.saveState()
}

// RollbackTarget returns the version a rollback would go back to: the From of
// the in-flight upgrade if one exists, else the From of the last recorded run.
func RollbackTarget(path string) (string, error) {
	st, err := loadState(path)
	if err != nil {
		return "", err
	}
	if st.Upgrade != nil {
		// An in-flight ROLLBACK resumes toward its own target; an in-flight
		// forward upgrade rolls back to where it came from. (Hit live: resuming
		// a paused rollback picked From — the version being rolled AWAY from.)
		if st.Upgrade.Rollback && strings.TrimSpace(st.Upgrade.To) != "" {
			return st.Upgrade.To, nil
		}
		if strings.TrimSpace(st.Upgrade.From) != "" {
			return st.Upgrade.From, nil
		}
	}
	for i := len(st.UpgradeHistory) - 1; i >= 0; i-- {
		r := st.UpgradeHistory[i]
		// The most recent operation being a rollback means the cluster is
		// already back where it came from (hit live: a second bare rollback
		// re-targeted the version just rolled away from).
		if r.Result == "rolled-back" {
			return "", fmt.Errorf("the last recorded operation already rolled back to %s — nothing further to roll back to (pass --k8s-version <version> to force a target)", r.To)
		}
		// Skip no-op records (from == to). Nothing moved, so they carry no
		// rollback anchor — and a state file written by an older ckpctl may
		// already contain them from refused attempts.
		if strings.TrimSpace(r.From) != "" && r.From != r.To {
			return r.From, nil
		}
	}
	return "", fmt.Errorf("no upgrade recorded in %s — nothing to roll back to (pass --k8s-version <previous> explicitly)", path)
}

// ---- phase: upgrade-validate ----

func (d *Deployer) upgradeValidate(boot model.Node, target model.K8sVer, opt *UpgradeOptions) error {
	if d.Run.DryRun {
		d.logf("    (dry-run) would check: nodes Ready, version skew to %s, bundle availability, etcd health, disk space", target)
		return nil
	}
	// Version first: it is one read-only query against the boot master, and it
	// is the check most likely to say no. Sweeping every node for sudo before
	// establishing that the upgrade is even valid burned six SSH round trips on
	// a no-op (NGCO-405).
	current, highest, err := d.liveClusterVersion(boot)
	if err != nil {
		return err
	}
	up := d.State.Upgrade
	up.From = current.String()

	if err := checkVersionSkew(current, highest, target, opt.Rollback); err != nil {
		return err
	}

	// Every phase runs privileged steps on EVERY node, so a node whose sudo
	// wants a password must fail HERE — caught only mid-roll, half the control
	// plane is already on the new version (hit live: master-2 lacked NOPASSWD
	// and the run died with master-1 already upgraded). Deploy's validate
	// checks this on every node; the upgrade gate must too.
	var noSudo []string
	for _, n := range d.Cfg.AllNodes() {
		if _, err := d.Run.RunHost(n.MgmtIP, "sudo -n true"); err != nil {
			noSudo = append(noSudo, n.Name)
		}
	}
	if len(noSudo) > 0 {
		return fmt.Errorf("passwordless sudo is not working on: %s — ckpctl runs every privileged step as `sudo bash -c` and does not send a sudo password; add `<user> ALL=(ALL) NOPASSWD: ALL` in /etc/sudoers.d/ckpctl on those node(s)", strings.Join(noSudo, ", "))
	}
	if opt.Rollback {
		d.logf("    current %s -> ROLLBACK to %s", current, target)
	} else {
		d.logf("    current %s -> target %s (%s)", current, target,
			map[bool]string{true: "patch hop", false: "minor hop"}[target.Minor == current.Minor])
	}

	// Target artifacts must exist before anything is touched.
	short := strings.TrimPrefix(target.String(), "v")
	if _, _, pinned := bundle.Lookup(d.Cfg.OS, short); !pinned {
		d.logf("    WARN: %s is not pinned in the embedded bundle manifest — the bundle tag will be derived (v%s); make sure it is published", short, short)
	}
	if _, err := d.fetchBundle(); err != nil {
		// Do NOT claim "not published": fetchBundle fails for an unreachable
		// registry, bad credentials and a malformed reference too, and telling
		// an operator their bundle is missing when the registry is simply down
		// sends them to fix the wrong thing (Copilot review).
		return &Refusal{
			Msg:  fmt.Sprintf("cannot fetch the CKP bundle for %s: %v", target, err),
			Hint: "verify registry connectivity, credentials, TLS settings, and that the version is published",
		}
	}

	// etcd health + disk headroom on the boot master. ETCD_TOTAL is reported
	// alongside the not-ready count and checked against the number of masters:
	// counting only the rows that came BACK treats a missing member as healthy,
	// so a 3-master cluster with one etcd pod absent reported NOTREADY=0, and
	// the roll then restarted another master and took quorum with it. A probe
	// that passes hardest when it can see least (Copilot review).
	out, err := d.sudoCapture(boot, etcdHealthScript())
	if err != nil {
		return fmt.Errorf("etcd/disk probe: %w", err)
	}
	kv := parseKVLines(out)
	wantEtcd := len(d.Cfg.Masters)
	var haveEtcd int
	fmt.Sscanf(kv["ETCD_TOTAL"], "%d", &haveEtcd)
	if haveEtcd == 0 {
		return fmt.Errorf("no etcd pods found in kube-system on %s — cannot confirm etcd is healthy before upgrading (is the API reachable, and is this a stacked-etcd control plane?)", boot.Name)
	}
	if wantEtcd > 0 && haveEtcd < wantEtcd {
		return fmt.Errorf("only %d of %d etcd member pod(s) present (one per master expected) — a missing member means the roll would restart another master and lose quorum; restore the member first, or re-run with --skip-validation if you know better", haveEtcd, wantEtcd)
	}
	if kv["ETCD_NOTREADY"] != "" && kv["ETCD_NOTREADY"] != "0" {
		return fmt.Errorf("%s of %d etcd pod(s) not Running — etcd must be healthy before an upgrade", kv["ETCD_NOTREADY"], haveEtcd)
	}
	if kv["DISK_AVAIL_MB"] != "" {
		var avail int
		fmt.Sscanf(kv["DISK_AVAIL_MB"], "%d", &avail)
		if avail > 0 && avail < 2048 {
			return fmt.Errorf("only %d MB free under /var/lib on %s; need >=2 GB for the etcd backup + new images", avail, boot.Name)
		}
	}

	// kubeadm's own plan, informational (current binary may be older than target).
	if out, err := d.sudoCapture(boot, onNodePATH+"\nkubeadm upgrade plan "+d.kubeadmTarget(target)+" 2>&1 || true"); err == nil {
		d.logf("    kubeadm upgrade plan:\n%s", firstLines(out, 25))
	}
	return nil
}

// etcdBackupScript is the rollback anchor: an etcd snapshot PLUS the control-
// plane config (PKI certs/keys, static-pod manifests, admin.conf) — the demo
// review called out that a bare etcd snapshot is NOT a sufficient backup.
//
// The snapshot must be taken by the etcd pod ON THIS node: it writes into
// that pod's hostPath /var/lib/etcd, and the `mv` below runs on the boot
// master. Selecting items[0] silently worked only while the boot master
// happened to sort first among the etcd pods; on any cluster where it does
// not, the exec lands on another master and the mv fails (Copilot review).
func etcdBackupScript(dir, nodeName string) string {
	return fmt.Sprintf(`%s
set -e
# umask 077 for the WHOLE step: the tarball below carries the cluster CA and
# etcd CA private keys plus admin.conf, and the default umask left it 0644
# inside a 0755 dir — readable by any user with a shell on the master, on a
# product that ships a CIS hardening profile (Rakesh review).
umask 077
mkdir -p %s
ETCD_POD=$(kubectl -n kube-system get pods -l component=etcd --field-selector spec.nodeName=%s -o jsonpath='{.items[0].metadata.name}')
[ -n "$ETCD_POD" ] || { echo "no etcd pod running on %s — is this a control-plane node with a healthy etcd?" >&2; exit 1; }
kubectl -n kube-system exec "$ETCD_POD" -- etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  snapshot save /var/lib/etcd/ckpctl-snapshot.db
mv /var/lib/etcd/ckpctl-snapshot.db %s/etcd-snapshot.db
tar -czf %s/kubernetes-config.tgz -C / etc/kubernetes/pki etc/kubernetes/manifests etc/kubernetes/admin.conf 2>/dev/null
# belt and braces: umask only covers files this step CREATES, and the backup
# root may pre-date it from an older ckpctl.
chmod 700 %s %s 2>/dev/null || true
chmod -R go-rwx %s 2>/dev/null || true
ls -lh %s`, onNodeKubectl, dir, nodeName, nodeName, dir, dir, backupRoot, dir, dir, dir)
}

// checkVersionSkew enforces the Kubernetes upgrade skew rules,
// direction-aware: a forward run must move UP by at most one minor (same-
// version and downgrade targets are rejected — the demo review explicitly
// asked for the same-version gate); a rollback must move DOWN by at most one
// minor (back to the version the cluster came from). Every rejection names
// the versions and the way out, so the operator gets guidance, not just "no".
func checkVersionSkew(current, highest, target model.K8sVer, rollback bool) error {
	uniform := current == highest
	if rollback {
		switch {
		case target.Major != current.Major:
			return &Refusal{
				Msg:  fmt.Sprintf("cannot roll back across a major version (%s -> %s)", current, target),
				Hint: "major-version changes are not supported in either direction",
			}
		case target.Minor == current.Minor && target.Patch == current.Patch && uniform:
			return &NothingToDo{
				Msg:  fmt.Sprintf("every node is already running %s — nothing to roll back", target),
				Hint: "to move forward, use: ckpctl upgrade --k8s-version <newer version>",
			}
		case target.Minor == current.Minor && target.Patch == current.Patch:
			return &Refusal{
				Msg:  fmt.Sprintf("the cluster is not uniform: the oldest node is at %s but others are ahead of it", current),
				Hint: "rollback moves every node to one version; run `kubectl get nodes` and pick a target no newer than the oldest node",
			}
		case target.Minor > current.Minor || (target.Minor == current.Minor && target.Patch > current.Patch):
			return &Refusal{
				Msg:  fmt.Sprintf("%s is newer than the running %s, and rollback only moves backwards", target, current),
				Hint: "to move forward, use: ckpctl upgrade --k8s-version " + strings.TrimPrefix(target.String(), "v"),
			}
		case current.Minor > target.Minor+1:
			return &Refusal{
				Msg:  fmt.Sprintf("cannot roll back %s -> %s in one step (%d minor versions)", current, target, current.Minor-target.Minor),
				Hint: fmt.Sprintf("roll back one minor at a time: go to v%d.%d.x first, then run ckpctl upgrade rollback again", target.Major, current.Minor-1),
			}
		}
		return nil
	}
	switch {
	case target.Major != current.Major:
		return &Refusal{
			Msg:  fmt.Sprintf("cannot upgrade across a major version (%s -> %s)", current, target),
			Hint: "major-version changes are not supported",
		}
	case target.Minor == current.Minor && target.Patch == current.Patch && uniform:
		// A genuine no-op: EVERY node is on the target. Requiring uniformity is
		// the point — min == target alone would exit 0 on a mixed cluster whose
		// requested state was never reached (Copilot review).
		return &NothingToDo{
			Msg:  fmt.Sprintf("every node is already running %s — nothing to upgrade", target),
			Hint: "to go back to an earlier version, use: ckpctl upgrade rollback",
		}
	case target.Minor == current.Minor && target.Patch == current.Patch:
		// Oldest node is on the target, others are ahead. An upgrade cannot move
		// a node backwards, so this request cannot reach the requested state —
		// and calling it "nothing to do" would claim a state we never reached.
		return &Refusal{
			Msg:  fmt.Sprintf("the cluster is not uniform: the oldest node is already at %s and others are ahead of it, so an upgrade to %s cannot reach the requested state", current, target),
			Hint: "run `kubectl get nodes` to see the spread; upgrade to the highest version present, or use `ckpctl upgrade rollback` to bring nodes down",
		}
	case target.Minor < current.Minor || (target.Minor == current.Minor && target.Patch < current.Patch):
		return &Refusal{
			Msg:  fmt.Sprintf("%s is older than the running %s, so this is not an upgrade", target, current),
			Hint: "to move backwards, use: ckpctl upgrade rollback",
		}
	case olderThan(target, highest):
		// The spread case Copilot found: nodes at v1.35.1 and v1.35.6 asked for
		// v1.35.3 passes every check above — it IS newer than the oldest node —
		// and the later phases would then install v1.35.3 everywhere, silently
		// downgrading the v1.35.6 node. An upgrade only moves forward, so the
		// target has to be at least the newest version present.
		return &Refusal{
			Msg: fmt.Sprintf("%s is older than the newest node in the cluster (%s), so upgrading to it would downgrade that node", target, highest),
			Hint: fmt.Sprintf("the cluster spans %s to %s — upgrade to %s or newer, or use `ckpctl upgrade rollback` to bring the ahead node(s) down",
				current, highest, strings.TrimPrefix(highest.String(), "v")),
		}
	case target.Minor > current.Minor+1:
		return &Refusal{
			Msg:  fmt.Sprintf("cannot upgrade %s -> %s in one step (%d minor versions)", current, target, target.Minor-current.Minor),
			Hint: fmt.Sprintf("kubeadm supports one minor per hop — upgrade to v%d.%d.x first, then run ckpctl upgrade again", current.Major, current.Minor+1),
		}
	}
	return nil
}

// kubeadmTarget is the version string handed to `kubeadm upgrade apply`. It
// must be the RELEASE TAG the CKP bundle was built at (e.g. "v1.35.6-rc1"),
// exactly like kubeadm.go uses for kubernetesVersion at init — a bare
// "v1.35.6" resolves to image tags that don't exist in the CKP registry.
// Mirrors the BYOHTag > pinned-manifest-tag > plain-version precedence.
func (d *Deployer) kubeadmTarget(target model.K8sVer) string {
	v := target.String()
	if !d.Cfg.BYOH {
		return v
	}
	if t := strings.TrimSpace(d.Cfg.BYOHTag); t != "" {
		return t
	}
	if _, tag, pinned := bundle.Lookup(d.Cfg.OS, strings.TrimPrefix(v, "v")); pinned && tag != "" {
		return tag
	}
	return v
}

// kubeadmApplyFlags returns the extra flags `upgrade apply` needs for CKP
// builds: the binary calls itself "v<ver>-ckp" while the image tag is
// "v<ver>[-rcN]", and semver pre-release ordering makes the target look
// "higher than the kubeadm version" — a skippable policy error (--force).
// A pre-release tag additionally needs the rc/experimental allowances.
func kubeadmApplyFlags(targetTag string) string {
	flags := " -y --force"
	if strings.Contains(targetTag, "-") {
		flags += " --allow-release-candidate-upgrades --allow-experimental-upgrades"
	}
	return flags
}

// ---- phase: etcd-backup ----

func (d *Deployer) upgradeEtcdBackup(boot model.Node, target model.K8sVer, opt *UpgradeOptions) error {
	ts := time.Now().UTC().Format("20060102-150405")
	dir := backupRoot + "/" + ts
	script := etcdBackupScript(dir, boot.Name)
	if err := d.sudoStep(boot, "etcd snapshot + control-plane config backup -> "+dir, script); err != nil {
		return err
	}
	d.State.Upgrade.BackupPath = boot.Name + ":" + dir
	d.logf("    rollback anchor: %s (etcd snapshot + pki + static manifests)", d.State.Upgrade.BackupPath)
	return nil
}

// ---- phase: control-plane-upgrade ----

func (d *Deployer) upgradeControlPlane(boot model.Node, target model.K8sVer, opt *UpgradeOptions) error {
	// `kubeadm upgrade apply` re-renders the static-pod manifests from the
	// cluster's ClusterConfiguration, which references the audit policy file. Any
	// master that missed the deploy-time write — added later, or reset — would
	// render an apiserver manifest pointing at a file that is not there and fail
	// to come back. Re-asserting it here is idempotent and costs one ssh.
	//
	// This does NOT retrofit a cluster deployed before audit was wired up: that
	// cluster's stored ClusterConfiguration carries neither the flag nor the
	// mounts, so kubeadm renders a manifest that never references the policy.
	// Retrofitting means patching the ConfigMap, which is its own change.
	if err := d.prepAuditOnMasters(); err != nil {
		return err
	}

	masters := append([]model.Node{boot}, d.Cfg.SecondaryMasters()...)
	for i, m := range masters {
		if d.State.Upgrade.NodesDone[m.Name] {
			d.logf("    master %-12s already upgraded; skipping", m.Name)
			continue
		}
		// kubeadm's procedure drains the control-plane node before upgrading
		// it. Masters carrying the NoSchedule taint have little to evict, but
		// on a cluster with schedulable masters this is the difference between
		// evicting workloads (PDBs honoured) and killing them when kubelet
		// restarts (Rakesh review).
		if err := d.sudoStep(boot, "cordon + drain "+m.Name, drainScript(m.Name, opt.DrainTimeout)); err != nil {
			return fmt.Errorf("drain %s (PDBs blocking? raise --drain-timeout or resolve): %w", m.Name, err)
		}
		// Unpin, then install the TARGET packages from the target bundle (the
		// baseline script verifies signatures and re-pins after install).
		if err := d.sudoStep(m, "unpin kube packages on "+m.Name, unpinScript(d.Cfg.IsRHEL())); err != nil {
			return err
		}
		// kubeadm FIRST, on its own: kubeadm's documented order is upgrade
		// kubeadm -> run the upgrade -> upgrade kubelet/kubectl. Installing
		// the whole set up front put a kubelet NEWER than its own apiserver on
		// the node — outside the supported skew, since kubelet may lag the
		// apiserver but never lead it (Rakesh review).
		d.kubePkgs = []string{"kubeadm"}
		err := d.baselineBYOHNode(m)
		d.kubePkgs = nil
		if err != nil {
			return fmt.Errorf("install %s kubeadm on %s: %w", target, m.Name, err)
		}
		// Installing the packages restarts kubelet, which restarts this
		// master's control-plane static pods. kubeadm's very first act is to
		// read the kubeadm-config ConfigMap, and an apiserver that is serving
		// but has not finished reconciling its RBAC bootstrap policy answers
		// that with a 403 — kubeadm treats it as FATAL and the phase dies
		// (hit live on a rollback: "configmaps kubeadm-config is forbidden:
		// User kubernetes-admin cannot get resource configmaps"; a plain
		// re-run then succeeded, which is the signature of a race, not a
		// permissions problem). Wait for the exact read kubeadm is about to
		// make, so the retry happens here instead of failing the run.
		if err := d.sudoStep(m, "wait for the API to serve kubeadm-config on "+m.Name, waitKubeadmConfigScript()); err != nil {
			return fmt.Errorf("apiserver on %s did not become ready for kubeadm: %w", m.Name, err)
		}
		verb := "kubeadm upgrade node"
		cmd := "kubeadm upgrade node"
		if i == 0 {
			tag := d.kubeadmTarget(target)
			verb = "kubeadm upgrade apply " + tag
			cmd = "kubeadm upgrade apply " + tag + kubeadmApplyFlags(tag)
		}
		if err := d.sudoStep(m, "clear stale kubeadm scratch dirs on "+m.Name, clearKubeadmScratch()); err != nil {
			d.logf("    WARN: could not clear kubeadm scratch dirs on %s: %v", m.Name, err)
		}
		// NGCO-596. Before kubeadm touches this master's kubeconfigs, remove any
		// empty directory standing where one belongs. Every cluster deployed
		// before the kubevip.go fix has one at super-admin.conf on each joined
		// master, and `kubeadm upgrade node` fails hard on it — the file this
		// repairs is written by `kubeadm init` only, so the boot master is fine
		// and every other master is not. Not fatal: a failure here leaves the
		// node exactly as it was, and the upgrade step below reports the real
		// problem with kubeadm's own message.
		if err := d.sudoStep(m, "clear kubeconfig placeholder dirs on "+m.Name, clearKubeconfigPlaceholderDirs()); err != nil {
			d.logf("    WARN: could not clear kubeconfig placeholder dirs on %s: %v", m.Name, err)
		}
		if err := d.sudoStep(m, verb+" on "+m.Name, onNodePATH+"\nset -e\n"+cmd); err != nil {
			return err
		}
		// …then kubelet/kubectl, which is what actually moves the node's
		// reported version. Restarting kubelet is part of this step.
		if err := d.sudoStep(m, "install target kubelet+kubectl on "+m.Name, d.kubePkgStepScript([]string{"kubelet", "kubectl"})); err != nil {
			return fmt.Errorf("install %s kubelet/kubectl on %s: %w", target, m.Name, err)
		}
		if err := d.sudoStep(boot, "uncordon "+m.Name, uncordonScript(m.Name)); err != nil {
			return err
		}
		if err := d.sudoStep(boot, "wait "+m.Name+" Ready at "+target.String(), waitNodeVersionScript(m.Name, target.String())); err != nil {
			return fmt.Errorf("master %s did not come back Ready at %s: %w", m.Name, target, err)
		}
		d.State.Upgrade.NodesDone[m.Name] = true
		_ = d.saveState()
	}
	return nil
}

// ---- phases: workers-canary / workers-upgrade ----

func (d *Deployer) upgradeCanary(boot model.Node, target model.K8sVer, opt *UpgradeOptions) error {
	if opt.NoCanary || len(d.Cfg.Workers) == 0 {
		d.logf("    no canary (workers=%d, --no-canary=%v)", len(d.Cfg.Workers), opt.NoCanary)
		return nil
	}
	canaries, err := pickCanaries(d.Cfg.Workers, opt.Canary)
	if err != nil {
		return err
	}
	if len(canaries) == len(d.Cfg.Workers) {
		// no distinct canary possible (all workers would be the canary set)
		d.logf("    canary selection covers every worker; skipping the separate canary phase")
		return nil
	}
	for _, w := range canaries {
		if err := d.upgradeOneWorker(boot, w, target, opt); err != nil {
			return err
		}
	}
	names := make([]string, len(canaries))
	for i, c := range canaries {
		names[i] = c.Name
	}
	d.logf("    canary worker(s) %s upgraded to %s and Ready — verify your workloads on them", strings.Join(names, ", "), target)
	return errUpgradePaused
}

func (d *Deployer) upgradeWorkers(boot model.Node, target model.K8sVer, opt *UpgradeOptions) error {
	for _, w := range d.Cfg.Workers {
		if d.State.Upgrade.NodesDone[w.Name] {
			d.logf("    worker %-12s already upgraded; skipping", w.Name)
			continue
		}
		if err := d.upgradeOneWorker(boot, w, target, opt); err != nil {
			return err
		}
	}
	return nil
}

// upgradeOneWorker is the per-worker roll: cordon+drain -> target packages ->
// kubeadm upgrade node -> kubelet restart -> uncordon -> Ready at target.
func (d *Deployer) upgradeOneWorker(boot model.Node, w model.Node, target model.K8sVer, opt *UpgradeOptions) error {
	if err := d.sudoStep(boot, "cordon + drain "+w.Name, drainScript(w.Name, opt.DrainTimeout)); err != nil {
		return fmt.Errorf("drain %s (PDBs blocking? raise --drain-timeout or resolve): %w", w.Name, err)
	}
	if err := d.sudoStep(w, "unpin kube packages on "+w.Name, unpinScript(d.Cfg.IsRHEL())); err != nil {
		return err
	}
	// Same split as the masters: kubeadm, then `kubeadm upgrade node`, then
	// kubelet/kubectl (kubeadm's documented order).
	d.kubePkgs = []string{"kubeadm"}
	err := d.baselineBYOHNode(w)
	d.kubePkgs = nil
	if err != nil {
		return fmt.Errorf("install %s kubeadm on %s: %w", target, w.Name, err)
	}
	if err := d.sudoStep(w, "clear stale kubeadm scratch dirs on "+w.Name, clearKubeadmScratch()); err != nil {
		d.logf("    WARN: could not clear kubeadm scratch dirs on %s: %v", w.Name, err)
	}
	// Workers carry kubelet.conf, and the same bind-mount accident can land a
	// directory on it — rarer, since nothing ckpctl installs mounts it, but the
	// failure mode is identical and the check costs one ssh round trip.
	if err := d.sudoStep(w, "clear kubeconfig placeholder dirs on "+w.Name, clearKubeconfigPlaceholderDirs()); err != nil {
		d.logf("    WARN: could not clear kubeconfig placeholder dirs on %s: %v", w.Name, err)
	}
	if err := d.sudoStep(w, "kubeadm upgrade node on "+w.Name, onNodePATH+"\nset -e\nkubeadm upgrade node"); err != nil {
		return err
	}
	if err := d.sudoStep(w, "install target kubelet+kubectl on "+w.Name, d.kubePkgStepScript([]string{"kubelet", "kubectl"})); err != nil {
		return fmt.Errorf("install %s kubelet/kubectl on %s: %w", target, w.Name, err)
	}
	uncordon := uncordonScript(w.Name)
	if err := d.sudoStep(boot, "uncordon "+w.Name, uncordon); err != nil {
		return err
	}
	if err := d.sudoStep(boot, "wait "+w.Name+" Ready at "+target.String(), waitNodeVersionScript(w.Name, target.String())); err != nil {
		return fmt.Errorf("worker %s did not come back Ready at %s: %w", w.Name, target, err)
	}
	d.State.Upgrade.NodesDone[w.Name] = true
	_ = d.saveState()
	return nil
}

// ---- phase: post-validate ----

func (d *Deployer) upgradePostValidate(boot model.Node, target model.K8sVer, opt *UpgradeOptions) error {
	if !d.Run.DryRun {
		// The last worker was uncordoned seconds ago — evicted pods (coredns,
		// metrics-server, CNI sidecars) are still rescheduling. Give the cluster
		// a settle window instead of judging the first snapshot, and NAME the
		// offenders on timeout so the failure is actionable.
		//
		script := postValidateScriptFor(target)
		if err := d.sudoStep(boot, "verify every node Ready at "+target.String()+" + kube-system settled", script); err != nil {
			return err
		}
	}
	// CIS profile: re-apply the node-level file-permission controls, exactly as
	// the deploy's own post-validate does.
	//
	// An upgrade rewrites the files those controls govern: `kubeadm upgrade
	// apply` moves new static-pod manifests into /etc/kubernetes/manifests and
	// renews the control-plane kubeconfigs, and the kubelet install rewrites
	// /var/lib/kubelet/config.yaml.
	//
	// This is a forward-looking guard, not the repair of an observed regression.
	// NGCO-341 claims the kubelet config comes back at 0644; measured live on
	// v1.35.6, sampled after the workers phase and before this call, every one
	// of those files had been rewritten and kubeadm had written all of them at
	// 0600. Nothing drifted. The 0644 behaviour is older kubeadm. What the call
	// buys is that the modes are ASSERTED after an upgrade instead of assumed —
	// hardeningNodeScript re-reads them and fails if a file that exists is at
	// the wrong mode.
	//
	// It runs on the rollback path too, so it sits above that branch: a rollback
	// is the same kubeadm machinery pointed at the older version, so it rewrites
	// the same files and the same invariant has to hold afterwards.
	//
	// IsCIS() is answerable here because the deploy's ckpctl-state.json snapshot
	// persists Config (only RegPass is stripped), buildConfig falls back to that
	// snapshot when no --prereq/--cluster-config is given, and `upgrade` already
	// refuses to run outside the deploy folder. So this is the same answer it
	// was at deploy time, without the operator re-passing --hardening.
	// Two independent CIS post-steps, run unconditionally and combined.
	//
	// The kubelet install rewrites /var/lib/kubelet and restarts the kubelet,
	// so a node can come back asking for a fresh serving certificate;
	// unapproved, that node is unreachable for logs/exec on a cluster whose
	// apiserver verifies kubelet certs (CIS 1.2.5).
	//
	// Chaining the file controls on the certificates succeeding meant a CSR
	// listing failure skipped them entirely — and since finishUpgrade records
	// the upgrade as complete and there is no standalone hardening command,
	// they could then not be retried until the next deploy or upgrade. A
	// failure in one is no reason to abandon the other (Copilot review).
	//
	// This does NOT retrofit 1.2.5 onto a cluster deployed before ckpctl set
	// serverTLSBootstrap and --kubelet-certificate-authority. `kubeadm upgrade
	// apply` re-renders from the cluster's STORED ClusterConfiguration and
	// KubeletConfiguration, and new GenerateInitConfig fields are not written
	// back into them - exactly as prepAuditOnMasters above already documents
	// for the audit policy. Such a cluster has no serverTLSBootstrap, so its
	// kubelets file no serving CSRs, this sweep finds none, and the control
	// stays failed (Copilot review). Retrofitting means patching the
	// kubeadm-config and kubelet-config ConfigMaps and rolling the affected
	// components, with its own rollback story; that is its own change, tracked
	// separately. This sweep is for clusters already on the CIS profile, whose
	// kubelets re-request a certificate because the roll restarted them.
	//
	// Both reach finishUpgrade as one error rather than returning here, so the
	// outcome is recorded before either is surfaced.
	var csrErr, fileErr error
	if d.Cfg.IsCIS() {
		d.logf("    CIS profile: approving any kubelet serving certificates the roll re-requested")
		csrErr = d.approveKubeletServingCSRs(d.Cfg.Masters[0])
		d.logf("    CIS profile: re-asserting node file-permission controls after the roll")
		fileErr = d.harden()
	}
	return d.finishUpgrade(target, opt.Rollback, csrErr, fileErr)
}

// finishUpgrade records the outcome and only THEN surfaces a hardening failure.
//
// The order matters and the first version of this got it wrong (Rakesh review).
// applyNodeHardening returned straight out of post-validate, so a hardening
// failure left nothing recorded — while the cluster was fully upgraded, every
// node Ready at the target and the health gate passed. The state file still
// named the old version, State.Upgrade was still non-nil, and no history row
// existed.
//
// That is worse than the problem it was reporting. `upgrade status` shows an
// in-flight upgrade that is not, a rollback is offered for a roll that
// succeeded, and any other upgrade is refused with "already in flight". The
// only ways out were to correct the file mode or hand-edit ckpctl-state.json —
// and in the case this failure exists for, where the mode genuinely cannot be
// corrected, only hand-editing works.
//
// So: the roll DID complete, and the record says so. The unasserted controls
// are then reported as a failure of this command, not of the upgrade.
func (d *Deployer) finishUpgrade(target model.K8sVer, rollback bool, csrErr, fileErr error) error {
	// Joined here rather than by the caller so this function can still tell the
	// two halves apart. It was handed the join and the certificate error only,
	// which left it unable to see whether the FILE half had failed at all — so
	// a certificate-only failure was still told to wait for a later deploy or
	// upgrade to re-assert file controls that were never broken (Copilot
	// review).
	hardenErr := errors.Join(csrErr, fileErr)
	what, result := "upgrade", "completed"

	if rollback {
		what, result = "rollback", "rolled-back"
	}
	saveErr := d.recordUpgradeResult(result)
	if saveErr != nil {
		// Say this FIRST and loudest. Everything below assumes the record
		// exists; if the write failed the on-disk state is still in flight and
		// the next command will behave as though the roll never finished.
		d.logf("    ERROR: the %s finished but its outcome could NOT be written to the state file: %v", what, saveErr)
	} else if rollback {
		d.logf("=== ROLLBACK COMPLETE: %s (history recorded) ===", target)
	} else {
		d.logf("=== UPGRADE COMPLETE: %s (history recorded; backup kept at %s) ===", target, d.stateBackupHint())
	}
	if saveErr != nil {
		return fmt.Errorf("the %s to %s finished, but recording it failed, so the state file still "+
			"shows an upgrade in flight — fix the cause and correct ckpctl-state.json before the next "+
			"run, which will otherwise refuse as \"already in flight\": %w", what, target, saveErr)
	}
	if hardenErr != nil {
		// Name what actually failed. Both the file controls and the kubelet
		// certificate approval report through here now, and calling a
		// certificate failure "the CIS file controls" would send the operator
		// to the wrong place — the symptom of the second is `kubectl logs`
		// failing against a node, not a file at the wrong mode.
		d.logf("    WARN: the %s completed, but the CIS post-steps did NOT all succeed", what)
		// The certificate half HAS somewhere to send them; the file half still
		// does not. A completed roll makes `ckpctl upgrade` a no-op (it refuses
		// a target the cluster already runs), and there is no standalone harden
		// command yet. Say what is true of each and leave the gap visible.
		certHint := "pending kubelet certificates can be cleared with `ckpctl cis approve-kubelet-certs`"
		fileHint := "no standalone re-assert command exists for the file controls yet — fix the paths below, " +
			"then a later deploy or upgrade will re-assert them"
		var hint string
		switch {
		case csrErr != nil && fileErr != nil:
			hint = certHint + "; " + fileHint
		case csrErr != nil:
			hint = certHint
		default:
			hint = fileHint
		}
		return fmt.Errorf("the %s to %s completed and is recorded, but the CIS post-steps did not all succeed "+
			"(%s): %w", what, target, hint, hardenErr)
	}
	return nil
}

// postValidateScriptFor builds the final gate: every node Ready at the target
// version, then a settle window for kube-system.
//
// The version match is "<target><anything>=True": CKP kubelets report "-ckp",
// but an rc bundle reports "-rc1-ckp" or similar, and demanding an exact
// "-ckp" suffix failed the LAST phase of an upgrade that had otherwise fully
// succeeded (Rakesh review). Ready is still required — the `=True$` anchor.
func postValidateScriptFor(target model.K8sVer) string {
	return fmt.Sprintf(`%s
BAD=$(kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}={.status.nodeInfo.kubeletVersion}={.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}' | grep -v "=%s[^=]*=True$" | grep -v '^$' || true)
if [ -n "$BAD" ]; then echo "nodes not at target/Ready:"; echo "$BAD"; exit 1; fi
for i in $(seq 1 36); do
  NOTRUN=$(kubectl -n kube-system get pods --no-headers 2>/dev/null | grep -cvE " (Running|Completed) " || true)
  [ "$NOTRUN" = "0" ] && { echo "kube-system settled"; kubectl get nodes; exit 0; }
  sleep 5
done
echo "kube-system did not settle in 3m; still not Running:"
kubectl -n kube-system get pods | grep -vE " (Running|Completed) " || true
exit 1`, onNodeKubectl, target.String())
}

func (d *Deployer) stateBackupHint() string {
	if n := len(d.State.UpgradeHistory); n > 0 && d.State.UpgradeHistory[n-1].BackupPath != "" {
		return d.State.UpgradeHistory[n-1].BackupPath
	}
	return "(no backup recorded)"
}

// ---- shared script builders ----

// unpinScript releases the version pin deploy places on the kube packages so
// the target version can install; the baseline install re-pins afterwards.
func unpinScript(rhel bool) string {
	if rhel {
		return `for c in kubelet kubeadm kubectl; do (dnf versionlock delete "$c" 2>/dev/null || yum versionlock delete "$c" 2>/dev/null) >/dev/null || true; done
echo "kube packages unpinned"`
	}
	return `for c in kubeadm kubelet kubectl; do echo "$c install" | dpkg --set-selections 2>/dev/null; done
apt-mark unhold kubeadm kubelet kubectl >/dev/null 2>&1 || true
echo "kube packages unpinned"`
}

// clearNodesDone drops the per-node upgrade marks for the given nodes, so a
// --from re-run actually redoes them.
func (d *Deployer) clearNodesDone(nodes []model.Node) {
	up := d.State.Upgrade
	if up == nil || up.NodesDone == nil {
		return
	}
	for _, n := range nodes {
		delete(up.NodesDone, n.Name)
	}
}

// liveClusterVersion reads every node's kubelet version and Ready condition
// from the boot master and returns the OLDEST version — skew is judged from
// the laggard. Every node must be Ready. Shared by upgradeValidate and the
// --skip-validation path, which still needs the version for the rollback
// anchor even though it bypasses the gate.
// liveClusterVersion returns the OLDEST and the NEWEST kubelet version in the
// cluster.
//
// Both are needed. The oldest constrains how far we can hop, so it is the right
// input to the skew calculation. The newest bounds what an upgrade may target:
// an upgrade only moves nodes forward, so a target BELOW the newest node would
// downgrade it.
//
// A previous revision returned a `uniform bool` instead. That was too weak a
// summary: it caught "target == oldest on a mixed cluster", but a cluster at
// v1.35.1 and v1.35.6 asked for v1.35.3 sailed through as an ordinary patch
// upgrade and the later phases installed v1.35.3 everywhere — silently
// downgrading the v1.35.6 node (Copilot review on #74). Uniformity is just
// oldest == newest, so returning both subsumes the flag and catches that.
func (d *Deployer) liveClusterVersion(boot model.Node) (model.K8sVer, model.K8sVer, error) {
	var current, highest model.K8sVer
	out, err := d.sudoCapture(boot, clusterVersionScript())
	if err != nil {
		return current, highest, fmt.Errorf("read cluster state: %w", err)
	}
	haveCurrent := false
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		parts := strings.Split(strings.TrimSpace(line), "=")
		if len(parts) != 3 || parts[0] == "" {
			continue
		}
		name, ver, ready := parts[0], parts[1], parts[2]
		if ready != "True" {
			return current, highest, fmt.Errorf("node %s is not Ready (%s) — fix the cluster before upgrading", name, ready)
		}
		v, err := model.ParseK8sVersion(ver)
		if err != nil {
			return current, highest, fmt.Errorf("cannot parse kubelet version %q on %s: %w", ver, name, err)
		}
		if !haveCurrent || olderThan(v, current) {
			current = v
		}
		if !haveCurrent || olderThan(highest, v) {
			highest = v
		}
		haveCurrent = true
	}
	if !haveCurrent {
		return current, highest, fmt.Errorf("could not determine the running cluster version")
	}
	return current, highest, nil
}

// drainScript cordons and drains a node from the boot master. Shared by the
// worker roll and (per kubeadm's procedure) the control-plane roll.
func drainScript(name string, timeout time.Duration) string {
	return fmt.Sprintf(`%s
set -e
kubectl cordon %s
kubectl drain %s --ignore-daemonsets --delete-emptydir-data --force --timeout=%s`,
		onNodeKubectl, name, name, timeout.Round(time.Second))
}

// clearKubeadmScratch removes the ONE kubeadm working directory that blocks a
// retry: /etc/kubernetes/tmp/kubeadm-kubelet-config-<timestamp>.
//
// kubeadm creates it per run and refuses to start when it already exists, so a
// run that died after it was created — a drain timeout, a preflight flake,
// Ctrl-C — poisons every later attempt with "could not create timestamp
// directory: file exists" until someone clears it by hand. That defeats the
// whole point of a resumable upgrade. Hit live twice on one roll: first on
// master-2, then on worker-1, which is why BOTH the control-plane and the
// worker path call this.
//
// The glob is deliberately NOT `kubeadm-*`. That directory also holds
// kubeadm's own rollback material — on a real master:
//
//	kubeadm-backup-etcd-<ts>          <- etcd backup
//	kubeadm-backup-manifests-<ts>     <- static-pod manifest backup
//	kubeadm-kubelet-config-<ts>       <- the one that blocks a retry
//
// `kubeadm upgrade apply` restores from those backups when it fails partway,
// so a broad wildcard would delete the recovery path on every node before
// every upgrade — trading a resumability bug for a much worse one (Copilot
// review). Only the config scratch dir is removed.
func clearKubeadmScratch() string {
	return onNodeKubectl + `
rm -rf /etc/kubernetes/tmp/kubeadm-kubelet-config-* 2>/dev/null || true
echo "cleared stale kubeadm kubelet-config scratch dirs (backups preserved)"`
}

// waitKubeadmConfigScript waits, on the master about to be upgraded, until the
// local apiserver actually serves the kubeadm-config ConfigMap read that
// `kubeadm upgrade apply|node` starts with — i.e. until it is both serving AND
// authorizing. It uses that master's own admin.conf (the same credential
// kubeadm uses), so a 403 from unreconciled RBAC is retried rather than fatal.
func waitKubeadmConfigScript() string {
	return fmt.Sprintf(`%s
for i in $(seq 1 60); do
  if kubectl --kubeconfig /etc/kubernetes/admin.conf -n kube-system get configmap kubeadm-config >/dev/null 2>&1; then
    echo "apiserver serving kubeadm-config"; exit 0
  fi
  sleep 5
done
echo "timeout: apiserver did not serve kube-system/kubeadm-config within 5m"
kubectl --kubeconfig /etc/kubernetes/admin.conf -n kube-system get configmap kubeadm-config 2>&1 | tail -2
exit 1`, onNodeKubectl)
}

// waitNodeVersionScript waits (on the boot master) until node reports Ready
// with the target kubelet version — the per-node success bar for an upgrade.
func waitNodeVersionScript(name, targetV string) string {
	return fmt.Sprintf(`%s
for i in $(seq 1 60); do
  V=$(kubectl get node %s -o jsonpath='{.status.nodeInfo.kubeletVersion}' 2>/dev/null)
  R=$(kubectl get node %s -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)
  case "$V" in %s*) [ "$R" = "True" ] && { echo "%s Ready at $V"; exit 0; } ;; esac
  sleep 5
done
echo "timeout: %s is at $V (Ready=$R), want %s"; exit 1`,
		onNodeKubectl, name, name, targetV, name, name, targetV)
}

// pickCanaries selects the canary worker set: a node name/IP, a count, or the
// first worker by default. A selector that matches nothing is an ERROR, not an
// empty set — a typo'd node name must not silently remove the safety step the
// operator explicitly asked for (the canary would be skipped with a message
// claiming it "covers every worker").
func pickCanaries(workers []model.Node, sel string) ([]model.Node, error) {
	sel = strings.TrimSpace(sel)
	if sel == "" {
		if len(workers) == 0 {
			return nil, nil
		}
		return workers[:1], nil
	}
	var count int
	if _, err := fmt.Sscanf(sel, "%d", &count); err == nil && fmt.Sprintf("%d", count) == sel {
		if count <= 0 {
			return nil, fmt.Errorf("--canary %d is not a valid worker count (use --no-canary to skip the canary)", count)
		}
		if count > len(workers) {
			count = len(workers)
		}
		return workers[:count], nil
	}
	for _, w := range workers {
		if w.Name == sel || w.MgmtIP == sel {
			return []model.Node{w}, nil
		}
	}
	return nil, fmt.Errorf("--canary %q matches no worker (by name or IP) in the inventory", sel)
}

// parseKVLines parses "K=V" lines (probe outputs) into a map.
func parseKVLines(s string) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		if i := strings.IndexByte(line, '='); i > 0 {
			kv[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
		}
	}
	return kv
}

// ---- status / history (read-only, for `ckpctl upgrade status|history`) ----

// UpgradeStatusString renders the in-flight upgrade (or last result) from the
// state file at path.
func UpgradeStatusString(path string) (string, error) {
	st, err := loadState(path)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if st.Upgrade == nil {
		fmt.Fprintf(&b, "no upgrade in flight (cluster at %s)\n", orDash(st.K8sVersion))
		if n := len(st.UpgradeHistory); n > 0 {
			last := st.UpgradeHistory[n-1]
			fmt.Fprintf(&b, "last upgrade: %s -> %s  %s  (%s)\n", last.From, last.To, last.Result, last.FinishedAt)
		}
		return b.String(), nil
	}
	up := st.Upgrade
	fmt.Fprintf(&b, "upgrade in flight: %s -> %s (started %s)\n", orDash(up.From), up.To, up.StartedAt)
	for _, p := range UpgradeOrder {
		mark := "pending"
		if up.Completed[p] {
			mark = "done"
		}
		fmt.Fprintf(&b, "  %-22s %s\n", p, mark)
	}
	if len(up.NodesDone) > 0 {
		var nodes []string
		for n := range up.NodesDone {
			nodes = append(nodes, n)
		}
		sort.Strings(nodes)
		fmt.Fprintf(&b, "  nodes upgraded: %s\n", strings.Join(nodes, ", "))
	}
	if up.BackupPath != "" {
		fmt.Fprintf(&b, "  rollback anchor: %s\n", up.BackupPath)
	}
	fmt.Fprintf(&b, "resume: re-run the same `ckpctl upgrade --k8s-version %s ...` command\n", strings.TrimPrefix(up.To, "v"))
	return b.String(), nil
}

// UpgradeHistoryString renders every recorded upgrade from the state file.
func UpgradeHistoryString(path string) (string, error) {
	st, err := loadState(path)
	if err != nil {
		return "", err
	}
	if len(st.UpgradeHistory) == 0 {
		return "no upgrades recorded\n", nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%-12s %-12s %-22s %-22s %-18s %s\n", "FROM", "TO", "STARTED", "FINISHED", "RESULT", "BACKUP")
	for _, r := range st.UpgradeHistory {
		fmt.Fprintf(&b, "%-12s %-12s %-22s %-22s %-18s %s\n", orDash(r.From), r.To, r.StartedAt, r.FinishedAt, r.Result, orDash(r.BackupPath))
	}
	return b.String(), nil
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// uncordonScript returns node to schedulable. Extracted from an inline
// fmt.Sprintf so that it is reachable from the test that asserts every
// kubectl-bearing script names a kubeconfig — an inline command is invisible to
// a guard that walks script builders, which is exactly how these two escaped it
// (Copilot review).
func uncordonScript(name string) string {
	return fmt.Sprintf("%s\nkubectl uncordon %s", onNodeKubectl, name)
}

// etcdHealthScript probes etcd pod health and disk headroom before a roll.
func etcdHealthScript() string {
	return onNodeKubectl + `
PODS=$(kubectl -n kube-system get pods -l component=etcd --no-headers 2>/dev/null || true)
echo "ETCD_TOTAL=$(printf '%s' "$PODS" | grep -c . || true)"
echo "ETCD_NOTREADY=$(printf '%s' "$PODS" | grep -c -v " Running" || true)"
echo "DISK_AVAIL_MB=$(df -Pm /var/lib | awk 'NR==2{print $4}')"`
}

// clusterVersionScript reports every node's kubelet version and Ready state.
func clusterVersionScript() string {
	return onNodeKubectl + `
kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}={.status.nodeInfo.kubeletVersion}={.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}'`
}

// olderThan reports whether a precedes b. Same ordering the skew rules use;
// extracted so "oldest", "newest" and the downgrade guard cannot drift apart.
func olderThan(a, b model.K8sVer) bool {
	if a.Major != b.Major {
		return a.Major < b.Major
	}
	if a.Minor != b.Minor {
		return a.Minor < b.Minor
	}
	return a.Patch < b.Patch
}

// kubeconfigPlaceholderDirs are the /etc/kubernetes kubeconfigs a bind mount can
// silently replace with a directory.
//
// A hostPath volume with no `type:` does not create anything itself, but the
// container runtime creates the bind-mount SOURCE as a directory when it is
// missing. So a static pod that mounts a kubeconfig which does not exist yet
// leaves an empty directory where kubeadm expects a file — and kubeadm's
// per-file certificate renewal then fails hard:
//
//	failed to upgrade the super-admin.conf certificates: failed to load
//	kubeConfig file /etc/kubernetes/super-admin.conf: ... is a directory
//
// That is NGCO-596: `kubeadm upgrade node` dies on every secondary master, so
// no multi-master cluster gets past its second control-plane node. The cause is
// fixed at source in kubevip.go — a joining master no longer references a file
// only `kubeadm init` creates — but every cluster already deployed carries the
// directory, with a timestamp from its original bootstrap. This repairs those.
var kubeconfigPlaceholderDirs = []string{
	"super-admin.conf", "admin.conf", "kubelet.conf",
	"controller-manager.conf", "scheduler.conf", "admin-localhost.conf",
}

// clearKubeconfigPlaceholderDirs removes an EMPTY DIRECTORY standing where a
// kubeadm kubeconfig belongs, and nothing else.
//
// Deliberately timid, because this runs as root against /etc/kubernetes on a
// live control plane:
//
//   - only paths in the list above, never a glob
//   - only when the path is a directory; a regular kubeconfig is never touched
//   - rmdir, not rm -rf, so a directory with ANYTHING in it survives and is
//     reported instead. An occupied directory there is not the placeholder this
//     is for, and guessing about it would be worse than leaving it.
//
// Absent paths are silent: super-admin.conf is legitimately missing on every
// node that was joined rather than initialised, and kubeadm skips renewing a
// kubeconfig that is not there — which is exactly why removing the directory is
// the whole fix, and why creating the file instead would be wrong. It is an
// unscoped cluster-admin credential that kubeadm deliberately keeps on the
// bootstrap node alone; copying it to every master to satisfy a renewal step
// would widen the blast radius of any one master to fix a file-type problem.
func clearKubeconfigPlaceholderDirs() string {
	return onNodePATH + `
set -uo pipefail
CLEARED=""
OCCUPIED=""
for f in ` + strings.Join(kubeconfigPlaceholderDirs, " ") + `; do
  p="/etc/kubernetes/$f"
  # -d is true for a directory and false for a regular file, so a real
  # kubeconfig never enters this branch.
  [ -d "$p" ] || continue
  if rmdir "$p" 2>/dev/null; then
    CLEARED="$CLEARED $f"
  else
    OCCUPIED="$OCCUPIED $f"
  fi
done
if [ -n "$CLEARED" ]; then
  echo "removed empty placeholder director(ies) where kubeadm expects a kubeconfig:$CLEARED"
else
  echo "no kubeconfig placeholder directories present"
fi
if [ -n "$OCCUPIED" ]; then
  echo "WARN: these kubeconfig paths are NON-EMPTY directories and were left alone:$OCCUPIED" >&2
  echo "      kubeadm will still fail on them; inspect them by hand" >&2
  # EXIT NONZERO, or the warning is never seen. sudoStep only surfaces stderr
  # when the step fails, so an exit 0 here made the one case that needs an
  # operator — a directory this cannot safely clear — the silent one (Copilot
  # review). Both callers treat this step as non-fatal, so a non-zero exit
  # reports the paths and the upgrade still proceeds to kubeadm.
  exit 1
fi`
}
