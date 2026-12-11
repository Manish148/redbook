package deploy

// Disaster recovery: restore the cluster's etcd from a snapshot taken by the
// upgrade's etcd-backup phase. This is the escape hatch behind `ckpctl upgrade
// rollback` — rollback moves versions with the data intact, restore rewinds the
// DATA ITSELF to the moment of the snapshot.
//
// Restoring a STACKED etcd cluster is not a per-node operation: a restore mints
// a new cluster ID, so every member must be rebuilt from the SAME snapshot while
// they are all stopped — you cannot restore one member and let the others join
// it. The whole control plane therefore goes down for the duration, in three
// lockstep passes across the masters:
//
//	1. stop   — move every control-plane static manifest aside on ALL masters
//	2. restore— wipe /var/lib/etcd and rebuild it from the snapshot on ALL masters
//	3. start  — put the manifests back, wait for quorum and a serving apiserver
//
// etcdutl/etcdctl are not installed on the host (kubeadm ships them only inside
// the etcd image), and the apiserver is down during the restore, so the restore
// runs the cluster's OWN etcd image directly through containerd (`ctr run`).

import (
	"fmt"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
)

// RestoreOptions configures an etcd restore.
type RestoreOptions struct {
	// Backup is the snapshot directory, either "<node>:<dir>" as recorded in
	// the upgrade history, or a bare "<dir>" on the boot master. Empty =>
	// the most recent backup recorded in the state file.
	Backup string
	// Yes must be true: a restore DISCARDS every cluster change made after the
	// snapshot and cannot be undone.
	Yes bool
}

// backupRoot is where the etcd-backup phase writes its timestamped snapshots;
// restore scans it when the state file names no backup.
const backupRoot = "/var/lib/ckpctl-backups"

const restoreHoldDir = "/etc/kubernetes/ckpctl-restore-hold"
const restoreStageDir = "/tmp/ckpctl-restore"

// RestoreEtcd rebuilds every master's etcd from one snapshot. See the package
// comment above for why all three passes span all masters.
func (d *Deployer) RestoreEtcd(opt RestoreOptions) error {
	if !opt.Yes {
		return fmt.Errorf("etcd restore DISCARDS every change made after the snapshot and cannot be undone — re-run with --yes to confirm")
	}
	if err := d.Run.EnsureKeyAuth(d.Cfg.AllNodes()); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	boot, ok := d.Cfg.Bootstrap()
	if !ok {
		return fmt.Errorf("no master in the inventory (run from the deploy folder, or pass --masters)")
	}
	masters := append([]model.Node{boot}, d.Cfg.SecondaryMasters()...)

	srcNode, dir, err := d.resolveBackup(opt.Backup, masters)
	if err != nil {
		return err
	}
	snapshot := strings.TrimRight(dir, "/") + "/etcd-snapshot.db"
	d.logf("=== ETCD RESTORE from %s:%s ===", srcNode.Name, snapshot)
	d.logf("    every cluster change made after this snapshot will be discarded")

	// The etcd image the cluster actually runs — read from the live static pod
	// manifest, so it is guaranteed present in this node's image store (nothing
	// is pulled, which is what makes this work at a dark site). gsub strips
	// any surrounding double quotes: a Path-C-bootstrapped node's manifest is
	// permanently in renderEtcdManifest's YAML-double-quoted form, not
	// kubeadm's own unquoted one. Found in review.
	img, err := d.sudoCapture(boot, `set -e
grep -E '^\s+image:' /etc/kubernetes/manifests/etcd.yaml | head -1 | awk '{gsub(/"/,"",$2); print $2}'`)
	if err != nil {
		return fmt.Errorf("read the etcd image from %s:/etc/kubernetes/manifests/etcd.yaml: %w", boot.Name, err)
	}
	if strings.TrimSpace(img) == "" {
		// Separate branch: err is nil here, and %w on a nil error renders as
		// "%!w(<nil>)" (Rakesh review).
		return fmt.Errorf("no image line found in %s:/etc/kubernetes/manifests/etcd.yaml — is this a control-plane node with a stacked etcd?", boot.Name)
	}
	img = strings.TrimSpace(img)
	d.logf("    etcd image (from the running static pod): %s", img)

	// initial-cluster must name EVERY member, identically on every master.
	peers := make([]string, 0, len(masters))
	for _, m := range masters {
		peers = append(peers, fmt.Sprintf("%s=https://%s:2380", m.Name, m.AdvertiseIP()))
	}
	initialCluster := strings.Join(peers, ",")

	// shq: the path derives from --backup, i.e. operator input, and this runs
	// under sudo — interpolating it raw is a command-injection hole even
	// though the existence check passed (Copilot review).
	if sz, err := d.sudoCapture(srcNode, "stat -c %s "+shq(snapshot)); err == nil {
		var b float64
		if _, e := fmt.Sscanf(strings.TrimSpace(sz), "%f", &b); e == nil {
			d.logf("    snapshot: %.1f MB", b/(1024*1024))
		}
	}

	// ---- pass 1: stop the control plane everywhere ----
	d.logf("--- stopping the control plane on %d master(s) ---", len(masters))
	for _, m := range masters {
		if err := d.sudoStep(m, "stop control-plane static pods on "+m.Name, stopControlPlaneScript()); err != nil {
			return fmt.Errorf("stop control plane on %s (manifests are in %s — move them back to recover): %w", m.Name, restoreHoldDir, err)
		}
	}

	// ---- pass 2: rebuild every member's data dir from the same snapshot ----
	d.logf("--- restoring etcd data on %d master(s) ---", len(masters))
	for _, m := range masters {
		// Streamed node-to-node: an etcd snapshot can be gigabytes, so it must
		// never be buffered in this process (Copilot review).
		if err := d.Run.StreamFile(srcNode, snapshot, m, restoreStageDir+"/etcd-snapshot.db", "0600"); err != nil {
			return fmt.Errorf("stage snapshot on %s: %w", m.Name, err)
		}
		script := restoreMemberScript(img, m.Name, m.AdvertiseIP(), initialCluster)
		if err := d.sudoStep(m, "etcd snapshot restore on "+m.Name, script); err != nil {
			return fmt.Errorf("restore etcd on %s (control plane is still stopped; manifests in %s): %w", m.Name, restoreHoldDir, err)
		}
	}

	// ---- pass 3: bring the control plane back, wait for a serving apiserver ----
	d.logf("--- restarting the control plane on %d master(s) ---", len(masters))
	for _, m := range masters {
		if err := d.sudoStep(m, "restore static pod manifests on "+m.Name, startControlPlaneScript()); err != nil {
			return fmt.Errorf("restart control plane on %s: %w", m.Name, err)
		}
	}
	if !d.Run.DryRun {
		time.Sleep(restoreSettleDelay) // let every kubelet notice the manifests
	}
	if err := d.sudoStep(boot, "wait for etcd quorum + apiserver", waitAPIHealthyScript(len(masters))); err != nil {
		return fmt.Errorf("cluster did not come back after the restore (check `crictl ps` and `crictl logs` for etcd on each master): %w", err)
	}

	// The restored Node objects carry the SNAPSHOT's nodeInfo (kubelet version,
	// images, capacity) until each kubelet next reports it — and a kubelet with
	// nothing else to say only re-sends the full status every ~5 minutes. The
	// masters' kubelets restarted above, so they self-correct; nudge the workers
	// too, otherwise `kubectl get nodes` shows stale versions for minutes after a
	// restore (hit live: workers read v1.35.1 while running v1.35.6 kubelets).
	// The restart also makes kubelet reconcile away pods the snapshot doesn't
	// know about, instead of leaving them running until the next sync.
	for _, w := range d.Cfg.Workers {
		if err := d.sudoStep(w, "restart kubelet on "+w.Name+" (refresh node status)", onNodePATH+"\nsystemctl restart kubelet"); err != nil {
			d.logf("    WARN: kubelet restart on %s: %v (node status will refresh within ~5m anyway)", w.Name, err)
		}
	}

	d.logf("=== ETCD RESTORE COMPLETE — cluster is back at the snapshot's state ===")
	d.logf("    NOTE: pods created after the snapshot are gone from etcd; their")
	d.logf("    containers are reaped by kubelet on each node within a minute.")
	return nil
}

// resolveBackup turns the --backup value (or the recorded history entry) into
// the node holding the snapshot and its directory, and verifies it is there.
func (d *Deployer) resolveBackup(backup string, masters []model.Node) (model.Node, string, error) {
	backup = strings.TrimSpace(backup)
	if backup == "" {
		// The IN-FLIGHT backup wins: it is the newest anchor that exists (the
		// run happening right now took it), and an operator reaching for
		// restore means "undo what I just started", not "rewind to some older
		// upgrade". Checking history first silently rewound the cluster PAST
		// the fresh snapshot to a much older one — far more data loss than
		// intended (hit live during the restore drill).
		backup = d.pickRecordedBackup()
		if backup == "" {
			// Nothing recorded: fall back to what is actually ON DISK. A backup
			// from a paused or abandoned run is only ever referenced by the
			// in-flight section, and in a real disaster the state file itself
			// may be stale or lost — the snapshots outlive it either way.
			out, err := d.sudoCapture(masters[0], "ls -1d "+backupRoot+"/*/ 2>/dev/null | sort | tail -1")
			if dir := strings.TrimRight(strings.TrimSpace(out), "/"); err == nil && dir != "" {
				d.logf("    no backup recorded in the state file; newest on %s: %s", masters[0].Name, dir)
				backup = masters[0].Name + ":" + dir
			}
		}
		if backup == "" {
			return model.Node{}, "", fmt.Errorf("no backup recorded in the state file and none found under %s on %s — pass --backup <node>:<dir>", backupRoot, masters[0].Name)
		}
		if strings.Contains(backup, ":") {
			d.logf("    restoring from: %s", backup)
		}
	}

	node := masters[0]
	dir := backup
	if i := strings.Index(backup, ":"); i > 0 && !strings.HasPrefix(backup, "/") {
		name, rest := backup[:i], backup[i+1:]
		found := false
		for _, m := range masters {
			if m.Name == name || m.MgmtIP == name {
				node, found = m, true
				break
			}
		}
		if !found {
			return model.Node{}, "", fmt.Errorf("backup names node %q, which is not a master in this cluster", name)
		}
		dir = rest
	}
	snapshot := strings.TrimRight(dir, "/") + "/etcd-snapshot.db"
	if _, err := d.sudoCapture(node, "test -s "+shq(snapshot)+" && echo ok"); err != nil {
		return model.Node{}, "", fmt.Errorf("snapshot %s not found on %s: %w", snapshot, node.Name, err)
	}
	return node, dir, nil
}

// pickRecordedBackup returns the newest backup the state file knows about:
// the in-flight upgrade's anchor first (see resolveBackup), then the most
// recent history entry, else "" so the caller scans the disk.
func (d *Deployer) pickRecordedBackup() string {
	if d.State.Upgrade != nil {
		if p := strings.TrimSpace(d.State.Upgrade.BackupPath); p != "" {
			return p
		}
	}
	for i := len(d.State.UpgradeHistory) - 1; i >= 0; i-- {
		if p := strings.TrimSpace(d.State.UpgradeHistory[i].BackupPath); p != "" {
			return p
		}
	}
	return ""
}

// stopControlPlaneScript moves every control-plane static manifest aside (the
// kubelet then tears the pods down) and waits for the containers to be gone.
// Idempotent: a manifest already held is left where it is.
func stopControlPlaneScript() string {
	return fmt.Sprintf(`%s
set -e
mkdir -p %s
for c in kube-apiserver kube-controller-manager kube-scheduler etcd; do
  [ -f /etc/kubernetes/manifests/$c.yaml ] && mv -f /etc/kubernetes/manifests/$c.yaml %s/$c.yaml
done
for i in $(seq 1 60); do
  LEFT=$(crictl ps 2>/dev/null | grep -cE ' (etcd|kube-apiserver|kube-controller-manager|kube-scheduler) ' || true)
  [ "$LEFT" = "0" ] && { echo "control-plane pods stopped"; exit 0; }
  sleep 2
done
# HARD FAIL, never fall through: the caller's next act is to wipe
# /var/lib/etcd and rebuild it from the snapshot. Doing that under a still
# running etcd corrupts the data dir out from under it and loses the very
# data the restore is meant to bring back. Exiting 0 here (as this did)
# made a stuck kubelet a silent data-loss path (Copilot review).
echo "ERROR: control-plane containers still running after 2m — refusing to restore onto a live etcd:" >&2
crictl ps 2>/dev/null | grep -E 'etcd|kube-apiserver|kube-controller-manager|kube-scheduler' >&2 || true
echo "the manifests are held in %s; move them back to recover, then investigate kubelet on this node" >&2
exit 1`,
		onNodePATH, shq(restoreHoldDir), shq(restoreHoldDir), shq(restoreHoldDir))
}

// restoreMemberScript rebuilds ONE member's data dir from the snapshot, running
// etcdutl (etcdctl on etcd < 3.6) out of the cluster's own etcd image via ctr —
// the host has no etcd binaries and the apiserver is down, so `kubectl exec`
// (how the backup was taken) is not available here.
//
// img/name/ip/initialCluster are all shell-quoted (shq) before being spliced
// in below — during a total-loss restore, name/ip/initialCluster are
// rebuilt from the BACKUP's own metadata (S3-sourced, not local trusted
// config; see status.json/Meta), so they're no more trustworthy than img,
// which the review already flagged for the same class of bug in
// clusterbackup.go's snapshotEtcdDirectScript. ARGS is a bash ARRAY, not a
// quoted string: the previous ARGS="... %s ..." followed by an UNQUOTED
// $ARGS expansion word-splits on IFS with no re-parsing of quote
// characters, so shq()-quoting a value AT THAT string-building step would
// only make quote characters part of etcdutl's literal argument — wrong,
// not a fix. "${ARGS[@]}" (double-quoted array expansion) preserves each
// element's boundary exactly with no second round of splitting, which is
// what actually makes per-value quoting meaningful here. Found in review.
func restoreMemberScript(img, name, ip, initialCluster string) string {
	peerURL := "https://" + ip + ":2380"
	return fmt.Sprintf(`%s
set -e
# etcdutl refuses to write into an existing data dir; keep the old one aside
# until the restore succeeds so a failure here is still recoverable by hand.
# NEVER clobber an existing .ckpctl-old: on a re-run it holds the cluster's
# ORIGINAL data (this attempt's /var/lib/etcd is only a partial restore from
# the failed run), so the old "rm -rf .ckpctl-old; mv" destroyed the last
# recoverable copy on the second attempt — unrecoverable data loss on exactly
# the path an operator retries after a failure (Copilot review).
if [ -d /var/lib/etcd ]; then
  if [ -d /var/lib/etcd.ckpctl-old ]; then
    PARKED=/var/lib/etcd.ckpctl-failed-$(date -u +%%Y%%m%%d-%%H%%M%%S)
    mv /var/lib/etcd "$PARKED"
    echo "kept the earlier original at /var/lib/etcd.ckpctl-old; parked this attempt's data dir at $PARKED"
  else
    mv /var/lib/etcd /var/lib/etcd.ckpctl-old
  fi
fi
# Values go into shell VARIABLES, and the command is assembled with bash
# ARRAYS — not by interpolating shq()'d values into a double-quoted string.
# Bash performs no quote removal on the result of a parameter expansion, so
# building ARGS="... --name 'master-1' ..." and then word-splitting it via an
# unquoted $ARGS hands etcdutl the literal argument 'master-1', quotes
# included: the member name, the --initial-cluster peer list and the snapshot
# path all arrive malformed and the restore fails outright (Copilot review).
# An array keeps each element's identity with no splitting and no stray
# quotes, which is the correct idiom for a built-up argv.
STAGE=%s
NAME=%s
CLUSTER=%s
PEER=%s
IMAGE=%s
CTR="ctr -n k8s.io"
MOUNTS=(--mount "type=bind,src=/var/lib,dst=/var/lib,options=rbind:rw" --mount "type=bind,src=$STAGE,dst=$STAGE,options=rbind:rw")
ARGS=(snapshot restore "$STAGE/etcd-snapshot.db" --name "$NAME" --data-dir /var/lib/etcd --initial-cluster "$CLUSTER" --initial-advertise-peer-urls "$PEER" --skip-hash-check=false)
# etcd >= 3.6 removed `+"`etcdctl snapshot restore`"+` in favour of etcdutl; try
# etcdutl first and fall back so older bundles keep working.
if ! $CTR run --rm --net-host "${MOUNTS[@]}" "$IMAGE" ckpctl-restore-utl-$$ etcdutl "${ARGS[@]}" 2>/tmp/ckpctl-restore.err; then
  echo "etcdutl unavailable or failed; trying etcdctl:"; tail -n 3 /tmp/ckpctl-restore.err || true
  $CTR run --rm --net-host "${MOUNTS[@]}" "$IMAGE" ckpctl-restore-ctl-$$ etcdctl "${ARGS[@]}"
fi
[ -d /var/lib/etcd/member ] || { echo "ERROR: /var/lib/etcd/member missing after restore" >&2; exit 1; }
# The restored data dir is a NEW directory, so it does not inherit the hardened
# ownership — and this used to set it to root:root, undoing CIS 1.1.12 on every
# restored cluster. kube-bench then reported a real ownership failure that the
# shipped waiver, written for the scanner's inability to resolve uid 998 to a
# name, silently covered (Copilot review). Same statement of the rule the node
# hardening applies, so the two cannot drift apart again.
%s
rm -rf "$STAGE"
echo "etcd data restored on $NAME (previous data dir kept at /var/lib/etcd.ckpctl-old)"`,
		onNodePATH,
		shq(restoreStageDir), shq(name), shq(initialCluster), shq(peerURL), shq(img),
		etcdDataDirOwnershipScript())
}

// startControlPlaneScript puts the held manifests back (etcd first, so the
// members are up before the apiservers start dialing them).
func startControlPlaneScript() string {
	return fmt.Sprintf(`%s
set -e
[ -d %s ] || { echo "nothing held on this node"; exit 0; }
for c in etcd kube-apiserver kube-controller-manager kube-scheduler; do
  [ -f %s/$c.yaml ] && mv -f %s/$c.yaml /etc/kubernetes/manifests/$c.yaml
done
rmdir %s 2>/dev/null || true
systemctl restart kubelet
echo "static pod manifests restored"`,
		onNodePATH, shq(restoreHoldDir), shq(restoreHoldDir), shq(restoreHoldDir), shq(restoreHoldDir))
}

// waitAPIHealthyScript waits on the boot master for the apiserver to serve and
// for every etcd member to be back, so "restore complete" means the cluster is
// actually usable rather than merely restarted.
// onNodeKubectl, not onNodePATH: this runs as root under `sudo bash -c`, and on
// a host with no root kubeconfig kubectl falls back to http://localhost:8080 —
// which on a CKP master is our own offline package repo. /readyz then 404s, the
// guard never passes, and after 90 iterations this reports
// "timeout: apiserver/etcd did not come back within 6m" for a restore that
// actually succeeded — during an outage recovery, which is the worst possible
// moment to be told the cluster is still down (Rakesh review on #74; same fault
// as NGCO-410).
func waitAPIHealthyScript(wantEtcd int) string {
	return fmt.Sprintf(`%s
for i in $(seq 1 90); do
  if kubectl get --raw='/readyz' >/dev/null 2>&1; then
    RUNNING=$(kubectl -n kube-system get pods -l component=etcd --no-headers 2>/dev/null | grep -c " Running " || true)
    if [ "$RUNNING" -ge "%d" ]; then echo "apiserver serving, $RUNNING/%d etcd member(s) Running"; kubectl get nodes; exit 0; fi
  fi
  sleep 4
done
echo "timeout: apiserver/etcd did not come back within 6m"; exit 1`,
		onNodeKubectl, wantEtcd, wantEtcd)
}

// restoreSettleDelay is the pause between the manifest restore and the health
// wait, giving the kubelet a beat to notice the manifests. Kept as a named
// value so the wait loop's budget is easy to reason about.
var restoreSettleDelay = 5 * time.Second
