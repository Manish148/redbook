// ckpctl cluster-backup: control-plane disaster recovery independent of the
// API server. Complements `ckpctl velero` (in-cluster, namespace-granular,
// needs a live apiserver) rather than replacing it — this feature backs up
// and restores etcd's data plus the cluster's PKI directly over SSH, so it
// still works when the apiserver (or the whole control plane) is down, which
// is precisely the case `ckpctl velero` cannot touch.
//
// SnapshotEtcdDirect below is deliberately NOT built on `kubectl exec` the
// way `ckpctl upgrade`'s rollback anchor (etcdBackupScript, upgrade.go) is:
// that dependency on a live apiserver is fine for a pre-upgrade backup (the
// cluster is healthy when you take it), but wrong here — a scheduled tick
// must still succeed if the apiserver happens to be flaky, and a "backup"
// that needs kubectl isn't meaningfully independent of the cluster it's
// backing up. This talks to etcd directly via `ctr run --net-host`, the same
// container-invocation pattern internal/deploy/restore.go's restoreMemberScript
// already uses for the restore direction.
//
// Every `ctr run` invocation against the etcd image passes its command as
// plain argv (etcdctl/etcdutl directly), never `sh -c "..."` — confirmed live
// against the real upstream etcd image (quay.io/coreos/etcd) that it ships
// with NO shell at all (`sh`, `/bin/sh` both absent), so a shell-wrapped
// command would fail outright, not just be a style choice.
package deploy

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/etcdbackup"
	"github.com/coredgeio/ckpctl/internal/model"
)

// clusterBackupStageDir is the on-node scratch directory a snapshot is
// staged into before being pulled back to the bastion, and cleaned up
// unconditionally afterward.
const clusterBackupStageDir = "/tmp/ckpctl-clusterbackup"

// snapshotEtcdDirectScript runs entirely against the LIVE, already-running
// etcd member (etcd itself needs no downtime to be snapshotted — only the
// restore direction requires stopping it), then tars up the full cluster PKI
// directory (both the Kubernetes CA and etcd's own CA live under
// /etc/kubernetes/pki, so one tarball captures everything a total-loss
// rebuild needs — see internal/deploy/upgrade.go's etcdBackupScript, whose
// PKI-capture technique this mirrors — that pre-existing script also
// discards tar's stderr with 2>/dev/null; this one deliberately does not,
// capturing it instead so a genuine tar failure is diagnosable rather than
// a bare "exit status 1", found in review). If `etcdctl snapshot status` on
// the freshly-written file fails, the script exits non-zero and writes
// nothing usable — a scheduled tick must never push a corrupt snapshot and
// report success.
// img is shell-quoted (shq) before being spliced into the script below: this
// whole function's output runs as a `sudo bash -c` body, so img sits as a
// raw shell WORD in the $CTR run command lines, not inside the container's
// own argv — an unquoted value lets the OUTER bash interpret it (CWE-78),
// regardless of how trusted its source (etcdImageRefFromNode's grep/awk of
// the node's own etcd.yaml) is thought to be. The parallel node-side path in
// cmd/ckpctl/clusterbackup_tick.go already quotes it the same way; this one
// didn't, found in review.
func snapshotEtcdDirectScript(img string) string {
	return fmt.Sprintf(`%s
set -e
umask 077
rm -rf %[2]s
mkdir -p %[2]s
CTR="ctr -n k8s.io"
MOUNTS="--mount type=bind,src=/etc/kubernetes/pki,dst=/etc/kubernetes/pki,options=rbind:ro --mount type=bind,src=%[2]s,dst=/out,options=rbind:rw"
ETCDCTL_ARGS="--endpoints=https://127.0.0.1:2379 --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key"
$CTR run --rm --net-host $MOUNTS %[3]s ckpctl-snap-$$ etcdctl $ETCDCTL_ARGS snapshot save /out/snapshot.db
$CTR run --rm --net-host $MOUNTS %[3]s ckpctl-snapstatus-$$ etcdctl snapshot status /out/snapshot.db --write-out=table
# capture tar's stderr instead of discarding it, so a real failure (not the
# harmless "Removing leading '/'" notice from -C /) is diagnosable, not just "exit status 1"
TAR_ERR=$(tar -czf %[2]s/pki.tar.gz -C / etc/kubernetes/pki 2>&1 >/dev/null) || { echo "ERROR: tar failed: $TAR_ERR" >&2; exit 1; }
chmod 600 %[2]s/snapshot.db %[2]s/pki.tar.gz
ls -lh %[2]s`, onNodePATH, clusterBackupStageDir, shq(img))
}

// clusterBackupCleanupScript removes the on-node scratch dir — called
// unconditionally (success or failure) so a failed backup attempt never
// leaves a plaintext etcd snapshot + PKI tarball sitting on disk.
func clusterBackupCleanupScript() string {
	return fmt.Sprintf("%s\nrm -rf %s", onNodePATH, clusterBackupStageDir)
}

// etcdImageRefFromNode reads the etcd image reference off the node's own
// live static-pod manifest — the same read internal/deploy/restore.go's
// RestoreEtcd does inline, duplicated here rather than shared: restore.go is
// live-tested, working code, and this feature's read has slightly different
// error framing (SnapshotEtcdDirect is a read against a HEALTHY node, so a
// missing manifest here means "not a control-plane node," not "the disaster
// already happened").
//
// gsub strips any surrounding double quotes: renderEtcdManifest writes a
// YAML-double-quoted image scalar (see its own doc comment), and a Path-C
// bootstrap's manifest is what kubeadm leaves in place permanently — so
// this read must tolerate the quoted form, not just kubeadm's own unquoted
// one. Found in review.
func (d *Deployer) etcdImageRefFromNode(node model.Node) (string, error) {
	out, err := d.sudoCapture(node, `set -e
grep -E '^\s+image:' /etc/kubernetes/manifests/etcd.yaml | head -1 | awk '{gsub(/"/,"",$2); print $2}'`)
	if err != nil {
		return "", fmt.Errorf("read the etcd image from %s:/etc/kubernetes/manifests/etcd.yaml: %w", node.Name, err)
	}
	img := strings.TrimSpace(out)
	if img == "" {
		return "", fmt.Errorf("no image line found in %s:/etc/kubernetes/manifests/etcd.yaml — is this a control-plane node with a stacked etcd?", node.Name)
	}
	return img, nil
}

// SnapshotEtcdDirect takes a fresh etcd snapshot plus a PKI tarball from
// node, entirely via SSH — no kubectl, no dependency on the apiserver being
// reachable, so this is the manual backup path (`ckpctl cluster-backup
// backup`) and the primitive the scheduled node-side script (§ timer,
// InstallBackupTimer) is templated from. The caller is responsible for
// etcdbackup.Pack + etcdbackup.Encrypt + etcdbackup.Push; this only produces
// the two raw plaintext files and pulls them back to the bastion.
//
// img is returned alongside meta, not inside it: it must reach Pack (sealed
// into the encrypted payload, the only place path C bootstrap now trusts it
// from — see Meta's doc comment and archive.go's etcdImageEntry), and never
// meta.Success/meta's own JSON encoding, so a caller can't accidentally
// route it back into the plaintext status.json sidecar this fix moved it
// out of.
func (d *Deployer) SnapshotEtcdDirect(node model.Node) (snapshotDB, pkiTarball []byte, meta etcdbackup.Meta, img string, err error) {
	// etcdImageRefFromNode below is this function's first remote command —
	// must bootstrap key auth before it, not rely on the caller having done
	// so: a fresh --ssh-password invocation with no key already trusted
	// otherwise fails here outright (Runner.Sudo uses BatchMode, which
	// refuses password auth). Caught by Copilot review.
	if err := d.Run.EnsureKeyAuth([]model.Node{node}); err != nil {
		return nil, nil, etcdbackup.Meta{}, "", fmt.Errorf("ssh key bootstrap: %w", err)
	}
	img, err = d.etcdImageRefFromNode(node)
	if err != nil {
		return nil, nil, etcdbackup.Meta{}, "", err
	}
	d.logf("    [%s] etcd image (from the running static pod): %s", node.Name, img)

	defer func() {
		// Best-effort: the plaintext snapshot/PKI files must not linger on
		// disk regardless of whether the run above succeeded.
		if cerr := d.sudoStep(node, "clean up backup staging dir on "+node.Name, clusterBackupCleanupScript()); cerr != nil {
			d.logf("    WARN: cleanup on %s: %v (safe to remove %s by hand)", node.Name, cerr, clusterBackupStageDir)
		}
	}()

	if err := d.sudoStep(node, "take etcd snapshot + PKI tarball on "+node.Name, snapshotEtcdDirectScript(img)); err != nil {
		return nil, nil, etcdbackup.Meta{
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
			SourceNode: node.Name,
			Success:    false,
			FailReason: err.Error(),
		}, "", fmt.Errorf("snapshot etcd on %s: %w", node.Name, err)
	}

	snapshotDB, err = d.Run.Download(node, clusterBackupStageDir+"/snapshot.db", true)
	if err != nil {
		return nil, nil, etcdbackup.Meta{}, "", fmt.Errorf("download snapshot from %s: %w", node.Name, err)
	}
	pkiTarball, err = d.Run.Download(node, clusterBackupStageDir+"/pki.tar.gz", true)
	if err != nil {
		return nil, nil, etcdbackup.Meta{}, "", fmt.Errorf("download PKI tarball from %s: %w", node.Name, err)
	}

	m := etcdbackup.Meta{
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		K8sVersion: d.Cfg.K8sVersion,
		SourceNode: node.Name,
		VIP:        d.Cfg.VIP,
		HasPKI:     true,
		Success:    true,
	}
	return snapshotDB, pkiTarball, m, img, nil
}

// --- scheduled backup: installing/removing the systemd timer on masters ---
//
// The timer's ExecStart is `ckpctl cluster-backup tick`, not a shell script
// — see cmd/ckpctl/clusterbackup_tick.go's package doc for why (reusing the
// already-verified Go Pack/Encrypt/Push code path instead of hand-rolling
// SigV4 signing in bash). That means the node needs its OWN copy of the
// ckpctl binary: pushed to /usr/local/bin/ckpctl, the SAME path
// internal/pack's bundle-install serve-repo mechanism already uses on nodes
// (confirmed by reading internal/pack/pack.go — not a new node-side
// footprint this feature invents, an existing convention it reuses).
// ClusterBackupPubKeyPath / ClusterBackupS3EnvPath are exported (unlike the
// other paths below): cmd/ckpctl/clusterbackup_tick.go's node-local tick
// command reads both, on a different host, unattended, potentially months
// after InstallBackupTimer wrote them — cmd/ckpctl already imports
// internal/deploy, so there was never a reason for that file to keep its
// own independent copy of the same two literal strings (found in review: it
// did, which meant an edit to one and not the other would silently break
// every scheduled tick with a confusing "file not found", discoverable only
// via journalctl on a master, not from the bastion).
const (
	ClusterBackupPubKeyPath  = "/etc/ckpctl/cluster-backup.pub"
	ClusterBackupS3EnvPath   = "/etc/ckpctl/cluster-backup-s3.env"
	clusterBackupServicePath = "/etc/systemd/system/ckpctl-cluster-backup.service"
	clusterBackupTimerPath   = "/etc/systemd/system/ckpctl-cluster-backup.timer"
	clusterBackupSelfBinPath = "/usr/local/bin/ckpctl"
)

// clusterBackupServiceUnit is the oneshot service the timer fires.
// TimeoutStartSec=0 (no limit) rather than systemd's own default (90s on
// most distros): a real tick does a snapshot save, a PKI tar, GPG
// encryption, and an S3 upload in sequence, any of which can legitimately
// exceed 90s (especially the upload, over a slow/loaded link) — the
// default would have systemd kill an otherwise-succeeding scheduled backup
// partway through. Caught by Copilot review.
func clusterBackupServiceUnit(intervalSeconds int) string {
	return fmt.Sprintf(`[Unit]
Description=ckpctl cluster-backup: etcd + PKI snapshot to S3, independent of the API server

[Service]
Type=oneshot
TimeoutStartSec=0
ExecStart=%s cluster-backup tick --interval-seconds=%d
`, clusterBackupSelfBinPath, intervalSeconds)
}

// clusterBackupTimerUnit uses OnUnitActiveSec (a simple, monotonic "every N
// seconds since the service last activated" timer) rather than OnCalendar —
// deliberately: OnCalendar's expressions don't correspond to a single fixed
// interval-in-seconds (recurrence can vary with DST/month lengths/etc.),
// which the tick's own window-ID coordination (WINDOW = now/interval, see
// clusterbackup_tick.go) needs to be well-defined. OnUnitActiveSec gives
// that for free, at the cost of not supporting cron-style "run at 2am"
// scheduling — an accepted tradeoff for a background DR backup, where "every
// N hours" is what every real precedent (RKE2, Rancher) actually uses.
// RandomizedDelaySec spreads load (S3/etcd) across masters even though
// correctness no longer depends on it (the window-marker CAS makes only one
// master's attempt actually count, see claimBackupWindow).
func clusterBackupTimerUnit(interval time.Duration) string {
	jitter := interval / 4
	if jitter > 5*time.Minute {
		jitter = 5 * time.Minute
	}
	return fmt.Sprintf(`[Unit]
Description=ckpctl cluster-backup schedule

[Timer]
OnBootSec=5min
OnUnitActiveSec=%s
RandomizedDelaySec=%s
Persistent=true

[Install]
WantedBy=timers.target
`, interval, jitter)
}

// clusterBackupS3EnvFile renders the KEY=VALUE file loadClusterBackupS3Env
// (cmd/ckpctl/clusterbackup_tick.go) parses on-node.
func clusterBackupS3EnvFile(s3 etcdbackup.S3Target) (string, error) {
	b, err := etcdbackup.MarshalS3Env(s3)
	return string(b), err
}

// clusterBackupEnableTimerScript reloads systemd and enables the timer —
// separate from the file pushes so a failure here still leaves useful
// diagnostics (the files are already in place; the operator can retry
// `systemctl enable --now` by hand while investigating).
func clusterBackupEnableTimerScript() string {
	return onNodePATH + "\nsystemctl daemon-reload && systemctl enable --now ckpctl-cluster-backup.timer"
}

// clusterBackupDisableTimerScript is RemoveBackupTimer's per-node cleanup —
// deliberately does NOT remove /usr/local/bin/ckpctl: that path is shared
// with internal/pack's bundle-install serve-repo use, so removing it here
// could break an unrelated feature that happens to share the node.
func clusterBackupDisableTimerScript() string {
	return onNodePATH + `
systemctl disable --now ckpctl-cluster-backup.timer 2>/dev/null || true
rm -f ` + clusterBackupTimerPath + ` ` + clusterBackupServicePath + `
systemctl daemon-reload
rm -f ` + ClusterBackupPubKeyPath + ` ` + ClusterBackupS3EnvPath
}

// InstallBackupTimer pushes the operator's PUBLIC key (never the private
// one — asymmetric GPG, masters can encrypt but never decrypt), the S3
// target, a copy of this ckpctl binary, and a systemd timer to every master
// in masters, then enables it. Idempotent: re-running with a new interval or
// S3 target overwrites the previous configuration cleanly (systemd handles
// re-enabling an already-enabled timer unit fine).
func (d *Deployer) InstallBackupTimer(masters []model.Node, interval time.Duration, pubKey []byte, s3 etcdbackup.S3Target) error {
	if interval <= 0 {
		return fmt.Errorf("cluster-backup schedule: interval must be positive")
	}
	// Fail before touching any master, not after staging on some of them —
	// see ValidatePublicKeyOnly's own doc comment for what this guards
	// against.
	if err := etcdbackup.ValidatePublicKeyOnly(d.Run, pubKey); err != nil {
		return fmt.Errorf("cluster-backup schedule: %w", err)
	}
	// The upload loop below is this function's first remote command — must
	// bootstrap key auth before it, not rely on the caller having done so:
	// a fresh --ssh-password invocation with no key already trusted
	// otherwise fails outright on the first master (Runner.Sudo/UploadBytes
	// use BatchMode, which refuses password auth). Caught by Copilot
	// review.
	if err := d.Run.EnsureKeyAuth(masters); err != nil {
		return fmt.Errorf("cluster-backup schedule: ssh key bootstrap: %w", err)
	}
	selfPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("cluster-backup schedule: resolve own binary path: %w", err)
	}
	selfBytes, err := os.ReadFile(selfPath)
	if err != nil {
		return fmt.Errorf("cluster-backup schedule: read own binary (%s): %w", selfPath, err)
	}

	service := clusterBackupServiceUnit(int(interval.Seconds()))
	timerUnit := clusterBackupTimerUnit(interval)
	s3Env, err := clusterBackupS3EnvFile(s3)
	if err != nil {
		return fmt.Errorf("cluster-backup schedule: %w", err)
	}

	for _, m := range masters {
		d.logf("    [%s] installing cluster-backup timer (interval %s)", m.Name, interval)
		if _, err := d.Run.UploadBytes(m, selfBytes, clusterBackupSelfBinPath, "0755", true); err != nil {
			return fmt.Errorf("push ckpctl binary to %s: %w", m.Name, err)
		}
		if _, err := d.Run.UploadBytes(m, pubKey, ClusterBackupPubKeyPath, "0644", true); err != nil {
			return fmt.Errorf("push public key to %s: %w", m.Name, err)
		}
		if _, err := d.Run.UploadBytes(m, []byte(s3Env), ClusterBackupS3EnvPath, "0600", true); err != nil {
			return fmt.Errorf("push S3 config to %s: %w", m.Name, err)
		}
		if _, err := d.Run.UploadBytes(m, []byte(service), clusterBackupServicePath, "0644", true); err != nil {
			return fmt.Errorf("push service unit to %s: %w", m.Name, err)
		}
		if _, err := d.Run.UploadBytes(m, []byte(timerUnit), clusterBackupTimerPath, "0644", true); err != nil {
			return fmt.Errorf("push timer unit to %s: %w", m.Name, err)
		}
		if err := d.sudoStep(m, "enable cluster-backup timer on "+m.Name, clusterBackupEnableTimerScript()); err != nil {
			return fmt.Errorf("enable timer on %s: %w", m.Name, err)
		}
	}

	// Recording state here (rather than leaving it to the caller) is safe
	// regardless of whether masters is the FULL master list (`cluster-backup
	// schedule`) or a single new master (AddNodes' hook, lifecycle.go): the
	// recorded interval/bucket describe the SCHEDULE's config, not which
	// subset of masters this particular call touched, so it's accurate
	// either way. RemoveBackupTimer below can't make the same claim (see its
	// own doc comment), which is why the two aren't symmetric here.
	//
	// Mutates the schedule fields on the EXISTING state object (via
	// clusterBackupStateOrNew) rather than replacing it wholesale — this
	// used to overwrite d.State.ClusterBackup with a brand-new struct,
	// silently erasing LastManualBackupAt/LastRestoreAt/LastRestoreMode/
	// LastVerifyAt/LastVerifyResult every time the schedule was
	// (re)installed, including the AddNodes propagation hook running on
	// every new master join. Caught by Copilot review.
	st := clusterBackupStateOrNew(d.State.ClusterBackup)
	st.ScheduleInstalled = true
	st.Interval = interval.String()
	st.S3Bucket = s3.Bucket
	d.State.ClusterBackup = st
	return d.saveState()
}

// RemoveBackupTimer tears the timer down on every master in masters —
// called both by `cluster-backup schedule --remove` (masters = every
// master; the schedule really is gone) and by DeleteNodes when a single
// master leaves the cluster (masters = just that one; the schedule is still
// active on the survivors). Because the two calls mean different things for
// State.ClusterBackup.ScheduleInstalled, this function deliberately does
// NOT touch state itself — `cluster-backup schedule --remove` clears it
// explicitly via ClearClusterBackupSchedule after a full removal succeeds.
func (d *Deployer) RemoveBackupTimer(masters []model.Node) error {
	// Same reasoning as InstallBackupTimer: this loop's sudoStep is the
	// first remote command, so key auth must be bootstrapped before it.
	if err := d.Run.EnsureKeyAuth(masters); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	for _, m := range masters {
		if err := d.sudoStep(m, "remove cluster-backup timer from "+m.Name, clusterBackupDisableTimerScript()); err != nil {
			return fmt.Errorf("remove timer from %s: %w", m.Name, err)
		}
	}
	return nil
}

// ClearClusterBackupSchedule records that the schedule has been fully
// removed — called by `cluster-backup schedule --remove` after
// RemoveBackupTimer succeeds for every master, never by the per-node
// DeleteNodes hook (see RemoveBackupTimer's doc comment for why). Mutates
// ScheduleInstalled on the existing state object rather than replacing it
// wholesale, for the same reason as InstallBackupTimer above: a schedule
// removal must not erase restore/verify history unrelated to the schedule
// itself. Caught by Copilot review.
func (d *Deployer) ClearClusterBackupSchedule() error {
	st := clusterBackupStateOrNew(d.State.ClusterBackup)
	st.ScheduleInstalled = false
	d.State.ClusterBackup = st
	return d.saveState()
}

// SyncBackupTimerToNewMaster propagates an ALREADY-installed cluster-backup
// schedule to a newly-joined master (called from AddNodes, lifecycle.go,
// right after the new master finishes joining) — a no-op if no schedule is
// currently installed. The operator's pubkey/S3 credentials are deliberately
// never persisted in ckpctl-state.json (only the interval/bucket are, for
// display — see ClusterBackupState), so this reads them back from an
// EXISTING, already-configured master (source) via Runner.Download rather
// than trying to reconstruct them.
func (d *Deployer) SyncBackupTimerToNewMaster(source, target model.Node) error {
	if d.State.ClusterBackup == nil || !d.State.ClusterBackup.ScheduleInstalled {
		return nil
	}
	interval, err := time.ParseDuration(d.State.ClusterBackup.Interval)
	if err != nil {
		return fmt.Errorf("cluster-backup: recorded interval %q is invalid: %w", d.State.ClusterBackup.Interval, err)
	}
	pubKey, err := d.Run.Download(source, ClusterBackupPubKeyPath, true)
	if err != nil {
		return fmt.Errorf("cluster-backup: read public key from %s: %w", source.Name, err)
	}
	s3Bytes, err := d.Run.Download(source, ClusterBackupS3EnvPath, true)
	if err != nil {
		return fmt.Errorf("cluster-backup: read S3 config from %s: %w", source.Name, err)
	}
	s3, err := etcdbackup.ParseS3Env(s3Bytes)
	if err != nil {
		return fmt.Errorf("cluster-backup: parse S3 config from %s: %w", source.Name, err)
	}
	d.logf("    [%s] propagating cluster-backup schedule from %s", target.Name, source.Name)
	return d.InstallBackupTimer([]model.Node{target}, interval, pubKey, s3)
}

// RecordClusterBackupVerify records the result of `ckpctl cluster-backup
// verify` — bastion-local only, never pushed back to S3 (keeps the
// bastion's S3 role read+decrypt-only for verify, matching the
// least-privilege split the rest of this feature already follows). Creates
// State.ClusterBackup if verify is run before any `schedule` call.
func (d *Deployer) RecordClusterBackupVerify(result string) error {
	if d.State.ClusterBackup == nil {
		d.State.ClusterBackup = &ClusterBackupState{}
	}
	d.State.ClusterBackup.LastVerifyAt = time.Now().UTC().Format(time.RFC3339)
	d.State.ClusterBackup.LastVerifyResult = result
	return d.saveState()
}

// RecordClusterBackupManual records a successful `ckpctl cluster-backup
// backup` (the manual, one-off snapshot path) — bastion-local only, same
// shape as RecordClusterBackupVerify. Without this, ClusterBackupState's
// own doc comment claims manual backups are tracked, but
// LastManualBackupAt stayed permanently empty regardless of how many
// manual backups actually succeeded. Caught by Copilot review.
func (d *Deployer) RecordClusterBackupManual(at time.Time) error {
	if d.State.ClusterBackup == nil {
		d.State.ClusterBackup = &ClusterBackupState{}
	}
	d.State.ClusterBackup.LastManualBackupAt = at.UTC().Format(time.RFC3339)
	return d.saveState()
}

// --- restore, paths A (in-place) and B (single-survivor) ---
//
// RestoreClusterFromPayload rebuilds every master in masters' etcd data from
// one decrypted, unpacked backup payload. Paths A and B are deliberately
// the SAME function, not a fork: A passes every current master, B passes
// just the survivor — restore.go's own RestoreEtcd already works this way
// (its --initial-cluster is built from whatever node list it's given), and
// there's no reason to duplicate that here.
//
// Reuses restore.go's three-pass stop/restore/start structure —
// stopControlPlaneScript, restoreMemberScript, startControlPlaneScript,
// waitAPIHealthyScript — live-tested via `ckpctl upgrade rollback`,
// unmodified. The only real difference from RestoreEtcd: this feature's
// snapshot is already-decrypted, in-memory bytes (fetched+decrypted from
// S3), not a path RestoreEtcd's resolveBackup finds on local disk — so
// staging uses UploadBytes here instead of RestoreEtcd's StreamFile.
// UploadBytes buffers the whole payload (base64-encoded, so ~1.3x) in this
// process's memory; StreamFile's disk-to-disk piping avoids that but has no
// in-memory-bytes equivalent to stream FROM. Fine for the etcd snapshot
// sizes real clusters produce, but a real limitation for a very large
// snapshot — flagged here rather than silently assumed away.
//
// mode records which path the CALLER already determined this to be
// ("in-place" or "single-survivor", from RestoreReport.RestorePath()) —
// used only for State.ClusterBackup.LastRestoreMode bookkeeping. Passed in
// rather than re-inferred from len(masters): inferring "single-survivor"
// from a 1-master list mislabels a genuinely healthy, fully-reachable
// single-master (all-in-one) cluster doing an ordinary in-place restore as
// a degraded recovery that never happened (found in review — `ckpctl
// cluster-backup status` would show wrong history after the fact).
func (d *Deployer) RestoreClusterFromPayload(masters []model.Node, snapshotDB, pkiTarball []byte, mode string) error {
	if len(masters) == 0 {
		return fmt.Errorf("cluster-backup restore: no masters given")
	}
	_ = pkiTarball // path A/B never touch PKI — only path C (bootstrap) needs it, see BootstrapClusterFromPayload
	if err := d.Run.EnsureKeyAuth(masters); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	boot := masters[0]

	img, err := d.etcdImageRefFromNode(boot)
	if err != nil {
		return fmt.Errorf("cluster-backup restore: %w", err)
	}
	d.logf("    etcd image (from the running static pod): %s", img)

	peers := make([]string, 0, len(masters))
	for _, m := range masters {
		peers = append(peers, fmt.Sprintf("%s=https://%s:2380", m.Name, m.AdvertiseIP()))
	}
	initialCluster := strings.Join(peers, ",")

	d.logf("=== CLUSTER-BACKUP RESTORE (%d master(s)) ===", len(masters))
	d.logf("    every cluster change made after this backup will be discarded")

	// ---- pass 1: stop the control plane everywhere ----
	d.logf("--- stopping the control plane on %d master(s) ---", len(masters))
	for _, m := range masters {
		if err := d.sudoStep(m, "stop control-plane static pods on "+m.Name, stopControlPlaneScript()); err != nil {
			return fmt.Errorf("stop control plane on %s (manifests are in %s — move them back to recover): %w", m.Name, restoreHoldDir, err)
		}
	}

	// ---- pass 2: rebuild every member's data dir from the payload ----
	d.logf("--- restoring etcd data on %d master(s) ---", len(masters))
	for _, m := range masters {
		if _, err := d.Run.UploadBytes(m, snapshotDB, restoreStageDir+"/etcd-snapshot.db", "0600", true); err != nil {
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
		time.Sleep(restoreSettleDelay)
	}
	if err := d.sudoStep(boot, "wait for etcd quorum + apiserver", waitAPIHealthyScript(len(masters))); err != nil {
		return fmt.Errorf("cluster did not come back after the restore (check `crictl ps` and `crictl logs` for etcd on each master): %w", err)
	}

	d.State.ClusterBackup = clusterBackupStateOrNew(d.State.ClusterBackup)
	d.State.ClusterBackup.LastRestoreAt = time.Now().UTC().Format(time.RFC3339)
	d.State.ClusterBackup.LastRestoreMode = mode
	// This restore (in-place or single-survivor) just waited for a healthy
	// etcd quorum + apiserver above — that's a genuinely live cluster again,
	// same as a successful Deploy or BootstrapClusterFromPayload. If this
	// state previously described a cluster `ckpctl uninstall` tore down,
	// that's no longer true. Missed in the first pass — only
	// BootstrapClusterFromPayload's equivalent success point got this,
	// leaving `ckpctl info` refusing a cluster this restore had actually
	// brought back (caught in a Copilot re-review).
	d.State.DestroyedAt = ""
	if err := d.saveState(); err != nil {
		d.logf("    WARN: restore succeeded but recording it to state failed: %v", err)
	}

	d.logf("=== CLUSTER-BACKUP RESTORE COMPLETE ===")
	return nil
}

// clusterBackupStateOrNew returns cur, or a fresh *ClusterBackupState if cur
// is nil — restore can be the first cluster-backup operation ever run
// against this state file (e.g. recovering onto a cluster that pre-dates
// `schedule` ever being installed).
func clusterBackupStateOrNew(cur *ClusterBackupState) *ClusterBackupState {
	if cur != nil {
		return cur
	}
	return &ClusterBackupState{}
}

// --- restore, path C: bootstrap a control plane from nothing but the backup ---
//
// BootstrapClusterFromPayload is the largest, riskiest piece of this
// feature — the plan's own explicit call-out. It has NOT been live-tested
// (deferred, same as the rest of this branch's restore mechanics); the
// `kubeadm init --skip-phases=etcd` + a hand-placed manifest interaction in
// particular is new and unverified. Documented in detail here specifically
// because it's the piece most likely to need real iteration once tested.
//
// Sequence on the FIRST new master only (d.Cfg.Bootstrap()) — remaining
// masters/workers in d.Cfg join afterward via the caller's own unmodified
// AddNodes, not from inside this function:
//  1. phaseBaseline-equivalent on just this node (packages/containerd/etc.)
//  2. restore the PKI CA bundle into /etc/kubernetes/pki — kubeadm detects
//     existing CA files and mints fresh LEAF certs from them for whatever
//     SANs THIS run's config specifies (the new VIP/IPs, not the backup's
//     original ones) — confirmed against Kubernetes' own cert-management
//     docs; this is the mechanism that makes cross-site restore free.
//  3. restore etcd data as a single-member cluster — reuses
//     restoreMemberScript exactly as paths A/B do, parameterized by THIS
//     node's own name/IP (not whatever the original member was).
//  4. write a FRESH etcd static-pod manifest (renderEtcdManifest) instead
//     of replaying the backup's original one — the original would have the
//     WRONG peer URLs for a new/different IP. Written before kubeadm init
//     so kubelet (started during kubeadm init's own kubelet-start phase)
//     picks it up as if kubeadm had generated it itself.
//  5. `kubeadm init --config <cfg for the NEW topology> --skip-phases=etcd
//     --upload-certs` — kubeadm handles certs/kubeconfigs/other static pods;
//     etcd is already up from steps 3-4.
//  6. kube-vip install + swap (existing bootstrap functions, unmodified).
//  7. poll health (waitAPIHealthyScript, reused).
//
// etcdImage is the image ref sealed inside the backup's own encrypted
// payload (see etcdbackup.Pack/Unpack) — there is no live etcd pod on a bare
// host to discover this from the way every OTHER restore path does
// (SnapshotEtcdDirect/RestoreClusterFromPayload both read it off an
// already-running node); the backup has to carry it. It must come from
// there (or an explicit operator-supplied override), never from the
// plaintext status.json sidecar — see Meta's doc comment for why.
func (d *Deployer) BootstrapClusterFromPayload(pkiTarball, snapshotDB []byte, etcdImage string) error {
	boot, ok := d.Cfg.Bootstrap()
	if !ok {
		return fmt.Errorf("cluster-backup restore --bootstrap: no master configured as the new bootstrap target (pass --masters)")
	}
	if strings.TrimSpace(etcdImage) == "" {
		return fmt.Errorf("cluster-backup restore --bootstrap: this backup has no recorded etcd image (taken by an older ckpctl?) — cannot bootstrap without knowing which etcd image to run")
	}
	// A path-C target is, by design, often a genuinely NEW bare host (that's
	// the whole point — same-site replacement hardware or a cross-site
	// rebuild) with no SSH key pre-trusted yet. EnsureKeyAuth is the only
	// place a supplied --ssh-password is ever consumed (every other SSH call
	// only ever adds -i <key>, never falls back to password auth) — every
	// other SSH-driving entry point in this codebase calls it first
	// (RestoreClusterFromPayload above, AddNodes, RestoreEtcd, Uninstall,
	// ...); this one didn't, which would fail the primary use case at the
	// very first SSH step with permission-denied.
	if err := d.Run.EnsureKeyAuth([]model.Node{boot}); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	k8s, err := model.ParseK8sVersion(d.Cfg.K8sVersion)
	if err != nil {
		return fmt.Errorf("cluster-backup restore --bootstrap: invalid --k8s-version: %w", err)
	}
	d.k8s = k8s

	d.logf("=== CLUSTER-BACKUP BOOTSTRAP onto %s (new topology) ===", boot.Name)

	// 1. baseline just the bootstrap node — the rest of the topology is
	// baselined by the caller's own AddNodes when it joins them afterward.
	label := "baseline [airgap mirror] (swap/modules/sysctl/containerd/packages)"
	if d.Cfg.Online {
		label = "baseline [online/upstream] (swap/modules/sysctl/containerd/packages)"
	}
	if d.Cfg.BYOH {
		if err := d.baselineBYOHNode(boot); err != nil {
			return fmt.Errorf("baseline %s: %w", boot.Name, err)
		}
	} else if err := d.sudoStep(boot, label, d.baselineScript()); err != nil {
		return fmt.Errorf("baseline %s: %w", boot.Name, err)
	}

	// 2. restore the PKI CA bundle.
	if _, err := d.Run.UploadBytes(boot, pkiTarball, restoreStageDir+"/pki.tar.gz", "0600", true); err != nil {
		return fmt.Errorf("stage PKI bundle on %s: %w", boot.Name, err)
	}
	if err := d.sudoStep(boot, "restore cluster PKI on "+boot.Name, restorePKICABundleScript()); err != nil {
		return fmt.Errorf("restore PKI on %s: %w", boot.Name, err)
	}

	// 3. restore etcd as a single-member cluster at THIS node's identity —
	// identical mechanics to paths A/B (restoreMemberScript), just a
	// 1-member --initial-cluster naming the new node, not the original.
	img := etcdImage
	initialCluster := fmt.Sprintf("%s=https://%s:2380", boot.Name, boot.AdvertiseIP())
	if _, err := d.Run.UploadBytes(boot, snapshotDB, restoreStageDir+"/etcd-snapshot.db", "0600", true); err != nil {
		return fmt.Errorf("stage snapshot on %s: %w", boot.Name, err)
	}
	if err := d.sudoStep(boot, "etcd snapshot restore (single-member) on "+boot.Name, restoreMemberScript(img, boot.Name, boot.AdvertiseIP(), initialCluster)); err != nil {
		return fmt.Errorf("restore etcd on %s: %w", boot.Name, err)
	}

	// 4. fresh etcd manifest — NOT the backup's original (wrong peer URLs
	// for a new/different IP) — written before kubeadm init so kubelet
	// picks it up during its own kubelet-start phase.
	if _, err := d.Run.Sudo(boot, "mkdir -p /etc/kubernetes/manifests"); err != nil {
		return fmt.Errorf("ensure manifests dir on %s: %w", boot.Name, err)
	}
	manifest := renderEtcdManifest(img, boot.Name, boot.AdvertiseIP(), initialCluster)
	if _, err := d.Run.WriteFile(boot, "/etc/kubernetes/manifests/etcd.yaml", manifest, "0644", true); err != nil {
		return fmt.Errorf("write etcd manifest on %s: %w", boot.Name, err)
	}

	// 5. kube-vip BEFORE init (same ordering as phaseControlPlaneInit) so
	// the VIP is served while kubeadm brings the apiserver up.
	if d.Cfg.KubeVIPEnabled() {
		if err := d.installKubeVIPManifest(boot, false); err != nil {
			return err
		}
	}
	if strings.TrimSpace(boot.NodeIP) != "" {
		if err := d.setNodeIP(boot); err != nil {
			return err
		}
	}

	if _, err := d.Run.Sudo(boot, "mkdir -p /etc/kubernetes"); err != nil {
		return fmt.Errorf("ensure /etc/kubernetes on %s: %w", boot.Name, err)
	}
	cfgYAML := GenerateInitConfig(d.Cfg, d.k8s)
	if _, err := d.Run.WriteFile(boot, kubeadmConfigPath, cfgYAML, "0644", true); err != nil {
		return fmt.Errorf("write kubeadm config: %w", err)
	}
	initCmd := fmt.Sprintf("%s\nset -e\nkubeadm init --config %s --skip-phases=etcd --upload-certs", onNodePATH, kubeadmConfigPath)
	if err := d.sudoStep(boot, "kubeadm init --skip-phases=etcd", initCmd); err != nil {
		return fmt.Errorf("kubeadm init on %s (etcd was already restored — check crictl ps/logs for etcd before retrying): %w", boot.Name, err)
	}

	if err := d.configureKubectl(boot); err != nil {
		return err
	}
	if d.Cfg.KubeVIPEnabled() {
		if err := d.swapKubeVIPKubeconfig(boot); err != nil {
			return err
		}
		if err := d.waitKubeVIP(boot); err != nil {
			return err
		}
	}
	if err := d.useLocalAPIOnMaster(boot); err != nil {
		return err
	}

	// 6. cleanup the staged snapshot/PKI (best-effort).
	if err := d.sudoStep(boot, "clean up bootstrap staging dir on "+boot.Name, clusterBackupCleanupScript()); err != nil {
		d.logf("    WARN: cleanup on %s: %v", boot.Name, err)
	}

	// 7. poll health.
	if err := d.sudoStep(boot, "wait for etcd quorum + apiserver", waitAPIHealthyScript(1)); err != nil {
		return fmt.Errorf("cluster did not come up after bootstrap (check crictl ps/logs on %s): %w", boot.Name, err)
	}

	d.State.ClusterBackup = clusterBackupStateOrNew(d.State.ClusterBackup)
	d.State.ClusterBackup.LastRestoreAt = time.Now().UTC().Format(time.RFC3339)
	d.State.ClusterBackup.LastRestoreMode = "bootstrap"
	// A total-loss bootstrap lands on brand-new/bare host(s) with none of
	// the old cluster's state carried over — including any previously
	// installed cluster-backup timer, pubkey, or S3 env file, none of
	// which exist on these hosts regardless of what the OLD state file
	// (loaded from wherever this command was run) says. Leaving
	// ScheduleInstalled=true stale here would make `status` assume a
	// schedule that doesn't exist, and the AddNodes propagation hook would
	// try to read the pubkey/S3 env off this bootstrap master and fail (or
	// worse, silently propagate nothing). Caught by Copilot review.
	d.State.ClusterBackup.ScheduleInstalled = false
	d.State.ClusterBackup.Interval = ""
	d.State.ClusterBackup.S3Bucket = ""
	// A successful bootstrap here establishes a genuinely live cluster,
	// same as a successful Deploy — if this state previously described a
	// cluster torn down by `ckpctl uninstall` (e.g. restoring onto new
	// hardware after deciding not to redeploy normally), that's no longer
	// true (caught in a Copilot re-review of the Deploy-side fix).
	d.State.DestroyedAt = ""
	d.snapshotConfigToState()
	if err := d.saveState(); err != nil {
		d.logf("    WARN: bootstrap succeeded but recording it to state failed: %v", err)
	}

	d.logf("=== CLUSTER-BACKUP BOOTSTRAP COMPLETE on %s ===", boot.Name)
	d.logf("    join the rest of the topology with: ckpctl node add --masters ... --workers ...")
	return nil
}

// renderEtcdManifest builds a minimal etcd static-pod manifest matching the
// shape kubeadm itself generates — used instead of replaying the backup's
// original manifest (which would carry the WRONG peer URLs for a
// new/different node identity, see BootstrapClusterFromPayload's doc
// comment). --initial-cluster-state=existing (not "new"): the data dir was
// just populated by etcdutl/etcdctl snapshot restore, which already stamped
// cluster metadata matching initialCluster/name — starting it as "new"
// would conflict with that stamped state.
//
// img/name/ip/initialCluster are YAML double-quote-escaped (yamlDQEscape)
// before being spliced in, and every line carrying one is rendered as a
// genuine double-quoted YAML scalar (`"..."`), not a bare/plain one. A plain
// scalar ends at the first embedded newline — the REST of that value's text
// is then parsed as new YAML at the template's own indentation, letting an
// embedded newline inject arbitrary sibling keys/list items into the
// container spec that `kubeadm init --skip-phases=etcd` (Path C, the
// total-loss recovery path) applies straight to the kubelet. These four
// values are exactly as untrusted as the backup metadata they come from
// (status.json/Meta on S3 — unauthenticated, writable by anyone with S3
// write access; see the review's separate MEDIUM finding on that). Found in
// review.
func renderEtcdManifest(img, name, ip, initialCluster string) string {
	img = yamlDQEscape(img)
	name = yamlDQEscape(name)
	ip = yamlDQEscape(ip)
	initialCluster = yamlDQEscape(initialCluster)
	return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: etcd
  namespace: kube-system
  labels:
    component: etcd
    tier: control-plane
spec:
  hostNetwork: true
  priorityClassName: system-node-critical
  containers:
  - name: etcd
    image: "%[1]s"
    imagePullPolicy: IfNotPresent
    command:
    - etcd
    - "--name=%[2]s"
    - --data-dir=/var/lib/etcd
    - "--initial-cluster=%[4]s"
    - --initial-cluster-state=existing
    - "--initial-advertise-peer-urls=https://%[3]s:2380"
    - "--listen-peer-urls=https://%[3]s:2380"
    - "--advertise-client-urls=https://%[3]s:2379"
    - "--listen-client-urls=https://127.0.0.1:2379,https://%[3]s:2379"
    - --cert-file=/etc/kubernetes/pki/etcd/server.crt
    - --key-file=/etc/kubernetes/pki/etcd/server.key
    - --peer-cert-file=/etc/kubernetes/pki/etcd/peer.crt
    - --peer-key-file=/etc/kubernetes/pki/etcd/peer.key
    - --trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt
    - --peer-trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt
    - --client-cert-auth=true
    - --peer-client-cert-auth=true
    - --snapshot-count=10000
    - --listen-metrics-urls=http://127.0.0.1:2381
    volumeMounts:
    - name: etcd-data
      mountPath: /var/lib/etcd
    - name: etcd-certs
      mountPath: /etc/kubernetes/pki/etcd
    livenessProbe:
      httpGet:
        host: 127.0.0.1
        path: /health
        port: 2381
        scheme: HTTP
      initialDelaySeconds: 10
      timeoutSeconds: 15
  volumes:
  - name: etcd-data
    hostPath:
      path: /var/lib/etcd
      type: DirectoryOrCreate
  - name: etcd-certs
    hostPath:
      path: /etc/kubernetes/pki/etcd
      type: DirectoryOrCreate
`, img, name, ip, initialCluster)
}

// yamlDQEscape escapes s for embedding as the CONTENT of a YAML
// double-quoted scalar (YAML 1.1/1.2 spec 7.3.1: backslash, double-quote,
// and control characters). It does not add the surrounding quotes — callers
// often splice it as only PART of the final scalar (e.g. an
// "--name=<value>" command-line argument), so the quoting has to wrap the
// whole line, not just this substitution.
func yamlDQEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// restorePKICABundleScript untars the preserved pki.tar.gz (already staged
// to restoreStageDir by the caller) into a scratch dir, then copies across
// ONLY the two CAs (cluster + etcd) and the service-account signing keypair
// — deliberately NOT every leaf certificate the original tarball also
// contains (apiserver.crt, apiserver-kubelet-client.*, front-proxy-client.*,
// etcd/server.*, etcd/peer.*, etcd/healthcheck-client.*,
// apiserver-etcd-client.*). kubeadm reuses whatever cert files already exist
// under /etc/kubernetes/pki instead of regenerating them — restoring the
// FULL original set (as this used to) meant every leaf cert kept the
// BACKUP's original SANs, which are wrong the moment the topology's IPs/VIP
// differ from the original (any cross-site restore, or same-site onto
// different replacement hardware), breaking TLS validation. Leaving only
// the CAs present means kubeadm's own certs phase (BootstrapClusterFromPayload
// step 5's `kubeadm init`, which does NOT skip the certs phase — only
// --skip-phases=etcd) mints every leaf fresh, signed by the SAME preserved
// CA, with SANs matching THIS run's actual topology — confirmed against
// Kubernetes' own cert-management docs (kubeadm's phase order runs certs
// before kubelet-start, which is what makes kubelet notice the etcd
// manifest step 4 pre-places — so etcd's own leaf certs are guaranteed to
// exist by the time kubelet gets to it, even though this script runs
// before the main kubeadm init call). sa.key/sa.pub are not technically a
// CA (a raw signing keypair for ServiceAccount tokens, not certificate-
// based) but must be preserved byte-for-byte here too, never regenerated —
// doing so would invalidate every ServiceAccount token already issued in
// the cluster being restored. Caught by Copilot review.
func restorePKICABundleScript() string {
	extractDir := restoreStageDir + "/pki-extract"
	return fmt.Sprintf(`%s
set -e
rm -rf %[2]s
mkdir -p %[2]s
tar -xzf %[3]s/pki.tar.gz -C %[2]s etc/kubernetes/pki
SRC=%[2]s/etc/kubernetes/pki
for f in ca.crt ca.key front-proxy-ca.crt front-proxy-ca.key sa.pub sa.key etcd/ca.crt etcd/ca.key; do
  [ -f "$SRC/$f" ] || { echo "ERROR: backup's PKI tarball is missing $f — cannot restore" >&2; exit 1; }
done
mkdir -p /etc/kubernetes/pki/etcd
cp "$SRC/ca.crt" "$SRC/ca.key" "$SRC/front-proxy-ca.crt" "$SRC/front-proxy-ca.key" "$SRC/sa.pub" "$SRC/sa.key" /etc/kubernetes/pki/
cp "$SRC/etcd/ca.crt" "$SRC/etcd/ca.key" /etc/kubernetes/pki/etcd/
chmod 700 /etc/kubernetes/pki /etc/kubernetes/pki/etcd
chmod 600 /etc/kubernetes/pki/ca.key /etc/kubernetes/pki/front-proxy-ca.key /etc/kubernetes/pki/sa.key /etc/kubernetes/pki/etcd/ca.key
rm -rf %[2]s
echo "PKI CA bundle restored (leaf certs will be freshly minted by kubeadm for this topology)"`, onNodePATH, extractDir, restoreStageDir)
}
