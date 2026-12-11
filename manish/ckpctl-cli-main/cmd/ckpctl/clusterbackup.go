// ckpctl cluster-backup: control-plane disaster recovery, independent of the
// API server. Complements `ckpctl velero` (in-cluster, namespace-granular,
// needs a live apiserver) rather than replacing it — see
// internal/deploy/clusterbackup.go's package doc for the full split.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/deploy"
	"github.com/coredgeio/ckpctl/internal/etcdbackup"
	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
	"github.com/coredgeio/ckpctl/internal/validate"
)

// cmdClusterBackup dispatches `ckpctl cluster-backup <verb> [args...]`.
func cmdClusterBackup(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: ckpctl cluster-backup <backup|restore|schedule|status|verify> [flags]")
	}
	switch args[0] {
	case "backup":
		return cmdClusterBackupBackup(args[1:])
	case "schedule":
		return cmdClusterBackupSchedule(args[1:])
	case "restore":
		return cmdClusterBackupRestore(args[1:])
	case "status":
		return cmdClusterBackupStatus(args[1:])
	case "verify":
		return cmdClusterBackupVerify(args[1:])
	case "tick":
		// Internal: systemd's ExecStart, not a documented operator verb.
		return cmdClusterBackupTick(args[1:])
	case "-h", "--help", "help":
		fmt.Println("ckpctl cluster-backup <verb> [args...]")
		fmt.Println()
		fmt.Println("  backup   [--s3-* --pubkey-file]     take a snapshot now, independent of the API server")
		fmt.Println("  restore  [--s3-* --privkey-file]    restore control-plane state from a backup")
		fmt.Println("  schedule [--s3-* --pubkey-file]     install/remove an automatic backup timer on the masters")
		fmt.Println("  status   [--s3-*]                   list recent backups")
		fmt.Println("  verify   [--s3-* --privkey-file]    decrypt + structurally validate recent backups")
		return nil
	default:
		return fmt.Errorf("unknown cluster-backup subcommand %q (want backup|restore|schedule|status|verify)", args[0])
	}
}

// clusterBackupS3Flags is the S3-compatible backup-storage-location config
// shared by every cluster-backup subcommand that touches S3 — same shape as
// cmd/ckpctl/velero.go's veleroS3Flags (a different feature's S3 target,
// PR #52) plus --s3-prefix, since backups here are keyed under a prefix the
// operator chooses.
type clusterBackupS3Flags struct {
	endpoint, bucket, prefix, region, accessKey, secretKey string
	pathStyle, insecure                                    bool
}

func registerClusterBackupS3Flags(fs *flag.FlagSet, s *clusterBackupS3Flags) {
	fs.StringVar(&s.endpoint, "s3-endpoint", "", "S3-compatible endpoint host[:port], e.g. s3.amazonaws.com or minio.internal:9000 (required) — defaults to https://; prefix with http:// for a plain-HTTP endpoint")
	fs.StringVar(&s.bucket, "s3-bucket", "", "bucket backups are stored in (required)")
	fs.StringVar(&s.prefix, "s3-prefix", "", "key prefix under the bucket, e.g. the cluster name (default: none)")
	fs.StringVar(&s.region, "s3-region", "us-east-1", "region — required by the S3 API even for non-AWS targets")
	fs.StringVar(&s.accessKey, "s3-access-key", "", "S3 access key (required)")
	fs.StringVar(&s.secretKey, "s3-secret-key", "", "S3 secret key (required)")
	fs.BoolVar(&s.pathStyle, "s3-path-style", true, "path-style S3 addressing (https://host/bucket/key) — the default for MinIO/most self-hosted S3-compatible targets; set false for AWS-style virtual-hosted addressing")
	fs.BoolVar(&s.insecure, "s3-insecure", false, "the S3 endpoint has a self-signed cert (skip TLS verification) — does NOT change scheme; for plain HTTP, prefix --s3-endpoint with http://")
}

func (s clusterBackupS3Flags) validate() error {
	var missing []string
	if s.endpoint == "" {
		missing = append(missing, "--s3-endpoint")
	}
	if s.bucket == "" {
		missing = append(missing, "--s3-bucket")
	}
	if s.accessKey == "" {
		missing = append(missing, "--s3-access-key")
	}
	if s.secretKey == "" {
		missing = append(missing, "--s3-secret-key")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required flag(s): %s", strings.Join(missing, ", "))
	}
	// Every string field, including region — these get serialized one-per-line
	// into a KEY=VALUE env file on each master (etcdbackup.MarshalS3Env) and
	// re-parsed line-by-line on the node (ParseS3Env). A field missing from
	// this check is a real injection path: an embedded newline lets a single
	// flag value inject an EXTRA line, overriding a different key (e.g.
	// S3_SECRET_KEY) when the file is re-parsed (region was missing here
	// until this review pass caught it — every other field was checked).
	for _, v := range []string{s.endpoint, s.bucket, s.prefix, s.region, s.accessKey, s.secretKey} {
		if strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("S3 flag values must not contain embedded newlines")
		}
	}
	return nil
}

func (s clusterBackupS3Flags) toTarget() etcdbackup.S3Target {
	return etcdbackup.S3Target{
		Endpoint: s.endpoint, Bucket: s.bucket, Prefix: s.prefix, Region: s.region,
		AccessKey: s.accessKey, SecretKey: s.secretKey, PathStyle: s.pathStyle, Insecure: s.insecure,
	}
}

func (s clusterBackupS3Flags) locationString() string {
	if s.prefix == "" {
		return fmt.Sprintf("s3://%s", s.bucket)
	}
	return fmt.Sprintf("s3://%s/%s", s.bucket, strings.Trim(s.prefix, "/"))
}

// cmdClusterBackupBackup takes ONE manual snapshot now (etcd + PKI), entirely
// over SSH — no dependency on a live apiserver — encrypts it for the
// operator's public key, and pushes it to S3.
func cmdClusterBackupBackup(args []string) error {
	fs := flag.NewFlagSet("cluster-backup backup", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	var s3 clusterBackupS3Flags
	registerClusterBackupS3Flags(fs, &s3)
	var pubKeyFile, fromNode string
	fs.StringVar(&pubKeyFile, "pubkey-file", "", "operator's GPG public key — the backup is encrypted for this recipient, and only the matching private key can decrypt it (required)")
	fs.StringVar(&fromNode, "from-node", "", "master to take the snapshot from, by name or management IP (default: the bootstrap master)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if pubKeyFile == "" {
		return fmt.Errorf("cluster-backup backup: --pubkey-file is required")
	}
	if _, err := os.Stat(pubKeyFile); err != nil {
		return fmt.Errorf("cluster-backup backup: --pubkey-file: %w", err)
	}
	if err := s3.validate(); err != nil {
		return fmt.Errorf("cluster-backup backup: %w", err)
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	node, err := resolveClusterBackupNode(cfg, fromNode)
	if err != nil {
		return err
	}
	run := newRunner(cfg)
	d, err := deploy.New(cfg, run, "ckpctl-state.json", "", os.Stderr, nil)
	if err != nil {
		return err
	}

	snapshotDB, pkiTarball, meta, img, err := d.SnapshotEtcdDirect(node)
	if err != nil {
		return fmt.Errorf("cluster-backup backup: %w", err)
	}
	if run.DryRun {
		// SnapshotEtcdDirect's own SSH/download steps are dry-run-aware and
		// return no real bytes, so Pack/Encrypt/Push below would fail on
		// empty input, or (Push specifically) make a REAL network call to a
		// real S3 endpoint — S3 pushes aren't gated by the runner's SSH-only
		// DryRun. Stop cleanly here instead, once the SSH side has traced.
		fmt.Fprintf(os.Stderr, "[dry-run] would encrypt the snapshot for %s and push it to %s\n", pubKeyFile, s3.locationString())
		return nil
	}

	payload, err := etcdbackup.Pack(snapshotDB, pkiTarball, img)
	if err != nil {
		return fmt.Errorf("cluster-backup backup: %w", err)
	}
	encrypted, err := etcdbackup.Encrypt(run, pubKeyFile, payload)
	if err != nil {
		return fmt.Errorf("cluster-backup backup: encrypt: %w", err)
	}
	if err := etcdbackup.Push(s3.toTarget(), encrypted, meta, os.Stderr); err != nil {
		return fmt.Errorf("cluster-backup backup: push to S3: %w", err)
	}
	// Best-effort, like verify/restore's own bookkeeping — this command's
	// actual success is already established by this point regardless of
	// whether recording it to local state succeeds. ClusterBackupState
	// documents LastManualBackupAt as tracked; it used to stay permanently
	// empty because nothing ever wrote to it. Caught by Copilot review.
	if err := d.RecordClusterBackupManual(time.Now()); err != nil {
		fmt.Fprintf(os.Stderr, "WARN: could not record this backup to ckpctl-state.json: %v\n", err)
	}
	fmt.Fprintf(os.Stderr, "backup complete: %s from %s, %d bytes encrypted, pushed to %s\n",
		meta.Timestamp, meta.SourceNode, len(encrypted), s3.locationString())
	return nil
}

// resolveClusterBackupNode picks the master to operate on: --from-node by
// name/IP if given, else the bootstrap master.
func resolveClusterBackupNode(cfg *model.Config, fromNode string) (model.Node, error) {
	if fromNode == "" {
		boot, ok := cfg.Bootstrap()
		if !ok {
			return model.Node{}, fmt.Errorf("no master configured (run from the deploy folder, or pass --masters)")
		}
		return boot, nil
	}
	for _, m := range cfg.Masters {
		if m.Name == fromNode || m.MgmtIP == fromNode {
			return m, nil
		}
	}
	return model.Node{}, fmt.Errorf("--from-node %q is not a master in this cluster", fromNode)
}

// cmdClusterBackupSchedule installs (or, with --remove, tears down) the
// systemd timer on every master — see internal/deploy/clusterbackup.go's
// InstallBackupTimer/RemoveBackupTimer for the mechanics.
func cmdClusterBackupSchedule(args []string) error {
	fs := flag.NewFlagSet("cluster-backup schedule", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	var s3 clusterBackupS3Flags
	registerClusterBackupS3Flags(fs, &s3)
	var pubKeyFile string
	var interval time.Duration
	var remove bool
	fs.StringVar(&pubKeyFile, "pubkey-file", "", "operator's GPG public key, pushed to every master (required unless --remove)")
	fs.DurationVar(&interval, "interval", 12*time.Hour, "how often to take a scheduled backup, e.g. 12h, 30m (ignored with --remove)")
	fs.BoolVar(&remove, "remove", false, "remove the schedule: tears down the timer, pubkey, and S3 config from every master")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	if len(cfg.Masters) == 0 {
		return fmt.Errorf("cluster-backup schedule: no masters configured (run from the deploy folder, or pass --masters)")
	}
	run := newRunner(cfg)
	d, err := deploy.New(cfg, run, "ckpctl-state.json", "", os.Stderr, nil)
	if err != nil {
		return err
	}

	if remove {
		if err := d.RemoveBackupTimer(cfg.Masters); err != nil {
			return fmt.Errorf("cluster-backup schedule --remove: %w", err)
		}
		if err := d.ClearClusterBackupSchedule(); err != nil {
			return fmt.Errorf("cluster-backup schedule --remove: record state: %w", err)
		}
		fmt.Fprintf(os.Stderr, "cluster-backup schedule removed from %d master(s)\n", len(cfg.Masters))
		return nil
	}

	if pubKeyFile == "" {
		return fmt.Errorf("cluster-backup schedule: --pubkey-file is required")
	}
	pubKey, err := os.ReadFile(pubKeyFile)
	if err != nil {
		return fmt.Errorf("cluster-backup schedule: --pubkey-file: %w", err)
	}
	if err := s3.validate(); err != nil {
		return fmt.Errorf("cluster-backup schedule: %w", err)
	}
	if interval <= 0 {
		return fmt.Errorf("cluster-backup schedule: --interval must be positive")
	}

	if err := d.InstallBackupTimer(cfg.Masters, interval, pubKey, s3.toTarget()); err != nil {
		return fmt.Errorf("cluster-backup schedule: %w", err)
	}
	fmt.Fprintf(os.Stderr, "cluster-backup schedule installed on %d master(s): every %s, pushing to %s\n",
		len(cfg.Masters), interval, s3.locationString())
	return nil
}

// cmdClusterBackupStatus lists recent backups from S3 — read-only S3 creds
// suffice, no private key needed (status.json sidecars are unencrypted by
// design, see internal/etcdbackup's package doc). Pure S3 + local reads, no
// cluster/SSH involved at all, so this doesn't go through registerCommon/
// buildConfig the way every other subcommand here does.
func cmdClusterBackupStatus(args []string) error {
	fs := flag.NewFlagSet("cluster-backup status", flag.ContinueOnError)
	var s3 clusterBackupS3Flags
	registerClusterBackupS3Flags(fs, &s3)
	var last int
	var interval time.Duration
	var checkIntegrity bool
	fs.IntVar(&last, "last", 5, "how many recent backups to show")
	fs.DurationVar(&interval, "interval", 0, "the installed schedule's interval, for overdue detection (default: read from ckpctl-state.json if this runs from the deploy folder)")
	fs.BoolVar(&checkIntegrity, "check-integrity", false, "download and verify each shown backup's checksum (Meta.SHA256), not just its recorded metadata — the real no-private-key integrity proof; off by default since it downloads every shown payload, not just status.json sidecars")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if last <= 0 {
		// last<=0 previously fell through to "show every backup" (the
		// slice-guard below only fires for last>0) — surprising for
		// something that reads as "show me none", and unbounded for a
		// long-running schedule. Reject explicitly instead.
		return fmt.Errorf("cluster-backup status: --last must be positive")
	}
	if err := s3.validate(); err != nil {
		return fmt.Errorf("cluster-backup status: %w", err)
	}
	if interval <= 0 {
		if cb, err := deploy.LoadClusterBackupState("ckpctl-state.json"); err == nil && cb != nil {
			if d, perr := time.ParseDuration(cb.Interval); perr == nil {
				interval = d
			}
		}
	}

	metas, err := etcdbackup.List(s3.toTarget())
	if err != nil {
		return fmt.Errorf("cluster-backup status: %w", err)
	}
	if len(metas) == 0 {
		fmt.Println("no backups found")
		// A known schedule interval (explicit --interval, or read from
		// ckpctl-state.json above) means a schedule IS installed and
		// should have produced at least one backup by now — an empty
		// bucket in that case is itself the overdue/failure signal `status`
		// exists to catch, not a clean "nothing to report" exit. Without
		// this, a schedule that has NEVER once succeeded (misconfigured S3,
		// GPG, etc. from day one) monitored via `status || page-someone`
		// silently reports healthy forever. Caught by Copilot review.
		if interval > 0 {
			return fmt.Errorf("cluster-backup status: no backups found, but a schedule with interval %s is installed — no scheduled backup has ever succeeded", interval)
		}
		return nil
	}
	if last > 0 && len(metas) > last {
		metas = metas[:last]
	}

	failCount := 0
	var newestIntegrityErr error
	for i, m := range metas {
		status := "ok"
		if !m.Success {
			status = "FAILED: " + m.FailReason
			failCount++
		}
		age := "unknown age"
		if ts, err := time.Parse(time.RFC3339, m.Timestamp); err == nil {
			age = time.Since(ts).Round(time.Minute).String() + " ago"
		}
		sha := m.SHA256
		if len(sha) > 12 {
			sha = sha[:12]
		}
		// --check-integrity is what actually exercises Meta.SHA256's own
		// promise ("so status can be verified without the private key") —
		// without it this command only ever PRINTS the recorded checksum,
		// never compares it to anything, so a corrupted or tampered object
		// still reads as "ok" here (caught in review). Only fetches the
		// payload for a SUCCESSFUL backup; a FAILED one has already reported
		// its own problem.
		if checkIntegrity && m.Success {
			if _, err := etcdbackup.Fetch(s3.toTarget(), m); err != nil {
				status = "INTEGRITY CHECK FAILED: " + err.Error()
				failCount++
				if i == 0 {
					newestIntegrityErr = err
				}
			}
		}
		fmt.Printf("%s (%s) | node=%s | %s | size=%d | sha256=%s\n", m.Timestamp, age, m.SourceNode, status, m.SizeBytes, sha)
	}

	overdue := false
	if interval > 0 {
		if newest, err := time.Parse(time.RFC3339, metas[0].Timestamp); err == nil {
			grace := interval / 4
			if age := time.Since(newest); age > interval+grace {
				fmt.Printf("OVERDUE — newest backup is %s old, schedule interval is %s\n", age.Round(time.Minute), interval)
				overdue = true
			}
		}
	}
	if failCount > 0 {
		fmt.Printf("%d of %d shown backup(s) FAILED\n", failCount, len(metas))
	}
	if !metas[0].Success {
		return fmt.Errorf("cluster-backup status: most recent backup FAILED: %s", metas[0].FailReason)
	}
	if newestIntegrityErr != nil {
		return fmt.Errorf("cluster-backup status: most recent backup failed --check-integrity: %w", newestIntegrityErr)
	}
	if overdue {
		return fmt.Errorf("cluster-backup status: no successful backup within the expected schedule window")
	}
	return nil
}

// cmdClusterBackupVerify decrypts the last N backups (private key required
// — the ONLY cluster-backup command that needs it) and, if `etcdctl` or
// `etcdutl` happens to be on the bastion's own PATH, runs `snapshot status`
// against the decrypted .db locally to catch corruption. This proves the
// stored bytes are a structurally valid snapshot, NOT that a live restore
// would succeed end to end — that gap is real and explicitly not closed
// here (a full restore drill is future work, see the plan's risk list).
// clusterBackupPrivKeyPassphrase resolves the private key's passphrase: the
// --privkey-passphrase flag if set, else $CKP_PRIVKEY_PASSPHRASE — same
// keep-the-secret-out-of-argv-and-shell-history convention as
// --ssh-password/$CKP_SSH_PASSWORD. Empty means the key isn't
// passphrase-protected, the common case for an unattended DR credential.
func clusterBackupPrivKeyPassphrase(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	return os.Getenv("CKP_PRIVKEY_PASSPHRASE")
}

func cmdClusterBackupVerify(args []string) error {
	fs := flag.NewFlagSet("cluster-backup verify", flag.ContinueOnError)
	var s3 clusterBackupS3Flags
	registerClusterBackupS3Flags(fs, &s3)
	var privKeyFile, privKeyPassphrase string
	var last int
	fs.StringVar(&privKeyFile, "privkey-file", "", "operator's GPG private key (required)")
	fs.StringVar(&privKeyPassphrase, "privkey-passphrase", "", "passphrase for --privkey-file, if it's passphrase-protected (or set $CKP_PRIVKEY_PASSPHRASE)")
	fs.IntVar(&last, "last", 5, "how many recent backups to verify")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if last <= 0 {
		// Same reasoning as cmdClusterBackupStatus: last<=0 previously fell
		// through to "verify every backup" — unbounded, and for verify
		// specifically that means decrypting every one of them, not just a
		// display surprise.
		return fmt.Errorf("cluster-backup verify: --last must be positive")
	}
	if privKeyFile == "" {
		return fmt.Errorf("cluster-backup verify: --privkey-file is required")
	}
	if _, err := os.Stat(privKeyFile); err != nil {
		return fmt.Errorf("cluster-backup verify: --privkey-file: %w", err)
	}
	if err := s3.validate(); err != nil {
		return fmt.Errorf("cluster-backup verify: %w", err)
	}

	metas, err := etcdbackup.List(s3.toTarget())
	if err != nil {
		return fmt.Errorf("cluster-backup verify: %w", err)
	}
	if len(metas) == 0 {
		fmt.Println("no backups found")
		return nil
	}
	if last > 0 && len(metas) > last {
		metas = metas[:last]
	}

	// A missing etcdctl/etcdutl used to degrade silently: verify would
	// still report "OK" after just decrypt+unpack, with only a NOTE most
	// operators/monitoring would never see. `verify`'s whole documented
	// guarantee is that it proves STRUCTURAL snapshot validity — reporting
	// success without ever running that check makes an unvalidated backup
	// look verified. Fail with an actionable dependency error instead.
	// Caught by Copilot review.
	etcdBin, haveEtcdBin := clusterBackupLocalEtcdBin()
	if !haveEtcdBin {
		return fmt.Errorf("cluster-backup verify: neither etcdctl nor etcdutl found on this machine's PATH — install one (etcdutl preferred, matches etcd >= 3.6) to structurally validate snapshots")
	}

	run := runner.New(&model.Config{})
	failCount, okCount := 0, 0
	for _, m := range metas {
		label := fmt.Sprintf("%s (node=%s)", m.Timestamp, m.SourceNode)
		if !m.Success {
			fmt.Printf("%s: SKIP (recorded as a failed backup: %s)\n", label, m.FailReason)
			continue
		}
		encrypted, err := etcdbackup.Fetch(s3.toTarget(), m)
		if err != nil {
			fmt.Printf("%s: FAIL fetch: %v\n", label, err)
			failCount++
			continue
		}
		plaintext, err := etcdbackup.Decrypt(run, privKeyFile, encrypted, clusterBackupPrivKeyPassphrase(privKeyPassphrase))
		if err != nil {
			fmt.Printf("%s: FAIL decrypt: %v\n", label, err)
			failCount++
			continue
		}
		snapshotDB, _, _, err := etcdbackup.Unpack(plaintext)
		if err != nil {
			fmt.Printf("%s: FAIL unpack: %v\n", label, err)
			failCount++
			continue
		}
		if err := clusterBackupCheckSnapshot(etcdBin, snapshotDB); err != nil {
			fmt.Printf("%s: FAIL snapshot status: %v\n", label, err)
			failCount++
			continue
		}
		fmt.Printf("%s: OK\n", label)
		okCount++
	}

	// An AGGREGATE result across every checked backup, not just whichever
	// one happened to be last in the loop — that used to mean an early
	// decrypt/status failure followed by a later successful check recorded
	// "ok" in state even though this command itself returns failure below
	// (failCount > 0). Caught by Copilot review.
	lastResult := fmt.Sprintf("%d ok, %d failed (of %d checked)", okCount, failCount, len(metas))
	if err := clusterBackupRecordVerify(lastResult); err != nil {
		fmt.Fprintf(os.Stderr, "WARN: could not record verify result to ckpctl-state.json: %v\n", err)
	}
	if failCount > 0 {
		return fmt.Errorf("cluster-backup verify: %d of %d checked backup(s) failed", failCount, len(metas))
	}
	return nil
}

// clusterBackupLocalEtcdBin looks for etcdutl, falling back to etcdctl —
// on the BASTION's own PATH (not a node, not a container: verify runs
// entirely locally). etcdutl, not etcdctl, first: etcd >= 3.6 moved the
// offline `snapshot status`/`snapshot restore` subset of etcdctl's
// functionality to etcdutl, and a 3.6 install commonly carries BOTH
// binaries side by side (etcdctl kept for its online commands) — trying
// etcdctl first found a real, working binary on PATH and used it anyway,
// failing verification even though a working etcdutl sat right next to it.
// Caught by Copilot review.
func clusterBackupLocalEtcdBin() (string, bool) {
	for _, name := range []string{"etcdutl", "etcdctl"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, true
		}
	}
	return "", false
}

// clusterBackupCheckSnapshot runs `<bin> snapshot status` against a
// decrypted snapshot staged to a local temp file — proves the bytes are a
// structurally valid, uncorrupted etcd snapshot.
func clusterBackupCheckSnapshot(bin string, snapshotDB []byte) error {
	tmp, err := os.CreateTemp("", "ckpctl-verify-snap-*.db")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(snapshotDB); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	out, err := exec.Command(bin, "snapshot", "status", tmp.Name(), "--write-out=table").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// clusterBackupRecordVerify updates State.ClusterBackup.LastVerifyAt/
// LastVerifyResult when this runs from a deploy folder — best-effort, not
// fatal: verify's own pass/fail result (returned to the caller/exit code)
// is unaffected by whether this bookkeeping write succeeds.
func clusterBackupRecordVerify(result string) error {
	if _, err := os.Stat("ckpctl-state.json"); err != nil {
		return nil // not run from a deploy folder — nothing to record against
	}
	cfg, err := deploy.LoadConfigFromState("ckpctl-state.json")
	if err != nil {
		return err
	}
	run := runner.New(cfg)
	d, err := deploy.New(cfg, run, "ckpctl-state.json", "", os.Stderr, nil)
	if err != nil {
		return err
	}
	return d.RecordClusterBackupVerify(result)
}

// restoreConfirmationPolicy picks confirmDestructive's warning/skip for the
// single-survivor and in-place paths, extracted as a pure function so the
// single-survivor and reachable-but-unhealthy-in-place cases are table-testable
// without simulating real master reachability/etcd health (Copilot review).
func restoreConfirmationPolicy(mode string, report validate.RestoreReport, yes bool) (warning string, skipConfirm bool) {
	warning = "cluster-backup restore: this DISCARDS every cluster change made after the backup and cannot be undone."
	if mode == "single-survivor" {
		return warning, yes
	}
	skipConfirm = yes
	if report.NeedsForce() {
		// Was a separate --force flag; now the SAME terminal-YES gate,
		// just with a stronger warning — a healthy cluster restoring
		// over live data is worth naming explicitly, not worth a
		// second confirmation mechanism (review: two different rules
		// for confirming a destructive command was itself the
		// inconsistency to fix, not something to keep in a new form).
		warning = "cluster-backup restore: the cluster currently looks HEALTHY (every master reachable, etcd quorum up) — restoring will DISCARD LIVE DATA changed since the backup, and cannot be undone. If you just want to replace hardware, use `ckpctl node remove`/`ckpctl node add` instead."
		skipConfirm = false // --yes doesn't bypass this case (review)
	}
	return warning, skipConfirm
}

// cmdClusterBackupRestore drives paths A/B (in-place / single-survivor),
// auto-selected from live reachability via ClusterBackupRestorePreflight —
// or, with --bootstrap, path C (full rebuild, possibly onto a new
// --masters/--vip topology for cross-site restore), wired in
// cmdClusterBackupRestoreBootstrap.
func cmdClusterBackupRestore(args []string) error {
	fs := flag.NewFlagSet("cluster-backup restore", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	var s3 clusterBackupS3Flags
	registerClusterBackupS3Flags(fs, &s3)
	var privKeyFile, privKeyPassphrase, backupFile, etcdImage string
	var bootstrap bool
	fs.StringVar(&privKeyFile, "privkey-file", "", "operator's GPG private key — the ONLY cluster-backup command that needs it (required)")
	fs.StringVar(&privKeyPassphrase, "privkey-passphrase", "", "passphrase for --privkey-file, if it's passphrase-protected (or set $CKP_PRIVKEY_PASSPHRASE)")
	fs.StringVar(&backupFile, "backup-file", "", "path to an already-downloaded encrypted backup (default: the latest successful backup in S3 — requires --s3-*)")
	fs.BoolVar(&bootstrap, "bootstrap", false, "force path C: bootstrap a control plane from this backup onto the CURRENT --masters/--vip topology (same site or a different one — see README)")
	fs.StringVar(&etcdImage, "etcd-image", "", "override the etcd image to run (--bootstrap only; normally sealed inside the encrypted backup payload itself, including with --backup-file — only needed for a backup taken before this field existed)")
	var yes bool
	fs.BoolVar(&yes, "yes", false, "skip the interactive YES prompt, for scripted/CI use — the warning is still printed first. This is the most destructive command in ckpctl (discards every change since the backup, cluster-wide, and cannot be walked back the way removing a node can); confirm your automation surfaces the warning somewhere an operator will actually see it before relying on this. For a non-bootstrap (in-place) restore, does NOT bypass confirmation when the cluster looks healthy (every master reachable, etcd quorum up) — that case still requires an interactive YES, since the code's own warning there means the operator likely wants a different command. --bootstrap has no such carve-out: it never checks whether the target addresses already host a healthy cluster.")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if privKeyFile == "" {
		return fmt.Errorf("cluster-backup restore: --privkey-file is required")
	}
	if _, err := os.Stat(privKeyFile); err != nil {
		return fmt.Errorf("cluster-backup restore: --privkey-file: %w", err)
	}
	if backupFile == "" {
		if err := s3.validate(); err != nil {
			return fmt.Errorf("cluster-backup restore: %w", err)
		}
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	run := newRunner(cfg)

	if bootstrap {
		// Checked here too (cmdClusterBackupRestoreBootstrap has its own
		// copy) so a missing --masters fails BEFORE prompting for
		// confirmation, not after — self-review caught that without this,
		// `restore --bootstrap` with no --masters showed a confirmDestructive
		// warning naming an empty address list and made the operator type
		// YES just to reach the real "no masters configured" error one call
		// deeper.
		if len(cfg.Masters) == 0 {
			return fmt.Errorf("cluster-backup restore --bootstrap: no masters configured for the new topology (pass --masters, and --vip if using kube-vip)")
		}
		masterNames := make([]string, len(cfg.Masters))
		for i, m := range cfg.Masters {
			masterNames[i] = m.MgmtIP
		}
		if err := confirmDestructive(fmt.Sprintf("cluster-backup restore --bootstrap: this REBUILDS a control plane from the backup onto %s — a full bootstrap. If a cluster already runs on any of these addresses, its existing data is DESTROYED. This cannot be undone.", strings.Join(masterNames, ", ")), yes); err != nil {
			return fmt.Errorf("cluster-backup restore --bootstrap: %w", err)
		}
		return cmdClusterBackupRestoreBootstrap(cfg, run, s3, privKeyFile, privKeyPassphrase, backupFile, etcdImage)
	}

	if len(cfg.Masters) == 0 {
		return fmt.Errorf("cluster-backup restore: no masters configured (run from the deploy folder, or pass --masters)")
	}
	// The preflight below is the first SSH activity in this command — must
	// bootstrap key auth before it, not after: a valid --ssh-password setup
	// with no key already trusted otherwise probes every master over
	// BatchMode-only SSH, sees none of them as reachable, and wrongly
	// concludes "total loss" (redirecting to --bootstrap) even though every
	// master is actually fine. RestoreClusterFromPayload below already does
	// this correctly for its own SSH calls; the preflight needs its own
	// copy since it runs first. Caught by Copilot review.
	if err := run.EnsureKeyAuth(cfg.Masters); err != nil {
		return fmt.Errorf("cluster-backup restore: ssh key bootstrap: %w", err)
	}
	report := validate.ClusterBackupRestorePreflight(cfg, run)
	var masters []model.Node
	mode := report.RestorePath()
	switch mode {
	case "bootstrap":
		return fmt.Errorf("cluster-backup restore: no masters reachable — this looks like a total loss; re-run with --bootstrap (optionally with a NEW --masters/--vip for a cross-site rebuild)")
	case "single-survivor":
		fmt.Fprintf(os.Stderr, "cluster-backup restore: %d of %d master(s) unreachable — restoring onto the %d survivor(s)\n",
			len(report.Unreachable), len(cfg.Masters), len(report.Reachable))
		masters = report.Reachable
		warning, skipConfirm := restoreConfirmationPolicy(mode, report, yes)
		if err := confirmDestructive(warning, skipConfirm); err != nil {
			return fmt.Errorf("cluster-backup restore: %w", err)
		}
	default: // in-place
		warning, skipConfirm := restoreConfirmationPolicy(mode, report, yes)
		if err := confirmDestructive(warning, skipConfirm); err != nil {
			return fmt.Errorf("cluster-backup restore: %w", err)
		}
		masters = report.Reachable
	}

	encrypted, meta, err := clusterBackupResolvePayloadSource(s3, backupFile)
	if err != nil {
		return fmt.Errorf("cluster-backup restore: %w", err)
	}
	if meta.Timestamp != "" {
		fmt.Fprintf(os.Stderr, "cluster-backup restore: using backup from %s (node=%s)\n", meta.Timestamp, meta.SourceNode)
	}
	payload, err := etcdbackup.Decrypt(run, privKeyFile, encrypted, clusterBackupPrivKeyPassphrase(privKeyPassphrase))
	if err != nil {
		return fmt.Errorf("cluster-backup restore: decrypt: %w", err)
	}
	snapshotDB, pkiTarball, _, err := etcdbackup.Unpack(payload)
	if err != nil {
		return fmt.Errorf("cluster-backup restore: %w", err)
	}

	d, err := deploy.New(cfg, run, "ckpctl-state.json", "", os.Stderr, nil)
	if err != nil {
		return err
	}
	if err := d.RestoreClusterFromPayload(masters, snapshotDB, pkiTarball, mode); err != nil {
		return fmt.Errorf("cluster-backup restore: %w", err)
	}
	fmt.Fprintln(os.Stderr, "cluster-backup restore complete")
	return nil
}

// clusterBackupResolvePayloadSource returns the encrypted backup bytes
// either from --backup-file or (default) S3's latest successful backup —
// Meta is zero-value for the --backup-file case (nothing to report beyond
// what the operator already knows, since they picked the file themselves).
func clusterBackupResolvePayloadSource(s3 clusterBackupS3Flags, backupFile string) ([]byte, etcdbackup.Meta, error) {
	if backupFile != "" {
		b, err := os.ReadFile(backupFile)
		if err != nil {
			return nil, etcdbackup.Meta{}, fmt.Errorf("--backup-file: %w", err)
		}
		return b, etcdbackup.Meta{}, nil
	}
	meta, encrypted, err := etcdbackup.Latest(s3.toTarget())
	if err != nil {
		return nil, etcdbackup.Meta{}, err
	}
	return encrypted, meta, nil
}

// resolveBootstrapEtcdImage decides which etcd image path C boots: an
// explicit --etcd-image always wins (an operator typing a value is trusted
// by definition), else the image sealed inside the decrypted payload by
// etcdbackup.Pack. It deliberately does NOT accept a Meta/status.json value
// at all — that sidecar is plaintext and unauthenticated, sitting right next
// to the encrypted payload it merely describes, and this image gets run as a
// host-networked static pod with host paths mounted. Trusting it straight
// off S3 used to let anyone holding just the node's write-only credential
// redirect a bootstrap restore to an arbitrary image, without ever having to
// touch (or successfully decrypt) the real payload. Found in review.
func resolveBootstrapEtcdImage(payloadEtcdImage, override string) (string, error) {
	etcdImage := payloadEtcdImage
	if override != "" {
		etcdImage = override
	}
	if etcdImage == "" {
		return "", fmt.Errorf("no etcd image known (this backup predates the image being sealed into the payload) — pass --etcd-image explicitly")
	}
	return etcdImage, nil
}

// cmdClusterBackupRestoreBootstrap is path C: rebuild a control plane from
// nothing but the backup, onto cfg's topology — the CURRENT --masters/--vip,
// which may be the same site (replacement hardware, same IPs) or a
// genuinely different one (cross-site restore, different IPs/VIP entirely).
// Either way is the same code path; see BootstrapClusterFromPayload's own
// doc comment for why.
func cmdClusterBackupRestoreBootstrap(cfg *model.Config, run *runner.Runner, s3 clusterBackupS3Flags, privKeyFile, privKeyPassphrase, backupFile, etcdImageOverride string) error {
	if len(cfg.Masters) == 0 {
		return fmt.Errorf("cluster-backup restore --bootstrap: no masters configured for the new topology (pass --masters, and --vip if using kube-vip)")
	}
	encrypted, meta, err := clusterBackupResolvePayloadSource(s3, backupFile)
	if err != nil {
		return fmt.Errorf("cluster-backup restore --bootstrap: %w", err)
	}
	if meta.Timestamp != "" {
		fmt.Fprintf(os.Stderr, "cluster-backup restore --bootstrap: using backup from %s (node=%s)\n", meta.Timestamp, meta.SourceNode)
	}
	payload, err := etcdbackup.Decrypt(run, privKeyFile, encrypted, clusterBackupPrivKeyPassphrase(privKeyPassphrase))
	if err != nil {
		return fmt.Errorf("cluster-backup restore --bootstrap: decrypt: %w", err)
	}
	snapshotDB, pkiTarball, payloadEtcdImage, err := etcdbackup.Unpack(payload)
	if err != nil {
		return fmt.Errorf("cluster-backup restore --bootstrap: %w", err)
	}

	etcdImage, err := resolveBootstrapEtcdImage(payloadEtcdImage, etcdImageOverride)
	if err != nil {
		return fmt.Errorf("cluster-backup restore --bootstrap: %w", err)
	}

	d, err := deploy.New(cfg, run, "ckpctl-state.json", "", os.Stderr, nil)
	if err != nil {
		return err
	}
	if err := d.BootstrapClusterFromPayload(pkiTarball, snapshotDB, etcdImage); err != nil {
		return fmt.Errorf("cluster-backup restore --bootstrap: %w", err)
	}
	fmt.Fprintln(os.Stderr, "cluster-backup restore --bootstrap complete on the new bootstrap master.")
	fmt.Fprintln(os.Stderr, "join the rest of the topology with: ckpctl node add --masters ... --workers ...")
	return nil
}
