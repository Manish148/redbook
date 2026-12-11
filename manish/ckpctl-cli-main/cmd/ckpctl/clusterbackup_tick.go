// ckpctl cluster-backup tick: the unattended, node-local half of the
// scheduled backup. `ckpctl cluster-backup schedule` pushes a COPY of the
// ckpctl binary itself to every master (see cmdClusterBackupSchedule) and
// installs a systemd timer whose ExecStart is `ckpctl cluster-backup tick`
// — not a shell script. That's a deliberate choice: the alternative (a
// templated bash script doing gpg + a hand-rolled S3 SigV4 PUT) means
// re-implementing signature signing in shell, on every node, with no way to
// unit-test it the way the Go client in internal/etcdbackup already has
// been (including against a real MinIO server, which caught a real bug in
// the Go implementation — shell would have no equivalent safety net). This
// command instead reuses that exact same, already-verified
// Pack/Encrypt/Push code path locally.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/deploy"
	"github.com/coredgeio/ckpctl/internal/etcdbackup"
	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// shq single-quotes s safely for POSIX shells — duplicated per file/package
// rather than exported, matching this codebase's existing convention
// (internal/runner's shellQuote, internal/deploy's shq, etc.).
func shq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// tarGzDir builds a gzip-compressed tar of dir entirely in Go (no
// dependency on a host `tar` binary — this runs unattended via systemd, so
// fewer external tool dependencies is fewer ways for a tick to fail).
// Symlinks are stored as symlinks, not followed, matching GNU tar's default
// and avoiding infinite loops on any self-referential PKI directory
// structure a future kubeadm version might introduce.
//
// Entry names are relative to "/", not relative to dir's own parent — e.g.
// tarGzDir("/etc/kubernetes/pki") stores "etc/kubernetes/pki/ca.crt", NOT
// "pki/ca.crt". This must match the MANUAL backup path's layout
// (internal/deploy/clusterbackup.go's snapshotEtcdDirectScript: `tar -czf
// ... -C / etc/kubernetes/pki`, member names "etc/kubernetes/pki/...") —
// restorePKICABundleScript extracts by that exact path, so a scheduled
// backup with the OLD "pki/..." layout would silently extract nothing and
// fail cleanly-looking restores before etcd was ever touched. Caught by
// Copilot review.
func tarGzDir(dir string) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)

	root := filepath.Clean(dir)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		rel, err := filepath.Rel("/", path)
		if err != nil {
			return err
		}
		hdr.Name = rel
		if d.Type()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			hdr.Linkname = target
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			if _, err := io.Copy(tw, f); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// clusterBackupWindowKey is namespaced by the schedule's OWN interval, not
// a single fixed key — window IDs are `unixTime / intervalSeconds`, so
// changing the interval (12h -> 24h, say) immediately produces window IDs
// roughly half the old ones' magnitude. Against a single shared key, the
// stored value from the OLD (smaller) interval would stay LARGER than
// every new window ID for a very long time, permanently failing the
// advance condition (`value(key) < window`) and silently halting scheduled
// backups until wall-clock time eventually catches back up — decades out,
// for any realistic interval increase. Embedding intervalSeconds
// means an interval change starts on a fresh key; the old key is simply
// abandoned, harmlessly. Caught by Copilot review.
func clusterBackupWindowKey(intervalSeconds int) string {
	return fmt.Sprintf("/ckpctl/cluster-backup/last-window/%d", intervalSeconds)
}

// clusterBackupEtcdManifest is a var (not a const) so tests can point it at
// a fixture file — same pattern as internal/runner's runExec.
var clusterBackupEtcdManifest = "/etc/kubernetes/manifests/etcd.yaml"

// etcdImageLineRE's capture optionally strips a surrounding pair of double
// quotes: renderEtcdManifest (internal/deploy/clusterbackup.go) writes a
// YAML-double-quoted image scalar (image: "..."), since the value can come
// from unauthenticated backup metadata and a bare/plain scalar would let an
// embedded newline inject sibling YAML — but that manifest, once written by
// a Path-C bootstrap, is what kubeadm leaves in place PERMANENTLY (static
// pod manifests aren't rewritten after kubeadm init), so every reader of
// this file from then on sees the quoted form. Without stripping the
// quotes here, this regex captured them as part of the "image ref" and
// handed ctr/etcdctl an argument like `"docker.io/.../etcd:3.6.6-0"` —
// not a valid image reference. Found in review.
var etcdImageLineRE = regexp.MustCompile(`(?m)^\s*image:\s*"?([^"\s]+)"?\s*$`)

// localEtcdImageRef reads the etcd image ref straight off the local
// filesystem (no SSH, no shell — this runs ON the master already) — the
// node-local equivalent of internal/deploy's etcdImageRefFromNode.
func localEtcdImageRef() (string, error) {
	b, err := os.ReadFile(clusterBackupEtcdManifest)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", clusterBackupEtcdManifest, err)
	}
	m := etcdImageLineRE.FindSubmatch(b)
	if m == nil {
		return "", fmt.Errorf("no image line found in %s — is this a control-plane node with a stacked etcd?", clusterBackupEtcdManifest)
	}
	return string(m[1]), nil
}

// windowPad zero-pads a window ID to a fixed width so lexicographic string
// comparison (etcdctl txn's value(...) < "..." comparator has no numeric
// mode) agrees with numeric comparison. 12 digits covers unix-time/interval
// windows for centuries at any interval down to 1 second.
func windowPad(window int64) string { return fmt.Sprintf("%012d", window) }

// claimWindowTxnSpecs builds the two etcdctl txn specs (etcdctl txn's
// non-interactive stdin format: compare, blank line, success ops, blank
// line, failure ops, blank line — verified live against a real etcd
// server) that together implement "set key=window, but only if it isn't
// already at or past window" as an atomic compare-and-swap — no shell
// needed inside the (shell-less, confirmed live) etcd container, and no
// residual race the way "check, then separately set" would have.
//
//  1. create: fires on the very first tick ever (key doesn't exist:
//     version == 0).
//  2. advance: fires on every tick after — value(key) < window means no
//     master has serviced this window yet.
//
// Try create first, then advance; whichever reports SUCCESS on its first
// output line means this invocation won the window (etcdctl txn's exit
// code is ALWAYS 0 regardless of outcome — verified live — so the caller
// must parse stdout, never trust $?).
func claimWindowTxnSpecs(key, paddedWindow string) (createSpec, advanceSpec string) {
	createSpec = fmt.Sprintf("version(%q) = \"0\"\n\nput %s %q\n\n\n", key, key, paddedWindow)
	advanceSpec = fmt.Sprintf("value(%q) < %q\n\nput %s %q\n\n\n", key, paddedWindow, key, paddedWindow)
	return createSpec, advanceSpec
}

// releaseWindowTxnSpec builds the txn spec that undoes a claim THIS
// invocation made (value(key) = window is what makes it "this invocation,
// still" — a safety guard so a stale/late release can never clobber a
// DIFFERENT, later claim) when the backup that followed the claim then
// failed. Deletes the key rather than reverting to an older value, so the
// window looks entirely unclaimed again: the create spec's
// `version(key) = "0"` fires on the next attempt exactly as if this
// invocation had never run. Without this, a claim that won but then failed
// (network blip, S3 down, disk full — anything after claimBackupWindow
// succeeds) permanently marked the window serviced, silently costing an
// entire backup interval even though other masters' jittered ticks were
// still to come in the same window. Caught by Copilot review.
func releaseWindowTxnSpec(key, paddedWindow string) string {
	return fmt.Sprintf("value(%q) = %q\n\ndel %s\n\n\n", key, paddedWindow, key)
}

// ctrEtcdctlTxnCmd builds the shell command that pipes spec into a
// throwaway ctr run container's etcdctl txn — plain argv to etcdctl
// (etcdctl itself, not a wrapping shell, since the image has none), stdin
// piped from the host bash's own printf. The stdin-piping-through-ctr-run
// plumbing is the one piece of this file NOT verified against a real
// containerd host (only etcdctl's txn semantics were, via a real etcd
// server) — flagged explicitly as a live-test gate.
//
// printf's FIRST argument is always its format string, not its data — using
// `printf %s` (spec as printf's own sole/format argument) means any literal
// '%' inside spec would be parsed as a format directive instead of printed,
// corrupting or hard-failing the piped txn ('printf: invalid format
// character', confirmed live). '%s' as a LITERAL format string, with spec
// passed as printf's separate data argument, is the safe form regardless of
// spec's content.
func ctrEtcdctlTxnCmd(img, spec string) string {
	return fmt.Sprintf(`printf '%%s' %s | ctr -n k8s.io run --rm --net-host --mount type=bind,src=/etc/kubernetes/pki,dst=/etc/kubernetes/pki,options=rbind:ro %s ckpctl-claim-$$ etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key txn`,
		shq(spec), shq(img))
}

// claimBackupWindow returns true if THIS invocation won the window (and
// therefore should proceed with the backup), false if another master
// already serviced it (a normal, expected outcome most ticks — not an
// error). Callers that win MUST call releaseBackupWindow if the backup that
// follows then fails, so a later attempt within the same window isn't
// permanently locked out — see releaseWindowTxnSpec's doc comment.
func claimBackupWindow(run *runner.Runner, img string, intervalSeconds int, window int64) (bool, error) {
	padded := windowPad(window)
	key := clusterBackupWindowKey(intervalSeconds)
	createSpec, advanceSpec := claimWindowTxnSpecs(key, padded)
	for _, spec := range []string{createSpec, advanceSpec} {
		res, err := run.Local(ctrEtcdctlTxnCmd(img, spec))
		if err != nil {
			return false, fmt.Errorf("etcdctl txn: %w", err)
		}
		if firstLine(res.Stdout) == "SUCCESS" {
			return true, nil
		}
	}
	return false, nil
}

// releaseBackupWindow reverts a claim this invocation won but then failed
// to turn into a successful backup, so a later attempt within the same
// window can still succeed — see releaseWindowTxnSpec's doc comment.
// Best-effort: its own failure is reported but never escalated over the
// original backup failure, which is what the caller actually returns.
func releaseBackupWindow(run *runner.Runner, img string, intervalSeconds int, window int64) error {
	key := clusterBackupWindowKey(intervalSeconds)
	res, err := run.Local(ctrEtcdctlTxnCmd(img, releaseWindowTxnSpec(key, windowPad(window))))
	if err != nil {
		return fmt.Errorf("etcdctl txn (release): %w", err)
	}
	if firstLine(res.Stdout) != "SUCCESS" {
		return fmt.Errorf("release window %s: txn did not report SUCCESS (someone else may have already claimed it): %s", windowPad(window), firstLine(res.Stdout))
	}
	return nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// cmdClusterBackupTick is the systemd timer's ExecStart — NOT part of the
// documented `ckpctl cluster-backup -h` surface (an internal implementation
// detail, not something an operator runs directly). Runs entirely locally:
// claim this tick's window, and if won, snapshot + pack + encrypt + push.
func cmdClusterBackupTick(args []string) error {
	fs := flag.NewFlagSet("cluster-backup tick", flag.ContinueOnError)
	var intervalSeconds int
	fs.IntVar(&intervalSeconds, "interval-seconds", 0, "the installed schedule's interval in seconds — used only to compute the window ID (set automatically by `cluster-backup schedule`)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if intervalSeconds <= 0 {
		return fmt.Errorf("cluster-backup tick: --interval-seconds must be > 0")
	}

	img, err := localEtcdImageRef()
	if err != nil {
		return fmt.Errorf("cluster-backup tick: %w", err)
	}

	run := runner.New(&model.Config{})
	window := time.Now().UTC().Unix() / int64(intervalSeconds)

	claimed, err := claimBackupWindow(run, img, intervalSeconds, window)
	if err != nil {
		return fmt.Errorf("cluster-backup tick: %w", err)
	}
	if !claimed {
		fmt.Fprintf(os.Stderr, "cluster-backup tick: window %s already serviced by another master, skipping\n", windowPad(window))
		return nil
	}

	// From here on this invocation OWNS the window. Any failure below must
	// release it (not just record the failure) — otherwise a claim that
	// won but then failed (network blip, S3 down, disk full, anything past
	// this point) permanently marks the window serviced, silently costing
	// a full backup interval even though other masters' jittered ticks may
	// still be due in the same window. Caught by Copilot review.
	if err := doBackupTick(run, img, intervalSeconds, window); err != nil {
		if relErr := releaseBackupWindow(run, img, intervalSeconds, window); relErr != nil {
			fmt.Fprintf(os.Stderr, "cluster-backup tick: WARN: failed to release window %s for retry: %v\n", windowPad(window), relErr)
		}
		return err
	}
	return nil
}

// doBackupTick is the claimed half of cmdClusterBackupTick: snapshot, pack,
// encrypt, push. Split out so the caller can release the window on any
// failure here without duplicating that release call at every return site.
func doBackupTick(run *runner.Runner, img string, intervalSeconds int, window int64) error {
	node, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("cluster-backup tick: hostname: %w", err)
	}

	snapshotDB, pkiTarball, err := localSnapshotAndPKI(run, img)
	if err != nil {
		return recordTickFailure(node, err)
	}
	payload, err := etcdbackup.Pack(snapshotDB, pkiTarball, img)
	if err != nil {
		return recordTickFailure(node, err)
	}
	encrypted, err := etcdbackup.Encrypt(run, deploy.ClusterBackupPubKeyPath, payload)
	if err != nil {
		return recordTickFailure(node, fmt.Errorf("encrypt: %w", err))
	}
	s3, err := loadClusterBackupS3Env(deploy.ClusterBackupS3EnvPath)
	if err != nil {
		return recordTickFailure(node, err)
	}
	meta := etcdbackup.Meta{
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		SourceNode: node,
		HasPKI:     true,
		Success:    true,
	}
	if err := etcdbackup.Push(s3, encrypted, meta, os.Stderr); err != nil {
		return recordTickFailure(node, fmt.Errorf("push to S3: %w", err))
	}
	fmt.Fprintf(os.Stderr, "cluster-backup tick: window %s serviced, %d bytes encrypted, pushed to s3\n", windowPad(window), len(encrypted))
	return nil
}

// recordTickFailure best-effort pushes a failure status.json so `ckpctl
// cluster-backup status` surfaces the gap instead of it being silently
// invisible until the day of an actual disaster — but the function's own
// return value is still the real error, so systemd/journald records the
// failure locally too. Push itself failing here (e.g. S3 unreachable) is
// logged, not escalated — there's nothing further to fall back to.
func recordTickFailure(node string, cause error) error {
	s3, s3err := loadClusterBackupS3Env(deploy.ClusterBackupS3EnvPath)
	if s3err == nil {
		meta := etcdbackup.Meta{
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
			SourceNode: node,
			Success:    false,
			FailReason: cause.Error(),
		}
		if perr := etcdbackup.Push(s3, nil, meta, os.Stderr); perr != nil {
			fmt.Fprintf(os.Stderr, "cluster-backup tick: additionally failed to record the failure to S3: %v\n", perr)
		}
	}
	return fmt.Errorf("cluster-backup tick: %w", cause)
}

// localSnapshotAndPKI runs the same two ctr-run steps SnapshotEtcdDirect
// does (internal/deploy/clusterbackup.go), but via run.Local instead of SSH
// — this process is already running ON the node the timer fired on.
//
// mkdir -m 0700 (not a bare mkdir -p under whatever umask the systemd
// service inherits, typically 022 -> 0755): etcdctl snapshot save commonly
// creates its output file at 0666 masked to 0644, so a world-readable
// staging directory would expose the plaintext etcd database — the entire
// cluster's data — to any other local user for the duration of the run,
// and after an abrupt kill (the deferred cleanup below never having run).
// SnapshotEtcdDirect's own equivalent script (internal/deploy/
// clusterbackup.go) already sets `umask 077` before its mkdir, which is
// this codepath's SSH-driven twin — this local one didn't. -m sets the
// mode explicitly, bypassing umask entirely, so it can't be weakened by
// whatever umask this process happens to inherit. Found in review.
func localSnapshotAndPKI(run *runner.Runner, img string) (snapshotDB, pkiTarball []byte, err error) {
	stage := "/tmp/ckpctl-clusterbackup-tick"
	if _, err := run.Local(fmt.Sprintf("rm -rf %s && mkdir -m 0700 -p %s", shq(stage), shq(stage))); err != nil {
		return nil, nil, fmt.Errorf("prepare stage dir: %w", err)
	}
	// Best-effort, but not silent: a failed cleanup here leaves a plaintext
	// etcd snapshot + PKI tarball on disk, and this runs unattended (no
	// operator watching stdout) — SnapshotEtcdDirect's equivalent cleanup
	// (internal/deploy/clusterbackup.go) logs a WARN on failure for the same
	// reason; this one silently dropped both return values instead.
	defer func() {
		if _, cerr := run.Local("rm -rf " + shq(stage)); cerr != nil {
			fmt.Fprintf(os.Stderr, "cluster-backup tick: WARN: cleanup of %s failed: %v (safe to remove by hand)\n", stage, cerr)
		}
	}()

	mounts := fmt.Sprintf("--mount type=bind,src=/etc/kubernetes/pki,dst=/etc/kubernetes/pki,options=rbind:ro --mount type=bind,src=%s,dst=/out,options=rbind:rw", stage)
	etcdctlArgs := "--endpoints=https://127.0.0.1:2379 --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key"

	save := fmt.Sprintf("ctr -n k8s.io run --rm --net-host %s %s ckpctl-tick-snap-$$ etcdctl %s snapshot save /out/snapshot.db", mounts, shq(img), etcdctlArgs)
	if _, err := run.Local(save); err != nil {
		return nil, nil, fmt.Errorf("snapshot save: %w", err)
	}
	status := fmt.Sprintf("ctr -n k8s.io run --rm --net-host %s %s ckpctl-tick-status-$$ etcdctl snapshot status /out/snapshot.db --write-out=table", mounts, shq(img))
	if _, err := run.Local(status); err != nil {
		return nil, nil, fmt.Errorf("snapshot status (corrupt snapshot, not pushing): %w", err)
	}

	snapshotDB, err = os.ReadFile(stage + "/snapshot.db")
	if err != nil {
		return nil, nil, fmt.Errorf("read snapshot: %w", err)
	}
	pkiTarball, err = tarGzDir("/etc/kubernetes/pki")
	if err != nil {
		return nil, nil, fmt.Errorf("tar PKI: %w", err)
	}
	return snapshotDB, pkiTarball, nil
}

// loadClusterBackupS3Env reads the KEY=VALUE env file InstallBackupTimer
// pushes (root-only, 0600 — it carries a write-only S3 secret) and parses
// it via the shared etcdbackup.ParseS3Env (also used by AddNodes' hook to
// propagate an existing master's S3 target to a newly-joined one).
func loadClusterBackupS3Env(path string) (etcdbackup.S3Target, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return etcdbackup.S3Target{}, fmt.Errorf("read %s: %w", path, err)
	}
	return etcdbackup.ParseS3Env(b)
}
