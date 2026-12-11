package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

func TestWindowPadFixedWidthLexicographic(t *testing.T) {
	if got, want := windowPad(42), "000000000042"; got != want {
		t.Errorf("windowPad(42) = %q, want %q", got, want)
	}
	// Lexicographic string comparison must agree with numeric comparison —
	// the whole point of fixed-width padding, since etcdctl txn's value(...)
	// comparator has no numeric mode.
	if !(windowPad(9) < windowPad(10)) {
		t.Errorf("windowPad(9) must be < windowPad(10) lexicographically: %q vs %q", windowPad(9), windowPad(10))
	}
}

func TestClaimWindowTxnSpecsFormat(t *testing.T) {
	create, advance := claimWindowTxnSpecs("/ckpctl/cluster-backup/last-window", "000000000042")
	if !strings.Contains(create, `version("/ckpctl/cluster-backup/last-window") = "0"`) {
		t.Errorf("create spec missing version check:\n%s", create)
	}
	if !strings.Contains(create, `put /ckpctl/cluster-backup/last-window "000000000042"`) {
		t.Errorf("create spec missing put:\n%s", create)
	}
	if !strings.Contains(advance, `value("/ckpctl/cluster-backup/last-window") < "000000000042"`) {
		t.Errorf("advance spec missing value check:\n%s", advance)
	}
	// Both specs must end with the blank line etcdctl's non-interactive txn
	// parser needs to terminate the failure-ops section (verified live: an
	// unterminated spec hangs waiting for more stdin).
	for name, spec := range map[string]string{"create": create, "advance": advance} {
		if !strings.HasSuffix(spec, "\n\n\n") {
			t.Errorf("%s spec must end with a blank line to terminate the txn input: %q", name, spec)
		}
	}
}

func TestCtrEtcdctlTxnCmdShellQuotesImageAndSpec(t *testing.T) {
	cmd := ctrEtcdctlTxnCmd("registry.k8s.io/etcd:3.5.16-0", "spec with 'quotes' and $(danger)")
	if !strings.Contains(cmd, "'registry.k8s.io/etcd:3.5.16-0'") {
		t.Errorf("image not shell-quoted: %s", cmd)
	}
	if strings.Contains(cmd, "$(danger)") && !strings.Contains(cmd, `'\''`) {
		t.Errorf("spec containing shell metacharacters must be quoted, not interpolated raw: %s", cmd)
	}
	if !strings.Contains(cmd, "--net-host") || !strings.Contains(cmd, "etcdctl") || !strings.Contains(cmd, "txn") {
		t.Errorf("missing expected ctr/etcdctl invocation shape: %s", cmd)
	}
}

// printf's first argument is a FORMAT string, not data — `printf %s` with
// spec as printf's own sole argument means a literal '%' inside spec gets
// parsed as a format directive instead of printed (confirmed live: bash
// hard-fails with "printf: invalid format character"). Must be
// `printf '%s' <spec>`: a literal %s format plus spec as a separate data
// argument, which is safe no matter what spec contains. This test actually
// RUNS the generated command through bash (minus the ctr/etcdctl tail,
// which isn't available on this machine) to prove the real shell behavior,
// not just check the string shape.
func TestCtrEtcdctlTxnCmdSurvivesPercentInSpec(t *testing.T) {
	cmd := ctrEtcdctlTxnCmd("img", `value("/x") < "42%"`)
	printfPart := strings.SplitN(cmd, " | ctr", 2)[0]
	out, err := exec.Command("bash", "-c", printfPart).Output()
	if err != nil {
		t.Fatalf("generated printf command failed on a real shell: %v\ncmd: %s", err, printfPart)
	}
	if string(out) != `value("/x") < "42%"` {
		t.Errorf("printf output corrupted: got %q", out)
	}
}

// claimBackupWindow under DryRun: run.Local's dry-run path returns an empty
// Result{} for both txn attempts (nothing to parse as "SUCCESS"), so this
// must come back false, nil — not claimed, not an error — deterministically
// exercising the real loop/parsing logic without live etcd/containerd.
func TestClaimBackupWindowDryRunNeverClaims(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	var buf bytes.Buffer
	run.Log = &buf
	claimed, err := claimBackupWindow(run, "registry.k8s.io/etcd:3.5.16-0", 43200, 42)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if claimed {
		t.Error("dry-run should never report a claimed window (no real etcdctl output to parse)")
	}
	out := buf.String()
	// The key is namespaced by interval (43200s here) — see
	// clusterBackupWindowKey's doc comment for why a single shared key
	// breaks when the schedule's interval changes.
	if !strings.Contains(out, `version("/ckpctl/cluster-backup/last-window/43200") = "0"`) {
		t.Errorf("expected the create attempt to be traced, got:\n%s", out)
	}
	if !strings.Contains(out, `value("/ckpctl/cluster-backup/last-window/43200") < "000000000042"`) {
		t.Errorf("expected the advance attempt to be traced, got:\n%s", out)
	}
}

// TestClusterBackupWindowKeyNamespacedByInterval pins the fix directly:
// different intervals must produce different keys, so a schedule change
// never inherits a stale window value from the old interval.
func TestClusterBackupWindowKeyNamespacedByInterval(t *testing.T) {
	k1 := clusterBackupWindowKey(12 * 60 * 60)
	k2 := clusterBackupWindowKey(24 * 60 * 60)
	if k1 == k2 {
		t.Errorf("different intervals produced the same key: %q", k1)
	}
	if !strings.HasPrefix(k1, "/ckpctl/cluster-backup/last-window/") || !strings.HasPrefix(k2, "/ckpctl/cluster-backup/last-window/") {
		t.Errorf("keys should share the same namespace prefix: %q, %q", k1, k2)
	}
}

// TestReleaseWindowTxnSpecOnlyDeletesIfStillOurClaim pins releaseBackupWindow's
// safety guard: the release condition must check the CURRENT value equals
// what THIS invocation set, never an unconditional delete — a stale/late
// release firing after some other process has already moved the key on
// must not be able to clobber that newer state.
func TestReleaseWindowTxnSpecOnlyDeletesIfStillOurClaim(t *testing.T) {
	spec := releaseWindowTxnSpec("/ckpctl/cluster-backup/last-window/43200", "000000000042")
	if !strings.Contains(spec, `value("/ckpctl/cluster-backup/last-window/43200") = "000000000042"`) {
		t.Errorf("release spec missing the ownership check:\n%s", spec)
	}
	if !strings.Contains(spec, "del /ckpctl/cluster-backup/last-window/43200") {
		t.Errorf("release spec missing the delete:\n%s", spec)
	}
	if !strings.HasSuffix(spec, "\n\n\n") {
		t.Errorf("release spec must end with a blank line to terminate the txn input: %q", spec)
	}
}

func TestLoadClusterBackupS3EnvParsesKeyValueFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s3.env")
	content := "S3_ENDPOINT=minio.local:9000\nS3_BUCKET=backups\nS3_PREFIX=cluster1\nS3_REGION=us-east-1\nS3_ACCESS_KEY=ak\nS3_SECRET_KEY=sk\nS3_PATH_STYLE=true\nS3_INSECURE=false\n# a comment\n\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	s3, err := loadClusterBackupS3Env(path)
	if err != nil {
		t.Fatal(err)
	}
	if s3.Endpoint != "minio.local:9000" || s3.Bucket != "backups" || s3.Prefix != "cluster1" ||
		s3.AccessKey != "ak" || s3.SecretKey != "sk" || !s3.PathStyle || s3.Insecure {
		t.Errorf("parsed S3Target wrong: %+v", s3)
	}
}

func TestLoadClusterBackupS3EnvMissingFile(t *testing.T) {
	if _, err := loadClusterBackupS3Env("/nonexistent/path.env"); err == nil {
		t.Error("expected an error for a missing env file")
	}
}

// tarGzDir must produce a file real `tar` can extract, not just something
// Go's own archive/tar can round-trip (self-consistency alone wouldn't
// catch a header field ckpctl gets wrong that only matters to other
// implementations). It must ALSO name entries relative to "/", matching the
// manual backup path's layout (internal/deploy/clusterbackup.go's
// snapshotEtcdDirectScript: `tar -czf ... -C / etc/kubernetes/pki`) — a
// real bug where a scheduled backup used entries named relative to the
// dir's own parent ("pki/..." instead of "<src>/pki/..." here, or
// "pki/..." instead of "etc/kubernetes/pki/..." in production) made
// restorePKICABundleScript's fixed extraction path match nothing, silently
// restoring zero files. Caught by Copilot review.
func TestTarGzDirRealTarCompatible(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("tar not on PATH")
	}
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "pki", "etcd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "pki", "ca.crt"), []byte("fake-ca-cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "pki", "etcd", "ca.key"), []byte("fake-etcd-ca-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	tgz, err := tarGzDir(filepath.Join(src, "pki"))
	if err != nil {
		t.Fatalf("tarGzDir: %v", err)
	}

	out := t.TempDir()
	tgzPath := filepath.Join(out, "pki.tar.gz")
	if err := os.WriteFile(tgzPath, tgz, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("tar", "-xzf", tgzPath, "-C", out)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("real tar failed to extract tarGzDir's output: %v: %s", err, stderr.String())
	}
	// Entries are relative to "/", so extraction reproduces src's FULL path
	// under out — not collapsed down to just "pki/...". This is exactly
	// what the fix changed; asserting the full path (not the old leaf-only
	// one) is what actually pins the regression.
	fullRoot := filepath.Join(out, strings.TrimPrefix(filepath.Join(src, "pki"), "/"))
	got, err := os.ReadFile(filepath.Join(fullRoot, "ca.crt"))
	if err != nil {
		t.Fatalf("extracted ca.crt missing at the expected root-relative path %s: %v", fullRoot, err)
	}
	if string(got) != "fake-ca-cert" {
		t.Errorf("extracted ca.crt content mismatch: %q", got)
	}
	gotKey, err := os.ReadFile(filepath.Join(fullRoot, "etcd", "ca.key"))
	if err != nil {
		t.Fatalf("extracted etcd/ca.key missing: %v", err)
	}
	if string(gotKey) != "fake-etcd-ca-key" {
		t.Errorf("extracted etcd/ca.key content mismatch: %q", gotKey)
	}
	// The OLD (buggy) layout collapsed everything to just "pki/..." at the
	// extraction root — must NOT be what we get now.
	if _, err := os.Stat(filepath.Join(out, "pki", "ca.crt")); err == nil {
		t.Error("tarGzDir must NOT collapse entries to the leaf directory name (\"pki/...\") — that was the bug")
	}
}

// TestLocalSnapshotAndPKIStagesUnderRestrictiveMode pins the fix for a real
// vulnerability found in review: the staging directory used to be created
// with a bare `mkdir -p`, inheriting whatever umask the systemd service
// happens to run under (typically 022 -> 0755, world-readable/enterable).
// etcdctl snapshot save commonly creates its output at 0666 masked to
// 0644, so a world-readable staging dir exposed the plaintext etcd
// database — the entire cluster's data — to any other local user for the
// run's duration, and after an abrupt kill. -m 0700 sets the mode
// explicitly, bypassing umask entirely.
func TestLocalSnapshotAndPKIStagesUnderRestrictiveMode(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	var buf bytes.Buffer
	run.Log = &buf
	// DryRun means no real ctr/tar runs, so this errors past the mkdir trace
	// — that's fine, the mkdir command is what this test is pinning.
	_, _, _ = localSnapshotAndPKI(run, "registry.k8s.io/etcd:3.5.16-0")
	out := buf.String()
	if !strings.Contains(out, "mkdir -m 0700 -p") {
		t.Errorf("expected the staging dir created with an explicit restrictive mode (mkdir -m 0700 -p), got:\n%s", out)
	}
}

func TestLocalEtcdImageRefParsesManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "etcd.yaml")
	orig := clusterBackupEtcdManifest
	clusterBackupEtcdManifest = path
	defer func() { clusterBackupEtcdManifest = orig }()

	manifest := "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: etcd\n    image: registry.k8s.io/etcd:3.5.16-0\n    command:\n"
	if err := os.WriteFile(path, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	img, err := localEtcdImageRef()
	if err != nil {
		t.Fatal(err)
	}
	if img != "registry.k8s.io/etcd:3.5.16-0" {
		t.Errorf("localEtcdImageRef() = %q", img)
	}
}

// TestLocalEtcdImageRefParsesQuotedManifest pins the fix for a real
// regression found in review: renderEtcdManifest (internal/deploy/
// clusterbackup.go) writes a YAML-double-quoted image scalar (image: "..."),
// and a Path-C-bootstrapped node's manifest stays in that form permanently
// (kubeadm never rewrites a static pod manifest after init) — so this
// reader must handle the quoted form, not just kubeadm's own unquoted one,
// or every subsequent tick on that node fails with a literal-quote-bearing
// "image ref".
func TestLocalEtcdImageRefParsesQuotedManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "etcd.yaml")
	orig := clusterBackupEtcdManifest
	clusterBackupEtcdManifest = path
	defer func() { clusterBackupEtcdManifest = orig }()

	manifest := "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: etcd\n    image: \"docker.io/coredgeio/etcd:3.6.6-0\"\n    command:\n"
	if err := os.WriteFile(path, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	img, err := localEtcdImageRef()
	if err != nil {
		t.Fatal(err)
	}
	if img != "docker.io/coredgeio/etcd:3.6.6-0" {
		t.Errorf("localEtcdImageRef() = %q, want the ref with quotes stripped", img)
	}
}

func TestLocalEtcdImageRefMissingImageLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "etcd.yaml")
	orig := clusterBackupEtcdManifest
	clusterBackupEtcdManifest = path
	defer func() { clusterBackupEtcdManifest = orig }()

	if err := os.WriteFile(path, []byte("apiVersion: v1\nkind: Pod\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := localEtcdImageRef(); err == nil {
		t.Error("expected an error when no image line is present")
	}
}
