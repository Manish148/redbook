package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredgeio/ckpctl/internal/etcdbackup"
	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// testS3Endpoint normalizes a CKPCTL_TEST_S3_ENDPOINT value the same way
// internal/etcdbackup's liveS3Target does: a local MinIO test container is
// virtually always plain HTTP with no cert, and Insecure no longer selects
// that on its own (it now controls TLS verification only, not scheme — see
// S3Target's doc comment), so a bare host:port env var needs an explicit
// http:// prefix to keep reaching the same test target it always did.
func testS3Endpoint(ep string) string {
	if !strings.Contains(ep, "://") {
		return "http://" + ep
	}
	return ep
}

// Real end-to-end: pushes real GPG-encrypted backups to a real S3-compatible
// endpoint, then drives `ckpctl cluster-backup status` and `verify` through
// their actual CLI entry points against them — not calling the library
// functions directly, so this also exercises flag parsing/output formatting.
// Gated behind CKPCTL_TEST_S3_ENDPOINT (see internal/etcdbackup/s3_live_test.go
// for the same pattern) — skipped by default, not part of normal CI.
func TestClusterBackupStatusVerifyLiveEndToEnd(t *testing.T) {
	ep := os.Getenv("CKPCTL_TEST_S3_ENDPOINT")
	if ep == "" {
		t.Skip("CKPCTL_TEST_S3_ENDPOINT not set; skipping live status/verify test")
	}
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not on PATH")
	}
	// verify now hard-requires etcdctl/etcdutl (Copilot review: it used to
	// silently degrade to decrypt+unpack-only when neither was present,
	// reporting success without ever proving structural validity) — this
	// test can't exercise that requirement without one either.
	if _, ok := clusterBackupLocalEtcdBin(); !ok {
		t.Skip("neither etcdctl nor etcdutl on PATH; skipping — cluster-backup verify now requires one")
	}
	bucket := os.Getenv("CKPCTL_TEST_S3_BUCKET")
	accessKey := os.Getenv("CKPCTL_TEST_S3_ACCESS_KEY")
	secretKey := os.Getenv("CKPCTL_TEST_S3_SECRET_KEY")
	prefix := fmt.Sprintf("statusverify-%d", time.Now().UnixNano())

	pub, priv := genTestKeypairForClusterBackup(t)

	s3 := etcdbackup.S3Target{
		Endpoint: testS3Endpoint(ep), Bucket: bucket, Prefix: prefix, Region: "us-east-1",
		AccessKey: accessKey, SecretKey: secretKey, PathStyle: true, Insecure: true,
	}

	push := func(node string, success bool, ts time.Time) {
		payload, err := etcdbackup.Pack([]byte("fake-snapshot-"+node), []byte("fake-pki-"+node), "fake-etcd-image-"+node)
		if err != nil {
			t.Fatal(err)
		}
		encrypted := payload
		if success {
			runLocal := runner.New(&model.Config{})
			encrypted, err = etcdbackup.Encrypt(runLocal, pub, payload)
			if err != nil {
				t.Fatal(err)
			}
		}
		m := etcdbackup.Meta{Timestamp: ts.UTC().Format(time.RFC3339), SourceNode: node, Success: success}
		if !success {
			m.FailReason = "simulated failure"
		} else {
			m.HasPKI = true
		}
		if err := etcdbackup.Push(s3, encrypted, m, os.Stderr); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Now()
	push("master1", true, now.Add(-2*time.Hour))
	push("master2", false, now.Add(-1*time.Hour))
	push("master3", true, now)

	// status: capture stdout.
	statusOut := captureStdout(t, func() {
		err := cmdClusterBackupStatus([]string{
			"--s3-endpoint", testS3Endpoint(ep), "--s3-bucket", bucket, "--s3-prefix", prefix,
			"--s3-access-key", accessKey, "--s3-secret-key", secretKey, "--s3-insecure",
			"--last", "5",
		})
		// most recent (master3) succeeded and there's no --interval, so no
		// overdue/failure-of-newest condition — status should exit clean.
		if err != nil {
			t.Errorf("cmdClusterBackupStatus: %v", err)
		}
	})
	if !bytes.Contains([]byte(statusOut), []byte("master1")) || !bytes.Contains([]byte(statusOut), []byte("master2")) || !bytes.Contains([]byte(statusOut), []byte("master3")) {
		t.Errorf("status output missing an expected node:\n%s", statusOut)
	}
	if !bytes.Contains([]byte(statusOut), []byte("FAILED: simulated failure")) {
		t.Errorf("status output missing the failure line:\n%s", statusOut)
	}
	if !bytes.Contains([]byte(statusOut), []byte("1 of 3 shown backup(s) FAILED")) {
		t.Errorf("status output missing the failure summary:\n%s", statusOut)
	}

	// verify: capture stdout. The pushed "successful" payloads
	// (master1/master3) are fake snapshot bytes, not a real etcd bbolt
	// file, so the structural check genuinely fails against them — that's
	// the correct, EXPECTED outcome now that the check always actually
	// runs (see the skip above): it proves clusterBackupCheckSnapshot is
	// really being invoked, not silently skipped the way it used to be.
	var verifyErr error
	verifyOut := captureStdout(t, func() {
		verifyErr = cmdClusterBackupVerify([]string{
			"--s3-endpoint", testS3Endpoint(ep), "--s3-bucket", bucket, "--s3-prefix", prefix,
			"--s3-access-key", accessKey, "--s3-secret-key", secretKey, "--s3-insecure",
			"--privkey-file", priv, "--last", "5",
		})
	})
	if verifyErr == nil {
		t.Error("expected cmdClusterBackupVerify to fail: the pushed test payloads are not real etcd snapshots")
	}
	if !bytes.Contains([]byte(verifyOut), []byte("SKIP (recorded as a failed backup")) {
		t.Errorf("verify output should skip the recorded-failed backup, got:\n%s", verifyOut)
	}
	failCount := bytes.Count([]byte(verifyOut), []byte("FAIL snapshot status"))
	if failCount != 2 {
		t.Errorf("expected 2 structural-check failures (master1, master3 — fake snapshot bytes), got %d in:\n%s", failCount, verifyOut)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	fn()
	w.Close()
	os.Stdout = orig
	var buf bytes.Buffer
	buf.ReadFrom(r)
	return buf.String()
}

// genTestKeypairForClusterBackup mirrors internal/etcdbackup's genTestKeypair
// (unexported there, so duplicated here — this test needs its own keypair
// generation without importing etcdbackup's test-only helper).
func genTestKeypairForClusterBackup(t *testing.T) (pubFile, privFile string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ckpctl-cbtest-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	home := filepath.Join(dir, "h")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	gen := exec.Command("bash", "-c", fmt.Sprintf(`GNUPGHOME=%s gpg --batch --passphrase '' --quick-generate-key ckpctl-cbtest@example.invalid default default never`, home))
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v: %s", err, out)
	}
	pubFile = filepath.Join(dir, "pub.asc")
	privFile = filepath.Join(dir, "priv.asc")
	export := exec.Command("bash", "-c", fmt.Sprintf(
		`GNUPGHOME=%s gpg --batch --export ckpctl-cbtest@example.invalid > %s && GNUPGHOME=%s gpg --batch --pinentry-mode loopback --passphrase '' --export-secret-keys ckpctl-cbtest@example.invalid > %s`,
		home, pubFile, home, privFile))
	if out, err := export.CombinedOutput(); err != nil {
		t.Fatalf("export: %v: %s", err, out)
	}
	return pubFile, privFile
}

// A FAILED most-recent backup must make `status` exit non-zero (scriptable:
// `ckpctl cluster-backup status || page-someone`) — not just print it and
// exit clean.
func TestClusterBackupStatusFailsWhenNewestIsAFailure(t *testing.T) {
	ep := os.Getenv("CKPCTL_TEST_S3_ENDPOINT")
	if ep == "" {
		t.Skip("CKPCTL_TEST_S3_ENDPOINT not set")
	}
	bucket := os.Getenv("CKPCTL_TEST_S3_BUCKET")
	accessKey := os.Getenv("CKPCTL_TEST_S3_ACCESS_KEY")
	secretKey := os.Getenv("CKPCTL_TEST_S3_SECRET_KEY")
	prefix := fmt.Sprintf("newestfailed-%d", time.Now().UnixNano())
	s3 := etcdbackup.S3Target{
		Endpoint: testS3Endpoint(ep), Bucket: bucket, Prefix: prefix, Region: "us-east-1",
		AccessKey: accessKey, SecretKey: secretKey, PathStyle: true, Insecure: true,
	}
	if err := etcdbackup.Push(s3, []byte("x"), etcdbackup.Meta{
		Timestamp: time.Now().UTC().Format(time.RFC3339), SourceNode: "m1", Success: false, FailReason: "etcd unreachable",
	}, os.Stderr); err != nil {
		t.Fatal(err)
	}

	var gotErr error
	out := captureStdout(t, func() {
		gotErr = cmdClusterBackupStatus([]string{
			"--s3-endpoint", testS3Endpoint(ep), "--s3-bucket", bucket, "--s3-prefix", prefix,
			"--s3-access-key", accessKey, "--s3-secret-key", secretKey, "--s3-insecure",
		})
	})
	if gotErr == nil {
		t.Errorf("expected a non-nil error when the newest backup failed, got nil. output:\n%s", out)
	}
}

// OVERDUE must fire when the newest backup is older than the schedule
// interval (plus grace), even if that backup itself succeeded.
func TestClusterBackupStatusOverdueDetection(t *testing.T) {
	ep := os.Getenv("CKPCTL_TEST_S3_ENDPOINT")
	if ep == "" {
		t.Skip("CKPCTL_TEST_S3_ENDPOINT not set")
	}
	bucket := os.Getenv("CKPCTL_TEST_S3_BUCKET")
	accessKey := os.Getenv("CKPCTL_TEST_S3_ACCESS_KEY")
	secretKey := os.Getenv("CKPCTL_TEST_S3_SECRET_KEY")
	prefix := fmt.Sprintf("overdue-%d", time.Now().UnixNano())
	s3 := etcdbackup.S3Target{
		Endpoint: testS3Endpoint(ep), Bucket: bucket, Prefix: prefix, Region: "us-east-1",
		AccessKey: accessKey, SecretKey: secretKey, PathStyle: true, Insecure: true,
	}
	// Newest (only) backup is 6 hours old; --interval 1h means it's WAY
	// overdue.
	if err := etcdbackup.Push(s3, []byte("x"), etcdbackup.Meta{
		Timestamp: time.Now().Add(-6 * time.Hour).UTC().Format(time.RFC3339), SourceNode: "m1", Success: true,
	}, os.Stderr); err != nil {
		t.Fatal(err)
	}

	var gotErr error
	out := captureStdout(t, func() {
		gotErr = cmdClusterBackupStatus([]string{
			"--s3-endpoint", testS3Endpoint(ep), "--s3-bucket", bucket, "--s3-prefix", prefix,
			"--s3-access-key", accessKey, "--s3-secret-key", secretKey, "--s3-insecure",
			"--interval", "1h",
		})
	})
	if gotErr == nil {
		t.Error("expected a non-nil error for an overdue backup")
	}
	if !bytes.Contains([]byte(out), []byte("OVERDUE")) {
		t.Errorf("expected an OVERDUE line, got:\n%s", out)
	}
}

// Real fetch, via the exact function cmdClusterBackupRestore uses to
// resolve its backup source, against a real MinIO server. Decrypt/Unpack
// themselves are already independently verified for real elsewhere
// (internal/etcdbackup's gpg_test.go/archive_test.go) — re-chaining them
// through the full CLI isn't possible in this test environment: --dry-run
// is the only way to avoid this test hanging on a real SSH connection
// attempt to a nonexistent 10.0.0.1, but --dry-run also correctly (by
// design, matching cmdClusterBackupBackup's own Pack/Encrypt/Push gating)
// short-circuits Decrypt itself, since it shares one Runner with the SSH
// side. So this test isolates the one piece that's actually new here: does
// clusterBackupResolvePayloadSource correctly find and return the latest
// real pushed backup's Meta + bytes.
func TestClusterBackupResolvePayloadSourceFetchesRealLatest(t *testing.T) {
	ep := os.Getenv("CKPCTL_TEST_S3_ENDPOINT")
	if ep == "" {
		t.Skip("CKPCTL_TEST_S3_ENDPOINT not set")
	}
	bucket := os.Getenv("CKPCTL_TEST_S3_BUCKET")
	accessKey := os.Getenv("CKPCTL_TEST_S3_ACCESS_KEY")
	secretKey := os.Getenv("CKPCTL_TEST_S3_SECRET_KEY")
	prefix := fmt.Sprintf("resolvetest-%d", time.Now().UnixNano())

	want := []byte("encrypted-payload-bytes-not-really-gpg-but-fine-for-this-check")
	meta := etcdbackup.Meta{Timestamp: time.Now().UTC().Format(time.RFC3339), SourceNode: "master1", Success: true, HasPKI: true}
	s3 := etcdbackup.S3Target{
		Endpoint: testS3Endpoint(ep), Bucket: bucket, Prefix: prefix, Region: "us-east-1",
		AccessKey: accessKey, SecretKey: secretKey, PathStyle: true, Insecure: true,
	}
	if err := etcdbackup.Push(s3, want, meta, os.Stderr); err != nil {
		t.Fatal(err)
	}

	s3Flags := clusterBackupS3Flags{
		endpoint: ep, bucket: bucket, prefix: prefix, region: "us-east-1",
		accessKey: accessKey, secretKey: secretKey, pathStyle: true, insecure: true,
	}
	gotBytes, gotMeta, err := clusterBackupResolvePayloadSource(s3Flags, "")
	if err != nil {
		t.Fatalf("clusterBackupResolvePayloadSource: %v", err)
	}
	if string(gotBytes) != string(want) {
		t.Errorf("resolved payload bytes mismatch: got %q, want %q", gotBytes, want)
	}
	if gotMeta.SourceNode != "master1" {
		t.Errorf("resolved Meta.SourceNode = %q, want master1", gotMeta.SourceNode)
	}
}

// --backup-file should read the local file directly, bypassing S3 entirely
// (no S3 env vars needed for this one).
func TestClusterBackupResolvePayloadSourceLocalFile(t *testing.T) {
	tmp, err := os.CreateTemp("", "backup-*.gpg")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	want := []byte("local-file-bytes")
	if _, err := tmp.Write(want); err != nil {
		t.Fatal(err)
	}
	tmp.Close()

	gotBytes, gotMeta, err := clusterBackupResolvePayloadSource(clusterBackupS3Flags{}, tmp.Name())
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != string(want) {
		t.Errorf("local file bytes mismatch: got %q, want %q", gotBytes, want)
	}
	if gotMeta.Timestamp != "" {
		t.Errorf("expected zero-value Meta for --backup-file, got %+v", gotMeta)
	}
}
