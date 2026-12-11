package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/etcdbackup"
	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
	"github.com/coredgeio/ckpctl/internal/validate"
)

func TestClusterBackupS3FlagsValidateMissing(t *testing.T) {
	var s clusterBackupS3Flags
	if err := s.validate(); err == nil {
		t.Fatal("expected an error for all-empty flags")
	}
	s = clusterBackupS3Flags{endpoint: "e", bucket: "b", accessKey: "a", secretKey: "s"}
	if err := s.validate(); err != nil {
		t.Errorf("unexpected error with all required fields set: %v", err)
	}
}

func TestClusterBackupS3FlagsValidateRejectsNewline(t *testing.T) {
	s := clusterBackupS3Flags{endpoint: "e\ninjected", bucket: "b", accessKey: "a", secretKey: "s"}
	if err := s.validate(); err == nil {
		t.Error("expected an error for an embedded newline")
	}
}

// region was missing from the newline check until this review pass caught
// it — every OTHER field was covered. Pinned separately so a future refactor
// that touches the field list can't silently drop it again without a test
// failing.
func TestClusterBackupS3FlagsValidateRejectsNewlineInRegion(t *testing.T) {
	s := clusterBackupS3Flags{endpoint: "e", bucket: "b", region: "us-east-1\ninjected", accessKey: "a", secretKey: "s"}
	if err := s.validate(); err == nil {
		t.Error("expected an error for an embedded newline in --s3-region")
	}
}

// Demonstrates WHY the newline check matters, not just that validate()
// rejects it: MarshalS3Env writes fields in a fixed order (endpoint, bucket,
// prefix, region, access key, secret key, ...), and ParseS3Env's line-by-line
// KEY=VALUE parser lets a LATER line silently overwrite an EARLIER one with
// the same key — so an unguarded field with an embedded newline can inject a
// fake line that overrides an earlier-positioned field once re-parsed on a
// node (region injecting a fake S3_BUCKET= line to override the real bucket,
// concretely). Guarded at TWO layers on purpose: clusterBackupS3Flags.validate
// (this test) catches it at the CLI boundary before an S3Target is even
// built; etcdbackup.MarshalS3Env (internal/etcdbackup's own
// TestMarshalS3EnvRejectsEmbeddedNewlines) catches it again at the actual
// serialization choke point, so this can't regress even for a future caller
// that skips validate().
func TestClusterBackupS3EnvNewlineWouldInjectAnotherKey(t *testing.T) {
	malicious := etcdbackup.S3Target{
		Endpoint: "e", Bucket: "real-bucket", Region: "us-east-1\nS3_BUCKET=attacker-bucket", AccessKey: "a", SecretKey: "s",
	}
	if _, err := etcdbackup.MarshalS3Env(malicious); err == nil {
		t.Error("expected MarshalS3Env to reject a region value with an embedded newline")
	}
}

func TestClusterBackupS3LocationString(t *testing.T) {
	s := clusterBackupS3Flags{bucket: "backups"}
	if got, want := s.locationString(), "s3://backups"; got != want {
		t.Errorf("locationString() = %q, want %q", got, want)
	}
	s.prefix = "/cluster1/"
	if got, want := s.locationString(), "s3://backups/cluster1"; got != want {
		t.Errorf("locationString() with prefix = %q, want %q", got, want)
	}
}

func TestResolveClusterBackupNodeDefaultsToBootstrap(t *testing.T) {
	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}, {Name: "m2", MgmtIP: "10.0.0.2"}}}
	node, err := resolveClusterBackupNode(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	if node.Name != "m1" {
		t.Errorf("expected the bootstrap master m1, got %s", node.Name)
	}
}

func TestResolveClusterBackupNodeByNameOrIP(t *testing.T) {
	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}, {Name: "m2", MgmtIP: "10.0.0.2"}}}
	byName, err := resolveClusterBackupNode(cfg, "m2")
	if err != nil {
		t.Fatal(err)
	}
	if byName.Name != "m2" {
		t.Errorf("expected m2 by name, got %s", byName.Name)
	}
	byIP, err := resolveClusterBackupNode(cfg, "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if byIP.Name != "m2" {
		t.Errorf("expected m2 by IP, got %s", byIP.Name)
	}
	if _, err := resolveClusterBackupNode(cfg, "not-a-master"); err == nil {
		t.Error("expected an error for an unknown --from-node")
	}
}

func TestCmdClusterBackupBackupRequiresPubkeyFile(t *testing.T) {
	err := cmdClusterBackupBackup([]string{"--masters", "10.0.0.1", "--s3-endpoint", "e", "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s"})
	if err == nil || !strings.Contains(err.Error(), "pubkey-file") {
		t.Errorf("expected a --pubkey-file error, got %v", err)
	}
}

func TestCmdClusterBackupBackupRequiresS3Flags(t *testing.T) {
	tmp, err := os.CreateTemp("", "pub-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	err = cmdClusterBackupBackup([]string{"--masters", "10.0.0.1", "--pubkey-file", tmp.Name()})
	if err == nil || !strings.Contains(err.Error(), "s3-endpoint") {
		t.Errorf("expected a missing --s3-* flag error, got %v", err)
	}
}

// CLI wiring, DryRun: exercises flag parsing -> buildConfig -> node
// resolution -> Deployer construction -> SnapshotEtcdDirect's ssh trace.
// It CANNOT reach a clean completion under dry-run: etcdImageRefFromNode
// needs a real captured value (the image ref) to build the ctr run command,
// and dry-run's sudoCapture always returns "" — the exact same limitation
// internal/deploy/restore.go's RestoreEtcd has for the identical reason
// (confirmed by that file's own tests only covering its pure script
// generators, never a full DryRun run of RestoreEtcd itself). So this test
// asserts CLI wiring correctly reaches that point, not that dry-run traces
// cleanly through image-ref-dependent steps.
func TestCmdClusterBackupBackupDryRunReachesSnapshotStep(t *testing.T) {
	tmp, err := os.CreateTemp("", "pub-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())

	var buf bytes.Buffer
	orig := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w
	defer func() { os.Stderr = orig }()

	err = cmdClusterBackupBackup([]string{
		"--masters", "10.0.0.1", "--dry-run",
		"--pubkey-file", tmp.Name(),
		"--s3-endpoint", "minio.local:9000", "--s3-bucket", "backups",
		"--s3-access-key", "ak", "--s3-secret-key", "sk",
	})
	w.Close()
	buf.ReadFrom(r)
	os.Stderr = orig

	if err == nil || !strings.Contains(err.Error(), "no image line found") {
		t.Fatalf("expected the image-ref read to be the (expected, dry-run-only) failure point, got: %v", err)
	}
	if !strings.Contains(buf.String(), "10.0.0.1") {
		t.Errorf("expected the dry-run trace to show the ssh connection to the resolved node, got:\n%s", buf.String())
	}
}

func TestCmdClusterBackupScheduleRequiresPubkeyFileUnlessRemove(t *testing.T) {
	err := cmdClusterBackupSchedule([]string{
		"--masters", "10.0.0.1", "--dry-run",
		"--s3-endpoint", "e", "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s",
	})
	if err == nil || !strings.Contains(err.Error(), "pubkey-file") {
		t.Errorf("expected a --pubkey-file error, got %v", err)
	}
}

func TestCmdClusterBackupScheduleRequiresMasters(t *testing.T) {
	tmp, err := os.CreateTemp("", "pub-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	err = cmdClusterBackupSchedule([]string{
		"--dry-run", "--pubkey-file", tmp.Name(),
		"--s3-endpoint", "e", "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s",
	})
	if err == nil || !strings.Contains(err.Error(), "no masters configured") {
		t.Errorf("expected a no-masters error, got %v", err)
	}
}

// --remove needs neither --pubkey-file nor --s3-* to be fully valid (the
// removal script doesn't re-derive them) — it just needs --masters.
func TestCmdClusterBackupScheduleRemoveSkipsPubkeyAndS3Validation(t *testing.T) {
	var buf bytes.Buffer
	orig := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w

	err := cmdClusterBackupSchedule([]string{"--masters", "10.0.0.1", "--dry-run", "--remove"})
	w.Close()
	buf.ReadFrom(r)
	os.Stderr = orig

	if err != nil {
		t.Fatalf("--remove should not require --pubkey-file/--s3-*: %v\noutput:\n%s", err, buf.String())
	}
	if !strings.Contains(buf.String(), "removed from 1 master") {
		t.Errorf("expected a removal confirmation, got:\n%s", buf.String())
	}
}

func TestCmdClusterBackupScheduleInstallDryRunSucceeds(t *testing.T) {
	tmp, err := os.CreateTemp("", "pub-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())

	var buf bytes.Buffer
	orig := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w

	err = cmdClusterBackupSchedule([]string{
		"--masters", "10.0.0.1,10.0.0.2", "--dry-run",
		"--pubkey-file", tmp.Name(), "--interval", "6h",
		"--s3-endpoint", "e", "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s",
	})
	w.Close()
	buf.ReadFrom(r)
	os.Stderr = orig

	if err != nil {
		t.Fatalf("dry-run install should not error: %v\noutput:\n%s", err, buf.String())
	}
	if !strings.Contains(buf.String(), "installed on 2 master(s): every 6h0m0s") {
		t.Errorf("expected an install confirmation mentioning the interval, got:\n%s", buf.String())
	}
}

func TestCmdClusterBackupStatusRequiresS3Flags(t *testing.T) {
	if err := cmdClusterBackupStatus(nil); err == nil || !strings.Contains(err.Error(), "s3-endpoint") {
		t.Errorf("expected a missing --s3-* error, got %v", err)
	}
}

// --last<=0 previously silently fell through to "show/verify every backup"
// (unbounded) instead of the more natural reading ("show none") or an
// error — now rejected explicitly. Checked before --s3-* validation
// specifically so a bad --last fails fast without needing real S3 flags too.
func TestCmdClusterBackupStatusRejectsNonPositiveLast(t *testing.T) {
	for _, last := range []string{"0", "-1"} {
		err := cmdClusterBackupStatus([]string{"--last", last})
		if err == nil || !strings.Contains(err.Error(), "--last must be positive") {
			t.Errorf("--last=%s: expected a --last-must-be-positive error, got %v", last, err)
		}
	}
}

func TestCmdClusterBackupVerifyRejectsNonPositiveLast(t *testing.T) {
	for _, last := range []string{"0", "-1"} {
		err := cmdClusterBackupVerify([]string{"--last", last})
		if err == nil || !strings.Contains(err.Error(), "--last must be positive") {
			t.Errorf("--last=%s: expected a --last-must-be-positive error, got %v", last, err)
		}
	}
}

func TestCmdClusterBackupVerifyRequiresPrivkeyFile(t *testing.T) {
	err := cmdClusterBackupVerify([]string{"--s3-endpoint", "e", "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s"})
	if err == nil || !strings.Contains(err.Error(), "privkey-file") {
		t.Errorf("expected a --privkey-file error, got %v", err)
	}
}

func TestCmdClusterBackupVerifyRequiresExistingPrivkeyFile(t *testing.T) {
	err := cmdClusterBackupVerify([]string{
		"--s3-endpoint", "e", "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s",
		"--privkey-file", "/nonexistent/priv.asc",
	})
	if err == nil {
		t.Error("expected an error for a nonexistent --privkey-file")
	}
}

func TestClusterBackupLocalEtcdBinNotFoundIsGraceful(t *testing.T) {
	// Whatever this machine has (likely nothing, per the live test's own
	// NOTE) — just confirm the function never panics/errors, only returns
	// a bool.
	if _, ok := clusterBackupLocalEtcdBin(); ok {
		t.Log("etcdctl/etcdutl found locally — structural checks will run in the live test")
	}
}

// TestClusterBackupLocalEtcdBinPrefersEtcdutl pins the fix for a real bug:
// on etcd >= 3.6, the offline snapshot subset of etcdctl's functionality
// moved to etcdutl, but a 3.6 install commonly carries BOTH binaries
// side by side. Selecting etcdctl first (the old order) found a real,
// working binary and used it anyway, failing verification even though a
// working etcdutl sat right next to it. Writes real executable stubs to a
// temp dir and prepends PATH — genuinely exercises exec.LookPath's search
// order, not just a description of it.
func TestClusterBackupLocalEtcdBinPrefersEtcdutl(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"etcdctl", "etcdutl"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	origPath := os.Getenv("PATH")
	t.Cleanup(func() { os.Setenv("PATH", origPath) })
	os.Setenv("PATH", dir+string(os.PathListSeparator)+origPath)

	bin, ok := clusterBackupLocalEtcdBin()
	if !ok {
		t.Fatal("expected to find a binary")
	}
	if filepath.Base(bin) != "etcdutl" {
		t.Errorf("clusterBackupLocalEtcdBin() = %q, want etcdutl preferred over etcdctl when both are present", bin)
	}
}

// fakeEmptyS3Server returns a local httptest server that always answers
// list-objects with zero results — same pattern as internal/etcdbackup's
// s3_pagination_test.go (SigV4 signature not validated, only XML shape
// matters for these tests).
func fakeEmptyS3Server(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestCmdClusterBackupStatusEmptyBucketFailsWhenIntervalKnown pins the fix
// for a real bug: an empty bucket with a KNOWN schedule interval means no
// scheduled backup has ever succeeded — status used to exit 0 anyway,
// defeating `status || page-someone`-style monitoring for a schedule
// that's been broken since day one. Caught by Copilot review.
func TestCmdClusterBackupStatusEmptyBucketFailsWhenIntervalKnown(t *testing.T) {
	url := fakeEmptyS3Server(t)
	err := cmdClusterBackupStatus([]string{
		"--s3-endpoint", url, "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s",
		"--interval", "12h",
	})
	if err == nil {
		t.Error("expected an error: interval is known but the bucket is empty")
	}
}

// TestCmdClusterBackupStatusEmptyBucketOKWithoutInterval: an empty bucket
// with NO known interval is the ordinary "nothing scheduled yet" case —
// must still exit clean.
func TestCmdClusterBackupStatusEmptyBucketOKWithoutInterval(t *testing.T) {
	url := fakeEmptyS3Server(t)
	err := cmdClusterBackupStatus([]string{
		"--s3-endpoint", url, "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s",
	})
	if err != nil {
		t.Errorf("expected no error when no interval is configured, got: %v", err)
	}
}

// captureStderr (defined in main_test.go) redirects os.Stderr for the
// duration of fn and returns everything written to it — used here to
// inspect newRunner's trace log (hardcoded to os.Stderr,
// cmd/ckpctl/main.go's newRunner), which is the only way to observe
// EnsureKeyAuth's ordering from this CLI-level entry point.

// TestCmdClusterBackupRestoreBootstrapsKeyAuthBeforePreflight pins the fix
// for a real bug: the reachability preflight used to run BEFORE
// EnsureKeyAuth, so a valid --ssh-password setup with no key already
// trusted probed every master over BatchMode-only SSH, saw none of them as
// reachable, and wrongly redirected to --bootstrap (total-loss path) even
// though every master was actually fine. Caught by Copilot review.
func TestCmdClusterBackupRestoreBootstrapsKeyAuthBeforePreflight(t *testing.T) {
	tmp, err := os.CreateTemp("", "priv-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())

	var out string
	withYESConfirmed(t, func() {
		out = captureStderr(t, func() {
			// Confirmed YES sidesteps the "looks healthy" refusal so this
			// reaches (and traces) the actual restore attempt, not just the
			// preflight decision — but the ordering assertion only needs
			// the trace BEFORE that decision, so any outcome after is fine.
			_ = cmdClusterBackupRestore([]string{
				"--masters", "10.0.0.1,10.0.0.2,10.0.0.3", "--dry-run",
				"--ssh-password", "irrelevant-test-password",
				"--privkey-file", tmp.Name(),
				"--s3-endpoint", "e", "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s",
			})
		})
	})
	keyAuthIdx := strings.Index(out, "bootstrap SSH key auth")
	if keyAuthIdx < 0 {
		t.Fatalf("expected EnsureKeyAuth to be invoked (traced), got:\n%s", out)
	}
	// The preflight's own probes are plain `sudo`/SSH trace lines with no
	// distinguishing marker of their own — what matters is simply that
	// EnsureKeyAuth's trace line is the FIRST ssh-related line, i.e. at
	// index 0 of any ssh-prefixed trace content.
	sshIdx := strings.Index(out, "ssh -o BatchMode")
	if sshIdx >= 0 && sshIdx < keyAuthIdx {
		t.Errorf("EnsureKeyAuth must be traced BEFORE the first real SSH command, got:\n%s", out)
	}
}

// TestCmdClusterBackupRestoreRequiresConfirmation proves that, absent --yes,
// nothing but an actual "YES" typed at the prompt lets restore proceed — an
// explicit denial ("no") must abort, not just an unanswered prompt.
func TestCmdClusterBackupRestoreRequiresConfirmation(t *testing.T) {
	tmp, err := os.CreateTemp("", "priv-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	withConfirmDenied(t, func() {
		err = cmdClusterBackupRestore([]string{"--masters", "10.0.0.1", "--dry-run", "--privkey-file", tmp.Name(),
			"--s3-endpoint", "e", "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s"})
	})
	// "aborted", not "confirm": confirmDestructive (cmd/ckpctl/node.go,
	// shared with node cordon/uncordon/drain/remove) reports a denied
	// confirmation as "aborted — no changes made".
	if err == nil || !strings.Contains(err.Error(), "aborted") {
		t.Errorf("expected a confirmation-required error, got %v", err)
	}
}

// Uses --bootstrap since that path skips the healthy-cluster preflight; captures stderr to prove execution actually reached confirmDestructive.
func TestCmdClusterBackupRestoreYesFlagSkipsConfirmation(t *testing.T) {
	tmp, err := os.CreateTemp("", "priv-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	url := fakeEmptyS3Server(t)
	out := captureStderr(t, func() {
		err = cmdClusterBackupRestore([]string{"--masters", "10.0.0.1", "--dry-run", "--bootstrap", "--yes", "--privkey-file", tmp.Name(),
			"--s3-endpoint", url, "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s"})
	})
	if !strings.Contains(out, "REBUILDS") {
		t.Errorf("expected confirmDestructive's --bootstrap warning to be printed, got:\n%s", out)
	}
	if err != nil && (strings.Contains(err.Error(), "aborted") || strings.Contains(err.Error(), "controlling terminal")) {
		t.Errorf("cluster-backup restore --yes: expected to skip the confirmation gate, got: %v", err)
	}
}

// For the in-place (non-bootstrap) path, --yes must not bypass confirmation when the cluster looks healthy.
func TestCmdClusterBackupRestoreInPlaceYesDoesNotBypassHealthyClusterConfirmation(t *testing.T) {
	tmp, err := os.CreateTemp("", "priv-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	var out string
	withConfirmDenied(t, func() {
		out = captureStderr(t, func() {
			err = cmdClusterBackupRestore([]string{
				"--masters", "10.0.0.1,10.0.0.2,10.0.0.3", "--dry-run", "--yes", "--privkey-file", tmp.Name(),
				"--s3-endpoint", "e", "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s",
			})
		})
	})
	if !strings.Contains(out, "HEALTHY") {
		t.Errorf("expected the printed warning to call out the healthy cluster explicitly, got:\n%s", out)
	}
	if err == nil || !strings.Contains(err.Error(), "aborted") {
		t.Errorf("expected --yes to still require interactive confirmation for a healthy cluster, got: %v", err)
	}
}

// Table-driven policy coverage for restoreConfirmationPolicy: single-survivor
// and reachable-but-unhealthy in-place had no coverage at all before this —
// only --bootstrap and the healthy in-place case were exercised end-to-end,
// and dry-run can't simulate real unreachable masters/unhealthy quorum to
// close that gap at the cmd level (Copilot review).
func TestRestoreConfirmationPolicy(t *testing.T) {
	survivor := validate.RestoreReport{
		Reachable:   []model.Node{{Name: "m1"}},
		Unreachable: []model.Node{{Name: "m2"}, {Name: "m3"}},
	}
	healthy := validate.RestoreReport{
		Reachable:     []model.Node{{Name: "m1"}, {Name: "m2"}, {Name: "m3"}},
		QuorumHealthy: true,
	}
	reachableButUnhealthy := validate.RestoreReport{
		Reachable:     []model.Node{{Name: "m1"}, {Name: "m2"}, {Name: "m3"}},
		QuorumHealthy: false,
	}

	cases := []struct {
		name         string
		mode         string
		report       validate.RestoreReport
		yes          bool
		wantSkip     bool
		wantHealthyW bool
	}{
		{"single-survivor, yes=true skips", "single-survivor", survivor, true, true, false},
		{"single-survivor, yes=false does not skip", "single-survivor", survivor, false, false, false},
		{"in-place healthy, yes=true still does NOT skip", "in-place", healthy, true, false, true},
		{"in-place healthy, yes=false does not skip", "in-place", healthy, false, false, true},
		{"in-place reachable-but-unhealthy, yes=true skips", "in-place", reachableButUnhealthy, true, true, false},
		{"in-place reachable-but-unhealthy, yes=false does not skip", "in-place", reachableButUnhealthy, false, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			warning, skip := restoreConfirmationPolicy(c.mode, c.report, c.yes)
			if skip != c.wantSkip {
				t.Errorf("skipConfirm = %v, want %v", skip, c.wantSkip)
			}
			if got := strings.Contains(warning, "HEALTHY"); got != c.wantHealthyW {
				t.Errorf("warning names the cluster HEALTHY = %v, want %v: %q", got, c.wantHealthyW, warning)
			}
		})
	}
}

func TestCmdClusterBackupRestoreRequiresPrivkeyFile(t *testing.T) {
	err := cmdClusterBackupRestore([]string{"--masters", "10.0.0.1",
		"--s3-endpoint", "e", "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s"})
	if err == nil || !strings.Contains(err.Error(), "privkey-file") {
		t.Errorf("expected a --privkey-file error, got %v", err)
	}
}

func TestCmdClusterBackupRestoreRequiresMasters(t *testing.T) {
	tmp, err := os.CreateTemp("", "priv-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	err = cmdClusterBackupRestore([]string{"--privkey-file", tmp.Name(),
		"--s3-endpoint", "e", "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s"})
	if err == nil || !strings.Contains(err.Error(), "no masters configured") {
		t.Errorf("expected a no-masters error, got %v", err)
	}
}

// Under DryRun, ClusterBackupRestorePreflight reports every master
// reachable + quorum healthy (see internal/validate's own dry-run test) —
// so an in-place restore over a healthy-looking cluster must refuse here,
// BEFORE ever touching S3/decrypt, unless explicitly confirmed. --force is
// gone (review: two different rules for confirming a destructive command);
// the SAME terminal-YES gate now carries a stronger warning for this case
// instead of a second flag.
func TestCmdClusterBackupRestoreRefusesWithoutForceWhenHealthy(t *testing.T) {
	tmp, err := os.CreateTemp("", "priv-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	var out string
	withConfirmDenied(t, func() {
		out = captureStderr(t, func() {
			err = cmdClusterBackupRestore([]string{
				"--masters", "10.0.0.1,10.0.0.2,10.0.0.3", "--dry-run", "--privkey-file", tmp.Name(),
				"--s3-endpoint", "e", "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s",
			})
		})
	})
	if err == nil {
		t.Fatal("expected an error for a healthy-looking cluster without confirmation")
	}
	if !strings.Contains(out, "HEALTHY") {
		t.Errorf("expected the printed warning to call out the healthy cluster explicitly, got:\n%s", out)
	}
}

// --bootstrap skips the healthy-cluster/--force preflight check entirely
// (there's no cluster left to check) but still needs a backup source —
// missing --s3-*/--backup-file must still error, same as A/B.
func TestCmdClusterBackupRestoreBootstrapRequiresBackupSource(t *testing.T) {
	tmp, err := os.CreateTemp("", "priv-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	err = cmdClusterBackupRestore([]string{
		"--masters", "10.0.0.1", "--dry-run", "--bootstrap", "--privkey-file", tmp.Name(),
	})
	if err == nil || !strings.Contains(err.Error(), "s3-endpoint") {
		t.Errorf("expected a missing --s3-* error, got %v", err)
	}
}

func TestCmdClusterBackupRestoreBootstrapRequiresMasters(t *testing.T) {
	tmp, err := os.CreateTemp("", "priv-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	err = cmdClusterBackupRestoreBootstrap(&model.Config{}, runner.New(&model.Config{DryRun: true}),
		clusterBackupS3Flags{}, tmp.Name(), "", "", "")
	if err == nil || !strings.Contains(err.Error(), "no masters configured") {
		t.Errorf("expected a no-masters error, got %v", err)
	}
}

// TestCmdClusterBackupRestoreBootstrapChecksMastersBeforeConfirming pins a
// self-review catch: TestCmdClusterBackupRestoreBootstrapRequiresMasters
// above calls cmdClusterBackupRestoreBootstrap directly, which never
// exercises cmdClusterBackupRestore's own confirmDestructive call — so it
// never caught that --bootstrap with no --masters used to build and show a
// confirmation warning naming an EMPTY address list (making the operator
// type YES) before ever reaching that real error one call deeper. Denying
// confirmation here proves the masters check now runs first: if it didn't,
// this would fail on "confirmation not received" instead.
func TestCmdClusterBackupRestoreBootstrapChecksMastersBeforeConfirming(t *testing.T) {
	tmp, err := os.CreateTemp("", "priv-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	withConfirmDenied(t, func() {
		err = cmdClusterBackupRestore([]string{
			"--dry-run", "--bootstrap", "--privkey-file", tmp.Name(),
			"--s3-endpoint", "e", "--s3-bucket", "b", "--s3-access-key", "a", "--s3-secret-key", "s",
		})
	})
	if err == nil || !strings.Contains(err.Error(), "no masters configured") {
		t.Errorf("expected a no-masters error reached WITHOUT confirmation, got %v", err)
	}
}

// A backup taken before the etcd image was sealed into the payload (see
// etcdbackup.Pack's etcdImageEntry) decrypts to one with no image entry —
// --bootstrap must refuse without an explicit --etcd-image in that case,
// rather than silently trying to bootstrap with an empty image ref.
func TestCmdClusterBackupRestoreBootstrapRequiresEtcdImageForLocalFile(t *testing.T) {
	backupTmp, err := os.CreateTemp("", "backup-*.gpg")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(backupTmp.Name())
	backupTmp.Write([]byte("not-really-encrypted-but-fine-for-this-check"))
	backupTmp.Close()

	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}}
	err = cmdClusterBackupRestoreBootstrap(cfg, runner.New(&model.Config{DryRun: true}),
		clusterBackupS3Flags{}, "/nonexistent/priv.asc", "", backupTmp.Name(), "")
	// Expected to fail at decrypt (no real privkey file) before ever
	// reaching the etcd-image check — but SEPARATELY confirm the
	// etcd-image gate itself is reachable and correct via the direct
	// BootstrapClusterFromPayload test (internal/deploy's
	// TestBootstrapClusterFromPayloadRejectsMissingEtcdImage) rather than
	// trying to get a real decrypt to succeed here with a fake key file.
	if err == nil {
		t.Error("expected an error (invalid privkey file)")
	}
}

// TestClusterBackupResolveBootstrapEtcdImage pins the fix for a real
// vulnerability (found in review): path C bootstrap used to trust
// Meta.EtcdImage straight off status.json — plaintext, unauthenticated, and
// separate from the encrypted payload it merely described. Anyone holding
// just the node's write-only S3 credential could redirect a bootstrap
// restore to an arbitrary image (run as a host-networked static pod with
// host paths mounted) without ever touching the real, encrypted payload.
//
// The fix has two parts: (1) Meta no longer HAS an EtcdImage field, so
// there's structurally no code path left that could read the image from the
// unauthenticated sidecar — see etcdbackup.Meta's doc comment, and
// TestPackUnpackRoundTrip in internal/etcdbackup for proof the image now
// travels sealed inside the encrypted tar instead. (2) this function is the
// ONLY place cmdClusterBackupRestoreBootstrap decides which image to boot,
// and it takes that decision as plain values, not S3/network state, so the
// exact priority (explicit --etcd-image overrides the payload; the payload
// alone is enough; neither present is a hard error) is pinned directly here
// without needing a real GPG round trip or SSH mocking.
func TestClusterBackupResolveBootstrapEtcdImage(t *testing.T) {
	cases := []struct {
		name              string
		payloadImg, force string
		want              string
		wantErr           bool
	}{
		{"payload image alone is sufficient", "payload-image:v1", "", "payload-image:v1", false},
		{"explicit override wins over the payload", "payload-image:v1", "override-image:v2", "override-image:v2", false},
		{"override alone (pre-fix backup, no image in payload)", "", "override-image:v2", "override-image:v2", false},
		{"neither present is an error", "", "", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := resolveBootstrapEtcdImage(c.payloadImg, c.force)
			if c.wantErr {
				if err == nil {
					t.Fatalf("resolveBootstrapEtcdImage(%q, %q) = %q, nil; want an error", c.payloadImg, c.force, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveBootstrapEtcdImage(%q, %q): unexpected error: %v", c.payloadImg, c.force, err)
			}
			if got != c.want {
				t.Errorf("resolveBootstrapEtcdImage(%q, %q) = %q, want %q", c.payloadImg, c.force, got, c.want)
			}
		})
	}
}

// TestPackUnpackImageBoundToPayloadNotSidecar is the end-to-end proof that
// the image travels with the encrypted payload, not a plaintext sidecar
// that could be forged independently of it: a REAL GPG round trip (genuine
// Pack -> Encrypt -> Decrypt -> Unpack) recovers exactly the image that was
// sealed in at Pack time, with no Meta/status.json involved anywhere in the
// path.
func TestPackUnpackImageBoundToPayloadNotSidecar(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not on PATH; skipping real GPG round-trip test")
	}
	pub, priv := genTestKeypairForClusterBackup(t)

	const wantImage = "reg.local:5000/etcd:9.9.9-canary"
	payload, err := etcdbackup.Pack([]byte("fake-snapshot"), []byte("fake-pki"), wantImage)
	if err != nil {
		t.Fatal(err)
	}
	run := runner.New(&model.Config{})
	encrypted, err := etcdbackup.Encrypt(run, pub, payload)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := etcdbackup.Decrypt(run, priv, encrypted, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _, gotImage, err := etcdbackup.Unpack(decrypted)
	if err != nil {
		t.Fatal(err)
	}
	if gotImage != wantImage {
		t.Errorf("image after a real encrypt/decrypt round trip = %q, want %q", gotImage, wantImage)
	}
}
