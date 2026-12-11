package deploy

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/coredgeio/ckpctl/internal/etcdbackup"
	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

func TestSnapshotEtcdDirectScriptContent(t *testing.T) {
	s := snapshotEtcdDirectScript("registry.k8s.io/etcd:3.5.16-0")
	for _, want := range []string{
		"ctr -n k8s.io",
		"--net-host",
		"registry.k8s.io/etcd:3.5.16-0",
		"snapshot save /out/snapshot.db",
		"snapshot status /out/snapshot.db",
		"tar -czf",
		"/etc/kubernetes/pki",
		"chmod 600",
		"set -e", // the whole script must hard-fail on any error, never continue past a broken step
	} {
		if !strings.Contains(s, want) {
			t.Errorf("snapshot script missing %q:\n%s", want, s)
		}
	}
}

// tar's stderr must be captured and surfaced on failure, not sent to
// /dev/null — a bare "exit status 1" with no explanation is undiagnosable
// on an unattended scheduled tick (found in review; confirmed live against
// a real bash that the captured-error form actually prints tar's real
// message: "ERROR: tar failed: tar: Failed to open ...", not just "exit 1").
func TestSnapshotEtcdDirectScriptCapturesTarError(t *testing.T) {
	s := snapshotEtcdDirectScript("etcd:3.5.16-0")
	if strings.Contains(s, "tar -czf") && strings.Contains(s, "2>/dev/null") {
		t.Errorf("tar's stderr must not be silently discarded:\n%s", s)
	}
	if !strings.Contains(s, "ERROR: tar failed") {
		t.Errorf("expected tar failures to be surfaced with a diagnosable message:\n%s", s)
	}
}

// The PKI mount must never be writable: this script only READS the CA
// material to tar it up. A read-write mount here would be a silent path to
// a backup script accidentally corrupting live cluster PKI — same class of
// bug the restore path (internal/deploy/restore.go) is explicitly guarded
// against.
func TestSnapshotEtcdDirectScriptMountsPKIReadOnly(t *testing.T) {
	s := snapshotEtcdDirectScript("etcd:3.5.16-0")
	if !strings.Contains(s, "src=/etc/kubernetes/pki,dst=/etc/kubernetes/pki,options=rbind:ro") {
		t.Errorf("PKI mount is not read-only:\n%s", s)
	}
	if strings.Contains(s, "src=/etc/kubernetes/pki,dst=/etc/kubernetes/pki,options=rbind:rw") {
		t.Error("PKI mount must never be rbind:rw")
	}
}

// A snapshot with a bad status must not be treated as a successful backup:
// `etcdctl snapshot status` runs as a distinct step after `set -e`, so its
// non-zero exit propagates and the script (and therefore d.sudoStep) fails —
// this pins that ordering rather than only asserting the substring is present.
func TestSnapshotEtcdDirectScriptStatusCheckAfterSave(t *testing.T) {
	s := snapshotEtcdDirectScript("etcd:3.5.16-0")
	saveIdx := strings.Index(s, "snapshot save")
	statusIdx := strings.Index(s, "snapshot status")
	if saveIdx < 0 || statusIdx < 0 || statusIdx < saveIdx {
		t.Errorf("snapshot status check must run AFTER snapshot save:\n%s", s)
	}
}

func TestClusterBackupCleanupScriptRemovesStageDir(t *testing.T) {
	s := clusterBackupCleanupScript()
	if !strings.Contains(s, "rm -rf "+clusterBackupStageDir) {
		t.Errorf("cleanup script does not remove the stage dir:\n%s", s)
	}
}

// The scratch dir is removed at the START of the snapshot script too (not
// just at cleanup) — a stale directory from an interrupted previous attempt
// must never be silently reused (e.g. a half-written snapshot.db from a run
// that died mid-write).
func TestSnapshotEtcdDirectScriptClearsStaleStageDir(t *testing.T) {
	s := snapshotEtcdDirectScript("etcd:3.5.16-0")
	rmIdx := strings.Index(s, "rm -rf "+clusterBackupStageDir)
	mkIdx := strings.Index(s, "mkdir -p "+clusterBackupStageDir)
	if rmIdx < 0 || mkIdx < 0 || rmIdx > mkIdx {
		t.Errorf("script must rm -rf the stage dir BEFORE mkdir -p it:\n%s", s)
	}
}

func TestClusterBackupServiceUnitPointsAtTickCommand(t *testing.T) {
	u := clusterBackupServiceUnit(43200)
	for _, want := range []string{
		"Type=oneshot", "ExecStart=" + clusterBackupSelfBinPath + " cluster-backup tick --interval-seconds=43200",
		// systemd's own default TimeoutStartSec (90s on most distros) would
		// kill a real tick partway through snapshot+encrypt+upload — must be
		// disabled, not just left at the default. Caught by Copilot review.
		"TimeoutStartSec=0",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("service unit missing %q:\n%s", want, u)
		}
	}
}

func TestClusterBackupTimerUnitJitterCappedAndPersistent(t *testing.T) {
	u := clusterBackupTimerUnit(12 * time.Hour)
	if !strings.Contains(u, "OnUnitActiveSec=12h0m0s") {
		t.Errorf("timer unit missing the interval:\n%s", u)
	}
	if !strings.Contains(u, "Persistent=true") {
		t.Errorf("timer unit must be Persistent=true (a missed tick while the node was down still eventually fires):\n%s", u)
	}
	// Jitter is capped at 5min even for a long interval (12h/4 = 3h, well
	// over the cap) — a multi-hour random delay would defeat the point of
	// a 12h schedule.
	if !strings.Contains(u, "RandomizedDelaySec=5m0s") {
		t.Errorf("expected jitter capped at 5m for a 12h interval:\n%s", u)
	}
}

func TestClusterBackupTimerUnitJitterUncappedForShortInterval(t *testing.T) {
	u := clusterBackupTimerUnit(4 * time.Minute)
	if !strings.Contains(u, "RandomizedDelaySec=1m0s") {
		t.Errorf("expected uncapped 1/4 jitter for a 4m interval:\n%s", u)
	}
}

func TestClusterBackupS3EnvFileRoundTrip(t *testing.T) {
	s3 := etcdbackup.S3Target{
		Endpoint: "minio.local:9000", Bucket: "backups", Prefix: "cluster1",
		Region: "us-east-1", AccessKey: "ak", SecretKey: "sk", PathStyle: true, Insecure: false,
	}
	f, err := clusterBackupS3EnvFile(s3)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"S3_ENDPOINT=minio.local:9000", "S3_BUCKET=backups", "S3_PREFIX=cluster1",
		"S3_REGION=us-east-1", "S3_ACCESS_KEY=ak", "S3_SECRET_KEY=sk",
		"S3_PATH_STYLE=true", "S3_INSECURE=false",
	} {
		if !strings.Contains(f, want) {
			t.Errorf("S3 env file missing %q:\n%s", want, f)
		}
	}
}

func TestClusterBackupDisableTimerScriptNeverRemovesSelfBinary(t *testing.T) {
	s := clusterBackupDisableTimerScript()
	if strings.Contains(s, "rm -f "+clusterBackupSelfBinPath) || strings.Contains(s, "rm -rf "+clusterBackupSelfBinPath) {
		t.Errorf("disable script must never remove %s — it's shared with the bundle-install serve-repo path:\n%s", clusterBackupSelfBinPath, s)
	}
	for _, want := range []string{clusterBackupTimerPath, clusterBackupServicePath, ClusterBackupPubKeyPath, ClusterBackupS3EnvPath, "systemctl disable"} {
		if !strings.Contains(s, want) {
			t.Errorf("disable script missing cleanup of %q:\n%s", want, s)
		}
	}
}

func TestInstallBackupTimerRejectsNonPositiveInterval(t *testing.T) {
	d := &Deployer{Cfg: &model.Config{}, Run: runner.New(&model.Config{DryRun: true}), State: newState(), Log: io.Discard}
	if err := d.InstallBackupTimer([]model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}, 0, []byte("pub"), etcdbackup.S3Target{}); err == nil {
		t.Error("expected an error for a zero/negative interval")
	}
}

// DryRun trace: confirms InstallBackupTimer pushes all five artifacts (self
// binary, pubkey, S3 env, service unit, timer unit) to EVERY master, then
// enables the timer — without needing a live node.
func TestInstallBackupTimerDryRunPushesAllArtifactsToEveryMaster(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	var buf bytes.Buffer
	run.Log = &buf
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}
	masters := []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}, {Name: "m2", MgmtIP: "10.0.0.2"}}

	if err := d.InstallBackupTimer(masters, 12*time.Hour, []byte("fake-pub-key"), etcdbackup.S3Target{Endpoint: "e", Bucket: "b"}); err != nil {
		t.Fatalf("InstallBackupTimer: %v", err)
	}
	out := buf.String()
	for _, host := range []string{"10.0.0.1", "10.0.0.2"} {
		if !strings.Contains(out, host) {
			t.Errorf("expected a trace entry for %s, got:\n%s", host, out)
		}
	}
	for _, want := range []string{clusterBackupSelfBinPath, ClusterBackupPubKeyPath, ClusterBackupS3EnvPath, clusterBackupServicePath, clusterBackupTimerPath, "systemctl enable"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected the trace to mention %q, got:\n%s", want, out)
		}
	}
}

func TestRemoveBackupTimerDryRunTouchesEveryMaster(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	var buf bytes.Buffer
	run.Log = &buf
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}
	masters := []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}, {Name: "m2", MgmtIP: "10.0.0.2"}}

	if err := d.RemoveBackupTimer(masters); err != nil {
		t.Fatalf("RemoveBackupTimer: %v", err)
	}
	out := buf.String()
	for _, host := range []string{"10.0.0.1", "10.0.0.2"} {
		if !strings.Contains(out, host) {
			t.Errorf("expected a trace entry for %s, got:\n%s", host, out)
		}
	}
	if !strings.Contains(out, "systemctl disable") {
		t.Errorf("expected the disable step to be traced:\n%s", out)
	}
}

// State mutation happens before saveState's own DryRun early-return, so this
// is checkable even without a live node to persist against — the actual
// JSON-persistence mechanism is already covered by savestate_test.go for
// any State content, including this field.
func TestInstallBackupTimerRecordsScheduleState(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	run.Log = io.Discard
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}
	masters := []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}

	if err := d.InstallBackupTimer(masters, 12*time.Hour, []byte("pub"), etcdbackup.S3Target{Bucket: "backups"}); err != nil {
		t.Fatal(err)
	}
	if d.State.ClusterBackup == nil {
		t.Fatal("State.ClusterBackup was not set")
	}
	if !d.State.ClusterBackup.ScheduleInstalled {
		t.Error("ScheduleInstalled should be true")
	}
	if d.State.ClusterBackup.Interval != "12h0m0s" {
		t.Errorf("Interval = %q", d.State.ClusterBackup.Interval)
	}
	if d.State.ClusterBackup.S3Bucket != "backups" {
		t.Errorf("S3Bucket = %q", d.State.ClusterBackup.S3Bucket)
	}
}

func TestClearClusterBackupScheduleSetsFalse(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}
	d.State.ClusterBackup = &ClusterBackupState{ScheduleInstalled: true, Interval: "12h0m0s", S3Bucket: "backups"}

	if err := d.ClearClusterBackupSchedule(); err != nil {
		t.Fatal(err)
	}
	if d.State.ClusterBackup.ScheduleInstalled {
		t.Error("ScheduleInstalled should be false after ClearClusterBackupSchedule")
	}
}

// TestInstallBackupTimerPreservesUnrelatedHistory pins the fix for a real
// bug: InstallBackupTimer used to replace State.ClusterBackup wholesale,
// silently erasing LastManualBackupAt/LastRestoreAt/LastRestoreMode/
// LastVerifyAt/LastVerifyResult every time the schedule was (re)installed
// — including every AddNodes propagation call, one per new master joined.
// Caught by Copilot review.
func TestInstallBackupTimerPreservesUnrelatedHistory(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	run.Log = io.Discard
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}
	d.State.ClusterBackup = &ClusterBackupState{
		LastManualBackupAt: "2026-08-01T00:00:00Z",
		LastRestoreAt:      "2026-08-02T00:00:00Z",
		LastRestoreMode:    "in-place",
		LastVerifyAt:       "2026-08-03T00:00:00Z",
		LastVerifyResult:   "ok",
	}
	masters := []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}

	if err := d.InstallBackupTimer(masters, 12*time.Hour, []byte("pub"), etcdbackup.S3Target{Bucket: "backups"}); err != nil {
		t.Fatal(err)
	}
	st := d.State.ClusterBackup
	if st.LastManualBackupAt != "2026-08-01T00:00:00Z" || st.LastRestoreAt != "2026-08-02T00:00:00Z" ||
		st.LastRestoreMode != "in-place" || st.LastVerifyAt != "2026-08-03T00:00:00Z" || st.LastVerifyResult != "ok" {
		t.Errorf("InstallBackupTimer erased unrelated history: %+v", st)
	}
	if !st.ScheduleInstalled || st.Interval != "12h0m0s" || st.S3Bucket != "backups" {
		t.Errorf("InstallBackupTimer did not correctly record the new schedule: %+v", st)
	}
}

// TestClearClusterBackupSchedulePreservesUnrelatedHistory is
// ClearClusterBackupSchedule's half of the same fix.
func TestClearClusterBackupSchedulePreservesUnrelatedHistory(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}
	d.State.ClusterBackup = &ClusterBackupState{
		ScheduleInstalled: true, Interval: "12h0m0s", S3Bucket: "backups",
		LastVerifyAt: "2026-08-03T00:00:00Z", LastVerifyResult: "ok",
	}
	if err := d.ClearClusterBackupSchedule(); err != nil {
		t.Fatal(err)
	}
	if d.State.ClusterBackup.LastVerifyAt != "2026-08-03T00:00:00Z" || d.State.ClusterBackup.LastVerifyResult != "ok" {
		t.Errorf("ClearClusterBackupSchedule erased unrelated verify history: %+v", d.State.ClusterBackup)
	}
}

// TestRecordClusterBackupManualSetsTimestamp pins the fix for a real bug:
// ClusterBackupState documents LastManualBackupAt as tracked, but nothing
// ever wrote to it — `ckpctl cluster-backup backup` succeeding left it
// permanently empty. Caught by Copilot review.
func TestRecordClusterBackupManualSetsTimestamp(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}
	at := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	if err := d.RecordClusterBackupManual(at); err != nil {
		t.Fatal(err)
	}
	if d.State.ClusterBackup == nil || d.State.ClusterBackup.LastManualBackupAt != "2026-08-17T12:00:00Z" {
		t.Errorf("LastManualBackupAt = %+v, want 2026-08-17T12:00:00Z", d.State.ClusterBackup)
	}
}

// Same wholesale-replace bug as InstallBackupTimer/ClearClusterBackupSchedule
// could apply here too — pin that it doesn't.
func TestRecordClusterBackupManualPreservesUnrelatedHistory(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}
	d.State.ClusterBackup = &ClusterBackupState{ScheduleInstalled: true, Interval: "12h0m0s", S3Bucket: "backups"}
	if err := d.RecordClusterBackupManual(time.Now()); err != nil {
		t.Fatal(err)
	}
	if !d.State.ClusterBackup.ScheduleInstalled || d.State.ClusterBackup.Interval != "12h0m0s" || d.State.ClusterBackup.S3Bucket != "backups" {
		t.Errorf("RecordClusterBackupManual erased unrelated schedule state: %+v", d.State.ClusterBackup)
	}
}

// RemoveBackupTimer must NOT flip ScheduleInstalled when called for a
// single departing master (the DeleteNodes hook use), even though it's the
// same function InstallBackupTimer's counterpart — see RemoveBackupTimer's
// own doc comment for why this asymmetry is deliberate.
func TestRemoveBackupTimerDoesNotTouchScheduleState(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}
	d.State.ClusterBackup = &ClusterBackupState{ScheduleInstalled: true, Interval: "12h0m0s", S3Bucket: "backups"}

	if err := d.RemoveBackupTimer([]model.Node{{Name: "m2", MgmtIP: "10.0.0.2"}}); err != nil {
		t.Fatal(err)
	}
	if !d.State.ClusterBackup.ScheduleInstalled {
		t.Error("RemoveBackupTimer must not clear ScheduleInstalled for a single-node removal")
	}
}

func TestSyncBackupTimerToNewMasterNoOpWhenNoSchedule(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	var buf bytes.Buffer
	run.Log = &buf
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}

	source := model.Node{Name: "m1", MgmtIP: "10.0.0.1"}
	target := model.Node{Name: "m2", MgmtIP: "10.0.0.2"}
	if err := d.SyncBackupTimerToNewMaster(source, target); err != nil {
		t.Fatalf("expected no-op (nil error) when no schedule is installed, got: %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("expected no SSH activity when no schedule is installed, got:\n%s", buf.String())
	}
}

func TestSyncBackupTimerToNewMasterNoOpWhenNotInstalled(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}
	d.State.ClusterBackup = &ClusterBackupState{ScheduleInstalled: false}

	if err := d.SyncBackupTimerToNewMaster(model.Node{Name: "m1"}, model.Node{Name: "m2"}); err != nil {
		t.Fatalf("expected no-op when ScheduleInstalled=false, got: %v", err)
	}
}

// When a schedule IS installed, SyncBackupTimerToNewMaster reads the
// pubkey/S3 config back from the source master rather than reconstructing
// them from state (they're deliberately never persisted there). Under
// DryRun, Runner.Download returns no real bytes to parse — the same
// "can't fully dry-run trace a value-dependent flow" limitation
// SnapshotEtcdDirect/etcdImageRefFromNode already have — so this asserts
// the function reaches (and correctly fails at) that expected point, not a
// full clean completion.
func TestSyncBackupTimerToNewMasterReachesDownloadStep(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	var buf bytes.Buffer
	run.Log = &buf
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}
	d.State.ClusterBackup = &ClusterBackupState{ScheduleInstalled: true, Interval: "12h0m0s", S3Bucket: "backups"}

	source := model.Node{Name: "m1", MgmtIP: "10.0.0.1"}
	target := model.Node{Name: "m2", MgmtIP: "10.0.0.2"}
	err := d.SyncBackupTimerToNewMaster(source, target)
	if err == nil {
		t.Fatal("expected the dry-run-only S3 config parse to fail (no real bytes to parse)")
	}
	if !strings.Contains(buf.String(), "10.0.0.1") {
		t.Errorf("expected a download trace against the SOURCE master (10.0.0.1), got:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), ClusterBackupPubKeyPath) {
		t.Errorf("expected the pubkey path to be traced, got:\n%s", buf.String())
	}
}

func TestSyncBackupTimerToNewMasterRejectsInvalidStoredInterval(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}
	d.State.ClusterBackup = &ClusterBackupState{ScheduleInstalled: true, Interval: "not-a-duration"}

	if err := d.SyncBackupTimerToNewMaster(model.Node{Name: "m1"}, model.Node{Name: "m2"}); err == nil {
		t.Error("expected an error for an unparseable stored interval")
	}
}

func TestRestoreClusterFromPayloadRejectsEmptyMasters(t *testing.T) {
	d := &Deployer{Cfg: &model.Config{}, Run: runner.New(&model.Config{DryRun: true}), State: newState(), Log: io.Discard}
	if err := d.RestoreClusterFromPayload(nil, []byte("snap"), []byte("pki"), "in-place"); err == nil {
		t.Error("expected an error for an empty masters list")
	}
}

// Same expected-limitation shape as SnapshotEtcdDirect/SyncBackupTimerToNewMaster:
// the image-ref read needs a real captured value dry-run can't produce, so
// this reaches (and correctly fails at) that point rather than a full clean
// completion — verifies CLI-to-deploy-layer wiring, not the live restore
// mechanics (those need the deferred live-infra pass).
func TestRestoreClusterFromPayloadDryRunReachesImageRefStep(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	var buf bytes.Buffer
	run.Log = &buf
	d := &Deployer{Cfg: &model.Config{}, Run: run, State: newState(), Log: io.Discard}
	masters := []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}, {Name: "m2", MgmtIP: "10.0.0.2"}}

	err := d.RestoreClusterFromPayload(masters, []byte("snap"), []byte("pki"), "in-place")
	if err == nil || !strings.Contains(err.Error(), "no image line found") {
		t.Fatalf("expected the image-ref read to be the (expected, dry-run-only) failure point, got: %v", err)
	}
	if !strings.Contains(buf.String(), "10.0.0.1") {
		t.Errorf("expected a trace against the boot master (10.0.0.1), got:\n%s", buf.String())
	}
}

func TestBootstrapClusterFromPayloadRejectsMissingEtcdImage(t *testing.T) {
	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}, K8sVersion: "1.34.3"}
	cfg.ApplyDefaults()
	run := runner.New(cfg)
	d := &Deployer{Cfg: cfg, Run: run, State: newState(), Log: io.Discard}
	if err := d.BootstrapClusterFromPayload([]byte("pki"), []byte("snap"), ""); err == nil {
		t.Error("expected an error when the backup has no recorded etcd image")
	}
}

func TestBootstrapClusterFromPayloadRejectsNoMasters(t *testing.T) {
	cfg := &model.Config{K8sVersion: "1.34.3"}
	cfg.ApplyDefaults()
	run := runner.New(cfg)
	d := &Deployer{Cfg: cfg, Run: run, State: newState(), Log: io.Discard}
	if err := d.BootstrapClusterFromPayload([]byte("pki"), []byte("snap"), "registry.local:5000/etcd:3.5.16-0"); err == nil {
		t.Error("expected an error when no master is configured")
	}
}

// Unlike SnapshotEtcdDirect/RestoreClusterFromPayload, path C has NO
// live-captured-value dependency for the etcd image (it comes sealed inside
// the backup's own decrypted payload, passed in directly) — so, uniquely among
// this feature's SSH orchestration functions, this one DOES fully complete
// under DryRun. A real, useful end-to-end structural test: every phase
// (baseline, PKI restore, etcd restore, manifest write, kube-vip, kubeadm
// init, health wait, state recording) gets exercised and traced.
func TestBootstrapClusterFromPayloadDryRunEndToEnd(t *testing.T) {
	cfg := &model.Config{
		Masters:    []model.Node{{Name: "new-master-1", MgmtIP: "10.0.0.1"}},
		VIP:        "10.0.0.100",
		K8sVersion: "1.34.3",
		Registry:   "reg.local:5000",
		DryRun:     true,
	}
	cfg.ApplyDefaults()
	run := runner.New(cfg)
	var buf bytes.Buffer
	run.Log = &buf
	d := &Deployer{Cfg: cfg, Run: run, State: newState(), Log: io.Discard}
	// A total-loss bootstrap lands on bare host(s) that have none of the
	// OLD cluster's cluster-backup timer/pubkey/S3 env — a stale
	// ScheduleInstalled=true carried over from the loaded state file must
	// not survive. Caught by Copilot review.
	d.State.ClusterBackup = &ClusterBackupState{ScheduleInstalled: true, Interval: "12h0m0s", S3Bucket: "old-bucket"}

	err := d.BootstrapClusterFromPayload([]byte("fake-pki-tarball"), []byte("fake-snapshot"), "reg.local:5000/etcd:3.5.16-0")
	if err != nil {
		t.Fatalf("BootstrapClusterFromPayload: %v\ntrace:\n%s", err, buf.String())
	}
	if d.State.ClusterBackup.ScheduleInstalled || d.State.ClusterBackup.Interval != "" || d.State.ClusterBackup.S3Bucket != "" {
		t.Errorf("expected a stale schedule to be cleared by bootstrap, got %+v", d.State.ClusterBackup)
	}
	out := buf.String()
	for _, want := range []string{
		"pki.tar.gz",                   // PKI staged
		"tar -xzf",                     // PKI extracted
		"etcd-snapshot.db",             // snapshot staged
		"etcdutl",                      // data restore attempted
		"reg.local:5000/etcd:3.5.16-0", // manifest uses the passed image
		"write /etc/kubernetes/manifests/etcd.yaml", // manifest written (content itself isn't traced by WriteFile's dry-run summary — checked separately below via renderEtcdManifest directly)
		"kubeadm init",
		"--skip-phases=etcd",
		"kube-vip",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected the trace to contain %q, got:\n%s", want, out)
		}
	}
	if d.State.ClusterBackup == nil || d.State.ClusterBackup.LastRestoreMode != "bootstrap" {
		t.Errorf("expected LastRestoreMode=bootstrap recorded, got %+v", d.State.ClusterBackup)
	}
}

// The manifest's actual CONTENT (never traced by WriteFile's dry-run
// BootstrapClusterFromPayload's target is, by design, often a genuinely NEW
// bare host with no SSH key pre-trusted yet — EnsureKeyAuth is the only
// place a supplied --ssh-password is ever consumed (every other SSH call
// only ever adds -i <key>). Missing this call would fail path C's primary
// use case at the very first SSH step; this pins that it's actually invoked
// (a Password set + DryRun makes EnsureKeyAuth trace a specific line,
// otherwise it no-ops silently — see internal/runner/keybootstrap.go).
func TestBootstrapClusterFromPayloadCallsEnsureKeyAuth(t *testing.T) {
	cfg := &model.Config{
		Masters:     []model.Node{{Name: "new-master-1", MgmtIP: "10.0.0.1"}},
		VIP:         "10.0.0.100",
		K8sVersion:  "1.34.3",
		Registry:    "reg.local:5000",
		DryRun:      true,
		SSHPassword: "irrelevant-test-password",
	}
	cfg.ApplyDefaults()
	run := runner.New(cfg)
	var buf bytes.Buffer
	run.Log = &buf
	d := &Deployer{Cfg: cfg, Run: run, State: newState(), Log: io.Discard}

	if err := d.BootstrapClusterFromPayload([]byte("pki"), []byte("snap"), "reg.local:5000/etcd:3.5.16-0"); err != nil {
		t.Fatalf("BootstrapClusterFromPayload: %v\ntrace:\n%s", err, buf.String())
	}
	if !strings.Contains(buf.String(), "bootstrap SSH key auth") {
		t.Errorf("expected EnsureKeyAuth to be invoked (traced), got:\n%s", buf.String())
	}
}

// TestSnapshotEtcdDirectCallsEnsureKeyAuth, TestInstallBackupTimerCallsEnsureKeyAuth,
// and TestRemoveBackupTimerCallsEnsureKeyAuth pin the fix for a real bug:
// each of these used to run its first remote command before bootstrapping
// key auth, so a fresh --ssh-password invocation with no key already
// trusted failed outright (Runner.Sudo/UploadBytes use BatchMode, which
// refuses password auth). Same trace-based proof as
// TestBootstrapClusterFromPayloadCallsEnsureKeyAuth above. Caught by
// Copilot review.
func TestSnapshotEtcdDirectCallsEnsureKeyAuth(t *testing.T) {
	cfg := &model.Config{DryRun: true, SSHPassword: "irrelevant-test-password"}
	run := runner.New(cfg)
	var buf bytes.Buffer
	run.Log = &buf
	d := &Deployer{Cfg: cfg, Run: run, State: newState(), Log: io.Discard}

	// SnapshotEtcdDirect genuinely can't complete under DryRun (unlike
	// BootstrapClusterFromPayload) — its read of the live etcd image ref
	// gets DryRun's empty-stub SSH output, which correctly looks like "no
	// image line found" rather than a successful read. What this test
	// pins is the ORDERING: EnsureKeyAuth must be traced BEFORE that first
	// real SSH attempt, regardless of what happens after.
	_, _, _, _, err := d.SnapshotEtcdDirect(model.Node{Name: "m1", MgmtIP: "10.0.0.1"})
	if err == nil {
		t.Fatal("expected SnapshotEtcdDirect to fail under DryRun (no real image line to read) — trace assumptions below depend on this")
	}
	out := buf.String()
	keyAuthIdx := strings.Index(out, "bootstrap SSH key auth")
	sshIdx := strings.Index(out, "grep -E")
	if keyAuthIdx < 0 {
		t.Fatalf("expected EnsureKeyAuth to be invoked (traced), got:\n%s", out)
	}
	if sshIdx >= 0 && sshIdx < keyAuthIdx {
		t.Errorf("EnsureKeyAuth must be traced BEFORE the first real SSH command, got:\n%s", out)
	}
}

func TestInstallBackupTimerCallsEnsureKeyAuth(t *testing.T) {
	cfg := &model.Config{DryRun: true, SSHPassword: "irrelevant-test-password"}
	run := runner.New(cfg)
	var buf bytes.Buffer
	run.Log = &buf
	d := &Deployer{Cfg: cfg, Run: run, State: newState(), Log: io.Discard}

	err := d.InstallBackupTimer([]model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}, 12*time.Hour, []byte("pub"), etcdbackup.S3Target{Bucket: "backups"})
	if err != nil {
		t.Fatalf("InstallBackupTimer: %v\ntrace:\n%s", err, buf.String())
	}
	if !strings.Contains(buf.String(), "bootstrap SSH key auth") {
		t.Errorf("expected EnsureKeyAuth to be invoked (traced), got:\n%s", buf.String())
	}
}

func TestRemoveBackupTimerCallsEnsureKeyAuth(t *testing.T) {
	cfg := &model.Config{DryRun: true, SSHPassword: "irrelevant-test-password"}
	run := runner.New(cfg)
	var buf bytes.Buffer
	run.Log = &buf
	d := &Deployer{Cfg: cfg, Run: run, State: newState(), Log: io.Discard}

	if err := d.RemoveBackupTimer([]model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}); err != nil {
		t.Fatalf("RemoveBackupTimer: %v\ntrace:\n%s", err, buf.String())
	}
	if !strings.Contains(buf.String(), "bootstrap SSH key auth") {
		t.Errorf("expected EnsureKeyAuth to be invoked (traced), got:\n%s", buf.String())
	}
}

// summary line, see TestBootstrapClusterFromPayloadDryRunEndToEnd's own
// note) is pinned directly via renderEtcdManifest instead.
func TestRenderEtcdManifestContent(t *testing.T) {
	m := renderEtcdManifest("reg.local:5000/etcd:3.5.16-0", "new-master-1", "10.0.0.1", "new-master-1=https://10.0.0.1:2380")
	for _, want := range []string{
		`image: "reg.local:5000/etcd:3.5.16-0"`,
		"--name=new-master-1",
		"--initial-cluster=new-master-1=https://10.0.0.1:2380",
		"--initial-cluster-state=existing",
		"--initial-advertise-peer-urls=https://10.0.0.1:2380",
		"--cert-file=/etc/kubernetes/pki/etcd/server.crt",
		"--trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt",
		// --listen-metrics-urls + the probe's explicit host: without the
		// flag etcd never listens on 2381 at all, and without the host
		// kubelet's own probe semantics don't reliably hit loopback either
		// — together these are what made kubelet repeatedly restart etcd
		// on the generated bootstrap manifest. Caught by Copilot review.
		"--listen-metrics-urls=http://127.0.0.1:2381",
		"host: 127.0.0.1",
	} {
		if !strings.Contains(m, want) {
			t.Errorf("etcd manifest missing %q:\n%s", want, m)
		}
	}
	// Never "new" — the data dir already has restored cluster state stamped
	// into it by the etcdutl snapshot restore step; starting fresh would
	// conflict with that.
	if strings.Contains(m, "initial-cluster-state=new") {
		t.Error("etcd manifest must never use --initial-cluster-state=new")
	}
}

// TestRenderEtcdManifestEscapesHostileValues proves the YAML injection fix:
// img/name/ip/initialCluster can all come from the backup's own S3-sourced
// metadata (status.json/Meta — unauthenticated, writable by anyone with S3
// write access). A value carrying an embedded newline plus a fabricated
// sibling YAML list item must not inject that item into the manifest
// kubeadm applies on Path-C bootstrap — the raw hostile text must never
// appear verbatim, only its escaped, single-line form.
func TestRenderEtcdManifestEscapesHostileValues(t *testing.T) {
	hostile := "x\n  - name: evil\n    image: attacker/backdoor:latest"
	m := renderEtcdManifest(hostile, hostile, hostile, hostile)
	if strings.Contains(m, "\n  - name: evil") {
		t.Errorf("hostile value injected a sibling YAML list item verbatim:\n%s", m)
	}
	if !strings.Contains(m, yamlDQEscape(hostile)) {
		t.Errorf("expected the escaped hostile value to appear in the manifest:\n%s", m)
	}
	// Every line one of the four values touches must be a genuine
	// double-quoted YAML scalar (the WHOLE line quoted) — a bare/plain
	// scalar is exactly what let an embedded newline escape into new YAML,
	// since a plain scalar ends at the first newline and everything after
	// it is parsed as new YAML at the template's own indentation.
	for _, want := range []string{
		`image: "`,
		`- "--name=`,
		`- "--initial-cluster=`,
		`- "--initial-advertise-peer-urls=https://`,
		`- "--listen-peer-urls=https://`,
		`- "--advertise-client-urls=https://`,
		`- "--listen-client-urls=https://`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("expected %q (a real double-quoted YAML scalar), got:\n%s", want, m)
		}
	}
}

// TestYAMLDQEscape pins the exact escape set (backslash, double-quote, and
// the common control characters) — anything missed here is a character an
// attacker could still use to break out of the double-quoted scalar this
// exists to keep hostile values contained inside.
func TestYAMLDQEscape(t *testing.T) {
	cases := []struct{ in, want string }{
		{`plain`, `plain`},
		{`back\slash`, `back\\slash`},
		{`say "hi"`, `say \"hi\"`},
		{"line1\nline2", `line1\nline2`},
		{"a\tb", `a\tb`},
		{"a\rb", `a\rb`},
	}
	for _, c := range cases {
		if got := yamlDQEscape(c.in); got != c.want {
			t.Errorf("yamlDQEscape(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRestorePKICABundleScriptExtractsToCorrectPath(t *testing.T) {
	s := restorePKICABundleScript()
	for _, want := range []string{"tar -xzf", restoreStageDir + "/pki.tar.gz", "/etc/kubernetes/pki", "chmod 700"} {
		if !strings.Contains(s, want) {
			t.Errorf("PKI restore script missing %q:\n%s", want, s)
		}
	}
}

// TestRestorePKICABundleScriptOnlyRestoresCAsAndSAKeys pins the fix for a
// real bug: restoring the FULL original pki.tar.gz (every leaf cert
// included) made kubeadm reuse those leaf certs verbatim instead of
// minting fresh ones — so a cross-site restore (new IPs/VIP) shipped
// TLS certs whose SANs still named the OLD topology. Only the two CAs
// (cluster + etcd) and the service-account signing keypair may be copied
// into /etc/kubernetes/pki; every leaf cert name must be conspicuously
// ABSENT from the script so kubeadm's own certs phase is what generates
// them. Caught by Copilot review.
func TestRestorePKICABundleScriptOnlyRestoresCAsAndSAKeys(t *testing.T) {
	s := restorePKICABundleScript()
	for _, want := range []string{
		"ca.crt", "ca.key", "front-proxy-ca.crt", "front-proxy-ca.key",
		"sa.pub", "sa.key", "etcd/ca.crt", "etcd/ca.key",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("PKI restore script missing required CA/SA file %q:\n%s", want, s)
		}
	}
	for _, mustNotAppear := range []string{
		"apiserver.crt", "apiserver.key", "apiserver-kubelet-client",
		"front-proxy-client", "etcd/server.crt", "etcd/peer.crt",
		"etcd/healthcheck-client", "apiserver-etcd-client",
	} {
		if strings.Contains(s, mustNotAppear) {
			t.Errorf("PKI restore script must never reference leaf cert %q (kubeadm must mint it fresh for the new topology):\n%s", mustNotAppear, s)
		}
	}
}
