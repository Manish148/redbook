package deploy

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// newTestDeployer builds a dry-run Deployer whose logs go to buf.
func newTestDeployer(t *testing.T, buf *bytes.Buffer, completed []string, from string) *Deployer {
	t.Helper()
	// Single master, no workers: phaseControlPlaneJoin/phaseWorkersJoin both
	// short-circuit before nodeJoined's real (even under DryRun) network probe.
	cfg := &model.Config{
		Masters:    []model.Node{{MgmtIP: "10.0.0.1"}},
		K8sVersion: "1.34.3",
		Registry:   "reg.local:5000",
		DryRun:     true,
	}
	cfg.ApplyDefaults()
	run := runner.New(cfg)
	run.Log = io.Discard // silence command traces; we only assert phase lines

	d, err := New(cfg, run, "", from, buf, func(*model.Config, *runner.Runner, io.Writer) error { return nil })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, p := range completed {
		d.State.Completed[p] = true
	}
	return d
}

func TestResumeHonoursCheckpoint(t *testing.T) {
	var buf bytes.Buffer
	d := newTestDeployer(t, &buf, []string{PhaseValidate, PhaseBaseline, PhaseControlPlaneInit}, "")
	if err := d.Deploy(); err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	out := buf.String()
	for _, p := range []string{PhaseValidate, PhaseBaseline, PhaseControlPlaneInit} {
		if !strings.Contains(out, "phase "+pad(p)+" [skip") {
			t.Errorf("expected %q to be skipped on resume\n%s", p, out)
		}
	}
	if strings.Contains(out, "phase "+pad(PhaseControlPlaneJoin)+" [skip") {
		t.Errorf("control-plane-join was not completed; it must run\n%s", out)
	}
	if !d.bootPreexisted {
		t.Error("expected bootPreexisted=true: control-plane-init was already completed before this run")
	}
}

func TestFreshDeployBootDoesNotPreexist(t *testing.T) {
	var buf bytes.Buffer
	d := newTestDeployer(t, &buf, nil, "")
	if err := d.Deploy(); err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if d.bootPreexisted {
		t.Error("expected bootPreexisted=false: nothing was completed before this run")
	}
}

func TestFromControlPlaneInitResetsBootPreexisted(t *testing.T) {
	var buf bytes.Buffer
	d := newTestDeployer(t, &buf, []string{PhaseValidate, PhaseBaseline, PhaseControlPlaneInit}, PhaseControlPlaneInit)
	if err := d.Deploy(); err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if d.bootPreexisted {
		t.Error("expected bootPreexisted=false: --from control-plane-init forces it to (re)run, so the old checkpoint no longer applies")
	}
}

func TestFromForcesRerun(t *testing.T) {
	var buf bytes.Buffer
	// everything completed, but --from baseline must re-run baseline onward.
	d := newTestDeployer(t, &buf, Order, PhaseBaseline)
	if err := d.Deploy(); err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "phase "+pad(PhaseValidate)+" [skip") {
		t.Errorf("validate (before --from) should be skipped\n%s", out)
	}
	for _, p := range []string{PhaseBaseline, PhaseControlPlaneInit, PhasePostValidate} {
		if !strings.Contains(out, "phase "+pad(p)+" [run]") {
			t.Errorf("expected %q to be force-run with --from baseline\n%s", p, out)
		}
	}
}

// pad mirrors the %-18s field width used in the phase log lines.
func pad(s string) string {
	for len(s) < 18 {
		s += " "
	}
	return s
}

// TestLoadConfigFromState verifies the inventory snapshot round-trips so
// `ckpctl info --state <file>` can reconstruct the cluster without flags, and
// that a state without a snapshot errors clearly.
func TestLoadConfigFromState(t *testing.T) {
	dir := t.TempDir()

	// state WITH a config snapshot (what a real deploy writes)
	good := filepath.Join(dir, "good.state")
	st := newState()
	st.Config = &model.Config{
		Masters: []model.Node{{MgmtIP: "10.0.0.11"}, {MgmtIP: "10.0.0.12"}},
		Workers: []model.Node{{MgmtIP: "10.0.0.21"}},
		VIP:     "10.0.0.100", SSHUser: "ubuntu", SSHKey: "/home/ubuntu/.ssh/id_rsa",
		K8sVersion: "1.34.3", OS: "ubuntu",
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(good, b, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFromState(good)
	if err != nil {
		t.Fatalf("LoadConfigFromState(good): %v", err)
	}
	if len(cfg.Masters) != 2 || cfg.Masters[0].MgmtIP != "10.0.0.11" || cfg.VIP != "10.0.0.100" || cfg.SSHUser != "ubuntu" {
		t.Errorf("round-trip mismatch: %+v", cfg)
	}

	// state WITHOUT a snapshot (older ckpctl / dry-run) -> clear error
	bare := filepath.Join(dir, "bare.state")
	os.WriteFile(bare, []byte(`{"completed":{"validate":true},"k8s_version":"1.34.3"}`), 0o644)
	if _, err := LoadConfigFromState(bare); err == nil {
		t.Error("expected an error for a state file with no inventory snapshot")
	}

	// state with a real snapshot AND DestroyedAt set by a prior `ckpctl
	// uninstall` -> LoadConfigFromState must still return it successfully.
	// This is the shared day-2 fallback path (buildConfig, used by every
	// command including a `ckpctl deploy` re-run right after `ckpctl
	// uninstall`, the "clean redeploy" flow README documents) — it needs
	// the topology regardless of DestroyedAt. An earlier version refused
	// here unconditionally, which silently broke that redeploy flow the
	// moment Uninstall started always setting DestroyedAt (caught in
	// review). Only `ckpctl info` (cmdInfo, via the separate DestroyedAt
	// function below) refuses on this — that's tested at the cmd/ckpctl
	// level, not here.
	destroyed := filepath.Join(dir, "destroyed.state")
	dst := newState()
	dst.Config = st.Config
	dst.DestroyedAt = "2026-08-24T00:00:00Z"
	b, _ = json.MarshalIndent(dst, "", "  ")
	if err := os.WriteFile(destroyed, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if cfg, err := LoadConfigFromState(destroyed); err != nil {
		t.Errorf("expected LoadConfigFromState to still succeed on a destroyed state (the day-2 fallback path needs it), got: %v", err)
	} else if len(cfg.Masters) != 2 {
		t.Errorf("expected the topology to still round-trip on a destroyed state, got: %+v", cfg)
	}
}

// TestDestroyedAt covers the DestroyedAt helper directly: empty for a normal
// state, the stamp for one Uninstall has marked, and a clear error for a
// state with no inventory at all.
func TestDestroyedAt(t *testing.T) {
	dir := t.TempDir()

	live := filepath.Join(dir, "live.state")
	os.WriteFile(live, []byte(`{"completed":{"validate":true},"k8s_version":"1.34.3"}`), 0o644)
	if got, err := DestroyedAt(live); err != nil || got != "" {
		t.Errorf("DestroyedAt(live) = (%q, %v), want (\"\", nil)", got, err)
	}

	destroyed := filepath.Join(dir, "destroyed.state")
	os.WriteFile(destroyed, []byte(`{"completed":{},"destroyed_at":"2026-08-24T00:00:00Z"}`), 0o644)
	if got, err := DestroyedAt(destroyed); err != nil || got != "2026-08-24T00:00:00Z" {
		t.Errorf("DestroyedAt(destroyed) = (%q, %v), want (\"2026-08-24T00:00:00Z\", nil)", got, err)
	}

	// A missing file is a fresh/empty state, not an error — same convention
	// loadState already applies everywhere else in this package.
	if got, err := DestroyedAt(filepath.Join(dir, "missing.state")); err != nil || got != "" {
		t.Errorf("DestroyedAt(missing) = (%q, %v), want (\"\", nil)", got, err)
	}
}

// TestDeploySucceedingClearsDestroyedAt pins the last of the three gaps
// found in a Copilot re-review of the DestroyedAt work: Deploy snapshotted
// the config and saved each completed phase without ever touching
// DestroyedAt, so the documented uninstall-then-redeploy flow could finish
// successfully while `ckpctl info --state` kept refusing to report the
// now-live cluster as anything but torn down. Every phase pre-marked
// Completed (matching TestFromForcesRerun's pattern) so Deploy reaches its
// success path immediately, on a dry-run Deployer, no real SSH needed.
func TestDeploySucceedingClearsDestroyedAt(t *testing.T) {
	var buf bytes.Buffer
	d := newTestDeployer(t, &buf, Order, "")
	d.State.DestroyedAt = "2026-08-24T00:00:00Z"
	if err := d.Deploy(); err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if d.State.DestroyedAt != "" {
		t.Errorf("expected DestroyedAt cleared after Deploy succeeds, got %q", d.State.DestroyedAt)
	}
}
