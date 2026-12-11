package deploy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// `bundle install --no-deploy` never builds a Deployer: it brings the stores up,
// prints a `ckpctl deploy` line and returns. So the assignment on the
// immediate-deploy path recorded nothing for that flow, the follow-up deploy
// wrote a fresh state with no bundle location, and cis-scan fell back to
// ~/ckp-bundle and missed the manifest (Copilot review).
func TestRecordBundleDirWritesAStateThatDidNotExist(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ckpctl-state.json")

	if err := RecordBundleDir(p, "/srv/ckp-v4"); err != nil {
		t.Fatalf("recording into a fresh state: %v", err)
	}
	if got := BundleDirFromState(p); got != "/srv/ckp-v4" {
		t.Errorf("BundleDir = %q, want /srv/ckp-v4 — the no-deploy handoff loses the bundle location", got)
	}
}

// The state file may already hold a previous deploy's checkpoints — the resume
// path it exists for. Recording the bundle location must merge, not replace.
func TestRecordBundleDirPreservesExistingState(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ckpctl-state.json")
	if err := os.WriteFile(p, []byte(`{"completed":{"preflight":true},"k8s_version":"1.34.3","vip":"10.0.0.9"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := RecordBundleDir(p, "/srv/ckp-v4"); err != nil {
		t.Fatal(err)
	}

	st, err := loadState(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.BundleDir != "/srv/ckp-v4" {
		t.Errorf("BundleDir not recorded: %q", st.BundleDir)
	}
	if !st.Completed["preflight"] {
		t.Error("an existing checkpoint was dropped — a resume would re-run a completed phase")
	}
	if st.K8sVersion != "1.34.3" || st.VIP != "10.0.0.9" {
		t.Errorf("existing state was replaced rather than merged: %+v", st)
	}
}

// The recorded location has to survive the handoff itself: the operator's next
// command is a deploy, which loads this same file.
func TestBundleDirSurvivesALaterDeploy(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ckpctl-state.json")
	if err := RecordBundleDir(p, "/srv/ckp-v4"); err != nil {
		t.Fatal(err)
	}

	st, err := loadState(p)
	if err != nil {
		t.Fatal(err)
	}
	st.Completed["preflight"] = true
	d := &Deployer{State: st, StatePath: p, Run: runner.New(&model.Config{})}
	if err := d.saveState(); err != nil {
		t.Fatal(err)
	}

	if got := BundleDirFromState(p); got != "/srv/ckp-v4" {
		t.Errorf("a deploy writing its own checkpoints erased the bundle location: %q", got)
	}
}

// Nothing to record is not an error: most deploys are not from a bundle.
func TestRecordBundleDirIgnoresEmptyInput(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ckpctl-state.json")

	if err := RecordBundleDir(p, ""); err != nil {
		t.Errorf("an empty dir should be a no-op, got %v", err)
	}
	if _, err := os.Stat(p); err == nil {
		t.Error("a state file was created for a deploy with no bundle")
	}
}
