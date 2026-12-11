package deploy

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// saveState must write atomically: no leftover .tmp file, and the final file
// is always fully valid JSON (a partial write mid-crash previously left
// day-2 commands — addon/node/uninstall/cluster-backup — reading a truncated
// state file on every invocation).
func TestSaveStateAtomicNoLeftoverTmp(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "ckpctl-state.json")
	cfg := &model.Config{Masters: []model.Node{{MgmtIP: "10.0.0.1"}}}
	cfg.ApplyDefaults()
	run := runner.New(cfg) // DryRun defaults false
	run.Log = io.Discard

	d, err := New(cfg, run, statePath, "", io.Discard, func(*model.Config, *runner.Runner, io.Writer) error { return nil })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	d.State.Completed[PhaseValidate] = true

	if err := d.saveState(); err != nil {
		t.Fatalf("saveState: %v", err)
	}

	if _, err := os.Stat(statePath + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("temp file left behind after saveState: %v", err)
	}
	b, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	var got State
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("state file is not valid JSON: %v", err)
	}
	if !got.Completed[PhaseValidate] {
		t.Errorf("state file did not persist the completed phase")
	}
}

// A second save must fully replace the file's content (rename overwrites),
// not append or leave stale fields from an earlier version behind.
func TestSaveStateOverwritesPreviousContent(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "ckpctl-state.json")
	cfg := &model.Config{Masters: []model.Node{{MgmtIP: "10.0.0.1"}}}
	cfg.ApplyDefaults()
	run := runner.New(cfg)
	run.Log = io.Discard

	d, err := New(cfg, run, statePath, "", io.Discard, func(*model.Config, *runner.Runner, io.Writer) error { return nil })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	d.State.Completed[PhaseValidate] = true
	if err := d.saveState(); err != nil {
		t.Fatalf("first saveState: %v", err)
	}
	d.State.Completed[PhaseBaseline] = true
	if err := d.saveState(); err != nil {
		t.Fatalf("second saveState: %v", err)
	}

	b, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	var got State
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("state file is not valid JSON after second save: %v", err)
	}
	if !got.Completed[PhaseValidate] || !got.Completed[PhaseBaseline] {
		t.Errorf("expected both phases persisted, got %v", got.Completed)
	}
}
