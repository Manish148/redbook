// Package deploy runs the CKP install as ordered, resumable phases driven over
// ssh. Phases:
//
//	validate -> baseline -> control-plane-init -> control-plane-join ->
//	workers-join -> cni -> post-validate
//
// Progress is checkpointed to a JSON state file so a re-run skips completed
// phases; --from <phase> forces a re-run from that phase onward. kubeadm init
// and every join are independently guarded against re-execution so a resumed
// run is safe even if the state file is lost.
package deploy

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// (internal/oci and internal/bundle are imported by phases.go)

// Phase names, in execution order.
const (
	PhaseValidate         = "validate"
	PhaseStores           = "stores"
	PhaseBaseline         = "baseline"
	PhaseControlPlaneInit = "control-plane-init"
	PhaseControlPlaneJoin = "control-plane-join"
	PhaseWorkersJoin      = "workers-join"
	PhaseCNI              = "cni"
	PhasePostValidate     = "post-validate"
)

// Order is the canonical phase sequence. `stores` is a no-op unless the form
// selected a self-hosted local registry (it then stands up + seeds registry:2
// on the node before baseline pulls from it).
var Order = []string{
	PhaseValidate,
	PhaseStores,
	PhaseBaseline,
	PhaseControlPlaneInit,
	PhaseControlPlaneJoin,
	PhaseWorkersJoin,
	PhaseCNI,
	PhasePostValidate,
}

// ValidPhase reports whether name is a known phase.
func ValidPhase(name string) bool {
	for _, p := range Order {
		if p == name {
			return true
		}
	}
	return false
}

// State is the on-disk checkpoint.
type State struct {
	Completed  map[string]bool `json:"completed"`
	K8sVersion string          `json:"k8s_version"`
	VIP        string          `json:"vip"`
	StartedAt  string          `json:"started_at"`
	UpdatedAt  string          `json:"updated_at"`
	// Config is a snapshot of the deploy inventory (secrets stripped) so post-deploy
	// commands — `ckpctl info --state <file>` — can report the cluster without the
	// operator re-passing --masters/--workers/--vip/etc.
	Config *model.Config `json:"config,omitempty"`

	// BundleDir is where `bundle install` staged the bundle, when the cluster
	// came from one. Recorded because day-2 commands need to find bundle.json
	// afterwards and --dir means it is not always ~/ckp-bundle: cis-scan reads
	// the manifest to refuse a scan the site cannot run, and probing only the
	// default silently skipped that check after any custom-dir install
	// (Copilot review).
	BundleDir string `json:"bundle_dir,omitempty"`

	// DestroyedAt is set by Uninstall once at least one node has actually run
	// the reset script (see resetNodeWasTouched) — not only once every node
	// has been reset; a partial teardown still stamps it. Config/K8sVersion/
	// VIP/UpgradeHistory are all left in place (still useful forensically,
	// e.g. for a redeploy of the same topology) rather than wiped.
	// LoadConfigFromState deliberately does NOT refuse on this marker — it's
	// the shared day-2 fallback every command (including a post-uninstall
	// `ckpctl deploy` re-run) relies on to keep working. Only a caller that
	// specifically needs to report/refuse a destroyed cluster — today, only
	// `ckpctl info` — inspects this marker itself, via the DestroyedAt
	// helper below (caught in review: this comment previously claimed the
	// opposite of both behaviors).
	DestroyedAt string `json:"destroyed_at,omitempty"`

	// Upgrade is the in-flight rolling-upgrade checkpoint (nil when none);
	// UpgradeHistory records every finished upgrade (`ckpctl upgrade history`).
	Upgrade        *UpgradeState   `json:"upgrade,omitempty"`
	UpgradeHistory []UpgradeRecord `json:"upgrade_history,omitempty"`

	// ClusterBackup tracks ckpctl-INITIATED cluster-backup events only
	// (schedule install/remove, manual backup, restore, verify) —
	// deliberately does not try to mirror every unattended node-triggered
	// scheduled tick; that history lives in S3 status.json sidecars, read on
	// demand by `ckpctl cluster-backup status`, not here.
	ClusterBackup *ClusterBackupState `json:"cluster_backup,omitempty"`
}

// ClusterBackupState is bastion-side bookkeeping for `ckpctl cluster-backup`
// — see State.ClusterBackup's doc comment for what this does and doesn't
// track.
type ClusterBackupState struct {
	ScheduleInstalled  bool   `json:"schedule_installed,omitempty"`
	Interval           string `json:"interval,omitempty"`
	S3Bucket           string `json:"s3_bucket,omitempty"`
	LastManualBackupAt string `json:"last_manual_backup_at,omitempty"`
	LastRestoreAt      string `json:"last_restore_at,omitempty"`
	LastRestoreMode    string `json:"last_restore_mode,omitempty"` // in-place|single-survivor|bootstrap
	LastVerifyAt       string `json:"last_verify_at,omitempty"`
	LastVerifyResult   string `json:"last_verify_result,omitempty"`
}

func newState() *State { return &State{Completed: map[string]bool{}} }

// LoadConfigFromState returns the inventory snapshot persisted by a deploy.
// Used both by `ckpctl info --state <file>` AND by buildConfig's silent
// fallback (every command run with no --masters/--prereq/--cluster-config
// reads ckpctl-state.json this way to re-target the same nodes, including a
// `ckpctl deploy` re-run after `ckpctl uninstall` — the "clean redeploy"
// flow this repo's own README documents). Deliberately does NOT refuse on
// DestroyedAt: the topology is still valid, reusable information for that
// redeploy even though the cluster itself is gone (caught in review — an
// earlier version of this refused unconditionally, which silently broke
// that redeploy flow the moment State.DestroyedAt was always-set by
// Uninstall). Callers that need to warn/refuse specifically because the
// cluster is destroyed — today, only `ckpctl info` — use DestroyedAt
// below instead. Errors if the file has no snapshot at all (e.g. an older
// state file, or a dry-run that never persisted one).
func LoadConfigFromState(path string) (*model.Config, error) {
	st, err := loadState(path)
	if err != nil {
		return nil, err
	}
	if st.Config == nil || len(st.Config.Masters) == 0 {
		return nil, fmt.Errorf("state %s has no cluster inventory (was it written by an older ckpctl, or a dry-run?)", path)
	}
	return st.Config, nil
}

// BundleDirFromState returns where the cluster's bundle was staged, or "" when
// the state records none — an older state file, or a cluster not installed
// from a bundle at all. A missing or unreadable state is not an error here:
// the caller is asking "is there a bundle to consult?", and the answer is no.
func BundleDirFromState(path string) string {
	st, err := loadState(path)
	if err != nil || st == nil {
		return ""
	}
	return st.BundleDir
}

// DestroyedAt returns the state file's DestroyedAt stamp (empty if unset, or
// if the cluster was never torn down). Separate from LoadConfigFromState so
// a caller that specifically needs to refuse/warn on a destroyed cluster
// (`ckpctl info`, see cmdInfo) can, without affecting the shared day-2
// config-loading path above, which must keep working after uninstall.
func DestroyedAt(path string) (string, error) {
	st, err := loadState(path)
	if err != nil {
		return "", err
	}
	return st.DestroyedAt, nil

}

// LoadClusterBackupState returns the recorded cluster-backup schedule
// bookkeeping (nil, nil if none — e.g. `schedule` was never run), for
// commands like `ckpctl cluster-backup status` that want the installed
// interval (for overdue detection) without needing a full Deployer.
func LoadClusterBackupState(path string) (*ClusterBackupState, error) {
	st, err := loadState(path)
	if err != nil {
		return nil, err
	}
	return st.ClusterBackup, nil
}

// ValidateFunc runs the validate phase as a hard gate. It is injected so the
// deploy package does not import the validate package (avoids a cycle and keeps
// validate reusable as its own subcommand).
type ValidateFunc func(cfg *model.Config, run *runner.Runner, log io.Writer) error

// Deployer carries everything a phase needs.
type Deployer struct {
	Cfg       *model.Config
	Run       *runner.Runner
	State     *State
	StatePath string
	From      string // force re-run starting at this phase ("" = honour checkpoint)
	Log       io.Writer
	Validate  ValidateFunc

	k8s            model.K8sVer // parsed once in Deploy
	bootPreexisted bool         // control-plane-init already completed in a PRIOR run, snapshotted before Deploy's loop mutates it
	bundleDir      string       // bastion temp dir of the extracted BYOH bundle (fetch-once cache)
	// kubePkgs narrows which kube packages the next baseline installs (see
	// kubePkgSet). Empty = all three, which is what a deploy does; the upgrade
	// path sets it to follow kubeadm's documented install order.
	kubePkgs []string

	// hardenFn substitutes the CIS hardening step. Production leaves it nil and
	// gets applyNodeHardening; tests use it to exercise the FAILURE path, which
	// otherwise needs a runner that can be made to fail. Without this seam the
	// only tests possible were on finishUpgrade directly, and those keep passing
	// even if the caller goes back to returning early — which was the bug.
	hardenFn func() error
}

// New constructs a Deployer and loads any existing checkpoint.
func New(cfg *model.Config, run *runner.Runner, statePath, from string, log io.Writer, vf ValidateFunc) (*Deployer, error) {
	if log == nil {
		log = os.Stderr
	}
	d := &Deployer{
		Cfg:       cfg,
		Run:       run,
		StatePath: statePath,
		From:      from,
		Log:       log,
		Validate:  vf,
	}
	st, err := loadState(statePath)
	if err != nil {
		return nil, err
	}
	d.State = st
	return d, nil
}

func loadState(path string) (*State, error) {
	if path == "" {
		return newState(), nil
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return newState(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read state %s: %w", path, err)
	}
	st := newState()
	if err := json.Unmarshal(b, st); err != nil {
		return nil, fmt.Errorf("parse state %s: %w (delete it to start fresh)", path, err)
	}
	if st.Completed == nil {
		st.Completed = map[string]bool{}
	}
	return st, nil
}

// snapshotConfigToState records the current inventory in the state file so
// post-deploy commands (`ckpctl info --state`) and day-2 node changes see the
// live cluster. Shallow copy; strip the registry password (SSHPassword is
// json:"-" and never serialized).
func (d *Deployer) snapshotConfigToState() {
	d.State.K8sVersion = d.Cfg.K8sVersion
	d.State.VIP = d.Cfg.VIP
	cfgSnapshot := *d.Cfg
	cfgSnapshot.RegPass = ""
	d.State.Config = &cfgSnapshot
}

// saveState writes atomically (temp file + rename) rather than a direct
// os.WriteFile: a process killed mid-write (or a full disk) left a truncated
// or zero-byte state file behind under the old direct-write approach, which
// every day-2 command (addon/node/uninstall/cluster-backup) reads on every
// invocation — a torn write there is a much worse failure than a checkpoint
// simply not advancing.
func (d *Deployer) saveState() error {
	if d.StatePath == "" || d.Run.DryRun {
		return nil // never persist checkpoints during a dry-run
	}
	d.State.UpdatedAt = nowStamp()
	b, err := json.MarshalIndent(d.State, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.StatePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, d.StatePath)
}

// PersistInventory snapshots d.Cfg's current Masters/Workers into the state
// file. Exported so cmd/ckpctl can record a corrected inventory (e.g. after
// `node delete` removes nodes) without reaching into the package's private
// snapshot/save pair — the same two calls AddNodes already makes internally
// after adding nodes.
func (d *Deployer) PersistInventory() error {
	d.snapshotConfigToState()
	return d.saveState()
}

// phaseFn maps a phase name to its implementation.
func (d *Deployer) phaseFn(name string) func() error {
	switch name {
	case PhaseValidate:
		return d.runValidate
	case PhaseStores:
		return d.phaseStores
	case PhaseBaseline:
		return d.phaseBaseline
	case PhaseControlPlaneInit:
		return d.phaseControlPlaneInit
	case PhaseControlPlaneJoin:
		return d.phaseControlPlaneJoin
	case PhaseWorkersJoin:
		return d.phaseWorkersJoin
	case PhaseCNI:
		return d.phaseCNI
	case PhasePostValidate:
		return d.phasePostValidate
	}
	return nil
}

// Deploy runs all phases in order, honouring the checkpoint and --from.
func (d *Deployer) Deploy() error {
	k8s, err := model.ParseK8sVersion(d.Cfg.K8sVersion)
	if err != nil {
		return fmt.Errorf("invalid --k8s-version: %w", err)
	}
	d.k8s = k8s

	// Password auth: install a generated key on every node once (using the
	// password), then use key auth for the rest of the run — including the
	// injected validate phase, which shares this runner.
	if err := d.Run.EnsureKeyAuth(d.Cfg.AllNodes()); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	if d.Run.Key != "" {
		d.Cfg.SSHKey = d.Run.Key // keep cfg consistent for anything reading it
	}

	if d.State.StartedAt == "" {
		d.State.StartedAt = nowStamp()
	}
	d.snapshotConfigToState()
	d.bootPreexisted = d.State.Completed[PhaseControlPlaneInit]

	// forcing flips to true once we reach --from; until then (and always, when
	// --from is empty) we honour the checkpoint and skip completed phases.
	forcing := false
	if d.Run.DryRun {
		d.logf("=== DEPLOY (dry-run) — no changes will be made ===")
	} else {
		d.logf("=== DEPLOY ===")
	}

	// Per-phase durations, accumulated for the end-of-run timing summary so an
	// operator can see where a deploy spent its time (and spot a slow step).
	type phaseTime struct {
		name string
		d    time.Duration
	}
	var timings []phaseTime
	deployStart := time.Now()

	for _, name := range Order {
		if name == d.From {
			forcing = true
		}
		// Skip already-completed phases unless we've reached --from.
		if !forcing && d.State.Completed[name] {
			d.logf("--- phase %-18s [skip: already completed]", name)
			continue
		}
		if name == PhaseControlPlaneInit {
			d.bootPreexisted = false // actually (re)running it now, not asserting the old checkpoint
		}

		fn := d.phaseFn(name)
		if fn == nil {
			return fmt.Errorf("internal: no implementation for phase %q", name)
		}
		d.logf("--- phase %-18s [run]", name)
		start := time.Now()
		if err := fn(); err != nil {
			return fmt.Errorf("phase %s failed: %w", name, err)
		}
		d.State.Completed[name] = true
		if err := d.saveState(); err != nil {
			return fmt.Errorf("save checkpoint after %s: %w", name, err)
		}
		elapsed := time.Since(start).Round(time.Millisecond)
		timings = append(timings, phaseTime{name, elapsed})
		d.logf("    phase %-18s done (%s)", name, elapsed)
	}

	// Timing summary: per-phase durations + the wall-clock total. Skipped phases
	// (already completed on a resume) don't appear, so on a full run this is the
	// whole deploy, and on a --from resume it's just what actually ran.
	if len(timings) > 0 {
		d.logf("--- timing summary: %d phase(s) ---", len(timings))
		for _, t := range timings {
			d.logf("    %-18s %s", t.name, t.d)
		}
	}
	// Every phase above succeeded (or was already done), so whatever this
	// state file claimed before is superseded — a torn-down cluster that
	// just deployed cleanly here IS live again. Clear DestroyedAt now,
	// not at the top of Deploy (before this point, the deploy could still
	// fail partway, and a state that describes a genuinely broken redeploy
	// attempt shouldn't quietly stop being "destroyed"). Missed in the
	// first pass — the documented uninstall-then-redeploy flow could
	// finish successfully while `ckpctl info --state` kept refusing to
	// report the now-live cluster (caught in a Copilot re-review).
	if d.State.DestroyedAt != "" {
		d.State.DestroyedAt = ""
		if err := d.saveState(); err != nil {
			return fmt.Errorf("deploy succeeded but clearing the prior DestroyedAt marker failed: %w", err)
		}
	}
	d.logf("=== DEPLOY COMPLETE (total %s) ===", time.Since(deployStart).Round(time.Second))
	if !d.Run.DryRun {
		if d.StatePath != "" {
			d.logf("Run `ckpctl info --state %s` for endpoints and kubeconfig fetch instructions.", d.StatePath)
		} else {
			d.logf("Run `ckpctl info --masters <ips> --ssh-user <user> --ssh-key <key>` for endpoints + kubeconfig.")
		}
	}
	return nil
}

// runValidate is the hard gate before any mutation.
func (d *Deployer) runValidate() error {
	if d.Validate == nil {
		d.logf("    (validate function not wired; skipping gate)")
		return nil
	}
	return d.Validate(d.Cfg, d.Run, d.Log)
}

// --- small helpers shared across phases ---

func (d *Deployer) logf(format string, a ...any) {
	fmt.Fprintf(d.Log, format+"\n", a...)
}

// sudoStep runs a script as root on node, logging a human label. In dry-run the
// runner traces the command and returns success.
func (d *Deployer) sudoStep(node model.Node, label, script string) error {
	_, err := d.sudoStepCode(node, label, script)
	return err
}

// sudoStepCode is sudoStep, but also returns the remote exit code (0 when
// err is nil) — for a caller that needs to tell "the command actually ran
// on the node and exited non-zero for its own reason" apart from "ssh
// itself never connected". OpenSSH's own convention is to exit 255 when IT
// fails (refused/timeout/auth/DNS) before the remote command ever runs;
// any other non-zero code came from the remote script itself actually
// executing. Uninstall relies on exactly this distinction (see lifecycle.go)
// — resetScript's own `set +e` + deliberate `exit 1` for a lingering VIP
// never produces 255, so the two failure modes never collide (caught in a
// Copilot re-review: without this, a node that was genuinely, destructively
// reset but failed its own final VIP check looked identical to a node ssh
// never reached at all).
func (d *Deployer) sudoStepCode(node model.Node, label, script string) (int, error) {
	d.logf("    [%s] %s", node.Name, label)
	res, err := d.Run.Sudo(node, script)
	// Echo stdout REGARDLESS of err: a script can run to completion, print its
	// own diagnostic (e.g. resetScript's "WARN: attempted to remove VIP ...
	// still present"), and only THEN exit non-zero — errWithStderr below only
	// ever surfaces res.Stderr, so without this the script's own explanation
	// of what went wrong would be silently discarded, leaving only a bare
	// "exit status 1" in the caller's WARN log.
	d.logSudoStepStreams(node.Name, label, res, err != nil)
	if err != nil {
		return res.Code, fmt.Errorf("%s on %s: %w", label, node.Name, errWithStderr(err, res))
	}
	return 0, nil
}

// sudoCapture runs a script as root and returns trimmed stdout.
func (d *Deployer) sudoCapture(node model.Node, script string) (string, error) {
	res, err := d.Run.Sudo(node, script)
	if err != nil {
		return res.Stdout, errWithStderr(err, res)
	}
	return strings.TrimSpace(res.Stdout), nil
}

// sudoCaptureReal is sudoCapture, but via Run.SudoReal — ALWAYS actually
// connects, even under --dry-run. Only for genuinely read-only probes (see
// SudoReal's own doc comment); live topology discovery is the first caller.
func (d *Deployer) sudoCaptureReal(node model.Node, script string) (string, error) {
	res, err := d.Run.SudoReal(node, script)
	if err != nil {
		return res.Stdout, errWithStderr(err, res)
	}
	return strings.TrimSpace(res.Stdout), nil
}

func errWithStderr(err error, res runner.Result) error {
	if strings.TrimSpace(res.Stderr) != "" {
		// lastLines, not firstLines: a long-running remote command's actual
		// fatal reason sits at the END of stderr, after any early, non-fatal
		// preflight warnings or progress output. 5 lines (vs runner.go's
		// 3-line runExec window) gives a fuller multi-line error, like
		// kubeadm's "error execution phase X: <reason>\nTo see the stack
		// trace ...", room to fit whole.
		return fmt.Errorf("%w | stderr: %s", err, lastLines(res.Stderr, 5))
	}
	return err
}

func firstLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "; ")
}

// lastLines is firstLines, anchored at the end instead of the start — see
// errWithStderr's call site for why that's the useful end for a failed
// remote command's stderr.
func lastLines(s string, n int) string {
	if n <= 0 {
		return ""
	}
	// TrimRight(s, "\r\n") only clears the trailing edge of the whole
	// string; splitting on a bare "\n" still leaves a "\r" stuck to the END
	// of every OTHER line for CRLF input (Split doesn't know "\r\n" is one
	// terminator), so each line gets its own trim below too — every target
	// this runs against (Ubuntu/RHEL over ssh) uses bare \n, so this is a
	// defensive edge rather than a live bug (review).
	lines := strings.Split(strings.TrimRight(s, "\r\n"), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, "\r")
	}
	// Drop TRAILING blank/whitespace-only lines before windowing, not just
	// a single trailing newline — same defect class as lastLine's own fix:
	// a stderr stream ending in a blank-ish line (e.g. "...\nreal error\n
	// \n") would otherwise waste one of the n slots on nothing, or in the
	// worst case (n=1) return only that blank line and hide the real one
	// entirely (caught in review). Interior blank lines are left alone —
	// they're legitimate structure in real multi-line error output, only a
	// trailing one is noise.
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "; ")
}

func (d *Deployer) logNodeLines(nodeName, content string) {
	if s := strings.TrimSpace(content); s != "" {
		for _, line := range strings.Split(s, "\n") {
			d.logf("      %s: %s", nodeName, line)
		}
	}
}

func (d *Deployer) logSudoStepStreams(nodeName, label string, res runner.Result, failed bool) {
	d.logNodeLines(nodeName, res.Stdout)
	// Echo the FULL stderr to the log on failure — errWithStderr's returned
	// error only ever carries the last few lines (enough for a terse one-line
	// failure banner), but the transcript file is where an operator actually
	// goes looking for the complete picture.
	if failed {
		if s := strings.TrimSpace(res.Stderr); s != "" {
			d.logf("    [%s] %s FAILED — full stderr:", nodeName, label)
			d.logNodeLines(nodeName, s)
		}
	}
}

func nowStamp() string { return time.Now().UTC().Format(time.RFC3339) }

// RecordBundleDir persists where a bundle was staged, without a Deployer.
//
// `bundle install --no-deploy` stops after the stores are up and prints a
// `ckpctl deploy` line for the operator to run next. Nothing on that path ever
// built a Deployer, so BundleDir was recorded only on the immediate-deploy
// path: after the handoff, the deploy created a fresh state with no bundle
// location in it, and cis-scan fell back to ~/ckp-bundle and missed the
// manifest (Copilot review).
//
// It merges into an existing state rather than replacing it, since the file may
// already hold a previous deploy's checkpoints — the resume path this state
// exists for.
func RecordBundleDir(statePath, dir string) error {
	if strings.TrimSpace(statePath) == "" || strings.TrimSpace(dir) == "" {
		return nil
	}
	st, err := loadState(statePath)
	if err != nil || st == nil {
		st = newState()
	}
	if st.Completed == nil {
		st.Completed = map[string]bool{}
	}
	st.BundleDir = dir
	st.UpdatedAt = nowStamp()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := statePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, statePath)
}
