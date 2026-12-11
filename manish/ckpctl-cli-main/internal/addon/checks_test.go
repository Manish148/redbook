package addon

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// fakeSudoRunner returns a canned (Result, error) per call, in order, and
// records every command it was asked to run — lets a test drive runChecks
// through controlled outcomes without real SSH.
type fakeSudoRunner struct {
	results []runner.Result
	errs    []error
	calls   []string
}

func (f *fakeSudoRunner) Sudo(node model.Node, cmd string) (runner.Result, error) {
	i := len(f.calls)
	f.calls = append(f.calls, cmd)
	var res runner.Result
	if i < len(f.results) {
		res = f.results[i]
	}
	var err error
	if i < len(f.errs) {
		err = f.errs[i]
	}
	return res, err
}

// TestRunChecksFailsOnNonZeroCheck pins the fix this PR makes: a check
// command that fails (non-nil error from Sudo) must fail the whole
// install/upgrade, not just get logged and ignored. Before this fix, the
// check's error was discarded entirely.
func TestRunChecksFailsOnNonZeroCheck(t *testing.T) {
	spec := Spec{ID: "test-addon", Checks: []string{"kubectl rollout status ds/test-addon"}}
	boot := model.Node{Name: "master-1"}
	fake := &fakeSudoRunner{errs: []error{errors.New("exit 1: rollout status timed out")}}
	var log bytes.Buffer

	err := runChecks(spec, Install, 0, boot, fake, &log)
	if err == nil {
		t.Fatal("expected runChecks to return an error when a check fails, got nil")
	}
	if !strings.Contains(err.Error(), "test-addon post-install check failed") {
		t.Errorf("error = %q, want it to name the failing add-on and action", err.Error())
	}
	if len(fake.calls) != 1 {
		t.Errorf("expected exactly 1 check to run, got %d: %v", len(fake.calls), fake.calls)
	}
}

// TestRunChecksSoftFailStillSucceeds proves the `|| true` opt-out this
// function's own doc comment describes: a check whose OWN command text
// swallows its real exit code (e.g. rook-ceph's CephCluster-Ready wait)
// makes Sudo return a nil error regardless of what actually happened inside
// — runChecks must treat that the same as any other passing check, not
// second-guess it.
func TestRunChecksSoftFailStillSucceeds(t *testing.T) {
	spec := Spec{ID: "rook-ceph", Checks: []string{"kubectl wait --for=condition=Ready cephcluster/rook-ceph --timeout=5m || true"}}
	boot := model.Node{Name: "master-1"}
	// The shell's own `|| true` is what makes this succeed in production —
	// simulated here by the fake simply returning no error, exactly what a
	// real Sudo call against that script would return regardless of whether
	// the wait itself timed out.
	fake := &fakeSudoRunner{results: []runner.Result{{Stdout: "cephcluster.ceph.rook.io/rook-ceph condition met"}}}
	var log bytes.Buffer

	if err := runChecks(spec, Install, 0, boot, fake, &log); err != nil {
		t.Errorf("expected a soft-fail (|| true) check to succeed, got: %v", err)
	}
	if len(fake.calls) != 1 {
		t.Errorf("expected exactly 1 check to run, got %d: %v", len(fake.calls), fake.calls)
	}
}

// TestRunChecksStopsAtFirstFailure: with multiple checks, a failure must
// stop the loop right there — later checks must never run, and the error
// must identify this as the add-on's check gate, not some other failure.
func TestRunChecksStopsAtFirstFailure(t *testing.T) {
	spec := Spec{ID: "multi-check-addon", Checks: []string{
		"kubectl get ds/first",
		"kubectl rollout status ds/second",
		"kubectl get pods -l app=third",
	}}
	boot := model.Node{Name: "master-1"}
	fake := &fakeSudoRunner{
		results: []runner.Result{{}, {}},
		errs:    []error{nil, errors.New("exit 1: not ready")},
	}
	var log bytes.Buffer

	err := runChecks(spec, Install, 0, boot, fake, &log)
	if err == nil {
		t.Fatal("expected an error from the second, failing check")
	}
	if len(fake.calls) != 2 {
		t.Errorf("expected the loop to stop after the failing 2nd check (not run the 3rd), got %d calls: %v", len(fake.calls), fake.calls)
	}
}

// TestRunChecksAllPass: every check succeeding must return nil, and every
// check must actually have been run (not short-circuited).
func TestRunChecksAllPass(t *testing.T) {
	spec := Spec{ID: "clean-addon", Checks: []string{"kubectl get ds/a", "kubectl get ds/b"}}
	boot := model.Node{Name: "master-1"}
	fake := &fakeSudoRunner{results: []runner.Result{{}, {}}}
	var log bytes.Buffer

	if err := runChecks(spec, Install, 0, boot, fake, &log); err != nil {
		t.Errorf("expected nil error when every check passes, got: %v", err)
	}
	if len(fake.calls) != 2 {
		t.Errorf("expected both checks to run, got %d: %v", len(fake.calls), fake.calls)
	}
}

// TestApplyCheckTimeout pins the fix for a real gap (found in review): a
// slow or airgapped site can legitimately need longer than a spec's fixed
// --timeout=300s, and before this there was no way to get it without
// editing addon specs in the source. 0 (no override) must leave the command
// byte-for-byte alone — including one with no --timeout at all.
func TestApplyCheckTimeout(t *testing.T) {
	cases := []struct {
		name     string
		cmd      string
		override time.Duration
		want     string
	}{
		{"no override leaves the command alone", "kubectl rollout status ds/x --timeout=300s", 0, "kubectl rollout status ds/x --timeout=300s"},
		{"override replaces the existing timeout", "kubectl rollout status ds/x --timeout=300s", 10 * time.Minute, "kubectl rollout status ds/x --timeout=600s"},
		{"override on a command with no --timeout is a no-op", "kubectl get ds/x", 10 * time.Minute, "kubectl get ds/x"},
		{"sub-second override rounds up to 1s, never 0s", "kubectl rollout status ds/x --timeout=300s", 500 * time.Millisecond, "kubectl rollout status ds/x --timeout=1s"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := applyCheckTimeout(c.cmd, c.override); got != c.want {
				t.Errorf("applyCheckTimeout(%q, %s) = %q, want %q", c.cmd, c.override, got, c.want)
			}
		})
	}
}

// TestRunChecksAppliesCheckTimeoutOverride proves the override actually
// reaches the command runChecks executes, not just applyCheckTimeout in
// isolation.
func TestRunChecksAppliesCheckTimeoutOverride(t *testing.T) {
	spec := Spec{ID: "slow-addon", Checks: []string{"kubectl rollout status ds/x --timeout=300s"}}
	boot := model.Node{Name: "master-1"}
	fake := &fakeSudoRunner{results: []runner.Result{{}}}
	var log bytes.Buffer

	if err := runChecks(spec, Install, 15*time.Minute, boot, fake, &log); err != nil {
		t.Fatalf("runChecks: %v", err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("expected exactly 1 check, got %d", len(fake.calls))
	}
	if !strings.Contains(fake.calls[0], "--timeout=900s") {
		t.Errorf("expected the executed check to carry the overridden timeout (--timeout=900s), got:\n%s", fake.calls[0])
	}
	if strings.Contains(fake.calls[0], "--timeout=300s") {
		t.Errorf("expected the spec's original --timeout=300s to be replaced, not left alongside the override, got:\n%s", fake.calls[0])
	}
}
