package runner

import (
	"testing"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
)

// TestSudoRealBypassesDryRunShortCircuit pins a real bug found by Copilot
// review, 2026-08-17: RunHost's --dry-run short-circuit returns an empty,
// always-successful Result WITHOUT ever calling ssh — correct for anything
// that changes state, but it made live topology discovery (a genuinely
// read-only probe) impossible to preview under --dry-run at all:
// DiscoverLiveTopology fed the resulting empty string into parseLiveNodes,
// which then failed on invalid JSON, so --seed's whole state-less recovery
// workflow could never actually be dry-run. SudoReal is the fix: it must
// call the real execution path (runExec) even when DryRun is true, and must
// NOT emit the "[dry-run] ..." trace lines the short-circuit prints instead.
func TestSudoRealBypassesDryRunShortCircuit(t *testing.T) {
	origRunExec := runExec
	defer func() { runExec = origRunExec }()
	var gotName string
	var gotArgs []string
	runExec = func(name string, args []string, stdin string, timeout time.Duration) (Result, error) {
		gotName = name
		gotArgs = args
		return Result{Stdout: "real output"}, nil
	}

	var log traceBuf
	r := &Runner{DryRun: true, Log: &log}
	node := model.Node{Name: "master-1", MgmtIP: "10.0.0.1"}

	res, err := r.SudoReal(node, "echo hi")
	if err != nil {
		t.Fatalf("SudoReal: %v", err)
	}
	if res.Stdout != "real output" {
		t.Errorf("SudoReal returned %q, want the fake runExec's real output — DryRun must not short-circuit it", res.Stdout)
	}
	if gotName != "ssh" {
		t.Errorf("runExec was not actually invoked (name=%q) — SudoReal must call the real execution path even under DryRun", gotName)
	}
	if len(gotArgs) == 0 {
		t.Error("expected real ssh args to be built for SudoReal, got none")
	}
	if log.String() != "" {
		t.Errorf("SudoReal must not print the DryRun [dry-run] trace — it actually ran the command:\n%s", log.String())
	}

	// Sanity check: an ordinary Sudo call on the SAME DryRun Runner must
	// still take the short-circuit — SudoReal is an opt-in exception, not a
	// global behavior change.
	gotName = ""
	if _, err := r.Sudo(node, "echo hi"); err != nil {
		t.Fatalf("Sudo: %v", err)
	}
	if gotName != "" {
		t.Error("ordinary Sudo under DryRun must NOT invoke the real execution path")
	}
	if log.String() == "" {
		t.Error("ordinary Sudo under DryRun must still print the [dry-run] trace")
	}
}

// traceBuf is a minimal io.Writer collecting everything written to it, used
// instead of bytes.Buffer only to keep this file's import list to exactly
// what SudoReal's own contract needs.
type traceBuf struct{ s string }

func (b *traceBuf) Write(p []byte) (int, error) {
	b.s += string(p)
	return len(p), nil
}
func (b *traceBuf) String() string { return b.s }
