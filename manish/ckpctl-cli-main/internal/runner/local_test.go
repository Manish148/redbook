package runner

import (
	"strings"
	"testing"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
)

// TestLocalHonorsCmdTimeout pins the fix for a real bug: Local used to
// hardcode a 2-minute timeout regardless of r.CmdTimeout, which reliably
// killed a real multi-GB etcd snapshot save/upload (cluster-backup's
// scheduled tick, cmd/ckpctl/clusterbackup_tick.go, runs its ctr-run
// snapshot commands via Local since the tick process IS the node — no SSH
// involved) partway through. Caught by Copilot review.
func TestLocalHonorsCmdTimeout(t *testing.T) {
	orig := runExec
	defer func() { runExec = orig }()
	var gotTimeout time.Duration
	runExec = func(name string, args []string, stdin string, timeout time.Duration) (Result, error) {
		gotTimeout = timeout
		return Result{}, nil
	}
	r := New(&model.Config{})
	r.CmdTimeout = 45 * time.Minute
	if _, err := r.Local("echo hi"); err != nil {
		t.Fatal(err)
	}
	if gotTimeout != 45*time.Minute {
		t.Errorf("Local used timeout %s, want the configured CmdTimeout 45m0s", gotTimeout)
	}
}

// TestLocalDefaultTimeoutIsGenerous: New()'s own default (20 minutes) is
// generous enough for a large snapshot upload — pins that Local actually
// gets that default, not some other hardcoded value, when CmdTimeout was
// never explicitly overridden.
func TestLocalDefaultTimeoutIsGenerous(t *testing.T) {
	orig := runExec
	defer func() { runExec = orig }()
	var gotTimeout time.Duration
	runExec = func(name string, args []string, stdin string, timeout time.Duration) (Result, error) {
		gotTimeout = timeout
		return Result{}, nil
	}
	r := New(&model.Config{})
	if _, err := r.Local("echo hi"); err != nil {
		t.Fatal(err)
	}
	if gotTimeout != 20*time.Minute {
		t.Errorf("Local used timeout %s, want the default CmdTimeout 20m0s", gotTimeout)
	}
}

// TestRunExecReportsLastLineNotFirst reproduces the actual bug live, through
// the real runExec/exec.Command path (Local calls it directly with no SSH
// needed): a script that prints early, non-fatal warnings, does real work,
// then fails with kubeadm's own real failure shape — a specific reason line
// immediately followed by its generic "To see the stack trace..." hint line
// (preflight [WARNING ...] lines first, certs/kubelet/control-plane-check
// all succeed, then a later kubeadm phase fails this way). Hit live: ckpctl
// reported only the early warnings as "the" cause, completely hiding the
// real failure that printed after everything else had already succeeded.
//
// The trailing hint line is deliberate, not incidental: with it removed,
// this test would still pass against a reverted single-lastLine
// implementation, since the reason would then be the literal last line
// again — it exists specifically to protect the 3-line window fixed after
// a later review (caught in review).
func TestRunExecReportsLastLineNotFirst(t *testing.T) {
	r := New(&model.Config{})
	script := `echo "warning: something non-fatal" >&2
echo "warning: something else non-fatal" >&2
echo "doing real work..." >&2
echo "more real work..." >&2
echo "error execution phase upload-config: the real reason it failed" >&2
echo "To see the stack trace of this error execute with --v=5 or higher" >&2
exit 1`
	_, err := r.Local(script)
	if err == nil {
		t.Fatal("expected an error from the script's exit 1")
	}
	if !strings.Contains(err.Error(), "the real reason it failed") {
		t.Errorf("expected the error to surface the real reason line, not just kubeadm's generic hint line after it, got: %v", err)
	}
	if strings.Contains(err.Error(), "something non-fatal") {
		t.Errorf("expected the early, non-fatal warning lines NOT to be what's surfaced as the cause, got: %v", err)
	}
}

// TestRunExecSkipsTrailingBlankLine reproduces, through the real exec path
// (not just lastLine in isolation), the trailing-whitespace-only-line
// defect caught in review: a script whose real error is followed by a
// blank-ish line (one that prints only whitespace) used to have that blank
// line returned as "the error" instead of the real one above it. A bare
// `echo` with no args would NOT exercise this: runExec itself already
// TrimRight(out, "\n")s the captured output before lastLine/lastLines ever
// see it, so a truly empty line never survives to reach the function under
// test at all (caught in review) — the line must contain a real whitespace
// character (a literal space) so it survives that upstream trim.
func TestRunExecSkipsTrailingBlankLine(t *testing.T) {
	r := New(&model.Config{})
	script := `echo "error execution phase upload-config: the real reason it failed" >&2
echo " " >&2
exit 1`
	_, err := r.Local(script)
	if err == nil {
		t.Fatal("expected an error from the script's exit 1")
	}
	if !strings.Contains(err.Error(), "the real reason it failed") {
		t.Errorf("expected the error to surface the real error line, not the trailing blank one, got: %v", err)
	}
}

// TestRunExecFallsBackToStdoutWhenStderrIsWhitespaceOnly reproduces a
// defect caught in review: msg used to be chosen with a raw res.Stderr ==
// "" check, but lastLines collapses whitespace-only input to "" too (same
// trailing-blank-line skip lastLine already had). A command whose stderr is
// present but entirely whitespace, with the real failure reason on stdout
// instead, used to fall through to the useless "exit N: " with no reason at
// all rather than falling back to stdout.
func TestRunExecFallsBackToStdoutWhenStderrIsWhitespaceOnly(t *testing.T) {
	r := New(&model.Config{})
	script := `echo "the real reason is on stdout, not stderr"
echo " " >&2
exit 1`
	_, err := r.Local(script)
	if err == nil {
		t.Fatal("expected an error from the script's exit 1")
	}
	if !strings.Contains(err.Error(), "the real reason is on stdout") {
		t.Errorf("expected the error to fall back to stdout's real reason when stderr is whitespace-only, got: %v", err)
	}
}

func TestLastLinesNonPositiveN(t *testing.T) {
	if got := lastLines("a\nb\nc", 0); got != "" {
		t.Errorf("lastLines with n=0 = %q, want empty string", got)
	}
	if got := lastLines("a\nb\nc", -1); got != "" {
		t.Errorf("lastLines with n<0 = %q, want empty string", got)
	}
}
