package cis

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runScanScript executes the real generated script with a stub kubectl whose
// verbs can be made to fail one at a time.
func runScanScript(t *testing.T, failVerb string) (int, string) {
	t.Helper()
	bin := t.TempDir()
	trace := filepath.Join(bin, "trace.txt")

	stubProg := `#!/bin/sh
echo "$*" >> ` + trace + `
case "$1 $2 $3" in
  # Drain stdin the way the real kubectl does. Exiting without reading closes
  # the read end of the pipe, so the sed feeding it takes SIGPIPE and, under
  # pipefail, fails the whole pipeline — a refusal caused by the stub rather
  # than by anything the script did. It is a race the stub usually won on a
  # developer machine and lost on CI.
  'apply -f -') V=apply; cat >/dev/null ;;
  *) case "$3" in
       delete) V=delete ;;
       wait) V=wait ;;
       logs) V=logs ;;
       *) V=other ;;
     esac ;;
esac
[ "$V" = '` + failVerb + `' ] && { echo "stub: $V refused" >&2; exit 1; }
case "$V" in
  logs) printf '== Summary total ==\n1 checks PASS\n0 checks FAIL\n0 checks WARN\n0 checks INFO\n' ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(stubProg), 0o755); err != nil {
		t.Fatal(err)
	}
	// The stub is reached through a function, not through PATH. The script's
	// first line exports an absolute PATH beginning /usr/local/bin, which is
	// exactly where a CI runner keeps its own kubectl, so a stub prepended to
	// the inherited PATH is shadowed there and silently never runs. A shell
	// function is resolved before any PATH lookup, so it holds whatever the
	// script does to PATH — and the script calls kubectl as a plain command
	// word every time, never through timeout or sudo, so nothing escapes it.
	stub := filepath.Join(bin, "kubectl")
	script := "kubectl() { " + stub + ` "$@"; }` + "\n" +
		kubeBenchScript("registry.example/kube-bench:v0.16.0", "")
	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running the scan script: %v", err)
	}
	// A stub that was never reached makes every one of these tests pass for a
	// reason that has nothing to do with what they claim to check: a refusal
	// test passes because the real kubectl could not reach a cluster, not
	// because the guard fired. So an unused stub is a failed test, always.
	b, err := os.ReadFile(trace)
	if err != nil || len(b) == 0 {
		t.Fatalf("the stub kubectl was never called, so this test proved nothing "+
			"about the script; script output was:\n%s", out)
	}
	return code, string(out) + "\n--- kubectl calls ---\n" + string(b)
}

// The old Job is deleted before the new one is applied. That delete ended in
// "|| true" with its errors discarded, so a delete that FAILED — a finalizer, an
// RBAC change, a wedged apiserver — looked identical to one that worked. The
// script then waited on a Job that was the previous run's, already carrying
// condition=complete, so the wait returned at once and that run's logs were
// read as this one's.
func TestAScanThatCouldNotClearThePreviousJobRefusesToMeasureAnything(t *testing.T) {
	code, out := runScanScript(t, "delete")

	if code == 0 {
		t.Fatalf("the scan reported success although the previous Job is still there:\n%s", out)
	}
	if strings.Contains(out, "--for=condition=complete") {
		t.Errorf("it waited on the previous run's Job, whose logs are not this cluster's:\n%s", out)
	}
	if strings.Contains(out, "__CKPCTL_JOB_STATE__") {
		t.Errorf("a scan that never ran still reported a job state, which the gate reads:\n%s", out)
	}
}

// Same hole from the other side: the apply's exit status was never looked at,
// so a Job that could not be created left the previous one in place and the
// wait was satisfied by it.
func TestAScanWhoseJobCouldNotBeAppliedRefusesToMeasureAnything(t *testing.T) {
	code, out := runScanScript(t, "apply")

	if code == 0 {
		t.Fatalf("the scan reported success although its Job was never created:\n%s", out)
	}
	if strings.Contains(out, "--for=condition=complete") {
		t.Errorf("it waited for a Job that was never applied:\n%s", out)
	}
	if strings.Contains(out, "__CKPCTL_JOB_STATE__") {
		t.Errorf("a scan that never ran still reported a job state, which the gate reads:\n%s", out)
	}
}

// The control: with a cluster that answers normally, the script must still get
// all the way through and report the state the gate keys on. Without this the
// two refusals above would be satisfied by a script that refuses everything.
func TestAScanOnAHealthyClusterStillRunsAllTheWayThrough(t *testing.T) {
	code, out := runScanScript(t, "@@none@@")

	if code != 0 {
		t.Fatalf("a scan against a healthy cluster failed:\n%s", out)
	}
	if !strings.Contains(out, "__CKPCTL_JOB_STATE__=complete") {
		t.Errorf("the job state the gate keys on was never reported:\n%s", out)
	}
	if !strings.Contains(out, "checks PASS") {
		t.Errorf("the report never reached the operator:\n%s", out)
	}
}
