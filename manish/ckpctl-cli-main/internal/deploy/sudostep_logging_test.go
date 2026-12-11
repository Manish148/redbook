package deploy

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/runner"
)

func TestLogSudoStepStreamsFailureLogsFullStderr(t *testing.T) {
	var buf bytes.Buffer
	d := &Deployer{Log: &buf}
	stderrLines := []string{
		"early warning 1",
		"early warning 2",
		"stage progressed",
		"more context",
		"even more context",
		"real failure reason",
		"To see the stack trace ...",
	}
	res := runner.Result{
		Stdout: "stdout context line",
		Stderr: strings.Join(stderrLines, "\n"),
	}

	d.logSudoStepStreams("master-1", "kubeadm init", res, true)

	out := buf.String()
	if !strings.Contains(out, "[master-1] kubeadm init FAILED — full stderr:") {
		t.Fatalf("expected full-stderr banner in logs, got:\n%s", out)
	}
	for _, line := range stderrLines {
		want := fmt.Sprintf("master-1: %s", line)
		if !strings.Contains(out, want) {
			t.Fatalf("expected stderr line %q in logs, got:\n%s", want, out)
		}
	}
}

func TestLogSudoStepStreamsSuccessSkipsStderr(t *testing.T) {
	var buf bytes.Buffer
	d := &Deployer{Log: &buf}
	res := runner.Result{
		Stdout: "success context line",
		Stderr: "this should not be logged\nanother hidden stderr line",
	}

	d.logSudoStepStreams("master-1", "kubeadm init", res, false)

	out := buf.String()
	if !strings.Contains(out, "master-1: success context line") {
		t.Fatalf("expected stdout line in logs, got:\n%s", out)
	}
	if strings.Contains(out, "FAILED — full stderr:") {
		t.Fatalf("did not expect full-stderr banner on success, got:\n%s", out)
	}
	if strings.Contains(out, "hidden stderr line") || strings.Contains(out, "this should not be logged") {
		t.Fatalf("did not expect stderr lines on success, got:\n%s", out)
	}
}
