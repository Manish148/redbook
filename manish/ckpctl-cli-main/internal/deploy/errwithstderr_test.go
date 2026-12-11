package deploy

import (
	"errors"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/runner"
)

// TestErrWithStderrSurfacesTheEndNotTheStart reproduces the exact shape hit
// live: a kubeadm init whose stderr carries early, non-fatal preflight
// [WARNING ...] lines FIRST, then several successful stages, then the real
// fatal reason LAST, right before it exits. errWithStderr used to append
// firstLines(res.Stderr, 3) — the two early warnings plus nothing else —
// completely hiding the actual failure that a real operator needed to see.
func TestErrWithStderrSurfacesTheEndNotTheStart(t *testing.T) {
	stderr := strings.Join([]string{
		`[WARNING ContainerRuntimeVersion]: You must update your container runtime ...`,
		`[WARNING Hostname]: hostname "master-1" could not be reached`,
		`[WARNING Hostname]: hostname "master-1": lookup master-1 on 127.0.0.53:53: server misbehaving`,
		`[certs] Generating "ca" certificate and key`,
		`[kubelet-check] The kubelet is healthy after 502.042612ms`,
		`[control-plane-check] kube-apiserver is healthy after 3.501158265s`,
		`error execution phase upload-config/kubelet: error uploading the kubelet config`,
		`couldn't create ConfigMap: Post "https://10.10.1.9:6443/...": context deadline exceeded`,
	}, "\n")
	res := runner.Result{Stderr: stderr, Code: 1}
	got := errWithStderr(errors.New("exit 1"), res)
	if got == nil {
		t.Fatal("expected a non-nil error")
	}
	if !strings.Contains(got.Error(), "couldn't create ConfigMap") {
		t.Errorf("expected the real failure (last lines of stderr) to be surfaced, got: %v", got)
	}
	if strings.Contains(got.Error(), "ContainerRuntimeVersion") {
		t.Errorf("expected the early, non-fatal warning NOT to be what's surfaced as the cause, got: %v", got)
	}
}

// TestLastLines pins the exact boundary: the last n lines, trailing
// newlines ignored, joined the same way firstLines already does elsewhere
// (upgrade.go's kubeadm-upgrade-plan display, unaffected by this fix).
func TestLastLines(t *testing.T) {
	cases := []struct {
		name string
		in   string
		n    int
		want string
	}{
		{"fewer lines than n: everything, unchanged", "a\nb", 5, "a; b"},
		{"more lines than n: only the last n", "a\nb\nc\nd\ne", 2, "d; e"},
		{"trailing newline doesn't count as an extra empty line", "a\nb\nc\n", 2, "b; c"},
		{"single line", "only", 3, "only"},
		// Split only recognizes bare "\n", so CRLF input leaves a stray "\r"
		// stuck to the END of every line but the last, not just the
		// trailing edge of the whole string — this exercises that internal
		// case specifically, not just TrimRight's own boundary.
		{"CRLF: no \\r left on ANY returned line, not just the trailing edge", "a\r\nb\r\nc\r\n", 3, "a; b; c"},
		// Same defect class as lastLine's own fix (review): a trailing
		// blank/whitespace-only line must not waste a window slot on
		// nothing, and with n=1 must not be returned as the whole answer
		// in place of the real content above it.
		{"trailing whitespace-only line doesn't waste a window slot", "real error\n \n", 3, "real error"},
		{"trailing blank line doesn't waste a window slot", "a\nb\nreal error\n\n", 2, "b; real error"},
		{"n=1: trailing blank line must not hide the real line above it", "real error\n\n", 1, "real error"},
		{"n=0: no lines requested", "a\nb\nc", 0, ""},
		{"n<0: no lines requested", "a\nb\nc", -1, ""},
		{"interior blank lines are kept, only a trailing one is dropped", "a\n\nb", 3, "a; ; b"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := lastLines(c.in, c.n); got != c.want {
				t.Errorf("lastLines(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
			}
		})
	}
}

// TestErrWithStderrReturnsBareErrWhenStderrEmpty pins that the wrapping is
// still skipped entirely when there's genuinely nothing in stderr — no
// regression from adding lastLines alongside firstLines.
func TestErrWithStderrReturnsBareErrWhenStderrEmpty(t *testing.T) {
	base := errors.New("exit 1")
	got := errWithStderr(base, runner.Result{})
	if got != base {
		t.Errorf("expected the bare error back when stderr is empty, got: %v", got)
	}
}
