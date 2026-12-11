package runner

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
)

// Download must base64-encode remotely (-w0, no line wraps) and shell-quote
// the path, sudo-wrapping only when asked — mirrors UploadBytes's own
// command-construction tests (stream_test.go).
func TestDownloadCommandBase64AndQuoted(t *testing.T) {
	orig := runExec
	defer func() { runExec = orig }()
	var captured string
	runExec = func(name string, args []string, stdin string, timeout time.Duration) (Result, error) {
		captured = args[len(args)-1]
		return Result{Stdout: base64.StdEncoding.EncodeToString([]byte("x"))}, nil
	}
	r := New(&model.Config{SSHUser: "root"})
	if _, err := r.Download(model.Node{Name: "m1", MgmtIP: "10.0.0.1"}, "/tmp/a b;rm -rf /", true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(captured, "base64 -w0") {
		t.Errorf("missing base64 -w0: %s", captured)
	}
	if !strings.Contains(captured, `'/tmp/a b;rm -rf /'`) {
		t.Errorf("path not shell-quoted: %s", captured)
	}
	if !strings.Contains(captured, "sudo") {
		t.Errorf("sudo=true did not wrap the command: %s", captured)
	}
}

func TestDownloadNoSudoWhenNotRequested(t *testing.T) {
	orig := runExec
	defer func() { runExec = orig }()
	var captured string
	runExec = func(name string, args []string, stdin string, timeout time.Duration) (Result, error) {
		captured = args[len(args)-1]
		return Result{Stdout: base64.StdEncoding.EncodeToString([]byte("x"))}, nil
	}
	r := New(&model.Config{SSHUser: "root"})
	if _, err := r.Download(model.Node{Name: "m1", MgmtIP: "10.0.0.1"}, "/tmp/file", false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(captured, "sudo") {
		t.Errorf("sudo=false must not wrap the command: %s", captured)
	}
}

// The core round-trip: what the remote base64 prints must come back byte-for-
// byte identical, including binary content that would corrupt a raw (non-
// base64) transfer through runExec's newline-trimming stdout handling.
func TestDownloadDecodesBinaryRoundTrip(t *testing.T) {
	orig := runExec
	defer func() { runExec = orig }()
	want := []byte{0x00, 0x01, 0xff, '\n', '\n', 0x7f, 'a', 'b', 'c'}
	runExec = func(name string, args []string, stdin string, timeout time.Duration) (Result, error) {
		// runExec trims trailing newlines off stdout — base64 output never
		// contains embedded newlines with -w0, so this must not corrupt it.
		return Result{Stdout: base64.StdEncoding.EncodeToString(want)}, nil
	}
	r := New(&model.Config{SSHUser: "root"})
	got, err := r.Download(model.Node{Name: "m1", MgmtIP: "10.0.0.1"}, "/var/lib/etcd-snapshot.db", true)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("round-trip mismatch: got %v, want %v", got, want)
	}
}

func TestDownloadDryRunNoOp(t *testing.T) {
	r := New(&model.Config{SSHUser: "root", DryRun: true})
	got, err := r.Download(model.Node{Name: "m1", MgmtIP: "10.0.0.1"}, "/tmp/file", true)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Errorf("dry-run should return nil bytes, got %v", got)
	}
}

func TestDownloadBadBase64Errors(t *testing.T) {
	orig := runExec
	defer func() { runExec = orig }()
	runExec = func(name string, args []string, stdin string, timeout time.Duration) (Result, error) {
		return Result{Stdout: "not-valid-base64!!!"}, nil
	}
	r := New(&model.Config{SSHUser: "root"})
	if _, err := r.Download(model.Node{Name: "m1", MgmtIP: "10.0.0.1"}, "/tmp/file", true); err == nil {
		t.Error("expected a decode error, got nil")
	}
}
