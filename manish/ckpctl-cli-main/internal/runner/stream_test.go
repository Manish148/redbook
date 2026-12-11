package runner

import (
	"strings"
	"testing"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
)

// StreamFile pipes one ssh into another so an etcd snapshot (potentially GBs)
// never lands in ckpctl's memory. Pin the two command halves: the read side
// must sudo-cat the source, and the write side must create the parent dir,
// consume stdin and set the mode — all shell-quoted.
func TestStreamFileCommands(t *testing.T) {
	r := remoteReadCmd("/var/lib/ckpctl-backups/20260807-120000/etcd-snapshot.db")
	if !strings.Contains(r, "sudo") || !strings.Contains(r, "cat ") || !strings.Contains(r, "etcd-snapshot.db") {
		t.Errorf("read cmd wrong: %s", r)
	}
	w := remoteWriteCmd("/tmp/ckpctl-restore/etcd-snapshot.db", "0600")
	for _, want := range []string{"sudo", "mkdir -p", "/tmp/ckpctl-restore", "cat > ", "chmod 0600"} {
		if !strings.Contains(w, want) {
			t.Errorf("write cmd missing %q: %s", want, w)
		}
	}
	// A path with a shell metacharacter must be quoted, not interpolated raw.
	if q := remoteReadCmd("/tmp/a b;rm -rf /"); !strings.Contains(q, `'/tmp/a b;rm -rf /'`) {
		t.Errorf("path not shell-quoted: %s", q)
	}
}

// Upload scratch names must be unpredictable AND unique per invocation:
// a fixed $$-based name (the old scheme) let an interrupted run's remote
// `cat > tmp; mv` race a prompt resume uploading the same file — the
// zombie's mv stole the file from under the new run's chmod (hit live on a
// rollback resumed right after a Ctrl-C) — and, found in review, remained
// predictable enough for a local attacker to pre-create as a symlink at
// upload sites whose destination directory is /tmp itself (credential
// files, GPG keys), which same-directory staging alone doesn't help with.
// mktemp fixes both: unique (random suffix, not the reused-per-second $$)
// and non-racy (mkstemp's O_CREAT|O_EXCL refuses to follow/overwrite
// anything already at the generated path).
func TestUploadTempNameIsPerInvocation(t *testing.T) {
	orig := runExec
	defer func() { runExec = orig }()
	var captured string
	runExec = func(name string, args []string, stdin string, timeout time.Duration) (Result, error) {
		captured = args[len(args)-1] // the remote command is the last ssh arg
		return Result{}, nil
	}
	r := New(&model.Config{SSHUser: "root"})
	if _, err := r.UploadBytes(model.Node{Name: "w1", MgmtIP: "10.0.0.1"}, []byte("x"), "/tmp/1.35.1/kubeadm.deb", "0644", true); err != nil {
		t.Fatal(err)
	}
	// mktemp generates the scratch name itself (not a Go-side $$/basename
	// construction) — every stage after that references it via the shell
	// variable $tmp, quoted, so a weird destination basename never reaches
	// the scratch-file path at all.
	if !strings.Contains(captured, "mktemp") || !strings.Contains(captured, ".ckpctl-up-XXXXXX") {
		t.Errorf("upload does not stage via mktemp with a random suffix:\n%s", captured)
	}
	if got := strings.Count(captured, `"$tmp"`); got != 4 {
		t.Errorf(`$tmp referenced %d times, want 4 (trap/cat/chmod/mv):%s`, got, captured)
	}
	// a trap cleans up the scratch file on any exit path (a failed cat/chmod
	// under set -e) — harmless no-op after a successful mv, since nothing is
	// left at that path to remove. The sudo wrap re-escapes the trap's own
	// single quotes ('\''), so check the pieces rather than one exact string.
	if !strings.Contains(captured, "trap") || !strings.Contains(captured, `rm -f "$tmp"`) || !strings.Contains(captured, "EXIT") {
		t.Errorf("upload does not trap-clean the scratch file on exit:\n%s", captured)
	}
	// the scratch file is staged in the destination's OWN directory (the sudo
	// wrap re-escapes quotes as '\'', so match loosely rather than the exact
	// quoting)
	if !strings.Contains(captured, "1.35.1") || !strings.Contains(captured, "1.35.1'\\''/.ckpctl-up-XXXXXX") {
		t.Errorf("scratch file not staged in the destination directory:\n%s", captured)
	}
	// created under a restrictive umask before chmod ever runs, closing the
	// window where a secret briefly existed at the shell's default 0644/022
	if !strings.Contains(captured, "umask 077") {
		t.Errorf("upload does not create the scratch file under a restrictive umask:\n%s", captured)
	}
	// the final move doesn't treat the destination as "move INTO it" if it's
	// ever a symlink to a directory
	if !strings.Contains(captured, "mv -T -f") {
		t.Errorf("upload does not use mv -T for the final replace:\n%s", captured)
	}
	// the final destination stays quoted
	if !strings.Contains(captured, "'/tmp/1.35.1/kubeadm.deb'") {
		t.Errorf("destination not shell-quoted:\n%s", captured)
	}
}

// The FINAL destination path must stay shell-quoted regardless of what's in
// its basename — a space or metacharacter there previously broke the remote
// command mid-word (back when the scratch name was itself derived from the
// destination basename; now the scratch name is a fixed mktemp template
// independent of it, but the destination itself is still interpolated once,
// in the final mv, and must still be quoted there).
func TestUploadTempNameQuotesBasename(t *testing.T) {
	orig := runExec
	defer func() { runExec = orig }()
	var captured string
	runExec = func(name string, args []string, stdin string, timeout time.Duration) (Result, error) {
		captured = args[len(args)-1]
		return Result{}, nil
	}
	r := New(&model.Config{SSHUser: "root"})
	if _, err := r.UploadBytes(model.Node{Name: "w1", MgmtIP: "10.0.0.1"}, []byte("x"), "/tmp/dir/a b;c.deb", "0644", false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(captured, `mv -T -f "$tmp" '/tmp/dir/a b;c.deb'`) {
		t.Errorf("destination basename not shell-quoted in the final mv:\n%s", captured)
	}
}
