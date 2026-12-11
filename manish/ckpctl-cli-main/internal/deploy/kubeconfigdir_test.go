package deploy

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// NGCO-596. A hostPath volume whose source does not exist gets that source
// created by the runtime as an empty DIRECTORY. On every master joined rather
// than initialised, kube-vip's bootstrap manifest named super-admin.conf — a
// file only `kubeadm init` writes — so each of those nodes ended up with a
// directory there, and `kubeadm upgrade node` failed on it permanently:
//
//	failed to load kubeConfig file /etc/kubernetes/super-admin.conf: is a directory
//
// These drive the real repair script against a real tree rather than asserting
// on its text, since the whole bug is about what is on disk.

// runClearPlaceholders runs the repair against a fake /etc/kubernetes.
func runClearPlaceholders(t *testing.T, etcK8s string) (int, string) {
	t.Helper()
	// The script is written against absolute /etc/kubernetes; run it with that
	// prefix rewritten to the temp tree.
	script := strings.ReplaceAll(clearKubeconfigPlaceholderDirs(), "/etc/kubernetes", etcK8s)
	cmd := exec.Command("bash", "-c", script)
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running repair script: %v", err)
	}
	return code, string(out)
}

// The bug itself: an empty directory where super-admin.conf belongs must go.
func TestEmptyPlaceholderDirectoryIsRemoved(t *testing.T) {
	dir := t.TempDir()
	placeholder := filepath.Join(dir, "super-admin.conf")
	if err := os.Mkdir(placeholder, 0o755); err != nil {
		t.Fatal(err)
	}

	code, out := runClearPlaceholders(t, dir)
	if code != 0 {
		t.Fatalf("repair failed: %s", out)
	}
	if _, err := os.Stat(placeholder); !os.IsNotExist(err) {
		t.Fatalf("the placeholder directory survived; kubeadm upgrade node will still fail on it:\n%s", out)
	}
	if !strings.Contains(out, "super-admin.conf") {
		t.Errorf("the repair does not say what it removed:\n%s", out)
	}
}

// A REAL kubeconfig must never be touched. This runs as root against
// /etc/kubernetes on a live control plane, so the blast radius of getting it
// wrong is the cluster's admin credentials.
func TestRealKubeconfigsAreNeverTouched(t *testing.T) {
	dir := t.TempDir()
	var written []string
	for _, name := range kubeconfigPlaceholderDirs {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		written = append(written, p)
	}

	code, out := runClearPlaceholders(t, dir)
	if code != 0 {
		t.Fatalf("repair failed on a healthy node: %s", out)
	}
	for _, p := range written {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("%s was removed or damaged: %v", filepath.Base(p), err)
			continue
		}
		if !strings.Contains(string(b), "kind: Config") {
			t.Errorf("%s was modified", filepath.Base(p))
		}
	}
	if !strings.Contains(out, "no kubeconfig placeholder directories present") {
		t.Errorf("a healthy node should report nothing to do:\n%s", out)
	}
	// And it must not even CONSIDER them. Selecting on existence rather than on
	// being a directory would leave every real kubeconfig failing rmdir and
	// reported as an occupied path — the files survive either way, but the
	// operator of a perfectly healthy cluster is handed six warnings about
	// their admin credentials.
	if strings.Contains(out, "WARN") {
		t.Errorf("real kubeconfigs were treated as candidates; the directory guard is not "+
			"doing the selecting:\n%s", out)
	}
}

// A directory with ANYTHING in it is not the placeholder this repairs. It must
// survive and be reported, not be cleared with rm -rf on a guess.
func TestNonEmptyDirectoryIsLeftAloneAndReported(t *testing.T) {
	dir := t.TempDir()
	occupied := filepath.Join(dir, "super-admin.conf")
	if err := os.Mkdir(occupied, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(occupied, "something"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out := runClearPlaceholders(t, dir)
	if _, err := os.Stat(occupied); err != nil {
		t.Fatalf("a non-empty directory was deleted: %v", err)
	}
	if !strings.Contains(out, "NON-EMPTY") {
		t.Errorf("the operator is not warned that it was left alone:\n%s", out)
	}
	// And it must FAIL, or the warning never reaches the operator: sudoStep
	// surfaces stderr only when the step fails, so exiting 0 here made the one
	// case that needs a human the one case nobody sees.
	if code == 0 {
		t.Errorf("the step exited 0 with a directory it could not clear, so the warning "+
			"is discarded in production:\n%s", out)
	}
}

// super-admin.conf is legitimately absent on every joined master. That is the
// healthy post-fix state, and kubeadm skips renewing a kubeconfig that is not
// there — so absence must be silent, not repaired into existence.
func TestAbsentKubeconfigsAreSilent(t *testing.T) {
	dir := t.TempDir()

	code, out := runClearPlaceholders(t, dir)
	if code != 0 {
		t.Fatalf("an empty /etc/kubernetes failed the repair: %s", out)
	}
	if strings.Contains(out, "WARN") {
		t.Errorf("absent kubeconfigs produced a warning:\n%s", out)
	}
	// And nothing was created — copying super-admin.conf around would spread an
	// unscoped cluster-admin credential to every master to fix a file-type bug.
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("the repair created files where there were none: %v", entries)
	}
}
