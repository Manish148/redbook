package cis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The embedded copy and the browsable one must be the same file.
//
// internal/cis/cis-waivers.conf is what a release binary carries;
// examples/cis-waivers.conf is what someone reading the repo finds. Two copies
// of an accepted-risk record that can drift apart is worse than one copy in the
// wrong place — an operator would be running deviations that nobody reviewed in
// the form they are running them.
func TestEmbeddedWaiverSetMatchesTheBrowsableOne(t *testing.T) {
	onDisk, err := os.ReadFile(filepath.Join("..", "..", "examples", "cis-waivers.conf"))
	if err != nil {
		t.Fatalf("examples/cis-waivers.conf is not readable: %v", err)
	}
	if string(onDisk) != ExampleWaivers {
		t.Error("internal/cis/cis-waivers.conf and examples/cis-waivers.conf have drifted apart; " +
			"they are the same accepted-risk record and must stay byte-identical")
	}
}

// The set ckpctl ships must itself parse, and must carry the one waiver the
// live scan justified. Shipping a starting set that the parser rejects would
// hand the operator a file that fails the moment they use it.
func TestEmbeddedWaiverSetParses(t *testing.T) {
	w, err := ParseWaivers(strings.NewReader(ExampleWaivers), "embedded", "")
	if err != nil {
		t.Fatalf("the shipped waiver set does not parse: %v", err)
	}
	var found bool
	for _, it := range w.Items {
		if it.Rule == "1.1.12" {
			found = true
		}
	}
	if !found {
		t.Error("the shipped set no longer carries 1.1.12, the scanner false positive the live scan produced")
	}
}

// Writing must never destroy a deviation list. It holds accepted risk with
// written justifications, and the operator's own entries alongside the shipped
// ones.
func TestWriteExampleWaiversRefusesToOverwrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cis-waivers.conf")
	if err := os.WriteFile(p, []byte("rule: 9.9.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := WriteExampleWaivers(p)
	if err == nil {
		t.Fatal("an existing deviation list was overwritten")
	}
	if !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Errorf("the refusal does not say why: %v", err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "rule: 9.9.9\n" {
		t.Error("the existing file was modified despite the refusal")
	}
}

func TestWriteExampleWaiversWritesTheReviewedSet(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cis-waivers.conf")
	if err := WriteExampleWaivers(p); err != nil {
		t.Fatalf("writing to a fresh path failed: %v", err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != ExampleWaivers {
		t.Error("what was written is not the reviewed set")
	}
}

// A symlink is not "no file". os.Stat FOLLOWS it, so a dangling symlink reports
// IsNotExist and passed the old guard — and os.WriteFile then followed it too
// and created the TARGET. That is a write to a path the operator never named,
// with whatever privilege ckpctl is running under, which on a node is root
// (Copilot review).
//
// The dangling case is the one that mattered, but a symlink to a real file is
// refused for the same reason: what the operator asked to protect is the path
// they typed, and following it writes somewhere else.
func TestWriteExampleWaiversDoesNotFollowASymlink(t *testing.T) {
	for _, tc := range []struct {
		label    string
		dangling bool
	}{
		{"dangling", true},
		{"pointing at a real file", false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "victim")
			link := filepath.Join(dir, "cis-waivers.conf")
			if !tc.dangling {
				if err := os.WriteFile(target, []byte("someone else's file\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(target, link); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}

			if err := WriteExampleWaivers(link); err == nil {
				t.Fatal("a symlinked path was written through")
			}
			if _, err := os.Lstat(target); tc.dangling && err == nil {
				t.Error("the write followed a dangling symlink and created its target, so a " +
					"path the operator never named was written to")
			}
			if !tc.dangling {
				b, _ := os.ReadFile(target)
				if string(b) != "someone else's file\n" {
					t.Error("the symlink's target was modified")
				}
			}
		})
	}
}

// An existing deviation list must come through a refused write completely
// untouched -- contents AND mode. The mode matters because the write this
// refuses would have created the file 0644, and a list an operator chose to
// keep at 0600 being silently widened is a change they did not ask for.
//
// NOTE ON WHAT THIS DOES NOT COVER, because the function it tests was changed
// for a reason this cannot reach. The other half of the Stat-then-write defect
// is the window BETWEEN the two calls: a file created in that gap is truncated
// by the write. That window is not reproducible from a test in this process --
// there is no point at which it can interpose -- and a test that pretended to
// cover it would be claiming more than it measures. What pins the fix is
// TestWriteExampleWaiversDoesNotFollowASymlink, whose dangling case fails
// against the Stat version and passes against O_CREATE|O_EXCL; the same one
// atomic open closes the race as a side effect of closing that.
func TestARefusedWriteLeavesTheExistingListExactlyAsItWas(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cis-waivers.conf")
	const existing = "rule: 1.2.3\nwhy: mine\n"
	if err := os.WriteFile(p, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := WriteExampleWaivers(p); err == nil {
		t.Fatal("an existing deviation list was overwritten")
	}
	b, _ := os.ReadFile(p)
	if string(b) != existing {
		t.Errorf("the existing file was modified: %q", string(b))
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("the existing file's permissions were widened to %v", fi.Mode().Perm())
	}
}
