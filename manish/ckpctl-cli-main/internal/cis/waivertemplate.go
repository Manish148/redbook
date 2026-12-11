package cis

import (
	_ "embed"
	"fmt"
	"os"
)

// ExampleWaivers is the reviewed deviation set, carried IN THE BINARY.
//
// The file lives at examples/cis-waivers.conf for a reader browsing the repo,
// but that path is worth nothing to someone running a release binary on a
// disconnected site — and that is exactly the operator the waiver set is for.
// Nothing copies it to the default path either, deliberately: a deviation is an
// accepted risk, and accepting one on the operator's behalf because it happened
// to ship in the repo is worse than making them ask for it.
//
// So it is embedded and written out only when asked. The scan's "no waiver
// file" line names the command rather than a repo path (Copilot review).
//
//go:embed cis-waivers.conf
var ExampleWaivers string

// WriteExampleWaivers writes the reviewed set to path.
//
// It REFUSES to overwrite. The file is a record of accepted risk with written
// justifications in it; replacing one because a flag was passed twice would
// destroy the reasoning without asking, and the operator's own entries with it.
//
// The refusal is the OPEN, not a Stat before it. Checking with os.Stat and then
// calling os.WriteFile promises something it cannot deliver, in two ways
// (Copilot review). A file created in the gap between the two is truncated by
// the write, which is exactly the destruction this refuses to do. And os.Stat
// FOLLOWS symlinks, so a dangling one reports IsNotExist, passes the guard, and
// os.WriteFile then follows it and creates the target — a write to a path the
// operator never named, with whatever privilege ckpctl is running under, which
// on a node is root. Both were confirmed by running them.
//
// O_CREATE|O_EXCL is one atomic decision in the kernel and refuses all three:
// an existing file, a dangling symlink, and a symlink to a real one. The same
// idiom is already how runner.go writes its scripts and how the S3 backup push
// stays create-only.
func WriteExampleWaivers(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("%s already exists — refusing to overwrite a deviation list; "+
				"move it aside first if you want the shipped starting set", path)
		}
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := f.WriteString(ExampleWaivers); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	// Reported rather than deferred and dropped: on a written file the close is
	// where a delayed write error surfaces, and a half-written deviation list
	// that looked like it succeeded is the failure this whole function is about.
	if err := f.Close(); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
