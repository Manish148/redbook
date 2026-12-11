package platform

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// TestAdminPasswordNeverReachesACommandLine is the property that matters: the
// bootstrap admin password must not appear in any string handed to `bash -c` or
// to ssh, because that string is the argv of a real process and `ps` shows it to
// every local user on the node.
//
// The previous form failed this while carrying a comment claiming the opposite
// ("through stdin, never on the command line") — the heredoc holding the
// password was part of the command string itself.
func TestAdminPasswordNeverReachesACommandLine(t *testing.T) {
	src, err := os.ReadFile("adminseed.go")
	if err != nil {
		t.Fatal(err)
	}
	seed := string(src)
	seed = seed[strings.Index(seed, "func seedAdmin"):]
	// Strip comment lines before matching. The fix's own explanation names the
	// forms it avoids, and matching prose rather than code made this test fail
	// on correct code — the same false-confidence problem it exists to prevent.
	seed = stripGoComments(seed)

	// The password variable must not be interpolated into anything that becomes
	// a command. It may only be encoded into a document that gets staged.
	for _, banned := range []string{
		"--from-literal", // puts the value straight into argv
		"<<'CKPPW'",      // heredoc inside the command string
		"/dev/stdin",     // the form that still needed a heredoc to feed it
	} {
		if strings.Contains(seed, banned) {
			t.Errorf("seedAdmin still uses %q, which puts the password on a command line", banned)
		}
	}
	if !strings.Contains(seed, "k.stage(") {
		t.Error("seedAdmin must stage the Secret as a file (streamed over stdin, mode 0600) " +
			"rather than interpolating the password into a command")
	}
	if !strings.Contains(seed, "defer") || !strings.Contains(seed, "rm -f") {
		t.Error("the staged Secret holds the admin password and must be removed on every exit path")
	}
}

// TestStagedDocumentsAreNotWorldReadable: staged documents include a registry
// credential and the admin password, and /tmp on a control-plane node is
// readable by every local user and every privileged container. The local branch
// was already 0600 with a comment saying why; the remote branch used 0644.
func TestStagedDocumentsAreNotWorldReadable(t *testing.T) {
	src, err := os.ReadFile("kubectx.go")
	if err != nil {
		t.Fatal(err)
	}
	stage := string(src)
	stage = stage[strings.Index(stage, "func (k kubectx) stage"):]
	if end := strings.Index(stage, "\nfunc "); end > 0 {
		stage = stage[:end]
	}
	if strings.Contains(stage, `"0644"`) {
		t.Error("stage still uploads a document 0644 — one of them is a registry credential " +
			"and another is the admin password")
	}
	if !strings.Contains(stage, `"0600"`) {
		t.Error("stage must upload staged documents 0600")
	}
}

// TestGeneratedPasswordGoesToSecretNotLog pins the routing. With a transcript
// active, Log is teed to a file on disk — so writing the password there saved it
// in plain text one line beneath the promise that it was not stored.
func TestGeneratedPasswordGoesToSecretNotLog(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	i := strings.Index(body, "admin username: admin")
	if i < 0 {
		t.Fatal("cannot find where the admin credentials are printed")
	}
	// The whole block that decides where to print, not a fixed number of
	// characters before it: a fixed window silently stopped covering the
	// decision when a dry-run branch was added between the two.
	stmt := printBlock(body, i)
	if strings.Contains(stmt, "logf(o.Log") {
		t.Error("the admin password is printed through o.Log, which teeRunLog copies into " +
			"ckpctl-run-platform-*.log; it must go to o.Secret")
	}
	if !strings.Contains(stmt, "o.Secret") {
		t.Error("the admin password must be written to o.Secret so it bypasses the run transcript")
	}
}

// TestSecretWriterFallsBackToLog: a caller with no transcript to protect (tests,
// library use) must still see the password rather than nothing.
func TestSecretWriterFallsBackToLog(t *testing.T) {
	src, _ := os.ReadFile("bootstrap.go")
	body := string(src)
	i := strings.Index(body, "admin username: admin")
	stmt := printBlock(body, i)
	if !strings.Contains(stmt, "== nil") {
		t.Error("a nil Secret writer must fall back to Log, or a caller without a transcript " +
			"never sees the generated password at all")
	}
}

// TestRunTranscriptIsNotWorldReadable: the transcript records a whole cluster
// install and is written into whatever directory the operator ran from.
func TestRunTranscriptIsNotWorldReadable(t *testing.T) {
	src, err := os.ReadFile("../../cmd/ckpctl/main.go")
	if err != nil {
		t.Fatal(err)
	}
	tee := string(src)
	tee = tee[strings.Index(tee, "func teeRunLog"):]
	if end := strings.Index(tee, "\nfunc "); end > 0 {
		tee = tee[:end]
	}
	if strings.Contains(tee, "os.Create(name)") {
		t.Error("teeRunLog uses os.Create, which yields 0644 in practice; the transcript " +
			"must be 0600")
	}
	if !strings.Contains(tee, "0o600") {
		t.Error("the run transcript must be created 0600")
	}
}

// stripGoComments removes // line comments so a source-scanning assertion tests
// code rather than the prose describing it.
func stripGoComments(src string) string {
	var b strings.Builder
	for _, line := range strings.Split(src, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

var _ = bytes.MinRead

// TestGeneratedPasswordIsShownOnEveryExitPath is the fix for a way to lock
// yourself out of a cluster you just installed.
//
// A generated admin password is in the cluster from the moment seedAdmin
// returns, and ckp-auth applies the FIRST seed only. It used to be printed
// inline at the end of Bootstrap, after Wait — so a --wait timeout returned
// early, the operator never saw it, and re-running bootstrap seeded a second
// password that ckp-auth would deliberately ignore. The cluster then had a valid
// admin credential nobody had ever seen.
//
// Registering it before Wait, via defer, is what makes every exit path print it.
// A source scan because Bootstrap needs a cluster; it catches the regression that
// matters, which is the print drifting back below Wait.
func TestGeneratedPasswordIsShownOnEveryExitPath(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	at := strings.Index(body, "func Bootstrap(")
	if at < 0 {
		t.Fatal("Bootstrap not found")
	}
	fn := body[at:]
	if end := strings.Index(fn, "\nfunc Upgrade("); end > 0 {
		fn = fn[:end]
	}
	show := strings.Index(fn, "admin password: %s")
	if show < 0 {
		t.Fatal("Bootstrap never shows the generated admin password")
	}
	if seed := strings.Index(fn, "seedAdmin("); seed < 0 || seed > show {
		t.Error("the password is shown before it is generated")
	}
	if wait := strings.Index(fn, "Wait(k,"); wait < 0 || show > wait {
		t.Error("the generated admin password must be arranged for BEFORE Wait, so a " +
			"--wait timeout still shows it — otherwise the credential is lost for good")
	}
	if !strings.Contains(fn, "defer func()") {
		t.Error("nothing defers the password print, so an error return skips it")
	}
}

// TestDryRunDoesNotClaimThePasswordWasSeeded: --dry-run applies nothing, so
// telling the operator the password "is already seeded in the cluster" and that
// a re-run will not replace it is false in both halves. It asks them to save a
// credential that does not exist. Found in review.
func TestDryRunDoesNotClaimThePasswordWasSeeded(t *testing.T) {
	for _, f := range []string{"bootstrap.go", "adminseed.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		body := string(src)
		for _, claim := range []string{"already seeded in the cluster", "seeded the admin password you supplied"} {
			at := strings.Index(body, claim)
			if at < 0 {
				continue
			}
			// The claim has to sit behind a dry-run guard somewhere above it.
			before := body[:at]
			if !strings.Contains(before[max0(len(before)-1400):], "DryRun") {
				t.Errorf("%s: %q is printed without checking DryRun first", f, claim)
			}
		}
	}
}

func max0(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

// printBlock returns the source from the start of the enclosing
// `if o.AdminPassword == ""` block up to at, so a test reads the whole decision
// about where the password is written rather than a fixed-size window.
func printBlock(body string, at int) string {
	start := strings.LastIndex(body[:at], `if o.AdminPassword == ""`)
	if start < 0 {
		return body[max(0, at-1500):at]
	}
	return body[start:at]
}
