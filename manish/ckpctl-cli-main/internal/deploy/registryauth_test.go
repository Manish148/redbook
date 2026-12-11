package deploy

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// Credentials could only ever be set at deploy time, so a running cluster that
// had to pull from somewhere new meant editing containerd's config on every
// node by hand. These guard the parts that make the day-2 path safe to re-run.
func TestRegistryAuthScriptIsIdempotent(t *testing.T) {
	s := registryAuthScript("registry.coredge.io", "user", "pass")
	if !strings.Contains(s, "re.escape(host)") {
		t.Error("the script must strip an existing stanza for this host before writing one")
	}
	// containerd takes the LAST matching stanza, so stacking duplicates lets a
	// stale password silently win on the next restart.
	if strings.Count(s, "cat >> \"$CFG\"") != 1 {
		t.Error("exactly one append, after the strip")
	}
	if !strings.Contains(s, "cp -a \"$CFG\"") {
		t.Error("the config must be backed up before being rewritten")
	}
	if !strings.Contains(s, "systemctl restart containerd") {
		t.Error("containerd reads this at start, so it must be restarted or the credential is inert")
	}
	if !strings.Contains(s, "crictl") {
		t.Error("the restart must be verified — a node whose containerd did not come back is worse than one without the credential")
	}
}

// Docker Hub authenticates under its API host. A credential filed under
// "docker.io" is simply never consulted, which looks exactly like a wrong
// password.
func TestRegistryAuthUsesDockerHubAPIHost(t *testing.T) {
	s := registryAuthScript("registry-1.docker.io", "u", "p")
	if !strings.Contains(s, "registry-1.docker.io") {
		t.Error("Docker Hub credentials must be filed under registry-1.docker.io")
	}
}

// Registry passwords routinely contain & and #, which is why the deploy-time
// path stopped post-processing with sed. The same rule applies here.
func TestRegistryAuthHandlesAwkwardPasswords(t *testing.T) {
	s := registryAuthScript("reg.local", "user", `pa&ss#word"quote`)
	if strings.Contains(s, "sed") {
		t.Error("no sed on credentials — & expands to the whole match and # ends the expression")
	}
	if !strings.Contains(s, "REGPASS=") {
		t.Error("the password must be passed as a shell variable, not spliced into the heredoc")
	}
}

// TestRegistryCredentialFileIsNotWorldReadable.
//
// The registry password is written into /etc/containerd/config.toml, which the
// baseline creates with a plain redirect — mode 0644. A credential in a
// world-readable file on every node is readable by any local user and by any
// workload that mounts it. Neither path chmodded it.
//
// Both paths, deliberately: the same credential reaches the same file from the
// deploy and from `ckpctl registry-auth`, so hardening only the newer one would
// leave every deploy exposed. Found in review.
func TestRegistryCredentialFileIsNotWorldReadable(t *testing.T) {
	for _, tc := range []struct{ name, script string }{
		{"registry-auth command", registryAuthScript("reg.example.com", "u", "p")},
		{"deploy-time write", (&Deployer{Cfg: &model.Config{RegUser: "u", RegPass: "p", Registry: "reg.example.com"}}).containerdAuthBlock()},
	} {
		chmod := strings.Index(tc.script, "chmod 600")
		if chmod < 0 {
			t.Errorf("%s: never restricts config.toml, so the registry password lands in a "+
				"world-readable file on every node", tc.name)
			continue
		}
		// Before the password, not after: a window where the secret sits in a
		// 0644 file is still an exposure, and a failure part-way through leaves
		// it there permanently.
		if pw := strings.Index(tc.script, "REGPASS"); pw >= 0 {
			if apnd := strings.Index(tc.script, "password = "); apnd >= 0 && chmod > apnd {
				t.Errorf("%s: chmod happens after the password is written", tc.name)
			}
		}
	}
}

// An empty password must be refused before any node is touched.
//
// It was the one field nobody validated, so an empty value wrote
// `password = ""` into containerd's config on EVERY node and then reported
// success. That is worse than no credential at all: containerd offers a broken
// login where it would otherwise have pulled anonymously, so a registry that
// would have worked now fails. It bites hardest from a pipeline, where an unset
// or mistyped secret expands to an empty string in silence. Reported in review —
// including that the guard needs a test, since the fix had none.
func TestSetRegistryAuthRefusesAnEmptyPasswordBeforeTouchingANode(t *testing.T) {
	cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}}}
	run := runner.New(&model.Config{DryRun: true})

	for _, pass := range []string{"", "   ", "\t\n"} {
		err := SetRegistryAuth(cfg, run, "registry.example.com", "u", pass, io.Discard)
		if err == nil {
			t.Errorf("password %q was accepted — every node gets a broken login and the run says done", pass)
			continue
		}
		if !strings.Contains(err.Error(), "--reg-pass") {
			t.Errorf("password %q: the error does not name the flag to set: %v", pass, err)
		}
		// It must also say what to do for an anonymous registry, or the reader
		// invents a password rather than not running the command.
		if !strings.Contains(err.Error(), "anonymous") {
			t.Errorf("password %q: the error does not mention the anonymous case: %v", pass, err)
		}
	}

	// A real password still works.
	if err := SetRegistryAuth(cfg, run, "registry.example.com", "u", "s3cret", io.Discard); err != nil {
		t.Fatalf("a valid password was rejected: %v", err)
	}
}

// The password must never appear in the script, because the script becomes an
// argv element twice over — the local ssh command and the remote sudo bash -c —
// so it is readable with ps on the installer and on every node. Moving it from a
// flag to an environment variable did not change that; only keeping it out of
// the script does. Reported in review.
func TestTheRegistryPasswordIsNeverInTheScript(t *testing.T) {
	// No "does the script contain the secret" assertion here, deliberately.
	//
	// There was one, and it could not fail: this test builds the script itself
	// and passes only a PATH, so it then searched for a secret it had never
	// supplied to anything. A security assertion that holds regardless of the
	// code is worse than none, because it reads like proof. The real check is
	// TestTheRegistryPasswordNeverReachesACommandLine below, which drives the
	// whole call with a real password and scans every command it issues.
	// Reported in review.
	script := registryAuthScript("registry.example.com", "u", "/etc/containerd/.ckpctl-regpass")
	// Positively: it must read the value from the staged file and remove it.
	if !strings.Contains(script, `REGPASS="$(cat '/etc/containerd/.ckpctl-regpass')"`) {
		t.Errorf("the script does not read the password from the staged file:\n%s", script)
	}
	if !strings.Contains(script, "shred -u") {
		t.Error("the script does not remove the staged password file")
	}
	// And the signature must not accept a password at all any more, so the old
	// shape cannot be reintroduced by passing one in.
	src, err := os.ReadFile("registryauth.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "func registryAuthScript(host, user, passPath string) string {") {
		t.Error("registryAuthScript no longer takes a PATH — a password parameter puts it back in the script")
	}
}

// TestTheRegistryPasswordNeverReachesACommandLine is the end-to-end version of
// the test above, and it exists because that one could not fail: it built the
// script itself and then looked for a secret it had never supplied, so the
// assertion held no matter what SetRegistryAuth did with the real password.
// Found in review — the same "a narrow test wearing a global name" shape that
// has been caught in this repo before.
//
// This one drives the WHOLE call with a real password and scans everything the
// runner was asked to do. Every command SetRegistryAuth issues passes through
// the dry-run trace, and each one becomes an ssh argv element and a remote
// `sudo bash -c` argv element — readable with ps on the installer and on the
// node. The staged upload is the only channel that does not, because its
// payload travels over ssh stdin.
func TestTheRegistryPasswordNeverReachesACommandLine(t *testing.T) {
	const secret = "hunter2-do-not-leak"

	var trace strings.Builder
	cfg := &model.Config{
		Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}},
		Workers: []model.Node{{Name: "w1", MgmtIP: "10.0.0.2"}},
		DryRun:  true,
	}
	run := runner.New(cfg)
	run.Log = &trace

	if err := SetRegistryAuth(cfg, run, "registry.example.com", "u", secret, io.Discard); err != nil {
		t.Fatalf("dry run failed: %v", err)
	}

	got := trace.String()
	if got == "" {
		t.Fatal("no trace was captured — this test would pass on any code at all")
	}
	if strings.Contains(got, secret) {
		t.Errorf("the password reached a command line:\n%s", got)
	}
	// The trace must show the work actually happening, or the check above is
	// only passing because nothing ran.
	if !strings.Contains(got, "upload") {
		t.Errorf("no staged upload in the trace — the password has no safe channel:\n%s", got)
	}
	if !strings.Contains(got, "config.toml") {
		t.Errorf("the trace does not show containerd being configured:\n%s", got)
	}
}

// The staging file is named per invocation. It used to be a fixed path while
// the comment beside it already claimed otherwise, so two runs against one
// cluster raced: UploadBytes randomises only its TEMPORARY file before
// atomically replacing the destination, so one run could read the other's
// password, install it, and shred the file before its owner read it. Found in
// review.
func TestTheStagingPathIsUniquePerRun(t *testing.T) {
	paths := map[string]bool{}
	for i := 0; i < 5; i++ {
		var trace strings.Builder
		cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}, DryRun: true}
		run := runner.New(cfg)
		run.Log = &trace
		if err := SetRegistryAuth(cfg, run, "registry.example.com", "u", "s3cret", io.Discard); err != nil {
			t.Fatalf("dry run failed: %v", err)
		}
		found := ""
		for _, f := range strings.Fields(trace.String()) {
			if strings.Contains(f, regPassStagePrefix) {
				found = strings.Trim(f, "'\"")
				break
			}
		}
		if found == "" {
			t.Fatalf("no staging path in the trace:\n%s", trace.String())
		}
		if paths[found] {
			t.Fatalf("two runs staged to the SAME path %s — concurrent runs race on it", found)
		}
		paths[found] = true
	}
}

// TestTheArgvClaimMatchesWhatIsTrue. The --reg-pass help promised the variable
// would "keep it out of argv" without qualification, but deploy still
// interpolates the resolved password into the baseline script, and that script
// becomes an ssh argv element and a remote `sudo bash -c` argv element. The
// environment variable only removes it from ckpctl's OWN command line.
//
// An overclaimed security property is worse than a missing one, because it
// stops anyone looking. This pins the wording to what the code actually does,
// so the claim can only widen when the deploy path is fixed to match. Found in
// review.
func TestTheArgvClaimMatchesWhatIsTrue(t *testing.T) {
	help, err := os.ReadFile("../../cmd/ckpctl/main.go")
	if err != nil {
		t.Fatal(err)
	}
	const claim = `or set CKP_REG_PASSWORD to keep it out of ckpctl's own argv`
	if !strings.Contains(string(help), claim) {
		t.Errorf("the --reg-pass help no longer scopes its claim to ckpctl's own argv.\n"+
			"deploy still puts the password in an ssh/sudo argv (see containerdAuthBlock), so an\n"+
			"unqualified claim is false. Widen it only when that path is staged over stdin too.\n"+
			"want to find: %q", claim)
	}

	// And the exposure must stay named at the place it happens, or the next
	// reader of that block has no way to know.
	src, err := os.ReadFile("phases.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "KNOWN EXPOSURE") {
		t.Error("containerdAuthBlock no longer documents that it puts the password in an argv")
	}
}

// TestAnAwkwardPasswordSurvivesStagingIntoTheConfig.
//
// Moving the password out of the script kept it off the process list but
// dropped the TOML escaping the inline path had. A password containing a quote
// or a backslash then closed the field early and containerd refused to parse
// its own config; one ending in a newline lost it to `$(cat)` and a DIFFERENT
// password was installed, silently. Found in review.
//
// This drives the real staging path and then reproduces what the node's shell
// does with the file, so the assertion is about the config that actually lands.
func TestAnAwkwardPasswordSurvivesStagingIntoTheConfig(t *testing.T) {
	for _, pass := range []string{
		`pa"ss`, `pa\ss`, `pa&ss#word"quote`, "tab\there", "trailing\n", `back\"slash-quote`,
	} {
		// The bytes SetRegistryAuth actually stages, captured — not recomputed
		// here. An earlier version of this test called tomlBasic itself and so
		// passed with the production call reverted to the raw password.
		var captured []byte
		restore := stageBytes
		stageBytes = func(_ *runner.Runner, _ model.Node, b []byte, _, _ string, _ bool) (runner.Result, error) {
			captured = append([]byte(nil), b...)
			return runner.Result{}, nil
		}
		cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}, DryRun: true}
		run := runner.New(cfg)
		run.Log = io.Discard
		err := SetRegistryAuth(cfg, run, "registry.example.com", "u", pass, io.Discard)
		stageBytes = restore
		if err != nil {
			t.Fatalf("password %q: dry run failed: %v", pass, err)
		}
		if captured == nil {
			t.Fatalf("password %q: nothing was staged — this test would prove nothing", pass)
		}
		staged := string(captured)

		// The script reads the file with $(cat) and expands it inside a
		// double-quoted TOML value. Parameter expansion is not re-scanned for
		// escapes, so the staged bytes reach the file verbatim.
		line := `      password = "` + staged + `"`

		// It must parse as one TOML basic string, and decode back to the
		// original password.
		got, err := decodeTOMLBasicValue(line)
		if err != nil {
			t.Errorf("password %q produced a config line TOML cannot parse: %v\n%s", pass, err, line)
			continue
		}
		if got != pass {
			t.Errorf("password %q came back as %q — the machine is given a different password "+
				"than the one supplied", pass, got)
		}
	}
}

// decodeTOMLBasicValue parses `key = "..."` the way a TOML reader would: find
// the quoted value, refuse an unescaped quote inside it, and undo the escapes.
func decodeTOMLBasicValue(line string) (string, error) {
	i := strings.Index(line, `"`)
	if i < 0 {
		return "", fmt.Errorf("no quoted value")
	}
	body := line[i+1:]
	var out strings.Builder
	for j := 0; j < len(body); j++ {
		c := body[j]
		switch c {
		case '"':
			if j != len(body)-1 {
				return "", fmt.Errorf("the value ends at column %d, before the end of the line — "+
					"an unescaped quote closed the field early", j)
			}
			return out.String(), nil
		case '\\':
			if j+1 >= len(body) {
				return "", fmt.Errorf("trailing backslash")
			}
			j++
			switch body[j] {
			case '\\':
				out.WriteByte('\\')
			case '"':
				out.WriteByte('"')
			case 'n':
				out.WriteByte('\n')
			case 'r':
				out.WriteByte('\r')
			case 't':
				out.WriteByte('\t')
			default:
				return "", fmt.Errorf("unknown escape \\%c", body[j])
			}
		case '\n', '\r', '\t':
			return "", fmt.Errorf("a raw control character in a basic string")
		default:
			out.WriteByte(c)
		}
	}
	return "", fmt.Errorf("unterminated string")
}

// The staged password file is removed whatever happened, not only when the run
// reports a failure.
//
// The script shreds it on its way through, so this is normally a no-op. It
// matters when the report is wrong: an upload or a script whose ssh response was
// lost is reported as an ERROR while the remote side already completed — so a
// 0600 password could sit on the node indefinitely with the run believing it had
// failed before writing anything. Reported in review.
func TestTheStagedPasswordIsRemovedOnEveryPath(t *testing.T) {
	// Only the paths this test can actually distinguish. A third case for "the
	// script is reported as failed" was written and then removed: the dry-run
	// runner always succeeds, so it was identical to the first and could not
	// fail. A test case that cannot fail is worse than no case, because it reads
	// as coverage.
	cases := []struct {
		name       string
		failUpload bool
		wantErr    bool
	}{
		{name: "everything succeeds", wantErr: false},
		{name: "the upload is reported as failed", failUpload: true, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var trace strings.Builder
			restore := stageBytes
			stageBytes = func(_ *runner.Runner, _ model.Node, _ []byte, path, _ string, _ bool) (runner.Result, error) {
				trace.WriteString("upload " + path + "\n")
				if tc.failUpload {
					return runner.Result{}, fmt.Errorf("ssh: connection lost")
				}
				return runner.Result{}, nil
			}
			t.Cleanup(func() { stageBytes = restore })

			cfg := &model.Config{Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}, DryRun: true}
			run := runner.New(cfg)
			run.Log = &trace
			err := SetRegistryAuth(cfg, run, "registry.example.com", "u", "s3cret", io.Discard)

			got := trace.String()
			if tc.wantErr != (err != nil) {
				t.Errorf("error = %v, want an error: %v", err, tc.wantErr)
			}
			if !strings.Contains(got, "upload "+regPassStagePrefix) {
				t.Fatalf("nothing was staged, so this test proves nothing:\n%s", got)
			}
			// The removal must be there on every path, including the one where
			// the upload was reported as failed.
			if !strings.Contains(got, "shred -u") {
				t.Errorf("the staged password was not removed — on this path it stays on the node "+
					"at 0600 while the run believes it wrote nothing:\n%s", got)
			}
		})
	}
}

// The staged password must never touch the node's disk.
//
// It was written under /etc/containerd. Staging and the script that consumes it
// are two separate ssh commands, so a ckpctl killed between them — a cancelled
// pipeline job — never runs its cleanup, and the password stayed on disk with
// nothing left to remove it. /run is tmpfs: it never reaches persistent storage
// and is gone at the next boot at the latest. Reported in review.
func TestTheStagedPasswordNeverTouchesDisk(t *testing.T) {
	if !strings.HasPrefix(regPassStagePrefix, "/run/") {
		t.Errorf("the password is staged at %s, which is on the node's disk. A run killed between "+
			"staging and the script that shreds it leaves it there for good.", regPassStagePrefix)
	}
}
