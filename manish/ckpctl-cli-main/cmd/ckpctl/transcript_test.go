package main

import (
	"os"
	"strings"
	"testing"
)

// TestEveryNodeMutatingCommandGetsATranscript.
//
// A run log is what makes a field failure diagnosable and manually recoverable
// without rerunning anything, so the rule is: if a command changes the nodes, it
// gets one. registry-auth and registry-mirror rewrite configuration on EVERY
// node — and registry-auth restarts containerd to make it take effect — but were
// left out of the switch, so a partial failure across a multi-node cluster left
// nothing saying which nodes were done. Found in review.
//
// A source scan: the switch runs before flag parsing in main, so it cannot be
// exercised from a test.
func TestEveryNodeMutatingCommandGetsATranscript(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	at := strings.Index(body, "var finishRunLog func(error)")
	if at < 0 {
		t.Fatal("the run-log switch is gone")
	}
	sw := body[at:]
	if end := strings.Index(sw, "\n\tvar err error"); end > 0 {
		sw = sw[:end]
	}
	for _, cmd := range []string{
		"deploy", "bundle", "addon", "node", "uninstall", "mirror", "velero",
		"registry-auth", "registry-mirror", "platform", "cluster-backup", "upgrade",
		// `cis approve-kubelet-certs` signs certificates for kubelets. It was
		// added without a transcript even though its own source comment says
		// main() wraps it in one — so a run that approved two nodes and then
		// lost the master left nothing saying which certificates now exist.
		"cis",
	} {
		if !strings.Contains(sw, `"`+cmd+`"`) {
			t.Errorf("%q changes the cluster but gets no run transcript, so a partial failure "+
				"in the field leaves nothing to diagnose it with", cmd)
		}
	}
}

// TestPlatformUsageListsEverySubcommand: the error for a typo has to name every
// valid choice, or it sends the reader looking for a subcommand that exists.
func TestPlatformUsageListsEverySubcommand(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	at := strings.Index(body, "unknown `platform` subcommand")
	if at < 0 {
		t.Fatal("the platform usage error is gone")
	}
	line := body[at : at+220]
	for _, sub := range []string{"bootstrap", "upgrade", "status", "preflight", "uninstall"} {
		if !strings.Contains(line, sub) {
			t.Errorf("the `platform` usage error omits %q, so a typo reports an incomplete list "+
				"of valid choices", sub)
		}
	}
}

// TestNodeMutatingCommandsLogToTheTranscriptStream.
//
// teeRunLog replaces os.Stderr with a pipe, so ONLY stderr reaches the run log.
// registry-auth and registry-mirror passed os.Stdout as their log writer, so
// adding them to the transcript switch changed nothing: their per-node progress
// still bypassed the file. The transcript existed and was empty, which is worse
// than not having one — a partial multi-node failure looked recorded and was
// not. Found in review.
func TestNodeMutatingCommandsLogToTheTranscriptStream(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	for _, call := range []string{"deploy.SetRegistryAuth(", "deploy.SetRegistryMirror("} {
		at := strings.Index(body, call)
		if at < 0 {
			t.Errorf("%s not found", call)
			continue
		}
		end := strings.Index(body[at:], ")\n")
		if end < 0 {
			t.Errorf("%s: cannot find the end of the call", call)
			continue
		}
		args := body[at : at+end]
		if strings.Contains(args, "os.Stdout") {
			t.Errorf("%s writes progress to os.Stdout, which teeRunLog does not capture — "+
				"the run transcript for this command records nothing", call)
		}
		if !strings.Contains(args, "os.Stderr") {
			t.Errorf("%s does not write to os.Stderr, so its output misses the run transcript", call)
		}
	}
}

// TestCredentialsHaveANonArgvPath.
//
// A password in argv is visible to every local user through `ps` for as long as
// the command runs, and stays in the shell history of whoever typed it. ckpctl
// already had CKP_SSH_PASSWORD for exactly this, and CKP_ADMIN_PASSWORD was
// added alongside it — but the registry password had no way out, so the
// documentation ended up recommending the flag it warns about elsewhere. Found
// in review.
func TestCredentialsHaveANonArgvPath(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	for _, env := range []string{"CKP_SSH_PASSWORD", "CKP_ADMIN_PASSWORD", "CKP_REGISTRY_PASSWORD"} {
		if !strings.Contains(body, `os.Getenv("`+env+`")`) {
			t.Errorf("%s is not read, so that credential can only be given on the command line", env)
		}
	}
	// The fallback has to run before the value is used, and "used" means inside
	// cmdPlatform: `Pass: regPass` appears in several other commands earlier in
	// the file, so an unscoped search compares positions across functions and
	// says nothing. The first version of this test did exactly that.
	fn := body[strings.Index(body, "func cmdPlatform("):]
	get := strings.Index(fn, `os.Getenv("CKP_REGISTRY_PASSWORD")`)
	use := strings.Index(fn, "Pass: regPass")
	if get < 0 {
		t.Fatal("cmdPlatform never falls back to CKP_REGISTRY_PASSWORD")
	}
	if use < 0 || get > use {
		t.Error("CKP_REGISTRY_PASSWORD is read after regPass is already used, so it has no effect")
	}
	// And the flag help must point at it, or nobody discovers it.
	if !strings.Contains(body, "or set CKP_REGISTRY_PASSWORD to keep it out of argv") {
		t.Error("--registry-password does not mention the environment alternative")
	}
}
