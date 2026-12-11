package main

import (
	"os"
	"strings"
	"testing"
)

// The README tells operators to run `ckpctl cis approve-kubelet-certs` when a
// rotated serving certificate leaves a CSR pending. A documented command that
// does not exist is worse than no documentation, so this pins that it is
// dispatched and that a typo is rejected rather than silently ignored.
func TestCISSubcommandIsDispatched(t *testing.T) {
	if err := cmdCIS(nil); err == nil || !strings.Contains(err.Error(), "approve-kubelet-certs") {
		t.Errorf("bare `cis` does not name its subcommand: %v", err)
	}
	err := cmdCIS([]string{"aprove-kubelet-certs"}) // deliberate typo
	if err == nil {
		t.Fatal("an unknown cis subcommand was accepted")
	}
	if !strings.Contains(err.Error(), "approve-kubelet-certs") {
		t.Errorf("the error does not name what is available: %v", err)
	}
}

// `ckpctl upgrade` MUST keep its state path.
//
// An edit meant for the day-2 certificate command landed on the upgrade's
// deploy.New instead, blanking its state path. That silently disables
// checkpointing: loadState("") starts blank, every saveState is a no-op, a
// paused or failed upgrade cannot resume, per-node progress is lost, and a
// completed upgrade is never written to history while finishUpgrade still
// reports it as recorded (Copilot review).
//
// Asserted on the source because driving cmdUpgrade needs a live cluster.
func TestUpgradeKeepsItsDeployStatePath(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)

	i := strings.Index(s, "func cmdUpgrade(")
	if i < 0 {
		t.Fatal("cannot find cmdUpgrade")
	}
	// The Deployer this command builds, up to the Upgrade call.
	end := strings.Index(s[i:], "d.Upgrade(")
	if end < 0 {
		t.Fatal("cannot find the Upgrade call in cmdUpgrade")
	}
	body := s[i : i+end]

	if strings.Contains(body, `deploy.New(cfg, run, "", `) {
		t.Error("cmdUpgrade builds its Deployer with an EMPTY state path, so checkpointing, " +
			"resume and upgrade history are all silently disabled")
	}
	if !strings.Contains(body, `deploy.New(cfg, run, "ckpctl-state.json"`) {
		t.Error("cmdUpgrade no longer passes the deploy state file it requires")
	}
}

// And the day-2 certificate command is the one that should NOT open it.
func TestApproveKubeletCertsDoesNotOpenTheDeployState(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)

	i := strings.Index(s, "func cmdCISApproveKubeletCerts(")
	if i < 0 {
		t.Fatal("cannot find cmdCISApproveKubeletCerts")
	}
	body := s[i:]
	if end := strings.Index(body, "\nfunc "); end > 0 {
		body = body[:end]
	}
	if !strings.Contains(body, `deploy.New(cfg, run, "", `) {
		t.Error("the certificate command opens a deploy state it reads nothing from, so an " +
			"unrelated malformed ckpctl-state.json fails it before it contacts the cluster")
	}
}

// The certificate command is a RECOVERY command: it exists for a cluster that
// is already degraded, and it contacts exactly one node — cfg.Masters[0].
//
// Bootstrapping the whole inventory first made an unrelated unreachable node a
// precondition for reaching a healthy master. With a persisted key that already
// works on the master, a down worker and --ssh-password, EnsureKeyAuth treated
// that worker as the only node needing installation and returned an all-failed
// error, so the command never ran (Copilot review).
//
// Asserted on the source, like its neighbours above, because driving the
// command needs a live cluster.
func TestApproveKubeletCertsBootstrapsOnlyTheMasterItContacts(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)

	i := strings.Index(s, "func cmdCISApproveKubeletCerts(")
	if i < 0 {
		t.Fatal("cannot find cmdCISApproveKubeletCerts")
	}
	body := s[i:]
	if end := strings.Index(body, "\nfunc "); end > 0 {
		body = body[:end]
	}
	if strings.Contains(body, "EnsureKeyAuth(cfg.AllNodes())") {
		t.Error("the certificate command bootstraps every node in the inventory, so one " +
			"unreachable worker stops it reaching the healthy master it actually runs on")
	}
	if !strings.Contains(body, "EnsureKeyAuth([]model.Node{boot})") {
		t.Error("the certificate command no longer scopes its key bootstrap to the single " +
			"master it contacts")
	}
	// And it must still RUN on that same node, rather than bootstrapping one
	// and contacting another.
	if !strings.Contains(body, "ApproveKubeletServingCSRs(boot)") {
		t.Error("the node the key bootstrap targets is not the node the approval runs on")
	}
}
