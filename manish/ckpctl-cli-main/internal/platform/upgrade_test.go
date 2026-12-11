package platform

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestUpgradeConfiguresTheOperator: `platform upgrade` accepts --pvo-image and
// --plain-http. It used to go straight from the trust root to
// applyPlatformVersion, so both were silently ignored — an upgrade left the OLD
// operator image reconciling the NEW payload, and --plain-http never reached the
// operator that does the pulling. Accepting a flag and discarding it is worse
// than rejecting it, because nothing tells the operator.
func TestUpgradeConfiguresTheOperator(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	up := body[strings.Index(body, "func Upgrade("):]
	if end := strings.Index(up, "\nfunc "); end > 0 {
		up = up[:end]
	}
	up = stripGoComments(up)
	if !strings.Contains(up, "configurePVO(") {
		t.Error("Upgrade must call configurePVO, or --pvo-image and --plain-http are accepted and ignored")
	}
	// And it must happen before the new spec is applied, so the operator that
	// reconciles it is the one this run intended.
	cfg := strings.Index(up, "configurePVO(")
	apply := strings.Index(up, "applyPlatformVersion(")
	if cfg < 0 || apply < 0 || cfg > apply {
		t.Error("configurePVO must run before applyPlatformVersion on an upgrade")
	}
	// configurePVO seeds the registry credential, immediately after it has
	// validated the image and before it changes anything. Upgrade must not do it
	// separately: two call sites means two chances to get the order wrong, and
	// this order took four review rounds to arrive at.
	if strings.Count(up, "seedPVORegistryCredential(") > 0 {
		t.Error("Upgrade should not seed the registry credential separately — configurePVO does " +
			"it, after validating the image and before any wait")
	}
}

// TestSchedulableNodeCheckRejectsUnusableNodes drives the real awk filter from
// the generated command against every node state, rather than asserting the
// query's text. The original check listed node names and nothing else, so it
// passed for a cluster whose only node was NotReady, cordoned, or still
// carrying the control-plane NoSchedule taint — preflight went green and the
// platform's pods then sat Pending.
func TestSchedulableNodeCheckRejectsUnusableNodes(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	i := strings.Index(body, `check("schedulable node"`)
	if i < 0 {
		t.Fatal("cannot find the schedulable-node check")
	}
	seg := body[i : i+900]
	j := strings.Index(seg, "awk -F")
	if j < 0 {
		t.Fatal("the schedulable-node check no longer filters with awk — is it back to listing every node?")
	}
	// Recover the awk program from the source so the test cannot drift from it.
	// It is the SECOND single-quoted string after "awk -F" — the first is the
	// field separator.
	rest := seg[j:]
	q1 := strings.Index(rest, "'")
	rest = rest[q1+1:]
	rest = rest[strings.Index(rest, "'")+1:] // past the -F argument
	q2 := strings.Index(rest, "'")
	rest = rest[q2+1:]
	prog := rest[:strings.Index(rest, "'")]
	prog = strings.ReplaceAll(prog, `\t`, "\t")
	if !strings.Contains(prog, "$3") {
		t.Fatalf("did not recover the awk program from source, got %q", prog)
	}

	// name \t unschedulable \t Ready \t taint-effects
	cases := []struct {
		name   string
		rows   string
		usable bool
	}{
		{"ready, schedulable, untainted", "w1\t\tTrue\t\n", true},
		{"PreferNoSchedule only is usable", "w1\t\tTrue\tPreferNoSchedule,\n", true},
		{"NoSchedule taint", "m1\t\tTrue\tNoSchedule,\n", false},
		{"NoExecute taint", "m1\t\tTrue\tNoExecute,\n", false},
		{"PreferNoSchedule and NoSchedule", "m1\t\tTrue\tPreferNoSchedule,NoSchedule,\n", false},
		{"cordoned", "w1\ttrue\tTrue\t\n", false},
		{"NotReady", "w1\t\tFalse\t\n", false},
		{"tainted master plus good worker", "m1\t\tTrue\tNoSchedule,\nw1\t\tTrue\t\n", true},
	}
	for _, c := range cases {
		cmd := exec.Command("awk", "-F", "\t", prog)
		cmd.Stdin = strings.NewReader(c.rows)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: awk failed: %v", c.name, err)
		}
		got := strings.TrimSpace(string(out)) != ""
		if got != c.usable {
			t.Errorf("%s: filter says usable=%v, want %v (output %q)", c.name, got, c.usable, out)
		}
	}
}

// TestPlainHTTPIsUnsetWhenNotAsked: the absence of --plain-http has to mean
// something.
//
// configurePVO only ever SET CKP_PVO_REGISTRY_PLAIN_HTTP=true, with no else. So
// a cluster bootstrapped against a build-host registry on :5000 kept that
// variable through every later upgrade: the operator went on offering plain HTTP
// first against a registry now reached over TLS, and dropping the flag quietly
// changed nothing. Found in review.
func TestPlainHTTPIsUnsetWhenNotAsked(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	fn := body[strings.Index(body, "func configurePVO("):]
	if end := strings.Index(fn, "\nfunc applyPlatformVersion"); end > 0 {
		fn = fn[:end]
	}
	// The trailing "-" is kubectl's syntax for removing a variable, and it exits
	// 0 when there was none — checked with `kubectl set env --local`, which
	// matters because configurePVO runs under set -e.
	if !strings.Contains(fn, "CKP_PVO_REGISTRY_PLAIN_HTTP-") {
		t.Error("configurePVO never unsets CKP_PVO_REGISTRY_PLAIN_HTTP, so a cluster keeps " +
			"plain HTTP forever once it has been bootstrapped with --plain-http")
	}
	if !strings.Contains(fn, "CKP_PVO_REGISTRY_PLAIN_HTTP=true") {
		t.Error("configurePVO no longer honours --plain-http at all")
	}
}

// TestHardwareVirtIsNotReportedAbsentWhenItWasNeverChecked.
//
// HasHardwareVirt looks for /dev/kvm over ssh, node by node, so it needs a node
// inventory. Kubeconfig-only mode has none — that is its entire purpose, a
// runner that reaches the API but not the machines — and checking zero nodes
// returns false. Preflight then printed "no node exposes /dev/kvm", in the same
// words it uses for a real measurement, about a cluster it had never looked at.
//
// An unverified negative stated as a finding is worse than no finding: it tells
// an operator to go fix hardware that may be perfectly fine.
func TestHardwareVirtIsNotReportedAbsentWhenItWasNeverChecked(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	fn := body[strings.Index(body, "func Preflight("):]
	if end := strings.Index(fn, "\nfunc Wait("); end > 0 {
		fn = fn[:end]
	}
	at := strings.Index(fn, "HasHardwareVirt(")
	if at < 0 {
		t.Fatal("Preflight no longer checks hardware virtualisation at all")
	}
	// The empty-inventory case has to be handled, and before the call is trusted.
	guard := strings.Index(fn, "len(cfg.AllNodes()) == 0")
	if guard < 0 || guard > at {
		t.Error("Preflight reports on hardware virtualisation without first establishing that " +
			"there are nodes to check — with a kubeconfig and no cluster config it warns that " +
			"hardware is absent having looked at nothing")
	}
	if !strings.Contains(fn, "not checked") {
		t.Error("the no-inventory case must say it was not checked, not report a result")
	}
}
