package cis

import (
	"os"
	"strings"
	"testing"
)

// A waiver that claims the scanner is wrong is making a claim about the host,
// and the host can be asked. These tests hold that machinery to the case that
// produced it: the shipped 1.1.12 waiver said /var/lib/etcd IS etcd:etcd and
// only looks wrong from inside kube-bench's container — which stopped being
// true the moment a restore reset the directory to root:root, at which point
// the waiver covered a real regression (Copilot review).

func waivedEtcdReport() string {
	return withSummary("[PASS] 1.1.1 fine\n[FAIL] 1.1.12 Ensure that the etcd data directory ownership is set to etcd:etcd\n")
}

func etcdWaiver(t *testing.T, verify string) *Waivers {
	t.Helper()
	src := "rule: 1.1.12\nbenchmark: cis-1.12\n"
	if verify != "" {
		src += "verify: " + verify + "\n"
	}
	src += "justification:\n  the uid is right, the scanner cannot resolve the name\n"
	w, err := ParseWaivers(strings.NewReader(src), "test.conf", "")
	if err != nil {
		t.Fatalf("fixture waiver did not parse: %v", err)
	}
	return w
}

// The regression the finding is about: root:root on the host, so the control
// fails for a reason the waiver does not describe, and must gate.
func TestAWaiverDoesNotCoverAnOwnershipRegression(t *testing.T) {
	w := etcdWaiver(t, CheckEtcdDataDirOwnership)
	g := Gate(waivedEtcdReport(), w, "cis-1.12")
	if len(g.Waived) != 1 {
		t.Fatalf("fixture does not reproduce the problem: 1.1.12 was not waived to begin with (%+v)", g.Waived)
	}

	g, notes := ApplyHostVerification(g, w, "cis-1.12", map[string][]HostCheckResult{
		CheckEtcdDataDirOwnership: {ParseEtcdOwnership(etcdOwnershipMarker + " dir=0:0 etcd=998:999")},
	})

	if len(g.Waived) != 0 {
		t.Error("a waiver written for a scanner false positive went on covering a real ownership failure")
	}
	if len(g.Failed) != 1 || g.Failed[0].Rule != "1.1.12" {
		t.Fatalf("the refused waiver did not become a failure: %+v", g.Failed)
	}
	if !strings.Contains(g.Failed[0].Title, "0:0") {
		t.Errorf("the failure does not say what was actually found, so it reads like the "+
			"false positive the waiver describes: %q", g.Failed[0].Title)
	}
	if err := g.Err(); err == nil {
		t.Error("the scan passed with an unwaived FAIL in it")
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "REFUSED") {
		t.Errorf("nothing told the operator the waiver had been refused: %+v", notes)
	}
}

// The case the waiver was actually written for still works: the host is right,
// only kube-bench's container cannot name the uid.
func TestAWaiverHoldsWhenTheHostBacksItUp(t *testing.T) {
	w := etcdWaiver(t, CheckEtcdDataDirOwnership)
	g := Gate(waivedEtcdReport(), w, "cis-1.12")
	g, notes := ApplyHostVerification(g, w, "cis-1.12", map[string][]HostCheckResult{
		CheckEtcdDataDirOwnership: {ParseEtcdOwnership(etcdOwnershipMarker + " dir=998:999 etcd=998:999")},
	})
	if len(g.Waived) != 1 || len(g.Failed) != 0 {
		t.Fatalf("a confirmed waiver was refused: waived=%+v failed=%+v", g.Waived, g.Failed)
	}
	if err := g.Err(); err != nil {
		t.Errorf("a cluster whose only FAIL is a confirmed deviation failed the scan: %v", err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "verified") {
		t.Errorf("the confirmation was not reported, so an auditor cannot see it happened: %+v", notes)
	}
}

// One bad master is enough. The waiver's justification claims the directory is
// correct on all of them, so a single one that disagrees falsifies it.
func TestOneMasterIsEnoughToRefuseTheWaiver(t *testing.T) {
	w := etcdWaiver(t, CheckEtcdDataDirOwnership)
	g := Gate(waivedEtcdReport(), w, "cis-1.12")
	good := ParseEtcdOwnership(etcdOwnershipMarker + " dir=998:999 etcd=998:999")
	good.Node = "m1"
	bad := ParseEtcdOwnership(etcdOwnershipMarker + " dir=0:0 etcd=998:999")
	bad.Node = "m3"

	g, _ = ApplyHostVerification(g, w, "cis-1.12", map[string][]HostCheckResult{
		CheckEtcdDataDirOwnership: {good, good, bad},
	})
	if len(g.Failed) != 1 {
		t.Fatal("two correct masters outvoted the one that was wrong")
	}
	if !strings.Contains(g.Failed[0].Title, "m3") {
		t.Errorf("the failure does not name the master that is wrong: %q", g.Failed[0].Title)
	}
}

// A check that was demanded and produced nothing is not a pass. An unreachable
// node is exactly how a waiver would otherwise keep covering a regression on it.
func TestAnUnconfirmedClaimIsRefused(t *testing.T) {
	w := etcdWaiver(t, CheckEtcdDataDirOwnership)
	g := Gate(waivedEtcdReport(), w, "cis-1.12")
	g, _ = ApplyHostVerification(g, w, "cis-1.12", map[string][]HostCheckResult{})
	if len(g.Failed) != 1 {
		t.Fatal("a waiver whose claim was never confirmed was applied anyway")
	}
	if !strings.Contains(g.Failed[0].Title, "unconfirmed") {
		t.Errorf("the failure does not say the claim went unchecked: %q", g.Failed[0].Title)
	}
}

// A waiver that names no check is untouched. Most deviations are judgements
// about a design, not claims about a file, and there is nothing to probe.
func TestAWaiverWithoutAHostClaimIsLeftAlone(t *testing.T) {
	w := etcdWaiver(t, "")
	g := Gate(waivedEtcdReport(), w, "cis-1.12")
	g, notes := ApplyHostVerification(g, w, "cis-1.12", nil)
	if len(g.Waived) != 1 || len(g.Failed) != 0 {
		t.Fatalf("a waiver that claims nothing about the host was refused: waived=%+v failed=%+v", g.Waived, g.Failed)
	}
	if len(notes) != 0 {
		t.Errorf("a waiver with nothing to verify produced verification output: %+v", notes)
	}
}

// The summary is re-stated after a refusal, or the header keeps reporting the
// waived count from before the check and contradicts the failure below it.
func TestTheSummaryFollowsARefusedWaiver(t *testing.T) {
	w := etcdWaiver(t, CheckEtcdDataDirOwnership)
	g := Gate(waivedEtcdReport(), w, "cis-1.12")
	g, _ = ApplyHostVerification(g, w, "cis-1.12", map[string][]HostCheckResult{
		CheckEtcdDataDirOwnership: {ParseEtcdOwnership(etcdOwnershipMarker + " dir=0:0 etcd=998:999")},
	})
	if !strings.Contains(g.Summary, "1 unwaived FAIL") || !strings.Contains(g.Summary, "0 waived") {
		t.Errorf("the summary still describes the gate as it was before the waiver was "+
			"refused: %q", g.Summary)
	}
}

// Every answer that is not the specific positive one is a refusal.
func TestOnlyAMatchingNumericOwnerConfirmsTheClaim(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want bool
	}{
		{"owner matches etcd", etcdOwnershipMarker + " dir=998:999 etcd=998:999", true},
		{"root owned after a restore", etcdOwnershipMarker + " dir=0:0 etcd=998:999", false},
		{"group differs only", etcdOwnershipMarker + " dir=998:0 etcd=998:999", false},
		{"no etcd user on the host", etcdOwnershipMarker + " dir=0:0 etcd=none:none", false},
		{"owner unreadable", etcdOwnershipMarker + " dir=unreadable etcd=998:999", false},
		{"data directory absent", etcdOwnershipMarker + " absent", false},
		{"probe said nothing", "sudo: a password is required\n", false},
		{"unrecognised answer", etcdOwnershipMarker + " something else entirely", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ParseEtcdOwnership(c.out)
			if got.OK != c.want {
				t.Errorf("OK = %v, want %v (detail: %s)", got.OK, c.want, got.Detail)
			}
			if got.Detail == "" {
				t.Error("no detail, so the operator is told the waiver was refused but not why")
			}
		})
	}
}

// Names are compared nowhere. Resolving uid 998 to a name is the comparison
// kube-bench already gets wrong from inside its container; doing it again here
// would reproduce the false positive this waiver exists to describe.
func TestTheProbeComparesNumericIdsOnly(t *testing.T) {
	s := etcdOwnershipProbeScript()
	if strings.Contains(s, "%U") || strings.Contains(s, "%G") {
		t.Error("the probe reads the owner by NAME — that is the lookup that fails inside " +
			"kube-bench's container, and repeating it here would confirm the false positive " +
			"instead of testing the claim")
	}
	if n := strings.Count(s, "%u:%g"); n != 2 {
		t.Errorf("found %d numeric stat forms, want 2 (GNU and BSD): a fallback that reads "+
			"names would answer differently depending on which stat the host has", n)
	}
	if !strings.Contains(s, "id -u etcd") || !strings.Contains(s, "getent group etcd") {
		t.Error("the probe does not resolve etcd's own numeric ids, so it has nothing to " +
			"compare the directory against")
	}
	if !strings.Contains(s, "stat -L") {
		t.Error("the probe does not dereference, so a /var/lib/etcd that is a symlink to a " +
			"dedicated disk reports the link's ownership instead of the directory's")
	}
}

// A waiver may only name a check ckpctl actually performs. A `verify:` nothing
// carries out is worse than none: the file reads as though the claim were being
// checked, and an auditor reading it would believe that.
func TestAWaiverCannotNameACheckThatDoesNotExist(t *testing.T) {
	_, err := ParseWaivers(strings.NewReader(
		"rule: 1.1.12\nbenchmark: cis-1.12\nverify: wishful-thinking\njustification:\n  a reason\n"), "test.conf", "")
	if err == nil {
		t.Fatal("a waiver naming a check that does not exist was accepted")
	}
	if !strings.Contains(err.Error(), "wishful-thinking") {
		t.Errorf("the error does not name the offending check: %v", err)
	}
}

// The shipped file must actually demand the check, or all of the above is
// machinery that nothing switches on.
func TestTheShippedEtcdWaiverIsHostVerified(t *testing.T) {
	f, err := os.Open("../../examples/cis-waivers.conf")
	if err != nil {
		t.Fatalf("the shipped deviation list is missing or unreadable: %v", err)
	}
	defer f.Close()
	w, err := ParseWaivers(f, "examples/cis-waivers.conf", "")
	if err != nil {
		t.Fatalf("the shipped deviation list does not parse: %v", err)
	}
	if got := w.VerifyFor("1.1.12", "cis-1.12"); got != CheckEtcdDataDirOwnership {
		t.Errorf("the shipped 1.1.12 waiver asks for %q, want %q — it claims the directory "+
			"IS etcd-owned, and nothing would be checking that",
			got, CheckEtcdDataDirOwnership)
	}
}

// Scan must actually run the checks, or every test above exercises machinery
// that nothing switches on. Read from the source for the reason the other
// scan-level assertions are: Scan needs a cluster to reach, so the wiring is
// the one part of this that cannot be driven directly.
func TestScanVerifiesWaiversBeforeReportingThem(t *testing.T) {
	src, err := os.ReadFile("scan.go")
	if err != nil {
		t.Fatalf("cannot read scan.go: %v", err)
	}
	s := string(src)
	if !strings.Contains(s, "ApplyHostVerification(") || !strings.Contains(s, "runHostChecks(") {
		t.Fatal("Scan never verifies the waivers it applies, so a waiver's claim about the " +
			"host is taken on trust")
	}
	apply := strings.Index(s, "ApplyHostVerification(")
	listing := strings.Index(s, `"  waived  %-10s %s\n"`)
	outcome := strings.Index(s, "GateOutcome(")
	if listing < 0 || apply > listing {
		t.Error("the waived list is printed before the waivers are checked, so a refused " +
			"waiver is reported as waived and then fails underneath it")
	}
	if outcome < 0 || apply > outcome {
		t.Error("the gate is settled before the waivers are checked, so a refused waiver " +
			"cannot affect the command's result")
	}
}

// The wiring, not the flag. Err's advice is chosen by Finding.Refused, and a
// test that sets that field by hand proves only that Err reads it — it says
// nothing about whether anything ever sets it. This drives the real path:
// Gate waives the finding, host verification refuses the waiver, and the error
// the operator is handed must not tell them to add a waiver that is already in
// the file and whose duplicate the parser rejects.
func TestTheAdviceForARefusedWaiverSurvivesTheWholePath(t *testing.T) {
	w := etcdWaiver(t, CheckEtcdDataDirOwnership)
	g := Gate(waivedEtcdReport(), w, "cis-1.12")
	g, _ = ApplyHostVerification(g, w, "cis-1.12", map[string][]HostCheckResult{
		CheckEtcdDataDirOwnership: {ParseEtcdOwnership(etcdOwnershipMarker + " dir=0:0 etcd=998:999")},
	})

	if len(g.Failed) != 1 {
		t.Fatalf("fixture does not reproduce the problem: %+v", g.Failed)
	}
	if !g.Failed[0].Refused {
		t.Fatal("host verification put the finding back into Failed without marking it refused, " +
			"so Err cannot tell it apart from a FAIL that was never waived")
	}

	err := g.Err()
	if err == nil {
		t.Fatal("a refused waiver does not fail the gate")
	}
	if strings.Contains(err.Error(), "add each one to the waiver file") {
		t.Errorf("the operator is told to add a waiver that is already there:\n%v", err)
	}
	if !strings.Contains(err.Error(), "duplicate waiver is rejected") {
		t.Errorf("the message does not warn against the action the operator will try first:\n%v", err)
	}
}
