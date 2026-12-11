package cis

import (
	"strings"
	"testing"
)

// Section headings are INFO lines, but so are real controls, and kube-bench's
// own summary counts the latter ("checks INFO").
//
// Subtracting every INFO line discarded genuine results: a report with three
// checks, one of them INFO, reported "2 checks" (Rakesh review).
func TestGenuineInfoChecksAreCounted(t *testing.T) {
	report := `[INFO] 1 Control Plane Security Configuration
[INFO] 1.1 Control Plane Node Configuration Files
[PASS] 1.1.1 Ensure that the API server pod specification file permissions are set to 600
[FAIL] 1.2.5 Ensure that the --kubelet-certificate-authority argument is set
[INFO] 4.2.13 Ensure that a limit is set on pod PIDs
__CKPCTL_JOB_STATE__=complete`

	g := Gate(report, nil, "cis-1.12")
	if g.Total != 3 {
		t.Errorf("Total = %d, want 3 — two headings subtracted, three real controls kept.\n"+
			"Summary: %s", g.Total, g.Summary)
	}
	if len(g.Info) != 1 || g.Info[0].Rule != "4.2.13" {
		t.Errorf("the genuine INFO control was dropped instead of recorded: %+v", g.Info)
	}
}

// Parsed derives from Total, so subtracting real INFO controls declared an
// INFO-only report unreadable and failed the command outright.
func TestAnInfoOnlyReportIsReadable(t *testing.T) {
	report := `[INFO] 4 Worker Node Security Configuration
[INFO] 4.2.13 Ensure that a limit is set on pod PIDs`

	g := Gate(withSummary(report), nil, "cis-1.12")
	if !g.Parsed {
		t.Fatalf("a report of real INFO controls was declared unreadable: %s", g.Summary)
	}
	if err := g.Err(); err != nil {
		t.Errorf("an INFO-only report with no failures failed the command: %v", err)
	}
}

// The heading subtraction itself must survive: a report of only headings has
// read no control result and must NOT pass as a clean cluster.
func TestHeadingsOnlyIsStillUnreadable(t *testing.T) {
	g := Gate("[INFO] 1 Control Plane Security Configuration\n[INFO] 1.1 Files\n", nil, "cis-1.12")
	if g.Total != 0 {
		t.Errorf("Total = %d, want 0 — both lines are headings", g.Total)
	}
	if g.Parsed {
		t.Error("a report of nothing but section headings was declared readable")
	}
	if g.Err() == nil {
		t.Error("a report that read no control result returned success")
	}
}

// The state marker is machinery. It sat inside the printed report, so
// `__CKPCTL_JOB_STATE__=complete` reached the operator's output.
func TestJobStateMarkerIsNotShownToTheOperator(t *testing.T) {
	report := "----- summary -----\n1 checks PASS\n" + jobStateMarker + "complete"

	st, _, shown := splitJobState(report)
	if strings.Contains(shown, jobStateMarker) {
		t.Errorf("the marker is printed to the operator:\n%s", shown)
	}
	if !strings.Contains(shown, "1 checks PASS") {
		t.Errorf("stripping the marker removed real output:\n%s", shown)
	}
	// Stripping must not cost the state: that is the whole reason the marker
	// exists, and losing it would turn a failed Job into an unknown one.
	if st != "complete" {
		t.Errorf("the state was lost along with the marker: %q", st)
	}
	// A report with no marker at all must not be read as a completed Job.
	if st, _, _ := splitJobState("no marker here"); st != "unknown" {
		t.Errorf("a report carrying no marker reported state %q", st)
	}
}

// `--dry-run` connects to nothing, so there is no report and no state marker.
//
// Gating on a marker only a real Job can emit made every `cis-scan --dry-run`
// exit non-zero, breaking the flag's documented contract for this command
// alone (Copilot review). jobState has to read "unknown" from an empty trace —
// that is the input the dry-run branch exists to handle.
func TestDryRunProducesNoJobState(t *testing.T) {
	st, _, report := splitJobState("")
	if st != "unknown" {
		t.Errorf("an empty dry-run trace reported job state %q; the scan must not gate on it", st)
	}
	if report != "" {
		t.Errorf("an empty trace produced a report: %q", report)
	}
}

// Two different situations end up in Failed and they need two different
// instructions. A REFUSED waiver is already in the file — host verification put
// the finding back — so "add it to the waiver file" is advice the operator
// cannot act on, because the parser rejects a duplicate. The only ways out are
// to fix the host or to correct a waiver that claims something untrue
// (Copilot review).
func TestARefusedWaiverIsNotToldToWaiveItselfAgain(t *testing.T) {
	g := GateResult{
		Parsed: true, HasSummary: true,
		Failed: []Finding{
			{Status: "FAIL", Rule: "1.1.12", Title: "etcd data dir ownership [waiver refused: it does not hold]", Refused: true},
		},
	}

	err := g.Err()
	if err == nil {
		t.Fatal("a refused waiver does not fail the gate")
	}
	msg := err.Error()
	if strings.Contains(msg, "add each one to the waiver file") {
		t.Errorf("the operator is told to add a waiver that is already there and whose "+
			"duplicate the parser rejects:\n%s", msg)
	}
	if !strings.Contains(msg, "duplicate waiver is rejected") {
		t.Errorf("the message does not warn against the action the operator will try first:\n%s", msg)
	}
	if !strings.Contains(msg, "ARE in the deviation list") {
		t.Errorf("the message still claims this FAIL is not in the deviation list:\n%s", msg)
	}
}

// The other half: an ordinary un-waived FAIL must still be told the one thing
// it CAN do. Splitting the message must not lose it.
func TestAnUnwaivedFailIsStillToldToWaiveOrFixIt(t *testing.T) {
	g := GateResult{
		Parsed: true, HasSummary: true,
		Failed: []Finding{{Status: "FAIL", Rule: "1.2.1", Title: "anonymous-auth"}},
	}

	err := g.Err()
	if err == nil {
		t.Fatal("an unwaived FAIL does not fail the gate")
	}
	msg := err.Error()
	if !strings.Contains(msg, "not in the deviation list") {
		t.Errorf("an unwaived FAIL is no longer described as unwaived:\n%s", msg)
	}
	if !strings.Contains(msg, "add each one to the waiver file") {
		t.Errorf("the remediation for an ordinary FAIL was lost:\n%s", msg)
	}
	if strings.Contains(msg, "duplicate waiver is rejected") {
		t.Errorf("an unwaived FAIL is given the refused-waiver advice:\n%s", msg)
	}
}

// waiversFrom parses a deviation file the way the scan does, so these tests
// cannot assert on a Waivers the test itself hand-built. A rule the parser
// would refuse is not a rule the gate will ever see.
func waiversFrom(t *testing.T, src string) *Waivers {
	t.Helper()
	w, err := ParseWaivers(strings.NewReader(src), "inert.conf", "")
	if err != nil {
		t.Fatalf("fixture does not parse: %v", err)
	}
	return w
}

// A waiver that matches nothing in the report is INERT, and used to be
// invisible.
//
// It is still published in the deviation document as an expected failure, so
// the document claims a control was considered while the gate excuses nothing.
// The day that control fails for real, the scan fails and tells the operator to
// waive a rule their file already says is waived.
//
// Shape checks cannot catch it: 1.2.999 is a perfectly well-formed kube-bench
// id that no benchmark carries (Copilot review).
func TestAWaiverNoControlAnswersIsReported(t *testing.T) {
	report := `[INFO] 1 Control Plane Security Configuration
[PASS] 1.1.1 Ensure that the API server pod specification file permissions are set to 600
[FAIL] 1.2.5 Ensure that the --kubelet-certificate-authority argument is set`

	w := waiversFrom(t, `rule: 1.2.999
benchmark: cis-1.12
justification:
  a rule id no benchmark carries
`)
	g := Gate(withSummary(report), w, "cis-1.12")
	if len(g.Unmatched) != 1 || g.Unmatched[0].Rule != "1.2.999" {
		t.Fatalf("a waiver for a rule the report never mentions was not reported as inert: %+v",
			g.Unmatched)
	}
	// It must not gate. The control may genuinely not run on this node's
	// targets, and failing a scan over the deviation file is a worse error than
	// the one being fixed.
	if err := g.Err(); err == nil {
		t.Fatal("fixture should still fail on the unwaived 1.2.5")
	} else if strings.Contains(err.Error(), "1.2.999") {
		t.Errorf("an inert waiver failed the scan instead of being reported: %v", err)
	}
}

// A waiver naming a section heading matches nothing, and Gate says so.
//
// It is not refused at parse time: depth cannot tell a heading from a control.
// `1.1` is a heading, but `2.1` is a real etcd control — kube-bench numbers
// section 2 two levels deep — so any structural rule would refuse genuine
// waivers. Gate reporting it as unmatched is the honest answer available
// (Copilot suggested refusing it; the existing rule-id tests show why that
// cannot work).
func TestAWaiverForASectionHeadingIsInert(t *testing.T) {
	report := `[INFO] 1 Control Plane Security Configuration
[INFO] 1.1 Control Plane Node Configuration Files
[PASS] 1.1.1 Ensure that the API server pod specification file permissions are set to 600`

	w := waiversFrom(t, `rule: 1.1
benchmark: cis-1.12
justification:
  a heading, not a control
`)
	g := Gate(withSummary(report), w, "cis-1.12")
	if len(g.Unmatched) != 1 || g.Unmatched[0].Rule != "1.1" {
		t.Fatalf("a waiver naming a section heading was treated as matched: %+v", g.Unmatched)
	}
}

// The control that keeps the rule from being merely strict.
//
// A waiver for a control that now PASSES is doing its job — the deviation was
// written, the cluster was fixed, and the entry is kept until someone re-reads
// it. Reporting that as inert would train the operator to ignore the line.
//
// 2.1 is here deliberately: etcd controls in kube-bench are two-level ids, so a
// depth rule that called everything shallower than 1.1.1 a heading would call a
// real etcd control inert. Verified against kube-bench's own cfg, where
// cfg/cis-1.11/etcd.yaml carries checks 2.1 through 2.7.
func TestAWaiverForAControlThatRanIsNotInert(t *testing.T) {
	report := `[INFO] 2 Etcd Node Configuration
[PASS] 1.1.12 Ensure that the etcd data directory ownership is set to etcd:etcd
[PASS] 2.1 Ensure that the --cert-file and --key-file arguments are set as appropriate
[WARN] 4.2.6 Ensure that the --make-iptables-util-chains argument is set to true`

	w := waiversFrom(t, `rule: 1.1.12
benchmark: cis-1.12
justification:
  passes now, kept until re-read
---
rule: 2.1
benchmark: cis-1.12
justification:
  a real etcd control, two levels deep
---
rule: 4.2.6
benchmark: cis-1.12
justification:
  reported WARN, which is not gated but is still a result
`)
	g := Gate(withSummary(report), w, "cis-1.12")
	if len(g.Unmatched) != 0 {
		t.Errorf("waivers for controls the scan actually ran were reported as inert: %+v",
			g.Unmatched)
	}
}

// A waiver for another revision is out of scope, not inert. Carrying one rule
// under several benchmarks is how a deviation is moved forward once someone has
// re-read it, and the deviation document already counts those separately.
func TestAWaiverForAnotherBenchmarkIsNotCalledInert(t *testing.T) {
	report := "[PASS] 1.1.1 Ensure that the API server pod specification file permissions are set to 600"

	w := waiversFrom(t, `rule: 1.2.5
benchmark: cis-1.9
justification:
  scoped to the older revision
`)
	g := Gate(withSummary(report), w, "cis-1.12")
	if len(g.Unmatched) != 0 {
		t.Errorf("an out-of-scope waiver was reported as inert: %+v", g.Unmatched)
	}
}
