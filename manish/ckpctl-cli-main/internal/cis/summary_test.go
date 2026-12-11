package cis

import (
	"fmt"
	"strings"
	"testing"
)

// Reading the report is not the same as understanding it.
//
// Parsed only ever proved that at least ONE line matched. A kube-bench whose
// FAIL lines changed shape while its PASS lines stayed put would hand the gate
// a report it called readable, containing no failures, and the command would
// exit 0 over controls it never assessed. kube-bench states its own tally, so
// these tests hold the parse against it.

// summaryBlock renders one of kube-bench's tallies:
//
//	== Summary total ==
//	67 checks PASS
//	11 checks FAIL
//	45 checks WARN
//	0 checks INFO
func summaryBlock(target string, c Counts) string {
	return fmt.Sprintf("\n== Summary %s ==\n%d checks PASS\n%d checks FAIL\n%d checks WARN\n%d checks INFO\n",
		target, c.Pass, c.Fail, c.Warn, c.Info)
}

// withSummary appends the total kube-bench would have printed for a report.
//
// Derived from the same header rule the gate applies, deliberately: these are
// fixtures for tests about something else, and a hand-written tally in each
// would be one more thing to update every time such a fixture gains a line.
// The tests below that actually exercise the cross-check state their tallies
// literally, so the check is never confirmed against a tally it computed for
// itself.
func withSummary(report string) string {
	var c Counts
	for _, f := range ParseFindings(report) {
		switch f.Status {
		case "PASS":
			c.Pass++
		case "FAIL":
			c.Fail++
		case "WARN":
			c.Warn++
		case "INFO":
			if !isSectionHeader(f.Rule) {
				c.Info++
			}
		}
	}
	return report + summaryBlock("total", c)
}

// The finding itself: FAIL lines the parser no longer recognises, PASS lines it
// still does. Every earlier guard is satisfied — the report is non-empty, lines
// matched, Total is positive, and there is not one unwaived FAIL to gate on.
// Only the tally shows that a control went missing.
func TestAFailLineTheParserMissesCannotPassTheGate(t *testing.T) {
	report := `[PASS] 1.1.1 Ensure that the API server pod file permissions are set to 600
[PASS] 1.1.2 Ensure that the API server pod file ownership is set to root:root
FAIL 1.2.1 Ensure that the --anonymous-auth argument is set to false
` + summaryBlock("total", Counts{Pass: 2, Fail: 1})

	g := Gate(report, nil, "cis-1.12")

	// Establish that the reformatted line really did go unread, or the rest of
	// this test would be asserting against a report that never had the problem.
	if len(g.Failed) != 0 || g.Observed.Fail != 0 {
		t.Fatalf("fixture does not reproduce the problem: the FAIL line was parsed after all (%+v)", g.Observed)
	}
	if !g.Parsed {
		t.Fatalf("fixture does not reproduce the problem: the report was already refused as unreadable")
	}

	err := g.Err()
	if err == nil {
		t.Fatal("a report that dropped a FAIL passed the gate: the command would have " +
			"reported a clean cluster over a control it never read")
	}
	if !strings.Contains(err.Error(), "1 FAIL") {
		t.Errorf("the error does not state what kube-bench counted, so nobody can tell "+
			"what was missed: %v", err)
	}
}

// The mismatch must be refused AHEAD of --report-only, for the same reason an
// unreadable report is: --report-only exempts unwaived FAILs, which is a
// judgement about a cluster that was measured. A report whose results were not
// all understood was not measured, so there is nothing to be report-only about.
func TestReportOnlyDoesNotExemptATallyMismatch(t *testing.T) {
	report := "[PASS] 1.1.1 fine\n" + summaryBlock("total", Counts{Pass: 1, Fail: 2})
	g := Gate(report, nil, "cis-1.12")

	note, err := GateOutcome(g, true)
	if err == nil {
		t.Fatal("--report-only swallowed a report whose results did not add up")
	}
	if note != "" {
		t.Errorf("a refused report printed a report-only note as though it had been gated: %q", note)
	}
}

// No tally at all is not a pass. A tally that is absent cannot be matched, and
// a Job log truncated part-way through looks exactly like this: a run of
// plausible check lines, ending early, with the totals never printed.
func TestAReportWithoutATallyIsRefused(t *testing.T) {
	g := Gate("[PASS] 1.1.1 fine\n[FAIL] 1.2.9 EventRateLimit\n", nil, "cis-1.12")
	if g.HasSummary {
		t.Fatal("a report with no summary block was recorded as carrying one")
	}
	err := g.ParseErr()
	if err == nil {
		t.Fatal("a report carrying no tally was accepted as a complete reading of the cluster")
	}
	if !strings.Contains(err.Error(), "carries no") {
		t.Errorf("the error reads as though the totals disagreed rather than being absent, "+
			"which sends the operator looking for the wrong thing: %v", err)
	}
}

// A total that matches overall can still hide a control read as the wrong
// thing, and the status is the only part the gate acts on: a FAIL taken for a
// PASS leaves the count intact and inverts the result.
func TestAStatusReadAsTheWrongOneIsCaught(t *testing.T) {
	report := "[PASS] 1.1.1 fine\n[PASS] 1.1.2 also fine\n" +
		summaryBlock("total", Counts{Pass: 1, Fail: 1})
	g := Gate(report, nil, "cis-1.12")

	if g.Observed.Total() != g.Reported.Total() {
		t.Fatalf("fixture does not reproduce the problem: the totals differ (%d vs %d), "+
			"so this would be caught even without comparing per status",
			g.Observed.Total(), g.Reported.Total())
	}
	if err := g.Err(); err == nil {
		t.Fatal("a FAIL read as a PASS passed the gate on a matching total")
	}
}

// Only the grand total is read. The scan runs four targets, so the report also
// carries a tally for each; adding them all up counts every control twice, once
// in its target's block and once in the total's.
func TestOnlyTheGrandTotalTallyIsRead(t *testing.T) {
	report := "[PASS] 1.1.1 fine\n[PASS] 4.1.1 fine\n[FAIL] 1.2.9 EventRateLimit\n" +
		summaryBlock("master", Counts{Pass: 1, Fail: 1}) +
		summaryBlock("node", Counts{Pass: 1}) +
		summaryBlock("total", Counts{Pass: 2, Fail: 1})

	g := Gate(report, nil, "cis-1.12")
	if !g.HasSummary || g.Reported != (Counts{Pass: 2, Fail: 1}) {
		t.Fatalf("read %+v from a report whose total says 2 PASS, 1 FAIL", g.Reported)
	}
	if err := g.ParseErr(); err != nil {
		t.Errorf("a well-formed multi-target report was refused: %v", err)
	}
}

// Scan greps the summary lines out of the Job log and prints them again under
// `----- summary -----`, so every real report carries two identical totals. The
// second must supersede the first, not double it.
func TestTheDuplicatedTallyIsNotCountedTwice(t *testing.T) {
	tally := Counts{Pass: 2, Fail: 1}
	report := "[PASS] 1.1.1 fine\n[PASS] 1.1.2 fine\n[FAIL] 1.2.9 EventRateLimit\n" +
		summaryBlock("master", tally) +
		summaryBlock("total", tally) +
		"----- summary -----\n" +
		summaryBlock("master", tally) +
		summaryBlock("total", tally)

	g := Gate(report, nil, "cis-1.12")
	if g.Reported != tally {
		t.Fatalf("read %+v from a report stating %+v twice", g.Reported, tally)
	}
	if err := g.ParseErr(); err != nil {
		t.Errorf("the report Scan actually produces was refused: %v", err)
	}
}

// The two halves have to agree about what a check is, or the cross-check fails
// on every healthy report and the gate becomes unusable. kube-bench does not
// count its section headers, and neither does the gate; genuine INFO controls
// are counted by both.
func TestSectionHeadersAreNotCountedAgainstTheTally(t *testing.T) {
	report := `[INFO] 1 Control Plane Security Configuration
[INFO] 1.1 Control Plane Node Configuration Files
[PASS] 1.1.1 file permissions are 600
[INFO] 4.2.13 Ensure that a limit is set on pod PIDs
[WARN] 4.2.6 protect-kernel-defaults
` + summaryBlock("total", Counts{Pass: 1, Warn: 1, Info: 1})

	g := Gate(report, nil, "cis-1.12")
	if g.Total != 3 {
		t.Errorf("Total = %d, want 3: the two section headers are not checks", g.Total)
	}
	if err := g.ParseErr(); err != nil {
		t.Errorf("a healthy report with section headers and a real INFO control was refused: %v", err)
	}
}

// The shape Scan feeds the gate, end to end: a report is only clean when the
// scanner's own count backs it up.
func TestACleanReportStillPassesWithItsTally(t *testing.T) {
	g := Gate(withSummary("[PASS] 1.1.1 fine\n[WARN] 4.2.6 manual\n"), nil, "cis-1.12")
	if err := g.Err(); err != nil {
		t.Fatalf("a clean, complete report failed the gate: %v", err)
	}
}

// The grand total is picked by name, not by being last. Scan prints the summary
// lines a second time, so per-target blocks legitimately appear AFTER a total —
// and a report truncated inside that second copy can end on one. Reading
// whatever block came last would then check the parse against one target's
// tally and refuse a perfectly good report.
func TestTheGrandTotalIsReadEvenWhenAnotherBlockFollowsIt(t *testing.T) {
	report := "[PASS] 1.1.1 fine\n[PASS] 4.1.1 fine\n[FAIL] 1.2.9 EventRateLimit\n" +
		summaryBlock("total", Counts{Pass: 2, Fail: 1}) +
		"----- summary -----\n" +
		summaryBlock("node", Counts{Pass: 1})

	g := Gate(report, nil, "cis-1.12")
	if g.Reported != (Counts{Pass: 2, Fail: 1}) {
		t.Fatalf("read %+v — the tally came from a per-target block, not the grand total", g.Reported)
	}
	if err := g.ParseErr(); err != nil {
		t.Errorf("a complete report was refused because a target's tally was printed last: %v", err)
	}
}

// Each status is stated once per block. A stray count line further down the log
// must not overwrite the tally the parse is about to be checked against —
// that would make the check answer to the wrong number.
func TestATallyIsNotOverwrittenByALaterStrayLine(t *testing.T) {
	report := "[PASS] 1.1.1 fine\n[PASS] 1.1.2 fine\n" +
		summaryBlock("total", Counts{Pass: 2}) +
		"99 checks PASS\n"

	g := Gate(report, nil, "cis-1.12")
	if g.Reported.Pass != 2 {
		t.Fatalf("PASS = %d, want 2: a stray line after the block replaced the stated tally", g.Reported.Pass)
	}
	if err := g.ParseErr(); err != nil {
		t.Errorf("a complete report was refused over a stray line below its totals: %v", err)
	}
}

// The gap this closes: HasSummary was set by the "== Summary total ==" header
// alone, so a tally the parse only partly read counted as a tally. The statuses
// that never arrived stayed at zero, and zero is a number the comparison can
// agree with.
//
// This is the exact report Rakesh described. One PASS check, and a total block
// truncated straight after its PASS line — which is what a Job log cut off part
// way through looks like. Reported and Observed both come to one PASS, the
// cross-check finds nothing wrong, and the command reports a clean cluster over
// a report that stopped early.
func TestATallyTruncatedAfterItsFirstStatusIsNotATally(t *testing.T) {
	report := "[PASS] 1.1.1 fine\n\n== Summary total ==\n1 checks PASS\n"

	c, ok := ParseSummary(report)
	if ok {
		t.Errorf("a total block missing three of its four statuses was accepted as complete: %+v", c)
	}

	g := Gate(report, nil, "cis-1.12")
	// Without this the rest proves nothing: the report has to be one the
	// comparison would otherwise wave through.
	if g.Observed != g.Reported {
		t.Fatalf("fixture does not reproduce the problem: the counts already disagree "+
			"(observed %s, reported %s)", g.Observed, g.Reported)
	}
	err := g.Err()
	if err == nil {
		t.Fatal("a report whose tally was cut off part way through passed the gate, which is " +
			"the failure that matters here: truncation is silent and the result still looks " +
			"like a pass")
	}
	if !strings.Contains(err.Error(), "== Summary total ==") {
		t.Errorf("the error does not tell the operator the tally is the problem: %v", err)
	}
}

// The same, one line short instead of three. INFO is the status a healthy
// cluster is most likely to report as zero, so a parse that treated "absent"
// and "0" alike would be wrong here and nowhere else visible.
func TestATotalBlockMissingOnlyItsInfoLineIsRefused(t *testing.T) {
	complete := summaryBlock("total", Counts{Pass: 2, Fail: 1, Warn: 3, Info: 0})
	truncated := strings.TrimSuffix(complete, "0 checks INFO\n")
	if truncated == complete {
		t.Fatal("fixture does not reproduce the problem: nothing was removed from the block")
	}

	if c, ok := ParseSummary(truncated); ok {
		t.Errorf("a total block with no INFO line was accepted as complete: %+v", c)
	}
	if _, ok := ParseSummary(complete); !ok {
		t.Error("a complete total block was refused, so this now rejects healthy reports")
	}
}

// A count that will not parse leaves its status unread rather than defaulting
// it to zero. Reading "1O checks INFO" as "no INFO checks" would be the same
// silent substitution by another route.
func TestAStatusWhoseCountCannotBeReadIsNotTreatedAsZero(t *testing.T) {
	block := "\n== Summary total ==\n2 checks PASS\n1 checks FAIL\n3 checks WARN\n99999999999999999999 checks INFO\n"
	if c, ok := ParseSummary(block); ok {
		t.Errorf("a status whose count could not be read was counted as read: %+v", c)
	}
}
