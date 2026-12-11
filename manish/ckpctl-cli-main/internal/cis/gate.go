package cis

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Gating the scan on its own result.
//
// cis-scan printed PASS/FAIL/WARN and returned success no matter what, so it
// could not gate CI or a release: a cluster that failed twenty controls exited
// 0 exactly like one that failed none. A check nobody can fail is not a check.
//
// So: parse the report, subtract the waived rules, and fail on what is left.
// WARN and INFO are NOT gated — kube-bench uses them for controls it cannot
// determine automatically, and failing on "could not determine" would make the
// gate unusable rather than strict.

// kube-bench prints one line per control:
//
//	[FAIL] 1.2.1 Ensure that the --anonymous-auth argument is set to false (Automated)
var checkLine = regexp.MustCompile(`^\s*\[(FAIL|WARN|PASS|INFO)\]\s+(\S+)\s*(.*)$`)

// Finding is one control the scan reported.
type Finding struct {
	Status string // FAIL | WARN | PASS | INFO
	Rule   string // e.g. 1.2.1
	Title  string
	// Refused marks a FAIL that WAS waived until host verification found the
	// fact the waiver rests on did not hold. It is not an un-waived failure,
	// and telling the operator to go and waive it is advice that cannot be
	// taken: the waiver is already in the file, and a duplicate is refused by
	// the parser (Copilot review).
	Refused bool
}

// GateResult is what the scan decided, and why.
type GateResult struct {
	Failed []Finding // unwaived FAILs — these fail the command
	Waived []Finding // FAILs covered by the deviation list
	Warned []Finding // not gated, but worth printing
	Info   []Finding // genuine INFO controls, as distinct from section headings

	// Unmatched are in-scope waivers whose rule the report never mentioned as a
	// control.
	//
	// A waiver that matches nothing is INERT: it is published in the deviation
	// document as an expected failure, it reads to an auditor as a control that
	// was considered, and it excuses nothing — so the day that control really
	// fails, the scan fails and the operator is told to go and waive a rule
	// their file already claims to waive. Nothing anywhere said so.
	//
	// Shape checks cannot find these. `1.2.999` is a well-formed id that no
	// benchmark carries, `1.1` is a section heading rather than a control, and
	// a rule renumbered between revisions is correct-looking and wrong. The
	// report itself is the only authority on which controls exist, and it is
	// only available here (Copilot review).
	Unmatched []Waiver

	Total  int
	Parsed bool // false when the output had no recognisable check lines

	// Observed is what this parse actually understood; Reported is what
	// kube-bench says it ran. They are kept apart on purpose — the whole point
	// is to compare them rather than to trust either alone.
	Observed   Counts
	Reported   Counts
	HasSummary bool // false when the report carried no complete "== Summary total ==" block

	Summary string
}

// Counts is a per-status tally of controls.
type Counts struct{ Pass, Fail, Warn, Info int }

// Total is the number of controls the tally accounts for.
func (c Counts) Total() int { return c.Pass + c.Fail + c.Warn + c.Info }

// String states a tally in kube-bench's own terms, so a mismatch message reads
// against the report the operator is looking at.
func (c Counts) String() string {
	return fmt.Sprintf("%d PASS, %d FAIL, %d WARN, %d INFO", c.Pass, c.Fail, c.Warn, c.Info)
}

// kube-bench closes its report with a tally per target and then a grand total:
//
//	== Summary total ==
//	67 checks PASS
//	11 checks FAIL
//	45 checks WARN
//	0 checks INFO
//
// Section headers ([INFO] 1, [INFO] 1.1) are NOT counted in it — the first live
// scan read 144 lines against a summary of 73 + 4 + 49 = 126 — so the total
// tallies exactly what isSectionHeader leaves behind, which is what makes it
// usable as a check on this parse.
var (
	summaryHeader = regexp.MustCompile(`^\s*==\s*Summary\s+(\S+)\s*==\s*$`)
	summaryCount  = regexp.MustCompile(`^\s*(\d+)\s+checks\s+(PASS|FAIL|WARN|INFO)\s*$`)
)

// ParseSummary returns kube-bench's own grand total, and whether the report
// carried one.
//
// Only the `total` block is read. The scan runs four targets, so the report
// also carries a block for each, and summing every block would count each
// control twice over — once in its target's tally and once in the total's.
//
// A later total supersedes an earlier one rather than conflicting with it:
// Scan greps the summary lines out of the Job log and prints them a second
// time under `----- summary -----`, so a healthy report legitimately carries
// two identical copies.
//
// The block must also be COMPLETE. Reporting the header alone was not enough:
// a log cut after the header, or after only some of its four status lines, left
// the missing statuses at zero, and a tally of zeroes can equal the handful of
// results that survived the same truncation — so an incomplete report passed
// the gate. That is the one failure mode that matters here, because truncation
// is silent and the result still looks like a pass. All four of
// PASS/FAIL/WARN/INFO must be read from the selected total block, and a count
// that will not parse leaves its status unread rather than defaulting it
// (Rakesh review).
func ParseSummary(report string) (Counts, bool) {
	var c Counts
	var seen map[string]bool
	found, inTotal := false, false
	for _, line := range strings.Split(report, "\n") {
		if m := summaryHeader.FindStringSubmatch(line); m != nil {
			inTotal = strings.EqualFold(m[1], "total")
			if inTotal {
				c, seen, found = Counts{}, map[string]bool{}, true
			}
			continue
		}
		if !inTotal {
			continue
		}
		m := summaryCount.FindStringSubmatch(line)
		// kube-bench states each status once per block. Ignoring a repeat stops
		// a stray line further down the log from inflating the very tally this
		// parse is about to be checked against.
		if m == nil || seen[m[2]] {
			continue
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		seen[m[2]] = true
		switch m[2] {
		case "PASS":
			c.Pass = n
		case "FAIL":
			c.Fail = n
		case "WARN":
			c.Warn = n
		case "INFO":
			c.Info = n
		}
	}
	// summaryStatuses is every status a complete total block states. kube-bench
	// prints all four, zeroes included, so anything short of that is a block
	// this parse only partly read.
	return c, found && len(seen) == summaryStatuses
}

// summaryStatuses is how many status lines a complete "== Summary total =="
// block carries: PASS, FAIL, WARN and INFO.
const summaryStatuses = 4

// ParseFindings pulls the per-control results out of a kube-bench report.
func ParseFindings(report string) []Finding {
	var out []Finding
	for _, line := range strings.Split(report, "\n") {
		m := checkLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		out = append(out, Finding{Status: m[1], Rule: m[2], Title: strings.TrimSpace(m[3])})
	}
	return out
}

// isSectionHeader distinguishes kube-bench's section headings from real
// controls by rule-id depth. `1` and `1.1` are headings; `1.1.1` and deeper are
// controls. Anything without a numeric shape is treated as a control, since
// discarding an unrecognised result is the more dangerous error of the two.
func isSectionHeader(rule string) bool {
	return strings.Count(rule, ".") < 2
}

// Gate applies the deviation list to a report.
func Gate(report string, w *Waivers, benchmark string) GateResult {
	res := GateResult{}
	findings := ParseFindings(report)

	for _, f := range findings {
		switch f.Status {
		case "INFO":
			// kube-bench prints section headers as INFO lines:
			//   [INFO] 1 Control Plane Security Configuration
			// Counting those as checks overstated the total — the live scan
			// reported "144 checks" while kube-bench's own summary said
			// 73 PASS + 4 FAIL + 49 WARN = 126, the difference being 18
			// headers. A report an auditor reads must not claim to have run
			// more checks than the scanner says it ran.
			//
			// But subtracting EVERY INFO line was too broad: real controls are
			// reported INFO too, and kube-bench's own summary counts them
			// ("checks INFO"). That discarded genuine results — a report with
			// one INFO control among three checks said "2 checks" — and since
			// Parsed derives from Total, an INFO-only report was declared
			// unreadable and failed the command outright (Rakesh review).
			//
			// Depth separates the two cleanly: headers are `1` or `1.1`,
			// controls are `1.1.1` or deeper.
			if isSectionHeader(f.Rule) {
				continue
			}
			res.Observed.Info++
			res.Info = append(res.Info, f)
		case "PASS":
			// Not retained individually — nothing gates on a PASS — but counted,
			// because the summary cross-check below is only as strong as the
			// statuses it covers. Leaving PASS out would let the one status
			// that makes up the bulk of a report drift unchecked.
			res.Observed.Pass++
		case "FAIL":
			res.Observed.Fail++
			if w.IsWaived(f.Rule, benchmark) {
				res.Waived = append(res.Waived, f)
			} else {
				res.Failed = append(res.Failed, f)
			}
		case "WARN":
			res.Observed.Warn++
			res.Warned = append(res.Warned, f)
		}
	}
	// Derived from the tally rather than counted a second time. Total used to be
	// the raw line count with the headers decremented back out, which is the
	// same number by a different route — and two routes to one number is how the
	// header overcount got in to begin with.
	res.Total = res.Observed.Total()
	res.Unmatched = unmatchedWaivers(findings, w, benchmark)
	res.Reported, res.HasSummary = ParseSummary(report)
	// Parsed AFTER the INFO headers are subtracted. Computing it from the raw
	// line count meant a report containing only section headers had Total 0 but
	// Parsed true, so Err() returned success having read no control result at
	// all — the same silent-success shape this gate exists to remove,
	// reintroduced by the header-count fix itself (Copilot review).
	res.Parsed = res.Total > 0
	sort.Slice(res.Failed, func(i, j int) bool { return res.Failed[i].Rule < res.Failed[j].Rule })
	res.Summary = fmt.Sprintf("%d checks, %d unwaived FAIL, %d waived, %d WARN",
		res.Total, len(res.Failed), len(res.Waived), len(res.Warned))
	return res
}

// unmatchedWaivers finds the in-scope waivers no control in the report answers.
//
// "Control" is decided exactly as Gate decides it, from the same helper, so a
// waiver naming a section heading is reported as matching nothing — which it
// does, since Gate never gates on a heading either. Sharing the test is the
// point: two definitions of what counts as a control is how the heading
// overcount got in.
//
// Out-of-scope waivers are not considered. A file may carry the same rule under
// several revisions on purpose, and the ones belonging to another benchmark are
// not inert, they are simply not this scan's business.
func unmatchedWaivers(findings []Finding, w *Waivers, benchmark string) []Waiver {
	if w == nil || benchmark == "" {
		return nil
	}
	seen := map[string]bool{}
	for _, f := range findings {
		if f.Status == "INFO" && isSectionHeader(f.Rule) {
			continue
		}
		seen[f.Rule] = true
	}
	var out []Waiver
	for _, it := range w.Items {
		if it.Benchmark == benchmark && !seen[it.Rule] {
			out = append(out, it)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Rule < out[j].Rule })
	return out
}

// GateOutcome settles what cis-scan does with a gate result, given
// --report-only: the line to print when a failure is being reported rather than
// acted on, and the error to exit with.
//
// A pure function rather than a branch inside Scan, for the same reason
// ApplyPin is one: Scan needs a live cluster to reach, so a branch inside it
// cannot be tested, and this is precisely the branch that regressed.
func GateOutcome(g GateResult, reportOnly bool) (string, error) {
	// FIRST, ahead of the report-only exemption. --report-only exempts unwaived
	// FAILs — a judgement about a cluster that WAS measured. An unreadable
	// report is not that: nothing was measured, so there is no report to be
	// report-only about, and exempting it exited 0 on a completed Job whose
	// output was empty or reformatted (Copilot review).
	if perr := g.ParseErr(); perr != nil {
		return "", perr
	}
	gerr := g.Err()
	if reportOnly {
		if gerr != nil {
			return fmt.Sprintf(
				"\nreport-only: NOT failing the command, but this would have failed:\n%v\n", gerr), nil
		}
		return "", nil
	}
	return "", gerr
}

// ParseErr reports a report that cannot be trusted as a complete reading of the
// cluster, kept separate from Err because the two failures are exempted
// differently.
//
// An unparseable report is an error in its own right, NOT a pass. If kube-bench
// died, printed nothing, or changed its output format, returning success would
// report a clean cluster on the strength of having measured nothing — the same
// silent-success shape that made the old always-zero behaviour useless.
//
// --report-only is a judgement about a cluster that WAS measured: print the
// FAILs, do not fail the command. Letting it swallow this error too meant a
// completed Job with empty or reformatted output exited 0, reintroducing that
// silent success behind a flag documented only as exempting unwaived FAILs
// (Copilot review).
func (g GateResult) ParseErr() error {
	if !g.Parsed {
		return fmt.Errorf("no CIS check results could be read from the scan output — " +
			"the scan did not produce a usable report, so nothing was verified " +
			"(check the kube-bench Job's logs above)")
	}
	return g.summaryErr()
}

// summaryErr checks this parse against kube-bench's own tally.
//
// Parsed only proves that at least ONE line matched. A kube-bench that
// reformatted or truncated its FAIL lines while its PASS lines still matched
// would hand the gate a report it considered readable, containing no failures,
// and the command would exit 0 over controls it never assessed — the same
// silent success as an empty report, one level up and much harder to notice
// (Copilot review).
//
// The report states what the scanner itself counted, so the parse does not have
// to be taken on its own word: require the two to agree per status, not merely
// in total, since a FAIL misread as a PASS keeps the total intact while
// inverting the only thing the gate acts on.
//
// Fail closed when there is no total to compare against. A tally that is absent
// cannot be matched, the reports this gate is fed always carry one, and a
// truncated Job log is precisely the case that loses it.
//
// That branch is about the message, not the verdict: with no tally, Reported is
// zero while Observed cannot be (Parsed already required a result), so the
// comparison below would refuse the report anyway. It says "the totals are
// missing" instead of "the totals disagree", because those send an operator to
// two different places.
func (g GateResult) summaryErr() error {
	if !g.HasSummary {
		return fmt.Errorf("the scan output carries no complete \"== Summary total ==\" tally, so "+
			"the %d check result(s) read from it cannot be checked for completeness — a report "+
			"that cannot be reconciled with the scanner's own count is not evidence of a "+
			"clean cluster (a truncated Job log, which can cut the tally off part way through "+
			"just as easily as drop it entirely, looks exactly like this)", g.Total)
	}
	if g.Observed != g.Reported {
		return fmt.Errorf("the scan output does not agree with kube-bench's own tally: read "+
			"%s, but the report's \"== Summary total ==\" says %s. Results that were not "+
			"understood are controls that were never assessed, so this cannot be gated on. "+
			"This ckpctl does not fully understand the output of the kube-bench that ran — "+
			"pin a known image with --image, or update ckpctl", g.Observed, g.Reported)
	}
	return nil
}

// Err returns the error the command should exit with, or nil.
func (g GateResult) Err() error {
	if err := g.ParseErr(); err != nil {
		return err
	}
	if len(g.Failed) == 0 {
		return nil
	}
	var b strings.Builder
	// Two different situations end up in Failed, and they need two different
	// instructions. An un-waived FAIL can be waived. A REFUSED one already is
	// waived — host verification put it back — so "add it to the waiver file"
	// is advice the operator cannot act on: the entry is there, and the parser
	// refuses a duplicate. The only way out of that one is to fix the host, or
	// to correct a waiver that claims something untrue (Copilot review).
	var refused, plain []Finding
	for _, f := range g.Failed {
		if f.Refused {
			refused = append(refused, f)
		} else {
			plain = append(plain, f)
		}
	}
	fmt.Fprintf(&b, "%d CIS control(s) FAILED:", len(g.Failed))
	for _, f := range g.Failed {
		fmt.Fprintf(&b, "\n  %-10s %s", f.Rule, f.Title)
	}
	if len(plain) > 0 {
		fmt.Fprintf(&b, "\n\n%d of them are not in the deviation list. Fix them, or add each one to "+
			"the waiver file with a written justification.", len(plain))
	}
	if len(refused) > 0 {
		fmt.Fprintf(&b, "\n\n%d of them ARE in the deviation list, but host verification found the "+
			"fact the waiver rests on does not hold, so the waiver was refused. Do not add these "+
			"again — a duplicate waiver is rejected. Put the host right, or correct a waiver that "+
			"claims something that is not true of this cluster.", len(refused))
	}
	return fmt.Errorf("%s", b.String())
}
