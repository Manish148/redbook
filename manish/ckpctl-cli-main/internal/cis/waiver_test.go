package cis

import (
	"os"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// NGCO-339. Two gaps that are one piece of work.
//
// cis-scan printed PASS/FAIL/WARN and returned success regardless, so a cluster
// failing twenty controls exited 0 exactly like one failing none — the command
// could not gate CI or a release. A check nobody can fail is not a check.
//
// And 40.3 asks for a documented, auditable deviation list, which existed only
// as two code comments. The waiver file IS that list: deviations are an INPUT to
// the scan rather than a document kept alongside it, so the two cannot drift.

func parse(t *testing.T, s string) *Waivers {
	t.Helper()
	w, err := ParseWaivers(strings.NewReader(s), "test.conf", "")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return w
}

// The point of the whole file: a waiver with no reason is refused, not accepted
// with a warning. A deviation nobody wrote a reason for is a hole nobody agreed
// to, and it is exactly the thing an auditor asks about.
func TestWaiverWithoutJustificationIsRefused(t *testing.T) {
	for _, src := range []string{
		"rule: 1.2.1\nbenchmark: cis-1.12\n",
		"rule: 1.2.1\nbenchmark: cis-1.12\njustification:\n",
		"rule: 1.2.1\nbenchmark: cis-1.12\njustification:   \n",
	} {
		if _, err := ParseWaivers(strings.NewReader(src), "test.conf", ""); err == nil {
			t.Errorf("accepted a waiver with no justification:\n%s", src)
		}
	}
}

func TestWaiverParsesRuleBenchmarkAndProse(t *testing.T) {
	w := parse(t, `# a comment
rule: 1.2.1
benchmark: cis-1.12
justification:
  first line
  second line
---
rule: 4.2.10
benchmark: cis-1.12
justification:
  a second entry
`)
	if len(w.Items) != 2 {
		t.Fatalf("parsed %d waivers, want 2", len(w.Items))
	}
	if w.Items[0].Rule != "1.2.1" || w.Items[0].Benchmark != "cis-1.12" {
		t.Errorf("first waiver = %+v", w.Items[0])
	}
	if got := w.Items[0].Justification; got != "first line\nsecond line" {
		t.Errorf("multi-line justification not preserved: %q", got)
	}
	if w.Items[1].Rule != "4.2.10" {
		t.Errorf("second waiver = %+v", w.Items[1])
	}
}

// A rule id can mean different things across benchmark revisions, so a waiver
// written against cis-1.12 must not silently carry into cis-2.0 — someone has
// to re-read it first.
func TestWaiverScopedToABenchmarkDoesNotLeak(t *testing.T) {
	w := parse(t, "rule: 1.2.1\nbenchmark: cis-1.12\njustification:\n  kubeadm join needs it\n")

	if !w.IsWaived("1.2.1", "cis-1.12") {
		t.Error("not waived on the benchmark it names")
	}
	if w.IsWaived("1.2.1", "cis-2.0") {
		t.Error("a cis-1.12 waiver leaked into cis-2.0 — the rule may mean something else there")
	}
	if w.IsWaived("1.2.2", "cis-1.12") {
		t.Error("waived a rule that is not listed")
	}
}

// A missing `---` would otherwise attach one justification to the wrong rule.
func TestMissingSeparatorIsAnError(t *testing.T) {
	_, err := ParseWaivers(strings.NewReader(
		"rule: 1.2.1\nbenchmark: cis-1.12\njustification:\n  reason one\nrule: 4.2.10\njustification:\n  reason two\n"), "test.conf", "")
	if err == nil {
		t.Fatal("two records without a separator were merged silently")
	}
	if !strings.Contains(err.Error(), "separator") {
		t.Errorf("error does not point at the cause: %v", err)
	}
}

func TestUnknownFieldIsAnError(t *testing.T) {
	if _, err := ParseWaivers(strings.NewReader("rule: 1.2.1\nbenchmark: cis-1.12\nreason: because\n"), "test.conf", ""); err == nil {
		t.Error("a typo'd field name was accepted, so the waiver would be silently incomplete")
	}
}

// The gate: an unwaived FAIL fails the command, a waived one does not.
func TestGateFailsOnUnwaivedAndPassesOnWaived(t *testing.T) {
	report := `
[PASS] 1.1.1 Ensure that the API server pod specification file permissions are set to 600
[FAIL] 1.2.1 Ensure that the --anonymous-auth argument is set to false (Automated)
[FAIL] 1.2.9 Ensure that the admission control plugin EventRateLimit is set (Manual)
[WARN] 4.2.6 Ensure that the --protect-kernel-defaults argument is set to true
`
	w := parse(t, "rule: 1.2.1\nbenchmark: cis-1.12\njustification:\n  kubeadm join reads cluster-info anonymously\n")
	g := Gate(withSummary(report), w, "cis-1.12")

	if len(g.Waived) != 1 || g.Waived[0].Rule != "1.2.1" {
		t.Errorf("waived = %+v, want just 1.2.1", g.Waived)
	}
	if len(g.Failed) != 1 || g.Failed[0].Rule != "1.2.9" {
		t.Errorf("failed = %+v, want just 1.2.9", g.Failed)
	}
	err := g.Err()
	if err == nil {
		t.Fatal("an unwaived FAIL did not fail the command")
	}
	if !strings.Contains(err.Error(), "1.2.9") {
		t.Errorf("the error does not name the failing rule: %v", err)
	}
	if strings.Contains(err.Error(), "1.2.1") {
		t.Errorf("the error names a WAIVED rule, which will send someone chasing it: %v", err)
	}
}

// WARN is not gated. kube-bench uses it for controls it cannot determine
// automatically; failing on "could not determine" makes the gate unusable
// rather than strict, and people then turn it off entirely.
func TestGateDoesNotFailOnWarnings(t *testing.T) {
	g := Gate(withSummary("[WARN] 4.2.6 something manual\n[PASS] 1.1.1 fine\n"), nil, "cis-1.12")
	if err := g.Err(); err != nil {
		t.Errorf("a report with only WARN and PASS failed the command: %v", err)
	}
	if len(g.Warned) != 1 {
		t.Errorf("warnings not reported: %+v", g.Warned)
	}
}

// An unreadable report must NOT read as a pass. If kube-bench died, printed
// nothing, or changed its format, returning success would report a clean
// cluster on the strength of having measured nothing — the same silent-success
// shape the always-zero exit had.
func TestUnparseableReportIsAFailure(t *testing.T) {
	for _, report := range []string{"", "Error from server (NotFound)", "no logs (image pull failed?)"} {
		g := Gate(report, nil, "cis-1.12")
		if err := g.Err(); err == nil {
			t.Errorf("a report with no check results passed the gate: %q", report)
		}
	}
}

// The published document is generated from the same file the gate reads.
func TestDeviationsRenderFromTheWaiverFile(t *testing.T) {
	w := parse(t, "rule: 4.2.10\nbenchmark: cis-1.12\njustification:\n  unapproved CSRs are worse\n---\nrule: 1.2.1\nbenchmark: cis-1.12\njustification:\n  kubeadm join needs anonymous discovery\n")
	k8s, _ := model.ParseK8sVersion("1.34.3")
	out := w.Deviations(ResolveBenchmark(k8s))

	for _, want := range []string{"1.2.1", "4.2.10", "kubeadm join needs anonymous discovery", "unapproved CSRs are worse", "cis-1.12"} {
		if !strings.Contains(out, want) {
			t.Errorf("generated list omits %q:\n%s", want, out)
		}
	}
	// Sorted, so the document does not reshuffle on every run and produce noisy diffs.
	if strings.Index(out, "## 1.2.1") > strings.Index(out, "## 4.2.10") {
		t.Error("deviations are not sorted by rule; the generated document will churn")
	}
}

// An approximate benchmark must be said out loud in the published document too,
// not only in the scan header.
func TestDeviationsSayWhenTheBenchmarkIsApproximate(t *testing.T) {
	w := parse(t, "rule: 1.2.1\nbenchmark: cis-1.12\njustification:\n  reason\n")
	k8s, _ := model.ParseK8sVersion("1.35.6")
	out := w.Deviations(ResolveBenchmark(k8s))
	if !strings.Contains(out, "approximation") {
		t.Errorf("the document does not disclose that the benchmark is approximate:\n%s", out)
	}
}

// The shipped seed file must parse, and must carry the deviation the live scan
// actually produced. It was originally seeded from two code comments; running
// the scan showed both were wrong, so the file now carries 1.1.12 instead.
func TestShippedWaiverFileIsValid(t *testing.T) {
	// Fail, do not skip: go test runs from the package directory, so this path
	// is deterministic. Skipping meant deleting or renaming the shipped list
	// made the test pass, which is the opposite of enforcing that it exists
	// (Copilot review).
	f, err := os.Open("../../examples/cis-waivers.conf")
	if err != nil {
		t.Fatalf("the shipped deviation list is missing or unreadable: %v", err)
	}
	defer f.Close()

	w, err := ParseWaivers(f, "examples/cis-waivers.conf", "")
	if err != nil {
		t.Fatalf("the shipped deviation list does not parse: %v", err)
	}
	// 1.1.12 is the one deviation a real scan actually produced. The list was
	// originally seeded from code comments with 1.2.1 and 4.2.10; running the
	// scan showed 1.2.1 is a Manual WARN in cis-1.12 (so it never gates) and
	// 4.2.10 there is "--rotate-certificates", an entirely different control
	// that passes. Both waivers were inert or wrong — which is the hazard the
	// benchmark scoping exists for, walked into while writing this file.
	if !w.IsWaived("1.1.12", "cis-1.12") {
		t.Error("seed list is missing 1.1.12, the deviation the live scan produced")
	}
	for _, it := range w.Items {
		if it.Benchmark == "" {
			t.Errorf("rule %s names no benchmark; rule ids are renumbered between "+
				"revisions, so an unscoped waiver cannot be checked", it.Rule)
		}
	}
	for _, it := range w.Items {
		if len(it.Justification) < 40 {
			t.Errorf("rule %s has a justification too short to be one: %q", it.Rule, it.Justification)
		}
	}
}

// A version we could not read must not be dressed up as a resolved benchmark.
//
// `cis-scan --deviations` outside a deploy folder produced a header claiming the
// list was "measured against cis-1.23" — the bottom of the fallback table,
// reached because an unparsed version is 0.0.0. Putting a benchmark name we
// never measured against into a document meant for an auditor is worse than
// printing nothing.
func TestDeviationsRefuseToInventABenchmark(t *testing.T) {
	w := parse(t, "rule: 1.2.1\nbenchmark: cis-1.12\njustification:\n  a reason long enough to be a real one\n")
	out := w.Deviations(ResolveBenchmark(model.K8sVer{}))

	if strings.Contains(out, "cis-1.23") || strings.Contains(out, "Measured against") {
		t.Errorf("an unknown cluster version rendered as a resolved benchmark:\n%s", out)
	}
	if !strings.Contains(out, "not resolved") {
		t.Errorf("the document does not say the benchmark is unknown:\n%s", out)
	}
	// The deviations themselves must still be listed — the list is useful
	// without a version, it just is not citable as a measurement.
	if !strings.Contains(out, "1.2.1") {
		t.Errorf("deviations dropped along with the header:\n%s", out)
	}
}

// The count must agree with kube-bench's own summary.
//
// kube-bench prints section headers as INFO lines ("[INFO] 1 Control Plane
// Security Configuration"), and counting them as checks overstated the total:
// the first live scan reported "144 checks" while kube-bench said
// 73 PASS + 4 FAIL + 49 WARN = 126. The 18 extra were headers. A report an
// auditor reads must not claim more checks than the scanner ran.
func TestSummaryCountAgreesWithKubeBench(t *testing.T) {
	report := `[INFO] 1 Control Plane Security Configuration
[INFO] 1.1 Control Plane Node Configuration Files
[PASS] 1.1.1 file permissions are 600
[FAIL] 1.2.5 --kubelet-certificate-authority is not set
[WARN] 1.2.1 anonymous-auth (Manual)
`
	g := Gate(report, nil, "cis-1.12")
	if g.Total != 3 {
		t.Errorf("Total = %d, want 3 (1 PASS + 1 FAIL + 1 WARN); INFO section headers "+
			"are not checks and must not inflate the count", g.Total)
	}
	if !strings.Contains(g.Summary, "3 checks") {
		t.Errorf("summary claims a different number of checks than were run: %q", g.Summary)
	}
}

// A report of only section headers read no control result, so it must not pass.
//
// Parsed was computed from the raw line count, BEFORE the INFO headers were
// subtracted — so an INFO-only report had Total 0 but Parsed true and Err()
// returned success. The header-count fix reintroduced the exact silent-success
// shape this gate exists to remove (Copilot review).
func TestInfoOnlyReportDoesNotPass(t *testing.T) {
	g := Gate("[INFO] 1 Control Plane Security Configuration\n[INFO] 1.1 Files\n", nil, "cis-1.12")
	if g.Total != 0 {
		t.Errorf("Total = %d, want 0: section headers are not checks", g.Total)
	}
	if err := g.Err(); err == nil {
		t.Fatal("a report containing no control results passed the gate")
	}
}

// A waiver must name its benchmark. Rule ids are renumbered between revisions —
// 4.2.10 is serverTLSBootstrap in one and --rotate-certificates in cis-1.12 —
// so an unscoped waiver cannot be checked and leaks into future benchmarks.
// The PR claimed this; only the shipped-file test enforced it, and user files
// could still omit it (Copilot review).
func TestWaiverWithoutBenchmarkIsRefused(t *testing.T) {
	_, err := ParseWaivers(strings.NewReader("rule: 1.2.1\njustification:\n  a real reason here\n"), "test.conf", "")
	if err == nil {
		t.Fatal("accepted a waiver with no benchmark, which will leak into a future revision")
	}
	if !strings.Contains(err.Error(), "benchmark") {
		t.Errorf("the error does not point at the missing field: %v", err)
	}
}

// A benchmark that is merely well-formed is not a benchmark that exists.
// `--deviations --benchmark nonsense` used to publish "Measured against
// nonsense" without running anything (Copilot review).
func TestUnknownBenchmarkIsRejected(t *testing.T) {
	if KnownBenchmark("nonsense") {
		t.Error("an invented benchmark was treated as known")
	}
	if !KnownBenchmark("cis-1.12") {
		t.Error("cis-1.12 is in kube-bench's table and must be accepted")
	}
	if len(KnownBenchmarks()) < 5 {
		t.Errorf("suspiciously few known benchmarks: %v", KnownBenchmarks())
	}
}

// A Job that timed out or failed leaves a partial report, and a partial report
// with no failures in it is an unfinished scan, not a clean cluster.
func TestJobStateIsReadFromTheReport(t *testing.T) {
	for _, tc := range []struct{ report, want string }{
		{"[PASS] 1.1.1 x\n__CKPCTL_JOB_STATE__=complete\n", "complete"},
		{"[PASS] 1.1.1 x\n__CKPCTL_JOB_STATE__=timeout\n", "timeout"},
		{"[PASS] 1.1.1 x\n", "unknown"},
	} {
		if got, _, _ := splitJobState(tc.report); got != tc.want {
			t.Errorf("splitJobState(%q) = %q, want %q", tc.report, got, tc.want)
		}
	}
}

// A Waivers built by hand — not through the parser — must not have a waiver
// with an empty benchmark match every revision.
//
// ParseWaivers refuses one, so this is defence in depth. But "empty matches
// everything" is the wrong default for the one field whose job is to stop a
// waiver leaking into a revision nobody re-read (opencode review).
func TestEmptyBenchmarkMatchesNothing(t *testing.T) {
	w := &Waivers{Items: []Waiver{{Rule: "1.2.1", Justification: "hand-built"}}}
	for _, b := range []string{"cis-1.12", "cis-2.0", ""} {
		if w.IsWaived("1.2.1", b) {
			t.Errorf("a waiver with no benchmark was applied to %q", b)
		}
	}
}

// A waiver may only name a benchmark kube-bench actually carries.
//
// The CLI rejects an unknown --benchmark, but the file accepted any non-empty
// string — so a typo like "cis-1.21" was published as a deviation scope and
// could never match a scan, which is the opposite of an auditable list
// (Copilot review).
func TestWaiverWithUnknownBenchmarkIsRefused(t *testing.T) {
	_, err := ParseWaivers(strings.NewReader(
		"rule: 1.2.1\nbenchmark: cis-1.21\njustification:\n  a typo in the revision\n"), "test.conf", "")
	if err == nil {
		t.Fatal("a benchmark kube-bench does not carry was accepted as a waiver scope")
	}
	if !strings.Contains(err.Error(), "cis-1.21") {
		t.Errorf("the error does not name the bad value: %v", err)
	}
}

// An explicit --benchmark is a scope even with no cluster version. The document
// must report it rather than claiming nothing was resolved — while still not
// inventing a Kubernetes version (Copilot review).
func TestDeviationsReportAnExplicitScopeWithoutAClusterVersion(t *testing.T) {
	w := parse(t, "rule: 1.2.1\nbenchmark: cis-1.12\njustification:\n  a real reason, long enough\n")

	r := ResolveBenchmark(model.K8sVer{})
	r.Benchmark, r.Exact, r.Note = "cis-1.12", true, "" // what the CLI does for --benchmark
	out := w.Deviations(r)

	if !strings.Contains(out, "cis-1.12") {
		t.Errorf("the pinned scope is missing from the document:\n%s", out)
	}
	if strings.Contains(out, "not resolved") {
		t.Errorf("an explicitly pinned benchmark is reported as unresolved:\n%s", out)
	}
	if strings.Contains(out, "v0.0.0") {
		t.Errorf("a Kubernetes version was invented:\n%s", out)
	}
}

// A discarded record must not hand its scope to the next one.
//
// flush() early-returns on a record with no rule and no justification, and the
// reset sat at the BOTTOM of the function, so the discarded record's
// `benchmark:` survived into the next. Rule 1.2.1 below then came out scoped to
// cis-1.12 — a scope its author never wrote — which is exactly the leak the
// "names no `benchmark:`" error exists to prevent, bypassed silently (Rakesh
// review).
func TestDiscardedRecordDoesNotLeakItsBenchmark(t *testing.T) {
	in := "benchmark: cis-1.12\n---\nrule: 1.2.1\njustification:\n  no benchmark was written for this one\n"

	_, err := ParseWaivers(strings.NewReader(in), "test.conf", "")
	if err == nil {
		t.Fatal("a waiver naming no benchmark parsed successfully by inheriting a discarded record's scope")
	}
	if !strings.Contains(err.Error(), "benchmark") {
		t.Errorf("the error does not point at the missing benchmark:\n%v", err)
	}
}

// The document an auditor reads must not claim a scope the matcher disagrees
// with. An empty benchmark matches nothing in IsWaived, so rendering it as
// "all benchmarks" said the opposite of what the code does.
func TestEmptyScopeIsNotRenderedAsAllBenchmarks(t *testing.T) {
	w := &Waivers{Source: "test.conf", Items: []Waiver{
		{Rule: "1.1.12", Justification: "scanner false positive"},
	}}

	// No benchmark resolved, so nothing is filtered by one and the inert entry
	// is rendered rather than counted away.
	body := deviationBody(w, "")
	if strings.Contains(body, "all benchmarks") {
		t.Errorf("an unscoped waiver is published as applying to all benchmarks, "+
			"while IsWaived applies it to none:\n%s", body)
	}
	if !strings.Contains(body, "matches nothing") {
		t.Errorf("the document does not say the waiver is inert:\n%s", body)
	}
}

// Every lookup takes the FIRST matching record, so a duplicate does not merely
// repeat itself — it shadows. A second record carrying `verify:` behind a first
// that does not means the rule is waived and the host check it advertises never
// runs (Copilot review).
func TestARuleWaivedTwiceForOneBenchmarkIsRefused(t *testing.T) {
	src := `rule: 1.1.12
benchmark: cis-1.12
justification:
  the scanner cannot resolve the etcd user
---
rule: 1.1.12
benchmark: cis-1.12
verify: etcd-data-dir-ownership
justification:
  and the host is checked to be sure
`
	_, err := ParseWaivers(strings.NewReader(src), "dup.conf", "")
	if err == nil {
		t.Fatal("a rule waived twice for one benchmark was accepted, so the second record's " +
			"verify: is silently ignored")
	}
	for _, want := range []string{"1.1.12", "twice", "line 1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not point at %q, so the author cannot find the other record: %v", want, err)
		}
	}
}

// The scope is the (benchmark, rule) PAIR. Waiving the same rule id under two
// different benchmarks is the normal way to carry a deviation across revisions
// after someone has re-read it, and must keep working.
func TestTheSameRuleMayBeWaivedUnderTwoBenchmarks(t *testing.T) {
	src := `rule: 1.1.12
benchmark: cis-1.12
justification:
  re-read against cis-1.12
---
rule: 1.1.12
benchmark: cis-1.9
justification:
  re-read against cis-1.9
`
	w, err := ParseWaivers(strings.NewReader(src), "two.conf", "")
	if err != nil {
		t.Fatalf("waiving one rule under two benchmarks was refused: %v", err)
	}
	if len(w.Items) != 2 {
		t.Fatalf("expected both waivers, got %d", len(w.Items))
	}
	if !w.IsWaived("1.1.12", "cis-1.12") || !w.IsWaived("1.1.12", "cis-1.9") {
		t.Error("a rule waived under two benchmarks is not waived under both")
	}
}

// Two different rules under one benchmark is the ordinary case and must not be
// caught by the duplicate check.
func TestTwoDifferentRulesUnderOneBenchmarkAreAccepted(t *testing.T) {
	src := `rule: 1.1.12
benchmark: cis-1.12
justification:
  one
---
rule: 4.2.10
benchmark: cis-1.12
justification:
  two
`
	w, err := ParseWaivers(strings.NewReader(src), "pair.conf", "")
	if err != nil {
		t.Fatalf("two distinct rules were refused as duplicates: %v", err)
	}
	if len(w.Items) != 2 {
		t.Fatalf("expected two waivers, got %d", len(w.Items))
	}
}

// The shipped deviation list must itself survive the rule.
func TestTheShippedWaiverFileHasNoDuplicates(t *testing.T) {
	f, err := os.Open("../../examples/cis-waivers.conf")
	if err != nil {
		t.Skipf("shipped waiver file not readable: %v", err)
	}
	defer f.Close()
	if _, err := ParseWaivers(f, "examples/cis-waivers.conf", ""); err != nil {
		t.Fatalf("the shipped deviation list does not parse: %v", err)
	}
}

// A real `verify:` followed by an empty one used to parse cleanly and leave the
// rule waived with NO proof obligation — the host check named on the line above
// simply never ran. This is the case the reviewer described, and it is the one
// that matters, because the file still reads as though the claim were checked.
func TestVerifyGivenTwiceInOneWaiverIsRefused(t *testing.T) {
	src := `rule: 1.1.12
benchmark: cis-1.12
verify: etcd-data-dir-ownership
verify:
justification:
  kube-bench cannot resolve etcd:etcd from inside its container
`
	w, err := ParseWaivers(strings.NewReader(src), "dupverify.conf", "")
	if err == nil {
		t.Fatalf("a waiver with two `verify:` lines was accepted: waived=%v verify=%q",
			w.IsWaived("1.1.12", "cis-1.12"), w.VerifyFor("1.1.12", "cis-1.12"))
	}
	if !strings.Contains(err.Error(), "verify") {
		t.Errorf("error does not name the repeated key: %v", err)
	}
	// Both lines, so the author can see which two to merge.
	if !strings.Contains(err.Error(), "dupverify.conf:4") || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("error does not name both lines (want 4 and 3): %v", err)
	}
}

// The order does not matter: an empty `verify:` first is refused too. Otherwise
// the guard would only cover the shape that happened to be reported.
func TestAnEmptyVerifyFollowedByARealOneIsRefused(t *testing.T) {
	src := `rule: 1.1.12
benchmark: cis-1.12
verify:
verify: etcd-data-dir-ownership
justification:
  reason
`
	if _, err := ParseWaivers(strings.NewReader(src), "dupverify2.conf", ""); err == nil {
		t.Fatal("an empty `verify:` followed by a real one was accepted")
	}
}

// A second `benchmark:` re-scopes the waiver to a revision nobody wrote a
// justification against, which is the leak the required `benchmark:` exists to
// close.
func TestBenchmarkGivenTwiceInOneWaiverIsRefused(t *testing.T) {
	src := `rule: 1.1.12
benchmark: cis-1.12
benchmark: cis-1.9
justification:
  re-read against cis-1.12
`
	w, err := ParseWaivers(strings.NewReader(src), "dupbench.conf", "")
	if err == nil {
		t.Fatalf("a waiver with two `benchmark:` lines was accepted, scoped to %q",
			w.Items[0].Benchmark)
	}
	if !strings.Contains(err.Error(), "benchmark") {
		t.Errorf("error does not name the repeated key: %v", err)
	}
}

// The tracking is PER RECORD. Every waiver in a real file names a benchmark, so
// forgetting to reset at the separator would refuse the second one and break
// every multi-record file — including the shipped one.
func TestEachRecordMayNameItsOwnBenchmarkAndVerify(t *testing.T) {
	src := `rule: 1.1.12
benchmark: cis-1.12
verify: etcd-data-dir-ownership
justification:
  one
---
rule: 4.2.10
benchmark: cis-1.12
verify: etcd-data-dir-ownership
justification:
  two
`
	w, err := ParseWaivers(strings.NewReader(src), "perrecord.conf", "")
	if err != nil {
		t.Fatalf("a second record repeating the same keys was refused: %v", err)
	}
	if len(w.Items) != 2 {
		t.Fatalf("expected two waivers, got %d", len(w.Items))
	}
	if w.VerifyFor("4.2.10", "cis-1.12") != "etcd-data-dir-ownership" {
		t.Errorf("the second record lost its `verify:`, got %q", w.VerifyFor("4.2.10", "cis-1.12"))
	}
}

// A record carrying keys but no `rule:` used to be thrown away without a word.
//
// The shape that bites is a stray `benchmark:`/`verify:` with no rule behind
// it: it is a deviation someone wrote down, it names no control, and the parser
// treated it as the blank space between records. A file whose entries were all
// malformed that way parsed clean with an empty list — the gate then ran with
// no waivers at all and nothing in the output said the file had been ignored.
// The parser refuses every other unusable entry; this one it dropped.
//
// The original reason this test existed is kept below: a discarded record's
// keys must not count against the NEXT record.
func TestARecordWithKeysButNoRuleIsRefusedNotDiscarded(t *testing.T) {
	src := `benchmark: cis-1.12
verify: etcd-data-dir-ownership
---
rule: 1.1.12
benchmark: cis-1.12
verify: etcd-data-dir-ownership
justification:
  reason
`
	_, err := ParseWaivers(strings.NewReader(src), "blank.conf", "")
	if err == nil {
		t.Fatal("a record naming a benchmark and a host check but no rule was accepted and " +
			"silently dropped, so the operator's deviation never reached the gate")
	}
	// The line has to be the record's first key, not 0 and not the separator:
	// the operator has to be told where to look.
	if !strings.Contains(err.Error(), "blank.conf:1:") {
		t.Errorf("the error does not point at the record's first line: %v", err)
	}
	for _, want := range []string{"`rule:`", "cis-1.12", "etcd-data-dir-ownership"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not quote %q back from the file: %v", want, err)
		}
	}
}

// A record with nothing in it at all is still just the space between records,
// and must not disturb the next one. Trailing separators and a `---` at the top
// of a file are both ordinary.
func TestATrulyBlankRecordDoesNotDisturbTheNextOne(t *testing.T) {
	src := `---
# a comment, and an empty line

---
rule: 1.1.12
benchmark: cis-1.12
verify: etcd-data-dir-ownership
justification:
  reason
---
`
	w, err := ParseWaivers(strings.NewReader(src), "blank.conf", "")
	if err != nil {
		t.Fatalf("a record surrounded by empty ones was refused: %v", err)
	}
	if len(w.Items) != 1 || w.Items[0].Verify != "etcd-data-dir-ownership" {
		t.Fatalf("the waiver between the blank records did not survive: %+v", w.Items)
	}
}

// `justification:` is deliberately NOT covered by the duplicate check: a second
// one appends rather than replaces, so nothing is silently lost. This pins that
// exclusion, so tightening the check later has to be a decision rather than an
// accident.
func TestJustificationMayBeGivenAgainAndAccumulates(t *testing.T) {
	src := `rule: 1.1.12
justification:
  first half
benchmark: cis-1.12
justification:
  second half
`
	w, err := ParseWaivers(strings.NewReader(src), "just.conf", "")
	if err != nil {
		t.Fatalf("a continued justification was refused: %v", err)
	}
	if got := w.Items[0].Justification; got != "first half\nsecond half" {
		t.Errorf("justification did not accumulate, got %q", got)
	}
}

// The ambiguity this removes: --waivers defaults to a path relative to the
// working directory, so running --deviations from the wrong one finds no file
// at all. That produced "No deviations are recorded" — the same document a
// cluster with a properly read, genuinely empty waiver file produces.
//
// For a compliance artefact those two have to look different. "We recorded no
// deviations" is a claim about the cluster; "we never opened the file" is a
// claim about nothing. Scan already names its source unconditionally for this
// reason.
func TestAnEmptyDeviationListStillNamesWhereItCameFrom(t *testing.T) {
	res := Resolution{Benchmark: "cis-1.12", KubeBench: "v0.13.0", K8s: model.K8sVer{Major: 1, Minor: 33}, Exact: true}

	// What cmd builds when no waiver file was found: non-nil, no items, and a
	// source that says so.
	const missing = "(no waiver file; every FAIL gates)"
	never := (&Waivers{Source: missing}).Deviations(res)
	read := (&Waivers{Source: "cis-waivers.conf"}).Deviations(res)

	if !strings.Contains(never, missing) {
		t.Errorf("a deviation list produced without ever finding a waiver file does not say so, "+
			"so it reads as a clean bill of health:\n%s", never)
	}
	if !strings.Contains(read, "cis-waivers.conf") {
		t.Errorf("a deviation list generated from a file that was read does not name it:\n%s", read)
	}
	if never == read {
		t.Error("a waiver file that was never found produces the same document as one that was " +
			"read and recorded nothing, which is the ambiguity this is meant to remove")
	}
}

// `benchmark:` and `verify:` are both checked against what ckpctl can carry
// out, because an entry that can never match is worse than no entry — the file
// reads as though the control were covered. `rule:` had no check at all, so a
// typo, or a trailing comment (this parser strips `#` only at the start of a
// line), was published in the deviation document as an expected failure while
// the control it named still gated (Copilot review).
func TestARuleIdThatCanNeverMatchAFindingIsRefused(t *testing.T) {
	for _, bad := range []string{
		"1.2.1 # scanner false positive", // a trailing comment is part of the value
		"typo",
		"4.2.10,",
		"rule 1.2.1",
		"",
		"1.2.x",
		// A controls-file id, not a check id. No finding can carry it, so a
		// waiver naming one is published as an expected failure that nothing
		// can ever match (Copilot review).
		"1",
		"5",
	} {
		src := "rule: " + bad + "\nbenchmark: cis-1.12\njustification:\n  a real reason\n"
		if _, err := ParseWaivers(strings.NewReader(src), "test.conf", ""); err == nil {
			t.Errorf("accepted %q as a rule id — it can never match a kube-bench finding", bad)
		}
	}
}

// The other half of the same guard: the check must not refuse ids kube-bench
// really uses.
//
// The shapes were read off kube-bench v0.16.0's own cfg/cis-1.9 rather than
// assumed. Every check in master, node, policies and controlplane has three
// components -- but etcd.yaml's seven checks have TWO (2.1 through 2.7), so a
// rule requiring three would refuse every etcd control. That is why the shape
// is "at least two", not "exactly three".
//
// A bare integer is NOT among them: 1, 2, 4 and 5 are the ids of the controls
// FILES, and 1.1 and 4.2 are group headings. Findings are per check, so none of
// those can ever be the rule of a FAIL. An earlier version of this test claimed
// otherwise; the cfg says different.
func TestTheRuleIdCheckAcceptsEveryShapeKubeBenchUses(t *testing.T) {
	for _, good := range []string{"2.1", "2.7", "1.2.1", "1.1.12", "4.2.13", "5.1.5"} {
		src := "rule: " + good + "\nbenchmark: cis-1.12\njustification:\n  a real reason\n"
		if _, err := ParseWaivers(strings.NewReader(src), "test.conf", ""); err != nil {
			t.Errorf("refused %q, which is a real kube-bench id: %v", good, err)
		}
	}
	// Surrounding whitespace is trimmed before the shape is checked, so a
	// padded value is the same value and must not be refused.
	if _, err := ParseWaivers(strings.NewReader(
		"rule:   1.2.1  \nbenchmark: cis-1.12\njustification:\n  a real reason\n"), "test.conf", ""); err != nil {
		t.Errorf("refused a padded but perfectly ordinary rule id: %v", err)
	}
}

// Minor zero is a real Kubernetes version, not an absent one. Reading it as
// "no version was available" put a false statement into the auditor's document
// AND dropped the approximation warning, which is the warning a version
// outside the table most needs to carry (Copilot review).
func TestAVersionWhoseMinorIsZeroIsStillAVersion(t *testing.T) {
	w := parse(t, "rule: 1.2.1\nbenchmark: cis-1.12\njustification:\n  a real reason\n")
	doc := w.Deviations(Resolution{
		Benchmark: "cis-1.12", KubeBench: "v0.13.0",
		K8s:   model.K8sVer{Major: 2, Minor: 0},
		Exact: false, Note: "cis-1.12 is the nearest published revision.",
	})

	if strings.Contains(doc, "no cluster version was available") {
		t.Errorf("a version that WAS read is published as unavailable:\n%s", doc)
	}
	if !strings.Contains(doc, "2.0") {
		t.Errorf("the version that was read is not named:\n%s", doc)
	}
	if !strings.Contains(doc, "approximation") {
		t.Errorf("the approximation warning was dropped, which is the one this case needs:\n%s", doc)
	}
}

// The heading scopes the document to one benchmark; the body used to count and
// render every waiver in the file. The parser deliberately permits the same
// rule under several revisions, so the document could state that entries Gate
// will never apply are expected to fail (Copilot review).
func TestTheDocumentCountsOnlyTheBenchmarkItNames(t *testing.T) {
	w := parse(t, `rule: 1.1.12
benchmark: cis-1.12
justification:
  applies to the measured revision
---
rule: 4.2.10
benchmark: cis-1.9
justification:
  belongs to an older revision entirely
`)
	doc := w.Deviations(Resolution{
		Benchmark: "cis-1.12", KubeBench: "v0.13.0",
		K8s: model.K8sVer{Major: 1, Minor: 33}, Exact: true,
	})

	if !strings.Contains(doc, "1 control(s) are expected to FAIL under cis-1.12") {
		t.Errorf("the count is not scoped to the benchmark the document names:\n%s", doc)
	}
	if strings.Contains(doc, "## 4.2.10") {
		t.Errorf("a waiver Gate will not apply is published as a deviation from cis-1.12:\n%s", doc)
	}
	if !strings.Contains(doc, "1 further waiver(s)") {
		t.Errorf("the out-of-scope entry is dropped silently, so the file and the document "+
			"disagree with no explanation:\n%s", doc)
	}
}

// The case that reads worst to an auditor: a file full of waivers, none of them
// for the revision being measured. "No deviations are recorded" would be true
// of the measurement and utterly misleading about the file.
func TestAFileWhoseEntriesAreAllOutOfScopeSaysSo(t *testing.T) {
	w := parse(t, "rule: 4.2.10\nbenchmark: cis-1.9\njustification:\n  an older revision\n")
	doc := w.Deviations(Resolution{
		Benchmark: "cis-1.12", KubeBench: "v0.13.0",
		K8s: model.K8sVer{Major: 1, Minor: 33}, Exact: true,
	})

	// "No FAIL deviations", not "no deviations": a waiver file covers FAILs,
	// and this command does not gate WARN or INFO, so the broader claim was
	// false even for a healthy scan (Copilot review).
	if !strings.Contains(doc, "No FAIL deviations apply to cis-1.12") {
		t.Errorf("the document does not say the file's entries are out of scope:\n%s", doc)
	}
	if strings.Contains(doc, "every control is expected to pass") {
		t.Errorf("the document still claims every control passes, which it cannot know:\n%s", doc)
	}
	if !strings.Contains(doc, "1 waiver(s) in the file are not applied") {
		t.Errorf("an auditor reading this cannot tell the file was not empty:\n%s", doc)
	}
}

// The README and the shipped deviation list must agree on what ships.
//
// They did not. The README said CIS 1.2.1 (anonymous-auth) "is recorded as a
// known deviation either way", and it is not: the list carries 1.1.12 and
// nothing else, and 1.2.1 is a manual WARN, which this gate deliberately does
// not act on — so there was nothing to record and nothing recording it. The
// correction is already written down one test up, in TestShippedWaiverFileIsValid,
// which explains why 1.2.1 was taken OUT. The document simply never caught up
// (Copilot review).
func TestTheREADMEAndTheShippedListAgree(t *testing.T) {
	f, err := os.Open("../../examples/cis-waivers.conf")
	if err != nil {
		t.Fatalf("the shipped deviation list is missing or unreadable: %v", err)
	}
	defer f.Close()
	w, err := ParseWaivers(f, "examples/cis-waivers.conf", "")
	if err != nil {
		t.Fatalf("the shipped deviation list does not parse: %v", err)
	}
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatalf("README not readable: %v", err)
	}
	readme := string(b)

	// A waiver that ships without being named in the README is a deviation an
	// operator inherits without reading about it.
	for _, it := range w.Items {
		if !strings.Contains(readme, it.Rule) {
			t.Errorf("the shipped list waives %s but the README never names it, so the "+
				"deviation arrives unannounced", it.Rule)
		}
	}
	// And the other direction, which is the one that went wrong: the README
	// must not present a rule as a recorded deviation when the list omits it.
	for _, rule := range readmeRulesCalledDeviations(readme) {
		if !w.IsWaived(rule, "cis-1.12") {
			t.Errorf("the README says %s is recorded as a known deviation, but the shipped "+
				"list does not waive it — the document claims a control was excused when "+
				"nothing excuses it", rule)
		}
	}
}

// readmeRulesCalledDeviations returns the rule ids the README presents as being
// in the deviation list, by reading each paragraph that makes that claim.
//
// Prose rather than structure, because the claim is prose. It matches the two
// phrasings the README uses for it and nothing else, so rewording is free and
// only a claim actually made is checked.
func readmeRulesCalledDeviations(readme string) []string {
	var out []string
	for _, para := range strings.Split(readme, "\n\n") {
		if !strings.Contains(para, "recorded as a known deviation") &&
			!strings.Contains(para, "is in the deviation list") {
			continue
		}
		for _, w := range strings.Fields(para) {
			w = strings.Trim(w, ".,`*()")
			if ruleID.MatchString(w) && strings.Count(w, ".") >= 1 {
				out = append(out, w)
			}
		}
	}
	return out
}

// An empty first `rule:` cannot smuggle the keys after it onto the next
// record. Copilot read this as open; it is not, and the reason is worth
// pinning rather than trusting: the rule-id check refuses "" at the line it
// appears on, so nothing after it is ever attached to anything.
func TestEmptyFirstRuleIsRefusedAtItsOwnLine(t *testing.T) {
	in := "rule:\nbenchmark: cis-1.9\nrule: 1.2.1\nbenchmark: cis-1.12\njustification:\n  something\n"

	_, err := ParseWaivers(strings.NewReader(in), "test.conf", "")
	if err == nil {
		t.Fatal("an empty first `rule:` was accepted, so the benchmark after it could attach to the next rule")
	}
	if !strings.Contains(err.Error(), "test.conf:1") {
		t.Errorf("the empty rule was not refused on its own line, so something after it was read first:\n%v", err)
	}
}

// And a genuine second `rule:` keeps the more useful error — the one about a
// missing `---` — rather than a generic duplicate-key message.
func TestASecondRuleStillPointsAtTheMissingSeparator(t *testing.T) {
	in := "rule: 1.2.1\nrule: 1.2.2\nbenchmark: cis-1.12\njustification:\n  x\n"

	_, err := ParseWaivers(strings.NewReader(in), "test.conf", "")
	if err == nil {
		t.Fatal("two rules in one record were accepted")
	}
	if !strings.Contains(err.Error(), "---") {
		t.Errorf("the error no longer names the missing separator, which is the likely cause:\n%v", err)
	}
}

// The generated document must not claim more than a waiver file can say. It
// covers FAILs; WARN and INFO are deliberately not gated, and the documented
// 1.2.1 kubeadm exception is expected to come back WARN.
func TestEmptyDeviationListDoesNotClaimEverythingPasses(t *testing.T) {
	w := &Waivers{Source: "cis-waivers.conf"}
	body := deviationBody(w, "cis-1.12")

	if strings.Contains(body, "every control is expected to pass") {
		t.Errorf("the document claims every control passes, which a FAIL-only waiver set "+
			"cannot say — WARN and INFO are not gated:\n%s", body)
	}
	for _, want := range []string{"FAIL", "WARN"} {
		if !strings.Contains(body, want) {
			t.Errorf("the document does not distinguish %s results:\n%s", want, body)
		}
	}
}
