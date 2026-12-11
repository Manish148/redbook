package cis

import (
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// --report-only exempts unwaived FAILs. It must NOT exempt a report nobody
// could read.
//
// The two are different claims. "These controls failed and I am choosing not to
// fail the command" is a judgement about a cluster that was measured. "No check
// results could be read" means nothing was measured at all, so there is no
// report to be report-only about. Swallowing it meant a completed Job whose
// output was empty, truncated, or reformatted by a future kube-bench exited 0 —
// the same silent success the gate exists to remove, reinstated behind a flag
// whose help text only promises to exempt unwaived FAILs (Copilot review).
func TestReportOnlyDoesNotExemptAnUnreadableReport(t *testing.T) {
	for _, report := range []string{
		"",
		"Error from server (NotFound)",
		"no logs (image pull failed?)",
		"[INFO] 1 Control Plane Security Configuration\n", // headers only: nothing was checked
	} {
		g := Gate(report, nil, "cis-1.12")
		note, err := GateOutcome(g, true)
		if err == nil {
			t.Errorf("--report-only exited 0 on a report with no check results: %q (note=%q)", report, note)
		}
		// It must fail as UNREADABLE, not get folded into the FAIL wording — the
		// operator has to know the scan produced nothing, not that a control failed.
		if err != nil && !strings.Contains(err.Error(), "no CIS check results") {
			t.Errorf("wrong error for an unreadable report %q: %v", report, err)
		}
	}
}

// The other half of the same branch: --report-only must still do its job.
// A fix that made every report-only run fail would "pass" the test above while
// destroying the flag.
func TestReportOnlyStillExemptsUnwaivedFails(t *testing.T) {
	report := "[FAIL] 1.2.1 Ensure that the --anonymous-auth argument is set to false\n[PASS] 1.1.1 fine\n"
	g := Gate(withSummary(report), nil, "cis-1.12")

	note, err := GateOutcome(g, true)
	if err != nil {
		t.Errorf("--report-only failed the command on an unwaived FAIL: %v", err)
	}
	if !strings.Contains(note, "would have failed") || !strings.Contains(note, "1.2.1") {
		t.Errorf("--report-only did not report the FAIL it declined to act on: %q", note)
	}

	// Without the flag the same report must fail, and print no note.
	note, err = GateOutcome(g, false)
	if err == nil {
		t.Error("an unwaived FAIL did not fail the command without --report-only")
	}
	if note != "" {
		t.Errorf("a gating run printed a report-only note: %q", note)
	}
}

// A clean report returns nothing to print and nothing to fail on, either way.
func TestGateOutcomeIsSilentOnACleanReport(t *testing.T) {
	g := Gate(withSummary("[PASS] 1.1.1 fine\n[WARN] 4.2.6 manual\n"), nil, "cis-1.12")
	for _, reportOnly := range []bool{true, false} {
		note, err := GateOutcome(g, reportOnly)
		if err != nil {
			t.Errorf("reportOnly=%v: a clean report failed the command: %v", reportOnly, err)
		}
		if note != "" {
			t.Errorf("reportOnly=%v: a clean report printed %q", reportOnly, note)
		}
	}
}

// --deviations must name the kube-bench that --image actually selects.
//
// The branch skipped WithImage entirely, so generating the document with
// `--image <registry>/aquasec/kube-bench:v0.15.6` printed "kube-bench v0.16.0":
// a citable document naming a scanner that never ran. WithImage exists
// precisely to stop that on the scan header; the published document had no
// reason to be exempt (Copilot review).
func TestDeviationBenchmarkNamesTheImageThatRan(t *testing.T) {
	k8s, _ := model.ParseK8sVersion("1.34.3")
	const other = "v0.15.6"
	if other == KubeBenchVersion {
		t.Fatalf("this test needs a tag that differs from the default %s", KubeBenchVersion)
	}

	bm, err := DeviationBenchmark(k8s, "10.0.1.164:5000/aquasec/kube-bench:"+other, "")
	if err != nil {
		t.Fatal(err)
	}
	if bm.KubeBench != other {
		t.Errorf("the resolution names kube-bench %q, but --image selected %s", bm.KubeBench, other)
	}

	// Assert on the rendered DOCUMENT, not just the struct: that is what gets
	// cited, and it is where the wrong version was printed.
	w := parse(t, "rule: 1.2.1\nbenchmark: cis-1.12\njustification:\n  reason\n")
	out := w.Deviations(bm)
	if !strings.Contains(out, other) {
		t.Errorf("the published document does not name kube-bench %s:\n%s", other, out)
	}
	// Scoped to the headline. The note below it names the default
	// DELIBERATELY — it discloses that the benchmark table came from %s's
	// kube-bench while the image selected another. The defect was the headline
	// claim, not the disclosure.
	parts := strings.SplitN(out, "Scoped to", 2)
	if len(parts) != 2 {
		t.Fatalf("the document has no headline naming what it is scoped to:\n%s", out)
	}
	head := firstLine(parts[1])
	if strings.Contains(head, KubeBenchVersion) {
		t.Errorf("the document's headline still claims kube-bench %s ran: %q", KubeBenchVersion, head)
	}
	if !strings.Contains(head, other) {
		t.Errorf("the document's headline does not name kube-bench %s: %q", other, head)
	}
}

// An explicit --benchmark supersedes the approximation note, but NOT the record
// of which kube-bench was selected. Clearing the tag along with the note would
// put the default version back into the document by another route.
func TestDeviationBenchmarkPinKeepsTheImageVersion(t *testing.T) {
	k8s, _ := model.ParseK8sVersion("1.34.3")
	const other = "v0.15.6"
	bm, err := DeviationBenchmark(k8s, "reg:5000/aquasec/kube-bench:"+other, "cis-1.12")
	if err != nil {
		t.Fatal(err)
	}
	if bm.Benchmark != "cis-1.12" {
		t.Errorf("the pin was not applied: %+v", bm)
	}
	if bm.KubeBench != other {
		t.Errorf("the pin discarded the image version: %q", bm.KubeBench)
	}
}

// The default image path leaves the resolution exactly as it was, so this fix
// does not turn every ordinary run into an "APPROXIMATE" one — and an empty
// --image must NOT be validated as a reference, because the default is derived
// from cfg.Registry, which nothing validates. Sending it through ValidImageRef
// would let a malformed registry break a local, read-only command that never
// contacts a registry (a hole the first cut of this fix opened).
func TestDeviationBenchmarkLeavesTheDefaultAlone(t *testing.T) {
	k8s, _ := model.ParseK8sVersion("1.34.3")
	base := ResolveBenchmark(k8s)
	for _, img := range []string{"", "   "} {
		bm, err := DeviationBenchmark(k8s, img, "")
		if err != nil {
			t.Fatalf("the default --image was rejected (%q): %v", img, err)
		}
		if bm != base {
			t.Errorf("the default image changed the resolution:\n got %+v\nwant %+v", bm, base)
		}
	}
	// And the default really does carry the default tag, which is why skipping
	// WithImage for it is equivalent rather than merely convenient.
	if got := kubeBenchTag(DefaultImage(&model.Config{})); got != KubeBenchVersion {
		t.Errorf("DefaultImage no longer carries %s (got %q); the deviations path "+
			"must resolve it explicitly again", KubeBenchVersion, got)
	}
}

// A typo'd --image must be refused rather than printed into the document. The
// scan path validates it; the document path had no validation at all.
func TestDeviationBenchmarkRejectsABadImage(t *testing.T) {
	k8s, _ := model.ParseK8sVersion("1.34.3")
	for _, bad := range []string{"not a ref", "kube-bench:v1 ; rm -rf /"} {
		if _, err := DeviationBenchmark(k8s, bad, ""); err == nil {
			t.Errorf("a malformed --image was accepted: %q", bad)
		}
	}
}

// An unknown --benchmark must be refused here too, not published.
func TestDeviationBenchmarkRejectsAnUnknownBenchmark(t *testing.T) {
	k8s, _ := model.ParseK8sVersion("1.34.3")
	if _, err := DeviationBenchmark(k8s, "reg:5000/aquasec/kube-bench:"+KubeBenchVersion, "cis-9.99"); err == nil {
		t.Error("an unknown --benchmark was accepted into a published document")
	}
}

// --deviations applies no Job and reads no report — its own help says "without
// running a scan" — and the Kubernetes version it prints comes from the
// recorded cluster configuration, not from the cluster. Calling that "Measured
// against" made a document written to be cited assert an audit that never
// happened.
func TestTheDeviationDocumentDoesNotClaimAScanHappened(t *testing.T) {
	k8s, _ := model.ParseK8sVersion("1.34.3")
	bm, err := DeviationBenchmark(k8s, "10.0.1.164:5000/aquasec/kube-bench:"+KubeBenchVersion, "")
	if err != nil {
		t.Fatal(err)
	}
	out := parse(t, "rule: 1.2.1\nbenchmark: cis-1.12\njustification:\n  reason\n").Deviations(bm)

	if strings.Contains(out, "Measured against") {
		t.Errorf("the document claims a measurement that --deviations never makes:\n%s", out)
	}
	if !strings.Contains(out, "not the result of a scan") {
		t.Errorf("the document does not say it is not a scan result, so a reader may take it for one:\n%s", out)
	}
}

// Verify decides whether the waiver is applied at all, so a document that omits
// it renders two completely different proof obligations identically and tells
// an auditor a rule is expected to FAIL without saying the excuse is
// conditional.
func TestTheDeviationDocumentSaysWhetherAWaiverIsConditional(t *testing.T) {
	k8s, _ := model.ParseK8sVersion("1.34.3")
	bm, err := DeviationBenchmark(k8s, "10.0.1.164:5000/aquasec/kube-bench:"+KubeBenchVersion, "")
	if err != nil {
		t.Fatal(err)
	}

	conditional := parse(t, "rule: 1.1.12\nbenchmark: cis-1.12\nverify: etcd-data-dir-ownership\njustification:\n  the scanner cannot resolve uid 998\n").Deviations(bm)
	if !strings.Contains(conditional, "etcd-data-dir-ownership") {
		t.Errorf("the document does not name the host check the waiver depends on:\n%s", conditional)
	}

	plain := parse(t, "rule: 1.2.1\nbenchmark: cis-1.12\njustification:\n  accepted risk\n").Deviations(bm)
	if !strings.Contains(plain, "Not conditional on any host check") {
		t.Errorf("the document does not distinguish an unconditional waiver from a conditional one:\n%s", plain)
	}
	if conditional == plain {
		t.Error("a conditional waiver and an unconditional one render identically")
	}
}

// GateOutcome returns (note, error). Error last is the Go convention, and a
// swap here is silent: both call sites would still compile if the two returns
// were transposed, because one is a string and one an error only until someone
// makes them both interfaces. Pinning the order means a future reshuffle fails
// here rather than in a release.
func TestGateOutcomeReturnsTheErrorLast(t *testing.T) {
	g := Gate(withSummary("[FAIL] 1.2.1 anonymous-auth\n"), nil, "cis-1.12")
	note, err := GateOutcome(g, false)
	if err == nil {
		t.Fatal("an unwaived FAIL did not produce an error, so the gate does not gate")
	}
	if note != "" {
		t.Errorf("a gating run printed a report-only note: %q", note)
	}

	note, err = GateOutcome(g, true)
	if err != nil {
		t.Errorf("--report-only returned an error: %v", err)
	}
	if !strings.Contains(note, "NOT failing the command") {
		t.Errorf("--report-only did not explain what it skipped: %q", note)
	}
}
