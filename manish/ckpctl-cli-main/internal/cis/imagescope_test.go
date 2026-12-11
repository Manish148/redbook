package cis

import (
	"os"
	"strings"
	"testing"
)

// pinnedImage is a reference whose tag is deliberately NOT one benchmarkTable
// was diffed against, so BenchmarkTableCovers must answer false for it.
const pinnedImage = "reg:5000/aquasec/kube-bench:v0.99.0"

// unknownBenchmark is shaped exactly like a kube-bench revision but is not in
// this release's table. It stands for "a revision only a newer scanner ships".
const unknownBenchmark = "cis-2.0"

func TestBenchmarkTableCoversAnswersPerTag(t *testing.T) {
	if !BenchmarkTableCovers("") {
		t.Error("the empty image is the default scanner, which is this table's own release")
	}
	if !BenchmarkTableCovers("aquasec/kube-bench:" + KubeBenchVersion) {
		t.Error("the pinned default tag is the table's own release")
	}
	if !BenchmarkTableCovers("reg:5000/aquasec/kube-bench:" + KubeBenchFallbackVersion) {
		t.Errorf("%s ships in the bundle and its mapping was diffed identical; a registry port "+
			"must not be read as the tag either", KubeBenchFallbackVersion)
	}
	if BenchmarkTableCovers(pinnedImage) {
		t.Error("an undiffed tag may map minors differently; the table cannot answer for it")
	}
	// A digest or a bare name can be any build at all, so neither is covered.
	for _, img := range []string{
		"aquasec/kube-bench@sha256:" + strings.Repeat("a", 64),
		"aquasec/kube-bench",
		"reg:5000/aquasec/kube-bench",
	} {
		if BenchmarkTableCovers(img) {
			t.Errorf("%q names no release, so the table cannot claim to describe it", img)
		}
	}
}

// The bug: scan.go and ApplyPin were made tag-aware, ParseWaivers was not. So
// `--image :v0.99.0 --benchmark cis-2.0` was accepted by the scan, and then
// every waiver scoped to cis-2.0 was refused at load — the run could not be
// waived at all, and the error quoted the DEFAULT scanner's revision list back
// at an operator who had deliberately selected a different one (Copilot
// review).
func TestAWaiverScopedToAPinnedScannersRevisionLoads(t *testing.T) {
	src := "rule: 1.2.5\nbenchmark: " + unknownBenchmark + "\njustification:\n  a real reason\n"

	if _, err := ParseWaivers(strings.NewReader(src), "test.conf", pinnedImage); err != nil {
		t.Errorf("refused a waiver scoped to %s while %s was pinned — the scan accepts that "+
			"pairing, so refusing it here makes the run unwaivable: %v",
			unknownBenchmark, pinnedImage, err)
	}

	// Under the DEFAULT scanner the same scope is checkable, and unmatchable,
	// so it must still be refused. Losing this is the whole reason the check
	// exists.
	_, err := ParseWaivers(strings.NewReader(src), "test.conf", "")
	if err == nil {
		t.Fatalf("accepted %s under the default scanner, which does not carry it — the "+
			"deviation would be published against a scope nothing can ever match",
			unknownBenchmark)
	}
	if !strings.Contains(err.Error(), "--image") {
		t.Errorf("the error does not tell the operator how to scope a pinned scanner's "+
			"revision: %v", err)
	}
}

// Shape is not membership. A typo can never name a revision under ANY scanner,
// so pinning an image must not become a way to smuggle one past the check.
func TestAMalformedBenchmarkNameIsRefusedUnderEveryImage(t *testing.T) {
	for _, bad := range []string{"cis_1.9", "1.9", "cis-", "-cis-1.9", "CIS-1.9", "cis 1.9", "cis-1.9;rm"} {
		src := "rule: 1.2.5\nbenchmark: " + bad + "\njustification:\n  a real reason\n"
		for _, img := range []string{"", pinnedImage} {
			if _, err := ParseWaivers(strings.NewReader(src), "test.conf", img); err == nil {
				t.Errorf("accepted %q as a benchmark scope under image %q — it cannot name a "+
					"revision under any scanner", bad, img)
			}
		}
	}
}

// The shape check must not fire on a value that is merely padded: the parser
// trims before checking, so `cis-1.9 ` IS cis-1.9 and refusing it would be a
// false refusal over invisible whitespace.
func TestAPaddedBenchmarkScopeIsTheSameScope(t *testing.T) {
	src := "rule: 1.2.5\nbenchmark:   cis-1.9  \njustification:\n  a real reason\n"
	ws, err := ParseWaivers(strings.NewReader(src), "test.conf", "")
	if err != nil {
		t.Fatalf("refused a padded but ordinary benchmark scope: %v", err)
	}
	if len(ws.Items) != 1 || ws.Items[0].Benchmark != "cis-1.9" {
		t.Fatalf("padding was not trimmed away: %+v", ws)
	}
}

// The shape rule was derived from kube-bench v0.16.0's own cfg/ listing, so the
// listing is pinned here. If a future bump adds a benchmark this rule refuses,
// this test fails instead of an operator's waiver being rejected in the field.
func TestTheShapeRuleAcceptsEveryBenchmarkKubeBenchShips(t *testing.T) {
	for _, real := range []string{
		"ack-1.0", "aks-1.0", "aks-1.7", "aks-1.8",
		"cis-1.10", "cis-1.11", "cis-1.12", "cis-1.20", "cis-1.23",
		"cis-1.24-microk8s", "cis-1.24", "cis-1.5", "cis-1.6-k3s", "cis-1.6",
		"cis-1.7", "cis-1.8", "cis-1.9",
		"eks-1.0.1", "eks-1.1.0", "eks-1.2.0", "eks-1.5.0", "eks-1.7.0",
		"eks-1.8.0", "eks-stig-kubernetes-v1r6",
		"gke-1.0", "gke-1.2.0", "gke-1.6.0", "gke-1.8.0", "gke-1.9.0",
		"k3s-cis-1.23", "k3s-cis-1.24", "k3s-cis-1.7", "k3s-cis-1.8", "k3s-cis-1.9",
		"rh-0.7", "rh-1.0", "rh-1.4", "rh-1.8", "rh-1.9",
		"rke-cis-1.23", "rke-cis-1.24", "rke-cis-1.7",
		"rke2-cis-1.23", "rke2-cis-1.24", "rke2-cis-1.7", "rke2-cis-1.8", "rke2-cis-1.9",
		"tkgi-1.2.53",
	} {
		if !PlausibleBenchmarkName(real) {
			t.Errorf("refused %q, which is a directory kube-bench actually ships", real)
		}
	}
}

// A revision the table DOES carry must load whatever image is named; pinning
// must not turn a good scope into a bad one.
func TestAKnownBenchmarkLoadsUnderEveryImage(t *testing.T) {
	known := KnownBenchmarks()
	if len(known) == 0 {
		t.Fatal("the table carries no benchmarks at all")
	}
	src := "rule: 1.2.5\nbenchmark: " + known[0] + "\njustification:\n  a real reason\n"
	for _, img := range []string{"", pinnedImage, "aquasec/kube-bench:" + KubeBenchVersion} {
		if _, err := ParseWaivers(strings.NewReader(src), "test.conf", img); err != nil {
			t.Errorf("refused %s under image %q: %v", known[0], img, err)
		}
	}
}

// The scan measures ONE Pod on ONE control-plane node. Node-local controls
// therefore speak for that node only, and a report that does not say so invites
// the reader to treat a clean master as a clean cluster (Copilot review).
func TestTheReportStatesWhatWasActuallyMeasured(t *testing.T) {
	note := scanScopeNote("ckp-master-2")
	if !strings.Contains(note, "ckp-master-2") {
		t.Errorf("the note does not name the node that was measured: %q", note)
	}
	for _, must := range []string{"NOT measured", "node-local", "worker"} {
		if !strings.Contains(note, must) {
			t.Errorf("the note never says %q, so the limit is not disclosed: %q", must, note)
		}
	}

	// When the node could not be read the note must still disclose the limit
	// rather than fall silent, which would be the unqualified claim again.
	blank := scanScopeNote("")
	for _, must := range []string{"NOT measured", "control-plane"} {
		if !strings.Contains(blank, must) {
			t.Errorf("with no node name the note stops saying %q: %q", must, blank)
		}
	}
	if strings.Contains(blank, "node ") && !strings.Contains(blank, "one control-plane node") {
		t.Errorf("with no node name the note still claims to name one: %q", blank)
	}
}

// splitJobState must take BOTH markers out of what the operator reads. A marker
// left in the report is machine noise presented as a finding.
func TestSplitJobStateTakesTheNodeAndLeavesNoMarkers(t *testing.T) {
	raw := "[INFO] 1 Control Plane\n" +
		scanNodeMarker + "ckp-master-1\n" +
		"[FAIL] 1.2.5 Ensure that the --kubelet-certificate-authority argument is set\n" +
		jobStateMarker + "complete\n"

	state, node, report := splitJobState(raw)
	if state != "complete" {
		t.Errorf("state = %q, want complete", state)
	}
	if node != "ckp-master-1" {
		t.Errorf("node = %q, want ckp-master-1", node)
	}
	if strings.Contains(report, scanNodeMarker) || strings.Contains(report, jobStateMarker) {
		t.Errorf("a marker survived into the report the operator reads:\n%s", report)
	}
	if !strings.Contains(report, "1.2.5") || !strings.Contains(report, "Control Plane") {
		t.Errorf("real output was dropped along with the markers:\n%s", report)
	}
}

// The node line is best-effort: it is read before the Job is deleted, and that
// read can fail. Missing it must cost the node name and nothing else.
func TestSplitJobStateSurvivesAMissingNodeLine(t *testing.T) {
	raw := "[PASS] 4.2.1 kubelet\n" + jobStateMarker + "failed\n"
	state, node, report := splitJobState(raw)
	if state != "failed" {
		t.Errorf("state = %q, want failed", state)
	}
	if node != "" {
		t.Errorf("node = %q, want empty when the marker is absent", node)
	}
	if !strings.Contains(report, "4.2.1") {
		t.Errorf("the report lost its content:\n%s", report)
	}
}

// Scan's own comment on splitJobState records the failure this guards: "a test
// of the stripping helper would still pass while the caller regressed". The
// same is true of the scope note -- scanScopeNote can be perfect while nobody
// prints it, and Scan takes a *runner.Runner against a live cluster, so there
// is no way to observe its output from a unit test.
//
// So the call site itself is asserted, from source. It is an unusual test, but
// it fails on the regression that actually happened before, and a green test
// suite that cannot see the bug is worse than an odd-looking one.
func TestScanActuallyPrintsTheScopeItMeasured(t *testing.T) {
	src, err := os.ReadFile("scan.go")
	if err != nil {
		t.Fatalf("cannot read scan.go: %v", err)
	}
	body := string(src)

	call := strings.Index(body, "scanScopeNote(scanNode)")
	if call < 0 {
		t.Fatal("Scan never prints scanScopeNote, so the report makes an unqualified claim " +
			"about a cluster of which one node was measured")
	}
	// It has to be printed to the operator's log, not computed and dropped.
	if !strings.Contains(body, "fmt.Fprint(log, scanScopeNote(scanNode))") {
		t.Error("the scope note is not written to the report log")
	}
	// And before the verdict: a limit disclosed after the conclusion is a
	// footnote to a claim the reader has already accepted.
	summary := strings.Index(body, `"\n=== %s ===\n", g.Summary`)
	if summary < 0 {
		t.Fatal("the summary line moved; this guard needs updating with it")
	}
	if call > summary {
		t.Error("the scope is disclosed after the verdict, so the verdict is read unqualified")
	}
}

// Pinning a benchmark says "do not guess the revision". It does not say "forget
// which scanner ran" -- but both pin sites cleared Note outright, so
// `--image <reg>/aquasec/kube-bench:v0.15.6 --benchmark cis-1.9` published a
// document that named the revision and no longer named the binary that produced
// it. The comment beside one of them already claimed the record survived
// (Copilot review).
func TestPinningABenchmarkKeepsTheRecordOfWhichScannerRan(t *testing.T) {
	k8s := ver(t, "1.34.3")

	bm, err := DeviationBenchmark(k8s, "reg:5000/aquasec/kube-bench:"+KubeBenchFallbackVersion, "cis-1.9")
	if err != nil {
		t.Fatalf("refused a good pin: %v", err)
	}
	if bm.Benchmark != "cis-1.9" || !bm.Exact {
		t.Errorf("the pin did not take: %+v", bm)
	}
	if !strings.Contains(bm.Note, KubeBenchFallbackVersion) {
		t.Errorf("pinning erased the record that a non-default scanner ran: %q", bm.Note)
	}
	// Its table IS carried, so nothing should claim the pin went unchecked.
	if strings.Contains(bm.Note, "taken as given") {
		t.Errorf("a checkable pin was reported as unchecked: %q", bm.Note)
	}

	// An undiffed scanner: BOTH facts have to be stated -- which binary ran,
	// and that ckpctl could not check the name against it.
	un, err := DeviationBenchmark(k8s, pinnedImage, unknownBenchmark)
	if err != nil {
		t.Fatalf("refused a pin under an uncovered image, which is the case the pin exists for: %v", err)
	}
	if !strings.Contains(un.Note, "v0.99.0") {
		t.Errorf("the scanner that ran is not named: %q", un.Note)
	}
	if !strings.Contains(un.Note, "taken as given") {
		t.Errorf("an unchecked pin is not disclosed as unchecked: %q", un.Note)
	}

	// The default scanner with a pin has nothing to disclose, and inventing a
	// note there would train the reader to skip them.
	def, err := DeviationBenchmark(k8s, "", "cis-1.9")
	if err != nil {
		t.Fatalf("refused a plain pin: %v", err)
	}
	if def.Note != "" {
		t.Errorf("noise on the ordinary path: %q", def.Note)
	}
}

// The same shape rule the waiver loader applies must apply to --benchmark, or
// `--deviations --benchmark cis_1.9` publishes a document scoped to a revision
// that cannot exist under any scanner.
func TestAPinnedBenchmarkMustAlsoBeShapedLikeOne(t *testing.T) {
	k8s := ver(t, "1.34.3")
	for _, bad := range []string{"cis_1.9", "1.9", "nonsense", "CIS-1.9"} {
		for _, img := range []string{"", pinnedImage} {
			if _, err := DeviationBenchmark(k8s, img, bad); err == nil {
				t.Errorf("accepted --benchmark %q under image %q", bad, img)
			}
		}
	}
}

// appendNote exists so a second note cannot silently replace the first. That is
// the whole point of extracting it, and one call site had been left hand-rolled.
func TestASecondNoteNeverReplacesTheFirst(t *testing.T) {
	if got := appendNote("", "first"); got != "first" {
		t.Errorf("appendNote(%q, %q) = %q", "", "first", got)
	}
	joined := appendNote("first", "second")
	if !strings.Contains(joined, "first") || !strings.Contains(joined, "second") {
		t.Errorf("a note was dropped when two were joined: %q", joined)
	}

	// Through the real path: an untagged --image and an uncheckable pin are two
	// independent disclosures, and both have to survive.
	k8s := ver(t, "1.34.3")
	bm, err := DeviationBenchmark(k8s, "reg:5000/aquasec/kube-bench", unknownBenchmark)
	if err != nil {
		t.Fatalf("refused an untagged image with a pin: %v", err)
	}
	if !strings.Contains(bm.Note, "taken as given") {
		t.Errorf("the unchecked pin is not disclosed: %q", bm.Note)
	}
}

// The scope note must not put the control-plane sections on the cluster-wide
// side of the line.
//
// This Job mounts /etc/kubernetes, /var/lib/etcd and the systemd units FROM
// THE NODE IT RUNS ON, so apiserver flags, manifest permissions and etcd
// ownership are read from one master. Saying they "speak for the cluster" told
// the reader a second master had been measured when it had not (Copilot
// review). Only the section 5 policy controls are read through the API.
func TestScopeNoteDoesNotClaimControlPlaneIsClusterWide(t *testing.T) {
	note := scanScopeNote("ckp-master-1")

	// The old claim, in the shape it took.
	if strings.Contains(note, "Cluster-wide controls (apiserver") ||
		strings.Contains(note, "etcd, policies) speak for the cluster") {
		t.Errorf("the note still says the control-plane sections speak for the cluster:\n%s", note)
	}
	// It has to name what IS cluster-scoped, or the correction is just a deletion.
	if !strings.Contains(note, "policy controls") || !strings.Contains(note, "API") {
		t.Errorf("the note does not say which controls genuinely speak for the cluster:\n%s", note)
	}
	// And it has to say the control-plane files came from this one node.
	for _, want := range []string{"apiserver", "etcd", "node-local"} {
		if !strings.Contains(note, want) {
			t.Errorf("the note does not place %q on the node-local side:\n%s", want, note)
		}
	}
}
