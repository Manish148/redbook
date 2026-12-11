package cis

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// NGCO-337. cis-scan pinned kube-bench v0.10.7 and passed no --benchmark, so
// kube-bench read the cluster version and picked a benchmark from its own
// table. v0.10.7's table stops at Kubernetes 1.31 — below EVERY version in our
// bundle manifest (1.32, 1.33, 1.34, 1.35). Rakesh hit this on 1.33.
//
// Two separate failures came out of that: the scan would not run at all on an
// unmapped version, and even when it ran the report never said which benchmark
// it used, which is the one thing a compliance claim has to state.

func ver(t *testing.T, s string) model.K8sVer {
	t.Helper()
	v, err := model.ParseK8sVersion(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return v
}

// Every version in the bundle manifest must resolve to something runnable. This
// is the test that would have failed before the kube-bench bump.
func TestEveryShippedVersionResolves(t *testing.T) {
	// From internal/bundle/manifest.json.
	for _, s := range []string{"1.32.11", "1.33.7", "1.34.3", "1.35.1", "1.35.6"} {
		r := ResolveBenchmark(ver(t, s))
		if r.Benchmark == "" {
			t.Errorf("%s resolves to no benchmark — cis-scan cannot run on a version we ship", s)
		}
	}
}

// 1.32 through 1.34 are covered exactly, and all land on the SAME benchmark.
// That matters beyond correctness: one benchmark across the supported range
// means one deviation list, instead of a different set of expected FAILs per
// Kubernetes version.
func TestSupportedVersionsShareOneBenchmark(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range []string{"1.32.11", "1.33.7", "1.34.3"} {
		r := ResolveBenchmark(ver(t, s))
		if !r.Exact {
			t.Errorf("%s should be an exact match, got approximate (%s)", s, r.Note)
		}
		seen[r.Benchmark] = true
	}
	if len(seen) != 1 {
		t.Errorf("1.32-1.34 span %d benchmarks %v — the deviation list would have to fork per version", len(seen), seen)
	}
}

// 1.35 has no published benchmark. It must still produce a scan, and it must be
// flagged as approximate — reporting "cis-1.12" for a 1.35 cluster without
// saying so would be the dishonest version of this.
func TestUnmappedVersionFallsBackButIsFlagged(t *testing.T) {
	r := ResolveBenchmark(ver(t, "1.35.6"))

	if r.Benchmark == "" {
		t.Fatal("1.35 produced no benchmark — the scan would not run at all")
	}
	if r.Exact {
		t.Error("1.35 is not in any published benchmark table; it must not be reported as an exact match")
	}
	if r.Note == "" {
		t.Error("no note explaining the fallback — the report would silently imply 1.35 was covered")
	}
	if !strings.Contains(r.String(), "APPROXIMATE") {
		t.Errorf("the printed triple hides the approximation: %q", r.String())
	}
	// It should fall back DOWN to the newest published, not to something random.
	if r.Benchmark != benchmarkTable[34] {
		t.Errorf("1.35 fell back to %s, want the newest published (%s)", r.Benchmark, benchmarkTable[34])
	}
}

// The header is the whole point of the ticket: a saved report has to say what it
// was measured against, without anyone reconstructing it from the run date.
func TestResolutionNamesAllThreeVersions(t *testing.T) {
	r := ResolveBenchmark(ver(t, "1.34.3"))
	s := r.String()
	for _, want := range []string{"1.34.3", KubeBenchVersion, "cis-1.12"} {
		if !strings.Contains(s, want) {
			t.Errorf("report header %q omits %q", s, want)
		}
	}
	if strings.Contains(s, "APPROXIMATE") {
		t.Errorf("1.34 is an exact match but the header calls it approximate: %q", s)
	}
}

// The pinned kube-bench must actually cover what we ship. This is the guard
// against a future bump that silently regresses the range — v0.10.7 stopped at
// 1.31 and nothing caught it.
func TestPinnedKubeBenchCoversTheSupportedRange(t *testing.T) {
	if _, ok := benchmarkTable[34]; !ok {
		t.Fatalf("kube-bench %s no longer covers Kubernetes 1.34, which is in the bundle manifest", KubeBenchVersion)
	}
	if strings.HasPrefix(KubeBenchVersion, "v0.10.") {
		t.Error("kube-bench is back on the v0.10.x line, whose table stops at Kubernetes 1.31 — " +
			"below every version we ship")
	}
}

// An explicit --benchmark must win over the table, and must not be labelled
// approximate: the operator asked for it deliberately.
func TestOperatorOverrideIsHonouredAndNotFlagged(t *testing.T) {
	cfg := &model.Config{K8sVersion: "1.35.6", Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}}}

	// Through ApplyPin, which is the code Scan runs. The previous version of
	// this test performed the override assignment itself and then asserted on
	// its own result, so deleting Scan's override branch left it green
	// (Copilot review).
	bm := ResolveBenchmark(ver(t, cfg.K8sVersion))
	if bm.Exact {
		t.Fatal("fixture assumption broken: 1.35 should resolve approximately")
	}

	got, header := ApplyPin(bm, "cis-2.0", nil)
	if got.Benchmark != "cis-2.0" {
		t.Errorf("the pin was not applied: benchmark=%q", got.Benchmark)
	}
	if !got.Exact {
		t.Error("an explicitly pinned benchmark is exact by definition; it was left approximate")
	}
	if got.Note != "" {
		t.Errorf("the approximation note survived the pin: %q", got.Note)
	}
	if !strings.Contains(header, "cis-2.0") || !strings.Contains(header, "pinned with --benchmark") {
		t.Errorf("the header does not say what was pinned or that it was pinned: %q", header)
	}
	if strings.Contains(header, "APPROXIMATE") {
		t.Errorf("an explicitly pinned benchmark should not be labelled approximate: %q", header)
	}
}

// A pin must beat an unreadable cluster version — the one case where the
// operator has no other way to name a benchmark. Without this branch the pin
// is discarded exactly when it is the only thing left.
func TestPinBeatsAnUnreadableClusterVersion(t *testing.T) {
	got, header := ApplyPin(Resolution{}, "cis-1.12", errors.New("bad version"))

	if got.Benchmark != "cis-1.12" || !got.Exact {
		t.Errorf("the pin lost to an unreadable version: benchmark=%q exact=%v", got.Benchmark, got.Exact)
	}
	if strings.Contains(header, "auto-detect") {
		t.Errorf("the header offers auto-detection although a benchmark was pinned: %q", header)
	}
}

// No pin and no readable version: hand it to kube-bench and say so, including
// what that costs the waivers.
func TestNoPinAndNoVersionFallsBackToAutoDetection(t *testing.T) {
	got, header := ApplyPin(Resolution{Benchmark: "cis-1.12"}, "", errors.New("bad version"))

	if got.Benchmark != "" {
		t.Errorf("a benchmark was invented for a cluster whose version could not be read: %q", got.Benchmark)
	}
	for _, want := range []string{"auto-detect", "--benchmark"} {
		if !strings.Contains(header, want) {
			t.Errorf("the header does not mention %q, so the operator is not told how to fix it: %q", want, header)
		}
	}
}

// --benchmark is operator input that lands in the kube-bench Job's args list
// AND in the shell script that applies the Job, so it is interpolated into two
// contexts at once. NGCO-268 already made every script input shell-quoted in
// this repo; this keeps the same promise for a value added later.
func TestBenchmarkNameRejectsInjection(t *testing.T) {
	for _, bad := range []string{
		`cis-1.12"; rm -rf /; echo "`, // break out of the YAML string into the shell
		`cis-1.12", "--extra`,         // inject another arg into the args list
		"cis#1.12",                    // the sed delimiter
		"cis 1.12",                    // whitespace splits the arg
		"$(id)",                       // command substitution
		"`id`",                        // the other command substitution
		"../../etc/passwd",            // path traversal
		"",                            // empty
		strings.Repeat("a", 100),      // absurd length
	} {
		if ValidBenchmarkName(bad) {
			t.Errorf("accepted %q, which reaches a sudo'd shell and a YAML args list", bad)
		}
	}
}

// The real names must still pass, or the flag is useless.
func TestBenchmarkNameAcceptsRealNames(t *testing.T) {
	for _, ok := range []string{"cis-1.12", "cis-2.0", "cis-1.10", "eks-1.5.0", "rke2-cis-1.24"} {
		if !ValidBenchmarkName(ok) {
			t.Errorf("rejected %q, which is a real kube-bench benchmark name", ok)
		}
	}
}

// --image lands in a sed expression inside DOUBLE quotes, in a script run
// through `sudo bash -c`. Inside double quotes $(...) and backticks expand, so
// an unvalidated image reference is command execution as root.
//
// --benchmark right beside it was already validated and this one was not, which
// is the worse half of an inconsistency: NGCO-268 shell-quoted every script
// input in this repo, and this input arrived after that sweep.
func TestImageRefRejectsInjection(t *testing.T) {
	for _, bad := range []string{
		`reg:5000/aquasec/kube-bench:v1$(id)`,
		"reg:5000/x:v1`id`",
		`reg:5000/x:v1"; rm -rf /; echo "`,
		"reg:5000/x:v1#evil", // the sed delimiter
		"reg:5000/x v1",      // whitespace splits the expression
		"reg:5000/x:v1\nid",  // newline
		"$(id)",
		"",
		strings.Repeat("a", 300),
	} {
		if ValidImageRef(bad) {
			t.Errorf("accepted %q, which reaches a sudo'd shell", bad)
		}
	}
}

func TestImageRefAcceptsRealReferences(t *testing.T) {
	for _, ok := range []string{
		"aquasec/kube-bench:v0.16.0",
		"10.0.1.164:5000/aquasec/kube-bench:v0.16.0",
		"registry.coredge.io/cdc/aquasec/kube-bench:v0.16.0",
		"aquasec/kube-bench@sha256:0123456789abcdef",
	} {
		if !ValidImageRef(ok) {
			t.Errorf("rejected %q, which is a real image reference", ok)
		}
	}
}

// The header must name the kube-bench that actually ran.
//
// Resolution stamped KubeBenchVersion unconditionally, so
// `--image <reg>/aquasec/kube-bench:v0.15.6` — the fallback tag the bundle now
// carries — produced a saved report claiming v0.16.0 had run. A report naming
// the wrong scanner version is worse than one naming none, because it gets
// cited (Copilot review).
func TestResolutionNamesTheImageThatActuallyRan(t *testing.T) {
	k8s := ver(t, "1.34.3")
	base := ResolveBenchmark(k8s)

	same := base.WithImage("reg:5000/aquasec/kube-bench:" + KubeBenchVersion)
	if same.KubeBench != KubeBenchVersion || !same.Exact {
		t.Errorf("the pinned tag should change nothing: %+v", same)
	}

	// A tag this table was never diffed against. The report must name it AND
	// stop calling the resolution exact.
	other := base.WithImage("reg:5000/aquasec/kube-bench:v0.11.0")
	if other.KubeBench != "v0.11.0" {
		t.Errorf("header names %s, but --image selected v0.11.0", other.KubeBench)
	}
	if other.Exact {
		t.Error("an undiffed kube-bench may carry a different table; the result cannot be called exact")
	}
	if !strings.Contains(other.Note, "v0.11.0") || !strings.Contains(other.String(), "v0.11.0") {
		t.Errorf("the mismatch is not disclosed: note=%q header=%q", other.Note, other.String())
	}

	// The OTHER tag the bundle ships is a different case, and conflating the
	// two was the bug: its plain-Kubernetes version_mapping was diffed against
	// this table and found identical, which is what tableTags records. Calling
	// that APPROXIMATE told the reader to discount a correct answer, and
	// contradicted the evidence written beside it (Copilot review).
	alt := base.WithImage("reg:5000/aquasec/kube-bench:" + KubeBenchFallbackVersion)
	if alt.KubeBench != KubeBenchFallbackVersion {
		t.Errorf("header names %s, but --image selected %s", alt.KubeBench, KubeBenchFallbackVersion)
	}
	if !alt.Exact {
		t.Errorf("selecting %s, whose table this file states is identical, was reported as "+
			"approximate", KubeBenchFallbackVersion)
	}
	if alt.Benchmark != base.Benchmark {
		t.Errorf("the benchmark changed to %s under a tag with an identical table", alt.Benchmark)
	}
	if !strings.Contains(alt.Note, KubeBenchFallbackVersion) {
		t.Errorf("the report does not say which scanner ran: %q", alt.Note)
	}
	if strings.Contains(alt.String(), "APPROXIMATE") {
		t.Errorf("header still calls the result approximate: %q", alt.String())
	}
}

// A registry port must not be mistaken for an image tag.
func TestImageTagParsingIgnoresRegistryPort(t *testing.T) {
	for _, tc := range []struct{ image, want string }{
		{"reg:5000/aquasec/kube-bench:v0.15.6", "v0.15.6"},
		{"reg:5000/aquasec/kube-bench", ""},
		{"aquasec/kube-bench@sha256:abc", ""},
		{"aquasec/kube-bench:v0.15.6", "v0.15.6"},
	} {
		if got := kubeBenchTag(tc.image); got != tc.want {
			t.Errorf("kubeBenchTag(%q) = %q, want %q", tc.image, got, tc.want)
		}
	}
}

// An unreadable cluster version must not be printed as a real one.
func TestUnknownClusterVersionIsNotPrintedAsZero(t *testing.T) {
	r := ResolveBenchmark(model.K8sVer{})
	if strings.Contains(r.String(), "v0.0.0") {
		t.Errorf("the header puts a version no cluster ever had into the report: %q", r.String())
	}
	if !strings.Contains(r.String(), "unknown") {
		t.Errorf("the header does not say the version is unknown: %q", r.String())
	}
}

// Input is validated before any node is touched.
//
// EnsureKeyAuth sweeps the whole inventory over SSH, so rejecting a typo'd
// --image or --benchmark after it means the cheapest possible refusal still
// costs a round trip per node — the same complaint NGCO-405 was raised about on
// the upgrade path (opencode review).
func TestInputIsValidatedBeforeTouchingNodes(t *testing.T) {
	src, err := os.ReadFile("scan.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)

	// The CALL, not the word — the comment above it names EnsureKeyAuth too.
	auth := strings.Index(body, "run.EnsureKeyAuth(")
	if auth < 0 {
		t.Fatal("the EnsureKeyAuth call is gone; if that is deliberate, delete this test with it")
	}
	// PlausibleBenchmarkName is listed because it must run UNCONDITIONALLY:
	// scoping it to images whose table ckpctl carries left the real scan
	// accepting `--benchmark nonsense` behind an unrecognised --image, while
	// --deviations and the waiver parser both refused the same value (Copilot
	// review).
	for _, check := range []string{"ValidImageRef(image)", "ValidBenchmarkName(pinned)", "PlausibleBenchmarkName(pinned)"} {
		at := strings.Index(body, check)
		if at < 0 {
			t.Errorf("%s is not called at all", check)
			continue
		}
		if at > auth {
			t.Errorf("%s runs AFTER EnsureKeyAuth, so a typo costs an SSH sweep of every node "+
				"before the command refuses", check)
		}
	}
	// And the shape check must not sit inside the table-scoped branch, which is
	// what made it conditional in the first place.
	shape := strings.Index(body, "PlausibleBenchmarkName(pinned)")
	covers := strings.Index(body, "BenchmarkTableCovers(image)")
	if shape >= 0 && covers >= 0 && shape > covers {
		t.Error("PlausibleBenchmarkName runs after BenchmarkTableCovers, so an image whose " +
			"table ckpctl does not carry skips the shape check entirely")
	}
}

// A digest-only or untagged image can be any build, so the report must not
// claim the default version ran (Copilot review).
func TestUntaggedImageIsNotStampedWithTheDefaultVersion(t *testing.T) {
	base := ResolveBenchmark(ver(t, "1.34.3"))
	for _, image := range []string{
		"aquasec/kube-bench@sha256:0123456789abcdef",
		"reg:5000/aquasec/kube-bench",
	} {
		r := base.WithImage(image)
		if strings.Contains(r.String(), KubeBenchVersion) && !strings.Contains(r.String(), "resolved") {
			t.Errorf("%q produced a report claiming %s ran: %q", image, KubeBenchVersion, r.String())
		}
		if r.Exact {
			t.Errorf("%q gives no version, so the result cannot be called exact", image)
		}
		if !strings.Contains(r.Note, "no tag") {
			t.Errorf("%q: the report does not say the version is undeterminable: %q", image, r.Note)
		}
	}
}

// Only Kubernetes 1.x exists, and the table is keyed by minor alone.
//
// Without a major-version guard, "2.34.0" — which ParseK8sVersion accepts —
// resolved as an EXACT match to cis-1.12 and produced a confident compliance
// header for a version no benchmark covers (Copilot review).
func TestNonOneDotXIsNotAnExactMatch(t *testing.T) {
	for _, v := range []string{"2.34.0", "0.34.0", "3.32.1"} {
		r := ResolveBenchmark(ver(t, v))
		if r.Exact {
			t.Errorf("%s resolved as an exact benchmark match", v)
		}
		if !strings.Contains(r.Note, "not a 1.x version") {
			t.Errorf("%s: the report does not say why it cannot be matched: %q", v, r.Note)
		}
	}
	// 1.x still resolves normally.
	if r := ResolveBenchmark(ver(t, "1.34.3")); !r.Exact {
		t.Error("1.34.3 should still be an exact match")
	}
}

// The table is a MIRROR of kube-bench's version_mapping, so it has to carry
// every row upstream carries — not just the ones ckpctl expects to meet.
//
// Pinned against `cfg/config.yaml` at the v0.16.0 tag. Starting the table at
// 1.22 moved the bottom of the range up seven minors, which sent every cluster
// below it through the "predates every benchmark kube-bench carries" branch
// while upstream had an exact benchmark for it (Rakesh review).
func TestTableMirrorsUpstreamVersionMapping(t *testing.T) {
	upstream := map[int]string{
		15: "cis-1.5",
		16: "cis-1.6", 17: "cis-1.6", 18: "cis-1.6",
		19: "cis-1.20", 20: "cis-1.20", 21: "cis-1.20",
		22: "cis-1.23", 23: "cis-1.23",
		24: "cis-1.24",
		25: "cis-1.7",
		26: "cis-1.8",
		27: "cis-1.9",
		28: "cis-1.10",
		29: "cis-1.11", 30: "cis-1.11", 31: "cis-1.11",
		32: "cis-1.12", 33: "cis-1.12", 34: "cis-1.12",
	}
	for minor, want := range upstream {
		got, ok := benchmarkTable[minor]
		if !ok {
			t.Errorf("1.%d is missing; kube-bench maps it to %s, so ckpctl resolves it "+
				"by approximation where upstream is exact", minor, want)
			continue
		}
		if got != want {
			t.Errorf("1.%d resolves to %s, upstream says %s", minor, got, want)
		}
	}
	for minor := range benchmarkTable {
		if _, ok := upstream[minor]; !ok {
			t.Errorf("1.%d is in the table but not in kube-bench v0.16.0's mapping", minor)
		}
	}
}

// A version upstream maps exactly must not be reported as an approximation.
//
// Nothing exercised the below-range branch at all, so the seven missing rows
// were invisible: 1.20 resolved to cis-1.23 with a note claiming kube-bench
// carried nothing for it, in a report meant to be citable.
func TestVersionAtTheBottomOfUpstreamsRangeIsExact(t *testing.T) {
	r := ResolveBenchmark(model.K8sVer{Major: 1, Minor: 20, Patch: 5})
	if r.Benchmark != "cis-1.20" {
		t.Errorf("1.20.5 resolved to %s; kube-bench maps it to cis-1.20 exactly", r.Benchmark)
	}
	if !r.Exact {
		t.Errorf("1.20.5 was flagged approximate although upstream maps it: note=%q", r.Note)
	}
	if r.Note != "" {
		t.Errorf("an exact match must carry no note, got %q", r.Note)
	}
}

// The below-range branch itself still has to work for a version that really is
// below everything upstream carries.
func TestVersionBelowUpstreamsRangeIsStillFlagged(t *testing.T) {
	r := ResolveBenchmark(model.K8sVer{Major: 1, Minor: 14, Patch: 0})
	if r.Exact {
		t.Error("1.14 is below kube-bench's whole table but was reported as an exact match")
	}
	if r.Benchmark != "cis-1.5" {
		t.Errorf("expected the oldest benchmark cis-1.5, got %s", r.Benchmark)
	}
	if !strings.Contains(r.Note, "1.15") {
		t.Errorf("the note must name the oldest benchmark's version, got %q", r.Note)
	}
}

// benchmarkTable is a copy of ONE kube-bench release's version_mapping, and
// every check built on it — KnownBenchmark above all — therefore answers for
// that release only. tableTags is the list of releases the table is claimed to
// describe, and this pins it to the tags the bundle actually ships.
//
// The guard exists because the claim it replaces was prose and was WRONG:
// KubeBenchFallbackVersion said v0.15.6 "covers Kubernetes up to 1.33 rather
// than 1.34", which the upstream config.yaml contradicts. Nothing could catch
// that. Bumping either tag now fails here, and the way to make it pass is to
// diff the new tag's cfg/config.yaml against the table.
func TestTheTableNamesEveryTagTheBundleShips(t *testing.T) {
	want := map[string]bool{
		model.DefaultKubeBenchTag:    true,
		model.DefaultKubeBenchAltTag: true,
	}
	for tag := range want {
		if !tableTags[tag] {
			t.Errorf("the bundle ships kube-bench %s but benchmarkTable does not claim to describe "+
				"it, so --image %s makes every benchmark check answer about a different release; "+
				"diff that tag's cfg/config.yaml against benchmarkTable and add it, or stop shipping it",
				tag, tag)
		}
	}
	for tag := range tableTags {
		if !want[tag] {
			t.Errorf("benchmarkTable claims to describe kube-bench %s, which the bundle does not "+
				"ship; an unshippable tag cannot have been diffed against anything an operator can run", tag)
		}
	}
}

// The refusal that made the escape hatch useless: --image exists so an operator
// can run a kube-bench ckpctl does not carry the table for, and pinning the
// revision only that release carries was rejected — with the DEFAULT's list
// quoted back as the reason (Copilot review).
func TestAPinnedBenchmarkIsNotRefusedForAnImageWhoseTableIsNotCarried(t *testing.T) {
	bm, err := DeviationBenchmark(model.K8sVer{Major: 1, Minor: 34},
		"reg.example.com/aquasec/kube-bench:v0.99.0", "cis-2.0")
	if err != nil {
		t.Fatalf("pinning a benchmark that only the pinned image carries was refused: %v", err)
	}
	if bm.Benchmark != "cis-2.0" {
		t.Fatalf("the pin was not applied, got %q", bm.Benchmark)
	}
	if !strings.Contains(bm.Note, "could not be checked") {
		t.Errorf("the pin was accepted without saying it was never checked, which reads as though "+
			"ckpctl had validated it; note was %q", bm.Note)
	}
}

// The other side, and the reason the change above is not just "stop checking":
// for the images the bundle ships, the table DOES describe them, so a nonsense
// benchmark is still refused rather than published.
func TestAPinnedBenchmarkIsStillRefusedForTheImagesTheBundleShips(t *testing.T) {
	for _, img := range []string{
		"", // the default
		"reg.example.com/aquasec/kube-bench:" + model.DefaultKubeBenchTag,
		"reg.example.com/aquasec/kube-bench:" + model.DefaultKubeBenchAltTag,
	} {
		if _, err := DeviationBenchmark(model.K8sVer{Major: 1, Minor: 34}, img, "cis-9.9"); err == nil {
			t.Errorf("--image %q carries a table ckpctl has, so `--benchmark cis-9.9` is known not to "+
				"exist and must be refused rather than published", img)
		}
	}
}

// Not carrying the table is no reason to interpolate anything at all: the name
// still has to be well-formed, because it is written into a shell command.
func TestAMalformedBenchmarkIsRefusedEvenForAnUncarriedImage(t *testing.T) {
	if _, err := DeviationBenchmark(model.K8sVer{Major: 1, Minor: 34},
		"reg.example.com/aquasec/kube-bench:v0.99.0", "cis-1.12; rm -rf /"); err == nil {
		t.Error("a --benchmark that is not even a benchmark name was accepted because the image's " +
			"table is not carried; the shape check is unconditional")
	}
}

// The scan path reaches the same decision through ApplyPin, which clears the
// note on a pin — so the caveat has to be put back into the header there, or
// the report shows a pinned benchmark with nothing said about how it was taken.
func TestTheScanHeaderSaysWhenAPinCouldNotBeChecked(t *testing.T) {
	uncarried := Resolution{K8s: model.K8sVer{Major: 1, Minor: 34}, KubeBench: "v0.99.0"}
	_, h := ApplyPin(uncarried, "cis-2.0", nil)
	if !strings.Contains(h, "could not be checked") {
		t.Errorf("the header does not say the pin went unchecked against v0.99.0's table: %q", h)
	}

	carried := Resolution{K8s: model.K8sVer{Major: 1, Minor: 34}, KubeBench: KubeBenchVersion}
	_, h = ApplyPin(carried, "cis-1.12", nil)
	if strings.Contains(h, "could not be checked") {
		t.Errorf("the header claims a pin went unchecked for the default image, whose table ckpctl "+
			"does carry and did check: %q", h)
	}
}

// The README names both tags literally, twice, because an operator deciding
// whether to pass --image needs to know which ones are checked. Prose naming a
// version is exactly the thing that went stale last time — the fallback tag's
// own comment claimed a coverage difference that upstream contradicts — so this
// holds the document to the code rather than to whoever bumps the tag.
func TestTheREADMENamesTheTagsItsClaimIsAbout(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	const claim = "`--benchmark` is checked against the table ckpctl carries"
	i := strings.Index(string(b), claim)
	if i < 0 {
		t.Fatalf("the README no longer explains when --benchmark is checked; if it moved, point this "+
			"guard at the new wording rather than deleting it (looked for %q)", claim)
	}
	// THIS paragraph, not the whole file. Both tags are named elsewhere in the
	// README, so a whole-file search passed even after the sentence stopped
	// naming them (found by mutating this).
	para := string(b)[i:]
	if end := strings.Index(para, "\n\n"); end >= 0 {
		para = para[:end]
	}
	for tag := range tableTags {
		if !strings.Contains(para, tag) {
			t.Errorf("the paragraph explaining when --benchmark is checked does not name kube-bench "+
				"%s, which is one of the tags it IS checked for; an operator reading it cannot tell "+
				"whether their --image is one of the checked ones:\n%s", tag, para)
		}
	}
}

// --benchmark must be checked for SHAPE whatever image is pinned.
//
// The membership check is rightly scoped to images whose table ckpctl carries,
// so pinning a newer kube-bench and the revision only it holds is not refused.
// But shape is not version-dependent: no kube-bench release carries a benchmark
// called `nonsense`. Scoping the shape check too left the real scan accepting a
// value that --deviations and the waiver parser both reject — the same input
// judged two different ways (Copilot review).
func TestBenchmarkShapeIsRejectedWhateverImageIsPinned(t *testing.T) {
	// An image whose table ckpctl does NOT carry, so the membership check is
	// skipped and only the shape check stands between this and the cluster.
	const unknownImage = "reg.local:5000/aquasec/kube-bench:v0.99.0"
	if BenchmarkTableCovers(unknownImage) {
		t.Skip("fixture assumption broken: v0.99.0 is expected to be outside the carried table")
	}

	for _, bad := range []string{"nonsense", "CIS-1.12", "cis", "1.12"} {
		if PlausibleBenchmarkName(bad) {
			t.Errorf("%q is accepted as a benchmark name; kube-bench names them like cis-1.12", bad)
		}
	}
	// And real ones must still pass, or the check refuses legitimate pins.
	for _, ok := range []string{"cis-1.12", "eks-1.7.0", "rh-1.9", "aks-1.7"} {
		if !PlausibleBenchmarkName(ok) {
			t.Errorf("%q was refused, but kube-bench carries benchmarks of that shape", ok)
		}
	}
}
