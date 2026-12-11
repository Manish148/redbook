package cis

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/coredgeio/ckpctl/internal/model"
)

// Which kube-bench, and which CIS benchmark, a scan runs against.
//
// Left to itself kube-bench reads the cluster version and picks a benchmark
// from its own table. That is fine until the running version is not IN that
// table, which is exactly our situation: we ship Kubernetes up to 1.35 and no
// released kube-bench maps 1.35 yet. Rakesh hit the same wall from the other
// side on 1.33 with the pinned v0.10.7, whose table stops at 1.31.
//
// Two problems with letting it auto-detect:
//
//  1. An unmapped version is a hard stop, not a graceful degrade, so the scan
//     simply does not run.
//  2. Even when it works, the report does not say WHICH benchmark it used. We
//     cannot claim "CIS compliant" without naming a benchmark version — an
//     unversioned claim is the first thing an auditor pulls on.
//
// So the resolution happens here, explicitly, and the scan header prints what
// it resolved to.

// KubeBenchVersion is the kube-bench image tag ckpctl runs by default.
//
// v0.16.0 (released 2026-08-05) rather than the previous v0.10.7: v0.10.7's
// table stops at Kubernetes 1.31, which is below every version we ship. v0.16.0
// covers 1.32, 1.33 and 1.34 — three of the five versions in our bundle
// manifest, and all three onto the SAME benchmark, so the deviation list does
// not fork per version.
const KubeBenchVersion = model.DefaultKubeBenchTag

// KubeBenchFallbackVersion is the second tag the bundle carries.
//
// The --image escape hatch on cis-scan is useless in an air-gapped site if the
// registry holds exactly one tag: the operator can name an alternative, and
// then nothing pulls. So the bundle carries two.
//
// v0.15.6 is the previous stable line. Its plain-Kubernetes version_mapping is
// IDENTICAL to v0.16.0's: diffed the two cfg/config.yaml files, and the only
// differences are the ocp-4.14/rh-1.9 and rke2-cis-1.9 entries, which are
// OpenShift and RKE2 and which benchmarkTable excludes by design. Both tags
// also ship every cis-* directory the table names, cis-1.12 included, so both
// cover Kubernetes 1.15-1.34 the same way.
//
// This comment used to say v0.15.6 "covers Kubernetes up to 1.33 rather than
// 1.34, so it is strictly a fallback". That was simply false, and nothing in
// the repository could have caught it, because it was a claim about an upstream
// file written down in prose. tableTags below turns it into something a test
// can hold to: see TestTheTableNamesEveryTagTheBundleShips.
//
// The tag worth carrying instead, once it exists, is the first release whose
// table reaches Kubernetes 1.35 (cis-2.0 — present on kube-bench main, not in
// any release as of this change). Swap this then and the 1.35 approximation in
// ResolveBenchmark goes away.
const KubeBenchFallbackVersion = model.DefaultKubeBenchAltTag

// benchmarkTable mirrors kube-bench v0.16.0's own version_mapping for plain
// Kubernetes (the EKS/GKE/AKS/OCP/RKE variants are not relevant to a kubeadm
// cluster). Kept as data rather than delegated to kube-bench so the resolution
// is inspectable, testable, and printable in the report.
//
// It has to be the WHOLE mapping, not the part ckpctl expects to meet. The
// first version began at 1.22, which moved the bottom of the range up seven
// minors: a 1.20 cluster then resolved to cis-1.23 as an approximation and
// printed that 1.20 "predates every benchmark kube-bench carries" — while
// upstream carries cis-1.20 for it exactly. Left to auto-detect kube-bench
// would have got that right, so the omission made ckpctl worse than no
// pinning at all, and put a false statement about coverage into a report
// meant to be citable (Rakesh review).
//
// Keys are Kubernetes MINOR versions; the benchmark is chosen by minor, never
// by patch.
var benchmarkTable = map[int]string{
	15: "cis-1.5",
	16: "cis-1.6",
	17: "cis-1.6",
	18: "cis-1.6",
	19: "cis-1.20",
	20: "cis-1.20",
	21: "cis-1.20",
	22: "cis-1.23",
	23: "cis-1.23",
	24: "cis-1.24",
	25: "cis-1.7",
	26: "cis-1.8",
	27: "cis-1.9",
	28: "cis-1.10",
	29: "cis-1.11",
	30: "cis-1.11",
	31: "cis-1.11",
	32: "cis-1.12",
	33: "cis-1.12",
	34: "cis-1.12",
}

// Resolution is what a scan decided to run, so the report can state it.
type Resolution struct {
	K8s       model.K8sVer // cluster version the benchmark was chosen for
	KubeBench string       // kube-bench image tag
	Benchmark string       // e.g. cis-1.12
	Exact     bool         // false when K8s is not in the table and we fell back
	Note      string       // why, when Exact is false — printed in the header
}

// ResolveBenchmark picks the CIS benchmark for a cluster version.
//
// An unmapped version resolves to the NEAREST published benchmark rather than
// erroring, because a scan against a slightly-off benchmark is worth far more
// than no scan at all — most controls are stable across adjacent revisions.
// But it is never silent: Exact is false and Note says what happened, and the
// caller prints both. Reporting "cis-1.12" for a 1.35 cluster without saying it
// was approximate would be the dishonest version of this.
func ResolveBenchmark(k8s model.K8sVer) Resolution {
	r := Resolution{K8s: k8s, KubeBench: KubeBenchVersion}

	// The table is keyed by MINOR, and only Kubernetes 1.x exists. Without this
	// guard any parseable version with a mapped minor resolved as an exact
	// match, so "2.34.0" — which ParseK8sVersion accepts — produced a confident
	// "benchmark cis-1.12" header for a version no benchmark covers
	// (Copilot review).
	if k8s.Major != 1 {
		lo, hi := tableBounds()
		r.Benchmark = benchmarkTable[hi]
		r.Note = fmt.Sprintf(
			"Kubernetes %s is not a 1.x version; kube-bench's table covers 1.%d-1.%d only, "+
				"so no benchmark applies and the newest available is shown for reference only",
			k8s.String(), lo, hi)
		return r
	}

	if b, ok := benchmarkTable[k8s.Minor]; ok {
		r.Benchmark, r.Exact = b, true
		return r
	}

	lo, hi := tableBounds()
	switch {
	case k8s.Minor > hi:
		r.Benchmark = benchmarkTable[hi]
		r.Note = fmt.Sprintf(
			"no published benchmark covers Kubernetes 1.%d yet; using the newest available (1.%d -> %s). "+
				"Controls added or renumbered after that revision are NOT checked.",
			k8s.Minor, hi, r.Benchmark)
	case k8s.Minor < lo:
		r.Benchmark = benchmarkTable[lo]
		r.Note = fmt.Sprintf(
			"Kubernetes 1.%d predates every benchmark kube-bench %s carries; using the oldest available (1.%d -> %s). "+
				"Treat the result as indicative only.",
			k8s.Minor, KubeBenchVersion, lo, r.Benchmark)
	default:
		// A gap in the middle of the table. There is none today, but the table
		// is edited by hand on every kube-bench bump, so do not assume.
		near := nearestBelow(k8s.Minor, lo)
		r.Benchmark = benchmarkTable[near]
		r.Note = fmt.Sprintf(
			"Kubernetes 1.%d is not in the benchmark table; using the nearest lower version (1.%d -> %s).",
			k8s.Minor, near, r.Benchmark)
	}
	return r
}

// String renders the triple the scan header prints, so a saved report says what
// it was measured against without anyone having to reconstruct it.
// NoVersion reports whether no cluster version was read at all.
//
// The zero version as a whole, not just its minor. A minor of zero is a
// legitimate Kubernetes version — 1.0 was one, 2.0 would be another — and
// reading it as "no version was available" both puts a false statement into
// the auditor's document and throws away the approximation warning, which is
// exactly the warning a version outside the table most needs to carry
// (Copilot review).
func (r Resolution) NoVersion() bool { return r.K8s.Major == 0 && r.K8s.Minor == 0 }

func (r Resolution) String() string {
	// A zero version means we never read one. Printing "cluster v0.0.0" puts a
	// cluster version into the report that no cluster ever had (Copilot review).
	ver := r.K8s.String()
	if r.NoVersion() {
		ver = "version unknown"
	}
	s := fmt.Sprintf("cluster %s / kube-bench %s / benchmark %s", ver, r.KubeBench, r.Benchmark)
	if !r.Exact {
		s += " (APPROXIMATE)"
	}
	return s
}

func tableBounds() (lo, hi int) {
	first := true
	for m := range benchmarkTable {
		if first {
			lo, hi, first = m, m, false
			continue
		}
		if m < lo {
			lo = m
		}
		if m > hi {
			hi = m
		}
	}
	return lo, hi
}

func nearestBelow(minor, lo int) int {
	best := lo
	for m := range benchmarkTable {
		if m <= minor && m > best {
			best = m
		}
	}
	return best
}

// benchmarkName is what a CIS benchmark identifier may contain.
//
// The resolved value is interpolated into the kube-bench Job's args list and
// into the shell script that applies it, so an operator-supplied --benchmark
// reaches both a YAML flow sequence and a sudo'd shell. This repo has already
// been through that once (NGCO-268, shell-quoting every script input); an
// allowlist is the version that cannot be argued with.
//
// Real benchmark names are cis-1.12, cis-2.0, eks-1.5.0 and the like.
var benchmarkName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// ValidBenchmarkName reports whether an operator-supplied benchmark identifier
// is safe to interpolate.
//
// This is an INJECTION allowlist and nothing more. It says `cis_1.9` is safe to
// put in a shell command; it does not say `cis_1.9` is a benchmark. Use
// PlausibleBenchmarkName for that.
func ValidBenchmarkName(s string) bool { return benchmarkName.MatchString(s) }

// benchmarkShape is what a kube-bench benchmark directory is actually named.
//
// Derived from kube-bench v0.16.0's own cfg/ listing rather than guessed: every
// one of its 48 benchmark directories is lowercase, is two or more
// `-`-separated segments, and each segment is alphanumerics with optional
// dotted-numeric parts. cis-1.9, cis-1.24-microk8s, rke2-cis-1.7, eks-1.5.0,
// tkgi-1.2.53 and eks-stig-kubernetes-v1r6 all match; benchmark_test.go pins
// that list so a future revision cannot quietly fall outside it.
//
// It is deliberately looser than "cis-N.N": ckpctl runs CIS today, but
// refusing a name kube-bench really carries would be a false refusal, and this
// check exists to catch typos, not to re-litigate which benchmark to run.
var benchmarkShape = regexp.MustCompile(`^[a-z0-9]+(\.[0-9]+)*(-[a-z0-9]+(\.[0-9]+)*)+$`)

// PlausibleBenchmarkName reports whether a value is shaped like a kube-bench
// benchmark revision at all.
//
// Membership -- whether THIS scanner carries it -- is only answerable when the
// table describes the scanner that will run (see BenchmarkTableCovers). Shape
// is answerable always: `cis_1.9`, `1.9` and `CIS-1.9` name no revision under
// any scanner, so they are typos whatever image is pinned, and accepting one
// publishes a deviation scoped to something that can never match a finding
// (Copilot review).
func PlausibleBenchmarkName(s string) bool {
	return ValidBenchmarkName(s) && benchmarkShape.MatchString(s)
}

// imageRef is what an operator-supplied --image may contain.
//
// The image is interpolated into a sed expression inside DOUBLE quotes, in a
// script run through `sudo bash -c`. Inside double quotes $(...) and backticks
// expand, so an unvalidated --image is command execution as root. --benchmark
// right next to it was already validated; this one was not, which is the worse
// half of an inconsistency (NGCO-268 shell-quoted every script input in this
// repo, and this one arrived afterwards).
//
// Real refs look like 10.0.1.164:5000/aquasec/kube-bench:v0.16.0 or
// aquasec/kube-bench@sha256:...
var imageRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,254}$`)

// ValidImageRef reports whether an operator-supplied image reference is safe to
// interpolate into the Job manifest and the shell that applies it.
func ValidImageRef(s string) bool { return imageRef.MatchString(s) }

// kubeBenchTag pulls the version out of an image reference, so the report names
// the binary that actually ran.
//
// Resolution used to stamp KubeBenchVersion unconditionally. With
// `--image <registry>/aquasec/kube-bench:v0.15.6` — the fallback tag this bundle
// now carries — the saved header claimed v0.16.0 had run. A report that names
// the wrong scanner version is worse than one that names none, because it will
// be cited (Copilot review).
func kubeBenchTag(image string) string {
	// Strip any digest, then take the tag after the last colon, but only if that
	// colon comes after the last slash (otherwise it is a registry port).
	if i := strings.Index(image, "@"); i >= 0 {
		image = image[:i]
	}
	slash := strings.LastIndex(image, "/")
	if i := strings.LastIndex(image, ":"); i > slash {
		return image[i+1:]
	}
	return ""
}

// WithImage records which kube-bench actually ran, and says so when it is not
// one whose benchmark table we carry.
//
// "One whose table we carry" is tableTags, not KubeBenchVersion alone. That
// distinction was missed when tableTags was introduced: this function still
// asked only about the default, so selecting the OTHER tag the bundle
// ships — the one this file and the README both state has an identical
// plain-Kubernetes mapping — was reported as APPROXIMATE with a note warning
// that the tables may differ. The document contradicted the evidence recorded
// beside it (Copilot review).
func (r Resolution) WithImage(image string) Resolution {
	tag := kubeBenchTag(image)
	if tag == KubeBenchVersion {
		return r
	}
	if tag == "" {
		// A digest-only or untagged reference can be ANY build. Leaving
		// KubeBench at the default would put a version claim into the report
		// that nothing supports (Copilot review). Name the reference instead
		// and stop calling the result exact.
		r.KubeBench = image + " (no tag; version unknown)"
		r.Exact = false
		note := "--image names no tag, so the kube-bench version that ran cannot be determined; " +
			"the benchmark below was resolved from " + KubeBenchVersion + "'s table"
		r.Note = appendNote(r.Note, note)
		return r
	}
	r.KubeBench = tag
	if tableTags[tag] {
		// A tag whose mapping was diffed against this table's. The report must
		// still name the scanner that ran, but the resolution IS exact, and
		// saying otherwise would push an auditor to discount a correct answer.
		r.Note = appendNote(r.Note, fmt.Sprintf("the scan ran kube-bench %s rather than the default %s; "+
			"its plain-Kubernetes version_mapping is identical to the table this benchmark was "+
			"resolved from, so the revision named here is the one that ran", tag, KubeBenchVersion))
		return r
	}
	r.Exact = false
	r.Note = appendNote(r.Note, fmt.Sprintf("the benchmark was resolved from kube-bench %s's table, but "+
		"--image selected %s; their tables may differ, so the benchmark named here may not be the "+
		"one that ran", KubeBenchVersion, tag))
	return r
}

// appendNote joins notes the same way everywhere, so a second one cannot
// silently replace the first.
func appendNote(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + " Also: " + add
}

// KnownBenchmarks are the revisions kube-bench's table maps to, so a
// caller can reject a name that is merely well-formed.
//
// ValidBenchmarkName only says the value is safe to interpolate. It said
// nothing about whether the benchmark EXISTS, so `--deviations --benchmark
// nonsense` published "Measured against nonsense" without ever running a scan
// (Copilot review). A document naming a benchmark that does not exist is worse
// than no document.
func KnownBenchmarks() []string {
	seen := map[string]bool{}
	var out []string
	for _, b := range benchmarkTable {
		if !seen[b] {
			seen[b] = true
			out = append(out, b)
		}
	}
	sort.Strings(out)
	return out
}

// KnownBenchmark reports whether kube-bench's table carries this revision.
//
// "kube-bench's table" means benchmarkTable, which is one release's mapping —
// so this answers for that release and no other. Callers that know which
// scanner was selected must ask BenchmarkTableCovers first.
func KnownBenchmark(b string) bool {
	for _, k := range KnownBenchmarks() {
		if k == b {
			return true
		}
	}
	return false
}

// tableTags are the kube-bench releases benchmarkTable is known to describe.
//
// benchmarkTable is a copy of ONE release's version_mapping, so every check
// built on it speaks for that release. --image lets the operator select a
// different scanner, and KnownBenchmark then answers about a table that is not
// the one that will run (Copilot review). The concrete cost is not a wrong
// note, which WithImage already prints — it is a REFUSAL: pin a newer image and
// the benchmark only it carries, and ckpctl rejects the run while quoting the
// default's list back at you.
//
// Both tags the bundle ships are listed because their plain-Kubernetes mappings
// are identical; the evidence is on KubeBenchFallbackVersion above. Adding a
// tag here is a claim that it maps Kubernetes minors to cis-* revisions exactly
// as benchmarkTable does, and is only worth making after diffing its
// cfg/config.yaml.
var tableTags = map[string]bool{
	KubeBenchVersion:         true,
	KubeBenchFallbackVersion: true,
}

// BenchmarkTableCovers reports whether benchmarkTable describes the kube-bench
// the given image selects, and so whether KnownBenchmark can answer for it.
//
// An empty image is the default one, which is this table's own release. A
// digest-only or untagged reference is not covered: it can be any build.
func BenchmarkTableCovers(image string) bool {
	if strings.TrimSpace(image) == "" {
		return true
	}
	return tableTags[kubeBenchTag(image)]
}

// uncheckedPinNote explains a --benchmark that was accepted without being
// checked, so the report never implies a validation that did not happen.
//
// Accepting is the right side to fail on. Refusing would block the case the
// escape hatch exists for — a kube-bench newer than this table, carrying a
// revision ckpctl has never heard of — and this is a read-only reporting path
// where a wrong name shows up as an empty report, not as a bad change.
func uncheckedPinNote(kubeBench string) string {
	return fmt.Sprintf("--benchmark was taken as given: it could not be checked against %s, "+
		"whose table ckpctl does not carry (it carries %s's, which lists %v)",
		kubeBench, KubeBenchVersion, KnownBenchmarks())
}

// pinNote is what the report says once --benchmark has overridden the
// resolution.
//
// An explicit pin supersedes the APPROXIMATION -- ckpctl no longer guessed the
// revision, so "their tables may differ" is no longer true of the benchmark
// named. It does not supersede WHICH SCANNER RAN, and both pin sites used to
// clear the note wholesale, so pinning a benchmark silently erased the record
// that --image had selected a non-default kube-bench (Copilot review). The
// comment above one of them already claimed the opposite of what it did.
// kubeBench is Resolution.KubeBench: the TAG that ran, already extracted by
// WithImage, not an image reference. Both call sites carry it in that form, and
// ApplyPin never sees the reference at all.
func pinNote(kubeBench string) string {
	var note string
	if kubeBench != KubeBenchVersion {
		note = fmt.Sprintf("the scan ran kube-bench %s rather than the default %s",
			kubeBench, KubeBenchVersion)
	}
	if !tableTags[kubeBench] {
		note = appendNote(note, uncheckedPinNote(kubeBench))
	}
	return note
}

// DeviationBenchmark resolves the benchmark a --deviations document is rendered
// against: the same --image and --benchmark handling a scan performs, minus
// everything that needs a live cluster.
//
// Factored out rather than inlined in cmdCISScan because the defect it fixes
// was invisible to the only test that branch could carry. --deviations skipped
// WithImage entirely, so `--deviations --image <reg>/aquasec/kube-bench:v0.15.6`
// published "kube-bench v0.16.0" — naming a scanner that never ran, in the one
// output written to be cited (Copilot review). The existing test asserted on
// source ORDER, which cannot see a missing call.
//
// image is the OPERATOR's --image, empty for the default. The default is not
// resolved or validated here on purpose: DefaultImage always appends
// KubeBenchVersion, so WithImage is a no-op on it, while cfg.Registry is
// unvalidated and can be anything — running it through ValidImageRef would let
// a bad registry break a read-only local command that never touches a registry.
func DeviationBenchmark(k8s model.K8sVer, image, pinned string) (Resolution, error) {
	bm := ResolveBenchmark(k8s)
	if img := strings.TrimSpace(image); img != "" {
		// A typo'd --image must be refused rather than printed into the
		// document. The scan path validates it; this one had no validation.
		if !ValidImageRef(img) {
			return Resolution{}, fmt.Errorf("invalid --image %q: expected a reference like "+
				"<registry>/aquasec/kube-bench:<tag>", img)
		}
		// WithImage BEFORE the pin, matching ApplyPin's order in Scan: an
		// explicit --benchmark supersedes the approximation note, but not the
		// record of which kube-bench was selected.
		bm = bm.WithImage(img)
	}
	if p := strings.TrimSpace(pinned); p != "" {
		// Silently ignoring a bad value here would publish a document measured
		// against something other than what was asked for. But the existence
		// check only speaks for the table ckpctl carries, so it is not applied
		// to an image whose table that is not.
		if !PlausibleBenchmarkName(p) || (BenchmarkTableCovers(image) && !KnownBenchmark(p)) {
			return Resolution{}, fmt.Errorf("unknown --benchmark %q: kube-bench %s carries %v",
				p, KubeBenchVersion, KnownBenchmarks())
		}
		bm.Benchmark, bm.Exact, bm.Note = p, true, pinNote(bm.KubeBench)
	}
	return bm, nil
}
