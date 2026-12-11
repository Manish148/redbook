package cis

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// The waiver file IS the deviation list.
//
// 40.3 asks for a documented, auditable deviation list. The tempting shape is a
// document maintained alongside the scan — and that drifts, because nothing
// forces the two to agree. Here the deviations are an INPUT to the scan: a rule
// is not waived unless it is in this file, and the published list is generated
// from the same file. They cannot disagree.
//
// This is the model OpenShift's Compliance Operator uses (TailoredProfile). We
// copy the model, not the tooling: their content ships nothing for kubeadm
// clusters and their remediations require MachineConfig.
//
// Format is deliberately plain text rather than YAML or JSON. ckpctl has no
// external dependencies, and this file is meant to be read and argued with in a
// pull request — a justification is prose, and prose in JSON is unreviewable.
//
//	# comments start with #
//	rule: 1.2.1
//	benchmark: cis-1.12
//	justification:
//	  Free text, indented, as many lines as it takes.
//	---
//	rule: 4.2.10
//	...

// Waiver is one rule that is expected to FAIL, and why.
type Waiver struct {
	Rule string // kube-bench rule id, e.g. "1.2.1"
	// Benchmark is REQUIRED, not optional. ParseWaivers rejects a record that
	// omits it, and IsWaived treats an empty value as matching nothing — so a
	// Waiver built directly in Go with this left blank is inert, silently. The
	// comment used to say "optional", which documented the opposite invariant
	// (Copilot review).
	Benchmark     string // the benchmark revision this waiver is scoped to, e.g. "cis-1.12"
	Justification string
	// Verify optionally names a host check that must hold for this waiver to
	// apply — see KnownHostChecks.
	//
	// A waiver whose reason is "the scanner is wrong about the cluster" is a
	// claim about the host, and a claim about the host can be checked. The
	// shipped 1.1.12 waiver said the etcd data directory IS etcd:etcd and only
	// looks wrong because kube-bench's container cannot resolve the name. That
	// was true when it was written and false after a restore, which used to
	// reset the directory to root:root — so a real ownership regression was
	// covered by a waiver written for a false positive (Copilot review).
	//
	// Naming the check keeps the two together: it travels with the rule id, so
	// a renumbered or re-scoped waiver carries its own proof obligation instead
	// of quietly becoming an unverified exemption.
	Verify string
	Line   int // line in the source file, for error messages
}

// Waivers is the parsed deviation list.
type Waivers struct {
	Items  []Waiver
	Source string // path it came from, for the report header
}

// ruleID is the shape of a kube-bench control id: dotted decimal with at least
// two components, like 1.2.5 or 2.1.
//
// Every id in kube-bench's own cfg is this shape — 140 across the master, node
// and policies files of cis-1.5, cis-1.9 and cis-1.11, with no exceptions — so
// anything else can never match a finding, whatever else it looks like.
//
// The dot is REQUIRED. A bare integer is a section heading ("1 Control Plane
// Components"), never a control, so a waiver naming one was published in the
// deviation document as an expected failure that no finding can ever match
// (Copilot review). Two components are allowed because the etcd section really
// does number its controls that way — 2.1 through 2.7 — so requiring three
// would reject real ids.
//
// This still cannot tell a well-shaped id that EXISTS from one that does not:
// ckpctl carries kube-bench's version_mapping, not its control lists, so
// nothing here can be checked against the revision's actual contents. Doing
// that would mean vendoring every cfg directory the bundle might run.
var ruleID = regexp.MustCompile(`^[0-9]+(\.[0-9]+)+$`)

// fieldsGiven names the keys a record without a `rule:` did carry, so the error
// quotes the operator's own file back rather than describing the shape.
func fieldsGiven(cur Waiver, just []string) []string {
	var out []string
	if cur.Benchmark != "" {
		out = append(out, "`benchmark: "+cur.Benchmark+"`")
	}
	if cur.Verify != "" {
		out = append(out, "`verify: "+cur.Verify+"`")
	}
	if len(just) > 0 {
		out = append(out, "a justification")
	}
	if len(out) == 0 {
		// Every key can be given empty, so a record of nothing but `benchmark:`
		// reaches here with no value to quote.
		out = append(out, "only empty keys")
	}
	return out
}

// ParseWaivers reads the deviation list.
//
// A waiver without a justification is REFUSED, not warned about. The entire
// value of this file is that every deviation carries a written reason someone
// signed off on; a blank one is how "we turned that control off" quietly
// becomes the norm.
//
// image is the kube-bench the run will actually use, because the benchmark
// scope has to be judged against THAT and not against the table ckpctl happens
// to carry. Scan and ApplyPin were made image-aware so an operator could pin a
// newer scanner and name a revision only it carries; this was left behind, so
// the escape hatch accepted `--image ...:v0.99.0 --benchmark cis-2.0` and then
// refused every waiver scoped to cis-2.0 — a benchmark that could be selected
// but not given a single deviation (Copilot review). Pass "" for the default.
func ParseWaivers(r io.Reader, source, image string) (*Waivers, error) {
	// Whether this table can answer "is that a real revision" at all. Computed
	// once: it is a property of the run, not of any one record.
	tableAnswers := BenchmarkTableCovers(image)
	w := &Waivers{Source: source}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)

	cur := Waiver{}
	inJustification := false
	var just []string
	// Line the record being read started on. A record is blank only when NOTHING
	// was given for it; testing `rule:` and `justification:` alone treated
	// `benchmark:`/`verify:` with no rule as blank and DISCARDED it silently, so
	// a file whose every entry was malformed that way parsed clean with an empty
	// list — the operator's deviation was not recorded, the gate ran without it,
	// and nothing said so. That is the one outcome every other error in this
	// parser exists to prevent (Copilot review).
	recLine := 0
	// Single-valued keys already given in the record being read, and the line
	// each was given on — see the duplicate-key check below.
	seen := map[string]int{}
	lineNo := 0

	reset := func() {
		cur, just, inJustification = Waiver{}, nil, false
		seen = map[string]int{}
		recLine = 0
	}

	flush := func() error {
		if recLine == 0 {
			// RESET before returning. The reset at the bottom of this function
			// is not reached on this path, so a discarded record's `benchmark:`
			// survived into the next one and scoped a rule its author never
			// scoped — bypassing the "names no `benchmark:`" error silently,
			// which is the exact leak that error exists to prevent (Rakesh
			// review).
			reset()
			return nil // blank record between separators
		}
		cur.Justification = strings.TrimSpace(strings.Join(just, "\n"))
		if cur.Rule == "" {
			return fmt.Errorf("%s:%d: a waiver record names no `rule:` — it gives %s and "+
				"nothing else, so there is no control for it to excuse and it would be dropped "+
				"without a word; name the rule, or delete the record",
				source, recLine, strings.Join(fieldsGiven(cur, just), " and "))
		}
		if cur.Benchmark == "" {
			return fmt.Errorf("%s:%d: waiver for rule %s names no `benchmark:` — "+
				"rule ids are renumbered between revisions (4.2.10 is serverTLSBootstrap in one "+
				"and --rotate-certificates in cis-1.12), so an unscoped waiver cannot be checked "+
				"and will silently leak into a future benchmark",
				source, cur.Line, cur.Rule)
		}
		// The shape is checked always: "cis_1.9" or "1.9" can never name a
		// revision under any scanner, so it is a typo whatever image runs.
		if !PlausibleBenchmarkName(cur.Benchmark) {
			return fmt.Errorf("%s:%d: waiver for rule %s names benchmark %q, which is not a "+
				"kube-bench benchmark name — they look like cis-1.9 or cis-1.12, and a scope "+
				"that cannot name a revision can never match",
				source, cur.Line, cur.Rule, cur.Benchmark)
		}
		// MEMBERSHIP is only checkable when the table describes the scanner
		// that will actually run. Against a pinned image it is not, and
		// refusing there would quote the default's list back at an operator who
		// deliberately selected a different scanner — the one case the pin
		// exists for.
		if tableAnswers && !KnownBenchmark(cur.Benchmark) {
			return fmt.Errorf("%s:%d: waiver for rule %s names benchmark %q, which kube-bench %s "+
				"does not carry (%v) — a scope that can never match makes the deviation "+
				"unverifiable, which is the opposite of an auditable list. If a pinned --image "+
				"carries that revision, pass the same --image here so the scope is judged "+
				"against it",
				source, cur.Line, cur.Rule, cur.Benchmark, KubeBenchVersion, KnownBenchmarks())
		}
		if cur.Justification == "" {
			return fmt.Errorf("%s:%d: waiver for rule %s has no justification — "+
				"every deviation must carry a written reason, or it is not a deviation, it is a hole",
				source, cur.Line, cur.Rule)
		}
		if cur.Verify != "" && !KnownHostCheck(cur.Verify) {
			return fmt.Errorf("%s:%d: waiver for rule %s names `verify: %s`, which ckpctl "+
				"cannot perform (%v) — a proof obligation nothing carries out is worse than "+
				"none, because the file reads as though the claim were being checked",
				source, cur.Line, cur.Rule, cur.Verify, KnownHostChecks())
		}
		// Two records for one (benchmark, rule) are AMBIGUOUS, and the ambiguity
		// is not academic: every lookup here takes the first match, so a record
		// that carries `verify:` is shadowed by an earlier one that does not.
		// The rule is waived and the host check it advertises never runs — the
		// file reads as though the claim were being proved while nothing proves
		// it, which is the exact failure `verify:` exists to prevent (Copilot
		// review). The published deviation list would carry the rule twice with
		// two different reasons, too.
		//
		// There is no sensible merge. Which justification is the real one is a
		// question only the author can answer, so this refuses and says where
		// both records are.
		for _, prev := range w.Items {
			if prev.Rule != cur.Rule || prev.Benchmark != cur.Benchmark {
				continue
			}
			return fmt.Errorf("%s:%d: rule %s is waived twice for benchmark %s "+
				"(already at line %d) — every lookup takes the first record, so the second's "+
				"`verify:` and justification are silently ignored; merge them into one waiver",
				source, cur.Line, cur.Rule, cur.Benchmark, prev.Line)
		}
		w.Items = append(w.Items, cur)
		reset()
		return nil
	}

	for sc.Scan() {
		lineNo++
		raw := sc.Text()
		trimmed := strings.TrimSpace(raw)

		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == "---" {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		// Indented, non-empty lines continue the justification.
		if inJustification && raw != trimmed && trimmed != "" {
			just = append(just, trimmed)
			continue
		}
		if trimmed == "" {
			continue
		}

		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			return nil, fmt.Errorf("%s:%d: expected `key: value`, got %q", source, lineNo, trimmed)
		}
		key, val = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val)
		inJustification = false
		if recLine == 0 {
			recLine = lineNo
		}

		// A single-valued key given twice SILENTLY REPLACES what came before,
		// and the replacement is usually the empty one — `verify:` naming a
		// host check followed by a bare `verify:` leaves the waiver with no
		// proof obligation at all. It still parses, it is still waived, and the
		// host check it advertises never runs: exactly the failure `verify:`
		// was added to prevent, now hidden one line lower down (Copilot review).
		// A second `benchmark:` re-scopes the record just as quietly.
		//
		// `rule:` is deliberately NOT listed. It has its own error below, which
		// says the more useful thing about a missing `---`, and an empty first
		// `rule:` cannot smuggle the keys after it onto the next record: the
		// rule-id check refuses "" at the line it appears on, before anything
		// else is read. Verified by running both shapes against the parser
		// rather than assumed (Copilot review).
		//
		// `justification:` is not listed because it ACCUMULATES rather than
		// replaces — a second one appends, so nothing is lost and there is
		// nothing to refuse.
		if key == "benchmark" || key == "verify" {
			if prev, dup := seen[key]; dup {
				return nil, fmt.Errorf("%s:%d: `%s:` given twice in one waiver "+
					"(already at line %d) — the second silently replaces the first, so a "+
					"real value followed by an empty one reads as though it were still "+
					"there; state it once", source, lineNo, key, prev)
			}
			seen[key] = lineNo
		}

		switch key {
		case "rule":
			if cur.Rule != "" || len(just) > 0 {
				// A missing `---` between records is a likely mistake, and
				// silently merging them would attach one justification to the
				// wrong rule. Say so.
				return nil, fmt.Errorf("%s:%d: a second `rule:` before a `---` separator "+
					"(rule %s is still open)", source, lineNo, cur.Rule)
			}
			cur.Rule, cur.Line = val, lineNo
			// `benchmark:` and `verify:` are both checked against what ckpctl
			// can actually carry out, for the reason that an entry which can
			// never match is worse than no entry: the file reads as though the
			// control were covered. `rule:` was the one field with no check at
			// all, so `rule: 4.2.10 # rotate-certificates` — a comment style
			// this parser strips only at the start of a LINE — or a plain typo
			// was accepted, published in the deviation document as an expected
			// failure, and matched nothing when the scan ran (Copilot review).
			if !ruleID.MatchString(cur.Rule) {
				return nil, fmt.Errorf("%s:%d: %q is not a kube-bench rule id — ids are dotted "+
					"decimal, like 1.2.5, and anything else can never match a finding, so the "+
					"waiver would be published as a documented deviation while the control it "+
					"names still gates. Note that `#` starts a comment only at the beginning of "+
					"a line, so a trailing comment is part of the value",
					source, lineNo, cur.Rule)
			}
		case "benchmark":
			cur.Benchmark = val
		case "verify":
			cur.Verify = val
		case "justification":
			inJustification = true
			if val != "" {
				just = append(just, val)
			}
		default:
			return nil, fmt.Errorf("%s:%d: unknown field %q (want rule, benchmark, verify or justification)", source, lineNo, key)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", source, err)
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return w, nil
}

// IsWaived reports whether rule is waived for the benchmark being run.
//
// A waiver always names its benchmark (ParseWaivers refuses one that does not),
// so it applies only there. The same rule id means different things across
// revisions — 4.2.10 is serverTLSBootstrap in some benchmarks and
// --rotate-certificates in cis-1.12 — so carrying a waiver forward without
// someone re-reading it is how a control silently stops being checked.
func (w *Waivers) IsWaived(rule, benchmark string) bool {
	if w == nil {
		return false
	}
	for _, it := range w.Items {
		if it.Rule != rule {
			continue
		}
		// An empty benchmark matches NOTHING. ParseWaivers already refuses one,
		// so this is defence in depth for a Waivers built any other way — but
		// "matches everything" is the wrong default for the field whose entire
		// job is to stop a waiver leaking into a revision nobody re-read
		// (opencode review).
		if it.Benchmark != "" && it.Benchmark == benchmark {
			return true
		}
	}
	return false
}

// Deviations renders the published deviation list from the same file the scan
// gates on, so the document and the behaviour cannot drift apart.
func (w *Waivers) Deviations(res Resolution) string {
	var b strings.Builder
	b.WriteString("# CIS deviation list\n\n")
	// An unknown cluster version must not be dressed up as a resolved benchmark.
	// Rendering "measured against cis-1.23" for a version we could not read puts
	// a false claim into a document meant for an auditor — worse than saying
	// nothing. Caught by running the command with no cluster config.
	if res.Benchmark == "" || (res.NoVersion() && !res.Exact) {
		b.WriteString("Benchmark not resolved: no cluster version was available, " +
			"so this list is not tied to a specific benchmark revision. " +
			"Re-generate from the deploy folder, or pass --benchmark, to produce a citable document.\n")
		// No scope, so nothing can be filtered by one: everything in the file
		// is listed, and the body says so rather than implying otherwise.
		return b.String() + deviationBody(w, "")
	}
	// An explicit --benchmark is a scope even without a cluster version: say what
	// it covers, and do not invent a Kubernetes version to go with it
	// (Copilot review).
	if res.NoVersion() {
		fmt.Fprintf(&b, "Scoped to **%s** (kube-bench %s), pinned with --benchmark. "+
			"No cluster version was read, so this list is not tied to a measured cluster.\n",
			res.Benchmark, res.KubeBench)
		return b.String() + deviationBody(w, res.Benchmark)
	}
	// NOT "measured against". This command applies no Job and reads no report —
	// its own help says "without running a scan" — and the Kubernetes version
	// comes from the recorded cluster configuration, which may no longer be
	// what the cluster is running. Calling it a measurement would make a
	// document written to be cited assert an audit that never happened, which
	// is the same wrong-scanner claim the kube-bench version is careful about
	// two branches up (Copilot review).
	fmt.Fprintf(&b, "Scoped to **%s** (kube-bench %s, Kubernetes %s from the cluster configuration). "+
		"This is the list of expected deviations, not the result of a scan.\n",
		res.Benchmark, res.KubeBench, res.K8s.String())
	if !res.Exact {
		fmt.Fprintf(&b, "\n> This benchmark is an approximation for this Kubernetes version. %s\n", res.Note)
	}
	return b.String() + deviationBody(w, res.Benchmark)
}

// scopedItems splits a waiver set into the entries Gate will actually apply at
// this benchmark, and a count of the ones it will not.
//
// deviationBody used to render and count EVERY entry in the file under a
// heading that named one benchmark. The parser deliberately permits the same
// rule under several revisions, so a cis-1.12 document could state that
// cis-1.9-only entries were expected to fail when Gate would never apply them
// — a measurement-specific document making a claim about a different
// measurement (Copilot review).
//
// The scope test is IsWaived's, exactly, so the document lists what gates and
// nothing else.
func scopedItems(w *Waivers, scope string) (in []Waiver, out int) {
	if w == nil {
		return nil, 0
	}
	if scope == "" {
		return append([]Waiver(nil), w.Items...), 0
	}
	for _, it := range w.Items {
		if it.Benchmark != "" && it.Benchmark == scope {
			in = append(in, it)
			continue
		}
		out++
	}
	return in, out
}

func deviationBody(w *Waivers, scope string) string {
	var b strings.Builder
	items, other := scopedItems(w, scope)
	if len(items) == 0 {
		// "Every control is expected to pass" is only true of a file with
		// nothing in it. A file whose every entry is scoped to another revision
		// says something quite different, and an auditor reading "no
		// deviations" over a file full of them would be entitled to ask why.
		// Says only what a waiver file can say. A waiver covers a FAIL; this
		// command deliberately does not gate WARN or INFO, and the one
		// documented kubeadm exception (1.2.1, anonymous-auth) is expected to
		// come back WARN — so "every control is expected to pass" was false
		// even for the healthy scan this ships for (Copilot review).
		if other > 0 {
			fmt.Fprintf(&b, "\nNo FAIL deviations apply to %s: no control is expected to FAIL "+
				"under this revision, and any that does will gate. WARN and INFO results are "+
				"not deviations and are not covered by this document. %d waiver(s) in the file "+
				"are not applied to %s, because they name a different benchmark revision or "+
				"none at all.\n", scope, other, scope)
		} else {
			b.WriteString("\nNo FAIL deviations are recorded: no control is expected to FAIL, and " +
				"any that does will gate. WARN and INFO results are not deviations and are not " +
				"covered by this document.\n")
		}
		// Which of the two this is matters to whoever reads the document. A
		// file that was read and recorded nothing is a statement about the
		// cluster; a file that was never found is a statement about nothing at
		// all, and --deviations defaults to a path relative to the working
		// directory, so running it from the wrong one produces exactly that.
		// Scan names its source unconditionally for this reason and this did
		// not, so the two cases were indistinguishable here (Rakesh review).
		src := "(no waiver set was loaded)"
		if w != nil && strings.TrimSpace(w.Source) != "" {
			src = w.Source
		}
		fmt.Fprintf(&b, "\nWaiver source: %s\n", src)
		return b.String()
	}
	if scope == "" {
		fmt.Fprintf(&b, "\nGenerated from `%s`. %d control(s) are expected to FAIL, each for the reason "+
			"given. No benchmark was resolved, so every revision in the file is listed and this "+
			"document is not a statement about any one measurement.\n\n", w.Source, len(items))
	} else {
		fmt.Fprintf(&b, "\nGenerated from `%s`. %d control(s) are expected to FAIL under %s, each for "+
			"the reason given.\n\n", w.Source, len(items), scope)
		if other > 0 {
			fmt.Fprintf(&b, "%d further waiver(s) in the file name a different benchmark revision, "+
				"or none at all. Gate does not apply them to %s, so they are not deviations from "+
				"it and are not listed here.\n\n", other, scope)
		}
	}

	sort.Slice(items, func(i, j int) bool { return items[i].Rule < items[j].Rule })
	for _, it := range items {
		// An empty scope matches NOTHING in IsWaived, so rendering it as "all
		// benchmarks" told the auditor the opposite of what the code does. The
		// parser now refuses a waiver with no benchmark, making this
		// unreachable — but the two must not disagree in the document the
		// auditor reads (Rakesh review).
		scope := it.Benchmark
		if scope == "" {
			scope = "no benchmark named — this waiver matches nothing and is not applied"
		}
		// Verify belongs in the document because it changes whether the waiver
		// is applied at all. Without it two waivers with completely different
		// proof obligations render identically, and a reader is told a rule is
		// expected to FAIL without being told the excuse is conditional on a
		// host check — or that it is conditional on nothing (Copilot review).
		fmt.Fprintf(&b, "## %s\n\nApplies to: %s\n\n", it.Rule, scope)
		if it.Verify != "" {
			fmt.Fprintf(&b, "Applied only while `%s` holds on the host; if it does not, this rule gates.\n\n", it.Verify)
		} else {
			b.WriteString("Not conditional on any host check.\n\n")
		}
		fmt.Fprintf(&b, "%s\n\n", it.Justification)
	}
	return b.String()
}
