package cis

import (
	"fmt"
	"sort"
	"strings"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// Checking a waiver's claim instead of taking its word for it.
//
// A deviation that says "the control genuinely holds, the scanner is reading it
// wrong" is a claim about the host, and the host can be asked. The shipped
// 1.1.12 waiver is exactly that shape: /var/lib/etcd IS owned by etcd:etcd, and
// kube-bench only reports otherwise because its container image has no etcd
// user to resolve uid 998 to a name.
//
// That was true when it was written. Restore then replaced the data directory
// and chowned it to root:root, at which point the control failed for real — and
// this waiver, written for a name-resolution artefact, waived the regression
// (Copilot review). The ownership half of that is fixed at the source; this is
// the other half, so the next such claim cannot rot unnoticed either.
//
// A waiver names its check with `verify:`. If the check does not hold, the
// waiver does not apply and the FAIL gates like any other.

// CheckEtcdDataDirOwnership confirms that the etcd data directory really is
// owned by the etcd user, by numeric id, on the host rather than through the
// scanner's container.
const CheckEtcdDataDirOwnership = "etcd-data-dir-ownership"

// KnownHostChecks lists the checks a waiver may name.
func KnownHostChecks() []string { return []string{CheckEtcdDataDirOwnership} }

// KnownHostCheck reports whether ckpctl can carry out the named check.
func KnownHostCheck(name string) bool {
	for _, c := range KnownHostChecks() {
		if c == name {
			return true
		}
	}
	return false
}

// VerifyFor returns the host check a rule's waiver demands, or "".
func (w *Waivers) VerifyFor(rule, benchmark string) string {
	if w == nil {
		return ""
	}
	for _, it := range w.Items {
		if it.Rule == rule && it.Benchmark != "" && it.Benchmark == benchmark {
			return it.Verify
		}
	}
	return ""
}

// HostCheckResult is one node's answer.
type HostCheckResult struct {
	Node   string
	OK     bool
	Detail string // what was found, in the host's own numbers
}

// ApplyHostVerification moves a waived FAIL back into Failed when the host fact
// its waiver rests on does not hold, and returns the lines to print about it.
//
// Pure, and separate from the probing, for the reason ApplyPin and GateOutcome
// are: the decision is the part that can be wrong, and a decision that only
// runs against a live cluster is a decision nobody tests.
//
// Fail closed on every uncertainty. A check that was demanded and produced no
// answer at all is not a pass — an unreachable node is precisely how a waiver
// would otherwise go on covering a regression on it.
func ApplyHostVerification(g GateResult, w *Waivers, benchmark string, results map[string][]HostCheckResult) (GateResult, []string) {
	var kept []Finding
	var notes []string
	for _, f := range g.Waived {
		check := w.VerifyFor(f.Rule, benchmark)
		if check == "" {
			kept = append(kept, f)
			continue
		}
		why := verificationFailure(check, results[check])
		if why == "" {
			notes = append(notes, fmt.Sprintf("  verified %-10s %s holds on the host\n", f.Rule, check))
			kept = append(kept, f)
			continue
		}
		notes = append(notes, fmt.Sprintf("  REFUSED  %-10s waiver does not apply: %s\n", f.Rule, why))
		// The reason rides along on the finding, so it appears in the failure
		// listing itself rather than only in output somebody may have scrolled
		// past — this FAIL looks identical to a waived one otherwise.
		f.Title = f.Title + " [waiver refused: " + why + "]"
		f.Refused = true
		g.Failed = append(g.Failed, f)
	}
	g.Waived = kept
	sort.Slice(g.Failed, func(i, j int) bool { return g.Failed[i].Rule < g.Failed[j].Rule })
	g.Summary = fmt.Sprintf("%d checks, %d unwaived FAIL, %d waived, %d WARN",
		g.Total, len(g.Failed), len(g.Waived), len(g.Warned))
	return g, notes
}

// verificationFailure returns why a check did not hold, or "" if it did.
func verificationFailure(check string, results []HostCheckResult) string {
	if len(results) == 0 {
		return check + " was not carried out on any node, so the claim behind the waiver is unconfirmed"
	}
	var bad []string
	for _, r := range results {
		if !r.OK {
			bad = append(bad, r.Node+": "+r.Detail)
		}
	}
	if len(bad) == 0 {
		return ""
	}
	return check + " does not hold on " + strings.Join(bad, "; ")
}

// etcdOwnershipMarker prefixes the probe's one machine-readable line, so sudo
// banners and shell noise around it are ignored rather than parsed.
const etcdOwnershipMarker = "__CKPCTL_ETCD_OWN__"

// etcdOwnershipProbeScript reports the numeric owner of the etcd data directory
// and the numeric ids the etcd user and group resolve to, on the host.
//
// Numeric on both sides on purpose. The whole dispute is about name resolution:
// comparing names is the comparison kube-bench already got wrong from inside a
// container without an etcd user, and it would fail here for the same reason.
//
// -L dereferences, because /var/lib/etcd pointing at a dedicated disk is a
// supported layout and stat'ing the link instead of the directory would report
// the link's own ownership.
func etcdOwnershipProbeScript() string {
	return `d=/var/lib/etcd
if [ ! -d "$d" ]; then echo "` + etcdOwnershipMarker + ` absent"; exit 0; fi
own=$(stat -L -c '%u:%g' "$d" 2>/dev/null || stat -L -f '%u:%g' "$d" 2>/dev/null || true)
uid=$(id -u etcd 2>/dev/null || true)
gid=$(getent group etcd 2>/dev/null | cut -d: -f3 || true)
echo "` + etcdOwnershipMarker + ` dir=${own:-unreadable} etcd=${uid:-none}:${gid:-none}"
`
}

// ParseEtcdOwnership reads the probe's answer for one node.
//
// Everything that is not a confirmation is a refusal: no marker (the probe did
// not run), an absent directory (a control-plane node with no etcd data is not
// the cluster this waiver describes), an unreadable owner, no etcd user, or a
// mismatch. The waiver's claim is specific and positive, so only the specific
// positive answer sustains it.
func ParseEtcdOwnership(out string) HostCheckResult {
	line := ""
	for _, l := range strings.Split(out, "\n") {
		if i := strings.Index(l, etcdOwnershipMarker); i >= 0 {
			line = strings.TrimSpace(l[i+len(etcdOwnershipMarker):])
		}
	}
	switch line {
	case "":
		return HostCheckResult{Detail: "the ownership probe produced no answer"}
	case "absent":
		return HostCheckResult{Detail: "/var/lib/etcd does not exist, so its ownership cannot be what the waiver says it is"}
	}
	var dir, etcd string
	for _, f := range strings.Fields(line) {
		if v, ok := strings.CutPrefix(f, "dir="); ok {
			dir = v
		}
		if v, ok := strings.CutPrefix(f, "etcd="); ok {
			etcd = v
		}
	}
	if dir == "" || etcd == "" {
		return HostCheckResult{Detail: "the ownership probe answered in a shape ckpctl does not understand (" + line + ")"}
	}
	if dir == "unreadable" {
		return HostCheckResult{Detail: "/var/lib/etcd ownership could not be read"}
	}
	if strings.Contains(etcd, "none") {
		return HostCheckResult{Detail: "there is no etcd user or group on this host, so /var/lib/etcd (owned by " +
			dir + ") cannot be owned by etcd:etcd"}
	}
	if dir != etcd {
		return HostCheckResult{Detail: "/var/lib/etcd is owned by " + dir + ", but etcd is " + etcd +
			" — this is a real ownership failure, not the scanner failing to resolve a name"}
	}
	return HostCheckResult{OK: true, Detail: "/var/lib/etcd is owned by " + dir + ", which is etcd"}
}

// probeEtcdOwnership asks every master directly.
//
// Every master, not just the one kube-bench happened to be scheduled on: the
// waiver's justification claims the directory is correct on all of them, and
// that is the claim being checked. An unreachable master is a refusal, not an
// omission.
func probeEtcdOwnership(cfg *model.Config, run *runner.Runner) []HostCheckResult {
	var out []HostCheckResult
	for _, m := range cfg.Masters {
		res, err := run.Sudo(m, etcdOwnershipProbeScript())
		r := ParseEtcdOwnership(res.Stdout)
		if err != nil {
			r = HostCheckResult{Detail: fmt.Sprintf("the ownership probe could not be run (%v)", err)}
		}
		r.Node = m.Name
		out = append(out, r)
	}
	return out
}

// runHostChecks carries out only the checks the waived findings actually demand.
func runHostChecks(g GateResult, w *Waivers, benchmark string, cfg *model.Config, run *runner.Runner) map[string][]HostCheckResult {
	needed := map[string]bool{}
	for _, f := range g.Waived {
		if c := w.VerifyFor(f.Rule, benchmark); c != "" {
			needed[c] = true
		}
	}
	results := map[string][]HostCheckResult{}
	if needed[CheckEtcdDataDirOwnership] {
		results[CheckEtcdDataDirOwnership] = probeEtcdOwnership(cfg, run)
	}
	return results
}
