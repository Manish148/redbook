// Package cis runs a CIS Kubernetes Benchmark scan against a deployed cluster by
// applying a kube-bench Job on a control-plane node, waiting for it, and printing
// the pass/fail summary. It is the verification half of the `--hardening cis`
// profile (internal/deploy applies the controls; this proves them).
//
// Airgap: the kube-bench image must already be in the cluster registry; pass
// --image <registry>/aquasec/kube-bench:<tag> (Scan defaults it to the mirror).
package cis

import (
	"fmt"
	"io"
	"strings"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

const jobName = "ckpctl-kube-bench"

// The remote script hands structured facts back on marked lines. Two of them
// now, so the extraction is by NAME rather than a second bespoke stripper: a
// marker whose line is not removed at the point its value is taken ends up
// printed in the operator's report.
const (
	// jobStateMarker carries the Job's terminal state.
	jobStateMarker = "__CKPCTL_JOB_STATE__="
	// scanNodeMarker carries the node kube-bench actually ran on. The Job has a
	// control-plane nodeSelector and one Pod, so every node-local control --
	// the whole of section 4, and 1.1.x file permissions -- was measured on one
	// arbitrary master and on no worker at all. Nothing said so, and a report
	// that names no node reads as a statement about the cluster (Copilot
	// review).
	scanNodeMarker = "__CKPCTL_SCAN_NODE__="
)

// DefaultImage returns the kube-bench image: the local mirror when offline, else
// the public image. Pinned tag so airgap mirroring is deterministic.
func DefaultImage(cfg *model.Config) string {
	ref := "aquasec/kube-bench:" + KubeBenchVersion
	if !cfg.Online && strings.TrimSpace(cfg.Registry) != "" {
		host := cfg.Registry
		host = strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
		if i := strings.IndexByte(host, '/'); i >= 0 {
			host = host[:i]
		}
		return strings.TrimSpace(host) + "/" + ref
	}
	return ref
}

// ApplyPin settles which benchmark a scan runs and what the header says about
// it, given the auto-resolution, an explicit --benchmark, and whether the
// cluster version could be read at all.
//
// A pure function rather than a switch inside Scan because Scan needs a live
// cluster to reach. The test that covered this previously re-performed the
// assignment itself and then asserted on its own result, so deleting the
// override branch outright left it green — a test of the test (Copilot review).
func ApplyPin(bm Resolution, pinned string, verr error) (Resolution, string) {
	switch {
	case pinned != "":
		// An explicit pin wins over everything, INCLUDING an unreadable cluster
		// version. Clearing it there was backwards: that is the one case where
		// the operator has no other way to say which benchmark to run.
		bm.Benchmark, bm.Exact, bm.Note = pinned, true, pinNote(bm.KubeBench)
		h := fmt.Sprintf("    %s (pinned with --benchmark)\n", bm)
		// The pin was let through unchecked because --image selected a scanner
		// whose table ckpctl does not carry. Saying so is the whole difference
		// between an escape hatch and a silently unvalidated input.
		if bm.Note != "" {
			h += "    NOTE: " + bm.Note + "\n"
		}
		return bm, h
	case verr != nil:
		// No usable cluster version and no pin: fall through to kube-bench's own
		// auto-detection rather than guessing, and say so.
		bm.Benchmark = ""
		// The consequence hardened when gating arrived: with no benchmark to
		// match against, IsWaived matches nothing, so every FAIL gates and the
		// command exits non-zero on a cluster whose deviations are all properly
		// recorded. The note said only that waivers "will not apply", which was
		// accurate when nothing gated (Rakesh review).
		return bm, fmt.Sprintf("    cluster version unreadable (%v) — letting kube-bench auto-detect the benchmark\n", verr) +
			"    NOTE: waivers that name a benchmark cannot match an auto-detected one, " +
			"so NONE of them apply and every FAIL will fail this command — including ones your " +
			"deviation list already accounts for. Pass --benchmark to make them count.\n"
	default:
		h := fmt.Sprintf("    %s\n", bm)
		if bm.Note != "" {
			h += fmt.Sprintf("    NOTE: %s\n", bm.Note)
		}
		return bm, h
	}
}

// Scan applies the kube-bench Job on the bootstrap master, waits, prints the log
// + summary, then cleans the Job up.
//
// It ERRORS on any FAIL that is not in the deviation list, and on a report it
// could not read. reportOnly restores the old behaviour — print everything,
// exit 0 — for exploratory runs.
func Scan(cfg *model.Config, run *runner.Runner, image, benchmark string, w *Waivers, reportOnly bool, log io.Writer) error {
	if len(cfg.Masters) == 0 {
		return fmt.Errorf("no master node in the inventory to run the scan on")
	}
	boot := cfg.Masters[0]
	if strings.TrimSpace(image) == "" {
		image = DefaultImage(cfg)
	}
	// Validate every operator-supplied value BEFORE touching a single node.
	// EnsureKeyAuth sweeps the whole inventory over SSH, so rejecting a typo'd
	// --image or --benchmark after it means the cheapest possible refusal costs
	// a round trip per node — the same complaint NGCO-405 was raised about on
	// the upgrade path (opencode review).
	if !ValidImageRef(image) {
		return fmt.Errorf("invalid --image %q: expected a reference like "+
			"<registry>/aquasec/kube-bench:<tag>", image)
	}
	pinned := strings.TrimSpace(benchmark)
	if pinned != "" {
		if !ValidBenchmarkName(pinned) {
			return fmt.Errorf("invalid --benchmark %q: expected a name like cis-1.12 "+
				"(letters, digits, dot, dash, underscore)", pinned)
		}
		// SHAPE first, and unconditionally. A kube-bench benchmark is a
		// directory name, and no kube-bench carries one called `nonsense`
		// whatever its version — so scoping this to images whose table we hold
		// left the real scan accepting a value that `--deviations` and the
		// waiver parser both reject, which is the same input judged two
		// different ways (Copilot review).
		if !PlausibleBenchmarkName(pinned) {
			return fmt.Errorf("invalid --benchmark %q: kube-bench benchmarks are named like "+
				"cis-1.12, eks-1.7.0 or rh-1.9 — lowercase, two or more `-`-separated segments. "+
				"No kube-bench release carries a benchmark of that name, so the scan would "+
				"either fail to start or measure nothing", pinned)
		}
		// MEMBERSHIP second, and only where the table applies. Otherwise
		// pinning a newer kube-bench and the revision only it carries is
		// refused with the DEFAULT's list quoted back as the reason (Copilot
		// review). ApplyPin says so in the header when this check is skipped.
		if BenchmarkTableCovers(image) && !KnownBenchmark(pinned) {
			return fmt.Errorf("unknown --benchmark %q: kube-bench %s carries %v",
				pinned, KubeBenchVersion, KnownBenchmarks())
		}
	}

	if err := run.EnsureKeyAuth(cfg.AllNodes()); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	// Resolve the benchmark BEFORE running anything, and print it. kube-bench
	// left to auto-detect either picks silently or refuses outright on a version
	// its table does not carry, and neither outcome tells the reader what the
	// report actually measured.
	k8s, verr := model.ParseK8sVersion(cfg.K8sVersion)
	// WithImage before anything is printed: the header names the kube-bench that
	// actually runs, not the one whose table we happen to carry.
	bm := ResolveBenchmark(k8s).WithImage(image)

	fmt.Fprintf(log, "=== CIS scan on %s ===\n", boot.Name)
	bm, header := ApplyPin(bm, pinned, verr)
	fmt.Fprint(log, header)
	fmt.Fprintf(log, "    image: %s\n", image)

	benchArg := ""
	if bm.Benchmark != "" {
		benchArg = `, "--benchmark", "` + bm.Benchmark + `"`
	}

	script := kubeBenchScript(image, benchArg)

	res, err := run.Sudo(boot, script)
	// The state marker is machinery, not a finding, and it sat inside the
	// printed report — so `__CKPCTL_JOB_STATE__=complete` reached the operator's
	// output and would reach a saved one (Rakesh review).
	//
	// Read the state off the raw output ONCE, here, and let `report` be the
	// stripped text from this line on. Stripping at the point of printing
	// instead would leave every later reader of `report` free to leak it again,
	// and a test of the stripping helper would still pass while the caller
	// regressed — the failure shape this branch has already been bitten by.
	jobSt, scanNode, report := splitJobState(res.Stdout)
	if report != "" {
		fmt.Fprintln(log, report)
	}
	if err != nil {
		return fmt.Errorf("cis-scan on %s: %w | %s", boot.Name, err, firstLine(res.Stderr))
	}

	// --dry-run traced the commands and connected to nothing, so there is no
	// report and no state marker — by design (README: "print the exact actions
	// WITHOUT connecting to anything"). Gating on a marker only a real Job can
	// emit made every `cis-scan --dry-run` exit non-zero, which broke that
	// contract for this command alone (Copilot review). Nothing below can say
	// anything about a cluster nobody looked at.
	if run.DryRun {
		fmt.Fprintln(log, "\n=== dry-run: no Job was applied, so there is nothing to gate on ===")
		return nil
	}

	// Gate on the result. Until this, cis-scan printed PASS/FAIL/WARN and
	// returned success either way, so it could not gate CI or a release: a
	// cluster failing twenty controls exited 0 exactly like one failing none.
	if jobSt != "complete" {
		return fmt.Errorf("the kube-bench Job did not complete (%s) — the report above is partial, "+
			"so nothing can be concluded from it. A partial report with no failures in it is not a "+
			"clean cluster, it is an unfinished scan", jobSt)
	}
	g := Gate(report, w, bm.Benchmark)
	// Before anything is printed about what was waived: a waiver that claims a
	// fact about the host is checked against the host, and stops applying when
	// the fact does not hold. Otherwise a deviation written for a scanner
	// artefact goes on covering the day the same control fails for real
	// (Copilot review).
	g, vnotes := ApplyHostVerification(g, w, bm.Benchmark, runHostChecks(g, w, bm.Benchmark, cfg, run))
	// Before the verdict, what the verdict is ABOUT. kube-bench runs as one Pod
	// with a control-plane nodeSelector, so node-local controls were measured on
	// exactly one master and on no worker. That is a real limit on what a PASS
	// means, and a report that does not state it invites the reader to assume
	// the opposite (Copilot review).
	fmt.Fprint(log, scanScopeNote(scanNode))
	fmt.Fprintf(log, "\n=== %s ===\n", g.Summary)
	for _, f := range g.Waived {
		fmt.Fprintf(log, "  waived  %-10s %s\n", f.Rule, f.Title)
	}
	for _, n := range vnotes {
		fmt.Fprint(log, n)
	}
	// A waiver nothing answered is not an error — the control may simply not run
	// on this node's targets — but it is never what its author intended, and
	// until now nothing said it had happened. It is printed after the waived
	// list so the two read together: these are the deviations that did NOT
	// apply, and the deviation document publishes them all the same.
	for _, it := range g.Unmatched {
		fmt.Fprintf(log, "  INERT   %-10s waived for %s, but no such control is in this report — "+
			"a typo, a section heading, or a rule renumbered in this revision; it excuses nothing "+
			"(%s:%d)\n", it.Rule, it.Benchmark, w.Source, it.Line)
	}
	// UNCONDITIONALLY, not just when something was waived. The source was
	// printed inside the waived-list block, so the one case where the operator
	// most needs it — no file found, nothing waived, every FAIL gating — was
	// the case that printed nothing. --waivers defaults to a CWD-relative path,
	// so running from the wrong directory produced exactly that: a failing gate
	// with no hint that the file was never read (Rakesh review).
	if w != nil {
		fmt.Fprintf(log, "  (deviations from %s)\n", w.Source)
	}
	// BEFORE the report-only exemption, and in a function that can be tested
	// without a cluster — see GateOutcome.
	note, gerr := GateOutcome(g, reportOnly)
	if note != "" {
		fmt.Fprint(log, note)
	}
	return gerr
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// jobYAML is the canonical kube-bench Job (master+node+etcd+policies) with the
// host mounts it needs. __IMAGE__ is substituted at apply time.
const jobYAML = `apiVersion: batch/v1
kind: Job
metadata:
  name: ` + jobName + `
  namespace: kube-system
spec:
  backoffLimit: 0
  template:
    metadata:
      labels: { app: ckpctl-kube-bench }
    spec:
      hostPID: true
      nodeSelector:
        node-role.kubernetes.io/control-plane: ""
      tolerations:
        - operator: Exists
      restartPolicy: Never
      containers:
        - name: kube-bench
          image: __IMAGE__
          command: ["kube-bench"]
          args: ["run", "--targets", "master,node,etcd,policies"__BENCH__]
          volumeMounts:
            - { name: var-lib-etcd, mountPath: /var/lib/etcd, readOnly: true }
            - { name: var-lib-kubelet, mountPath: /var/lib/kubelet, readOnly: true }
            - { name: var-lib-kube-scheduler, mountPath: /var/lib/kube-scheduler, readOnly: true }
            - { name: var-lib-kube-controller-manager, mountPath: /var/lib/kube-controller-manager, readOnly: true }
            - { name: etc-systemd, mountPath: /etc/systemd, readOnly: true }
            - { name: lib-systemd, mountPath: /lib/systemd/, readOnly: true }
            - { name: srv-kubernetes, mountPath: /srv/kubernetes/, readOnly: true }
            - { name: etc-kubernetes, mountPath: /etc/kubernetes, readOnly: true }
            - { name: usr-bin, mountPath: /usr/local/mount-from-host/bin, readOnly: true }
            - { name: etc-cni-netd, mountPath: /etc/cni/net.d/, readOnly: true }
            - { name: opt-cni-bin, mountPath: /opt/cni/bin/, readOnly: true }
      volumes:
        - { name: var-lib-etcd, hostPath: { path: /var/lib/etcd } }
        - { name: var-lib-kubelet, hostPath: { path: /var/lib/kubelet } }
        - { name: var-lib-kube-scheduler, hostPath: { path: /var/lib/kube-scheduler } }
        - { name: var-lib-kube-controller-manager, hostPath: { path: /var/lib/kube-controller-manager } }
        - { name: etc-systemd, hostPath: { path: /etc/systemd } }
        - { name: lib-systemd, hostPath: { path: /lib/systemd } }
        - { name: srv-kubernetes, hostPath: { path: /srv/kubernetes } }
        - { name: etc-kubernetes, hostPath: { path: /etc/kubernetes } }
        - { name: usr-bin, hostPath: { path: /usr/bin } }
        - { name: etc-cni-netd, hostPath: { path: /etc/cni/net.d } }
        - { name: opt-cni-bin, hostPath: { path: /opt/cni/bin } }`

// scanScopeNote states what the scan covered, so the result is not read as
// speaking for the whole cluster.
//
// This narrows the CLAIM rather than widening the measurement. Scanning every
// node means a Job per node and an aggregation of their reports, which changes
// what this command is; until that exists, the honest thing is to say which
// node answered. An unknown node is reported as unknown -- guessing "a control
// plane node" would be describing a Pod nobody located.
func scanScopeNote(node string) string {
	where := "one control-plane node"
	if strings.TrimSpace(node) != "" {
		where = "node " + node
	}
	// The earlier wording put the control-plane sections on the cluster-wide
	// side. They are not: this Job mounts /etc/kubernetes, /var/lib/etcd and
	// the systemd units FROM THE NODE IT RUNS ON, so apiserver flags, manifest
	// permissions and etcd ownership are read from that one master. Another
	// master can carry different static-pod flags or modes and this report
	// still passes (Copilot review).
	//
	// What genuinely speaks for the cluster is only what the Job reads through
	// the API: the section 5 policy controls. Everything measured from a file
	// is a statement about this node.
	return fmt.Sprintf("\nScope: kube-bench ran as a single Pod on %s. Every file-based control "+
		"is node-local — including the apiserver, controller-manager, scheduler and etcd "+
		"sections, whose static-pod manifests, flags and data directories were all read from "+
		"that one node's filesystem. Only the policy controls (section 5), read through the "+
		"API, speak for the cluster. Other masters and every worker were NOT measured: a clean "+
		"result here is not a clean result for them, and a second master can differ in flags, "+
		"file modes or etcd ownership without this report showing it.\n", where)
}

// splitJobState separates the Job's terminal state from the report the operator
// reads, so a Job that timed out or failed is never mistaken for one that
// finished clean AND the marker never reaches the output.
//
// One function returning both, rather than a reader and a stripper the caller
// has to remember to pair: the marker is removed exactly where the state is
// taken, and there is no unstripped copy left in scope to print by accident.
func splitJobState(raw string) (state, node, report string) {
	state = "unknown"
	var keep []string
	for _, line := range strings.Split(raw, "\n") {
		if i := strings.Index(line, jobStateMarker); i >= 0 {
			state = strings.TrimSpace(line[i+len(jobStateMarker):])
			continue
		}
		if i := strings.Index(line, scanNodeMarker); i >= 0 {
			node = strings.TrimSpace(line[i+len(scanNodeMarker):])
			continue
		}
		keep = append(keep, line)
	}
	return state, node, strings.TrimSpace(strings.Join(keep, "\n"))
}

// kubeBenchScript builds the scan the bootstrap master runs. A function, not an
// inline string, so a test can execute it against a stub kubectl — the two
// fail-closed guards below cannot be checked any other way.
func kubeBenchScript(image, benchArg string) string {
	return `export PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin:${PATH:-}
export KUBECONFIG=/etc/kubernetes/admin.conf
set -uo pipefail
# BOTH of these fail CLOSED, and neither used to.
#
# The delete ended in "|| true" and sent its own errors to /dev/null, and the
# apply's exit status was never looked at at all. So if the old Job could not be
# removed — a finalizer, an RBAC change, a wedged apiserver — or the new one
# could not be applied, the script carried on and waited on a job/` + jobName + `
# that was the PREVIOUS run's, already carrying condition=complete. The wait
# returned at once, its logs were read as this scan's, and the gate passed on a
# measurement of a cluster as it had been, not as it is (Copilot review).
#
# There is no safe way to report a scan that did not run, so neither is reported.
kubectl -n kube-system delete job ` + jobName + ` --ignore-not-found >/dev/null
if [ $? -ne 0 ]; then
  echo "ERROR: the previous kube-bench Job could not be removed, so anything measured now would be its results and not this cluster's" >&2
  exit 1
fi
cat <<'EOF' | sed -e "s#__IMAGE__#` + image + `#" -e 's#__BENCH__#` + benchArg + `#' | kubectl apply -f - >/dev/null
` + jobYAML + `
EOF
if [ $? -ne 0 ]; then
  echo "ERROR: the kube-bench Job could not be applied, so nothing was scanned" >&2
  exit 1
fi
echo "waiting for kube-bench to complete..."
# The Job's outcome is recorded, not swallowed. Without this a Job that timed
# out or failed after emitting a few lines produced a PARTIAL report, and a
# partial report with no unwaived FAIL in it read as a clean cluster — the gate
# would pass on controls that never ran (Copilot review).
if kubectl -n kube-system wait --for=condition=complete job/` + jobName + ` --timeout=240s >/dev/null 2>&1; then
  BENCH_STATE=complete
elif kubectl -n kube-system wait --for=condition=failed job/` + jobName + ` --timeout=10s >/dev/null 2>&1; then
  BENCH_STATE=failed
else
  BENCH_STATE=timeout
fi
# WHICH node was measured, captured before the Job is deleted. Without it the
# report is silent about its own scope.
SCAN_NODE=$(kubectl -n kube-system get pod -l job-name=` + jobName + ` -o jsonpath='{.items[0].spec.nodeName}' 2>/dev/null)
echo "----- kube-bench output -----"
kubectl -n kube-system logs job/` + jobName + ` 2>/dev/null || echo "no logs (image pull failed? ensure ` + image + ` is mirrored)"
echo "----- summary -----"
kubectl -n kube-system logs job/` + jobName + ` 2>/dev/null | grep -E '== Summary|checks PASS|checks FAIL|checks WARN|checks INFO' || true
kubectl -n kube-system delete job ` + jobName + ` --ignore-not-found >/dev/null 2>&1 || true
echo "__CKPCTL_SCAN_NODE__=$SCAN_NODE"
echo "__CKPCTL_JOB_STATE__=$BENCH_STATE"`
}
