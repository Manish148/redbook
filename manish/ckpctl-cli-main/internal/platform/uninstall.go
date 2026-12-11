package platform

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/deploy"
	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// Cloud Orbiter labels every object it owns with one of these two. Both are
// CKP-specific, so the union is a complete and safe selector — verified on a
// live cluster, where it matched exactly the same 25 ClusterRoles and 21
// ClusterRoleBindings a name-grep found, and nothing else.
//
// Selecting by label rather than by name matters: a name-grep for "ckp" across
// cluster-scoped objects is one unlucky match away from deleting something that
// belongs to the cluster itself.
const (
	labelPartOf    = "app.kubernetes.io/part-of=ckp"
	labelManagedBy = "ckp.coredge.io/managed-by"
)

// coGroupSuffix identifies the platform's own API groups (compute.ckp.coredge.io,
// storage.ckp.coredge.io, …). Deleting these CRDs removes every CR in them.
const coGroupSuffix = ".ckp.coredge.io"

// crdPrefix is what `kubectl get crd -o name` puts in front of every name.
const crdPrefix = "customresourcedefinition.apiextensions.k8s.io/"

// UninstallOptions drive `platform uninstall`.
type UninstallOptions struct {
	Yes              bool          // required: this deletes tenant data
	ForceFinalizers  bool          // strip finalizers if an operator is already gone
	FinalizerTimeout time.Duration // how long to wait for controllers to release CRs

	// Kubeconfig talks to the API instead of over ssh to a control-plane node.
	// See kubectx. Every step of a removal is a kubectl call, so this path is
	// complete rather than partial.
	Kubeconfig string

	Log io.Writer
}

// Uninstall removes Cloud Orbiter from a cluster, leaving the CKP cluster and
// the substrate (CNI, CSI, cert-manager, KubeVirt) untouched.
//
// PVO never deletes anything — that is deliberate — so without this the only way
// back to a clean cluster is by hand.
//
// # Order matters, and the reason is finalizers
//
// Platform CRs carry finalizers (a Project holds
// `tenancy.ckp.coredge.io/project-teardown`). If the operators are removed first,
// nothing is left to release those finalizers and the namespaces hang in
// Terminating forever — the exact manual mess this command exists to avoid. So
// the custom resources are deleted, and allowed to finalize, **while their
// operators are still running**. Only then do the namespaces, CRDs and RBAC go.
func Uninstall(cfg *model.Config, run *runner.Runner, o UninstallOptions) error {
	k, err := newKubectx(cfg, run, o.Kubeconfig)
	if err != nil {
		return err
	}
	defer k.cleanupStaged()
	if o.FinalizerTimeout == 0 {
		o.FinalizerTimeout = 5 * time.Minute
	}

	plan, err := survey(k)
	if err != nil {
		return err
	}
	plan.print(o.Log)
	if plan.empty() {
		logf(o.Log, "nothing to remove — Cloud Orbiter is not installed here")
		return nil
	}
	if !o.Yes && !run.DryRun {
		// Points at the plan just printed, NOT at --dry-run. This used to say
		// "re-run with --dry-run to see the full plan", which is wrong twice
		// over: the full plan is on screen already, and --dry-run reads nothing
		// from the cluster, so it shows only the selectors it WOULD have
		// searched. An operator following that advice saw less detail and
		// believed they had seen more. Found in review.
		// A *deploy.Refusal, not a plain error: this path is now the DOCUMENTED
		// way to preview a teardown, and main treats an ordinary error from a
		// mutating command as a failed mutation — printing a FAILURE SUMMARY,
		// transcript recovery advice and a duplicate error for a run that
		// deliberately changed nothing. The mechanism for "cannot proceed, but
		// nothing was touched" already existed in internal/deploy and simply
		// was not used here. Found in review.
		return &deploy.Refusal{
			Msg: fmt.Sprintf("refusing to delete %d namespaces, %d CRDs and %d cluster RBAC objects without --yes.\n"+
				"This destroys tenant data: projects, VMs and volumes go with it.\n"+
				"The plan above is the live survey of what would go.",
				len(plan.namespaces), len(plan.crds), len(plan.clusterRBAC)),
			Hint: "re-run with --yes to proceed",
		}
	}

	// 1. Stop PVO reconciling. Without this it would re-apply what we remove.
	logf(o.Log, "step 1/5: removing the PlatformVersion so the operator stops reconciling")
	if err := kubectl(k, o.Log,
		"kubectl delete platformversion --all --ignore-not-found --timeout=60s"); err != nil {
		return err
	}

	// 2. Delete the custom resources WHILE their operators still run, so
	// finalizers are released properly and namespaces do not wedge.
	logf(o.Log, "step 2/5: deleting platform resources while their operators can still finalize")
	if plan.unknown {
		// No CRD list under --dry-run; show the shape of the loop instead of
		// emitting a command with a placeholder kind in it.
		_ = kubectl(k, o.Log,
			"# for each CRD in *"+coGroupSuffix+": kubectl delete <kind> --all -A --ignore-not-found --timeout=120s")
	}
	// Failures are collected, not discarded. This was `_ = kubectl(…)` around a
	// command ending in `2>/dev/null || true`, so a delete refused by RBAC was
	// indistinguishable from one that found nothing — and the only thing that
	// noticed was waitForFinalizers, five minutes later, reporting that the
	// resources' "controller has not released them, and is probably already
	// gone". That names the wrong cause, and the --force-finalizers it then
	// suggests needs the very permission that was just refused, so the operator
	// follows the advice and it fails the same way. Found in review.
	//
	// Still not fatal on its own: a timeout here is normal while controllers
	// finalize, and waitForFinalizers is the real gate. What changes is that
	// the cause is named at the point it happens.
	var deleteFailed []string
	for _, crd := range plan.crds {
		// Namespaced and cluster-scoped alike; --all -A covers both.
		if err := kubectl(k, o.Log, fmt.Sprintf(
			"kubectl delete %s --all -A --ignore-not-found --timeout=120s", shellQuote(crd))); err != nil {
			logf(o.Log, "  WARN: could not delete %s: %v", crd, err)
			deleteFailed = append(deleteFailed, crd)
		}
	}
	if len(deleteFailed) > 0 {
		logf(o.Log, "  %d kind(s) could not be deleted (%s) — if the wait below times out, this is why, "+
			"and --force-finalizers will need the same permission that was refused here",
			len(deleteFailed), strings.Join(deleteFailed, ", "))
	}
	if err := waitForFinalizers(k, plan.crds, o); err != nil {
		return err
	}

	// 3. Namespaces. This takes the operators, workloads and PVCs with them.
	logf(o.Log, "step 3/5: deleting the Cloud Orbiter namespaces%s", countSuffix(plan, len(plan.namespaces)))
	if err := kubectl(k, o.Log, fmt.Sprintf(
		"kubectl delete ns -l %s --ignore-not-found --timeout=300s", labelManagedBy)); err != nil {
		return err
	}

	// 4. CRDs — the ones the survey already found and checked.
	//
	// This was `kubectl get crd | grep '<suffix>$' | xargs -r kubectl delete`,
	// the last of the pipelines that cannot report failure: with no pipefail, a
	// failed `kubectl get crd` produces no input, `xargs -r` runs nothing and
	// exits 0. Uninstall then went on to delete the cluster RBAC and reported a
	// completed teardown without knowing whether a single CRD had gone. The plan
	// is right here and was built from a query whose status WAS checked, so
	// there is no reason to ask the cluster a second time. Found in review.
	logf(o.Log, "step 4/5: deleting the platform CRDs%s", countSuffix(plan, len(plan.crds)))
	if plan.unknown {
		// --dry-run: no survey ran, so there is no list. Exercise the path.
		_ = kubectl(k, o.Log, "# for each CRD in *"+coGroupSuffix+
			": kubectl delete crd <name> --ignore-not-found --timeout=120s")
	}
	for _, crd := range plan.crds {
		if err := kubectl(k, o.Log, fmt.Sprintf(
			"kubectl delete crd %s --ignore-not-found --timeout=120s", shellQuote(crd))); err != nil {
			return err
		}
	}

	// 5. Cluster-scoped RBAC, by the two labels (never by name).
	logf(o.Log, "step 5/5: deleting the cluster-scoped RBAC%s", countSuffix(plan, len(plan.clusterRBAC)))
	for _, sel := range []string{labelPartOf, labelManagedBy} {
		if err := kubectl(k, o.Log, fmt.Sprintf(
			"kubectl delete clusterrole,clusterrolebinding -l %s --ignore-not-found --timeout=120s", sel)); err != nil {
			return err
		}
	}

	logf(o.Log, "Cloud Orbiter removed. The CKP cluster and substrate are untouched.")
	logf(o.Log, "re-install with: ckpctl platform bootstrap --payload <registry>/ckp-payload@sha256:...")
	return nil
}

// waitForFinalizers blocks until every platform CR is gone. A CR that will not
// go is almost always a finalizer whose controller has already been removed;
// --force-finalizers strips them rather than leaving the operator to do it by
// hand, which is the failure this command exists to prevent.
func waitForFinalizers(k kubectx, crds []string, o UninstallOptions) error {
	if k.run.DryRun || len(crds) == 0 {
		return nil
	}
	deadline := time.Now().Add(o.FinalizerTimeout)
	for {
		left, err := remainingCRs(k, crds)
		if err != nil {
			// Do not print the all-clear on the way out. The old form logged
			// "all released" whenever left == 0, and an error path returned
			// exactly (0, err) — so a failed query announced success and then
			// returned it.
			return err
		}
		if left == 0 {
			logf(o.Log, "  all platform resources released their finalizers")
			return nil
		}
		if time.Now().After(deadline) {
			if !o.ForceFinalizers {
				return fmt.Errorf("%d platform resources are still terminating after %s — their "+
					"controller has not released them, and is probably already gone.\nRe-run with --force-finalizers to strip "+
					"them, or the namespaces will stay in Terminating", left, o.FinalizerTimeout)
			}
			logf(o.Log, "  %d resources still finalizing after %s — stripping finalizers", left, o.FinalizerTimeout)
			// Collect failures rather than discarding them. `_ = kubectl(...)`
			// plus the inner `|| true` meant --force-finalizers could strip
			// nothing at all — every patch forbidden by RBAC, say — and still
			// report a clean teardown, leaving the namespaces Terminating with
			// no indication why. Found in review.
			var stripFailed []string
			for _, crd := range crds {
				if err := kubectl(k, o.Log, stripFinalizersCommand(crd)); err != nil {
					logf(o.Log, "  WARN: could not strip finalizers on %s: %v", crd, err)
					stripFailed = append(stripFailed, crd)
				}
			}
			if len(stripFailed) > 0 {
				return fmt.Errorf("--force-finalizers could not strip finalizers on %d kind(s): %s — "+
					"those namespaces will stay Terminating; check RBAC for the credential in use",
					len(stripFailed), strings.Join(stripFailed, ", "))
			}
			return nil
		}
		logf(o.Log, "  waiting for %d platform resources to finalize…", left)
		time.Sleep(10 * time.Second)
	}
}

// stripFinalizersCommand builds the --force-finalizers patch loop. Split out so
// its error handling can be tested without a cluster, which is the part that was
// wrong.
//
// The previous form ended every patch with `|| true` and hid the listing behind
// `2>/dev/null`, so the loop exited 0 whatever happened. Collecting the caller's
// error was therefore pointless: with every patch forbidden by RBAC, or the
// listing failing outright, stripFailed stayed empty and uninstall reported a
// clean teardown while the namespaces stayed Terminating with nothing saying why.
//
// Now: a failed listing exits non-zero, and a failed patch exits non-zero unless
// the object has already gone — which is not a failure, since something
// disappearing between the list and the patch is exactly what this loop wants.
func stripFinalizersCommand(crd string) string {
	q := shellQuote(crd)
	return "set -u\n" +
		"if ! list=$(kubectl get " + q + ` -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'); then` + "\n" +
		`  echo "could not list ` + crd + ` to strip finalizers" >&2` + "\n" +
		"  exit 1\n" +
		"fi\n" +
		"rc=0\n" +
		"for r in $list; do\n" +
		"  ns=${r%%/*}; n=${r#*/}\n" +
		"  [ -n \"$n\" ] || continue\n" +
		"  if ! out=$(kubectl patch " + q + ` "$n" ${ns:+-n "$ns"} --type=merge -p '{"metadata":{"finalizers":null}}' 2>&1); then` + "\n" +
		"    case \"$out\" in\n" +
		"      *NotFound*|*\"not found\"*) : ;;\n" +
		"      *) echo \"$out\" >&2; rc=1 ;;\n" +
		"    esac\n" +
		"  fi\n" +
		"done\n" +
		"exit $rc"
}

// remainingCRsCommand is split out so the filter itself can be tested without
// a cluster — it is the part that was wrong.
func remainingCRsCommand(crds []string) string {
	// Emits either "COUNT=<n>" or the literal "QUERYFAILED". The old form piped
	// straight into `grep -c x || true`, which made those two indistinguishable:
	// `grep -c` exits 1 on no matches, so the `|| true` was needed for the
	// legitimate zero case — and it swallowed a failed `kubectl get` at the same
	// time, reporting "0 remaining" for a cluster we never reached. Capturing
	// kubectl's own exit status first separates "nothing is terminating" from
	// "we do not know".
	return fmt.Sprintf(
		"if out=$(kubectl get %s -A -o go-template='{{range .items}}{{if .metadata.deletionTimestamp}}x{{println}}{{end}}{{end}}' 2>/dev/null); then "+
			`printf 'COUNT=%%s\n' "$(printf '%%s' "$out" | grep -c x || true)"; `+
			"else echo QUERYFAILED; fi",
		strings.Join(crds, ","))
}

// remainingCRs counts only resources that are actually TERMINATING — ones with
// a deletionTimestamp set.
//
// Counting everything that still existed was wrong, and wrong in a way that
// looked right: several platform kinds are status objects their own operator
// recreates continuously (ComponentStatus, NodeHealth, ClusterHealth). Step 2
// deliberately deletes CRs while the operators are still running, so those come
// straight back — with no finalizers and no deletionTimestamp. The count never
// reached zero, so a perfectly healthy teardown timed out after five minutes and
// blamed "their controller is probably already gone", the exact opposite of what
// was happening.
//
// Recreated objects need no waiting: they go with their operator when the
// namespace is deleted, and with their CRD in step 4.
func remainingCRs(k kubectx, crds []string) (int, error) {
	cmd := remainingCRsCommand(crds)
	res, err := k.do(cmd)
	out := strings.TrimSpace(res.Stdout)
	// "0, nil" used to be returned for ANY failure, with the comment "a missing
	// kind is not an error here". A missing kind genuinely is not — but an ssh
	// drop, an expired credential or an unreachable API are also not a missing
	// kind, and they arrived at the same answer: zero remaining. waitForFinalizers
	// then logged "all platform resources released their finalizers" and the
	// teardown reported a clean finish having verified nothing. Found in review.
	if err != nil || out == "QUERYFAILED" {
		return 0, fmt.Errorf("cannot tell whether platform resources are still terminating "+
			"(querying %s via %s failed): %v%s — not treating that as \"none left\"",
			strings.Join(crds, ","), k.where(), err, stderrSuffix(res.Stderr))
	}
	digits, ok := strings.CutPrefix(out, "COUNT=")
	if !ok {
		return 0, fmt.Errorf("unexpected output counting terminating platform resources: %q", out)
	}
	var n int
	if _, serr := fmt.Sscanf(strings.TrimSpace(digits), "%d", &n); serr != nil {
		return 0, fmt.Errorf("unparseable count of terminating platform resources: %q", digits)
	}
	return n, nil
}

// stderrSuffix renders a command's stderr for an error message, or nothing when
// it is empty, so failures come with the reason attached rather than a bare
// "exit 1" the operator has to go and reproduce.
func stderrSuffix(stderr string) string {
	if s := firstLine(stderr); s != "" {
		return ": " + s
	}
	return ""
}

// --- survey ---

type uninstallPlan struct {
	namespaces  []string
	crds        []string
	clusterRBAC []string
	unknown     bool // --dry-run: the cluster was not queried, so counts are unknown
}

func (p uninstallPlan) empty() bool {
	if p.unknown {
		return false // nothing was queried, so we cannot claim it is empty
	}
	return len(p.namespaces) == 0 && len(p.crds) == 0 && len(p.clusterRBAC) == 0
}

func (p uninstallPlan) print(w io.Writer) {
	if p.unknown {
		logf(w, "dry run — the cluster was not queried. This would delete:")
		logf(w, "  every namespace labelled %s", labelManagedBy)
		logf(w, "  every CRD in *%s", coGroupSuffix)
		logf(w, "  every ClusterRole/Binding labelled %s or %s", labelPartOf, labelManagedBy)
		logf(w, "  and the tenant data inside those namespaces — projects, VMs, volumes")
		return
	}
	logf(w, "this will delete:")
	logf(w, "  %3d namespaces  %s", len(p.namespaces), preview(p.namespaces))
	logf(w, "  %3d CRDs        %s", len(p.crds), preview(p.crds))
	logf(w, "  %3d cluster RBAC objects", len(p.clusterRBAC))
	if len(p.namespaces) > 0 {
		logf(w, "  tenant data in those namespaces — projects, VMs, volumes — goes with them")
	}
}

// countSuffix keeps the step lines honest: under --dry-run nothing was counted.
func countSuffix(p uninstallPlan, n int) string {
	if p.unknown {
		return ""
	}
	return fmt.Sprintf(" (%d)", n)
}

func preview(v []string) string {
	if len(v) == 0 {
		return ""
	}
	const max = 4
	if len(v) <= max {
		return "(" + strings.Join(v, ", ") + ")"
	}
	return fmt.Sprintf("(%s, +%d more)", strings.Join(v[:max], ", "), len(v)-max)
}

// survey reports what is actually present, so the plan printed to the operator
// is the cluster's truth rather than an assumption.
func survey(k kubectx) (uninstallPlan, error) {
	var p uninstallPlan
	if k.run.DryRun {
		return uninstallPlan{unknown: true}, nil
	}
	// Canary first. Without it an unreachable cluster produces an empty plan and
	// the command cheerfully reports "nothing to remove" — indistinguishable from
	// a successful uninstall, on a cluster we never actually talked to.
	if res, err := k.do("kubectl get ns -o name"); err != nil || strings.TrimSpace(res.Stdout) == "" {
		return uninstallPlan{}, fmt.Errorf("cannot reach the cluster via %s to survey what would be "+
			"deleted (kubectl get ns returned nothing): %v", k.where(), err)
	}
	// Every discovery below must either answer or fail the survey. Returning nil
	// on error made a failed CRD or RBAC lookup indistinguishable from "there are
	// none": the confirmation prompt then understated what uninstall was about to
	// delete, and the operator approved a plan built from a query that never ran.
	// The namespace canary above only proves the FIRST call worked. Found in review.
	// Each lookup is ONE kubectl whose exit status is checked, and every filter
	// runs here in Go rather than in a shell pipeline. Two reasons, both bugs
	// this replaces:
	//
	//   * `kubectl get crd | sed | grep '<suffix>$'` took its exit status from
	//     grep, and grep exits 1 when nothing matches. On an already-uninstalled
	//     cluster — the case `uninstall` most needs to handle gracefully — that
	//     made a perfectly good query look like a failure, so the command
	//     errored instead of reporting nothing to do. Swapping grep for a filter
	//     that exits 0 would have been worse: it would have hidden a genuinely
	//     failed kubectl behind a successful filter.
	//   * `{ kubectl …; kubectl …; } | sort -u` reported sort's status, so a
	//     failure of the first command was invisible whenever the second
	//     succeeded. The plan could silently omit everything one selector found,
	//     and the operator would approve it.
	//
	// A pipeline cannot express "every command must have succeeded", so there is
	// no longer a pipeline. Found in review.
	var surveyErr error
	// drop is the "<kind>/" prefix `-o name` adds, removed where the bare name is
	// what the plan and the later commands need. Cluster RBAC keeps its prefix:
	// clusterrole/x and clusterrolebinding/x are different objects, and stripping
	// it would merge them.
	get := func(what, cmd, drop string) []string {
		res, err := k.do(cmd)
		if err != nil {
			if surveyErr == nil {
				surveyErr = fmt.Errorf("surveying %s failed: %w%s", what, err, stderrSuffix(res.Stderr))
			}
			return nil
		}
		var out []string
		for _, l := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				out = append(out, strings.TrimPrefix(l, drop))
			}
		}
		return out
	}
	p.namespaces = get("namespaces",
		fmt.Sprintf("kubectl get ns -l %s -o name", labelManagedBy), "namespace/")

	// Filtered in Go: `kubectl get crd` cannot select by API group, so the suffix
	// match has to happen somewhere — and here it cannot swallow kubectl's exit
	// status the way `| grep` did. The bare name matters: each of these is then
	// used as the resource TYPE in `kubectl delete <crd> --all -A`, so leaving
	// the customresourcedefinition/ prefix on would delete the definitions
	// themselves instead of the objects inside them.
	for _, name := range get("custom resource definitions", "kubectl get crd -o name", crdPrefix) {
		if strings.HasSuffix(name, coGroupSuffix) {
			p.crds = append(p.crds, name)
		}
	}

	// Two selectors, two separately checked calls, deduplicated here — an object
	// carrying both labels would otherwise appear twice in the plan.
	seen := map[string]bool{}
	for _, sel := range []string{labelPartOf, labelManagedBy} {
		for _, name := range get("cluster RBAC",
			fmt.Sprintf("kubectl get clusterrole,clusterrolebinding -l %s -o name", sel), "") {
			if !seen[name] {
				seen[name] = true
				p.clusterRBAC = append(p.clusterRBAC, name)
			}
		}
	}
	sort.Strings(p.clusterRBAC)

	if surveyErr != nil {
		return uninstallPlan{}, surveyErr
	}
	return p, nil
}

func kubectl(k kubectx, log io.Writer, cmd string) error {
	res, err := k.do(cmd)
	if err != nil {
		return fmt.Errorf("%s: %w: %s", firstLine(cmd), err, firstLine(res.Stderr))
	}
	return nil
}
