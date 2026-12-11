package platform

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// NGCO-526. PVO reporting Ready is not the same as the upgrade having worked.
//
// On a FRESH install an unhealthy pod fails the deploy, because there is no
// older pod to be healthy in its place. On an UPGRADE there is: the previous
// build's pod keeps running while the new one crash-loops, and a check that
// asks "is the platform Ready" gets yes. The reported case was the ML Operator,
// but nothing about it is specific to that component — any workload can do this.
//
// The digest gate in Wait already removed the crudest version of this (Ready
// still true from the payload being replaced). What is left is subtler: PVO has
// re-reconciled, the digest matches, and a Deployment underneath it has rolled
// out a new ReplicaSet that never became Ready.
//
// The hard part is SCOPE — which workloads belong to this upgrade. Answering it
// from ownership would mean knowing how PVO marks what it applies, which is a
// fact about Cloud Orbiter that ckpctl does not have and should not guess at:
// the payload ckpctl fetches carries only the CRDs and the runlevel-70
// management plane, so it cannot enumerate the platform either.
//
// So scope by OBSERVED CHANGE instead: snapshot every workload before the
// payload is applied, and afterwards judge the ones that changed. See
// changedByThisRollout for what "changed" has to mean, which is narrower than
// it first appears.

// workloadState is one Deployment/StatefulSet/DaemonSet, as the apiserver
// reports it, with each kind's counters mapped onto common names.
type workloadState struct {
	Kind      string
	Namespace string
	Name      string

	// UID identifies the OBJECT, not the name. A workload deleted and recreated
	// keeps its kind/namespace/name and gets a fresh uid — and a fresh
	// generation starting at 1, which reads as "older than before" and takes
	// the replacement out of scope entirely. See changedByThisRollout.
	UID string

	Generation         int64
	ObservedGeneration int64

	// Desired is spec.replicas, or desiredNumberScheduled for a DaemonSet.
	Desired int64
	// Updated is how many replicas are running the NEW pod template.
	Updated int64
	// Available is how many are up and serving: availableReplicas for a
	// Deployment, readyReplicas for a StatefulSet (which does not surge and
	// which upstream judges that way), numberAvailable for a DaemonSet.
	Available int64
	// Total is every replica the controller currently owns, new and old.
	// Meaningless for a DaemonSet, which does not surge; see hasTotal.
	Total int64

	// Partition is spec.updateStrategy.rollingUpdate.partition, and only a
	// StatefulSet has one. It makes the rollout INTENTIONALLY incomplete: only
	// ordinals at or above it are updated, so the remaining replicas staying on
	// the old revision is the requested end state rather than a rollout that
	// stalled. Zero, and absent, mean the whole set updates.
	Partition int64

	// Strategy is spec.strategy.type or spec.updateStrategy.type.
	Strategy string
	Paused   bool

	// Revision changes when, and only when, the POD TEMPLATE changed: the
	// deployment.kubernetes.io/revision annotation for a Deployment,
	// status.updateRevision for a StatefulSet. Empty for a DaemonSet, and empty
	// when the field is absent. See changedByThisRollout.
	Revision string
}

func (w workloadState) id() string { return w.Kind + "/" + w.Namespace + "/" + w.Name }

// hasTotal reports whether Total means anything for this kind.
//
// A DaemonSet replaces pods in place and has no equivalent of "old replicas
// still pending termination", so there is nothing to compare against and its
// zero must not be read as one.
func (w workloadState) hasTotal() bool { return w.Kind != "DaemonSet" }

// unjudgeable reports why rollout counters cannot decide this workload, or ""
// when they can.
//
// Both cases are workloads whose rollout is NOT SUPPOSED to complete on its
// own, so waiting for one is a false failure: it would block until the deadline
// and then report a healthy cluster as broken. kubectl rollout status refuses
// outright on OnDelete for this reason; a paused Deployment is the same
// situation reached a different way.
func (w workloadState) unjudgeable() string {
	if w.Paused {
		return "the Deployment is paused, so its rollout cannot complete until someone resumes it"
	}
	if w.Strategy == "OnDelete" {
		return "updateStrategy is OnDelete, so replicas are replaced only when someone deletes them"
	}
	return ""
}

// rolloutPending returns why this workload has not finished rolling out, or ""
// when it has.
//
// One function rather than a boolean plus a separate explanation: those were
// two copies of the same condition list with nothing keeping them in step.
//
// The conditions are kubectl rollout status's, read from
// staging/src/k8s.io/kubectl/pkg/polymorphichelpers/rollout_status.go on
// release-1.31, because the obvious formulation is wrong in exactly the case
// this ticket is about:
//
//	status.readyReplicas is the ready count across ALL ReplicaSets, not the new
//	one's. With one desired replica and any surge, an upgrade whose new pod
//	crash-loops reports updatedReplicas=1 and readyReplicas=1 — the OLD pod
//	being the ready one — so "ready >= desired" passes the very failure this
//	check exists to catch (Copilot review).
//
// What rules it out is the pair upstream actually uses: no old replicas may
// remain (total > updated), and availability is compared against the UPDATED
// count rather than the desired one.
func (w workloadState) rolloutPending() string {
	// A partitioned StatefulSet is finished when the replicas ABOVE the
	// partition have updated -- kubectl rollout status judges it the same way.
	// Measuring it against the full replica count instead makes a deliberate
	// canary impossible to satisfy: the held-back replicas never update, so
	// this never settles and the upgrade fails on a workload doing exactly what
	// it was told (Copilot review).
	target := w.Desired
	if w.Partition > 0 {
		// No lower bound on the partition. `partition >= replicas` is not a
		// degenerate input to be guarded away -- it is the documented way to
		// stage a template change without rolling a single pod, and upstream
		// says updates are then not propagated at all. In that state
		// updatedReplicas is 0 permanently and correctly, so requiring
		// w.Partition < w.Desired before subtracting sent the target back to
		// the full replica count and the set could never satisfy it: the exact
		// false failure this guard exists to remove, reappearing at its own
		// boundary (Rakesh review).
		//
		// A target of zero settles, which is the truth about a set that was
		// told to update nothing: Updated < 0 is false, the old-replica check
		// is already skipped because Partition is non-zero, and Available <
		// Updated is 0 < 0.
		if target = w.Desired - w.Partition; target < 0 {
			target = 0
		}
	}
	switch {
	case w.ObservedGeneration < w.Generation:
		return fmt.Sprintf("controller has not observed generation %d yet (at %d)",
			w.Generation, w.ObservedGeneration)
	case w.Updated < target:
		return fmt.Sprintf("%d of %d replicas updated to the new version", w.Updated, target)
	// Not applied to a partitioned set, and for the same reason: replicas from
	// the previous revision REMAINING is the point of a partition, not evidence
	// of an unfinished rollout.
	case w.hasTotal() && w.Partition == 0 && w.Total > w.Updated:
		return fmt.Sprintf("%d replica(s) from the previous version are still running",
			w.Total-w.Updated)
	case w.Available < w.Updated:
		return fmt.Sprintf("%d of %d updated replicas are available", w.Available, w.Updated)
	}
	return ""
}

// workloadsTemplate reads every workload's rollout state in ONE pass.
//
// A go-template rather than jsonpath, and one command rather than one per kind,
// for three reasons that all bit:
//
//   - Two commands have two exit statuses and a shell reports only the last. A
//     failed Deployment query followed by a working DaemonSet query looked like
//     a successful snapshot that happened to contain no Deployments — which
//     reads as "nothing to check" and passes the upgrade (Copilot review).
//   - Scraped separately, the kinds can be read either side of a change and
//     disagree with each other.
//   - The kinds name their counters differently, and only a template can branch
//     on that. jsonpath cannot, which is why it took two commands to begin with.
//
// Every field is guarded on its own and the tabs sit OUTSIDE the guards. That
// is not stylistic: with the tabs inside a shared guard, a workload with an
// empty status object emitted ten columns instead of twelve and the parser
// dropped the line — and an empty status is precisely a workload the controller
// has not reconciled yet, one of the states this check exists to fail on.
// Measured against text/template, which is what kubectl runs.
const workloadsTemplate = `{{range .items}}` +
	`{{.kind}}{{"\t"}}{{.metadata.namespace}}{{"\t"}}{{.metadata.name}}{{"\t"}}` +
	`{{.metadata.generation}}{{"\t"}}{{with .status}}{{.observedGeneration}}{{end}}{{"\t"}}` +
	`{{if eq .kind "DaemonSet"}}` +
	`{{with .status}}{{.desiredNumberScheduled}}{{end}}{{"\t"}}` +
	`{{with .status}}{{.updatedNumberScheduled}}{{end}}{{"\t"}}` +
	`{{with .status}}{{.numberAvailable}}{{end}}{{"\t"}}` +
	`{{"\t"}}{{with .spec.updateStrategy}}{{.type}}{{end}}{{"\t"}}{{"\t"}}` +
	`{{else if eq .kind "StatefulSet"}}` +
	`{{.spec.replicas}}{{"\t"}}` +
	`{{with .status}}{{.updatedReplicas}}{{end}}{{"\t"}}` +
	`{{with .status}}{{.readyReplicas}}{{end}}{{"\t"}}` +
	`{{with .status}}{{.replicas}}{{end}}{{"\t"}}` +
	`{{with .spec.updateStrategy}}{{.type}}{{end}}{{"\t"}}{{"\t"}}` +
	`{{with .status}}{{.updateRevision}}{{end}}` +
	`{{else}}` +
	`{{.spec.replicas}}{{"\t"}}` +
	`{{with .status}}{{.updatedReplicas}}{{end}}{{"\t"}}` +
	`{{with .status}}{{.availableReplicas}}{{end}}{{"\t"}}` +
	`{{with .status}}{{.replicas}}{{end}}{{"\t"}}` +
	`{{with .spec.strategy}}{{.type}}{{end}}{{"\t"}}{{.spec.paused}}{{"\t"}}` +
	`{{if .metadata.annotations}}{{index .metadata.annotations "deployment.kubernetes.io/revision"}}{{end}}` +
	`{{end}}{{"\t"}}{{.metadata.uid}}{{"\t"}}` +
	// Outside the kind branch on purpose: only a StatefulSet HAS a partition,
	// and for the other two kinds this renders empty rather than needing a slot
	// in each arm. A Deployment has spec.strategy and no spec.updateStrategy at
	// all, and a DaemonSet's rollingUpdate carries maxUnavailable but no
	// partition -- both of which read as absent, which is the truth.
	`{{with .spec.updateStrategy}}{{with .rollingUpdate}}{{.partition}}{{end}}{{end}}` +
	`{{"\n"}}{{end}}`

// workloadsCmd is the template above as the command that runs it.
//
// stderr is NOT discarded. It was, and that turned every reason a snapshot can
// fail — RBAC, an unreachable apiserver, a mistyped template — into an empty
// result indistinguishable from a cluster with no workloads at all.
const workloadsCmd = `kubectl get deployment,statefulset,daemonset -A -o go-template='` +
	workloadsTemplate + `'`

// workloadColumns is how many fields a line must carry, named so the template
// and the parser cannot drift apart silently.
const workloadColumns = 14

// snapshotWorkloads reads every workload's rollout state.
func snapshotWorkloads(k kubectx) (map[string]workloadState, error) {
	res, err := k.do(workloadsCmd)
	if err != nil {
		return nil, fmt.Errorf("list workloads: %w", err)
	}
	return parseWorkloads(res.Stdout), nil
}

// parseWorkloads turns the template output into states, skipping any line it
// cannot read rather than guessing at it.
//
// An absent counter comes back empty, and empty means ZERO, which is the honest
// reading: no replicas are ready. Treating it as "unknown, assume fine" is how
// a check like this quietly stops checking.
func parseWorkloads(out string) map[string]workloadState {
	states := map[string]workloadState{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) < workloadColumns || field(f[0]) == "" {
			continue
		}
		w := workloadState{
			Kind:               field(f[0]),
			Namespace:          field(f[1]),
			Name:               field(f[2]),
			Generation:         atoi64(f[3]),
			ObservedGeneration: atoi64(f[4]),
			Desired:            atoi64(f[5]),
			Updated:            atoi64(f[6]),
			Available:          atoi64(f[7]),
			Total:              atoi64(f[8]),
			Strategy:           field(f[9]),
			Paused:             field(f[10]) == "true",
			Revision:           field(f[11]),
			UID:                field(f[12]),
			Partition:          atoi64(f[13]),
		}
		if w.Namespace == "" || w.Name == "" {
			continue
		}
		states[w.id()] = w
	}
	return states
}

// field normalises one column. text/template prints a missing value as the
// literal "<no value>", which has to read as absent rather than as a value: a
// Revision of "<no value>" would compare equal to another one and silently take
// a workload out of scope.
func field(s string) string {
	s = strings.TrimSpace(s)
	if s == "<no value>" {
		return ""
	}
	return s
}

func atoi64(s string) int64 {
	n, err := strconv.ParseInt(field(s), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// changedByThisRollout returns the workloads this upgrade actually touched.
//
// A workload that VANISHED is not an error — the payload is allowed to remove a
// component, and its absence is the intended end state. One that APPEARED is in
// scope: there is no earlier state that could excuse it.
//
// For the rest, an advancing generation is necessary but NOT sufficient.
// generation counts every spec write from any source, so an HPA scaling an
// unrelated application, or an operator editing one by hand, lands in the same
// bucket as the payload — and a platform upgrade then fails on somebody else's
// workload (Copilot review). The narrower question is whether the POD TEMPLATE
// changed, which is what an upgrade does and a scale does not:
//
//   - Deployment: the deployment.kubernetes.io/revision annotation, which the
//     controller advances only when it creates a new ReplicaSet.
//   - StatefulSet: status.updateRevision, the ControllerRevision hash of the
//     template.
//   - DaemonSet: neither exists, and a DaemonSet has no replica count for
//     anything to scale, so generation is already the template signal.
//
// When the revision is unreadable on either side the comparison is skipped and
// generation decides on its own, because the alternative — dropping a workload
// out of scope because a field was missing — is the failure mode this whole
// check exists to remove.
//
// What this does NOT rule out is a concurrent change to some OTHER workload's
// template during the upgrade window. Nothing available to ckpctl can: the
// signal that would settle it is PVO's own ownership marking, which is a fact
// about Cloud Orbiter this tool does not have. The failure names the workload,
// so an operator can see at once that it is not a platform component.
func changedByThisRollout(before, after map[string]workloadState) []workloadState {
	var out []workloadState
	for id, a := range after {
		b, existed := before[id]
		switch {
		case !existed:
			// Appeared during this rollout.
		case a.UID != "" && b.UID != "" && a.UID != b.UID:
			// Same kind/namespace/name, different object: the old one was
			// deleted and a replacement created. Kubernetes starts the new
			// object's generation at 1, so on the numbers alone the
			// replacement looks OLDER than what it replaced and the next case
			// drops it out of scope — an unhealthy replacement then makes the
			// upgrade pass, which is the exact false pass this file exists to
			// remove (Copilot review).
			//
			// Guarded on both uids being readable, the same way the revision
			// comparison below is: a missing field must not take a workload out
			// of scope.
		case a.Generation <= b.Generation:
			continue
		case a.ObservedGeneration >= a.Generation && a.Revision != "" && b.Revision != "" && a.Revision == b.Revision:
			// Spec changed, pod template did not: a scale, not an upgrade.
			//
			// The observedGeneration guard is what makes the revision worth
			// reading. The apiserver bumps metadata.generation the instant the
			// spec is written, but the revision is set by the CONTROLLER on its
			// next pass -- deployment.kubernetes.io/revision in
			// getAllReplicaSetsAndSyncRevision, status.updateRevision alongside
			// the StatefulSet's status. Between those two moments a genuine
			// template change looks exactly like a scale: generation is up and
			// the revision is still the old one.
			//
			// Excluding there dropped a really-upgrading workload out of scope
			// entirely, and a workload out of scope is never judged -- the same
			// false pass this file exists to remove, reached through the
			// narrowing rather than through the counters (Copilot review).
			//
			// Upstream orders these so the guard is sound: the controller
			// writes the revision annotation in
			// getAllReplicaSetsAndSyncRevision and only then advances
			// observedGeneration in the rollout status sync, so once the
			// controller has observed this generation the revision beside it
			// belongs to it. Until it has, generation decides alone -- which
			// errs towards WATCHING a workload, the safe direction here.
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id() < out[j].id() })
	return out
}

// rolloutPollInterval is how long to wait between judgements, and it is named
// so the poll loop can cap it against the deadline rather than repeating the
// literal in two places.
const rolloutPollInterval = 10 * time.Second

// remainingWait is what is left of the shared budget, never less than zero and
// never more than was left.
//
// There is deliberately no floor. The budget is shared with Wait rather than
// granted again on top of it, because spending --wait twice made the command
// take up to double what the operator asked for; but flooring the REMAINDER at
// two minutes handed a fresh two minutes back whenever less than two were left,
// so `--wait=30s` ran for over two minutes and a nearly-spent long wait sailed
// past its deadline -- the same overshoot in a smaller costume (Copilot review).
//
// What the floor was really protecting is a remainder of zero judging a
// healthy, still-settling rollout on a single glance. That is handled where it
// belongs: VerifyRollout completes a full judgement before it looks at the
// clock, so an exhausted budget costs the POLLING, not the verdict.
//
// Split out so the arithmetic can be tested without waiting for a real poll.
// remainingWait is what is left of the shared budget, never less than zero and
// never more than was left.
//
// Split out so the arithmetic can be tested without waiting for a real poll.
func remainingWait(d time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	return d
}

// settleRollout decides what ONE snapshot of the changed set means.
//
// A pure function rather than a block inside the polling loop, because
// VerifyRollout needs a live cluster to reach and this is the part that has
// been wrong twice. Returning (done, pending, err):
//
//	err != nil  — stop now; retrying cannot change the answer
//	done        — every judgeable workload has rolled out
//	otherwise   — `pending` is what is still moving, so keep polling
func settleRollout(changed []workloadState, log io.Writer) (bool, []workloadState, error) {
	var pending, unjudged []workloadState
	for _, w := range changed {
		if why := w.unjudgeable(); why != "" {
			logf(log, "rollout check: not judging %s %s/%s — %s",
				w.Kind, w.Namespace, w.Name, why)
			unjudged = append(unjudged, w)
			continue
		}
		if w.rolloutPending() != "" {
			pending = append(pending, w)
		}
	}

	// "Nothing is pending" is only a pass if something was actually JUDGED.
	//
	// A paused Deployment and an OnDelete DaemonSet are skipped above because
	// waiting for one would never finish. But skipping is not verifying, and
	// when the skipped ones are the only things this rollout touched, an empty
	// `pending` reported "all changed workload(s) rolled out" -- a successful
	// upgrade, although not one new replica was confirmed anywhere (Copilot
	// review). kubectl rollout status REFUSES such a workload; it does not pass
	// it.
	//
	// This fails at once rather than burning the deadline first: nothing here
	// changes until a person resumes or deletes something.
	if len(pending) == 0 && len(unjudged) == len(changed) && len(changed) > 0 {
		return false, nil, unjudgeableError(unjudged)
	}
	if len(pending) == 0 {
		logf(log, "rollout check: all %d judged workload(s) rolled out (%d not judged)",
			len(changed)-len(unjudged), len(unjudged))
		return true, nil, nil
	}
	return false, pending, nil
}

// unjudgeableError reports a rollout whose every touched workload is one the
// counters cannot decide, so the operator is told what to do rather than told
// the upgrade succeeded.
func unjudgeableError(ws []workloadState) error {
	var b strings.Builder
	fmt.Fprintf(&b, "this rollout touched %d workload(s) and every one of them is a workload whose "+
		"rollout cannot complete on its own, so nothing about the new replicas could be verified:", len(ws))
	for _, w := range ws {
		fmt.Fprintf(&b, "\n  %s %s/%s — %s", w.Kind, w.Namespace, w.Name, w.unjudgeable())
	}
	b.WriteString("\n\nResume the Deployment, or delete the pods an OnDelete workload is waiting on, " +
		"and re-run the upgrade. Reporting success here would mean reporting an upgrade whose new " +
		"replicas were never started.")
	return fmt.Errorf("%s", b.String())
}

// VerifyRollout fails the upgrade if anything this rollout touched did not
// finish rolling out.
//
// It runs AFTER Wait, deliberately. Wait establishes that PVO has reconciled
// the payload we asked for; this establishes that what PVO applied actually
// came up. Running it instead of Wait would fail on a rollout still legitimately
// in progress; running it before would read the previous payload's state.
//
// It polls, because "Ready" and "every replica ready" are not simultaneous even
// on a healthy upgrade — the last pod may still be starting when PVO flips its
// condition.
func VerifyRollout(k kubectx, before map[string]workloadState, d time.Duration, log io.Writer) error {
	if before == nil {
		// No snapshot means no comparison, and no comparison means no answer.
		// This used to log and return nil, which reported the upgrade
		// successful on exactly the paths that could not check it — the false
		// success this ticket exists to remove, reached through the error
		// handling rather than through the cluster (Copilot review).
		return fmt.Errorf("rollout check: no pre-upgrade snapshot was taken, so there is no way to " +
			"tell which workloads this upgrade touched; the payload was applied and the platform " +
			"reports Ready, but whether its new replicas came up is unverified")
	}
	deadline := time.Now().Add(remainingWait(d))
	var pending []workloadState

	for {
		after, err := snapshotWorkloads(k)
		if err != nil {
			return fmt.Errorf("rollout check: %w", err)
		}
		changed := changedByThisRollout(before, after)
		if len(changed) == 0 {
			// Nothing moved. On an upgrade to a payload that genuinely changes
			// nothing this is correct; it is also what a no-op re-apply looks
			// like. Either way there is nothing to fail on.
			logf(log, "rollout check: no workload changed in this rollout")
			return nil
		}

		var done bool
		done, pending, err = settleRollout(changed, log)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		// The deadline is checked HERE, after a full judgement has been made,
		// so an exhausted budget still buys one honest look rather than
		// skipping the check entirely. That is what lets remainingWait return
		// zero without needing a floor to protect it.
		if !time.Now().Before(deadline) {
			break
		}
		logf(log, "rollout check: %d of %d changed workload(s) still rolling out...", len(pending), len(changed))
		// Capped at what is left. A flat ten seconds runs PAST the deadline the
		// operator asked for -- with one second remaining it sleeps ten, then
		// takes a full snapshot and judgement before the clock is looked at
		// again -- so `--wait=30s` quietly became rather more than 30s (Copilot
		// review). The one honest look past the deadline is the JUDGEMENT above,
		// which is deliberate; the sleep is not part of that.
		sleep := rolloutPollInterval
		if left := time.Until(deadline); left < sleep {
			sleep = left
		}
		time.Sleep(sleep)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "the platform reports Ready, but %d workload(s) from this rollout did not come up:", len(pending))
	for _, w := range pending {
		fmt.Fprintf(&b, "\n  %s %s/%s — %s", w.Kind, w.Namespace, w.Name, w.rolloutPending())
	}
	b.WriteString("\n\nPVO's Ready condition can be satisfied while a component's new replicas " +
		"crash-loop behind a still-running old one, which is why this is checked separately.")
	return fmt.Errorf("%s", b.String())
}
