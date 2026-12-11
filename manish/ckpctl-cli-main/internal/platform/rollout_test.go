package platform

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"text/template"
	"time"
)

// tsv builds one line of the template output, for the ordinary case where a
// before and an after line describe the SAME object. The uid is derived from
// the identity so those two lines agree without every test having to say so.
//
// The count is asserted against the parser's own constant so a template change
// cannot leave the fixtures describing a shape the code no longer produces.
func tsv(kind, ns, name, gen, obs, desired, updated, available, total, strategy, paused, revision string) string {
	return tsvUID("uid-"+kind+"-"+ns+"-"+name,
		kind, ns, name, gen, obs, desired, updated, available, total, strategy, paused, revision)
}

// tsvUID is the same line with the object identity spelled out, for the tests
// that turn on a workload having been replaced rather than updated.
func tsvUID(uid, kind, ns, name, gen, obs, desired, updated, available, total, strategy, paused, revision string) string {
	return tsvPartition("", uid, kind, ns, name, gen, obs, desired, updated, available, total, strategy, paused, revision)
}

// tsvPartition is the same line with spec.updateStrategy.rollingUpdate.partition
// spelled out, for the StatefulSet cases where a rollout is deliberately only
// partly applied. Empty is what the other two kinds render, and what an
// unpartitioned StatefulSet renders.
func tsvPartition(partition, uid, kind, ns, name, gen, obs, desired, updated, available, total, strategy, paused, revision string) string {
	f := []string{kind, ns, name, gen, obs, desired, updated, available, total, strategy, paused, revision, uid, partition}
	if len(f) != workloadColumns {
		panic("tsv is out of step with workloadColumns")
	}
	return strings.Join(f, "\t")
}

// dep is a healthy-shaped Deployment line with the counters left to the caller.
func dep(name, gen, obs, desired, updated, available, total, revision string) string {
	return tsv("Deployment", "ckp-system", name, gen, obs, desired, updated, available, total,
		"RollingUpdate", "", revision)
}

// The reported case, exactly: PVO says Ready, the digest matches, and a
// component's new replicas never came up while the old pod kept running.
func TestUnhealthyNewReplicasFailTheRollout(t *testing.T) {
	before := parseWorkloads(dep("ml-operator", "4", "4", "1", "1", "1", "1", "7"))
	// The template changed (new revision) but nothing became available.
	after := parseWorkloads(dep("ml-operator", "5", "5", "1", "1", "0", "1", "8"))

	changed := changedByThisRollout(before, after)
	if len(changed) != 1 {
		t.Fatalf("the upgraded workload was not identified as part of this rollout: %+v", changed)
	}
	if why := changed[0].rolloutPending(); why == "" {
		t.Error("a Deployment with 0 of 1 updated replicas available was treated as rolled out — " +
			"this is the false pass the ticket reports")
	} else if !strings.Contains(why, "0 of 1 updated replicas are available") {
		t.Errorf("the reason does not say what is wrong: %q", why)
	}
}

// The surge case, which the first cut of this check passed.
//
// One desired replica, maxSurge lets a second exist: the NEW pod crash-loops
// and the OLD one stays up. status.readyReplicas counts across all
// ReplicaSets, so it reads 1 — and "ready >= desired" is satisfied by the pod
// being REPLACED. Only the old-replicas-remaining test sees it.
func TestSurgingCrashLoopIsNotAPass(t *testing.T) {
	// desired=1, updated=1, available=1 (the OLD pod), total=2.
	w := parseWorkloads(dep("ml-operator", "5", "5", "1", "1", "1", "2", "8"))
	if len(w) != 1 {
		t.Fatalf("fixture did not parse: %+v", w)
	}
	for _, got := range w {
		why := got.rolloutPending()
		if why == "" {
			t.Fatal("a surging Deployment whose new pod never came up was reported as rolled " +
				"out: the old replica's readiness was counted as the new one's")
		}
		if !strings.Contains(why, "previous version are still running") {
			t.Errorf("reason %q does not name the leftover old replica", why)
		}
	}
}

// A DaemonSet has no surge, so there is no "old replicas still running" signal
// to read and the template leaves that column empty on purpose.
//
// The guard matters because empty parses as zero and zero is a legitimate
// count: the day someone fills that column in — with currentNumberScheduled,
// say — an unguarded Total > Updated would report every healthy DaemonSet on
// the cluster as mid-rollout and fail every upgrade. So this pins both halves:
// the column is empty today, and a populated one still would not be judged.
func TestDaemonSetIsNotJudgedOnTotal(t *testing.T) {
	// The column the template actually produces.
	empty := parseWorkloads(tsv("DaemonSet", "kube-system", "kube-proxy", "2", "2", "5", "5", "5", "",
		"RollingUpdate", "", ""))
	// And the same DaemonSet with that column populated.
	filled := parseWorkloads(tsv("DaemonSet", "kube-system", "kube-proxy", "2", "2", "5", "5", "5", "9",
		"RollingUpdate", "", ""))
	if len(empty) != 1 || len(filled) != 1 {
		t.Fatalf("fixtures did not parse: %+v %+v", empty, filled)
	}
	for _, w := range []map[string]workloadState{empty, filled} {
		for _, got := range w {
			if why := got.rolloutPending(); why != "" {
				t.Errorf("a fully rolled out DaemonSet (total=%d) was reported pending: %s",
					got.Total, why)
			}
		}
	}
	// And the template must keep leaving it empty, so the two agree.
	lines := renderTemplate(t, item("DaemonSet",
		`{"updateStrategy":{"type":"RollingUpdate"}}`,
		`{"observedGeneration":5,"desiredNumberScheduled":5,"updatedNumberScheduled":5,"numberAvailable":5}`))
	if got := strings.Split(lines[0], "\t")[8]; got != "" {
		t.Errorf("the DaemonSet branch now emits a total of %q; a DaemonSet does not surge, so "+
			"there is nothing for that number to mean", got)
	}
}

// A workload the upgrade did NOT touch must not fail it, however unhealthy it
// is. Scoping by observed change is the whole point.
func TestUntouchedUnhealthyWorkloadIsNotOurProblem(t *testing.T) {
	line := tsv("Deployment", "someones-app", "broken", "9", "9", "3", "3", "0", "3",
		"RollingUpdate", "", "4")
	before := parseWorkloads(line)
	after := parseWorkloads(line)

	if changed := changedByThisRollout(before, after); len(changed) != 0 {
		t.Errorf("a workload whose generation never moved was attributed to this rollout: %+v", changed)
	}
}

// An HPA scaling somebody's application during the upgrade window bumps its
// generation without touching its pod template. Judging it would fail a
// platform upgrade on an unrelated workload.
func TestScaleWithoutTemplateChangeIsNotOurRollout(t *testing.T) {
	// Same revision either side; replicas went 3 -> 10 and are still starting.
	before := parseWorkloads(tsv("Deployment", "tenant-a", "web", "9", "9", "3", "3", "3", "3",
		"RollingUpdate", "", "4"))
	after := parseWorkloads(tsv("Deployment", "tenant-a", "web", "10", "10", "10", "10", "3", "10",
		"RollingUpdate", "", "4"))

	if changed := changedByThisRollout(before, after); len(changed) != 0 {
		t.Errorf("a scale-only change was attributed to the platform upgrade: %+v", changed)
	}
}

// The same generation bump WITH a new revision is a template change, which is
// what an upgrade is, so it stays in scope.
func TestTemplateChangeStaysInScope(t *testing.T) {
	before := parseWorkloads(dep("ml-operator", "9", "9", "3", "3", "3", "3", "4"))
	after := parseWorkloads(dep("ml-operator", "10", "10", "3", "3", "3", "3", "5"))

	if changed := changedByThisRollout(before, after); len(changed) != 1 {
		t.Errorf("a pod-template change was dropped from the rollout's scope: %+v", changed)
	}
}

// A StatefulSet's template signal is status.updateRevision, not an annotation.
func TestStatefulSetTemplateChangeUsesUpdateRevision(t *testing.T) {
	mk := func(gen, rev string) map[string]workloadState {
		return parseWorkloads(tsv("StatefulSet", "ckp-system", "db", gen, gen, "3", "3", "3", "3",
			"RollingUpdate", "", rev))
	}
	if changed := changedByThisRollout(mk("4", "db-abc"), mk("5", "db-abc")); len(changed) != 0 {
		t.Errorf("a StatefulSet scale was attributed to this rollout: %+v", changed)
	}
	if changed := changedByThisRollout(mk("4", "db-abc"), mk("5", "db-def")); len(changed) != 1 {
		t.Errorf("a StatefulSet template change was dropped from scope: %+v", changed)
	}
}

// When the revision is missing the check must fall back to generation rather
// than drop the workload — failing to check is the bug being fixed.
func TestMissingRevisionFallsBackToGeneration(t *testing.T) {
	before := parseWorkloads(dep("no-annotations", "4", "4", "1", "1", "1", "1", ""))
	after := parseWorkloads(dep("no-annotations", "5", "5", "1", "1", "0", "1", ""))

	if changed := changedByThisRollout(before, after); len(changed) != 1 {
		t.Errorf("a workload with no revision annotation was dropped from scope: %+v", changed)
	}
}

// A component the payload adds has no "before", so it counts as changed.
func TestNewlyAddedWorkloadCountsAsChanged(t *testing.T) {
	before := parseWorkloads("")
	after := parseWorkloads(tsv("StatefulSet", "ckp-system", "new-thing", "1", "1", "2", "2", "2", "2",
		"RollingUpdate", "", "new-thing-abc"))

	changed := changedByThisRollout(before, after)
	if len(changed) != 1 || changed[0].Name != "new-thing" {
		t.Fatalf("a newly added workload was not seen: %+v", changed)
	}
	if why := changed[0].rolloutPending(); why != "" {
		t.Errorf("a fully ready new workload was reported as not rolled out: %s", why)
	}
}

// A component the payload REMOVES is the intended end state, not a failure.
func TestRemovedWorkloadIsNotAFailure(t *testing.T) {
	before := parseWorkloads(dep("retired", "3", "3", "1", "1", "1", "1", "2"))
	after := parseWorkloads("")

	if changed := changedByThisRollout(before, after); len(changed) != 0 {
		t.Errorf("a workload the payload removed was reported as part of the rollout: %+v", changed)
	}
}

// Each half-done state must be caught, and named differently — an operator
// reading "2 of 5 updated replicas are available" looks somewhere else than for
// "controller has not observed generation".
func TestEachIncompleteRolloutStateIsCaught(t *testing.T) {
	for _, tc := range []struct{ name, line, want string }{
		{
			"stale controller",
			dep("a", "7", "6", "2", "2", "2", "2", "3"),
			"has not observed generation 7",
		},
		{
			"replicas replacing",
			dep("b", "7", "7", "3", "1", "1", "3", "3"),
			"1 of 3 replicas updated",
		},
		{
			"old replicas remaining",
			dep("c", "7", "7", "3", "3", "3", "4", "3"),
			"1 replica(s) from the previous version are still running",
		},
		{
			"not becoming available",
			tsv("DaemonSet", "ns", "d", "7", "7", "5", "5", "2", "", "RollingUpdate", "", ""),
			"2 of 5 updated replicas are available",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := parseWorkloads(tc.line)
			if len(w) != 1 {
				t.Fatalf("fixture did not parse: %+v", w)
			}
			for _, got := range w {
				why := got.rolloutPending()
				if why == "" {
					t.Fatalf("%s was treated as rolled out", tc.name)
				}
				if !strings.Contains(why, tc.want) {
					t.Errorf("reason %q does not contain %q", why, tc.want)
				}
			}
		})
	}
}

// A rollout that cannot complete on its own must not be waited for. Both of
// these would poll to the deadline and then fail a healthy upgrade.
func TestWorkloadsThatCannotCompleteAreNotJudged(t *testing.T) {
	for _, tc := range []struct{ name, line, want string }{
		{
			"paused deployment",
			tsv("Deployment", "ns", "p", "7", "7", "3", "1", "1", "3", "RollingUpdate", "true", "3"),
			"paused",
		},
		{
			"ondelete daemonset",
			tsv("DaemonSet", "ns", "o", "7", "7", "5", "1", "5", "", "OnDelete", "", ""),
			"OnDelete",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := parseWorkloads(tc.line)
			if len(w) != 1 {
				t.Fatalf("fixture did not parse: %+v", w)
			}
			for _, got := range w {
				// Both are genuinely mid-rollout by the counters...
				if got.rolloutPending() == "" {
					t.Fatal("fixture is not actually mid-rollout, so it proves nothing")
				}
				// ...and must still not be held against the upgrade.
				why := got.unjudgeable()
				if why == "" {
					t.Fatalf("%s would be waited for, failing a legitimate upgrade", tc.name)
				}
				if !strings.Contains(why, tc.want) {
					t.Errorf("reason %q does not mention %q", why, tc.want)
				}
			}
		})
	}
}

// A normal workload must NOT be excused, or the check excuses everything.
func TestHealthyStrategyIsStillJudged(t *testing.T) {
	w := parseWorkloads(dep("normal", "7", "7", "3", "3", "3", "3", "3"))
	for _, got := range w {
		if why := got.unjudgeable(); why != "" {
			t.Errorf("an ordinary RollingUpdate Deployment was excused from the check: %s", why)
		}
	}
}

// An absent counter means ZERO, not "assume fine". kubectl emits an empty field
// for a Deployment with no availableReplicas yet, and reading that as "unknown,
// so pass" is how a check like this silently stops checking.
func TestMissingCounterMeansZeroNotHealthy(t *testing.T) {
	w := parseWorkloads(dep("starting", "2", "2", "1", "1", "", "1", "1"))
	if len(w) != 1 {
		t.Fatalf("the line was dropped instead of parsed: %+v", w)
	}
	for _, got := range w {
		if got.Available != 0 {
			t.Errorf("an empty availableReplicas parsed as %d", got.Available)
		}
		if got.rolloutPending() == "" {
			t.Error("a workload with no available replicas was treated as rolled out")
		}
	}
}

// text/template prints an absent key as the literal "<no value>". Read as a
// value, a Revision of "<no value>" compares equal to another one and quietly
// takes a workload OUT of scope — the check would stop checking exactly the
// workloads whose annotations it could not read.
func TestNoValuePlaceholderReadsAsAbsent(t *testing.T) {
	line := dep("x", "5", "5", "1", "1", "1", "1", "<no value>")
	w := parseWorkloads(line)
	if len(w) != 1 {
		t.Fatalf("the line was dropped instead of parsed: %+v", w)
	}
	for _, got := range w {
		if got.Revision != "" {
			t.Errorf("Revision parsed as %q, want empty", got.Revision)
		}
	}
	// And two of them must not cancel each other out of scope.
	before := parseWorkloads(dep("x", "4", "4", "1", "1", "1", "1", "<no value>"))
	if changed := changedByThisRollout(before, w); len(changed) != 1 {
		t.Errorf("two unreadable revisions were treated as an unchanged template: %+v", changed)
	}
}

// Without a pre-upgrade snapshot there is no honest answer. Reporting success
// is the false pass this ticket exists to remove, so it must be an ERROR.
func TestNoSnapshotIsAnErrorNotASuccess(t *testing.T) {
	var b strings.Builder
	err := VerifyRollout(kubectx{}, nil, time.Second, &b)
	if err == nil {
		t.Fatal("an upgrade with no pre-upgrade snapshot was reported successful, which is " +
			"the unverified pass the ticket is about")
	}
	if !strings.Contains(err.Error(), "no pre-upgrade snapshot") {
		t.Errorf("the operator is not told why: %q", err)
	}
}

// Failing to read the pre-upgrade snapshot must stop the upgrade BEFORE the
// payload is applied, so the operator can fix the cause and retry against an
// untouched cluster. Guarding the ordering in Upgrade, which no unit test can
// reach without a cluster.
func TestUpgradeStopsBeforeApplyingWhenTheSnapshotFails(t *testing.T) {
	src := upgradeSource(t)
	snap := strings.Index(src, "snapshotWorkloads(k)")
	apply := strings.Index(src, "applyPlatformVersion(")
	if snap < 0 || apply < 0 {
		t.Fatal("Upgrade no longer snapshots or applies; this guard needs updating")
	}
	if snap > apply {
		t.Fatal("the pre-upgrade snapshot is taken after the payload is applied, so it no " +
			"longer describes the cluster before the upgrade")
	}
	between := src[snap:apply]
	if !strings.Contains(between, "return fmt.Errorf(") {
		t.Error("a failed pre-upgrade snapshot no longer stops the upgrade; the payload would " +
			"be applied and reported successful with nothing having verified it")
	}
	if strings.Contains(between, "before = nil") {
		t.Error("a failed snapshot degrades to a nil snapshot again, which is the unverified " +
			"pass this check exists to remove")
	}
}

// --wait is one budget for the whole upgrade, not one for Wait and another for
// the rollout check.
func TestWaitBudgetIsSharedNotSpentTwice(t *testing.T) {
	src := upgradeSource(t)
	i := strings.Index(src, "VerifyRollout(")
	if i < 0 {
		t.Fatal("Upgrade no longer calls VerifyRollout; this guard needs updating")
	}
	call := src[i:min(i+80, len(src))]
	if strings.Contains(call, "o.Wait") {
		t.Error("VerifyRollout is given the full --wait again after Wait already spent it, so " +
			"the command can take twice as long as the operator asked for")
	}
	if !strings.Contains(call, "time.Until(") {
		t.Error("VerifyRollout is not given the REMAINING budget")
	}
}

// ...and the remainder must never be MORE than was left either.
//
// The first repair for the double-spend put a two-minute floor under the
// remainder, which handed a fresh two minutes back whenever less than two were
// left: `--wait=30s` then ran for over two minutes, and a nearly-spent long
// wait sailed past its deadline. That is the same overshoot the shared budget
// was introduced to remove (Copilot review).
func TestTheRemainderNeverExceedsWhatIsLeft(t *testing.T) {
	for _, d := range []time.Duration{
		0, time.Second, 30 * time.Second, time.Minute,
		2 * time.Minute, 5 * time.Minute, 30 * time.Minute,
	} {
		if got := remainingWait(d); got != d {
			t.Errorf("remainingWait(%v) = %v: the check is given %v more than the operator's "+
				"budget had left", d, got, got-d)
		}
	}
	// An overrun cannot become a negative deadline, which would be a deadline
	// already in the past by an arbitrary amount.
	if got := remainingWait(-time.Minute); got != 0 {
		t.Errorf("an overrun budget produced %v, want 0", got)
	}

	// The concrete contract, stated in the units an operator uses: a 30s wait
	// must not be able to turn into a multi-minute one.
	if got := remainingWait(30 * time.Second); got > 30*time.Second {
		t.Errorf("--wait=30s can spend %v in the rollout check alone", got)
	}
}

// Dropping the floor is only safe because an exhausted budget still buys one
// complete judgement: VerifyRollout decides, and only then looks at the clock.
// If that order inverts, a zero remainder stops checking anything at all and
// the upgrade is reported successful unverified -- which is the floor's real
// purpose, and the reason removing it needs this guard.
func TestAnExhaustedBudgetStillBuysOneLook(t *testing.T) {
	b, err := os.ReadFile("rollout.go")
	if err != nil {
		t.Fatalf("read rollout.go: %v", err)
	}
	body := string(b)
	i := strings.Index(body, "func VerifyRollout(")
	if i < 0 {
		t.Fatal("VerifyRollout could not be found")
	}
	body = body[i:]

	judged := strings.Index(body, "settleRollout(changed, log)")
	clock := strings.Index(body, "if !time.Now().Before(deadline) {")
	if judged < 0 || clock < 0 {
		t.Fatal("the judgement or the deadline check moved; this guard needs updating with it")
	}
	if clock < judged {
		t.Error("the deadline is checked before the rollout is judged, so an exhausted --wait " +
			"returns without verifying anything and reports the upgrade successful")
	}
}

// upgradeSource returns the body of Upgrade, so the guards above cannot be
// satisfied by an unrelated part of the file.
func upgradeSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatalf("read bootstrap.go: %v", err)
	}
	src := string(b)
	i := strings.Index(src, "\nfunc Upgrade(")
	if i < 0 {
		t.Fatal("no Upgrade function in bootstrap.go")
	}
	rest := src[i+1:]
	if j := strings.Index(rest, "\nfunc "); j > 0 {
		rest = rest[:j]
	}
	return rest
}

// Garbage lines are skipped, not turned into fake healthy workloads.
func TestMalformedOutputIsSkipped(t *testing.T) {
	w := parseWorkloads("not a real line\n\nDeployment\tonly\tthree\n" +
		dep("good", "1", "1", "1", "1", "1", "1", "1"))
	if len(w) != 1 {
		t.Fatalf("expected only the well-formed line, got %+v", w)
	}
	if _, ok := w["Deployment/ckp-system/good"]; !ok {
		t.Error("the well-formed line was dropped")
	}
}

// liveOutput is the workload inventory of a running v1.35.6-ckp cluster,
// captured verbatim from workloadsCmd. Kept as-is so the parser is exercised
// against what kubectl actually emits rather than against what it was assumed
// to emit -- which this capture corrected twice:
//
//   - Three of these Deployments use the Recreate strategy, not RollingUpdate.
//     A check that only understood RollingUpdate would have been wrong about a
//     third of the platform on day one.
//   - kubectl really does write the literal "<no value>" for an absent
//     spec.paused, so the parser's handling of it is a fact about kubectl and
//     not a defensive guess.
//
// It predates the uid column and is left at the width it was captured at rather
// than being edited to look like a capture that was never taken. liveCapture()
// appends the uid, and nothing below turns on its value: these tests are about
// the strategy, the placeholder and the per-kind counters.
const liveOutputWithoutUIDs = `Deployment	calico-apiserver	calico-apiserver	1	1	2	2	2	2	RollingUpdate	<no value>	1
Deployment	calico-system	calico-kube-controllers	1	1	1	1	1	1	Recreate	<no value>	1
Deployment	calico-system	calico-typha	4	4	3	3	3	3	RollingUpdate	<no value>	1
Deployment	calico-system	goldmane	1	1	1	1	1	1	Recreate	<no value>	1
Deployment	calico-system	whisker	3	3	1	1	1	1	Recreate	<no value>	3
Deployment	kube-system	coredns	2	2	2	2	2	2	RollingUpdate	<no value>	1
Deployment	kube-system	tigera-operator	1	1	1	1	1	1	RollingUpdate	<no value>	1
DaemonSet	calico-system	calico-node	1	1	5	5	5		RollingUpdate		
DaemonSet	calico-system	csi-node-driver	1	1	5	5	5		RollingUpdate		
DaemonSet	kube-system	kube-proxy	2	2	5	5	5		RollingUpdate		`

// liveCapture is the capture above with a uid column, one distinct value per
// line, so that a before and an after built from it describe the same objects.
// Synthesized, and deliberately not shaped like a real uid: nothing here should
// read as having come off a cluster when it did not.
func liveCapture() string {
	var b strings.Builder
	for i, l := range strings.Split(liveOutputWithoutUIDs, "\n") {
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "%s\tsynthetic-uid-%d\t", l, i)
	}
	return b.String()
}

// A Recreate Deployment is judged like any other: it replaces its pods rather
// than surging, but it still has to finish. Excusing it would take three of
// this cluster's seven Deployments out of the check.
func TestRecreateStrategyIsStillJudged(t *testing.T) {
	w := parseWorkloads(liveCapture())
	got, ok := w["Deployment/calico-system/whisker"]
	if !ok {
		t.Fatal("the Recreate Deployment was not parsed")
	}
	if got.Strategy != "Recreate" {
		t.Fatalf("strategy read as %q; this test no longer covers what it claims to", got.Strategy)
	}
	if why := got.unjudgeable(); why != "" {
		t.Errorf("a Recreate Deployment was excused from the rollout check: %s", why)
	}
}

// kubectl writes "<no value>" for an absent spec.paused. Read as a value it is
// merely not "true", so nothing breaks today -- but the same placeholder lands
// in the revision column, where treating it as a value silently takes a
// workload out of scope. Pinned against the real capture.
func TestLiveCaptureCarriesTheNoValuePlaceholder(t *testing.T) {
	if !strings.Contains(liveOutputWithoutUIDs, "<no value>") {
		t.Fatal("the capture no longer contains the placeholder this guards")
	}
	for id, got := range parseWorkloads(liveCapture()) {
		if got.Paused {
			t.Errorf("%s parsed as paused; every workload in this capture is running", id)
		}
	}
}

func TestParsesRealApiserverOutput(t *testing.T) {
	w := parseWorkloads(liveCapture())
	if len(w) != 10 {
		t.Fatalf("parsed %d workloads from the live capture, want 10", len(w))
	}
	// A DaemonSet: its counters come from different fields than a Deployment's,
	// and getting that mapping wrong would silently read every DaemonSet as 0.
	ds, ok := w["DaemonSet/calico-system/calico-node"]
	if !ok {
		t.Fatal("the DaemonSet line was not parsed")
	}
	if ds.Desired != 5 || ds.Updated != 5 || ds.Available != 5 {
		t.Errorf("DaemonSet counters read as desired=%d updated=%d available=%d, want 5/5/5",
			ds.Desired, ds.Updated, ds.Available)
	}
	// Every workload on that cluster was healthy, so nothing may be reported
	// as mid-rollout.
	for id, got := range w {
		if why := got.rolloutPending(); why != "" {
			t.Errorf("%s read as not rolled out on a healthy cluster: %s", id, why)
		}
	}
}

// The same capture, with one component upgraded and failing — the shape the
// ticket describes, built from real output rather than invented.
func TestRealOutputWithOneFailedUpgrade(t *testing.T) {
	before := parseWorkloads(liveCapture())
	after := parseWorkloads(strings.Replace(liveCapture(),
		"Deployment\tcalico-system\tcalico-typha\t4\t4\t3\t3\t3\t3\tRollingUpdate\t<no value>\t1",
		"Deployment\tcalico-system\tcalico-typha\t5\t5\t3\t3\t1\t3\tRollingUpdate\t<no value>\t2", 1))
	if len(after) != 10 {
		t.Fatalf("the fixture edit did not apply; the test would prove nothing")
	}

	changed := changedByThisRollout(before, after)
	if len(changed) != 1 || changed[0].Name != "calico-typha" {
		t.Fatalf("expected exactly the upgraded workload, got %+v", changed)
	}
	if changed[0].rolloutPending() == "" {
		t.Error("1 of 3 updated replicas available was treated as a completed rollout")
	}
}

// One command, not one per kind.
//
// Two commands have two exit statuses and a shell reports only the last, so a
// failed Deployment query behind a working DaemonSet query looked like a
// snapshot of a cluster with no Deployments in it — which reads as "nothing to
// check" and passes the upgrade.
func TestWorkloadsAreReadInASingleCommand(t *testing.T) {
	if n := strings.Count(workloadsCmd, "kubectl get"); n != 1 {
		t.Errorf("workloadsCmd runs %d kubectl commands; only the last one's exit status "+
			"survives, so the others can fail unnoticed", n)
	}
	if strings.Contains(workloadsCmd, ";") || strings.Contains(workloadsCmd, "&&") {
		t.Error("workloadsCmd chains commands, which hides the exit status of all but the last")
	}
	for _, kind := range []string{"deployment", "statefulset", "daemonset"} {
		if !strings.Contains(workloadsCmd, kind) {
			t.Errorf("workloadsCmd does not read %ss", kind)
		}
	}
}

// Discarding stderr turns every reason the snapshot can fail — RBAC, an
// unreachable apiserver, a bad template — into an empty result that is
// indistinguishable from a cluster with no workloads.
func TestSnapshotDoesNotDiscardErrors(t *testing.T) {
	if strings.Contains(workloadsCmd, "2>/dev/null") {
		t.Error("workloadsCmd discards stderr, so a failed query is indistinguishable from " +
			"an empty cluster")
	}
}

// Each kind's counters must come from that kind's own fields.
//
// A DaemonSet has no spec.replicas / updatedReplicas — its counters are
// desiredNumberScheduled / updatedNumberScheduled / numberAvailable. Asking for
// the Deployment names yields empty fields, which parse as zero, and every
// DaemonSet would then read as "0 available" and fail every upgrade.
func TestEachKindReadsItsOwnCounters(t *testing.T) {
	dsAt := strings.Index(workloadsTemplate, `{{if eq .kind "DaemonSet"}}`)
	stsAt := strings.Index(workloadsTemplate, `{{else if eq .kind "StatefulSet"}}`)
	depAt := strings.Index(workloadsTemplate, `{{else}}`)
	if dsAt < 0 || stsAt < dsAt || depAt < stsAt {
		t.Fatal("the template no longer branches on kind, so the kinds' differing counter " +
			"names cannot all be read correctly")
	}
	ds, sts, deploy := workloadsTemplate[dsAt:stsAt], workloadsTemplate[stsAt:depAt], workloadsTemplate[depAt:]

	for _, want := range []string{"desiredNumberScheduled", "updatedNumberScheduled", "numberAvailable"} {
		if !strings.Contains(ds, want) {
			t.Errorf("the DaemonSet branch does not read %s, so every DaemonSet would parse as zero", want)
		}
	}
	for _, wrong := range []string{"spec.replicas", "updatedReplicas", "readyReplicas", "numberReady"} {
		if strings.Contains(ds, wrong) {
			t.Errorf("the DaemonSet branch reads %s, which a DaemonSet does not report", wrong)
		}
	}

	// The Deployment branch must use AVAILABLE, not READY. readyReplicas is the
	// count across every ReplicaSet, so on a surging upgrade the old pod's
	// readiness is credited to the new one — the false pass this fixes.
	if !strings.Contains(deploy, "availableReplicas") {
		t.Error("the Deployment branch does not read availableReplicas")
	}
	if strings.Contains(deploy, "readyReplicas") {
		t.Error("the Deployment branch reads readyReplicas, which counts the OLD ReplicaSet's " +
			"pods too and passes a crash-looping upgrade")
	}
	if !strings.Contains(deploy, "deployment.kubernetes.io/revision") {
		t.Error("the Deployment branch does not read the revision annotation, so a scale " +
			"cannot be told apart from an upgrade")
	}
	// A StatefulSet does not surge, so readyReplicas is correct there, and its
	// template signal is updateRevision.
	if !strings.Contains(sts, "updateRevision") {
		t.Error("the StatefulSet branch does not read updateRevision, so a scale cannot be " +
			"told apart from an upgrade")
	}
}

// Every branch must emit the same number of columns, or a whole kind is
// silently dropped by the parser.
func TestEveryBranchEmitsTheSameColumnCount(t *testing.T) {
	lines := []string{
		dep("a", "1", "1", "1", "1", "1", "1", "1"),
		tsv("StatefulSet", "ns", "b", "1", "1", "1", "1", "1", "1", "RollingUpdate", "", "b-1"),
		tsv("DaemonSet", "ns", "c", "1", "1", "1", "1", "1", "", "RollingUpdate", "", ""),
	}
	for _, l := range lines {
		if n := len(strings.Split(l, "\t")); n != workloadColumns {
			t.Errorf("a fixture line has %d columns, want %d: %q", n, workloadColumns, l)
		}
	}
	if w := parseWorkloads(strings.Join(lines, "\n")); len(w) != len(lines) {
		t.Errorf("parsed %d of %d lines", len(w), len(lines))
	}
}

// renderTemplate runs workloadsTemplate the way kubectl does.
//
// kubectl -o go-template feeds the API response through text/template, so the
// template can be exercised here without a cluster. This exists because the
// template's failure modes are invisible to every other test: a guard around
// the wrong span silently drops COLUMNS, and the parser then skips the whole
// line as malformed — a workload disappearing from the check rather than
// failing it.
func renderTemplate(t *testing.T, doc string) []string {
	t.Helper()
	var data any
	if err := json.Unmarshal([]byte(doc), &data); err != nil {
		t.Fatalf("fixture is not valid JSON: %v", err)
	}
	tmpl, err := template.New("q").Parse(workloadsTemplate)
	if err != nil {
		t.Fatalf("workloadsTemplate does not parse, so kubectl would reject it: %v", err)
	}
	var b strings.Builder
	if err := tmpl.Execute(&b, data); err != nil {
		// An execution error makes kubectl exit non-zero and the whole
		// snapshot fail, which now stops the upgrade.
		t.Fatalf("workloadsTemplate failed to execute: %v", err)
	}
	var out []string
	for _, l := range strings.Split(b.String(), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// item builds one apiserver object around the spec/status the case is about.
func item(kind, spec, status string) string {
	return `{"items":[{"kind":"` + kind + `","metadata":{"namespace":"ns","name":"x","generation":5},` +
		`"spec":` + spec + `,"status":` + status + `}]}`
}

// Every shape a real cluster can return must come back with the full set of
// columns, including the ones where the fields the template reads are absent.
func TestTemplateEmitsEveryColumnForEveryShape(t *testing.T) {
	for _, tc := range []struct{ name, doc string }{
		{"deployment healthy", item("Deployment",
			`{"replicas":3,"strategy":{"type":"RollingUpdate"}}`,
			`{"observedGeneration":5,"updatedReplicas":3,"availableReplicas":3,"replicas":3}`)},
		{"deployment with no annotations", item("Deployment",
			`{"replicas":1,"strategy":{"type":"RollingUpdate"}}`,
			`{"observedGeneration":5,"updatedReplicas":1,"availableReplicas":1,"replicas":1}`)},
		// The controller has not written a status yet. This is a workload that
		// has NOT come up, so losing it is the exact failure being fixed.
		{"deployment with an empty status", item("Deployment",
			`{"replicas":1,"strategy":{"type":"RollingUpdate"}}`, `{}`)},
		{"deployment with no status at all", `{"items":[{"kind":"Deployment",` +
			`"metadata":{"namespace":"ns","name":"x","generation":5},` +
			`"spec":{"replicas":1,"strategy":{"type":"RollingUpdate"}}}]}`},
		{"deployment with no strategy", item("Deployment", `{"replicas":1}`, `{}`)},
		{"paused deployment", item("Deployment",
			`{"replicas":1,"paused":true,"strategy":{"type":"RollingUpdate"}}`,
			`{"observedGeneration":5,"updatedReplicas":1,"availableReplicas":1,"replicas":1}`)},
		{"daemonset", item("DaemonSet",
			`{"updateStrategy":{"type":"RollingUpdate"}}`,
			`{"observedGeneration":5,"desiredNumberScheduled":5,"updatedNumberScheduled":5,"numberAvailable":5}`)},
		{"daemonset with no updateStrategy", item("DaemonSet", `{}`, `{}`)},
		{"statefulset", item("StatefulSet",
			`{"replicas":3,"updateStrategy":{"type":"RollingUpdate"}}`,
			`{"observedGeneration":5,"updatedReplicas":3,"readyReplicas":3,"replicas":3,"updateRevision":"x-abc"}`)},
		{"statefulset with no revision", item("StatefulSet",
			`{"replicas":3,"updateStrategy":{"type":"RollingUpdate"}}`,
			`{"observedGeneration":5,"updatedReplicas":3,"readyReplicas":3,"replicas":3}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := renderTemplate(t, tc.doc)
			if len(lines) != 1 {
				t.Fatalf("rendered %d lines, want 1", len(lines))
			}
			if n := len(strings.Split(lines[0], "\t")); n != workloadColumns {
				t.Fatalf("rendered %d columns, want %d — the parser drops this line entirely, "+
					"so the workload silently leaves the check: %q", n, workloadColumns, lines[0])
			}
			if len(parseWorkloads(lines[0])) != 1 {
				t.Errorf("the rendered line did not parse back: %q", lines[0])
			}
		})
	}
}

// A cluster with no workloads must render cleanly rather than erroring.
func TestTemplateHandlesAnEmptyList(t *testing.T) {
	if lines := renderTemplate(t, `{"items":[]}`); len(lines) != 0 {
		t.Errorf("an empty cluster rendered %d lines: %q", len(lines), lines)
	}
}

// The surge case end to end: real apiserver JSON in, and the check must fail.
func TestTemplateRoundTripCatchesTheSurgingCrashLoop(t *testing.T) {
	// One desired replica, the new pod crash-looping, the OLD pod ready.
	doc := `{"items":[{"kind":"Deployment","metadata":{"namespace":"ckp-system",` +
		`"name":"ml-operator","generation":5,` +
		`"annotations":{"deployment.kubernetes.io/revision":"8"}},` +
		`"spec":{"replicas":1,"strategy":{"type":"RollingUpdate"}},` +
		`"status":{"observedGeneration":5,"updatedReplicas":1,"readyReplicas":1,` +
		`"availableReplicas":1,"replicas":2}}]}`
	lines := renderTemplate(t, doc)
	w := parseWorkloads(strings.Join(lines, "\n"))
	if len(w) != 1 {
		t.Fatalf("the rendered line did not parse: %q", lines)
	}
	for _, got := range w {
		if got.Revision != "8" {
			t.Errorf("the revision annotation read as %q, want 8", got.Revision)
		}
		if got.rolloutPending() == "" {
			t.Fatal("real apiserver output for a crash-looping surge was reported as a " +
				"completed rollout")
		}
	}
}

// The window between "the spec changed" and "the controller noticed".
//
// metadata.generation is bumped by the APISERVER the instant the spec is
// written. The revision is written by the CONTROLLER on its next pass --
// deployment.kubernetes.io/revision in getAllReplicaSetsAndSyncRevision,
// status.updateRevision alongside a StatefulSet's status. In between, a genuine
// template change is indistinguishable from a scale: generation is up and the
// revision is still the old one.
//
// Excluding there dropped a really-upgrading workload out of scope, and a
// workload out of scope is never judged -- the same false pass this file exists
// to remove, reached through the narrowing instead of the counters (Copilot
// review).
func TestATemplateChangeTheControllerHasNotSeenYetStaysInScope(t *testing.T) {
	// gen 9 -> 10, but observedGeneration is still 9, so the revision beside it
	// is the one that belongs to generation 9.
	before := parseWorkloads(tsv("Deployment", "ckp-system", "pvo", "9", "9", "2", "2", "2", "2",
		"RollingUpdate", "", "4"))
	after := parseWorkloads(tsv("Deployment", "ckp-system", "pvo", "10", "9", "2", "2", "2", "2",
		"RollingUpdate", "", "4"))

	changed := changedByThisRollout(before, after)
	if len(changed) != 1 {
		t.Fatalf("a workload whose controller has not yet observed the new generation was "+
			"excluded as a scale, so its rollout is never checked at all: %+v", changed)
	}

	// And it is genuinely unfinished, which is the point: had it been dropped,
	// this failure would never have been reported.
	if why := changed[0].rolloutPending(); why == "" {
		t.Error("the workload was judged rolled out although its controller has not observed " +
			"the new generation")
	}
}

// The other side of that guard: once the controller HAS observed the new
// generation, an unchanged revision really does mean the pod template did not
// move, and judging it would fail a platform upgrade on somebody's HPA.
func TestAnObservedScaleIsStillExcluded(t *testing.T) {
	before := parseWorkloads(tsv("Deployment", "tenant-a", "web", "9", "9", "3", "3", "3", "3",
		"RollingUpdate", "", "4"))
	after := parseWorkloads(tsv("Deployment", "tenant-a", "web", "10", "10", "10", "10", "3", "10",
		"RollingUpdate", "", "4"))

	if changed := changedByThisRollout(before, after); len(changed) != 0 {
		t.Errorf("an observed scale-only change was attributed to the platform upgrade: %+v", changed)
	}
}

// Skipping is not verifying.
//
// A paused Deployment and an OnDelete DaemonSet cannot finish rolling out on
// their own, so the loop steps over them. When they are the ONLY things the
// rollout touched, `pending` is empty -- and that was read as "everything
// rolled out" and returned success, although not one new replica was confirmed
// anywhere (Copilot review).
func TestARolloutOfNothingJudgeableIsNotASuccess(t *testing.T) {
	for _, tc := range []struct {
		label string
		line  string
		want  string
	}{
		{
			"paused Deployment",
			tsv("Deployment", "ckp-system", "pvo", "10", "10", "2", "0", "0", "2",
				"RollingUpdate", "true", "5"),
			"paused",
		},
		{
			"OnDelete DaemonSet",
			tsv("DaemonSet", "kube-system", "kube-proxy", "10", "10", "", "", "", "",
				"OnDelete", "", ""),
			"OnDelete",
		},
	} {
		t.Run(tc.label, func(t *testing.T) {
			changed := workloadList(t, tc.line)
			done, pending, err := settleRollout(changed, io.Discard)
			if err == nil {
				t.Fatalf("a rollout that touched only a %s was reported as verified "+
					"(done=%v, pending=%v)", tc.label, done, pending)
			}
			if done {
				t.Error("done reported alongside an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("the failure does not say why nothing could be judged: %v", err)
			}
			// The operator has to be able to act on it.
			if !strings.Contains(err.Error(), "Resume") {
				t.Errorf("the failure tells the operator nothing to do: %v", err)
			}
		})
	}
}

// ...but an unjudgeable workload ALONGSIDE a healthy one must not fail the
// upgrade. Skipping it is right; it is only "skipped everything" that is wrong.
func TestAnUnjudgeableWorkloadBesideAHealthyOneStillPasses(t *testing.T) {
	changed := workloadList(t,
		tsv("Deployment", "ckp-system", "paused-thing", "10", "10", "2", "0", "0", "2",
			"RollingUpdate", "true", "5"),
		tsv("Deployment", "ckp-system", "pvo", "10", "10", "2", "2", "2", "2",
			"RollingUpdate", "", "5"))

	done, pending, err := settleRollout(changed, io.Discard)
	if err != nil {
		t.Fatalf("a healthy rollout was failed because something beside it was paused: %v", err)
	}
	if !done || len(pending) != 0 {
		t.Errorf("a rolled-out workload was reported unfinished: done=%v pending=%v", done, pending)
	}
}

// An empty changed set is not the unjudgeable case and must not be reported as
// one -- VerifyRollout returns earlier for it, and this keeps the two apart.
func TestNothingChangedIsNotAnUnjudgeableRollout(t *testing.T) {
	done, _, err := settleRollout(nil, io.Discard)
	if err != nil {
		t.Errorf("an empty changed set was reported as unjudgeable: %v", err)
	}
	if !done {
		t.Error("an empty changed set was not settled")
	}
}

// workloadList parses fixture lines into the slice shape settleRollout takes,
// in a stable order.
func workloadList(t *testing.T, lines ...string) []workloadState {
	t.Helper()
	m := parseWorkloads(strings.Join(lines, "\n"))
	if len(m) != len(lines) {
		t.Fatalf("fixture did not parse: %d of %d lines survived: %+v", len(m), len(lines), m)
	}
	out := make([]workloadState, 0, len(m))
	for _, w := range m {
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id() < out[j].id() })
	return out
}

// The snapshot is only worth taking when something is going to read it.
//
// `before` is consumed solely inside the o.Wait > 0 branch, but it was taken
// unconditionally -- and taken FATALLY, so a cluster-wide list of Deployments,
// StatefulSets and DaemonSets became a hard requirement of every upgrade,
// including `--wait=0`, which asks for neither waiting nor verification. An
// operator with narrower RBAC had an upgrade refused over a snapshot nothing
// was going to read (Copilot review).
//
// Asserted from source: Upgrade needs a live cluster, so there is no way to
// observe this from a unit test, and the previous version of this guard is the
// one that let the regression in.
func TestTheSnapshotIsOnlyTakenWhenItWillBeRead(t *testing.T) {
	src := upgradeSource(t)

	snap := strings.Index(src, "snapshotWorkloads(k)")
	if snap < 0 {
		t.Fatal("Upgrade no longer snapshots the cluster, so no rollout can be verified")
	}
	guard := strings.Index(src, "if o.Wait > 0 {")
	if guard < 0 {
		t.Fatal("the wait branch moved; this guard needs updating with it")
	}
	if snap < guard {
		t.Error("the workload snapshot is taken before --wait is known to be set, so an " +
			"upgrade that asked for no verification can still be aborted by a snapshot " +
			"nothing will read")
	}

	// It must still be taken BEFORE the payload is applied: failing afterwards
	// would leave the cluster upgraded and unverifiable, which is the original
	// defect.
	apply := strings.Index(src, "applyPlatformVersion(")
	if apply < 0 {
		t.Fatal("Upgrade no longer applies the PlatformVersion")
	}
	if snap > apply {
		t.Error("the snapshot is taken after the payload is applied, so a failed read leaves " +
			"the upgrade done and unverifiable")
	}

	// And the failure has to say what state the cluster is in -- BOTH halves of
	// it, because they are both true and only one of them is reassuring.
	//
	// This assertion used to require the words "the running platform is
	// unchanged", which pinned a claim that is false: configurePVO runs above
	// this point and may have seeded a registry credential and set the
	// operator's image and environment, restarting it. The test was agreeing
	// with the message rather than checking it (Copilot review).
	msg := src[snap:]
	if i := strings.Index(msg, "applyPlatformVersion("); i > 0 {
		msg = msg[:i]
	}
	// Join adjacent Go string literals before matching, so these assertions are
	// about the MESSAGE rather than about where gofmt happened to wrap it. The
	// first version of this matched the source verbatim and failed on a phrase
	// that was merely split across two lines.
	msg = literalJoin.ReplaceAllString(msg, "")
	if strings.Contains(msg, "the running platform is unchanged") {
		t.Error("the snapshot failure still tells the operator the platform is unchanged, " +
			"which is not true once configurePVO has restarted the operator")
	}
	// The reassuring half: the payload did not land.
	if !strings.Contains(msg, "payload has NOT been applied") {
		t.Error("the snapshot failure does not tell the operator the payload was not applied, " +
			"so a recoverable failure reads like a half-finished upgrade")
	}
	// The half an operator has to be told, or they will not go looking.
	if !strings.Contains(msg, "configuration were applied above") {
		t.Error("the snapshot failure does not mention that the operator's own configuration " +
			"was already applied, so a restarted PVO looks like it came from nowhere")
	}
}

// literalJoin matches the `" +` newline `"` that separates two halves of one Go
// string, so a wrapped message reads as the single string it becomes.
var literalJoin = regexp.MustCompile(`"\s*\+\s*\n\s*"`)

// A workload DELETED and recreated under the same name is a new object, and
// Kubernetes starts its generation again at 1.
//
// Judged on the numbers alone the replacement therefore looks OLDER than what
// it replaced, so it is excluded from scope and never judged at all — and a
// replacement that never came up makes the upgrade pass. That is the same false
// pass this file exists to remove, reached through the scoping rather than
// through the counters (Copilot review).
func TestARecreatedWorkloadIsStillJudged(t *testing.T) {
	before := parseWorkloads(tsvUID("uid-old", "Deployment", "ckp-system", "ml-operator",
		"9", "9", "1", "1", "1", "1", "RollingUpdate", "", "7"))
	// Same kind/namespace/name, new object: generation back to 1, and nothing
	// available.
	after := parseWorkloads(tsvUID("uid-new", "Deployment", "ckp-system", "ml-operator",
		"1", "1", "1", "0", "0", "0", "RollingUpdate", "", "1"))

	changed := changedByThisRollout(before, after)
	if len(changed) != 1 {
		t.Fatalf("a workload deleted and recreated during the rollout was not judged, so an "+
			"unhealthy replacement passes the upgrade: %+v", changed)
	}
	if why := changed[0].rolloutPending(); why == "" {
		t.Error("the replacement had 0 of 1 updated replicas available and was treated as rolled out")
	}
}

// The control: the SAME object advancing its generation must still be judged on
// the generation, not waved through because the uids happen to match. Without
// this, a fix that put everything in scope would pass the test above.
func TestAnUnchangedWorkloadWithTheSameIdentityStaysOutOfScope(t *testing.T) {
	line := tsvUID("uid-same", "Deployment", "ckp-system", "coredns",
		"4", "4", "2", "2", "2", "2", "RollingUpdate", "", "3")
	if changed := changedByThisRollout(parseWorkloads(line), parseWorkloads(line)); len(changed) != 0 {
		t.Fatalf("a workload nothing touched was pulled into the rollout's scope: %+v", changed)
	}
}

// A uid the apiserver did not give us must not take a workload OUT of scope,
// the same way an unreadable revision does not. Absent on one side only is the
// shape a template or RBAC change would produce.
func TestAnUnreadableUIDDoesNotNarrowTheScope(t *testing.T) {
	before := parseWorkloads(tsvUID("", "Deployment", "ckp-system", "ml-operator",
		"4", "4", "1", "1", "1", "1", "RollingUpdate", "", "7"))
	after := parseWorkloads(tsvUID("uid-new", "Deployment", "ckp-system", "ml-operator",
		"5", "5", "1", "1", "0", "1", "RollingUpdate", "", "8"))

	if changed := changedByThisRollout(before, after); len(changed) != 1 {
		t.Fatalf("an upgraded workload left scope because one side had no uid: %+v", changed)
	}
}

// End to end from apiserver JSON: the uid column has to survive the template as
// well as the parser, or the guard above compares two empty strings on every
// real cluster and does nothing.
func TestTheTemplateCarriesTheObjectIdentity(t *testing.T) {
	doc := `{"items":[{"kind":"Deployment","metadata":{"namespace":"ckp-system",` +
		`"name":"ml-operator","generation":1,"uid":"7f3c1a2e-0000-4000-8000-000000000001",` +
		`"annotations":{"deployment.kubernetes.io/revision":"1"}},` +
		`"spec":{"replicas":1,"strategy":{"type":"RollingUpdate"}},` +
		`"status":{"observedGeneration":1,"updatedReplicas":1,"availableReplicas":0,"replicas":1}}]}`
	w := parseWorkloads(strings.Join(renderTemplate(t, doc), "\n"))
	got, ok := w["Deployment/ckp-system/ml-operator"]
	if !ok {
		t.Fatalf("the rendered line did not parse: %+v", w)
	}
	if got.UID != "7f3c1a2e-0000-4000-8000-000000000001" {
		t.Fatalf("the uid did not survive the round trip: %q — the recreation guard then compares "+
			"two empty strings and never fires on a real cluster", got.UID)
	}
}

// A partitioned StatefulSet is deliberately only partly updated: with
// partition N, only the ordinals at or above N move to the new revision and the
// rest stay on the old one on purpose.
//
// Judged against the full replica count it can never settle, so a canary that
// is doing exactly what it was told holds the upgrade open until --wait expires
// and then fails it (Copilot review).
func TestAPartitionedStatefulSetIsCompleteAbovethePartition(t *testing.T) {
	// 5 replicas, partition 2: three updated is the finished state. All five are
	// ready, and two are still on the previous revision by design.
	line := tsvPartition("2", "uid-sts", "StatefulSet", "ckp-system", "orbiter-db",
		"6", "6", "5", "3", "5", "5", "RollingUpdate", "", "rev-2")
	w := parseWorkloads(line)["StatefulSet/ckp-system/orbiter-db"]

	if w.Partition != 2 {
		t.Fatalf("the partition did not survive the parse: %d — the rest of this test would "+
			"pass for the wrong reason", w.Partition)
	}
	if why := w.rolloutPending(); why != "" {
		t.Errorf("a partitioned StatefulSet that has updated every replica above its partition "+
			"was reported as still rolling out: %s", why)
	}
}

// The other half: a partitioned set that has NOT yet updated the replicas above
// its partition is still pending, so the change above did not simply stop
// judging these.
func TestAPartitionedStatefulSetShortOfItsTargetIsStillPending(t *testing.T) {
	line := tsvPartition("2", "uid-sts", "StatefulSet", "ckp-system", "orbiter-db",
		"6", "6", "5", "1", "5", "5", "RollingUpdate", "", "rev-2")
	w := parseWorkloads(line)["StatefulSet/ckp-system/orbiter-db"]

	why := w.rolloutPending()
	if why == "" {
		t.Fatal("a partitioned StatefulSet one replica into a three-replica target was treated as done")
	}
	if !strings.Contains(why, "1 of 3 replicas updated") {
		t.Errorf("the reason counts against the wrong target: %q", why)
	}
}

// An UNpartitioned StatefulSet must still be held to the full count, or the
// change above would have turned every StatefulSet into one that passes early.
func TestAnUnpartitionedStatefulSetIsStillHeldToEveryReplica(t *testing.T) {
	line := tsvPartition("", "uid-sts", "StatefulSet", "ckp-system", "orbiter-db",
		"6", "6", "5", "3", "5", "5", "RollingUpdate", "", "rev-2")
	w := parseWorkloads(line)["StatefulSet/ckp-system/orbiter-db"]

	if why := w.rolloutPending(); why == "" {
		t.Error("a StatefulSet with 3 of 5 replicas updated and no partition was treated as rolled out")
	}
}

// End to end from apiserver JSON: the partition has to survive the template as
// well as the parser, or the check reads zero on every real cluster and the
// guard above never fires where it matters.
func TestTheTemplateCarriesTheStatefulSetPartition(t *testing.T) {
	doc := `{"items":[{"kind":"StatefulSet","metadata":{"namespace":"ckp-system",` +
		`"name":"orbiter-db","generation":6,"uid":"7f3c1a2e-0000-4000-8000-000000000002"},` +
		`"spec":{"replicas":5,"updateStrategy":{"type":"RollingUpdate","rollingUpdate":{"partition":2}}},` +
		`"status":{"observedGeneration":6,"updatedReplicas":3,"readyReplicas":5,"replicas":5,` +
		`"updateRevision":"rev-2"}}]}`
	got, ok := parseWorkloads(strings.Join(renderTemplate(t, doc), "\n"))["StatefulSet/ckp-system/orbiter-db"]
	if !ok {
		t.Fatal("the rendered line did not parse")
	}
	if got.Partition != 2 {
		t.Fatalf("partition read as %d, want 2 — the partition guard is dead on a real cluster", got.Partition)
	}
	if why := got.rolloutPending(); why != "" {
		t.Errorf("a finished partitioned rollout was reported pending: %s", why)
	}
}

// A Deployment has spec.strategy and no spec.updateStrategy at all, and a
// DaemonSet's rollingUpdate carries maxUnavailable but no partition. Both must
// read as absent rather than as some number, or the shared column would start
// excusing unfinished rollouts of kinds that have no partition to speak of.
func TestOnlyAStatefulSetCarriesAPartition(t *testing.T) {
	for _, tc := range []struct{ name, doc string }{
		{"deployment", item("Deployment",
			`{"replicas":3,"strategy":{"type":"RollingUpdate","rollingUpdate":{"maxSurge":1}}}`,
			`{"observedGeneration":5,"updatedReplicas":3,"availableReplicas":3,"replicas":3}`)},
		{"daemonset", item("DaemonSet",
			`{"updateStrategy":{"type":"RollingUpdate","rollingUpdate":{"maxUnavailable":1}}}`,
			`{"observedGeneration":5,"desiredNumberScheduled":5,"updatedNumberScheduled":5,"numberAvailable":5}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, w := range parseWorkloads(strings.Join(renderTemplate(t, tc.doc), "\n")) {
				if w.Partition != 0 {
					t.Errorf("%s parsed a partition of %d", w.Kind, w.Partition)
				}
			}
		})
	}
}

// The poll must not sleep past the deadline the operator asked for. A flat ten
// seconds with one second left overshoots, and then takes a full snapshot and
// judgement before looking at the clock again (Copilot review).
func TestThePollSleepIsCappedAtTheRemainingBudget(t *testing.T) {
	src, err := os.ReadFile("rollout.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	if strings.Contains(body, "time.Sleep(rolloutPollInterval)") ||
		strings.Contains(body, "time.Sleep(10 * time.Second)") {
		t.Fatal("the poll sleeps a fixed interval again, so --wait is exceeded by up to that interval")
	}
	if !strings.Contains(body, "if left := time.Until(deadline); left < sleep {") {
		t.Error("the sleep is no longer capped against the deadline")
	}
}

// The third side of the partition boundary, and the one the first cut got
// wrong.
//
// `partition >= replicas` is the documented way to stage a template change
// without rolling a single pod: upstream propagates no update at all, so
// updatedReplicas is 0 permanently and correctly. Requiring partition < replicas
// before subtracting sent the target back to the full replica count, which that
// set can never reach -- the same false failure the partition handling exists to
// remove, reappearing at its own edge (Rakesh review).
func TestAStatefulSetStagedWithAPartitionAtOrAboveItsReplicaCountSettles(t *testing.T) {
	for _, tc := range []struct{ name, partition string }{
		{"partition equal to replicas", "5"},
		{"partition above replicas", "9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Nothing updated, and nothing is meant to be: all five replicas
			// are ready on the old revision.
			line := tsvPartition(tc.partition, "uid-sts", "StatefulSet", "ckp-system", "orbiter-db",
				"6", "6", "5", "0", "5", "5", "RollingUpdate", "", "rev-1")
			w := parseWorkloads(line)["StatefulSet/ckp-system/orbiter-db"]
			if w.Partition == 0 {
				t.Fatalf("the partition did not parse, so this would pass for the wrong reason")
			}
			if why := w.rolloutPending(); why != "" {
				t.Errorf("a StatefulSet told to update nothing was reported as still rolling out, "+
					"so it holds the upgrade open until --wait expires and then fails it: %s", why)
			}
		})
	}
}
