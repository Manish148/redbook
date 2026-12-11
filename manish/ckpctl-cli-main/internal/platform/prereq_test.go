package platform

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/addon"
	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// preflightWithCRDs runs the real Preflight against a stub kubectl that reports
// only the named CRDs as present. Everything else the preflight asks about
// answers positively, so what the test observes is the prerequisite checks and
// nothing else.
//
// Local (kubeconfig) mode is used deliberately: do() runs those commands through
// a plain shell with no PATH prelude, so a stub first on PATH is actually the
// binary that runs. The node path re-exports PATH with the system directories
// FIRST, which would silently hand a real kubectl the job instead.
func preflightWithCRDs(t *testing.T, present ...string) (string, error) {
	t.Helper()
	bin := t.TempDir()
	var arms strings.Builder
	for _, crd := range present {
		arms.WriteString("    " + crd + ") echo customresourcedefinition.apiextensions.k8s.io/" + crd + " ;;\n")
	}
	stub := "#!/bin/sh\n" +
		"case \"$1 $2\" in\n" +
		"  'get crd') case \"$3\" in\n" + arms.String() + "    *) exit 0 ;;\n    esac ;;\n" +
		// The three pre-existing checks, answered so they do not muddy the result.
		"  'get deploy') echo deployment.apps/cert-manager ;;\n" +
		"  'get sc') echo standard ;;\n" +
		"  'get nodes') printf 'worker-1\\t\\tTrue\\t\\n' ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kubeconfig, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	run := runner.New(cfg)
	var out bytes.Buffer
	run.Log = &out
	err := Preflight(cfg, run, kubeconfig, &out)
	return out.String(), err
}

// The KServe gap must be REPORTED and must never refuse, and its message must
// never name an install command.
//
// It used to refuse, pointing at `ckpctl addon install kserve-runtimes`. That
// add-on does not exist: it was to arrive with #107, which was closed unmerged
// on 9 September. So the only hard refusal this table added handed the operator
// a command that fails, leaving --skip-preflight as the only way on -- which
// also switches off the node-capacity and cert-manager checks that do work.
//
// Cloud Orbiter owns the fix and it has been reported to them. Until it ships
// there is nothing an airgapped operator can do, so ckpctl says what will
// happen instead of blocking on it.
func TestPreflightReportsTheKServeGapWithoutABogusRemedy(t *testing.T) {
	const crd = "clusterservingruntimes.serving.kserve.io"

	var pr platformPrereq
	var found bool
	for _, e := range platformPrereqs {
		if e.crd == crd {
			pr, found = e, true
		}
	}
	if !found {
		t.Fatalf("%s is not checked at all — a cluster missing it parks the rollout with no warning", crd)
	}
	if pr.fatal {
		t.Errorf("%s refuses the install, and nothing an operator can run satisfies it", crd)
	}
	if pr.addon != "" {
		t.Errorf("%s names add-on %q; there is no add-on for this and naming one sends the operator to a command that fails", crd, pr.addon)
	}
	if pr.note == "" {
		t.Errorf("%s has no add-on and no note, so its message would state an absence and offer nothing", crd)
	}

	// Everything else present, so this entry is the only thing left to report.
	out, err := preflightWithCRDs(t, presentExcept(crd)...)
	if err != nil {
		t.Fatalf("the KServe gap refused the install: %v\n%s", err, out)
	}
	if !strings.Contains(out, crd) || !strings.Contains(out, "WARN") {
		t.Errorf("the KServe gap was not reported as a warning:\n%s", out)
	}
	if !strings.Contains(out, "runlevel 65") {
		t.Errorf("the warning does not say where the install will stop:\n%s", out)
	}
	// The exact shape of the bug: an install command in this message is a
	// command that does not run.
	if strings.Contains(out, "ckpctl addon install kserve") {
		t.Errorf("the warning still names a non-existent add-on command:\n%s", out)
	}
}

// presentExcept is every CRD preflight asks about, minus one.
func presentExcept(skip string) []string {
	present := append([]string(nil), allVMBackendCRDs...)
	for _, pr := range platformPrereqs {
		if pr.crd != skip {
			present = append(present, pr.crd)
		}
	}
	return present
}

// The inferred entries must WARN and never refuse. Their consumers were all
// healthy on a cluster carrying none of them, so refusing would block installs
// on a requirement nothing has demonstrated.
func TestPreflightOnlyWarnsForAnInferredPrereq(t *testing.T) {
	// allVMBackendCRDs too: #130 checks KubeVirt's and CDI's six kinds outside
	// this table, so a stub built only from the table leaves all six absent and
	// the refusal they produce would be read here as this test's own failure.
	measured := append([]string(nil), allVMBackendCRDs...)
	for _, pr := range platformPrereqs {
		if pr.fatal {
			measured = append(measured, pr.crd)
		}
	}
	out, err := preflightWithCRDs(t, measured...)
	if err != nil {
		t.Fatalf("preflight refused with every measured prerequisite present: %v", err)
	}
	for _, pr := range platformPrereqs {
		if pr.fatal {
			continue
		}
		if !strings.Contains(out, pr.crd) || !strings.Contains(out, "WARN") {
			t.Errorf("%s is absent and was not even reported as a warning:\n%s", pr.crd, out)
		}
	}
}

// Present prerequisites must not be reported at all.
func TestPreflightPassesWhenEveryPrereqIsPresent(t *testing.T) {
	// "Every prerequisite" means every one preflight asks about, not every one
	// in this table -- see the note in the test above.
	all := append([]string(nil), allVMBackendCRDs...)
	for _, pr := range platformPrereqs {
		all = append(all, pr.crd)
	}
	out, err := preflightWithCRDs(t, all...)
	if err != nil {
		t.Fatalf("preflight refused with everything installed: %v\n%s", out, err)
	}
	if strings.Contains(out, "WARN") || strings.Contains(out, "FAIL") {
		t.Errorf("a fully-provisioned cluster produced a complaint:\n%s", out)
	}
}

// TestPrereqsNameTheSpecificCRDNotALookalike pins the two mistakes this check
// would most plausibly ship with, both taken from the state of a real broken
// cluster on 8 September:
//
//   - cdis.cdi.kubevirt.io was PRESENT while datavolumes.cdi.kubevirt.io was
//     absent — CDI's operator had been applied but had not yet produced the
//     definitions its consumers watch. Checking the sibling passes on a cluster
//     that is broken.
//   - volumesnapshots.storage.ckp.coredge.io was present because the payload
//     ships it. Only the upstream volumesnapshots.snapshot.storage.k8s.io comes
//     from a snapshot controller, and only that one is a prerequisite.
func TestPrereqsNameTheSpecificCRDNotALookalike(t *testing.T) {
	got := map[string]bool{}
	for _, pr := range platformPrereqs {
		got[pr.crd] = true
	}
	for _, want := range []string{"volumesnapshots.snapshot.storage.k8s.io"} {
		if !got[want] {
			t.Errorf("%s is not checked", want)
		}
	}
	for _, lookalike := range []string{"volumesnapshots.storage.ckp.coredge.io"} {
		if got[lookalike] {
			t.Errorf("%s is a lookalike that was PRESENT on a broken cluster; checking it certifies nothing", lookalike)
		}
	}
}

// prereqFault reports why an entry's message would fail the operator reading it,
// or "" if it would not. Two rules:
//
//   - it must offer something: a real add-on, or a note saying what to expect.
//   - it may only REFUSE if it names a real add-on. Evidence that a consumer
//     breaks is not enough on its own — the only way past a refusal is
//     --skip-preflight, which disables the checks around it too, so an
//     unsatisfiable refusal costs more than it saves.
//
// Written as a function over one entry, not as a loop over the table, so the
// RULE can be tested with entries that break it. No entry is fatal today, so a
// guard that only walks the real table would pass without executing — which is
// precisely the failure this replaced. A check that cannot fail is not a check.
func prereqFault(pr platformPrereq) string {
	_, known := addon.Registry[pr.addon]
	switch {
	case pr.addon == "" && strings.TrimSpace(pr.note) == "":
		return "names no add-on and carries no note, so its message offers the operator nothing"
	case pr.addon != "" && !known:
		return fmt.Sprintf("points at add-on %q, which is not in the catalogue — the message would send an operator to a command that fails", pr.addon)
	case pr.fatal && pr.addon == "":
		// No separate "fatal and the add-on is fake" case: the case above
		// rejects a fake add-on whether the entry refuses or warns, so a
		// fourth branch here would never execute. Checked by removing it --
		// the rule test stayed green, which is what unreachable looks like.
		return "refuses the install and names no add-on — nothing an operator runs would satisfy it"
	}
	return ""
}

// The real table must satisfy the rule.
//
// NO EXEMPTIONS, deliberately. The test this replaced carried one, for
// kserve-runtimes, on the assumption that #107 would land and create that
// add-on. #107 was closed unmerged on 9 September, so the exemption could never
// expire — it only ever watched for that PR merging, never for it being
// abandoned. The single entry the test skipped was the single entry that was
// broken.
func TestEveryPrereqOffersTheOperatorSomethingReal(t *testing.T) {
	for _, pr := range platformPrereqs {
		if fault := prereqFault(pr); fault != "" {
			t.Errorf("%s %s", pr.crd, fault)
		}
	}
}

// And the rule must actually catch the things it exists for. Without this the
// test above passes on a table that happens to have no fatal entry, proving
// only that the loop ran.
func TestThePrereqRuleCatchesABogusRemedy(t *testing.T) {
	const realAddon = "metallb" // in the catalogue; keeps the good cases honest

	bad := []struct {
		why   string
		entry platformPrereq
	}{
		{
			// The bug this whole change exists for.
			why:   "refuses while naming an add-on that does not exist",
			entry: platformPrereq{crd: "x", addon: "kserve-runtimes", fatal: true},
		},
		{
			why:   "warns while naming an add-on that does not exist",
			entry: platformPrereq{crd: "x", addon: "kserve-runtimes"},
		},
		{
			why:   "refuses with no add-on at all, so nothing satisfies it",
			entry: platformPrereq{crd: "x", note: "some explanation", fatal: true},
		},
		{
			why:   "offers neither an add-on nor a note",
			entry: platformPrereq{crd: "x"},
		},
	}
	for _, c := range bad {
		if prereqFault(c.entry) == "" {
			t.Errorf("an entry that %s was accepted", c.why)
		}
	}

	good := []struct {
		why   string
		entry platformPrereq
	}{
		{"warns and names a real add-on", platformPrereq{crd: "x", addon: realAddon}},
		{"refuses and names a real add-on", platformPrereq{crd: "x", addon: realAddon, fatal: true}},
		{"warns with no add-on but a note", platformPrereq{crd: "x", note: "the install stops here"}},
	}
	for _, c := range good {
		if fault := prereqFault(c.entry); fault != "" {
			t.Errorf("an entry that %s was rejected: %s", c.why, fault)
		}
	}
}

// preflightWithNodes runs the real Preflight against a stub kubectl reporting
// the given node rows, and every prerequisite present. Rows are the four
// tab-separated fields the node query emits: name, unschedulable, Ready, taint
// effects.
func preflightWithNodes(t *testing.T, rows ...string) (string, error) {
	t.Helper()
	bin := t.TempDir()
	var nodes strings.Builder
	for _, r := range rows {
		nodes.WriteString(r + `\n`)
	}
	// Every CRD answers present, so the only thing that can fail is the node
	// count -- which is what these tests are about.
	stub := "#!/bin/sh\n" +
		"case \"$1 $2\" in\n" +
		"  'get crd') echo customresourcedefinition.apiextensions.k8s.io/$3 ;;\n" +
		"  'get deploy') echo deployment.apps/cert-manager ;;\n" +
		"  'get sc') echo standard ;;\n" +
		"  'get nodes') printf '" + nodes.String() + "' ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kubeconfig, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	run := runner.New(cfg)
	var out bytes.Buffer
	run.Log = &out
	err := Preflight(cfg, run, kubeconfig, &out)
	return out.String(), err
}

// The shape that produced NGCO-522: one master and two workers is three
// machines, but the master carries the control-plane NoSchedule taint once
// workers exist, so only two can take the database. The install ran to roughly
// 70% before the third replica proved unschedulable.
func TestPreflightRefusesTooFewSchedulableNodesForTheDatabase(t *testing.T) {
	_, err := preflightWithNodes(t,
		`master-1\t\tTrue\tNoSchedule,`,
		`worker-1\t\tTrue\t`,
		`worker-2\t\tTrue\t`,
	)
	if err == nil {
		t.Fatal("preflight passed with 2 schedulable nodes; the database needs 3 and would hang")
	}
	// The ticket asks for both numbers, so an operator does not go and count.
	for _, want := range []string{"needs 3 schedulable", "has 2 of 3"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not say %q:\n%s", want, err)
		}
	}
}

// Three schedulable nodes is the supported shape and must pass.
func TestPreflightAcceptsThreeSchedulableNodes(t *testing.T) {
	if _, err := preflightWithNodes(t,
		`master-1\t\tTrue\t`,
		`master-2\t\tTrue\t`,
		`master-3\t\tTrue\t`,
	); err != nil {
		t.Fatalf("preflight refused a 3-schedulable-node cluster: %v", err)
	}
}

// A single-node cluster is a validated path, but only with a payload built
// single-replica -- and preflight cannot see the payload. One node is an
// unambiguous statement of intent, so it is left alone; refusing it would break
// something that works.
func TestPreflightLeavesASingleNodeClusterAlone(t *testing.T) {
	out, err := preflightWithNodes(t, `only-1\t\tTrue\t`)
	if err != nil {
		t.Fatalf("preflight refused a single-node cluster: %v", err)
	}
	if !strings.Contains(out, "single-node") {
		t.Errorf("the single-node case passed silently; it should say which assumption it made:\n%s", out)
	}
}

// PreferNoSchedule is a soft preference: the scheduler avoids such a node but
// still places pods on it. Reading it as a hard block -- which a substring test
// on the effect string does -- would undercount a healthy cluster and refuse an
// install that would have worked.
func TestPreferNoScheduleStillCountsAsSchedulable(t *testing.T) {
	if blocksScheduling("PreferNoSchedule,") {
		t.Error("PreferNoSchedule was read as blocking; it is a preference, not a bar")
	}
	for _, e := range []string{"NoSchedule,", "NoExecute,", "PreferNoSchedule,NoSchedule,"} {
		if !blocksScheduling(e) {
			t.Errorf("%q should block scheduling", e)
		}
	}
	if blocksScheduling("") {
		t.Error("a node with no taints was read as blocking")
	}
}

// Cordoned and NotReady nodes exist but cannot take the database, so they must
// count towards the total and not towards the schedulable count -- otherwise a
// cluster that looks big enough is refused too late.
func TestNodeCapacityCountsOnlyUsableNodes(t *testing.T) {
	_, err := preflightWithNodes(t,
		`master-1\t\tTrue\t`,
		`worker-1\ttrue\tTrue\t`, // cordoned
		`worker-2\t\tFalse\t`,    // NotReady
		`worker-3\t\tTrue\t`,
	)
	if err == nil {
		t.Fatal("preflight passed with 2 usable nodes out of 4; cordoned and NotReady cannot host the database")
	}
	if !strings.Contains(err.Error(), "has 2 of 4") {
		t.Errorf("the message should distinguish usable from present:\n%s", err)
	}
}

// A count that could not be taken must never read as a pass. Both of these
// cases logged "ok (0 schedulable)" before — a sentence that walks an operator
// straight past the reason their install is about to fail. The schedulable-node
// check above owns the failure; this one just has to stop claiming success.
func TestNodeCapacityNeverReportsOkWithNothingCounted(t *testing.T) {
	for _, tc := range []struct {
		name string
		rows []string
	}{
		{"no nodes returned at all", nil},
		{"one node, cordoned", []string{`only-1\ttrue\tTrue\t`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := preflightWithNodes(t, tc.rows...)
			if err == nil {
				t.Fatal("preflight passed with no usable node")
			}
			for _, line := range strings.Split(out, "\n") {
				if !strings.Contains(line, "node capacity") {
					continue
				}
				if strings.Contains(line, " ok") {
					t.Errorf("reported ok with nothing counted: %s", strings.TrimSpace(line))
				}
				if !strings.Contains(line, "not judged") {
					t.Errorf("should say it could not judge: %s", strings.TrimSpace(line))
				}
			}
		})
	}
}

// A dry run must exercise the command path and assert nothing — the convention
// the check and warn helpers in this file follow and state twice. Taking the
// node count only outside the dry-run branch meant the one command this check
// depends on was never tried until a real cluster was on the other end.
func TestNodeCapacityRunsItsCommandUnderDryRun(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	call := strings.Index(body, "schedulable, total, nerr := nodeCapacity(k)")
	if call < 0 {
		t.Fatal("the node capacity call could not be found; this guard needs updating")
	}
	// The dry-run arm must come AFTER the call, not wrap it.
	dry := strings.Index(body[call:], `case run.DryRun:`)
	if dry < 0 {
		t.Fatal("no dry-run arm follows the node capacity call")
	}
	if strings.Contains(body[:call], "if !run.DryRun {") {
		t.Error("the node count is taken inside a dry-run guard, so a dry run never exercises it")
	}
}
