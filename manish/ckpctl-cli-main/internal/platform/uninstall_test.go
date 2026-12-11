package platform

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// localKubectx builds a kubectx in local (kubeconfig) mode, which runs its
// commands through `bash -c` on this machine. That makes every shell pipeline in
// this file testable for real against a fake kubectl on PATH, rather than by
// scanning the generated text — the weakness that let the bugs below survive.
func localKubectx(t *testing.T, kubectlScript string) kubectx {
	t.Helper()
	dir := t.TempDir()
	kcfg := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(kcfg, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(kubectlScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	k, err := newKubectx(&model.Config{}, runner.New(&model.Config{}), kcfg)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

const kubectlOK = "#!/bin/sh\nexit 0\n"

// TestRemainingCRsDoesNotReportZeroWhenTheQueryFailed is the important one. A
// failed query used to return (0, nil), which waitForFinalizers read as "all
// released" — so an ssh drop or an expired credential mid-teardown produced a
// clean bill of health for a cluster nobody had looked at.
func TestRemainingCRsDoesNotReportZeroWhenTheQueryFailed(t *testing.T) {
	k := localKubectx(t, "#!/bin/sh\necho 'error: connection refused' >&2\nexit 1\n")
	n, err := remainingCRs(k, []string{"clusterhealths.ckp.coredge.io"})
	if err == nil {
		t.Fatalf("a failed query returned no error (count=%d) — that reads as 'nothing left to finalize'", n)
	}
	if !strings.Contains(err.Error(), "cannot tell") {
		t.Errorf("error should say we do not know, got: %v", err)
	}
}

// TestRemainingCRsCountsTerminatingResources: the legitimate non-zero case must
// still work, or the fix above would just break waiting altogether.
func TestRemainingCRsCountsTerminatingResources(t *testing.T) {
	k := localKubectx(t, "#!/bin/sh\nprintf 'x\\nx\\nx\\n'\n")
	n, err := remainingCRs(k, []string{"a.ckp.coredge.io"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != 3 {
		t.Errorf("count = %d, want 3", n)
	}
}

// TestRemainingCRsZeroIsNotAnError: `grep -c` exits 1 on no matches, which is
// exactly why the original had `|| true`. Zero must stay a clean zero.
func TestRemainingCRsZeroIsNotAnError(t *testing.T) {
	k := localKubectx(t, kubectlOK)
	n, err := remainingCRs(k, []string{"a.ckp.coredge.io"})
	if err != nil {
		t.Fatalf("no terminating resources should not be an error: %v", err)
	}
	if n != 0 {
		t.Errorf("count = %d, want 0", n)
	}
}

// TestWaitForFinalizersDoesNotAnnounceSuccessOnFailure pins the second half of
// the same bug: the old code logged "all platform resources released their
// finalizers" whenever left == 0, and the error path returned (0, err) — so it
// printed the all-clear and then returned the failure.
func TestWaitForFinalizersDoesNotAnnounceSuccessOnFailure(t *testing.T) {
	k := localKubectx(t, "#!/bin/sh\necho boom >&2\nexit 1\n")
	var log bytes.Buffer
	err := waitForFinalizers(k, []string{"a.ckp.coredge.io"},
		UninstallOptions{Log: &log, FinalizerTimeout: time.Second})
	if err == nil {
		t.Fatal("a failed finalizer query was reported as success")
	}
	if strings.Contains(log.String(), "released their finalizers") {
		t.Errorf("announced the all-clear despite failing:\n%s", log.String())
	}
}

// TestWaitForFinalizersReportsSuccessWhenActuallyDone keeps the positive path
// honest, so the check above cannot be satisfied by never succeeding.
func TestWaitForFinalizersReportsSuccessWhenActuallyDone(t *testing.T) {
	k := localKubectx(t, kubectlOK)
	var log bytes.Buffer
	if err := waitForFinalizers(k, []string{"a.ckp.coredge.io"},
		UninstallOptions{Log: &log, FinalizerTimeout: time.Second}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(log.String(), "released their finalizers") {
		t.Errorf("did not report the all-clear when nothing was terminating:\n%s", log.String())
	}
}

// TestSurveyFailsWhenADiscoveryQueryFails: the namespace canary only proves the
// FIRST call worked. A later CRD or RBAC lookup that failed used to return nil,
// which is indistinguishable from "there are none" — so the confirmation prompt
// understated what uninstall was about to delete and the operator approved a
// plan built from a query that never ran.
func TestSurveyFailsWhenADiscoveryQueryFails(t *testing.T) {
	// Canary (`kubectl get ns -o name`, no -l) succeeds; every labelled or crd
	// lookup after it fails — the real shape of a credential losing access, or
	// an API that goes away mid-survey.
	k := localKubectx(t, `#!/bin/sh
case "$*" in
  *" -l "*|*crd*|*clusterrole*) echo "error: forbidden" >&2; exit 1 ;;
esac
echo namespace/default
`)
	if _, err := survey(k); err == nil {
		t.Fatal("survey succeeded while its discovery queries were failing")
	}
}

// TestSurveySucceedsWhenEverythingAnswers: guards against the check above being
// satisfied by a survey that can never succeed.
func TestSurveySucceedsWhenEverythingAnswers(t *testing.T) {
	k := localKubectx(t, `#!/bin/sh
case "$*" in
  *crd*)          echo "customresourcedefinition.apiextensions.k8s.io/clusterhealths.ckp.coredge.io" ;;
  *clusterrole*)  echo "clusterrole/ckp-operator" ;;
  *" -l "*)       echo namespace/ckp-system ;;
  *)              echo namespace/default ;;
esac
`)
	p, err := survey(k)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(p.namespaces) == 0 {
		t.Error("survey returned no namespaces despite kubectl answering")
	}
}

var _ io.Writer = (*bytes.Buffer)(nil)

// TestStripFinalizersReportsFailure runs the generated shell for real, against a
// stub kubectl, because the bug it replaces was entirely in the shell's exit
// status — unreadable from the Go side.
//
// The old loop ended every patch with `|| true` and hid the listing behind
// `2>/dev/null`, so it exited 0 no matter what. --force-finalizers could strip
// nothing at all and uninstall still reported a clean teardown, leaving the
// namespaces Terminating with nothing explaining why.
//
// The distinction that has to hold: RBAC refusing a patch is a failure, an
// object that vanished between the list and the patch is not.
func TestStripFinalizersReportsFailure(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	const crd = "virtualmachines.compute.ckp.coredge.io"
	for _, tc := range []struct {
		name       string
		get, patch string
		wantFail   bool
	}{
		{"every patch forbidden by RBAC", `printf "ns1/vm1\nns2/vm2\n"`,
			`echo "Error from server (Forbidden)" >&2; exit 1`, true},
		{"one patch of two forbidden", `printf "ns1/vm1\nns2/vm2\n"`,
			`[ "$3" = vm2 ] && { echo Forbidden >&2; exit 1; }; exit 0`, true},
		{"the listing itself fails", `echo "the server could not find the requested resource" >&2; exit 1`,
			`exit 0`, true},
		// Not a failure: this loop exists to clear objects that are going away,
		// so one going away on its own is the outcome it wants.
		{"object vanished between list and patch", `printf "ns1/vm1\n"`,
			`echo "Error from server (NotFound): \"vm1\" not found" >&2; exit 1`, false},
		{"all stripped, namespaced and cluster-scoped", `printf "ns1/vm1\n/cluster1\n"`, `exit 0`, false},
		{"nothing to strip", `printf ""`, `exit 0`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			stub := "#!/bin/sh\ncase \"$1\" in\n  get) " + tc.get + " ;;\n  patch) " + tc.patch + " ;;\nesac\n"
			if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(stub), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-c", stripFinalizersCommand(crd))
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			err := cmd.Run()
			if tc.wantFail && err == nil {
				t.Error("the strip loop reported success — uninstall would report a clean teardown " +
					"with finalizers still in place")
			}
			if !tc.wantFail && err != nil {
				t.Errorf("the strip loop failed on a case that is not a failure: %v", err)
			}
		})
	}
}

// surveyKubectl answers the five lookups survey makes. failing names the one
// that should fail, or "" for a healthy cluster.
func surveyKubectl(failing string) string {
	fail := "echo 'error: forbidden' >&2; exit 1"
	rbacPartOf, rbacManagedBy, crd := "echo clusterrole/ckp-viewer", ":", `printf '%s\n%s\n' \
		customresourcedefinition.apiextensions.k8s.io/virtualmachines.compute.ckp.coredge.io \
		customresourcedefinition.apiextensions.k8s.io/certificates.cert-manager.io`
	switch failing {
	case "rbac-managed-by":
		rbacManagedBy = fail
	case "crd":
		crd = fail
	}
	return `#!/bin/sh
case "$*" in
  "get ns -o name")                                                  echo namespace/default ;;
  *"get ns -l"*)                                                     : ;;
  *"get crd"*)                                                       ` + crd + ` ;;
  *"clusterrole,clusterrolebinding -l ckp.coredge.io/managed-by"*)    ` + rbacManagedBy + ` ;;
  *"clusterrole,clusterrolebinding"*)                                 ` + rbacPartOf + ` ;;
esac
exit 0
`
}

// TestSurveySucceedsOnAClusterWithNothingLeft: an already-uninstalled cluster is
// the case uninstall most needs to handle gracefully, and it used to be the case
// that errored.
//
// The CRD lookup was `kubectl get crd | sed | grep '<suffix>$'`, and a pipeline
// reports its LAST command's status — grep, which exits 1 when nothing matches.
// So a perfectly good query on a clean cluster looked like a failed one.
func TestSurveySucceedsOnAClusterWithNothingLeft(t *testing.T) {
	k := localKubectx(t, `#!/bin/sh
case "$*" in
  "get ns -o name") echo namespace/default ;;
  *"get crd"*)      echo customresourcedefinition.apiextensions.k8s.io/certificates.cert-manager.io ;;
esac
exit 0
`)
	p, err := survey(k)
	if err != nil {
		t.Fatalf("survey failed on a cluster with no Cloud Orbiter left: %v", err)
	}
	if !p.empty() {
		t.Errorf("expected an empty plan, got %+v", p)
	}
}

// TestSurveyReportsTheBareCRDName guards a trap in the fix for the above. Each
// name in the plan is used as the resource TYPE in `kubectl delete <crd> --all
// -A`, so leaving the customresourcedefinition.apiextensions.k8s.io/ prefix on —
// which is what `-o name` returns, and what the removed sed used to strip —
// would delete the definitions themselves rather than the objects inside them,
// silently destroying every tenant's data instead of the platform's.
func TestSurveyReportsTheBareCRDName(t *testing.T) {
	p, err := survey(localKubectx(t, surveyKubectl("")))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.crds) != 1 || p.crds[0] != "virtualmachines.compute.ckp.coredge.io" {
		t.Fatalf("want the bare platform CRD name, got %q", p.crds)
	}
}

// TestSurveyFailsWhenAnyLookupFails: every discovery must either answer or fail
// the survey, because the plan it builds is what the operator approves.
//
// The cluster-RBAC lookup was `{ kubectl …; kubectl …; } | sort -u`, which
// reported sort's status — so the first command could fail while the second
// succeeded and the plan silently omitted everything the failed selector would
// have found.
func TestSurveyFailsWhenAnyLookupFails(t *testing.T) {
	for _, failing := range []string{"crd", "rbac-managed-by"} {
		t.Run(failing, func(t *testing.T) {
			if _, err := survey(localKubectx(t, surveyKubectl(failing))); err == nil {
				t.Error("survey reported a plan built from a lookup that failed — the operator " +
					"would approve a teardown that understates what it deletes")
			}
		})
	}
}

// TestStagedFilesAreRemovedEvenInDryRun.
//
// stage() writes a real file, and cleanup was a shell `rm -f` appended to the
// command. Under --dry-run the command is printed and never executed, so the rm
// never ran — and a dry run, the one mode that promises to change nothing, left
// six files behind including the registry credential with the password in plain
// text and the admin seed. Found in review.
func TestStagedFilesAreRemovedEvenInDryRun(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir) // os.CreateTemp("") honours this
	kcfg := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(kcfg, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	run := runner.New(cfg)
	run.DryRun = true
	k, err := newKubectx(cfg, run, kcfg)
	if err != nil {
		t.Fatal(err)
	}

	secret := []byte(`{"auths":{"reg":{"password":"SuperSecret123!"}}}`)
	p, err := k.stage(secret, "registry-credential")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("stage did not create the file it returned: %v", err)
	}

	k.cleanupStaged()

	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Errorf("a --dry-run left a staged credential on disk at %s — the one mode that "+
			"promises to change nothing wrote the registry password to a file and kept it", p)
	}
}

// TestUninstallDeletesTheCRDsItSurveyed: the last pipeline that could not report
// failure.
//
// It was `kubectl get crd | grep '<suffix>$' | xargs -r kubectl delete`. Without
// pipefail a failed `kubectl get crd` yields no input, `xargs -r` runs nothing
// and exits 0 — so uninstall went on to delete the cluster RBAC and reported a
// completed teardown without knowing whether one CRD had gone. The survey
// already produced that list, from a query whose status WAS checked.
func TestUninstallDeletesTheCRDsItSurveyed(t *testing.T) {
	src, err := os.ReadFile("uninstall.go")
	if err != nil {
		t.Fatal(err)
	}
	// Comments only, or the comment explaining the removed pipeline matches
	// itself — the same trap that made an earlier test in this package pass
	// against its own prose rather than the code.
	body := stripGoComments(string(src))
	if strings.Contains(body, "xargs") {
		t.Error("uninstall still pipes into xargs, which exits 0 when its input command failed")
	}
	fn := body[strings.Index(body, "func Uninstall("):]
	if end := strings.Index(fn, "\nfunc "); end > 0 {
		fn = fn[:end]
	}
	if !strings.Contains(fn, "range plan.crds") {
		t.Error("the CRD step must delete the names the survey found and checked, " +
			"not re-query the cluster with a pipeline that cannot fail")
	}
	if !strings.Contains(fn, "kubectl delete crd %s") {
		t.Error("each CRD must be deleted by name, so each delete's exit status is checked")
	}
}

// TestTrustRootInstallReportsItsOwnFailure.
//
// The command was `kubectl create … | kubectl apply …; rm -f x`. A trailing
// `rm` decides the exit status and all but always succeeds, and without
// pipefail a failed `create` is hidden whenever the `apply` after it exits 0. So
// the trust root could fail to install while this reported success — and the
// next step restarts PVO to re-read a ConfigMap that was never written, leaving
// the payload's key absent and the failure to surface later inside a runlevel.
//
// applyManifest, a few lines away in the same file, already had the right shape.
// Found in review.
func TestTrustRootInstallReportsItsOwnFailure(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	fn := body[strings.Index(body, "func seedTrustRoot"):]
	if end := strings.Index(fn, "\nfunc restartPVOForTrustRoot"); end > 0 {
		fn = fn[:end]
	}
	if !strings.Contains(fn, "pipefail") {
		t.Error("the trust-root pipeline runs without pipefail, so a failed create is hidden " +
			"whenever the apply after it succeeds")
	}
	if !strings.Contains(fn, "rc=$?") || !strings.Contains(fn, "exit $rc") {
		t.Error("the trust-root command ends with rm, so its exit status is rm's and the install " +
			"reports success whether or not the ConfigMap was written")
	}
}

// TestStagedPathsAreQuoted: the staged path comes from os.CreateTemp in
// kubeconfig mode, which honours TMPDIR. A TMPDIR containing a space split these
// commands into arguments never meant to be separate — including the rm, which
// then named several unintended paths. adminseed.go quoted it; the other two
// call sites did not, in a package whose stated rule is to validate AND quote so
// a new call site cannot reintroduce a hole. Found in review.
func TestStagedPathsAreQuoted(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := stripGoComments(string(src))
	for _, fn := range []string{"func seedTrustRoot", "func applyManifest"} {
		at := strings.Index(body, fn)
		if at < 0 {
			t.Errorf("%s not found", fn)
			continue
		}
		chunk := body[at:]
		if end := strings.Index(chunk[10:], "\nfunc "); end > 0 {
			chunk = chunk[:end+10]
		}
		// Every interpolation of the staged path must go through shellQuote.
		if strings.Contains(chunk, "remote)") && !strings.Contains(chunk, "shellQuote(remote)") {
			t.Errorf("%s interpolates the staged path unquoted", fn)
		}
	}
}

// TestNothingRecommendsDryRunAsTheUninstallPreview.
//
// --dry-run surveys nothing: survey() returns an unknown plan, so it prints only
// the selectors it WOULD have searched. The real preview is running uninstall
// with neither --yes nor --dry-run, which surveys live, prints the actual
// objects and then refuses.
//
// This scans EVERY Go file rather than one, because the first version of this
// test looked only at uninstall.go and passed while `ckpctl platform --help`
// went on giving the exact advice the change existed to remove. Two of the three
// places were fixed and the test certified it done. Found in review.
func TestNothingRecommendsDryRunAsTheUninstallPreview(t *testing.T) {
	root := ".."
	if _, err := os.Stat("../../cmd"); err == nil {
		root = "../.."
	}
	var offenders []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		for _, line := range strings.Split(stripGoComments(string(b)), "\n") {
			l := strings.ToLower(line)
			// Only the recommendation shape: "--dry-run" in the same breath as
			// seeing/previewing a plan. Mentioning the flag is fine.
			if strings.Contains(l, "--dry-run") &&
				(strings.Contains(l, "see the plan") || strings.Contains(l, "see the full plan") ||
					strings.Contains(l, "to preview")) {
				offenders = append(offenders, path+": "+strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(offenders) > 0 {
		t.Errorf("these tell the operator to use --dry-run to see an uninstall plan, which "+
			"surveys nothing and shows less than running without --yes:\n  %s",
			strings.Join(offenders, "\n  "))
	}
}
