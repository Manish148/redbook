package deploy

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// fakeKubectlRejectsMissingDashF is a shell snippet prepended to every fake
// kubectl in this file: it reproduces real kubectl's own rejection of a bare
// positional file/URL argument with no preceding -f/--filename ("error:
// Unexpected args: [...]", exit 1, no "status code=4xx" anywhere in the
// message). Without it, these tests can't tell a correct `retry_apply
// --server-side -f <target>` call from the actual production bug found in
// review — `retry_apply --server-side <target>` with -f dropped, which
// fails EVERY call on the upstream/public Calico path (any version without
// an embedded manifest) since real kubectl refuses a bare URL outright.
const fakeKubectlRejectsMissingDashF = `prev=""
bad=""
first=1
for a in "$@"; do
  if [ "$first" = "1" ]; then
    first=0
    prev="$a"
    continue
  fi
  case "$a" in
    -*) ;;
    *)
      case "$prev" in
        -f|--filename) ;;
        *) bad="$a" ;;
      esac
      ;;
  esac
  prev="$a"
done
if [ -n "$bad" ]; then
  echo "error: Unexpected args: [$bad]" >&2
  echo "See 'kubectl apply -h' for help and examples" >&2
  exit 1
fi`

// writeFakeBin writes an executable shell script named name into dir, for
// shadowing a real binary (kubectl, sleep) on PATH during a test.
func writeFakeBin(t *testing.T, dir, name, script string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake %s: %v", name, err)
	}
}

// TestRetryApplyRetriesOn503AndStopsOnA4xx pins retry_apply's ACTUAL
// behavior, not just its presence as generated script text — this
// retry/backoff logic had zero test coverage (found in review). A
// transient failure (e.g. GitHub's 503) must retry and eventually succeed;
// a 4xx must stop after exactly one attempt, since older single-file
// Calico releases legitimately 404 on operator-crds.yaml and retrying that
// would just burn time. A test that only checks the surrounding script's
// TEXT can't see a regression in the retry count, the 4xx short-circuit, or
// the backoff control flow — running it for real, against a fake
// kubectl/sleep, can.
func TestRetryApplyRetriesOn503AndStopsOnA4xx(t *testing.T) {
	t.Run("transient failure retries then succeeds", func(t *testing.T) {
		dir := t.TempDir()
		countFile := filepath.Join(dir, "count")
		// sleep is faked to a no-op so the test doesn't actually wait through
		// retry_apply's real 3s/6s/12s/24s backoff.
		writeFakeBin(t, dir, "sleep", "#!/bin/sh\nexit 0\n")
		writeFakeBin(t, dir, "kubectl", fmt.Sprintf(`#!/bin/sh
%s
n=$(cat %[2]q 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" > %[2]q
if [ "$n" -lt 3 ]; then
  echo "Error: Internal error occurred: status code=503" >&2
  exit 1
fi
echo "applied"
exit 0
`, fakeKubectlRejectsMissingDashF, countFile))

		// -f, not a bare positional: real kubectl rejects the latter outright
		// ("Unexpected args") — found in review, missing here too, which is
		// why this test stayed green against the actual production bug.
		script := fmt.Sprintf("export PATH=%q:$PATH\n%s\nretry_apply --server-side -f foo.yaml; echo RC=$?", dir, retryApplyFn)
		out, _ := runScript(t, script)
		if !strings.Contains(out, "RC=0") {
			t.Fatalf("expected retry_apply to eventually succeed (RC=0), got:\n%s", out)
		}
		got, _ := os.ReadFile(countFile)
		if strings.TrimSpace(string(got)) != "3" {
			t.Errorf("expected exactly 3 kubectl attempts (2 failures + 1 success), got %q; output:\n%s", strings.TrimSpace(string(got)), out)
		}
	})

	t.Run("4xx stops after one attempt", func(t *testing.T) {
		dir := t.TempDir()
		countFile := filepath.Join(dir, "count")
		writeFakeBin(t, dir, "sleep", "#!/bin/sh\nexit 0\n")
		writeFakeBin(t, dir, "kubectl", fmt.Sprintf(`#!/bin/sh
%s
n=$(cat %[2]q 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" > %[2]q
echo "Error: manifests.yaml not found: status code=404" >&2
exit 1
`, fakeKubectlRejectsMissingDashF, countFile))

		script := fmt.Sprintf("export PATH=%q:$PATH\n%s\nretry_apply --server-side -f foo.yaml; echo RC=$?", dir, retryApplyFn)
		out, _ := runScript(t, script)
		if !strings.Contains(out, "RC=1") {
			t.Fatalf("expected retry_apply to fail (RC=1) on a 4xx, got:\n%s", out)
		}
		got, _ := os.ReadFile(countFile)
		if strings.TrimSpace(string(got)) != "1" {
			t.Errorf("expected exactly 1 kubectl attempt (no retry on a 4xx), got %q; output:\n%s", strings.TrimSpace(string(got)), out)
		}
	})
}

// TestRetryApplyRejectsCallWithoutDashF directly pins the production bug
// found in review: retry_apply's own retry/backoff logic was never wrong,
// but BOTH real call sites (cniCalico's GitHub-fallback path) invoked it as
// `retry_apply --server-side <url>` — a bare positional with no -f. Real
// kubectl refuses that outright ("Unexpected args"), and since that message
// never contains "status code=4xx", retry_apply doesn't short-circuit on it
// either — it burns all 5 attempts (3+6+12+24s backoff) and then fails.
// That made the upstream/public Calico path (any version without an
// embedded manifest — everything except v3.29.1/v3.30.5/v3.30.6) install
// slower AND still ultimately fail: the exact path this feature exists to
// make more reliable. This test proves the fake actually enforces the
// invariant the two subtests above rely on (they'd have stayed green
// against the real bug otherwise, since the original fakes never looked at
// their arguments at all).
func TestRetryApplyRejectsCallWithoutDashF(t *testing.T) {
	dir := t.TempDir()
	writeFakeBin(t, dir, "sleep", "#!/bin/sh\nexit 0\n")
	writeFakeBin(t, dir, "kubectl", "#!/bin/sh\n"+fakeKubectlRejectsMissingDashF+"\necho applied\nexit 0\n")

	// The buggy, pre-fix call shape: no -f before the target.
	script := fmt.Sprintf("export PATH=%q:$PATH\n%s\nretry_apply --server-side foo.yaml 2>&1; echo RC=$?", dir, retryApplyFn)
	out, _ := runScript(t, script)
	if !strings.Contains(out, "RC=1") {
		t.Fatalf("expected the fake to reject a bare positional (no -f) as real kubectl does, got:\n%s", out)
	}
	if strings.Contains(out, "status code=4") {
		t.Fatalf("this fake's rejection message must NOT contain status code=4xx — that's the whole reason the real bug's 4xx short-circuit never fired, got:\n%s", out)
	}

	// The fixed call shape must be accepted.
	script = fmt.Sprintf("export PATH=%q:$PATH\n%s\nretry_apply --server-side -f foo.yaml 2>&1; echo RC=$?", dir, retryApplyFn)
	out, _ = runScript(t, script)
	if !strings.Contains(out, "RC=0") {
		t.Fatalf("expected the fixed call shape (-f before the target) to succeed, got:\n%s", out)
	}
}

// TestCniCalicoGitHubFallbackUsesDashF runs the REAL production code path
// (cniCalico's upstream/public branch, for a Calico version with no
// embedded manifest) under --dry-run and inspects the actual generated
// script — not a hand-written example of what it's supposed to look like.
// This is the test that would have caught the bug directly: both
// retry_apply invocations must pass -f immediately before the manifest
// URL, the flag real kubectl requires to accept a URL/file argument at all.
func TestCniCalicoGitHubFallbackUsesDashF(t *testing.T) {
	var buf bytes.Buffer
	run := runner.New(&model.Config{DryRun: true})
	run.Log = &buf
	d := &Deployer{
		Cfg: &model.Config{
			Masters: []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
			// No Registry configured -> the upstream/public (non-CKP) path.
			// v3.28.0 has no embedded manifest (only v3.29.1/v3.30.5/v3.30.6
			// do), forcing the GitHub-fallback branch this bug lives in.
			CalicoVersion:       "v3.28.0",
			CalicoEncapsulation: "VXLAN",
			PodCIDR:             "10.244.0.0/16",
		},
		Run: run,
		Log: &buf,
	}
	if err := d.cniCalico(); err != nil {
		t.Fatalf("cniCalico: %v\ntrace:\n%s", err, buf.String())
	}
	// The trace shows the script already wrapped in `sudo bash -c '...'`, which
	// rewrites every inner quote as `'\''`. Undo that before matching, or a
	// correctly quoted argument never compares equal to itself.
	out := strings.ReplaceAll(buf.String(), `'\''`, "'")
	base := "https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests"
	// The URL is shell-QUOTED now, because calico_version is operator input and
	// this runs as root on the node. That does not weaken what this test is for:
	// the point is that `-f` is present rather than a bare positional URL, which
	// real kubectl rejects. Pinning the quoted form keeps both properties.
	for _, want := range []string{
		"retry_apply --server-side -f " + shq(base+"/operator-crds.yaml"),
		"retry_apply --server-side -f " + shq(base+"/tigera-operator.yaml"),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected the traced script to contain %q (real kubectl rejects a bare positional URL with no -f), got:\n%s", want, out)
		}
	}
}

// TestCniCalicoEmbeddedManifestCleansUpUpload pins the fix for a real gap
// (found in review): the embedded-manifest branch (the case an operator
// pinned to v3.29.1/v3.30.5/v3.30.6 actually hits) uploaded the manifest to
// a fixed, predictable /tmp path and never removed it — 2.5MB of residue
// left behind, as root, on every single deploy. It must both apply with -f
// (same real-kubectl requirement as the GitHub-fallback branch) and clean up
// after itself.
func TestCniCalicoEmbeddedManifestCleansUpUpload(t *testing.T) {
	var buf bytes.Buffer
	run := runner.New(&model.Config{DryRun: true})
	run.Log = &buf
	d := &Deployer{
		Cfg: &model.Config{
			Masters:             []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
			CalicoVersion:       "v3.30.6", // has an embedded manifest
			CalicoEncapsulation: "VXLAN",
			PodCIDR:             "10.244.0.0/16",
		},
		Run: run,
		Log: &buf,
	}
	if err := d.cniCalico(); err != nil {
		t.Fatalf("cniCalico: %v\ntrace:\n%s", err, buf.String())
	}
	out := buf.String()
	const dst = "/tmp/ckp-tigera-operator.yaml"
	if !strings.Contains(out, "kubectl apply --server-side -f "+dst) {
		t.Errorf("expected the embedded-manifest apply to use -f, got:\n%s", out)
	}
	if !strings.Contains(out, "rm -f "+dst) {
		t.Errorf("expected the uploaded manifest to be cleaned up after use (rm -f %s), got:\n%s", dst, out)
	}
}
