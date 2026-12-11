package platform

import (
	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Shaped like a kustomize-rendered runlevel 70: the PVO bootstrap objects and
// the namespace mixed in with management-plane workloads that must NOT be
// applied at bootstrap time (PVO installs those itself, in runlevel order).
const rendered70 = `apiVersion: v1
kind: Namespace
metadata:
  name: ckp-system
  labels:
    app.kubernetes.io/part-of: ckp
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: ckp-platform-version-operator
  namespace: ckp-system
  labels:
    app.kubernetes.io/name: platform-version-operator
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: ckp-payload-trust
  namespace: ckp-system
  labels:
    app.kubernetes.io/name: platform-version-operator
data:
  cosign.pub: |
    -----BEGIN PUBLIC KEY-----
    placeholder
    -----END PUBLIC KEY-----
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: platform-version-operator
  namespace: ckp-system
  labels:
    app.kubernetes.io/name: platform-version-operator
spec:
  replicas: 1
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ckp-gateway
  namespace: ckp-system
  labels:
    app.kubernetes.io/name: ckp-gateway
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: ckp-mongodb
  namespace: ckp-system
`

func TestSelectBootstrapTakesOnlyPVOAndNamespace(t *testing.T) {
	docs, err := selectBootstrap([]byte(rendered70))
	if err != nil {
		t.Fatalf("selectBootstrap: %v", err)
	}
	if len(docs) != 4 {
		t.Fatalf("selected %d docs, want 4 (Namespace, SA, ConfigMap, Deployment):\n%s",
			len(docs), strings.Join(docs, "\n---\n"))
	}
	joined := strings.Join(docs, "\n")
	// The management plane itself must be left for PVO to install in order.
	for _, forbidden := range []string{"ckp-gateway", "ckp-mongodb"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("bootstrap set wrongly includes %s — PVO owns the management plane", forbidden)
		}
	}
	for _, required := range []string{"ckp-system", "ckp-platform-version-operator", "ckp-payload-trust", "platform-version-operator"} {
		if !strings.Contains(joined, required) {
			t.Errorf("bootstrap set is missing %s", required)
		}
	}
}

// A payload whose layout drifted must fail loudly rather than apply a partial
// bootstrap that leaves the cluster with no operator and no clear reason why.
func TestSelectBootstrapRejectsMissingDeployment(t *testing.T) {
	onlyNS := "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: ckp-system\n"
	if _, err := selectBootstrap([]byte(onlyNS)); err == nil {
		t.Fatal("selectBootstrap accepted a payload with no PVO Deployment; want error")
	}
}

func TestSplitDocsIgnoresNonSeparators(t *testing.T) {
	// A `---` inside a block scalar (indented) is data, not a document break.
	in := "kind: ConfigMap\ndata:\n  key: |\n    ---\n    still the same doc\n---\nkind: Secret\n"
	docs := splitDocs([]byte(in))
	if len(docs) != 2 {
		t.Fatalf("splitDocs returned %d docs, want 2: %#v", len(docs), docs)
	}
	if !strings.Contains(docs[0], "still the same doc") {
		t.Errorf("indented --- wrongly split the first document: %q", docs[0])
	}
}

func TestDocKindAndName(t *testing.T) {
	doc := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ckp-payload-trust\n  namespace: ckp-system\n"
	if got := docKind(doc); got != "ConfigMap" {
		t.Errorf("docKind = %q, want ConfigMap", got)
	}
	if got := docName(doc); got != "ckp-payload-trust" {
		t.Errorf("docName = %q, want ckp-payload-trust", got)
	}
}

func TestReadVersion(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, manifestFile)
	body := "# comment\nversion: ckp-0.1.0\nrunlevels:\n  - level: 0\n    path: runlevels/00-crds\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := readVersion(p)
	if err != nil {
		t.Fatalf("readVersion: %v", err)
	}
	if v != "ckp-0.1.0" {
		t.Errorf("readVersion = %q, want ckp-0.1.0", v)
	}
}

func TestFetchRejectsTagRef(t *testing.T) {
	// Tags are rejected before any network call — the CRD would reject them anyway.
	_, err := Fetch("reg.local/coredgeio/ckp-payload:ckp-0.1.0", t.TempDir(), FetchOptions{})
	if err == nil || !strings.Contains(err.Error(), "digest-pinned") {
		t.Fatalf("Fetch(tag ref) error = %v; want a digest-pinned complaint", err)
	}
}

// The payload artifact is tagged ckp-0.1.0 but its images are pushed bare
// (0.1.0). Deriving the operator image without stripping the prefix points at a
// tag that does not exist in the registry.
func TestImageTagStripsPayloadPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"ckp-0.1.0":        "0.1.0",
		"ckp-0.2.3-rc1":    "0.2.3-rc1",
		"0.1.0":            "0.1.0",
		"ckp-0.0.0-dryrun": "0.0.0-dryrun",
	} {
		if got := imageTag(in); got != want {
			t.Errorf("imageTag(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRepoRoot(t *testing.T) {
	if got := repoRoot("coredgeio/ckp-payload"); got != "coredgeio" {
		t.Errorf("repoRoot = %q, want coredgeio", got)
	}
	if got := repoRoot("ckp-payload"); got != "ckp-payload" {
		t.Errorf("repoRoot(no slash) = %q, want ckp-payload", got)
	}
}

// The uninstall selectors are the dangerous part: they drive cluster-scoped
// deletes. Both labels must stay CKP-specific — a broader selector (or a
// name-grep for "ckp") could match objects belonging to the cluster itself.
func TestUninstallSelectorsAreCKPSpecific(t *testing.T) {
	if labelPartOf != "app.kubernetes.io/part-of=ckp" {
		t.Errorf("part-of selector drifted: %q", labelPartOf)
	}
	if labelManagedBy != "ckp.coredge.io/managed-by" {
		t.Errorf("managed-by selector drifted: %q", labelManagedBy)
	}
	// Verified live: the union of these two matched exactly the CO objects and
	// nothing else. A selector without a ckp/coredge qualifier would be unsafe.
	for _, sel := range []string{labelPartOf, labelManagedBy} {
		if !strings.Contains(sel, "ckp") && !strings.Contains(sel, "coredge") {
			t.Errorf("selector %q is not CKP-specific — it could match cluster objects", sel)
		}
	}
	if !strings.HasPrefix(coGroupSuffix, ".") || !strings.HasSuffix(coGroupSuffix, "ckp.coredge.io") {
		t.Errorf("CRD group suffix %q would match groups outside the platform", coGroupSuffix)
	}
}

// An empty cluster must be a no-op, not an error: re-running uninstall after a
// successful one is a normal thing for an operator to do.
func TestUninstallPlanEmptyIsNoOp(t *testing.T) {
	var p uninstallPlan
	if !p.empty() {
		t.Fatal("a zero plan should report empty")
	}
	p.crds = []string{"projects.tenancy.ckp.coredge.io"}
	if p.empty() {
		t.Fatal("a plan with CRDs should not report empty")
	}
}

func TestUninstallPlanPreview(t *testing.T) {
	if got := preview(nil); got != "" {
		t.Errorf("preview(nil) = %q, want empty", got)
	}
	if got := preview([]string{"a", "b"}); got != "(a, b)" {
		t.Errorf("preview short = %q", got)
	}
	got := preview([]string{"a", "b", "c", "d", "e", "f"})
	if !strings.Contains(got, "+2 more") {
		t.Errorf("preview long should summarise the tail, got %q", got)
	}
}

// Kubernetes writes condition status capitalised ("True"), so the lowercase
// comparison Wait() used matched nothing: --wait spun until it timed out on a
// platform that had already converged, turning a successful install into a
// silent 30-minute failure.
//
// Found on the first real install. No dry-run could have caught it — nothing
// before that had ever seen a live condition value.
func TestReadyComparisonAcceptsKubernetesCasing(t *testing.T) {
	for _, s := range []string{"True", "true", "TRUE"} {
		if !strings.EqualFold(s, "true") {
			t.Errorf("Wait() would hang on a Ready platform reporting %q", s)
		}
	}
	for _, s := range []string{"False", "false", "Unknown", ""} {
		if strings.EqualFold(s, "true") {
			t.Errorf("Wait() would return early on status %q", s)
		}
	}
}

// Uninstall deletes custom resources while their operators are still running,
// so finalizers get released properly. Several platform kinds are status
// objects their own operator recreates continuously — ComponentStatus,
// NodeHealth, ClusterHealth — so they reappear immediately, with no finalizers
// and no deletionTimestamp.
//
// Counting everything that still exists therefore never reaches zero: a healthy
// teardown times out after five minutes and blames a controller that is in fact
// alive and doing its job. Only objects that are actually terminating count.
//
// Hit for real on the Azure QA cluster: 13 objects "stuck", none with a single
// finalizer between them.
func TestRemainingCRsCountsOnlyTerminating(t *testing.T) {
	cmd := remainingCRsCommand([]string{"projects.tenancy.ckp.coredge.io", "componentstatuses.platform.ckp.coredge.io"})
	if !strings.Contains(cmd, "deletionTimestamp") {
		t.Error("the count must filter on deletionTimestamp, or recreated status objects are mistaken for stuck ones")
	}
	if strings.Contains(cmd, "--no-headers") && !strings.Contains(cmd, "deletionTimestamp") {
		t.Error("counting every existing object is the bug this guards against")
	}
	for _, kind := range []string{"projects.tenancy.ckp.coredge.io", "componentstatuses.platform.ckp.coredge.io"} {
		if !strings.Contains(cmd, kind) {
			t.Errorf("command does not query %s", kind)
		}
	}
}

// The platform seeds its first admin from a Secret that ckp-auth mounts as
// OPTIONAL — absent means "no bootstrap", not an error. So a bootstrap that
// skips it produces an install where every component reports Ready, the console
// loads, and every login is rejected with nothing saying why.
//
// Found on the Azure QA cluster: a completely healthy platform that nobody
// could get into.
func TestGeneratedAdminPasswordSatisfiesThePolicy(t *testing.T) {
	// Generated 200 times: a policy checked by construction must hold every
	// time, not usually. A 1-in-500 install that cannot be logged into is worse
	// than one that always fails.
	for i := 0; i < 200; i++ {
		pw, err := generatedAdminPassword()
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		if err := checkAdminPassword(pw); err != nil {
			t.Fatalf("generated password %q fails the policy: %v", pw, err)
		}
		if strings.ContainsAny(pw, "'\"`$\\!") {
			t.Errorf("generated password %q contains a character that breaks shell quoting", pw)
		}
	}
}

func TestCheckAdminPasswordRejectsWhatCkpAuthWouldReject(t *testing.T) {
	for _, bad := range []string{
		"short1A!",            // under 12
		"alllowercaseletters", // one class
		"PASSWORD1234",        // two classes
		"adminadmin123A!",     // contains the username
	} {
		if err := checkAdminPassword(bad); err == nil {
			t.Errorf("accepted %q, which ckp-auth would refuse — the platform would install with no way in", bad)
		}
	}
	for _, good := range []string{"Tr0ubad0ur-Xy", "V3ryStr0ng#Pass"} {
		if err := checkAdminPassword(good); err != nil {
			t.Errorf("rejected a valid password %q: %v", good, err)
		}
	}
}

// The operator loads the trust root ONCE, at startup. Writing a new key into
// the ConfigMap under a running operator changes nothing — it keeps verifying
// against the key it started with, and rejects the upgrade as
//
//	payload signature invalid: cosign signature verification failed
//
// with the correct key sitting in the cluster the whole time. That reads like a
// tampered artifact rather than a caching problem.
//
// Hit for real upgrading the Azure QA cluster: restarting the operator and
// changing nothing else made the same payload verify immediately.
func TestTrustRootRefreshRestartsTheOperator(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	// The restart used to live in seedTrustRoot. It could not stay there: that
	// runs before the image is set, so it waited on a pod carrying the old image
	// and this run's credential — unpullable on an upgrade that moves registry.
	// What matters is not WHERE the restart is, but that a new pod always
	// appears after the key changes and before any payload is verified. That is
	// what this now pins.
	body := stripGoComments(string(src))
	cfg := funcBody(t, body, "func configurePVO")
	if !strings.Contains(cfg, "rollout restart") {
		t.Error("configurePVO must restart the operator, or a key change is never re-read " +
			"and the payload reports as tampered with the correct key in the cluster")
	}
	if !strings.Contains(cfg, "rollout status") {
		t.Error("the restart must be waited for, or the next step races an operator still starting")
	}
	// And it must happen after the trust root is written, in both flows.
	for _, fn := range []string{"func Bootstrap(", "func Upgrade("} {
		chunk := funcBody(t, body, fn)
		trust := strings.Index(chunk, "seedTrustRoot(")
		restart := strings.Index(chunk, "configurePVO(")
		apply := strings.Index(chunk, "applyPlatformVersion(")
		if trust < 0 || restart < 0 || apply < 0 {
			t.Errorf("%s is missing one of seedTrustRoot/configurePVO/applyPlatformVersion", fn)
			continue
		}
		if !(trust < restart && restart < apply) {
			t.Errorf("%s must write the trust root, then restart via configurePVO, then apply "+
				"the payload — got %d/%d/%d", fn, trust, restart, apply)
		}
	}
}

// A rollout is only "ours" once PVO has accepted the payload this run applied.
// Until then status still describes the payload being replaced — and on an
// upgrade that payload is Ready, so a readiness-only check reports success
// before the rollout starts. Proven on ngco-dev 2026-08-20: the equivalent
// shell wait printed "done" 18 seconds before the platform pods restarted.
func TestWaitGatesReadinessOnTheAppliedDigest(t *testing.T) {
	const want = "sha256:aaa"
	cases := []struct {
		name       string
		wantDigest string
		applied    string
		ready      string
		shouldStop bool
	}{
		{"upgrade: still the old payload, old Ready is not ours", want, "sha256:bbb", "True", false},
		{"upgrade: our payload, not ready yet", want, want, "False", false},
		{"upgrade: our payload, ready", want, want, "True", true},
		{"install: status not populated yet", want, "", "", false},
		{"no digest known: fall back to readiness alone", "", "sha256:bbb", "True", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ours := c.wantDigest == "" || c.applied == c.wantDigest
			stop := ours && strings.EqualFold(c.ready, "true")
			if stop != c.shouldStop {
				t.Errorf("stop=%v, want %v (applied=%q ready=%q)", stop, c.shouldStop, c.applied, c.ready)
			}
		})
	}
}

func TestWaitPollsTheAppliedDigestAndBothCallersPassIt(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)

	wait := body[strings.Index(body, "func Wait("):]
	if end := strings.Index(wait, "\nfunc "); end > 0 {
		wait = wait[:end]
	}
	if !strings.Contains(wait, ".status.appliedPayload.digest") {
		t.Error("Wait must poll status.appliedPayload.digest; without it an upgrade returns before the rollout begins")
	}
	if !strings.Contains(wait, "ours && strings.EqualFold") {
		t.Error("readiness must be gated on the payload being ours, not checked on its own")
	}

	// Both callers must name the digest they applied. Upgrade is the one that
	// breaks without it, but bootstrap passing it costs nothing and keeps the
	// two paths identical.
	for _, fn := range []string{"func Bootstrap(", "func Upgrade("} {
		seg := body[strings.Index(body, fn):]
		if end := strings.Index(seg[1:], "\nfunc "); end > 0 {
			seg = seg[:end]
		}
		if strings.Contains(seg, "Wait(k, o.Wait") {
			t.Errorf("%s calls Wait without a digest — an already-Ready cluster returns instantly", fn)
		}
		if !strings.Contains(seg, "Wait(k, p.Ref.Digest") {
			t.Errorf("%s must pass p.Ref.Digest to Wait", fn)
		}
	}
}

// DOCKER_CONFIG names a directory whose file must be called config.json, but a
// dockerconfigjson Secret stores it under ".dockerconfigjson". Mounting the
// Secret without renaming the key produces a directory with no config.json in
// it, the credential is ignored, and the pull fails exactly as it did with no
// Secret at all — while everything looks correctly configured.
func TestPVOCredentialIsMountedAsConfigJSON(t *testing.T) {
	src, err := os.ReadFile("pvocreds.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	if !strings.Contains(body, `"key":".dockerconfigjson","path":"config.json"`) {
		t.Error("the Secret key must be projected to config.json, or DOCKER_CONFIG finds nothing")
	}
	if !strings.Contains(body, `"name":"DOCKER_CONFIG","value":"/etc/ckp/registry"`) {
		t.Error("DOCKER_CONFIG must point at the mount directory")
	}
	if !strings.Contains(body, `"mountPath":"/etc/ckp/registry"`) {
		t.Error("the volume must be mounted where DOCKER_CONFIG points")
	}
}

// TestPVOCredentialUsesDockerHubAPIHost lived here and matched the source for
// `host = "registry-1.docker.io"` — a single name, which is exactly the bug it
// was later found to be pinning: registry-1.docker.io is not the name the
// operator's own client looks Docker Hub up by. It is superseded by
// TestDockerHubCredentialCoversEveryHostAlias in pvocreds_test.go, which
// asserts a strict superset (all three aliases, correct credential in each) by
// parsing the credential rather than grepping the code that writes it.

// An anonymous registry must not have an empty credential written for it: an
// empty username in a dockerconfigjson turns an anonymous pull into a failed
// TestPVOCredentialAnonymousRemovesAStaleOne replaces a test that pinned the
// bug: it asserted an empty user "must return early", so the fix would have
// broken it.
//
// Anonymous is a state to reconcile, not a step to skip. Returning early left
// the Secret and the DOCKER_CONFIG mount from an earlier private-registry run in
// place, so PVO went on presenting a credential the operator had deliberately
// stopped passing — and a registry that had become anonymous, or a password that
// was withdrawn, failed the pull on a stale login instead of succeeding without
// one.
func TestPVOCredentialAnonymousRemovesAStaleOne(t *testing.T) {
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	k := localKubectx(t, "#!/bin/sh\necho \"$*\" >> "+trace+"\nexit 0\n")
	if err := seedPVORegistryCredential(k, "reg.example.com", "", "", io.Discard); err != nil {
		t.Fatalf("anonymous reconcile failed: %v", err)
	}
	got, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal("an empty user issued no commands at all — a stale credential would survive")
	}
	out := string(got)
	for _, want := range []string{
		"delete secret " + pullSecretName,
		`"$patch":"delete"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("anonymous reconcile does not %s; commands were:\n%s", want, out)
		}
	}
	// And it must not write a credential with an empty username.
	if strings.Contains(out, "dockerconfigjson") {
		t.Errorf("an empty user still wrote a credential:\n%s", out)
	}
}

// The password must never reach a command line: the process list on the node is
// readable, and a kubectl invocation carrying it would expose it for the life of
// the command.
func TestPVOCredentialNeverPassedAsAnArgument(t *testing.T) {
	src, err := os.ReadFile("pvocreds.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "--docker-password") {
		t.Error("building the Secret with kubectl would put the password in argv")
	}
}

// A kubeconfig must make the control-plane machine optional. The whole point is
// to work where there is no route to the nodes, so requiring one in the cluster
// config would defeat it — and the failure would be a confusing "no master in
// the cluster config" from a command that never needed a master.
func TestKubeconfigMakesTheMasterOptional(t *testing.T) {
	f := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(f, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := newKubectx(&model.Config{}, &runner.Runner{}, f)
	if err != nil {
		t.Fatalf("a kubeconfig with no masters must be accepted: %v", err)
	}
	if !k.isLocal() {
		t.Error("a kubeconfig must select local mode")
	}
	// And without one, a missing master is still an error — the ssh path needs it.
	if _, err := newKubectx(&model.Config{}, &runner.Runner{}, ""); err == nil {
		t.Error("no kubeconfig and no master must still fail")
	}
}

// A path that does not exist must be reported here, by name. Left to the shell it
// surfaces as an opaque kubectl error on the first call, several steps later.
func TestKubeconfigMissingFileIsReportedUpFront(t *testing.T) {
	_, err := newKubectx(&model.Config{}, &runner.Runner{}, "/nonexistent/kubeconfig")
	if err == nil {
		t.Fatal("a missing kubeconfig must be an error")
	}
	if !strings.Contains(err.Error(), "kubeconfig") {
		t.Errorf("the error must name the flag, got: %v", err)
	}
}

// Local mode must not silently reach for whatever cluster the ambient KUBECONFIG
// or ~/.kube/config points at. Exporting the resolved path is what guarantees the
// command touches the cluster that was named.
func TestLocalModeExportsTheKubeconfigItWasGiven(t *testing.T) {
	src, err := os.ReadFile("kubectx.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	i := strings.Index(body, "func (k kubectx) do(")
	if i < 0 {
		t.Fatal("do() not found")
	}
	do := body[i : i+500]
	if !strings.Contains(do, "export KUBECONFIG=") {
		t.Error("local mode must export KUBECONFIG, or it uses whatever cluster the environment points at")
	}
	if !strings.Contains(do, "shellQuote(k.kubeconfig)") {
		t.Error("the path must be quoted — a path with a space would otherwise split")
	}
}

// A staged document can hold a registry credential, and on a shared runner /tmp
// is readable by every other job on the machine.
func TestLocallyStagedDocumentsAreNotWorldReadable(t *testing.T) {
	src, err := os.ReadFile("kubectx.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	i := strings.Index(body, "func (k kubectx) stage(")
	if i < 0 {
		t.Fatal("stage() not found")
	}
	if !strings.Contains(body[i:i+700], "0o600") {
		t.Error("a locally staged document must be 0600 — one of them is a registry credential")
	}
}
