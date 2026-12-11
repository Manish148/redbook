package platform

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/oci"
)

// dockerHubAliases is the list this package must never quietly shorten. Each
// entry is the ONLY name some real consumer looks up, so dropping any one of
// them breaks a different thing in a way that never mentions credentials:
//
//	docker.io                   -> kubelet, pulling the operator's own image
//	registry-1.docker.io        -> the API host
//	https://index.docker.io/v1/ -> go-containerregistry, fetching the payload
var dockerHubAliases = []string{
	"docker.io",
	"registry-1.docker.io",
	"https://index.docker.io/v1/",
}

func authsOf(t *testing.T, raw []byte) map[string]map[string]string {
	t.Helper()
	var doc struct {
		Auths map[string]map[string]string `json:"auths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("credential is not valid JSON: %v", err)
	}
	return doc.Auths
}

// TestDockerHubCredentialCoversEveryHostAlias supersedes a test that pinned the
// bug: it asserted the credential was filed under registry-1.docker.io, and was
// satisfied by writing that one name and no other. This asserts a strict
// superset, so the old property still holds.
//
// Only registry-1.docker.io was ever written. The operator resolves Docker Hub
// as https://index.docker.io/v1/, found nothing, and fetched the payload
// anonymously — so the signature lookup 401'd and was reported as "no cosign
// signature found for digest". An authentication failure, presented as a
// payload that fails verification, with the registry the last place anyone
// thinks to look. Days went into that. Dropping any alias brings it back.
func TestDockerHubCredentialCoversEveryHostAlias(t *testing.T) {
	// Every spelling of Docker Hub, not just the two the fan-out first
	// recognised: a payload pinned as index.docker.io/... used to receive a
	// single credential under that exact name, which is the original bug again
	// in a different spelling. Found in review.
	for _, registry := range []string{"", "docker.io", "index.docker.io", "registry-1.docker.io"} {
		raw, err := buildDockerConfigJSON(registry, "kubedrona", "s3cret")
		if err != nil {
			t.Fatalf("registry %q: %v", registry, err)
		}
		auths := authsOf(t, raw)
		for _, host := range dockerHubAliases {
			entry, ok := auths[host]
			if !ok {
				t.Errorf("registry %q: nothing written for %s — whichever component "+
					"resolves Docker Hub by that name pulls anonymously", registry, host)
				continue
			}
			if entry["username"] != "kubedrona" || entry["password"] != "s3cret" {
				t.Errorf("registry %q: %s carries the wrong credential", registry, host)
			}
			if want := base64.StdEncoding.EncodeToString([]byte("kubedrona:s3cret")); entry["auth"] != want {
				t.Errorf("registry %q: %s has a mismatched auth blob", registry, host)
			}
		}
		if len(auths) != len(dockerHubAliases) {
			t.Errorf("registry %q: got %d hosts, want exactly %d",
				registry, len(auths), len(dockerHubAliases))
		}
	}
}

// TestPrivateRegistryGetsExactlyOneHost: the alias fan-out is a Docker Hub
// quirk, not a general rule. Writing Docker Hub keys into a Harbor credential
// would file a customer's password under a registry they never named.
func TestPrivateRegistryGetsExactlyOneHost(t *testing.T) {
	raw, err := buildDockerConfigJSON("harbor.example.com", "u", "p")
	if err != nil {
		t.Fatal(err)
	}
	auths := authsOf(t, raw)
	if len(auths) != 1 {
		t.Fatalf("got %d hosts, want 1: %v", len(auths), auths)
	}
	if _, ok := auths["harbor.example.com"]; !ok {
		t.Errorf("credential not filed under the registry's own name: %v", auths)
	}
	for _, host := range dockerHubAliases {
		if _, leaked := auths[host]; leaked {
			t.Errorf("a private registry's credential was also written under %s", host)
		}
	}
}

// TestOperatorImagePullIsAuthenticated pins NGCO-512. Mounting the credential as
// a file serves the operator's own registry client, INSIDE the container.
// kubelet has to pull that container first, and for the pod's own image it reads
// only imagePullSecrets. Without it the pull is anonymous and survives exactly
// until Docker Hub's anonymous rate limit — which presents as one new replica in
// ImagePullBackOff beside older running replicas on the very same image. Nothing
// about that looks like a credential problem.
func TestOperatorImagePullIsAuthenticated(t *testing.T) {
	trace := traceSeed(t, "reg.example.com", "user", "pw")
	if !strings.Contains(trace, `"imagePullSecrets":[{"name":"`+pullSecretName+`"}]`) {
		t.Errorf("the operator's Deployment patch does not set imagePullSecrets, so "+
			"kubelet pulls the operator image anonymously (NGCO-512).\ngot: %s", trace)
	}
}

// TestAnonymousRemovesTheImagePullSecretToo: the removal must be symmetric.
// Going back to anonymous while leaving the reference behind points the pod at a
// Secret that has just been deleted, which fails every pull outright rather than
// falling back to an anonymous one — strictly worse than the state it came from.
func TestAnonymousRemovesTheImagePullSecretToo(t *testing.T) {
	trace := traceSeed(t, "reg.example.com", "", "")
	if !strings.Contains(trace, `"imagePullSecrets":[{"name":"`+pullSecretName+`","$patch":"delete"}]`) {
		t.Errorf("clearing the credential leaves imagePullSecrets pointing at the Secret "+
			"it just deleted.\ngot: %s", trace)
	}
}

// TestReplacingAnExistingCredentialIsAnnounced pins NGCO-514's ckpctl half.
//
// ckpctl owns this Secret and rewrites it from the supplied credential on every
// run — that is deliberate, because preserving hand edits would let a withdrawn
// password outlive the run that stopped passing it. The bug was that it happened
// in silence: an operator corrected the Secret by hand, re-ran bootstrap to
// retry, and got the identical failure with nothing on screen to say their fix
// had just been overwritten.
func TestReplacingAnExistingCredentialIsAnnounced(t *testing.T) {
	// A kubectl whose `get secret` reports one already there.
	var log strings.Builder
	k := localKubectx(t, "#!/bin/sh\ncase \"$*\" in *\"get secret\"*) echo secret/"+
		pullSecretName+";; esac\nexit 0\n")
	if err := seedPVORegistryCredential(k, "docker.io", "u", "p", &log); err != nil {
		t.Fatalf("seed failed: %v", err)
	}
	out := log.String()
	if !strings.Contains(out, "replacing the existing credential") {
		t.Errorf("an existing credential was overwritten without saying so.\ngot: %s", out)
	}
	if !strings.Contains(out, "manual edits are discarded") {
		t.Errorf("the message must say manual edits do not survive.\ngot: %s", out)
	}
	// Every host actually written must be named, or the log understates what
	// was replaced.
	for _, host := range dockerHubAliases {
		if !strings.Contains(out, host) {
			t.Errorf("log does not name %s among the hosts written.\ngot: %s", host, out)
		}
	}
}

// TestNoCredentialNoReplacementMessage: a first install has nothing to replace,
// and claiming otherwise would be a false alarm on the most common path. It also
// covers --dry-run, where the query returns nothing because it never ran.
func TestNoCredentialNoReplacementMessage(t *testing.T) {
	var log strings.Builder
	k := localKubectx(t, kubectlOK) // `get secret` prints nothing
	if err := seedPVORegistryCredential(k, "docker.io", "u", "p", &log); err != nil {
		t.Fatalf("seed failed: %v", err)
	}
	if strings.Contains(log.String(), "replacing the existing credential") {
		t.Errorf("claimed to replace a credential that was not there.\ngot: %s", log.String())
	}
}

// TestRegistryPasswordNeverReachesACommandLine: every string built here is
// handed to `bash -c` or to ssh, and argv is world-readable through `ps` for as
// long as the command runs. The password may travel only inside the staged
// document. credentials_test.go pins the same property for the admin password;
// this is the other secret this package handles.
func TestRegistryPasswordNeverReachesACommandLine(t *testing.T) {
	const pw = "uNmIsTaKeAbLe-PaSsWoRd"
	trace := traceSeed(t, "docker.io", "user", pw)
	if strings.Contains(trace, pw) {
		t.Errorf("the registry password reached a kubectl command line, where `ps` shows "+
			"it to every local user on the node.\ngot: %s", trace)
	}
	src, err := os.ReadFile("pvocreds.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stripGoComments(string(src)), "create secret docker-registry") {
		t.Error("`kubectl create secret docker-registry` puts the password in argv")
	}
}

// traceSeed runs seedPVORegistryCredential against a kubectl that records its
// arguments, and returns everything it was called with.
func traceSeed(t *testing.T, registry, user, pass string) string {
	t.Helper()
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	k := localKubectx(t, "#!/bin/sh\necho \"$*\" >> "+trace+"\nexit 0\n")
	if err := seedPVORegistryCredential(k, registry, user, pass, io.Discard); err != nil {
		t.Fatalf("seed failed: %v", err)
	}
	got, err := os.ReadFile(trace)
	if err != nil {
		t.Fatalf("no kubectl commands were issued at all: %v", err)
	}
	return string(got)
}

// TestConfigurePVOWaitsOnceAndLast: configurePVO makes every remaining change
// to the pod template and then waits, once, on the result.
//
// Scope is deliberately narrow — this drives configurePVO and can only see the
// commands configurePVO issues. The package-wide claim is pinned separately by
// TestNothingElseInThePackageWaitsOnARollout, because an earlier version of this
// test was named as though it proved the global property and did not: an
// intermediate wait elsewhere in the flow would not have appeared in this trace
// at all. Found in review.
func TestConfigurePVOWaitsOnceAndLast(t *testing.T) {
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	k := localKubectx(t, "#!/bin/sh\necho \"$*\" >> "+trace+"\nexit 0\n")

	p := &Payload{
		Ref: oci.Ref{
			Registry: "docker.io",
			Repo:     "coredgeio/ckp-payload",
			Digest:   "sha256:1111111111111111111111111111111111111111111111111111111111111111",
		},
		Version: "ckp-0.1.0",
	}
	o := Options{Fetch: FetchOptions{Creds: oci.Creds{User: "u", Pass: "p"}}}
	if err := configurePVO(k, p, o, io.Discard); err != nil {
		t.Fatalf("configurePVO: %v", err)
	}
	raw, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")

	var waits []int
	for i, line := range lines {
		if strings.Contains(line, "rollout status") {
			waits = append(waits, i)
		}
	}
	if len(waits) != 1 {
		t.Fatalf("want exactly 1 rollout wait, got %d — every extra one is a wait on an "+
			"intermediate pod template:\n%s", len(waits), raw)
	}
	if waits[0] != len(lines)-1 {
		t.Errorf("the rollout wait is at step %d of %d, so something changes the pod template "+
			"after it and goes unverified:\n%s", waits[0], len(lines)-1, raw)
	}
	image := -1
	for i, line := range lines {
		if strings.Contains(line, "set image") {
			image = i
		}
	}
	if image < 0 || image > waits[0] {
		t.Errorf("the wait must follow the image change, so it observes the final template:\n%s", raw)
	}
}

// TestNothingElseInThePackageWaitsOnARollout is the global property, and it is
// checked globally rather than inferred from one function's trace.
//
// Three review rounds all reduced to the same mistake: waiting on a pod template
// that was never meant to be reachable. The credential patch produces a pod with
// the old image and the new credential; the anonymous patch produces one with a
// private image and no credential; the trust-root restart used to produce either.
// On an upgrade that moves registry, or drops to anonymous, none of those can be
// pulled — so the wait burns its timeout and the run aborts before the image
// change that would have made the template consistent.
//
// There is one wait, in configurePVO, after the image is set.
func TestNothingElseInThePackageWaitsOnARollout(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		body := stripGoComments(string(src))
		n := strings.Count(body, "rollout status")
		total += n
		if n > 0 && f != "bootstrap.go" {
			t.Errorf("%s waits for a rollout; the only wait belongs in configurePVO", f)
		}
	}
	if total != 1 {
		t.Errorf("want exactly 1 rollout wait in the package, got %d — the extra one is a wait "+
			"on a pod template that may never become pullable", total)
	}
}

// TestCredentialStepsDoNotWaitOnARollout: the seed and clear paths run before
// the trust-root restart, which does its own waiting. Neither may wait itself —
// see TestConfigurePVOWaitsOnceAndLast for why.
func TestCredentialStepsDoNotWaitOnARollout(t *testing.T) {
	for _, tc := range []struct{ name, user, pass string }{
		{"credentialled", "u", "p"},
		{"anonymous", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trace := traceSeed(t, "reg.example.com", tc.user, tc.pass)
			if strings.Contains(trace, "rollout status") {
				t.Errorf("this step waits for a rollout of a pod template that still carries "+
					"the old image:\n%s", trace)
			}
		})
	}
}

// TestNothingObservesTheOperatorBeforeTheCredentialIsApplied is the invariant
// four review rounds converged on, stated once.
//
// The credential is applied inside configurePVO. Everything a caller does before
// that must therefore be fire-and-forget: the moment any earlier step waits for
// the operator to roll out, it waits on a Deployment that has no pull secret
// yet — which on a private registry can never become ready. That is how NGCO-512
// presented, and both `seedTrustRoot` and configurePVO's own `set image` were
// found sitting on the wrong side of it in turn.
func TestNothingObservesTheOperatorBeforeTheCredentialIsApplied(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := stripGoComments(string(src))
	for _, fn := range []string{"func Bootstrap(", "func Upgrade("} {
		chunk := funcBody(t, body, fn)
		cfg := strings.Index(chunk, "configurePVO(")
		if cfg < 0 {
			t.Errorf("%s never calls configurePVO", fn)
			continue
		}
		for _, waiting := range []string{"rollout status", "rollout restart", "Wait("} {
			if at := strings.Index(chunk[:cfg], waiting); at >= 0 {
				t.Errorf("%s waits on the operator (%q) before configurePVO applies the "+
					"registry credential; on a private registry that wait cannot finish", fn, waiting)
			}
		}
	}
	// And within configurePVO, the credential must precede the first wait.
	cfg := funcBody(t, body, "func configurePVO")
	seed := strings.Index(cfg, "seedPVORegistryCredential(")
	wait := strings.Index(cfg, "rollout status")
	if seed < 0 || wait < 0 || seed > wait {
		t.Error("configurePVO must apply the credential before it waits for a rollout")
	}
}

// TestABadImageChangesNothing: validation must come before mutation. A typo in
// --pvo-image used to be caught only after the credential Secret had been
// rewritten and the Deployment patched, leaving the cluster holding this run's
// credential while still wanting the previous run's image. Found in review.
func TestABadImageChangesNothing(t *testing.T) {
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	k := localKubectx(t, "#!/bin/sh\necho \"$*\" >> "+trace+"\nexit 0\n")

	p := &Payload{Ref: oci.Ref{Registry: "docker.io", Repo: "coredgeio/ckp-payload"}, Version: "ckp-0.1.0"}
	o := Options{
		PVOImage: "not a valid image ref; rm -rf /",
		Fetch:    FetchOptions{Creds: oci.Creds{User: "u", Pass: "p"}},
	}
	if err := configurePVO(k, p, o, io.Discard); err == nil {
		t.Fatal("configurePVO accepted an invalid --pvo-image")
	}
	if got, err := os.ReadFile(trace); err == nil && len(strings.TrimSpace(string(got))) > 0 {
		t.Errorf("a rejected image still changed the cluster first:\n%s", got)
	}
}

// TestClearPatchLeavesUnrelatedPullSecretsAlone applies the real patch with
// kubectl's own strategic-merge implementation.
//
// The comment on clearPVORegistryCredential promised this had been checked, and
// for imagePullSecrets it had not — the other tests only assert the delete
// directive appears in the emitted command, which says nothing about what the
// directive does to a list that also holds somebody else's secret. Getting the
// merge key wrong here would remove a pull secret this tool never installed.
// Found in review.
//
// --local: reads a file, writes stdout, contacts no cluster. Skipped where
// kubectl is not installed, as uninstall_test.go does for bash.
func TestClearPatchLeavesUnrelatedPullSecretsAlone(t *testing.T) {
	if _, err := exec.LookPath("kubectl"); err != nil {
		t.Skip("kubectl not installed")
	}
	src, err := os.ReadFile("pvocreds.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	clear := funcBody(t, body, "func clearPVORegistryCredential")
	patch := extractPatchLiteral(t, clear)

	dir := t.TempDir()
	deploy := filepath.Join(dir, "deploy.yaml")
	fixture := `apiVersion: apps/v1
kind: Deployment
metadata: {name: platform-version-operator, namespace: ckp-system}
spec:
  selector: {matchLabels: {app: pvo}}
  template:
    metadata: {labels: {app: pvo}}
    spec:
      imagePullSecrets:
      - {name: somebody-elses-secret}
      - {name: ` + pullSecretName + `}
      volumes:
      - {name: unrelated, emptyDir: {}}
      - {name: payload-pull, secret: {secretName: ` + pullSecretName + `}}
      containers:
      - name: manager
        image: x
        env:
        - {name: UNRELATED, value: keep-me}
        - {name: DOCKER_CONFIG, value: /etc/ckp/registry}
        volumeMounts:
        - {name: unrelated, mountPath: /unrelated}
        - {name: payload-pull, mountPath: /etc/ckp/registry}
`
	if err := os.WriteFile(deploy, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("kubectl", "patch", "--local", "--type=strategic",
		"-f", deploy, "-p", patch, "-o", "yaml").CombinedOutput()
	if err != nil {
		t.Fatalf("kubectl rejected the clear patch: %v\n%s", err, out)
	}
	got := string(out)
	for _, gone := range []string{pullSecretName, "DOCKER_CONFIG", "/etc/ckp/registry"} {
		if strings.Contains(got, gone) {
			t.Errorf("clear patch left %q behind:\n%s", gone, got)
		}
	}
	for _, kept := range []string{"somebody-elses-secret", "unrelated", "UNRELATED", "keep-me"} {
		if !strings.Contains(got, kept) {
			t.Errorf("clear patch removed %q, which it does not own:\n%s", kept, got)
		}
	}
}

// extractPatchLiteral pulls the concatenated Go string literal assigned to
// `patch` out of a function body, so the test applies the SAME patch the code
// sends rather than a copy that can drift.
func extractPatchLiteral(t *testing.T, fn string) string {
	t.Helper()
	at := strings.Index(fn, "patch := ")
	if at < 0 {
		t.Fatal("no patch literal found")
	}
	rest := fn[at+len("patch := "):]
	var out strings.Builder
	for {
		open := strings.Index(rest, "`")
		if open < 0 {
			break
		}
		close := strings.Index(rest[open+1:], "`")
		if close < 0 {
			t.Fatal("unterminated patch literal")
		}
		out.WriteString(rest[open+1 : open+1+close])
		rest = rest[open+1+close+1:]
		// Concatenation continues while the next token is ` + ... + `.
		if !strings.HasPrefix(strings.TrimSpace(rest), "+") {
			break
		}
		if id := strings.Index(rest, "pullSecretName"); id >= 0 && id < strings.Index(rest+"`", "`") {
			out.WriteString(pullSecretName)
		}
	}
	got := out.String()
	if !strings.Contains(got, "$patch") {
		t.Fatalf("extracted patch looks wrong: %s", got)
	}
	return got
}

// funcBody returns the source of one function, from its declaration to the next
// top-level one.
func funcBody(t *testing.T, src, decl string) string {
	t.Helper()
	at := strings.Index(src, decl)
	if at < 0 {
		t.Fatalf("%s not found", decl)
	}
	chunk := src[at:]
	if end := strings.Index(chunk[len(decl):], "\nfunc "); end > 0 {
		chunk = chunk[:end+len(decl)]
	}
	return chunk
}

// TestClearDropsTheReferenceBeforeDeletingTheSecret: the reverse order has a
// window that fails closed. Delete the Secret, have the patch fail for any
// transient reason, and the Deployment names an imagePullSecret that no longer
// exists — kubelet then refuses every pull, which is worse than both the state
// it came from and the anonymous state it was heading for. This way the same
// failure leaves an unreferenced Secret, which harms nothing.
func TestClearDropsTheReferenceBeforeDeletingTheSecret(t *testing.T) {
	trace := traceSeed(t, "reg.example.com", "", "") // empty user => clear path
	patch := strings.Index(trace, "$patch")
	del := strings.Index(trace, "delete secret")
	if patch < 0 {
		t.Fatalf("the clear path issued no removal patch:\n%s", trace)
	}
	if del < 0 {
		t.Fatalf("the clear path never deleted the Secret:\n%s", trace)
	}
	if patch > del {
		t.Errorf("the Secret is deleted before the reference to it is removed, so a failed "+
			"patch leaves the Deployment pointing at a Secret that is already gone:\n%s", trace)
	}
}

// TestCrossRegistryPVOImageIsCalledOut: the credential is built for the
// PAYLOAD's registry, but kubelet uses it to pull whatever --pvo-image names.
// Those can differ, and kubelet matches a pull secret by registry host — so an
// operator image on another private registry gets no credential and sits in
// ImagePullBackOff, looking exactly like the bug this branch set out to fix.
//
// The fix is not to write the payload password under the other host too: a
// dockerconfigjson entry tells kubelet to SEND those credentials there. So it is
// pulled anonymously and we say so up front. Found in review.
func TestCrossRegistryPVOImageIsCalledOut(t *testing.T) {
	p := &Payload{Ref: oci.Ref{Registry: "docker.io", Repo: "coredgeio/ckp-payload"}, Version: "ckp-0.1.0"}

	t.Run("different registry warns", func(t *testing.T) {
		var log strings.Builder
		k := localKubectx(t, kubectlOK)
		o := Options{
			PVOImage: "private-images.example.com/pvo:v1",
			Fetch:    FetchOptions{Creds: oci.Creds{User: "u", Pass: "p"}},
		}
		if err := configurePVO(k, p, o, &log); err != nil {
			t.Fatal(err)
		}
		out := log.String()
		if !strings.Contains(out, "private-images.example.com") || !strings.Contains(out, "anonymously") {
			t.Errorf("a cross-registry --pvo-image was not called out, so it will fail 180s later "+
				"as an unexplained ImagePullBackOff:\n%s", out)
		}
	})

	t.Run("a Docker Hub alias stays quiet", func(t *testing.T) {
		for _, alias := range []string{
			"registry-1.docker.io/coredgeio/pvo:v1",
			"index.docker.io/coredgeio/pvo:v1",
		} {
			var log strings.Builder
			k := localKubectx(t, kubectlOK)
			o := Options{PVOImage: alias, Fetch: FetchOptions{Creds: oci.Creds{User: "u", Pass: "p"}}}
			if err := configurePVO(k, p, o, &log); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(log.String(), "anonymously") {
				t.Errorf("%s is Docker Hub and the credential covers it, but it was flagged:\n%s",
					alias, log.String())
			}
		}
	})

	t.Run("same registry stays quiet", func(t *testing.T) {
		var log strings.Builder
		k := localKubectx(t, kubectlOK)
		o := Options{
			PVOImage: "docker.io/coredgeio/ckp-platform-version-operator:0.1.0",
			Fetch:    FetchOptions{Creds: oci.Creds{User: "u", Pass: "p"}},
		}
		if err := configurePVO(k, p, o, &log); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(log.String(), "anonymously") {
			t.Errorf("warned about an image on the payload's own registry:\n%s", log.String())
		}
	})

	t.Run("the default image never warns", func(t *testing.T) {
		var log strings.Builder
		k := localKubectx(t, kubectlOK)
		o := Options{Fetch: FetchOptions{Creds: oci.Creds{User: "u", Pass: "p"}}}
		if err := configurePVO(k, p, o, &log); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(log.String(), "anonymously") {
			t.Errorf("warned about the image it derived itself:\n%s", log.String())
		}
	})
}

// TestCredentialCoversDockerHubUnderAnyOfItsNames: a Docker Hub credential is
// written under three names at once, so an image on registry-1.docker.io IS
// authenticated by a credential built for docker.io. Comparing the two strings
// directly said otherwise and warned that a correctly-authenticated image would
// be pulled anonymously — a false alarm on a correct configuration, which is the
// fastest way to teach someone to ignore warnings. Found in review.
func TestCredentialCoversDockerHubUnderAnyOfItsNames(t *testing.T) {
	hub := []string{"", "docker.io", "index.docker.io", "registry-1.docker.io"}
	for _, payload := range hub {
		for _, image := range hub {
			if !credentialCovers(payload, image) {
				t.Errorf("payload on %q, image on %q: reported as uncovered, but both are Docker Hub "+
					"and the Secret carries every alias", payload, image)
			}
		}
		if credentialCovers(payload, "private-images.example.com") {
			t.Errorf("payload on %q: claims to cover an unrelated private registry", payload)
		}
	}
}

// TestCredentialCoversAPrivateRegistryOnlyByExactName: the alias fan-out is a
// Docker Hub quirk. Nothing else may be treated as interchangeable.
func TestCredentialCoversAPrivateRegistryOnlyByExactName(t *testing.T) {
	if !credentialCovers("harbor.example.com", "harbor.example.com") {
		t.Error("a registry does not cover itself")
	}
	for _, other := range []string{"docker.io", "registry-1.docker.io", "harbor.example.org", ""} {
		if credentialCovers("harbor.example.com", other) {
			t.Errorf("a harbor credential was said to cover %q", other)
		}
	}
}
