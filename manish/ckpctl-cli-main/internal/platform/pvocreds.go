package platform

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// pullSecretName holds the credential PVO uses to fetch the payload artifact.
const pullSecretName = "ckp-payload-pull"

// seedPVORegistryCredential lets the operator pull a payload from a registry
// that requires a login.
//
// PVO fetches the payload artifact itself, in-cluster, with its own registry
// client — not through containerd. So none of the node-level configuration
// reaches it: a certs.d mirror does not apply, and neither does the credential
// in containerd's config. Its client does resolve credentials the way the docker
// CLI does, but nothing was ever mounted for it to read, so in practice it could
// only ever pull anonymously.
//
// That worked for as long as every payload lived in an anonymous local registry
// on the build host. Against a real private registry the install fails at the
// first step with "incorrect username or password", after the nodes have already
// been configured correctly — so everything looks right and nothing works.
//
// This writes the credential as a dockerconfigjson Secret and points the
// operator's registry client at it.
func seedPVORegistryCredential(k kubectx, registry, user, pass string, log io.Writer) error {
	if strings.TrimSpace(user) == "" {
		// Anonymous is a state to RECONCILE, not a step to skip. Returning here
		// left any Secret and DOCKER_CONFIG mount from an earlier private-registry
		// run exactly where they were, so PVO kept presenting a credential the
		// operator had deliberately stopped passing — a registry that has since
		// become anonymous, or a password that was withdrawn, then failed the pull
		// on a stale login instead of succeeding anonymously. Found in review.
		return clearPVORegistryCredential(k, log)
	}
	raw, err := buildDockerConfigJSON(registry, user, pass)
	if err != nil {
		return err
	}

	doc := "apiVersion: v1\n" +
		"kind: Secret\n" +
		"metadata:\n" +
		"  name: " + pullSecretName + "\n" +
		"  namespace: " + ckpNamespace + "\n" +
		"type: kubernetes.io/dockerconfigjson\n" +
		"data:\n" +
		"  .dockerconfigjson: " + base64.StdEncoding.EncodeToString(raw) + "\n"

	hosts := credentialHosts(registry)
	logf(log, "giving the operator a credential for %s", displayRegistry(registry))
	if len(hosts) > 1 {
		logf(log, "  (%s)", strings.Join(hosts, ", "))
	}
	// This Secret is rewritten from the flags on every run, and `kubectl apply`
	// replaces .dockerconfigjson wholesale — so a hand-added host entry is gone
	// after the next bootstrap. That is deliberate: ckpctl owns this Secret, and
	// preserving edits would let a withdrawn password outlive the run that
	// stopped passing it. But it used to happen in total silence, which cost an
	// operator most of a day: they corrected the Secret by hand, re-ran
	// bootstrap to retry, and got the identical failure with nothing on screen
	// to say their fix had just been overwritten. Say it.
	if secretExists(k, pullSecretName) {
		logf(log, "replacing the existing credential %s", pullSecretName)
		logf(log, "  -> manual edits are discarded; it is written from the registry "+
			"credential you passed, on every run")
	}
	if err := applyManifest(k, "registry credential", []byte(doc), fmInstall, log); err != nil {
		return fmt.Errorf("apply the operator's registry credential: %w", err)
	}

	// Two different consumers, two different mechanisms, one Secret.
	//
	// imagePullSecrets is the ONLY field kubelet reads when it pulls the pod's
	// own image. Without it the operator's image is fetched anonymously, which
	// works right up until Docker Hub's anonymous rate limit is reached — and
	// then presents as a brand new replica stuck in ImagePullBackOff while the
	// older replicas on the identical image keep running, because they happened
	// to pull before the limit hit. Nothing about that looks like a credential
	// problem. Mounting the credential (below) does NOT cover this: that file is
	// read by the operator's own registry client, inside the container, long
	// after kubelet has already had to pull the container to start it.
	//
	// DOCKER_CONFIG names a DIRECTORY, and the file inside it must be called
	// config.json. A dockerconfigjson Secret stores it under the key
	// ".dockerconfigjson", so mounting the Secret as-is produces a directory
	// with no config.json in it and the credential is silently ignored — the
	// pull then fails exactly as it did before, with the Secret present and
	// looking correct. The items mapping is what renames it.
	patch := `{"spec":{"template":{"spec":{` +
		`"imagePullSecrets":[{"name":"` + pullSecretName + `"}],` +
		`"volumes":[{"name":"payload-pull","secret":{"secretName":"` + pullSecretName + `",` +
		`"items":[{"key":".dockerconfigjson","path":"config.json"}]}}],` +
		`"containers":[{"name":"manager",` +
		`"env":[{"name":"DOCKER_CONFIG","value":"/etc/ckp/registry"}],` +
		`"volumeMounts":[{"name":"payload-pull","mountPath":"/etc/ckp/registry","readOnly":true}]}]` +
		`}}}}`

	// Patch, but do NOT wait for the rollout it starts.
	//
	// This patch changes the pod template, so a new ReplicaSet appears — and
	// that pod still runs the OLD image while carrying the NEW credential. On an
	// upgrade that moves registry, or a password rotation, that combination may
	// be unpullable, and waiting here would block on a state nobody wants and
	// nothing will fix: the wait times out, the caller aborts, and the image
	// change that would have made the pair consistent never happens.
	//
	// There is exactly one wait in this flow and it belongs after the target
	// image is set, on the only pod template anyone cares about — the one with
	// both the new image and the new credential. See configurePVO. Found in
	// review.
	cmd := fmt.Sprintf("kubectl -n %s patch deploy/platform-version-operator --type=strategic -p %s",
		ckpNamespace, shellQuote(patch))
	if res, err := k.do(cmd); err != nil {
		return fmt.Errorf("mount the registry credential into the operator: %w: %s", err, firstLine(res.Stderr))
	}
	return nil
}

// credentialHosts returns every name the credential must be filed under for
// this registry.
//
// Docker Hub answers to three names, and a dockerconfigjson treats them as
// three unrelated strings — a credential written under one is simply not found
// by a lookup for another, and the pull then fails as if no credential had been
// given at all:
//
//   - docker.io                    what an image reference says, and what
//     kubelet matches on when it pulls the pod's own image.
//   - registry-1.docker.io         the API host. The only one written before,
//     which is why nothing that mattered ever matched it.
//   - https://index.docker.io/v1/  what go-containerregistry's default keychain
//     actually looks up — the operator's own payload fetch, including the
//     cosign signature check. A miss there surfaces as "no cosign signature
//     found for digest", so a pure authentication failure is reported as a
//     payload that failed verification, and the registry is the last place
//     anyone thinks to look.
//
// Writing all three is not belt-and-braces: each one is the only name some real
// consumer uses. Any other registry authenticates under the name it is called
// by, so it gets exactly one entry.
func credentialHosts(registry string) []string {
	if isDockerHub(registry) {
		return []string{"docker.io", "registry-1.docker.io", "https://index.docker.io/v1/"}
	}
	return []string{registry}
}

// isDockerHub reports whether a registry string is one of Docker Hub's names.
//
// The list is the point of this whole file: these are five spellings of one
// registry, and code that compares them as strings gets the wrong answer. The
// fan-out above used to trigger on "" and "docker.io" only, so a payload pinned
// as index.docker.io/... received a single credential under that exact name and
// hit the original bug again in a different spelling.
func isDockerHub(registry string) bool {
	switch strings.TrimSpace(registry) {
	case "", "docker.io", "index.docker.io", "registry-1.docker.io", "https://index.docker.io/v1/":
		return true
	}
	return false
}

// credentialCovers reports whether the credential written for payloadRegistry
// authenticates a pull of an image hosted on imageHost.
//
// It exists because the caller cannot answer this by comparing the two strings:
// a Docker Hub credential is written under three names at once, so an image on
// registry-1.docker.io IS covered by a credential built for docker.io. Comparing
// names directly warned that such an image would be pulled anonymously when the
// Secret authenticates it perfectly well — a false alarm on a correct
// configuration, which is the fastest way to teach someone to ignore warnings.
// Found in review.
func credentialCovers(payloadRegistry, imageHost string) bool {
	if isDockerHub(payloadRegistry) {
		return isDockerHub(imageHost)
	}
	return strings.TrimSpace(payloadRegistry) == strings.TrimSpace(imageHost)
}

// displayRegistry names the registry in a log line the way the operator typed
// it, rather than by whichever internal host happens to be listed first.
func displayRegistry(registry string) string {
	if registry == "" {
		return "docker.io"
	}
	return registry
}

// buildDockerConfigJSON renders the credential as a docker config document.
//
// Built here rather than via `kubectl create secret docker-registry` so the
// password never appears in a command line, where it would be readable from the
// process list on the node for as long as the command runs.
func buildDockerConfigJSON(registry, user, pass string) ([]byte, error) {
	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	entry := map[string]string{"username": user, "password": pass, "auth": auth}
	auths := map[string]any{}
	for _, host := range credentialHosts(registry) {
		auths[host] = entry
	}
	raw, err := json.Marshal(map[string]any{"auths": auths})
	if err != nil {
		return nil, fmt.Errorf("build the registry credential: %w", err)
	}
	return raw, nil
}

// secretExists reports whether the named Secret is already in the namespace.
//
// Only ever used to decide whether to print a line. It must not fail a run and
// must not claim knowledge it does not have: an error, or a --dry-run that
// prints the command instead of running it, both yield false, so the message is
// omitted rather than guessed at.
func secretExists(k kubectx, name string) bool {
	res, err := k.do(fmt.Sprintf("kubectl -n %s get secret %s --ignore-not-found -o name",
		ckpNamespace, shellQuote(name)))
	if err != nil {
		return false
	}
	return strings.TrimSpace(res.Stdout) != ""
}

// shellQuote wraps a string in single quotes for the remote shell. The patch is
// JSON, which contains double quotes but never single ones, so the simple form
// is sufficient here — the escape is kept anyway so a future caller with an
// apostrophe in it does not open a hole.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// clearPVORegistryCredential puts the operator back to pulling anonymously:
// no Secret, no mounted config.json, no DOCKER_CONFIG.
//
// The removals use the strategic-merge "$patch: delete" directive, which needs
// each list element named by that list's own merge key — and those differ:
// volumes, env and imagePullSecrets merge on "name", volumeMounts on
// "mountPath". Getting it wrong is at least loud (kubectl refuses with "does
// not contain declared merge key" rather than silently doing nothing), and the
// volume, mount and variable removals were checked with `kubectl patch --local
// --type=strategic` against a Deployment carrying an unrelated volume, mount
// and variable, all three of which survived.
//
// imagePullSecrets was added later, for the operator's own image pull, and
// merges on "name" like the other two. That is not taken on trust:
// TestClearPatchLeavesUnrelatedPullSecretsAlone applies this exact patch through
// kubectl's own strategic-merge implementation to a Deployment carrying a second,
// unrelated pull secret, and fails if it disappears.
func clearPVORegistryCredential(k kubectx, log io.Writer) error {
	patch := `{"spec":{"template":{"spec":{` +
		`"imagePullSecrets":[{"name":"` + pullSecretName + `","$patch":"delete"}],` +
		`"volumes":[{"name":"payload-pull","$patch":"delete"}],` +
		`"containers":[{"name":"manager",` +
		`"env":[{"name":"DOCKER_CONFIG","$patch":"delete"}],` +
		`"volumeMounts":[{"mountPath":"/etc/ckp/registry","$patch":"delete"}]}]` +
		`}}}}`

	// Drop the REFERENCE first, delete the Secret last — and do not wait for the
	// rollout in between.
	//
	// Waiting here was the same trap as in the seed path, but unconditional: this
	// patch always changes the pod template, so the new pod pulls the OLD image
	// anonymously. Against a private registry that cannot succeed, so the wait
	// burned its full timeout and aborted before the new image was ever set.
	//
	// Deleting without waiting is safe. Pods already running have long since
	// pulled and never read the Secret again, and any pod created from here on
	// carries no reference to it. The `&&` still means a failed patch leaves the
	// Secret in place.
	//
	// The reverse order has a window that fails closed in the worst way: delete
	// the Secret, then have the patch fail for any transient reason — an API
	// blip, an RBAC gap — and the Deployment is left naming an imagePullSecret
	// that no longer exists. Kubelet then refuses every pull outright, which is
	// strictly worse than the authenticated state it started in and worse than
	// the anonymous state it was heading for. Doing it this way, the same
	// failure leaves an unreferenced Secret lying around, which harms nothing
	// and the next run cleans up. Found in review.
	//
	// Nothing here may fail a run that is otherwise fine: on a first install
	// there is no Secret and no mount to remove, which is the common case.
	// The patch is a no-op when the volume is already absent;
	// --ignore-not-found covers the Secret.
	cmd := fmt.Sprintf(
		"kubectl -n %s patch deploy/platform-version-operator --type=strategic -p %s && "+
			"kubectl -n %s delete secret %s --ignore-not-found",
		ckpNamespace, shellQuote(patch), ckpNamespace, pullSecretName)
	if res, err := k.do(cmd); err != nil {
		return fmt.Errorf("remove the operator's stale registry credential: %w: %s", err, firstLine(res.Stderr))
	}
	logf(log, "operator set to pull anonymously (removed any stored registry credential)")
	return nil
}
