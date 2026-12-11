package addon

import (
	"strings"
	"testing"
)

// TestSnapshotControllerHardenedSecurityContext pins the four Aikido findings
// (NGCO-270/273/272/271) that all pointed at snapshot-controller-setup-v8.5.0.yaml.
// Every control below maps to a ticket:
//
//   - runAsNonRoot + runAsUser:65532  -> NGCO-270 "Container running as root"
//   - capabilities.drop: [ALL]        -> NGCO-273 "eavesdrop on traffic"
//     (drops CAP_NET_RAW, the capability that makes ARP/packet sniffing possible)
//   - allowPrivilegeEscalation: false -> NGCO-271 "gain more privileges than parent"
//   - readOnlyRootFilesystem + the    -> NGCO-272 "Default security context allows
//     seccompProfile: RuntimeDefault     pods to access host system"
//
// The upstream image declares `User=""`/0 in its config, so absent these
// declarations the container really would have run as root — the process
// happens to drop privileges itself, but nothing in the manifest said so and
// no admission policy could enforce it.
//
// WHERE each control sits is as load-bearing as whether it is present, so this
// test walks the document structurally rather than substring-matching the raw
// text (Copilot review). Kubernetes only honours runAsNonRoot/runAsUser/
// fsGroup/seccompProfile at spec.template.spec, and allowPrivilegeEscalation/
// capabilities/readOnlyRootFilesystem at the container. Indenting a block one
// level too deep silently disables it, and a substring sweep cannot see that.
func TestSnapshotControllerHardenedSecurityContext(t *testing.T) {
	manifests := Registry["snapshot-controller"].Manifests
	if len(manifests) == 0 {
		t.Fatal("snapshot-controller catalog entry has no manifests")
	}

	// The setup manifest is the one that carries the Deployment.
	var setup string
	for _, m := range manifests {
		if strings.Contains(m, "kind: Deployment") {
			setup = m
			break
		}
	}
	if setup == "" {
		t.Fatal("no Deployment manifest found in snapshot-controller catalog entry")
	}

	doc := yamlLines(setup)
	podSpec := mustBlock(t, doc, "spec", "template", "spec")

	// ---- pod-level securityContext (spec.template.spec.securityContext) ----
	podCtx, ok := yamlField(podSpec, "securityContext")
	if !ok {
		t.Fatal("no pod-level securityContext under spec.template.spec — " +
			"the runAsNonRoot/fsGroup/seccompProfile controls only apply here")
	}
	assertScalar(t, podCtx, "pod securityContext", map[string]string{
		"runAsNonRoot": "true",
		"runAsUser":    "65532",
	})
	seccomp, ok := yamlField(podCtx, "seccompProfile")
	if !ok {
		t.Error("pod securityContext has no seccompProfile (NGCO-272)")
	} else {
		assertScalar(t, seccomp, "pod seccompProfile", map[string]string{"type": "RuntimeDefault"})
	}

	// ---- container-level securityContext (containers[0].securityContext) ----
	containers, ok := yamlField(podSpec, "containers")
	if !ok {
		t.Fatal("spec.template.spec has no containers")
	}
	items := yamlListItems(containers)
	if len(items) == 0 {
		t.Fatal("containers list is empty")
	}
	ctr := items[0]
	ctrCtx, ok := yamlField(ctr, "securityContext")
	if !ok {
		t.Fatal("container has no securityContext — allowPrivilegeEscalation/" +
			"capabilities/readOnlyRootFilesystem are ignored at pod level")
	}
	assertScalar(t, ctrCtx, "container securityContext", map[string]string{
		"allowPrivilegeEscalation": "false",
		"readOnlyRootFilesystem":   "true",
	})
	caps, ok := yamlField(ctrCtx, "capabilities")
	if !ok {
		t.Fatal("container securityContext has no capabilities block (NGCO-273)")
	}
	drop, ok := yamlField(caps, "drop")
	if !ok || !yamlHasScalarItem(drop, "ALL") {
		t.Errorf("capabilities.drop must contain ALL (drops CAP_NET_RAW), got:\n%s",
			strings.Join(drop, "\n"))
	}

	// ---- /tmp emptyDir, LINKED to the mount by volume name ----
	// PRECAUTIONARY, not required by any known release: snapshot-controller
	// leader election is API-based (Lease objects), so it should not need local
	// scratch at all. The emptyDir is cheap insurance for a release that writes
	// to /tmp under a read-only rootfs, and this assertion exists so it cannot
	// be dropped by accident. Do not go looking for the release that needed it
	// — there isn't one on record (Rakesh review).
	// Asserting "a /tmp mount exists" and "an emptyDir exists"
	// separately would pass on a manifest where they belong to different
	// volumes, so resolve the mount's name and look that name up in
	// spec.template.spec.volumes.
	if val, _ := yamlValue(ctrCtx, "readOnlyRootFilesystem"); val != "true" {
		return // nothing to guarantee
	}
	mounts, ok := yamlField(ctr, "volumeMounts")
	if !ok {
		t.Fatal("readOnlyRootFilesystem is set but the container has no volumeMounts")
	}
	var tmpVol string
	for _, m := range yamlListItems(mounts) {
		if p, _ := yamlValue(m, "mountPath"); p == "/tmp" {
			tmpVol, _ = yamlValue(m, "name")
		}
	}
	if tmpVol == "" {
		t.Fatal("readOnlyRootFilesystem is set but no volumeMount targets /tmp; " +
			"see the note above — this is precautionary cover for a release that " +
			"needs local scratch under a read-only rootfs")
	}
	volumes, ok := yamlField(podSpec, "volumes")
	if !ok {
		t.Fatalf("volumeMount %q targets /tmp but spec.template.spec has no volumes", tmpVol)
	}
	found := false
	for _, v := range yamlListItems(volumes) {
		if n, _ := yamlValue(v, "name"); n != tmpVol {
			continue
		}
		found = true
		if _, isEmptyDir := yamlValue(v, "emptyDir"); !isEmptyDir {
			t.Errorf("volume %q backing /tmp is not an emptyDir:\n%s", tmpVol, strings.Join(v, "\n"))
		}
	}
	if !found {
		t.Errorf("volumeMount %q targets /tmp but no volume of that name is declared", tmpVol)
	}
}

// assertScalar checks a set of key: value pairs directly inside block.
func assertScalar(t *testing.T, block []string, where string, want map[string]string) {
	t.Helper()
	for k, v := range want {
		got, ok := yamlValue(block, k)
		if !ok {
			t.Errorf("%s is missing %s (expected %q)", where, k, v)
			continue
		}
		if got != v {
			t.Errorf("%s: %s = %q, want %q", where, k, got, v)
		}
	}
}

// mustBlock walks a key path from the document root, failing the test with the
// path element that could not be resolved.
func mustBlock(t *testing.T, block []string, path ...string) []string {
	t.Helper()
	for i, key := range path {
		next, ok := yamlField(block, key)
		if !ok {
			t.Fatalf("could not resolve %s: no %q at that level", strings.Join(path[:i+1], "."), key)
		}
		block = next
	}
	return block
}

// ---------------------------------------------------------------------------
// A deliberately minimal, indentation-aware YAML reader.
//
// ckpctl carries no third-party dependencies (empty go.mod, single static
// binary), so there is no Deployment type to deserialize into. These helpers
// cover exactly the subset the manifests use — block mappings, block
// sequences, and plain scalars — which is enough to tell "this key is under
// the pod spec" from "this key is under the container", the distinction the
// substring version of this test could not make.
// ---------------------------------------------------------------------------

// yamlLines splits a document into lines, dropping the trailing empty one.
func yamlLines(s string) []string {
	lines := strings.Split(s, "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// yamlIndent reports a line's leading-space count.
func yamlIndent(s string) int {
	return len(s) - len(strings.TrimLeft(s, " "))
}

// yamlSkip reports whether a line carries no structure (blank, comment, or a
// document separator) and should be ignored when deducing a block's indent.
func yamlSkip(s string) bool {
	t := strings.TrimSpace(s)
	return t == "" || strings.HasPrefix(t, "#") || t == "---"
}

// yamlBaseIndent is the indent of a block's own keys: the shallowest
// structural line in it.
func yamlBaseIndent(block []string) int {
	base := -1
	for _, l := range block {
		if yamlSkip(l) {
			continue
		}
		if n := yamlIndent(l); base < 0 || n < base {
			base = n
		}
	}
	return base
}

// yamlField returns the lines nested under key, where key is a mapping key at
// block's own indent level. A key whose value is inline (`emptyDir: {}`)
// yields an empty, non-nil block — use yamlValue for scalars.
func yamlField(block []string, key string) ([]string, bool) {
	base := yamlBaseIndent(block)
	if base < 0 {
		return nil, false
	}
	prefix := key + ":"
	for i, l := range block {
		if yamlSkip(l) || yamlIndent(l) != base {
			continue
		}
		t := strings.TrimSpace(l)
		if t != prefix && !strings.HasPrefix(t, prefix+" ") {
			continue
		}
		// Collect everything indented deeper than the key itself.
		var out []string
		for _, n := range block[i+1:] {
			if yamlSkip(n) {
				out = append(out, n)
				continue
			}
			if yamlIndent(n) <= base {
				break
			}
			out = append(out, n)
		}
		if out == nil {
			out = []string{}
		}
		return out, true
	}
	return nil, false
}

// yamlValue returns the scalar on the same line as key, with surrounding
// quotes stripped. The bool reports whether the key exists at all, so a key
// with an empty or structured value ("emptyDir: {}") is still distinguishable
// from an absent one.
func yamlValue(block []string, key string) (string, bool) {
	base := yamlBaseIndent(block)
	if base < 0 {
		return "", false
	}
	prefix := key + ":"
	for _, l := range block {
		if yamlSkip(l) || yamlIndent(l) != base {
			continue
		}
		t := strings.TrimSpace(l)
		// A sequence item's first key sits behind "- ".
		t = strings.TrimPrefix(t, "- ")
		if !strings.HasPrefix(t, prefix) {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(t, prefix))
		if i := strings.Index(v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		return strings.Trim(v, `"'`), true
	}
	return "", false
}

// yamlListItems splits a block sequence into one block per item, de-denting
// each so its keys line up (the "- " marker becomes plain indent).
func yamlListItems(block []string) [][]string {
	base := yamlBaseIndent(block)
	if base < 0 {
		return nil
	}
	var items [][]string
	var cur []string
	for _, l := range block {
		if yamlSkip(l) {
			if cur != nil {
				cur = append(cur, l)
			}
			continue
		}
		isMarker := yamlIndent(l) == base && strings.HasPrefix(strings.TrimSpace(l), "- ")
		if isMarker {
			if cur != nil {
				items = append(items, cur)
			}
			// Turn "- name: x" into "  name: x" so the item reads as a mapping.
			cur = []string{strings.Replace(l, "- ", "  ", 1)}
			continue
		}
		if cur != nil {
			cur = append(cur, l)
		}
	}
	if cur != nil {
		items = append(items, cur)
	}
	return items
}

// yamlHasScalarItem reports whether a block sequence of plain scalars contains
// want (`drop:` / `- ALL`).
func yamlHasScalarItem(block []string, want string) bool {
	for _, l := range block {
		if yamlSkip(l) {
			continue
		}
		t := strings.TrimSpace(l)
		if !strings.HasPrefix(t, "- ") {
			continue
		}
		if strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "- ")), `"'`) == want {
			return true
		}
	}
	return false
}
