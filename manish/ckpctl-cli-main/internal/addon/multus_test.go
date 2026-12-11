package addon

import (
	"strconv"
	"strings"
	"testing"
)

// TestMultusCatalogRegistered proves multus is wired into the shared
// Registry in manifest mode (no Chart, no CR — unlike KubeVirt/CDI, the
// upstream manifest needs no custom resource applied after it).
func TestMultusCatalogRegistered(t *testing.T) {
	spec, ok := Registry["multus"]
	if !ok {
		t.Fatal(`Registry["multus"] not found`)
	}
	if spec.Chart != "" {
		t.Errorf("expected manifest mode (empty Chart), got Chart=%q", spec.Chart)
	}
	if len(spec.Manifests) != 1 {
		t.Fatalf("expected exactly one embedded manifest, got %d", len(spec.Manifests))
	}
	if spec.CR != "" {
		t.Errorf("multus needs no CR (unlike KubeVirt/CDI) — got CR=%q", spec.CR)
	}
	if spec.Namespace != "kube-system" {
		t.Errorf("expected namespace kube-system (matches the manifest's own SA/DaemonSet), got %q", spec.Namespace)
	}
	if spec.ManifestUpstreamPrefix == "" {
		t.Error("expected ManifestUpstreamPrefix set so offline installs actually redirect the image")
	}
}

// TestMultusManifestHasNoFloatingTag pins the exact bug this embed exists to
// avoid: the upstream v4.3.0 release manifest hardcodes the ROLLING tag
// ":snapshot-thick" on both the daemon container and the
// install-multus-binary initContainer (confirmed live against the real
// release asset, 2026-08-19) — left as-is, offline mirroring would pin
// nothing reproducible, and online installs would silently track whatever
// upstream pushes to "snapshot" next. Both must be the fixed ":v4.3.0-thick"
// tag (confirmed to exist on ghcr.io before pinning it).
func TestMultusManifestHasNoFloatingTag(t *testing.T) {
	if strings.Contains(multusDaemonsetYAML, "snapshot-thick") {
		t.Fatal("embedded manifest still references the floating :snapshot-thick tag — must be pinned to a real release tag")
	}
	if got := strings.Count(multusDaemonsetYAML, ":v4.3.0-thick"); got != 2 {
		t.Errorf("expected the pinned tag on exactly 2 image lines (daemon container + install-multus-binary initContainer), found %d", got)
	}
}

// TestMultusManifestContainsCRDAndDaemonSet is a structural sanity check on
// the embed: the upstream file ships the NetworkAttachmentDefinition CRD
// and the kube-multus-ds DaemonSet in ONE combined manifest (no separate CRD
// step needed, unlike Rook's snapshot-controller prerequisite).
func TestMultusManifestContainsCRDAndDaemonSet(t *testing.T) {
	for _, want := range []string{
		"kind: CustomResourceDefinition",
		"name: network-attachment-definitions.k8s.cni.cncf.io",
		"kind: DaemonSet",
		"name: kube-multus-ds",
	} {
		if !strings.Contains(multusDaemonsetYAML, want) {
			t.Errorf("embedded manifest missing %q", want)
		}
	}
}

// TestMultusRedirectManifestImages proves the offline image redirect
// actually rewrites both image references (daemon + init container) and is
// a no-op online — same contract TestRedirectManifestImages already pins
// for KubeVirt, exercised here against the real embedded manifest rather
// than a synthetic string.
func TestMultusRedirectManifestImages(t *testing.T) {
	online := regCtx{Offline: false, ImageReg: "docker.io"}
	if got := redirectManifestImages(multusDaemonsetYAML, multusSpec.ManifestUpstreamPrefix, online); got != multusDaemonsetYAML {
		t.Error("online redirect should be a no-op")
	}

	offline := regCtx{Offline: true, ImageReg: "registry.local:5000"}
	got := redirectManifestImages(multusDaemonsetYAML, multusSpec.ManifestUpstreamPrefix, offline)
	if strings.Contains(got, "ghcr.io") {
		t.Errorf("offline redirect should remove all ghcr.io refs, got a leftover reference")
	}
	if want, count := "registry.local:5000/k8snetworkplumbingwg/multus-cni:v4.3.0-thick", 2; strings.Count(got, want) != count {
		t.Errorf("expected %q exactly %d times (daemon + init container), got:\n%s", want, count, got)
	}
}

// TestMultusCRDNotDoubleDeleted documents why multusSpec has no CRDPurge:
// the CRD ships INSIDE Manifests, so runDelete's own manifest-deletion pass
// already removes it (see runDelete in addon.go) — a CRDPurge here would
// just delete the same CRD a second time. This test exists so a future edit
// adding CRDPurge back doesn't silently reintroduce that redundancy without
// someone reading this comment first.
func TestMultusCRDNotDoubleDeleted(t *testing.T) {
	if multusSpec.CRDPurge != "" {
		t.Errorf("multusSpec.CRDPurge should be empty — the CRD is already inside Manifests and gets deleted by runDelete's manifest pass; a CRDPurge would delete it twice, got %q", multusSpec.CRDPurge)
	}
	if multusSpec.CloudNote == "" {
		t.Error("expected a CloudNote warning that deleting this add-on removes the NAD CRD (and every NAD on the cluster) cluster-wide")
	}
}

// TestMultusRefusesDeleteWhileNADsExist pins the fix for a live-cluster
// review finding (PR #71, running Cloud Orbiter): `addon delete multus`
// silently destroyed every NetworkAttachmentDefinition cluster-wide,
// including ones Multus itself never created (it's a meta-plugin — every NAD
// comes from something layered on top). The check must query NADs
// CLUSTER-WIDE (-A), not just kube-system, since NADs are typically
// namespaced alongside the workloads that use them, not Multus's own ns.
func TestMultusRefusesDeleteWhileNADsExist(t *testing.T) {
	if strings.TrimSpace(multusSpec.RefuseDeleteIfExists) == "" {
		t.Fatal("expected RefuseDeleteIfExists set so `addon delete multus` refuses while NADs still exist")
	}
	if !strings.Contains(multusSpec.RefuseDeleteIfExists, "network-attachment-definitions.k8s.cni.cncf.io") {
		t.Errorf("expected the check to query the NAD resource, got %q", multusSpec.RefuseDeleteIfExists)
	}
	if !strings.Contains(multusSpec.RefuseDeleteIfExists, "-A") {
		t.Errorf("expected the check to be cluster-wide (-A), got %q", multusSpec.RefuseDeleteIfExists)
	}
}

// containerResource returns the request and limit declared for one resource
// ("memory" or "cpu") on the named container in the embedded DaemonSet. Hand-rolled rather than via a YAML
// library because this module has no third-party dependencies (see go.mod) —
// and a substring check is not good enough here: independent
// strings.Contains calls for the two values pass just as happily if they are
// swapped, which would put the limit BELOW the request and restore the very
// no-headroom condition this is meant to prevent.
func containerResource(t *testing.T, manifest, container, key string) (request, limit string) {
	t.Helper()
	lines := strings.Split(manifest, "\n")
	start := -1
	for i, l := range lines {
		if strings.TrimSpace(l) == "- name: "+container {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("container %q not found in the embedded manifest", container)
	}
	indent := strings.Index(lines[start], "- name:")
	var section string
	for _, l := range lines[start+1:] {
		trimmed := strings.TrimSpace(l)
		// Stop at the next sibling container, so we never read another
		// container's resources by accident.
		if strings.HasPrefix(trimmed, "- name: ") && strings.Index(l, "- name:") == indent {
			break
		}
		switch trimmed {
		case "requests:":
			section = "requests"
			continue
		case "limits:":
			section = "limits"
			continue
		}
		if v, ok := strings.CutPrefix(trimmed, key+":"); ok {
			v = strings.Trim(strings.TrimSpace(v), `"`)
			switch section {
			case "requests":
				request = v
			case "limits":
				limit = v
			}
		}
	}
	return request, limit
}

// TestMultusDaemonHasHeadroomAboveRequests pins the resource fix for the
// kube-multus daemon, raised after it was OOMKilled on two separate real
// clusters for two different reasons:
//
//   - CPU count. The Go runtime sizes itself by the number of CPUs, so a large
//     machine exceeds upstream's 50Mi however idle it is. Measured on the MBZ
//     bare-metal lab (128 cores / 503 GB) on 2026-08-21: OOMKilled, 8 restarts.
//   - Pod count. Measured on a Chennai control-plane node running 60 pods
//     (issue #73, the report that tracked the incident found while testing
//     #71): ~11Mi idle, past 50Mi under load.
//
// Memory is not throttleable: crossing the REQUEST does nothing, reaching the
// LIMIT is what triggers the cgroup OOM kill. Upstream sets limit == request,
// which leaves no headroom for either cause. The two values do different jobs
// and both moved:
//
//   - LIMIT (512Mi) is the runtime headroom — what stops the kill.
//   - REQUEST (128Mi) is scheduler accounting — what the kubelet reserves,
//     sized to observed usage on a busy node rather than the idle figure.
//
// The CPU limit is pinned too: 100m on a 128-core node is ~0.08% of the
// machine, and throttling the CNI shim delays every pod start on that node.
//
// Note the pod is Burstable, not Guaranteed — the install-multus-binary init
// container declares requests and no limits, so it never met the Guaranteed
// criteria either before or after. The inotify instance limit in the same
// issue is a SEPARATE trigger with its own fix (the sysctl raised in
// internal/deploy); it is not the cause of the memory growth.
func TestMultusDaemonHasHeadroomAboveRequests(t *testing.T) {
	memReq, memLim := containerResource(t, multusDaemonsetYAML, "kube-multus", "memory")
	if memReq != "128Mi" {
		t.Errorf("kube-multus memory REQUEST = %q, want %q (scheduler accounting, sized to busy-node usage)", memReq, "128Mi")
	}
	if memLim != "512Mi" {
		t.Errorf("kube-multus memory LIMIT = %q, want %q (the runtime headroom that stops the OOM kill)", memLim, "512Mi")
	}
	if memReq == memLim {
		t.Errorf("kube-multus memory request and limit are both %q — equal values leave zero headroom, which is the condition that OOMKilled it", memReq)
	}
	q, err := quantityBytes(memReq)
	if err != nil {
		t.Fatalf("unparseable memory request %q: %v", memReq, err)
	}
	l, err := quantityBytes(memLim)
	if err != nil {
		t.Fatalf("unparseable memory limit %q: %v", memLim, err)
	}
	if l <= q {
		t.Errorf("kube-multus memory limit %q is not above its request %q — a limit at or below the request is the no-headroom condition", memLim, memReq)
	}

	// CPU: upstream's 100m limit throttles the CNI shim on a large node, which
	// delays every pod start there. Pinned so it is not quietly reverted.
	cpuReq, cpuLim := containerResource(t, multusDaemonsetYAML, "kube-multus", "cpu")
	if cpuLim != "500m" {
		t.Errorf("kube-multus cpu LIMIT = %q, want %q — 100m on a many-core node throttles the CNI shim and delays pod starts", cpuLim, "500m")
	}
	if cpuReq != "100m" {
		t.Errorf("kube-multus cpu REQUEST = %q, want %q (upstream's value, deliberately unchanged)", cpuReq, "100m")
	}
	if cpuReq == cpuLim {
		t.Errorf("kube-multus cpu request and limit are both %q — no burst room for the CNI shim", cpuReq)
	}
}

// quantityBytes parses the Mi/Gi memory quantities this manifest uses, so the
// test can compare request against limit by VALUE rather than by string.
func quantityBytes(q string) (int64, error) {
	mult := int64(1)
	switch {
	case strings.HasSuffix(q, "Gi"):
		mult, q = 1<<30, strings.TrimSuffix(q, "Gi")
	case strings.HasSuffix(q, "Mi"):
		mult, q = 1<<20, strings.TrimSuffix(q, "Mi")
	case strings.HasSuffix(q, "Ki"):
		mult, q = 1<<10, strings.TrimSuffix(q, "Ki")
	}
	n, err := strconv.ParseInt(strings.TrimSpace(q), 10, 64)
	if err != nil {
		return 0, err
	}
	return n * mult, nil
}
