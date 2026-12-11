package addon

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// Both ceph-csi add-ons are registered, come from the UPSTREAM chart repo (not
// coredgehelm), and are pinned to the same release.
func TestCephCSIRegistered(t *testing.T) {
	for _, id := range []string{"ceph-csi-rbd", "ceph-csi-cephfs"} {
		spec, ok := Registry[id]
		if !ok {
			t.Fatalf("Registry[%q] missing", id)
		}
		if spec.UpstreamHelmRepo != cephCSIHelmRepo {
			t.Errorf("%s: UpstreamHelmRepo = %q, want the upstream ceph-csi repo %q", id, spec.UpstreamHelmRepo, cephCSIHelmRepo)
		}
		if spec.Version != cephCSIChartVersion {
			t.Errorf("%s: Version = %q, want %q", id, spec.Version, cephCSIChartVersion)
		}
		if spec.Chart != id {
			t.Errorf("%s: Chart = %q, want the upstream chart name %q", id, spec.Chart, id)
		}
		// The kernel clients must be loaded on EVERY node, not just storage nodes.
		if !strings.Contains(spec.PreNodes, "modprobe rbd") || !strings.Contains(spec.PreNodes, "modprobe ceph") {
			t.Errorf("%s: PreNodes must load the rbd and ceph kernel modules, got %q", id, spec.PreNodes)
		}
		// External Ceph: uninstalling the driver must never imply touching data.
		if !strings.Contains(spec.Summary, "EXTERNAL") {
			t.Errorf("%s: Summary must say the Ceph cluster is external, got %q", id, spec.Summary)
		}
	}

	// Separate namespaces are load-bearing: both charts create a ConfigMap named
	// ceph-csi-config, so a shared namespace makes the second install collide.
	if a, b := Registry["ceph-csi-rbd"].Namespace, Registry["ceph-csi-cephfs"].Namespace; a == b {
		t.Errorf("ceph-csi-rbd and ceph-csi-cephfs must NOT share namespace %q — both create a ceph-csi-config ConfigMap", a)
	}
}

// The Checks must name the resources the chart actually creates. Release name ==
// add-on ID, and the chart builds "<release>-nodeplugin"/"<release>-provisioner",
// so a rename on either side has to be caught here rather than by a 300s timeout
// against a resource that never existed.
func TestCephCSIChecksMatchChartResourceNames(t *testing.T) {
	for _, id := range []string{"ceph-csi-rbd", "ceph-csi-cephfs"} {
		spec := Registry[id]
		joined := strings.Join(spec.Checks, "\n")
		for _, want := range []string{
			"deploy/" + id + "-provisioner",
			"ds/" + id + "-nodeplugin",
			"-n " + spec.Namespace,
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s: Checks missing %q, got:\n%s", id, want, joined)
			}
		}
	}
}

// Values must render and carry every image the chart needs, at the pinned tags.
func TestCephCSIValuesRender(t *testing.T) {
	cfg := &model.Config{
		Masters: []model.Node{{Name: "m1", Role: model.RoleMaster}},
		Workers: []model.Node{{Name: "w1", Role: model.RoleWorker}, {Name: "w2", Role: model.RoleWorker}},
	}
	rc := resolve(cfg)

	for name, tmpl := range map[string]string{
		"ceph-csi-rbd": cephCSIRBDValues, "ceph-csi-cephfs": cephCSICephFSValues,
	} {
		rendered, err := renderTemplate(name, tmpl, cfg, rc, Options{})
		if err != nil {
			t.Fatalf("%s: render: %v", name, err)
		}
		for _, want := range []string{
			"quay.io/cephcsi/cephcsi",
			"registry.k8s.io/sig-storage/csi-node-driver-registrar",
			"registry.k8s.io/sig-storage/csi-provisioner",
			"registry.k8s.io/sig-storage/csi-attacher",
			"registry.k8s.io/sig-storage/csi-resizer",
			"registry.k8s.io/sig-storage/csi-snapshotter",
			"tag: " + cephCSIImageTag,
		} {
			if !strings.Contains(rendered, want) {
				t.Errorf("%s: rendered values missing %q, got:\n%s", name, want, rendered)
			}
		}
		// The chart hard-codes 3 provisioner replicas; on a small cluster that
		// strands two Pending forever. Must follow the worker count instead.
		if !strings.Contains(rendered, "replicaCount: 2") {
			t.Errorf("%s: provisioner replicaCount should follow the worker count (2), got:\n%s", name, rendered)
		}
		// Credentials and connection details are the site's, via --values. Nothing
		// resembling one may ever be baked into the catalog.
		for _, forbidden := range []string{"userKey", "userID", "monitors", "clusterID", "storageClass"} {
			if strings.Contains(rendered, forbidden) {
				t.Errorf("%s: catalog values must not set %q — that is site input via --values", name, forbidden)
			}
		}
	}
}

// Offline, every image host-swaps to the local registry while preserving the
// upstream repository path (the Img() contract), and no upstream host survives.
func TestCephCSIValuesOffline(t *testing.T) {
	cfg := &model.Config{
		Masters:  []model.Node{{Name: "m1", Role: model.RoleMaster}},
		Workers:  []model.Node{{Name: "w1"}, {Name: "w2"}, {Name: "w3"}},
		Online:   false,
		Registry: "registry.local:5000",
	}
	rc := resolve(cfg)

	for name, tmpl := range map[string]string{
		"ceph-csi-rbd": cephCSIRBDValues, "ceph-csi-cephfs": cephCSICephFSValues,
	} {
		rendered, err := renderTemplate(name, tmpl, cfg, rc, Options{})
		if err != nil {
			t.Fatalf("%s: render: %v", name, err)
		}
		for _, want := range []string{
			"registry.local:5000/cephcsi/cephcsi",
			"registry.local:5000/sig-storage/csi-provisioner",
			"registry.local:5000/sig-storage/csi-snapshotter",
		} {
			if !strings.Contains(rendered, want) {
				t.Errorf("%s: expected host-swapped path-preserving ref %q, got:\n%s", name, want, rendered)
			}
		}
		for _, host := range []string{"quay.io", "registry.k8s.io"} {
			if strings.Contains(rendered, host) {
				t.Errorf("%s: upstream host %q must be swapped offline, got:\n%s", name, host, rendered)
			}
		}
	}
}

// The ceph-csi csi-snapshotter SIDECAR must match the external-snapshotter
// RELEASE ckpctl embeds — not the controller image inside it.
//
// Those are two different versions on purpose, and it is upstream's own
// pairing: external-snapshotter's v8.5.0 release manifest pins
// snapshot-controller:v8.4.0. Verified against
// raw.githubusercontent.com/kubernetes-csi/external-snapshotter/v8.5.0/deploy/
// kubernetes/snapshot-controller/setup-snapshot-controller.yaml. Both
// examples/images/snapshot-controller.txt and docs/addon-sources.md say so, the
// former with an explicit "do not 'fix' the mismatch".
//
// The previous version of this test compared the sidecar against a hardcoded
// "v8.5.0" and a Summary substring, so it could not tell the release from the
// controller image and would pass whatever either one said. Rewriting it to
// compare against the CONTROLLER image looked like the fix and is wrong — it
// would demand a controller upstream does not ship with this release. The
// invariant that actually holds is sidecar-to-RELEASE, with the controller
// image pinned separately to whatever that release ships.
func TestCephCSISnapshotterMatchesEmbeddedSnapshotController(t *testing.T) {
	// The release is the version the embedded manifest set is named for, read
	// from the embed directives rather than restated, so it cannot drift.
	rookSrc, err := os.ReadFile("rook.go")
	if err != nil {
		t.Fatal(err)
	}
	relRE := regexp.MustCompile(`snapshot-controller-setup-(v\d+\.\d+\.\d+)\.yaml`)
	rel := relRE.FindStringSubmatch(string(rookSrc))
	if rel == nil {
		t.Fatal("cannot determine the embedded external-snapshotter release from rook.go")
	}
	release := rel[1]

	if cephCSISnapshotterImageTag != release {
		t.Errorf("ceph-csi csi-snapshotter %s != the embedded external-snapshotter release %s — "+
			"the sidecar and the CRDs must come from one release or snapshots half-work",
			cephCSISnapshotterImageTag, release)
	}

	// And pin the controller image to what that release actually ships, so a
	// well-meaning "version alignment" cannot quietly move it to a pairing
	// upstream does not test. Update this only alongside the embedded manifests.
	const upstreamController = "v8.4.0" // what external-snapshotter v8.5.0 pins
	imgRE := regexp.MustCompile(`image:\s*\S*/snapshot-controller:(\S+)`)
	m := imgRE.FindStringSubmatch(snapshotControllerSetup)
	if m == nil {
		t.Fatal("no snapshot-controller image found in the embedded setup manifest")
	}
	if m[1] != upstreamController {
		t.Errorf("embedded snapshot-controller image is %s, want %s — that is the image the %s "+
			"release manifest pins upstream. If you are bumping the release, update the embeds, "+
			"examples/images/snapshot-controller.txt, examples/images/rook-ceph.txt and "+
			"docs/addon-sources.md together", m[1], upstreamController, release)
	}
}
