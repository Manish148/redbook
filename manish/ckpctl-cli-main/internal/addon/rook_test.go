package addon

import (
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// TestRookValuesRender proves the Rook operator/cluster Values templates parse
// and render valid-looking YAML across the node-count branches that pick
// mon.count / pool replica size, and that OSDs are pinned to the worker nodes
// (never the master) when distinct workers exist.
func TestRookValuesRender(t *testing.T) {
	cases := []struct {
		name       string
		masters    int
		workers    int
		wantMon    string
		wantSize   string
		wantPinned bool // storage.nodes lists workers (useAllNodes:false)
	}{
		{"single-node", 1, 0, "count: 1", "size: 1", false},
		{"two-node", 1, 1, "count: 1", "size: 2", true},
		{"three-plus-three", 3, 3, "count: 3", "size: 3", true},
	}
	spec := Registry["rook-ceph"]
	// operator + ceph-csi-drivers pre-charts, then the cluster chart.
	if len(spec.PreChart) != 2 {
		t.Fatalf(`Registry["rook-ceph"].PreChart should have 2 entries (operator, ceph-csi-drivers), got %d`, len(spec.PreChart))
	}
	if len(spec.PreApply) == 0 {
		t.Fatal(`Registry["rook-ceph"].PreApply must carry the external-snapshotter manifests`)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := &model.Config{}
			for i := 0; i < c.masters; i++ {
				cfg.Masters = append(cfg.Masters, model.Node{Name: "m", Role: model.RoleMaster})
			}
			for i := 0; i < c.workers; i++ {
				cfg.Workers = append(cfg.Workers, model.Node{Name: "w", Role: model.RoleWorker})
			}
			rc := resolve(cfg)
			o := Options{}

			opRendered, err := renderTemplate("rook-ceph-operator", rookOperatorValues, cfg, rc, o)
			if err != nil {
				t.Fatalf("operator values render: %v", err)
			}
			if !strings.Contains(opRendered, "docker.io/rook/ceph") {
				t.Errorf("operator values missing redirected image, got:\n%s", opRendered)
			}

			clusterRendered, err := renderTemplate("rook-ceph-cluster", rookClusterValues, cfg, rc, o)
			if err != nil {
				t.Fatalf("cluster values render: %v", err)
			}
			if !strings.Contains(clusterRendered, c.wantMon) {
				t.Errorf("%s: expected %q in rendered values, got:\n%s", c.name, c.wantMon, clusterRendered)
			}
			if !strings.Contains(clusterRendered, c.wantSize) {
				t.Errorf("%s: expected %q in rendered values, got:\n%s", c.name, c.wantSize, clusterRendered)
			}
			pinned := strings.Contains(clusterRendered, "useAllNodes: false")
			if pinned != c.wantPinned {
				t.Errorf("%s: OSD worker-pinning present=%v, want %v\n%s", c.name, pinned, c.wantPinned, clusterRendered)
			}
			if !strings.Contains(clusterRendered, "quay.io/ceph/ceph") {
				t.Errorf("%s: missing ceph image, got:\n%s", c.name, clusterRendered)
			}
			// File + Block + Object must ALL be enabled (item d).
			for _, sc := range []string{"name: ceph-block", "name: ceph-filesystem", "name: ceph-bucket"} {
				if !strings.Contains(clusterRendered, sc) {
					t.Errorf("%s: expected StorageClass %q enabled, got:\n%s", c.name, sc, clusterRendered)
				}
			}
			// rbd + cephfs VolumeSnapshotClasses enabled (item f).
			if !strings.Contains(clusterRendered, "cephBlockPoolsVolumeSnapshotClass") ||
				!strings.Contains(clusterRendered, "cephFileSystemVolumeSnapshotClass") {
				t.Errorf("%s: expected VolumeSnapshotClasses enabled, got:\n%s", c.name, clusterRendered)
			}
		})
	}
}

// TestRookChartSource proves Rook's charts resolve to their OWN upstream repos —
// NOT the Coredge coredgehelm convention the core CKP catalog uses — both online
// (classic HTTP helm repo) and offline (the generic charts/ delta-bundle path).
func TestRookChartSource(t *testing.T) {
	spec := Registry["rook-ceph"]
	if spec.UpstreamHelmRepo == "" {
		t.Fatal(`Registry["rook-ceph"].UpstreamHelmRepo must be set (Rook is not a Coredge chart)`)
	}
	for i, pc := range spec.PreChart {
		if pc.UpstreamHelmRepo == "" {
			t.Fatalf(`Registry["rook-ceph"].PreChart[%d] (%s) UpstreamHelmRepo must be set`, i, pc.ID)
		}
	}

	online := regCtx{Offline: false, HelmReg: "registry-1.docker.io", HelmRepo: "coredgehelm"}
	script := installScript(spec, online, spec.Version, "")
	if strings.Contains(script, "coredgehelm") {
		t.Errorf("online Rook install must NOT reference coredgehelm, got:\n%s", script)
	}
	if !strings.Contains(script, "helm repo add") || !strings.Contains(script, rookHelmRepo) {
		t.Errorf("online Rook install must add the upstream Helm repo %q, got:\n%s", rookHelmRepo, script)
	}

	offline := regCtx{Offline: true, HelmReg: "registry.local:5000", HelmRepo: "coredgehelm"}
	script = installScript(spec, offline, spec.Version, "")
	if strings.Contains(script, "coredgehelm") {
		t.Errorf("offline Rook install must NOT reference coredgehelm, got:\n%s", script)
	}
	if !strings.Contains(script, "oci://registry.local:5000/charts/rook-ceph-cluster") {
		t.Errorf("offline Rook install must use the generic charts/ delta-bundle path, got:\n%s", script)
	}
}

// TestRookValuesOffline proves the Img() redirect host-swaps while PRESERVING
// the upstream repository path when offline (unlike the coredgeio-flatten the
// core CKP catalog uses).
func TestRookValuesOffline(t *testing.T) {
	cfg := &model.Config{
		Masters:  []model.Node{{Name: "m1", Role: model.RoleMaster}},
		Workers:  []model.Node{{Name: "w1"}, {Name: "w2"}, {Name: "w3"}},
		Online:   false,
		Registry: "registry.local:5000",
	}
	rc := resolve(cfg)
	rendered, err := renderTemplate("rook-ceph-cluster", rookClusterValues, cfg, rc, Options{})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(rendered, "registry.local:5000/ceph/ceph") {
		t.Errorf("expected host-swapped path-preserved image ref, got:\n%s", rendered)
	}
	if strings.Contains(rendered, "quay.io") {
		t.Errorf("upstream host quay.io should have been swapped offline, got:\n%s", rendered)
	}
	// OSDs pinned to the named workers (item e).
	if !strings.Contains(rendered, `- name: "w1"`) || strings.Contains(rendered, `- name: "m1"`) {
		t.Errorf("expected OSDs pinned to workers only, got:\n%s", rendered)
	}
}
