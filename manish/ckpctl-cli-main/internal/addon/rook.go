// Rook-Ceph: distributed File + Block + Object storage via Ceph, using Rook's
// own OFFICIAL Helm charts (CLAUDE.md invariant #6). Rook v1.20 ships as THREE
// charts that together give WORKING CSI provisioning:
//
//  1. rook-ceph          — the operator + the ceph-csi-operator subchart + CRDs.
//  2. ceph-csi-drivers   — the CSI *Driver* CRs. REQUIRED in v1.20: the
//     ceph-csi-operator does NOT auto-create them, and the
//     Rook docs state the drivers "will fail if only
//     configured with the chart defaults". This is the chart
//     that makes PVCs actually bind (the piece missing from
//     earlier runs, where only 1+3 were installed and every
//     PVC stayed Pending because no csi-rbdplugin deployed).
//  3. rook-ceph-cluster  — the CephCluster + pools + StorageClasses + snapshotclasses.
//
// Spec.PreChart installs 1 then 2 before the main chart (3), so all three still
// install/uninstall as one ckpctl add-on id ("rook-ceph").
//
// Source (docs/addon-sources.md): https://charts.rook.io/release for rook-ceph +
// rook-ceph-cluster, and https://ceph.github.io/ceph-csi-operator for
// ceph-csi-drivers — all open-source (Apache-2.0). Images keep their upstream
// paths (docker.io/rook/ceph, quay.io/ceph/ceph, quay.io/cephcsi/*,
// registry.k8s.io/sig-storage/*) and are host-swapped (renderCtx.Img) offline.
//
// CSI images offline: the ceph-csi-drivers Driver CRs pull their driver-pod images
// from an imageSet ConfigMap (rook-csi-operator-image-set-configmap) that the Rook
// operator generates from its csi.* image settings — so redirecting csi.* in
// rookOperatorValues is what points the driver pods at the local registry. The
// offline node baseline additionally mirrors registry.k8s.io / quay.io -> the local
// registry (see internal/deploy), a belt-and-suspenders for any untemplated ref.
package addon

import (
	_ "embed"
)

// external-snapshotter v8.5.0 (matches Rook v1.20.2's csi-snapshotter sidecar).
// Cluster-scoped VolumeSnapshot CRDs + the snapshot-controller — Rook ships
// neither, but its VolumeSnapshotClasses and KubeVirt VM snapshots need them.
//
//go:embed snapshot-crd-volumesnapshotclasses-v8.5.0.yaml
var snapshotCRDClasses string

//go:embed snapshot-crd-volumesnapshotcontents-v8.5.0.yaml
var snapshotCRDContents string

//go:embed snapshot-crd-volumesnapshots-v8.5.0.yaml
var snapshotCRDSnapshots string

//go:embed snapshot-controller-rbac-v8.5.0.yaml
var snapshotControllerRBAC string

//go:embed snapshot-controller-setup-v8.5.0.yaml
var snapshotControllerSetup string

// init folds the Rook-Ceph spec into the main Registry, same pattern as csi.go.
func init() {
	for k, v := range rookCatalog {
		Registry[k] = v
	}
}

const (
	rookVersion           = "v1.20.2" // rook-ceph + rook-ceph-cluster chart version
	cephImageTag          = "v19.2.4" // Ceph Squid
	cephCsiDriversVersion = "1.0.4"   // ceph-csi-drivers chart (matches rook's pinned ceph-csi-operator 1.0.4)
)

// defaultOSDDeviceFilter selects the raw OSD data disk on a storage node: a
// second+ virtio/scsi/nvme disk (e.g. the attached Cinder volume /dev/vdb), never
// the OS disk (vda/sda/nvme0n1). Override via `--values` (storage.deviceFilter).
const defaultOSDDeviceFilter = "^vd[b-z]|^sd[b-z]|^nvme[1-9]"

// rookNodePrep installs the LVM + RBD/NBD kernel bits every storage node needs
// for Ceph OSDs and RBD-backed PVCs.
const rookNodePrep = `export DEBIAN_FRONTEND=noninteractive
if command -v apt-get >/dev/null 2>&1; then apt-get update -y >/dev/null 2>&1 || true; apt-get install -y lvm2 >/dev/null 2>&1 || true
elif command -v dnf >/dev/null 2>&1; then dnf install -y lvm2 >/dev/null 2>&1 || true
fi
modprobe rbd || true; modprobe nbd 2>/dev/null || true`

// rookHelmRepo is Rook's own official Helm repo. cephCsiOperatorHelmRepo hosts the
// ceph-csi-drivers chart. Both are UPSTREAM (not Coredge-mirrored) — see
// docs/addon-sources.md.
const (
	rookHelmRepo            = "https://charts.rook.io/release"
	cephCsiOperatorHelmRepo = "https://ceph.github.io/ceph-csi-operator"
)

var rookCatalog = map[string]Spec{
	// The same embedded external-snapshotter manifests rook-ceph PreApplies,
	// promoted to a standalone add-on for clusters that need CSI snapshots
	// WITHOUT Rook (velero --features=EnableCSI, lightbits, cinder). Official
	// lifecycle: external-snapshotter ships no Helm chart — kubectl apply of
	// its release manifests IS the upstream install method. Server-side apply
	// makes it a no-op on clusters where rook-ceph already applied them.
	"snapshot-controller": {
		ID: "snapshot-controller", Namespace: "kube-system",
		Manifests: []string{
			snapshotCRDClasses, snapshotCRDContents, snapshotCRDSnapshots,
			snapshotControllerRBAC, snapshotControllerSetup,
		},
		ManifestUpstreamPrefix: "registry.k8s.io",
		Checks:                 []string{`kubectl -n kube-system rollout status deploy/snapshot-controller --timeout=300s`},
		Summary:                "external-snapshotter v8.5.0: VolumeSnapshot CRDs + snapshot-controller (kube-system). Prerequisite for CSI snapshots (velero CSI, lightbits); rook-ceph already includes it.",
		CloudNote: "`addon delete snapshot-controller` removes the VolumeSnapshot CRDs cluster-wide — do not delete " +
			"it while rook-ceph or another CSI driver still uses snapshots.",
	},
	"rook-ceph": {
		ID: "rook-ceph", Chart: "rook-ceph-cluster", Namespace: "rook-ceph", Version: rookVersion,
		Values: rookClusterValues, UpstreamHelmRepo: rookHelmRepo,
		PreNodes: rookNodePrep,
		// Cluster-scoped snapshot prerequisites (Rook references but does not ship).
		PreApply: []string{
			snapshotCRDClasses, snapshotCRDContents, snapshotCRDSnapshots,
			snapshotControllerRBAC, snapshotControllerSetup,
		},
		PreApplyImagePrefix: "registry.k8s.io",
		// 1) operator (+ ceph-csi-operator subchart + CRDs), 2) the Driver CRs.
		PreChart: []SubChart{
			{ID: "rook-ceph-operator", Chart: "rook-ceph", Namespace: "rook-ceph", Version: rookVersion,
				Values: rookOperatorValues, UpstreamHelmRepo: rookHelmRepo},
			{ID: "ceph-csi-drivers", Chart: "ceph-csi-drivers", Namespace: "rook-ceph", Version: cephCsiDriversVersion,
				Values: cephCsiDriversValues, UpstreamHelmRepo: cephCsiOperatorHelmRepo},
		},
		Checks: []string{
			`kubectl -n rook-ceph rollout status deploy/rook-ceph-operator --timeout=300s`,
			`kubectl -n rook-ceph wait cephcluster rook-ceph --for=jsonpath='{.status.phase}'=Ready --timeout=600s || true`,
			`kubectl get sc ceph-block ceph-filesystem ceph-bucket 2>/dev/null || true`,
		},
		// Purge Rook CRDs + the ceph-csi-operator CRDs (csi.ceph.io) + the
		// object-bucket CRDs (objectbucket.io) Rook v1.20 installs — a live teardown
		// showed the csi.ceph.io CRDs + finalized CRs are left behind otherwise,
		// blocking ns deletion. The external-snapshotter CRDs are intentionally left
		// (cluster-shared).
		CRDPurge: `kubectl get crd -o name 2>/dev/null | grep -E '\.(rook\.io|csi\.ceph\.io|objectbucket\.io)$' | xargs -r kubectl delete --timeout=120s`,
		Summary: "Rook v1.20.2 + Ceph Squid v19.2.4 — File (CephFS 'ceph-filesystem'), Block (RBD 'ceph-block', " +
			"default StorageClass) and Object (RGW/S3 'ceph-bucket') storage, with WORKING CSI provisioning " +
			"(ceph-csi-drivers) and rbd/cephfs VolumeSnapshotClasses. OSDs run on WORKER nodes ONLY (never " +
			"masters); each storage node needs an EMPTY RAW DISK (deviceFilter '" + defaultOSDDeviceFilter +
			"', override via --values).",
		CloudNote: "CRDPurge removes CRDs/finalizers only — it does NOT zap node disks, remove /var/lib/rook, or " +
			"delete the external-snapshotter/snapshot-controller (cluster-shared). Do disk cleanup manually " +
			"(sgdisk --zap-all, rm -rf /var/lib/rook) after uninstall.",
	},
}

// ---- UPSTREAM override values (verified against the real chart source at the
// pinned tags; see docs/addon-sources.md for exact URLs) ----

// rookOperatorValues overrides the rook-ceph (operator) chart's image and the CSI
// sidecar image REPOSITORIES only (via .Img — online passthrough, offline
// host-swap preserving the upstream path); the chart's own pinned tags for
// v1.20.2 are left to win. In v1.20 the ceph-csi-operator subchart manages the
// drivers, and the Rook operator turns these csi.* settings into the
// rook-csi-operator-image-set-configmap the ceph-csi-drivers Driver CRs read — so
// redirecting them here is what makes the offline driver pods pull locally. The
// ceph-csi-operator's OWN manager image is redirected too, or helm --wait hangs on
// its ImagePullBackOff offline.
const rookOperatorValues = `image:
  repository: {{ .Img "docker.io/rook/ceph" }}
  tag: v1.20.2
csi:
  # installCsiOperator stays at the chart default (true). These repositories feed
  # the imageSet ConfigMap the ceph-csi-drivers Driver CRs consume.
  cephcsi:
    repository: {{ .Img "quay.io/cephcsi/cephcsi" }}
  registrar:
    repository: {{ .Img "registry.k8s.io/sig-storage/csi-node-driver-registrar" }}
  provisioner:
    repository: {{ .Img "registry.k8s.io/sig-storage/csi-provisioner" }}
  snapshotter:
    repository: {{ .Img "registry.k8s.io/sig-storage/csi-snapshotter" }}
  attacher:
    repository: {{ .Img "registry.k8s.io/sig-storage/csi-attacher" }}
  resizer:
    repository: {{ .Img "registry.k8s.io/sig-storage/csi-resizer" }}
ceph-csi-operator:
  controllerManager:
    manager:
      image:
        repository: {{ .Img "quay.io/cephcsi/ceph-csi-operator" }}
        tag: v1.0.4
`

// cephCsiDriversValues is the Rook-recommended values for the ceph-csi-drivers
// chart (rook/deploy/charts/ceph-csi-drivers/values.yaml @ v1.20.2), verbatim:
// enable the rbd + cephfs drivers with the Rook-convention driver names, and
// point at the imageSet ConfigMap the Rook operator creates. No image fields here
// (the drivers resolve images through that ConfigMap), so this is static.
const cephCsiDriversValues = `operatorConfig:
  namespace: rook-ceph
  driverSpecDefaults:
    imageSet:
      name: rook-csi-operator-image-set-configmap
    nodePlugin:
      priorityClassName: system-node-critical
    controllerPlugin:
      priorityClassName: system-cluster-critical
drivers:
  rbd:
    enabled: true
    name: rook-ceph.rbd.csi.ceph.com
    # the chart's PER-DRIVER default is "none" (and per-driver beats
    # driverSpecDefaults), which deploys the rbd ctrlplugin WITHOUT a
    # csi-snapshotter sidecar → every VolumeSnapshot waits forever (hit live
    # 2026-07-10). volumeSnapshot restores the sidecar.
    snapshotPolicy: volumeSnapshot
  cephfs:
    enabled: true
    name: rook-ceph.cephfs.csi.ceph.com
    snapshotPolicy: volumeSnapshot
  nfs:
    enabled: false
    name: rook-ceph.nfs.csi.ceph.com
  nvmeof:
    enabled: false
    name: rook-ceph.nvmeof.csi.ceph.com
`

// rookClusterValues configures the CephCluster + pools + StorageClasses via the
// rook-ceph-cluster chart. Field names/nesting verified against the chart's own
// values.yaml at v1.20.2. OSDs are pinned to the WORKER nodes (storage.nodes) so
// they never land on a master's disk (item e); pools are replicated to the node
// count with failureDomain=host. File (CephFS), Block (RBD, default) and Object
// (RGW/S3) are all enabled, plus rbd + cephfs VolumeSnapshotClasses (which need the
// snapshot CRDs installed via PreApply first).
const rookClusterValues = `operatorNamespace: rook-ceph
toolbox:
  enabled: true
cephImage:
  repository: {{ .Img "quay.io/ceph/ceph" }}
  tag: ` + cephImageTag + `
  allowUnsupported: false
cephClusterSpec:
  dataDirHostPath: /var/lib/rook
  mon:
    count: {{ if ge .NodeCount 3 }}3{{ else }}1{{ end }}
  mgr:
    count: {{ if ge .NodeCount 2 }}2{{ else }}1{{ end }}
  dashboard:
    enabled: true
    ssl: false
  storage:
    useAllDevices: false
    deviceFilter: "{{ .OSDDeviceFilter }}"
{{- if .Workers }}
    useAllNodes: false
    nodes:
{{- range .Workers }}
    - name: "{{ . }}"
{{- end }}
{{- else }}
    useAllNodes: true
{{- end }}
cephBlockPools:
  - name: ceph-blockpool
    spec:
      failureDomain: host
      replicated:
        size: {{ if ge .NodeCount 3 }}3{{ else if ge .NodeCount 2 }}2{{ else }}1{{ end }}
    storageClass:
      enabled: true
      name: ceph-block
      isDefault: true
      reclaimPolicy: Delete
      allowVolumeExpansion: true
      # Overriding cephBlockPools replaces the chart's whole list, so the CSI
      # secret refs from the default values MUST be restated — without them the
      # StorageClass has no credentials and every PVC fails with
      # "provided secret is empty" (hit live 2026-07-10).
      parameters:
        imageFormat: "2"
        imageFeatures: layering
        csi.storage.k8s.io/provisioner-secret-name: rook-csi-rbd-provisioner
        csi.storage.k8s.io/provisioner-secret-namespace: rook-ceph
        csi.storage.k8s.io/controller-expand-secret-name: rook-csi-rbd-provisioner
        csi.storage.k8s.io/controller-expand-secret-namespace: rook-ceph
        csi.storage.k8s.io/controller-publish-secret-name: rook-csi-rbd-provisioner
        csi.storage.k8s.io/controller-publish-secret-namespace: rook-ceph
        csi.storage.k8s.io/node-stage-secret-name: rook-csi-rbd-node
        csi.storage.k8s.io/node-stage-secret-namespace: rook-ceph
        csi.storage.k8s.io/fstype: ext4
cephFileSystems:
  - name: ceph-filesystem
    spec:
      metadataPool:
        replicated:
          size: {{ if ge .NodeCount 3 }}3{{ else if ge .NodeCount 2 }}2{{ else }}1{{ end }}
      dataPools:
        - name: data0
          failureDomain: host
          replicated:
            size: {{ if ge .NodeCount 3 }}3{{ else if ge .NodeCount 2 }}2{{ else }}1{{ end }}
      metadataServer:
        activeCount: 1
        activeStandby: true
    storageClass:
      enabled: true
      isDefault: false
      name: ceph-filesystem
      pool: data0
      reclaimPolicy: Delete
      allowVolumeExpansion: true
      # same reason as ceph-block above: restate the chart-default CSI secret refs
      parameters:
        csi.storage.k8s.io/provisioner-secret-name: rook-csi-cephfs-provisioner
        csi.storage.k8s.io/provisioner-secret-namespace: rook-ceph
        csi.storage.k8s.io/controller-expand-secret-name: rook-csi-cephfs-provisioner
        csi.storage.k8s.io/controller-expand-secret-namespace: rook-ceph
        csi.storage.k8s.io/controller-publish-secret-name: rook-csi-cephfs-provisioner
        csi.storage.k8s.io/controller-publish-secret-namespace: rook-ceph
        csi.storage.k8s.io/node-stage-secret-name: rook-csi-cephfs-node
        csi.storage.k8s.io/node-stage-secret-namespace: rook-ceph
        csi.storage.k8s.io/fstype: ext4
# Object store (RGW/S3). Pools REPLICATED (size = node count) rather than the
# chart-default erasure-coded pool, which needs a wider host count than a 3-node
# storage tier has and sat undersized/HEALTH_WARN in a live run.
cephObjectStores:
  - name: ceph-objectstore
    spec:
      metadataPool:
        failureDomain: host
        replicated:
          size: {{ if ge .NodeCount 3 }}3{{ else if ge .NodeCount 2 }}2{{ else }}1{{ end }}
      dataPool:
        failureDomain: host
        replicated:
          size: {{ if ge .NodeCount 3 }}3{{ else if ge .NodeCount 2 }}2{{ else }}1{{ end }}
      preservePoolsOnDelete: false
      gateway:
        port: 80
        instances: 1
    storageClass:
      enabled: true
      name: ceph-bucket
      reclaimPolicy: Delete
      volumeBindingMode: Immediate
# VolumeSnapshotClasses (need the external-snapshotter CRDs from PreApply).
cephBlockPoolsVolumeSnapshotClass:
  enabled: true
  name: ceph-block
  isDefault: true
  deletionPolicy: Delete
cephFileSystemVolumeSnapshotClass:
  enabled: true
  name: ceph-filesystem
  isDefault: false
  deletionPolicy: Delete
`
