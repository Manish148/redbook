// ceph-csi against an EXTERNAL Ceph cluster — one the operator already runs and
// ckpctl does not manage. Standing up that Ceph cluster is explicitly OUT of
// ckpctl's scope (CLAUDE.md invariant #7); this add-on only WIRES an existing
// one into the cluster as storage.
//
// Not to be confused with the `rook-ceph` add-on, which runs Ceph *inside* the
// cluster on local disks. Use exactly one of the two: rook-ceph when the cluster
// owns its storage, ceph-csi-rbd/cephfs when Ceph lives elsewhere (a dedicated
// storage cluster, another team's Ceph, hardware appliances).
//
// Official lifecycle (invariant #6): upstream ceph-csi ships TWO independent
// Helm charts from https://ceph.github.io/csi-charts, and upstream documents
// installing them separately. They are registered here as two separate add-ons
// for the same reason — RBD is useful without CephFS, and a site whose external
// Ceph has no filesystem should not be forced to deploy a CephFS driver:
//
//	ceph-csi-rbd    — block (RWO, and RWX in Block mode: what KubeVirt live migration needs)
//	ceph-csi-cephfs — shared filesystem (RWX)
//
// Install both with `--addons ceph-csi-rbd,ceph-csi-cephfs`.
//
// SEPARATE NAMESPACES ARE DELIBERATE. Both charts create a ConfigMap named by
// their `configMapName` value, which defaults to "ceph-csi-config" in BOTH. Put
// the two releases in one namespace and the second install collides on that
// ConfigMap. Upstream's own docs likewise install them into their own namespaces.
//
// SITE INPUTS COME FROM --values. Like cinder/trident/powerstore, this is a
// backend-specific driver: the catalog supplies chart+version+namespace+image
// redirects+node prereqs, and the site supplies the connection details (cluster
// FSID, monitor endpoints, cephx credentials, pool / filesystem names) — see
// examples/ceph-csi-external-values.yaml. The charts default `secret.create` and
// `storageClass.create` to false, so without those values you get working driver
// pods and no StorageClass; the PostCheck below says so explicitly rather than
// leaving it to be discovered later by a Pending PVC.
package addon

// init folds the ceph-csi specs into the main Registry, same pattern as csi.go.
func init() {
	for k, v := range cephCSICatalog {
		Registry[k] = v
	}
}

const (
	// Chart version tracks the ceph-csi release (chart 3.17.0 => appVersion
	// 3.17.0). Verified against https://ceph.github.io/csi-charts/index.yaml.
	cephCSIChartVersion = "3.17.0"
	cephCSIHelmRepo     = "https://ceph.github.io/csi-charts"

	// Image tags below are the pinned chart defaults at 3.17.0, read from the
	// real charts' values.yaml — NOT guessed. Restating them here is what makes
	// the offline image list (examples/images/ceph-csi-external.txt) complete and
	// auditable; if the chart version moves, re-read them and update both.
	cephCSIImageTag            = "v3.17.0" // quay.io/cephcsi/cephcsi
	cephCSIRegistrarTag        = "v2.16.0"
	cephCSIProvisionerTag      = "v6.2.0"
	cephCSIAttacherTag         = "v4.11.0"
	cephCSIResizerTag          = "v2.1.0"
	cephCSISnapshotterImageTag = "v8.5.0" // matches the embedded external-snapshotter v8.5.0
)

// cephCSINodePrep loads the kernel clients ceph-csi mounts with. RBD volumes are
// mapped by the in-kernel krbd driver (nbd only as the rbd-nbd fallback) and
// CephFS by the in-kernel ceph client, so these must be present on every node
// that runs a workload with a Ceph volume — not just on storage nodes.
//
// Deliberately NO package install: unlike rook (which needs lvm2 to build OSDs)
// an external-Ceph client needs no host userspace — the ceph tooling lives in
// the plugin container. That keeps this working on an airgapped node with no
// package repository.
const cephCSINodePrep = `modprobe rbd || true
modprobe ceph 2>/dev/null || true
modprobe nbd 2>/dev/null || true
printf 'rbd\nceph\nnbd\n' > /etc/modules-load.d/ceph-csi.conf 2>/dev/null || true`

var cephCSICatalog = map[string]Spec{
	"ceph-csi-rbd": {
		ID: "ceph-csi-rbd", Chart: "ceph-csi-rbd", Namespace: "ceph-csi-rbd",
		Version: cephCSIChartVersion, UpstreamHelmRepo: cephCSIHelmRepo,
		Values: cephCSIRBDValues, PreNodes: cephCSINodePrep,
		Checks: []string{
			`kubectl -n ceph-csi-rbd rollout status deploy/ceph-csi-rbd-provisioner --timeout=300s`,
			`kubectl -n ceph-csi-rbd rollout status ds/ceph-csi-rbd-nodeplugin --timeout=300s`,
		},
		PostCheck: cephCSIRBDPostCheck,
		// No CRDs of its own; the CSIDriver object is cluster-scoped and would
		// otherwise linger and block a clean reinstall.
		CRDPurge: `kubectl get csidriver rbd.csi.ceph.com -o name 2>/dev/null | xargs -r kubectl delete`,
		Summary: "ceph-csi RBD " + cephCSIChartVersion + " against an EXTERNAL Ceph cluster (block). " +
			"Supports RWO, and ReadWriteMany in Block volumeMode — which is what KubeVirt live migration " +
			"requires. Supply the cluster FSID, monitors, cephx user and pool via --values " +
			"(examples/ceph-csi-external-values.yaml); without them the driver installs but no " +
			"StorageClass is created. For the in-cluster alternative use the `rook-ceph` add-on instead.",
		CloudNote: "Install the `snapshot-controller` add-on first if you want VolumeSnapshots — this chart " +
			"ships a csi-snapshotter sidecar (" + cephCSISnapshotterImageTag + ") but not the cluster-scoped " +
			"VolumeSnapshot CRDs. Every node needs routed access to the Ceph mons (3300/6789) and OSDs " +
			"(6800-7300). Uninstall removes the driver only — it never touches data in the external cluster.",
	},
	"ceph-csi-cephfs": {
		ID: "ceph-csi-cephfs", Chart: "ceph-csi-cephfs", Namespace: "ceph-csi-cephfs",
		Version: cephCSIChartVersion, UpstreamHelmRepo: cephCSIHelmRepo,
		Values: cephCSICephFSValues, PreNodes: cephCSINodePrep,
		Checks: []string{
			`kubectl -n ceph-csi-cephfs rollout status deploy/ceph-csi-cephfs-provisioner --timeout=300s`,
			`kubectl -n ceph-csi-cephfs rollout status ds/ceph-csi-cephfs-nodeplugin --timeout=300s`,
		},
		PostCheck: cephCSICephFSPostCheck,
		CRDPurge:  `kubectl get csidriver cephfs.csi.ceph.com -o name 2>/dev/null | xargs -r kubectl delete`,
		Summary: "ceph-csi CephFS " + cephCSIChartVersion + " against an EXTERNAL Ceph cluster (shared " +
			"filesystem, RWX). Supply the cluster FSID, monitors, cephx user and filesystem name via " +
			"--values (examples/ceph-csi-external-values.yaml); without them the driver installs but no " +
			"StorageClass is created. Needs a CephFS filesystem to already exist in the external cluster.",
		CloudNote: "Deployed in its own namespace on purpose: this chart and ceph-csi-rbd both create a " +
			"ConfigMap called ceph-csi-config, so sharing a namespace makes the second install collide. " +
			"Install the `snapshot-controller` add-on first if you want VolumeSnapshots.",
	},
}

// ---- Catalog values ----
//
// Image repositories/tags below were read from the real charts at 3.17.0. Only
// images are pinned here: connection details (csiConfig / secret / storageClass)
// are intentionally left at the chart defaults so a site's --values owns them,
// and so nothing in ckpctl ever holds a Ceph credential.
//
// .Img host-swaps a full upstream reference to the local registry when offline
// while preserving the repository path (quay.io/cephcsi/cephcsi ->
// <local>/cephcsi/cephcsi), the same mechanism rook-ceph and KubeVirt use.
//
// provisioner.replicaCount follows .Replicas (worker count clamped 1..3) rather
// than the chart's hard-coded 3: on a single-node or compact cluster three
// anti-affine provisioner replicas leave two Pending forever.

const cephCSIRBDValues = `nodeplugin:
  registrar:
    image:
      repository: {{ .Img "registry.k8s.io/sig-storage/csi-node-driver-registrar" }}
      tag: ` + cephCSIRegistrarTag + `
  plugin:
    image:
      repository: {{ .Img "quay.io/cephcsi/cephcsi" }}
      tag: ` + cephCSIImageTag + `
provisioner:
  replicaCount: {{ .Replicas }}
  provisioner:
    image:
      repository: {{ .Img "registry.k8s.io/sig-storage/csi-provisioner" }}
      tag: ` + cephCSIProvisionerTag + `
  attacher:
    image:
      repository: {{ .Img "registry.k8s.io/sig-storage/csi-attacher" }}
      tag: ` + cephCSIAttacherTag + `
  resizer:
    image:
      repository: {{ .Img "registry.k8s.io/sig-storage/csi-resizer" }}
      tag: ` + cephCSIResizerTag + `
  snapshotter:
    image:
      repository: {{ .Img "registry.k8s.io/sig-storage/csi-snapshotter" }}
      tag: ` + cephCSISnapshotterImageTag + `
`

const cephCSICephFSValues = `nodeplugin:
  registrar:
    image:
      repository: {{ .Img "registry.k8s.io/sig-storage/csi-node-driver-registrar" }}
      tag: ` + cephCSIRegistrarTag + `
  plugin:
    image:
      repository: {{ .Img "quay.io/cephcsi/cephcsi" }}
      tag: ` + cephCSIImageTag + `
provisioner:
  replicaCount: {{ .Replicas }}
  provisioner:
    image:
      repository: {{ .Img "registry.k8s.io/sig-storage/csi-provisioner" }}
      tag: ` + cephCSIProvisionerTag + `
  attacher:
    image:
      repository: {{ .Img "registry.k8s.io/sig-storage/csi-attacher" }}
      tag: ` + cephCSIAttacherTag + `
  resizer:
    image:
      repository: {{ .Img "registry.k8s.io/sig-storage/csi-resizer" }}
      tag: ` + cephCSIResizerTag + `
  snapshotter:
    image:
      repository: {{ .Img "registry.k8s.io/sig-storage/csi-snapshotter" }}
      tag: ` + cephCSISnapshotterImageTag + `
`

// PostCheck runs on the boot master after install and its stdout is printed as
// guidance. An external-Ceph driver with no csiConfig is the overwhelmingly
// likely first-run state (the chart cannot default a site's monitors), and the
// symptom otherwise shows up much later as a PVC stuck Pending with nothing
// obviously wrong. Say it at install time instead. Must exit 0.
const cephCSIRBDPostCheck = `set +e
ADDON=ceph-csi-rbd
NS=ceph-csi-rbd
KIND=RBD
PROV=rbd.csi.ceph.com
SC_HINT='storageClass: { create: true, name: ceph-rbd, clusterID: <fsid>, pool: <rbd-pool> }'
` + cephCSIPostCheckBody

const cephCSICephFSPostCheck = `set +e
ADDON=ceph-csi-cephfs
NS=ceph-csi-cephfs
KIND=CephFS
PROV=cephfs.csi.ceph.com
SC_HINT='storageClass: { create: true, name: ceph-fs, clusterID: <fsid>, fsName: <filesystem> }'
` + cephCSIPostCheckBody

const cephCSIPostCheckBody = `
# Read the whole ConfigMap as YAML and look for a populated monitor list. Going
# through jsonpath would mean escaping the dot in the "config.json" key, which is
# exactly the kind of quoting that breaks silently and then reports "not
# configured" on a cluster that is in fact fine.
cfg=$(kubectl -n "$NS" get cm ceph-csi-config -o yaml 2>/dev/null)
# Require at least one ENTRY in the monitor array, not merely the word
# "monitors": the chart creates the ConfigMap with an empty
# {"clusterID":"...","monitors":[]} when a site supplies csiConfig without
# endpoints, and that would otherwise read as configured while every
# provisioning attempt fails for want of a monitor. Whitespace and backslashes
# are stripped first so this matches whether config.json is embedded plainly or
# as an escaped YAML string; "monitors":[" can only appear when the array has a
# first string element.
compact=$(printf '%s' "$cfg" | tr -d ' \t\n\\')
case "$compact" in
  *'"monitors":["'*) configured=yes ;;
  *)                 configured=no  ;;
esac
# Count only THIS driver's StorageClasses. Matching any *.csi.ceph.com means a
# cluster with CephFS already installed makes a bare RBD install look configured
# (and the other way round), so the missing-StorageClass warning never fires for
# the driver actually being installed.
sc=$(kubectl get sc -o jsonpath='{range .items[*]}{.provisioner}{"\n"}{end}' 2>/dev/null | grep -c "^${PROV}$")

if [ "$configured" = "no" ]; then
  echo "$KIND driver is installed, but NO external Ceph cluster is configured yet."
  # Do not assert the StorageClass is absent here: a site can create one from
  # its own --values while leaving csiConfig empty, and $sc is then nonzero.
  # Describe the consequence, which holds either way, rather than a fact that
  # may not.
  if [ "$sc" = "0" ]; then
    echo "Driver pods are running and no StorageClass was created, so PVCs will stay Pending."
  else
    echo "Driver pods are running and $sc $PROV StorageClass(es) exist, but with no monitor"
    echo "endpoint the driver cannot reach Ceph, so PVCs using them will stay Pending."
  fi
  echo "Supply the connection details and re-run the install:"
  echo "  ckpctl addon install $ADDON --values my-ceph.yaml"
  echo "Minimum contents (see examples/ceph-csi-external-values.yaml):"
  echo '  csiConfig: [ { clusterID: <ceph-fsid>, monitors: [ "<mon-ip>:6789" ] } ]'
  echo '  secret:    { create: true, userID: <cephx-user>, userKey: <key> }'
  echo "  $SC_HINT"
elif [ "$sc" = "0" ]; then
  echo "$KIND driver has monitors configured, but no $PROV StorageClass exists."
  echo "Add this to your --values and re-run the install:"
  echo "  $SC_HINT"
else
  echo "$KIND driver: monitors configured and $sc $PROV StorageClass(es) present."
  echo "NOTE: this only reads back what was applied — it does not reach the Ceph cluster."
  echo "      Credentials and monitor reachability are proven by the first PVC that binds."
fi
exit 0`
