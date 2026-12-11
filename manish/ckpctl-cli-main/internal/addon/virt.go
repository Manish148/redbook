// KubeVirt + CDI (Containerized Data Importer): VM management and VM-disk-image
// import. Both ship upstream as an operator + custom resource — NO official
// Helm chart exists for either — so this is the ONE sanctioned exception to
// "Helm is the norm" under CLAUDE.md invariant #6: the operator+CR install
// path, so the official KubeVirt/CDI operator (not ckpctl) owns runtime
// lifecycle, manageable by anyone with plain kubectl.
//
// Source (see docs/addon-sources.md): release YAML from
// github.com/kubevirt/kubevirt (v1.8.0) and
// github.com/kubevirt/containerized-data-importer (v1.65.0) — both
// open-source (Apache-2.0). Every image reference in both manifests shares the
// literal prefix "quay.io/kubevirt/"; offline that prefix is host-swapped
// (preserving the "kubevirt/<name>:<tag>" path) via ManifestUpstreamPrefix,
// verified against the real release assets (not guessed) — see the CR/Values
// doc comments below for exactly what was checked.
package addon

import (
	_ "embed"
)

//go:embed kubevirt-operator-v1.8.0.yaml
var kubevirtOperatorYAML string

//go:embed cdi-operator-v1.65.0.yaml
var cdiOperatorYAML string

// init folds the KubeVirt/CDI specs into the main Registry, same pattern as
// csi.go/rook.go.
func init() {
	for k, v := range virtCatalog {
		Registry[k] = v
	}
}

var virtCatalog = map[string]Spec{
	"cdi":      cdiSpec,
	"kubevirt": kubevirtSpec,
}

var cdiSpec = Spec{
	ID: "cdi", Namespace: "cdi",
	Manifests:              []string{cdiOperatorYAML},
	ManifestUpstreamPrefix: "quay.io/kubevirt",
	CR:                     cdiCR,
	// cdi-operator is the only Deployment in the static manifest; cdi-apiserver
	// is created dynamically once the operator reconciles the CR, so poll for
	// it to appear before checking its rollout (same reasoning as the
	// Calico/Kube-OVN CNI waits).
	Checks: []string{
		`kubectl -n cdi rollout status deploy/cdi-operator --timeout=300s`,
		`for i in $(seq 1 60); do kubectl -n cdi get deploy/cdi-apiserver >/dev/null 2>&1 && break; sleep 5; done; kubectl -n cdi rollout status deploy/cdi-apiserver --timeout=300s || true`,
	},
	CRDPurge: `kubectl get crd -o name 2>/dev/null | grep '\.cdi\.kubevirt\.io$' | xargs -r kubectl delete --timeout=120s`,
	Summary: "CDI v1.65.0 (Containerized Data Importer) — imports VM disk images into " +
		"DataVolumes for KubeVirt. Install BEFORE kubevirt. Official operator+CR lifecycle " +
		"(no Helm chart exists upstream) — see docs/addon-sources.md.",
}

var kubevirtSpec = Spec{
	ID: "kubevirt", Namespace: "kubevirt",
	Manifests:              []string{kubevirtOperatorYAML},
	ManifestUpstreamPrefix: "quay.io/kubevirt",
	CR:                     kubevirtCR,
	// virt-operator is the only Deployment in the static manifest; virt-api/
	// controller/handler are created dynamically once the operator reconciles
	// the KubeVirt CR.
	Checks: []string{
		`kubectl -n kubevirt rollout status deploy/virt-operator --timeout=300s`,
		`kubectl -n kubevirt wait kv/kubevirt --for=condition=Available --timeout=600s || true`,
	},
	CRDPurge: `kubectl get crd -o name 2>/dev/null | grep '\.kubevirt\.io$' | xargs -r kubectl delete --timeout=120s`,
	Summary: "KubeVirt v1.8.0 — run and manage virtual machines on the cluster. Needs cdi " +
		"installed first for DataVolume-based disk import, and hardware virtualization " +
		"(/dev/kvm) on at least one node or it falls back to slow software emulation " +
		"(validate warns and sets useEmulation). Official operator+CR lifecycle (no Helm " +
		"chart exists upstream) — see docs/addon-sources.md.",
}

// cdiCR is the minimal CDI custom resource. Verified against the v1.65.0 CRD
// (cdis.cdi.kubevirt.io): CLUSTER-scoped (no namespace), served version
// cdi.kubevirt.io/v1beta1 (storage: true) — every operand image is already
// redirected via the operator-manifest prefix swap above. Offline, the local
// registry MUST be whitelisted in insecureRegistries: the importer pulls
// container-disks itself and otherwise insists on HTTPS from the plain-http
// registry (hit live 2026-07-10).
const cdiCR = `apiVersion: cdi.kubevirt.io/v1beta1
kind: CDI
metadata:
  name: cdi
{{- if .LocalRegistry }}
spec:
  config:
    insecureRegistries:
      - "{{ .LocalRegistry }}"
{{- else }}
spec: {}
{{- end }}
`

// kubevirtCR is the KubeVirt custom resource. Verified against the v1.8.0 CRD
// (kubevirts.kubevirt.io): NAMESPACED, conventional name/namespace "kubevirt"/
// "kubevirt" (matches the namespace the operator manifest creates). Unlike CDI,
// KubeVirt's operand images (virt-api/controller/handler/launcher) are NOT
// baked into the static manifest — they are assembled at runtime from
// spec.imageRegistry + spec.imageTag (both top-level under spec, per the CRD
// schema), so THIS is where their redirect happens, using the SAME prefix
// (.Img "quay.io/kubevirt") as the operator manifest for consistency.
// spec.configuration.developerConfiguration.useEmulation is the documented
// fallback for nodes with no hardware virtualization.
// spec.customizeComponents.patches (also verified against the v1.8.0 CRD) is
// KubeVirt's official per-operand override — used ONLY when the site supplies
// a patched virt-controller (--virt-controller-image).
const kubevirtCR = `apiVersion: kubevirt.io/v1
kind: KubeVirt
metadata:
  name: kubevirt
  namespace: kubevirt
spec:
  imageRegistry: {{ .Img "quay.io/kubevirt" }}
  imageTag: v1.8.0
{{- if .VirtControllerImage }}
  # Site-supplied patched virt-controller (see the "KubeVirt virt-controller
  # fork" note in docs/addon-sources.md). Overrides ONLY this operand; every
  # other operand stays stock upstream at imageTag above.
  customizeComponents:
    patches:
    - resourceType: Deployment
      resourceName: virt-controller
      type: strategic
      patch: '{"spec":{"template":{"spec":{"containers":[{"name":"virt-controller","image":"{{ .VirtControllerImage }}"}]}}}}'
{{- end }}
  configuration:
    developerConfiguration:
      useEmulation: {{ .UseEmulation }}
      # Snapshot: VirtualMachineSnapshot/Restore — needs a CSI
      # VolumeSnapshotClass (rook-ceph, or the snapshot-controller add-on).
      # HotplugVolumes: attach/detach disks on a RUNNING VM.
      # VMLiveUpdateFeatures: live CPU/memory updates (pairs with the
      # LiveMigrate workload update strategy below).
      # ExpandDisks: grow the VM disk when its PVC is expanded (the catalog
      # StorageClasses allow volume expansion).
      featureGates:
      - Snapshot
      - HotplugVolumes
      - VMLiveUpdateFeatures
      - ExpandDisks
  workloadUpdateStrategy:
    workloadUpdateMethods:
    - LiveMigrate
`
