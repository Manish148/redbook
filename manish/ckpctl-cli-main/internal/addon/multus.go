// Multus CNI: a meta-plugin that lets a pod attach ADDITIONAL network
// interfaces (via NetworkAttachmentDefinition CRs) on top of the cluster's
// primary CNI (Calico/Cilium/Kube-OVN) — it never replaces the primary CNI,
// it layers on top of it. Ships upstream as a single combined manifest
// (CRD + RBAC + DaemonSet) — NO official Helm chart exists (the
// k8snetworkplumbingwg/helm-charts repo is unmaintained: its multus chart
// still points at the old intel/multus-cni import path and publishes no
// index.yaml, confirmed 2026-08-19) — so this is the same sanctioned
// operator/manifest exception KubeVirt/CDI/snapshot-controller already use
// under CLAUDE.md invariant #6.
//
// Source (see docs/addon-sources.md): release manifest from
// github.com/k8snetworkplumbingwg/multus-cni (v4.3.0, "thick" plugin —
// upstream's own recommended mode over the legacy "thin" one). Every image
// reference shares the literal prefix "ghcr.io/k8snetworkplumbingwg";
// offline that prefix is host-swapped via ManifestUpstreamPrefix.
package addon

import (
	_ "embed"
)

//go:embed multus-daemonset-thick-v4.3.0.yaml
var multusDaemonsetYAML string

// init folds the Multus spec into the main Registry, same pattern as
// virt.go/rook.go/csi.go.
func init() {
	for k, v := range multusCatalog {
		Registry[k] = v
	}
}

var multusCatalog = map[string]Spec{
	"multus": multusSpec,
}

var multusSpec = Spec{
	ID: "multus", Namespace: "kube-system",
	Manifests:              []string{multusDaemonsetYAML},
	ManifestUpstreamPrefix: "ghcr.io/k8snetworkplumbingwg",
	// The upstream manifest hardcodes the floating tag ":snapshot-thick" on
	// both the daemon container and the install-multus-binary initContainer
	// — pinned to ":v4.3.0-thick" in the embedded copy (verified that tag
	// exists on ghcr.io before pinning it, 2026-08-19), so offline mirroring
	// actually pins a real, reproducible image instead of a rolling one.
	Checks: []string{
		`kubectl -n kube-system rollout status ds/kube-multus-ds --timeout=300s`,
	},
	Summary: "Multus CNI v4.3.0 (thick plugin) — CNI meta-plugin letting pods attach " +
		"additional network interfaces via NetworkAttachmentDefinition CRs. Installs " +
		"ALONGSIDE the cluster's primary CNI (Calico/Cilium/Kube-OVN), never replaces it. " +
		"Official upstream manifest install (no Helm chart exists) — see docs/addon-sources.md.",
	// No CRDPurge: the CRD ships INSIDE Manifests (like snapshot-controller's
	// three CRDs do), so `addon delete multus` already removes it via the
	// same `kubectl delete -f` pass every other manifest-mode add-on uses —
	// a separate CRDPurge would just delete it a second time. That deletion
	// is genuinely destructive though, worth calling out explicitly: unlike
	// snapshot-controller's CRDs (consumed only by CSI drivers ckpctl itself
	// installs), NetworkAttachmentDefinitions are commonly created and owned
	// by OTHER systems layered on top of the cluster (e.g. Cloud Orbiter's
	// network-operator) — deleting this add-on wipes their data too, not
	// just Multus's own resources.
	CloudNote: "`addon delete multus` removes the NetworkAttachmentDefinition CRD CLUSTER-WIDE — " +
		"every NetworkAttachmentDefinition on the cluster is destroyed with it, including ones " +
		"created by other systems layered on top (e.g. Cloud Orbiter's network-operator), not just " +
		"Multus's own resources. The delete REFUSES automatically if any NAD still exists (see " +
		"RefuseDeleteIfExists below) — pass --force once you've confirmed nothing else depends on them.",
	// A live-cluster review (PR #71, running Cloud Orbiter) flagged that a
	// plain `addon delete multus` silently destroyed every NAD cluster-wide,
	// including ones Multus itself never created (it's a meta-plugin — NADs
	// are always created by something layered on top, e.g. Cloud Orbiter's
	// network-operator). Any NAD existing at all is the actual danger signal,
	// not "did Multus create it" — Multus creates none. --no-headers keeps
	// this a pure existence check: any stdout at all means refuse.
	RefuseDeleteIfExists: `kubectl get network-attachment-definitions.k8s.cni.cncf.io -A --no-headers 2>/dev/null`,
}
