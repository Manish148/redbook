# Add-on sources — where every artifact actually comes from

Every ckpctl add-on installs via its **official, standard lifecycle mechanism** — a Helm chart by
default, or (only where no official chart exists) the upstream operator + custom resource. ckpctl is a
convenience wrapper, never a hard dependency: an operator who has never heard of ckpctl must be able to
manage each add-on's full lifecycle with plain `helm`/`kubectl`.

This doc exists so anyone can manually trace an add-on back to its real source — for debugging, for
auditing what's actually running, or just to understand what ckpctl is doing under the hood. For each
add-on: the upstream project, the exact chart/release location, the upstream image registry, where it's
mirrored for offline use, and the command to render its full image list for airgap bundling.

**How to read "Coredge mirror" below:** two different conventions are in play.
- **CKP-catalog add-ons** (monitoring, longhorn, all CSI drivers, velero) are **repackaged by
  Coredge** — chart pulled from `oci://<host>/coredgehelm/<chart>`, images flattened under
  `<host>/coredgeio/<image>`. This is the pre-existing convention for the core catalog.
  **monitoring is a hybrid exception**: most of its images follow the flattened convention above, but
  kube-state-metrics, node-exporter, promtail and prometheus-config-reloader are genuinely upstream and
  keep their upstream repository path under a host-swap instead (see the monitoring row below).
- **MetalLB, ingress-nginx, Kube-OVN, Rook-Ceph, KubeVirt, CDI** are **NOT Coredge-mirrored** — they're open-source projects
  installed straight from their own upstream sources. Online, they pull from the project's own
  registry/Helm repo. Offline, images are mirrored into **your own internal registry** (via
  `bundle create`/`bundle load`), preserving the upstream repository path (a host-swap, not a flatten)
  — e.g. `quay.io/ceph/ceph:v19.2.4` → `<your-registry>/ceph/ceph:v19.2.4`. Charts follow the same
  split: online uses the project's classic HTTP Helm repo; offline pulls from the generic
  `oci://<your-registry>/charts/<chart>` path the delta-bundle flow pushes to.

---

## Calico (default CNI)

| | |
|---|---|
| Upstream project | [projectcalico/calico](https://github.com/projectcalico/calico) — installed via the Tigera operator |
| Pinned version | `--calico-version`/the prereq form, or `model.DefaultCalicoVersion` (`v3.30.6`) when neither is set — `Config.ApplyDefaults` bakes that default in whenever Calico is selected (`internal/model/model.go`) |
| CKP path (private registry configured) | `cniCalicoHelm` (`internal/deploy/phases.go`) — Coredge's own `tigera-operator` Helm chart under `oci://<registry>/coredgehelm`, images flattened (`tigera-operator`, `calico-node`, ...). No GitHub/quay.io involved at all |
| Upstream/public path (no private registry) | `cniCalico` (`internal/deploy/phases.go`) applies the operator manifest (`operator-crds.yaml` + `tigera-operator.yaml`), then lets the operator itself pull `calico-node`/`calico-cni` etc. from quay.io/docker.io. Prefers the manifest **embedded in the ckpctl binary** (`internal/bundle/bundle.go`, `CalicoOperatorManifest`) — no network call at all for a pinned version. Only falls back to fetching the two files live from `raw.githubusercontent.com/projectcalico/calico/<ver>/manifests/` for a version that isn't embedded, and that fetch is wrapped in `retry_apply` (retry/backoff, fails fast only on a 4xx) so a transient GitHub 503 doesn't fail the whole `cni` phase |
| Embedded manifest versions | `v3.29.1`, `v3.30.5`, `v3.30.6` — add a new version by downloading `operator-crds.yaml` + `tigera-operator.yaml` for that tag from the URL above, concatenating (crds first, `---`, then operator, matching the existing embedded files' layout/header comment), saving as `internal/bundle/tigera-operator-<ver>.yaml`, and adding a case + `go:embed` line in `internal/bundle/bundle.go` |
| ckpctl code | `internal/deploy/phases.go` (`cniCalico`, `cniCalicoHelm`), `internal/bundle/bundle.go` (`CalicoOperatorManifest`) |

## Kube-OVN (CNI — Calico replacement)

| | |
|---|---|
| Upstream project | [kubeovn/kube-ovn](https://github.com/kubeovn/kube-ovn) (CNCF Sandbox) |
| Pinned version | **v1.16.2** (`model.DefaultKubeOVNVersion`) |
| Chart repo | `https://kubeovn.github.io/kube-ovn` — chart `kube-ovn` |
| Upstream images | `docker.io/kubeovn/kube-ovn`, `docker.io/kubeovn/vpc-nat-gateway` |
| Coredge mirror | **None** — not a Coredge chart |
| Offline path | `bundle create --cni kubeovn` fetches the pinned chart from the upstream repo AND discovers its image set by rendering the SAME local `.tgz` it just staged (not a second repo lookup — keeps the discovered images inseparable from what's actually shipped) automatically at bake time (`internal/pack/kubeovn.go`) — no manual `--charts`/`--images` needed, unlike other non-Coredge add-ons in this doc. `--no-kubeovn-fetch` disables this (no network on the bake box). Carrying your own Kube-OVN fork via `--charts` doesn't need the flag at all — the auto-fetch detects a Kube-OVN chart is already staged and skips itself rather than overwriting it or adding a duplicate manifest entry. Images: host-swapped, preserving path, into your internal registry. Chart: staged under `charts/` like any `--charts` entry, helm-pushed by `bundle install` to `oci://<registry>/charts/kube-ovn` (standard delta-bundle path) — `cniKubeOVN` (`internal/deploy/phases.go`) pulls from there offline, or `helm repo add`s the upstream repo directly online |
| Render image list | `helm template kube-ovn kube-ovn/kube-ovn --version v1.16.2 -f <values> \| grep -E 'image:' \| sort -u` — see `examples/images/kube-ovn.txt` for the last verified output (kept as a network-free fallback for `--images`) |
| ckpctl code | `internal/deploy/phases.go` (`cniKubeOVN`) — a deploy-time CNI phase, **not** an add-on. Bake-time fetch: `internal/pack/kubeovn.go` (`fetchKubeOVNChart`) |
| k8s support | Chart requires `kubeVersion: >=1.29.0-0`; no upper bound |

## Rook-Ceph (distributed block/CephFS storage)

| | |
|---|---|
| Upstream project | [rook/rook](https://github.com/rook/rook) (CNCF Graduated) + [Ceph](https://github.com/ceph/ceph) |
| Pinned version | Rook **v1.20.1**, Ceph **v19.2.4 "Squid"** |
| Chart repo | `https://charts.rook.io/release` — charts `rook-ceph` (operator) + `rook-ceph-cluster` |
| Upstream images | Operator: `docker.io/rook/ceph`. Ceph daemon: `quay.io/ceph/ceph`. CSI sidecars: `quay.io/cephcsi/cephcsi`, `registry.k8s.io/sig-storage/csi-{provisioner,attacher,snapshotter,resizer,node-driver-registrar}` — versions are whatever the pinned chart bundles, **rendered, not hand-pinned** |
| Coredge mirror | **None** — not a Coredge chart |
| Offline path | Same host-swap-preserving-path + generic `charts/` convention as Kube-OVN above |
| Render image list | `helm template rook-ceph rook-release/rook-ceph --version v1.20.1 \| grep image:` **and** `helm template rook-ceph-cluster rook-release/rook-ceph-cluster --version v1.20.1 -f <values> \| grep -E 'image:'` (the second run surfaces the Ceph + CSI sidecar images) |
| ckpctl code | `internal/addon/rook.go` — `Spec.PreChart` installs the operator chart before the `rook-ceph-cluster` chart, as one add-on id (`rook-ceph`) |
| k8s support | Rook v1.20 supports k8s **1.31–1.36**; Ceph Squid v19.2.0+ (the chart itself defaults to Tentacle v20.2.1 — we pin the more mature Squid line instead) |
| Note | Rook's own chart nests fields precisely: `cephImage` is **top-level**; `mon`/`storage`/`placement` nest under `cephClusterSpec`; `cephBlockPools`/`cephFileSystems`/`cephObjectStores` are **top-level** siblings of `cephClusterSpec` — verified against the real `v1.20.1` chart source, not assumed from older docs (Rook has changed this nesting across versions). |

**Live-validation notes (2026-07-07).** ckpctl's install/delete of Rook was validated on real infra
(chart from the upstream repo, PreChart operator-first, `--values` merge, CephCluster + 2 OSDs up).
Three things learned and folded into `internal/addon/rook.go`: (1) the catalog values now disable the
chart's default **object store** (`cephObjectStores: []`) — a block-storage add-on doesn't need an RGW,
and its erasure-coded pool needs 3+ hosts; (2) `CRDPurge` now also removes the `csi.ceph.io` CRDs Rook
v1.20 installs (they were left behind, blocking namespace deletion); (3) Rook v1.20 provisions via the
**ceph-csi-operator**, which creates the CSI `Driver` CR only after the CephCluster reconcile completes
— so Rook needs **CPU headroom / ideally dedicated storage nodes** (a 2× 4-vCPU cluster already running
an app stack was too small: Rook's version-detect job stayed `Pending: Insufficient cpu`, so no Driver
CR and no provisioner). If provisioning stalls on an adequately-sized cluster, set
`CSI_ENABLE_CSI_OPERATOR=true` in the `rook-ceph-operator-config` ConfigMap and restart the operator
(to be re-confirmed on the RHEL9 run).

## ceph-csi (EXTERNAL Ceph — block + CephFS)

The counterpart to Rook above: same Ceph, opposite side of the wire. Rook runs Ceph **inside** the
cluster on local disks; these two add-ons consume a Ceph cluster that **already exists elsewhere**.
Use one or the other, not both. **Creating that external Ceph cluster is out of ckpctl's scope**
(CLAUDE.md invariant #7) — it is driven by separate cephadm automation; ckpctl only wires it in.

| | |
|---|---|
| Upstream project | [ceph/ceph-csi](https://github.com/ceph/ceph-csi) (Apache-2.0) |
| Pinned version | Chart **3.17.0** (appVersion 3.17.0) — verified against the live `index.yaml` |
| Chart repo | `https://ceph.github.io/csi-charts` — charts `ceph-csi-rbd` **and** `ceph-csi-cephfs` |
| Upstream images | `quay.io/cephcsi/cephcsi:v3.17.0` + `registry.k8s.io/sig-storage/csi-{provisioner:v6.2.0,attacher:v4.11.0,resizer:v2.1.0,snapshotter:v8.5.0,node-driver-registrar:v2.16.0}` — read from the real charts' `values.yaml` at 3.17.0. **No Ceph server image**: the cluster is external |
| Coredge mirror | **None** — not a Coredge chart |
| Offline path | Same host-swap-preserving-path + generic `charts/` convention as Rook/Kube-OVN |
| Render image list | `helm template ceph-csi-rbd ceph-csi/ceph-csi-rbd --version 3.17.0 -f <values>` and the same for `ceph-csi-cephfs` — see `examples/images/ceph-csi-external.txt` |
| ckpctl code | `internal/addon/cephcsi.go` — **two** add-on ids, `ceph-csi-rbd` and `ceph-csi-cephfs` |
| Site inputs | `--values` only: cluster FSID, monitors, cephx user/key, pool or fsName. See `examples/ceph-csi-external-values.yaml`. ckpctl never holds a Ceph credential |
| Note | **Separate namespaces are load-bearing.** Both charts create a ConfigMap named `ceph-csi-config` (their shared `configMapName` default), so one namespace makes the second install collide — hence `ceph-csi-rbd` and `ceph-csi-cephfs` namespaces. Both charts default `secret.create` and `storageClass.create` to **false**, so a bare install yields running driver pods and no StorageClass; the add-on's `PostCheck` says so at install time rather than leaving it to a Pending PVC. |

Two compatibility points worth keeping in step when bumping the chart:

- The chart's **csi-snapshotter is v8.5.0, exactly the external-snapshotter release ckpctl embeds** for
  the `snapshot-controller` add-on. A test (`TestCephCSISnapshotterMatchesEmbeddedSnapshotController`)
  fails if the two drift, because a skew makes snapshots half-work rather than fail cleanly.
- **KubeVirt live migration needs RWX in `volumeMode: Block`**, which ceph-csi RBD supports. That is
  requested by the PVC, not configured in the StorageClass — but keep `imageFeatures: "layering"`;
  adding `exclusive-lock` would block the multi-node attach a live migration performs.

## KubeVirt (VM management)

| | |
|---|---|
| Upstream project | [kubevirt/kubevirt](https://github.com/kubevirt/kubevirt) (CNCF) |
| Pinned version | **v1.8.0** |
| Install mechanism | **Official operator + CR** — KubeVirt has **no official Helm chart** (community/vendor wrappers exist, e.g. SUSE Edge; ckpctl uses the plain upstream operator so the standard KubeVirt operator — not a chart — owns runtime lifecycle) |
| Manifest source | `https://github.com/kubevirt/kubevirt/releases/download/v1.8.0/kubevirt-operator.yaml` |
| Upstream images | Operator: `quay.io/kubevirt/virt-operator:v1.8.0` (the only image literally in the static manifest). Operands (`virt-api`/`virt-controller`/`virt-handler`/`virt-launcher`) are assembled at runtime from the `KubeVirt` CR's `spec.imageRegistry`/`spec.imageTag` — they are **not** hardcoded anywhere |
| Coredge mirror | **None** |
| Offline path | Every `quay.io/kubevirt/` reference (the operator's own image, embedded in the manifest) is host-swapped preserving path via a literal string replace (not a Go template — the manifest is ~490 KB and every image ref shares one literal prefix, so a targeted swap is simpler and safer). The CR's `imageRegistry` field redirects operand images the same way |
| Render image list | Operator image: read directly from the manifest. Operand images: `virt-api`, `virt-controller`, `virt-handler`, `virt-launcher` at tag `v1.8.0` (documented, not auto-discoverable — they're generated from the CR fields, not literal in any file) |
| ckpctl code | `internal/addon/virt.go` — `Spec.Manifests`/`Spec.CR` (the sanctioned operator+CR exception to "Helm is the norm", see `CLAUDE.md` invariant #6) |
| k8s support | v1.8.0 is **built for k8s 1.35** (also tested against 1.33/1.34) |
| CR schema (verified against the v1.8.0 CRD, not assumed) | `kubevirts.kubevirt.io` is **Namespaced**; conventional CR name/namespace `kubevirt`/`kubevirt`; `spec.imageRegistry`/`spec.imageTag` are **top-level** under `spec`; `spec.configuration.developerConfiguration.useEmulation` is the documented software-emulation fallback |
| Feature gates (default) | `Snapshot`, `HotplugVolumes`, `VMLiveUpdateFeatures`, `ExpandDisks` — the set the platform validation asked for; all valid v1.8 gates, and the CR already sets `workloadUpdateMethods: LiveMigrate` which VMLiveUpdateFeatures pairs with |
| **virt-controller fork (site override, OFF by default)** | `addon install kubevirt --virt-controller-image <ref>` pins ONLY the virt-controller operand via the official `spec.customizeComponents.patches` mechanism (verified against the v1.8.0 CRD); all other operands stay stock upstream. Exists for the **migration-with-hotplug-volume deadlock**: KubeVirt gates the migration's Pending→Scheduling transition on the hotplug attachment pod, whose creation waits on target-pod readiness, which (with Kube-OVN's migration optimization) waits on the migration reaching Scheduling — circular. Upstream: [kubevirt#16937](https://github.com/kubevirt/kubevirt/issues/16937) (open, no fix PR as of 2026-07-13); patch branch `fix/hotplug-volume-migration-deadlock` (platform team; must live in a Coredge kubevirt fork + a durable image — a lab-registry tag is not a source). **DROP this override the moment an upstream KubeVirt release contains the fix.** |

## CDI — Containerized Data Importer (VM disk image import)

| | |
|---|---|
| Upstream project | [kubevirt/containerized-data-importer](https://github.com/kubevirt/containerized-data-importer) |
| Pinned version | **v1.65.0** (pairs with KubeVirt v1.8.0) |
| Install mechanism | **Official operator + CR** — same reasoning as KubeVirt (no official chart) |
| Manifest source | `https://github.com/kubevirt/containerized-data-importer/releases/download/v1.65.0/cdi-operator.yaml` |
| Upstream images | Unlike KubeVirt, **all 7 operand images are hardcoded in the static manifest's env vars**: `cdi-operator`, `cdi-apiserver`, `cdi-controller`, `cdi-importer`, `cdi-cloner`, `cdi-uploadserver`, `cdi-uploadproxy` — all under `quay.io/kubevirt/` |
| Coredge mirror | **None** |
| Offline path | Same literal-prefix `quay.io/kubevirt/` swap as KubeVirt — one replace pass handles all 8 references (7 operand env values + the operator's own image) |
| Render image list | `grep -o 'quay\.io/kubevirt/[a-zA-Z0-9_.:/-]*' cdi-operator.yaml \| sort -u` |
| ckpctl code | `internal/addon/virt.go` — install **before** `kubevirt` (DataVolume CRDs) |
| CR schema (verified against the v1.65.0 CRD) | `cdis.cdi.kubevirt.io` is **Cluster-scoped** (no namespace on the CR); served/storage version is `cdi.kubevirt.io/v1beta1`; no required `spec` fields — `spec: {}` is valid since every image is already redirected via the manifest swap |

---

## ingress-nginx (NGINX Ingress Controller)

| | |
|---|---|
| Upstream project | [kubernetes/ingress-nginx](https://github.com/kubernetes/ingress-nginx) (Kubernetes SIG) |
| Pinned version | Chart **4.13.3** → controller **v1.13.3** |
| Chart repo | `https://kubernetes.github.io/ingress-nginx` — chart `ingress-nginx` |
| Upstream images | `registry.k8s.io/ingress-nginx/controller` (admission webhook off in the catalog values, so `kube-webhook-certgen` is not needed) |
| Coredge mirror | **None** — not a Coredge chart. The reference ansible library ships a DIFFERENT product here: NGINX Inc's `nginx-ingress` chart (coredgehelm, 3.6.2); ckpctl pins the community chart it live-validated offline instead. The Inc flavor stays installable via the generic `addon install --chart oci://…/coredgehelm/nginx-ingress` (note: `coredgeio/nginx-ingress:3.6.2` had no public tag as of 2026-07-13) |
| Offline path | Host-swap preserving path (`registry.k8s.io/ingress-nginx/controller` → `<your-registry>/ingress-nginx/controller`); chart from `oci://<your-registry>/charts/ingress-nginx`. The chart's multi-arch INDEX digest is dropped in the catalog values (`digest: ""`) — flattened mirrors must pull by tag |
| Render image list | see `examples/images/ingress-nginx.txt` (rendered, command in the header) |
| ckpctl code | `internal/addon/addon.go` (`Registry["ingress-nginx"]`) |
| k8s support | Chart 4.13.x supports k8s 1.28–1.35 (controller v1.13.x) |

## snapshot-controller (external-snapshotter)

| | |
|---|---|
| Upstream project | [kubernetes-csi/external-snapshotter](https://github.com/kubernetes-csi/external-snapshotter) |
| Pinned version | **v8.5.0** release manifests (which pin controller image **v8.4.0** — upstream's own pairing, not a typo) |
| Install mechanism | **Official release manifests via kubectl** — external-snapshotter ships **no official Helm chart**; `kubectl apply` of its `client/config/crd` + `deploy/kubernetes/snapshot-controller` manifests IS the upstream install method (same sanctioned non-Helm class as KubeVirt/CDI). The reference ansible library wraps the same content in a Coredge-local chart; ckpctl applies the embedded upstream manifests it already validated as rook-ceph's PreApply |
| Manifest source | the five `internal/addon/snapshot-*-v8.5.0.yaml` embeds (VolumeSnapshot CRDs ×3, RBAC, controller Deployment) |
| Upstream images | `registry.k8s.io/sig-storage/snapshot-controller:v8.4.0` |
| Coredge mirror | **None** |
| Offline path | Host-swap preserving path (`registry.k8s.io` prefix redirect — the same `PreApplyImagePrefix` mechanism rook uses) |
| Render image list | `examples/images/snapshot-controller.txt` (read from the embedded Deployment) |
| ckpctl code | `internal/addon/rook.go` (`rookCatalog["snapshot-controller"]` — lives next to the embeds) |
| Note | `rook-ceph` PreApplies the same manifests (server-side apply, so installing both is a no-op overlap). **Deleting this add-on removes the VolumeSnapshot CRDs cluster-wide** — don't delete while any CSI driver still snapshots. Namespace is `kube-system`, which `addon delete` never removes (protected) |

## multus (Multus CNI)

| | |
|---|---|
| Upstream project | [k8snetworkplumbingwg/multus-cni](https://github.com/k8snetworkplumbingwg/multus-cni) |
| Pinned version | **v4.3.0**, "thick" plugin (upstream's own recommended mode over the legacy "thin" one) |
| Install mechanism | **Official release manifest via kubectl** — multus-cni ships **no official/maintained Helm chart** (`k8snetworkplumbingwg/helm-charts` is unmaintained: its multus chart still points at the old `intel/multus-cni` import path and publishes no `index.yaml`, confirmed 2026-08-19); same sanctioned non-Helm class as KubeVirt/CDI/snapshot-controller |
| Manifest source | `internal/addon/multus-daemonset-thick-v4.3.0.yaml`, fetched from `deployments/multus-daemonset-thick.yml` at the `v4.3.0` tag (CRD + RBAC + ConfigMap + DaemonSet, one combined file) |
| Upstream images | `ghcr.io/k8snetworkplumbingwg/multus-cni` — upstream's manifest hardcodes the **floating** tag `:snapshot-thick` on both the daemon container and the `install-multus-binary` initContainer; the embed pins both to `:v4.3.0-thick` (confirmed to exist on ghcr.io before pinning) |
| Patched from upstream | The `kube-multus` container's resources are raised from upstream's `requests: 50Mi/100m` / `limits: 50Mi/100m` to `requests: 128Mi/100m` / `limits: 512Mi/500m`. It was OOMKilled on two real clusters for two different reasons: **CPU count** — the Go runtime sizes itself by the number of CPUs, so a 128-core node (MBZ lab, 2026-08-21) exceeded 50Mi while idle, 8 restarts; and **pod count** — a 60-pod Chennai control-plane node (issue #73) went from ~11Mi idle to past 50Mi under load. Memory is not throttleable, so reaching the **limit** is what kills it, and upstream's limit-equals-request leaves no headroom for either cause. The **limit** (512Mi) is that headroom; the **request** (128Mi) is scheduler accounting, sized to busy-node usage. The CPU limit is raised because 100m on a many-core node throttles the CNI shim and delays every pod start there. In both cases the symptom misleads — with the thick plugin a dead daemon stops the node creating **any** pod sandbox (`failed to send CNI request: ... EOF`), which reads as a broken CNI. Note the pod is **Burstable**, not Guaranteed, before and after: the `install-multus-binary` init container declares requests with no limits. The inotify-instance limit in the same issue is a separate trigger with its own fix (the sysctl raised in `internal/deploy`), not the cause of the memory growth. |
| Coredge mirror | **None** |
| Offline path | Host-swap preserving path (`ghcr.io/k8snetworkplumbingwg` prefix redirect via `ManifestUpstreamPrefix`) |
| Render image list | `examples/images/multus.txt` |
| ckpctl code | `internal/addon/multus.go` (`Registry["multus"]`) |
| Note | Multus installs **alongside** the cluster's primary CNI (Calico/Cilium/Kube-OVN), never replaces it. **Deleting this add-on removes the NetworkAttachmentDefinition CRD cluster-wide** — including NADs owned by other systems layered on top (e.g. Cloud Orbiter's network-operator), not just Multus's own — so `addon delete multus` **refuses automatically** while any NAD still exists anywhere in the cluster (`Spec.RefuseDeleteIfExists`); pass `--force` once you've confirmed nothing else depends on them. Namespace is `kube-system`, which `addon delete` never removes (protected) |

## Existing CKP catalog (backfilled for completeness)

These are the pre-existing add-ons, repackaged by Coredge under `coredgehelm`/`coredgeio` (online:
public; offline: your mirror). Versions are as pinned in `internal/addon/addon.go`/`csi.go` at the time
of writing — check those files for the current pin.

| Add-on | Upstream project | Upstream chart repo | Notes |
|---|---|---|---|
| `monitoring` | Coredge-curated stack: [Grafana](https://github.com/grafana/grafana), [VictoriaMetrics](https://github.com/VictoriaMetrics/VictoriaMetrics), [Loki](https://github.com/grafana/loki), Promtail, kube-state-metrics, node-exporter | Coredge-authored umbrella chart (`monitoring-stack`) — not a 1:1 mirror of any single upstream chart | Grafana default login `admin`/`admin` — change via `--values`. **kube-state-metrics, node-exporter, promtail and prometheus-config-reloader are UPSTREAM** (`registry.k8s.io`, `quay.io`, `docker.io/grafana`, `quay.io/prometheus-operator` respectively — `coredgeio` never hosted them, field-hit as ImagePullBackOff), offline host-swap via `.ImgHost` like every other upstream-sourced add-on here. Grafana/Prometheus/Loki request a PVC by default — a `PreCheck` refuses install/upgrade in seconds if there's no default StorageClass, unless their PVCs are already `Bound` from a prior install (so a later upgrade isn't blocked by it) or `--values`/`--addon-values` was supplied (the check can't see it, so it warns and proceeds instead of refusing a config that may well be fine); install `longhorn`/`openebs` first |
| `longhorn` | [longhorn/longhorn](https://github.com/longhorn/longhorn) (CNCF) | `https://charts.longhorn.io` | |
| `metallb` | [metallb/metallb](https://github.com/metallb/metallb) | `https://metallb.github.io/metallb` | Installs from the **official upstream chart** (`UpstreamHelmRepo`), like `ingress-nginx` — NOT the coredgehelm repackage, so offline it resolves from the bundle-seeded `oci://<reg>/charts/metallb`. Images are `quay.io/metallb` (upstream), offline host-swap via `.ImgHost`. The old coredgehelm repackage only added a host-ip-config helper + default IPPool we don't use (the `IPAddressPool`/`L2Advertisement` is applied by hand after install) |
| `cinder-csi` | [kubernetes/cloud-provider-openstack](https://github.com/kubernetes/cloud-provider-openstack) | `https://kubernetes.github.io/cloud-provider-openstack` (chart `openstack-cinder-csi`) | Chart version auto-selected from the k8s minor (1.35→2.35.0, 1.34→2.34.1, ≤1.33→2.33.1), same as the ansible role; sidecar/plugin tags track it. Images are **UPSTREAM** (`registry.k8s.io/provider-os/cinder-csi-plugin` + `sig-storage` sidecars, offline host-swap via `.ImgHost`) since 2026-07-13: `coredgeio/cinder-csi-plugin` has no public repo at all and `coredgeio/livenessprobe:v2.17.0` is missing — field-hit as ImagePullBackOff "insufficient_scope"; the ansible flow fails identically (their team notified). All 14 upstream repo:tag combinations verified live before pinning; list: `examples/images/cinder-csi.txt` |
| `metrics-server` | [kubernetes-sigs/metrics-server](https://github.com/kubernetes-sigs/metrics-server) | `https://kubernetes-sigs.github.io/metrics-server` | `--kubelet-insecure-tls` set (kubeadm self-signed kubelet certs), matching the ansible role. Installs by default post-deploy both online (`ckpctl deploy`) and offline (`bundle install`) — `bundle create` mirrors the `coredgehelm/metrics-server` chart + `coredgeio/metrics-server` image by default so the offline install actually finds them; opt out of either with `--no-metrics-server`. Versions pinned once in `model.DefaultMetricsServerChartVersion`/`DefaultMetricsServerImageTag`, must match the `metrics-server` catalog entry + `metricsServerValues` tag in `internal/addon/addon.go` (guarded by `TestMetricsServerVersionMatchesBundleMirror`) |
| `cert-manager` | [cert-manager/cert-manager](https://github.com/cert-manager/cert-manager) (CNCF) | `https://charts.jetstack.io` | Chart installs the CRDs (`installCRDs: true`). **Registry gap (2026-07-13):** `coredgeio/cert-manager-acmesolver` has no public tags — ACME HTTP01/DNS01 solving fails until the charts team pushes it (install + non-ACME issuers unaffected; ansible flow affected identically) |
| `nfs-csi` | [kubernetes-csi/csi-driver-nfs](https://github.com/kubernetes-csi/csi-driver-nfs) | `https://raw.githubusercontent.com/kubernetes-csi/csi-driver-nfs/master/charts` | Pinned chart **v4.9.0**, single fixed version (no k8s-minor selection, unlike `cinder-csi`). Sidecar images are **UPSTREAM** (`registry.k8s.io/sig-storage/…`, offline host-swap via `.ImgHost`) — `docker.io/coredgeio/sig-storage` hosts none of nfsplugin/csi-provisioner/csi-snapshotter/livenessprobe/csi-node-driver-registrar (field-hit as ImagePullBackOff/401 on every one actually pulled). All 6 repo:tag combinations are the chart's own v4.9.0 defaults, verified live before pinning. Image list: `examples/images/nfs-csi.txt` |
| `openebs` | [openebs/openebs](https://github.com/openebs/openebs) (CNCF) | `https://openebs.github.io/openebs` | LocalPV-hostpath engine ONLY (mayastor/zfs/**lvm** all disabled — the chart default sneaks lvm in). Images are **UPSTREAM** (`openebs/…`, offline host-swap via `.ImgHost`) — `docker.io/coredgeio` hosts none of them (provisioner-localpv/linux-utils/upgrade-hook repos absent, verified 2026-07-13; live ImagePullBackOff; the ansible override is broken identically **and** sets the hook key `repository` where the chart reads `repo`). Pre-upgrade hook pinned to `bitnamilegacy/kubectl` (`bitnami/kubectl` purged from Docker Hub). Image list: `examples/images/openebs.txt` |
| `trident` | [NetApp/trident](https://github.com/NetApp/trident) | `https://netapp.github.io/trident-helm-chart` (chart `trident-operator`) | |
| `powerstore` | Dell PowerStore CSI | vendor-distributed | Confirm the current chart repo with Dell — not independently re-verified this pass |
| `lightbits` | Lightbits CSI (NVMe/TCP) | vendor-distributed | Confirm the current chart repo with Lightbits — not independently re-verified this pass |
| `velero` | [vmware-tanzu/velero](https://github.com/vmware-tanzu/velero) | `https://vmware-tanzu.github.io/helm-charts` | Catalog `Values` (`internal/addon/csi.go`) verified against the real chart (`helm pull`/`helm template` coredgehelm/velero:11.4.0, 2026-08-12): the chart ships NO object-store plugin `initContainer` by default and says one is required, and pulls `docker.io/velero/velero` (+ its kubectl CRD-install hook) with no coredgeio mirror/redirection built in — both fixed here (`velero/velero-plugin-for-aws:v1.13.1` pinned, all three images `.Img`-redirected offline like every other upstream-sourced add-on in this catalog). `ckpctl velero install --s3-*` additionally configures the S3 backup location and installs the real `velero` CLI on the bootstrap master for `ckpctl velero <verb>` day-2 commands (thin passthrough — the CLI/controller do the actual work, not ckpctl). See the README's "Backup & restore" section |

## Maintaining this doc

When adding a new add-on: fill in this same table shape (upstream project, exact chart/release
location, upstream image registry, offline path, and the command to render its image list) **before**
merging. Never hand-guess a version — fetch the real chart/release source and quote what it says (see
the version-compatibility table in [README.md](../README.md#add-ons) for the cross-add-on/k8s
compatibility angle; this doc is the "where does it come from" angle).
