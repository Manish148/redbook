// Package addon installs CKP cluster add-ons via Helm, the same way the reference
// ansible roles do: the charts are Coredge OCI charts (helm repo "coredgehelm")
// and the images are Coredge images (repo "coredgeio"), with per-add-on override
// values. It generalizes the helm-OCI pattern ckpctl already uses for Cilium.
//
// Online vs offline mirrors the rest of CKP: ONLINE pulls the Coredge charts +
// images from the PUBLIC Coredge registry (docker.io/coredgehelm + docker.io/
// coredgeio); OFFLINE pulls the same from the local mirror (cfg.Registry). It is
// never the upstream public chart — always the Coredge build.
package addon

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/template"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// helmVersion is the helm CLI ckpctl installs on the master if none is present.
const helmVersion = model.DefaultHelmVersion

// Coredge registry defaults (match the ansible inventory: docker_reg=docker.io,
// docker_repo=coredgeio, helm_repo=coredgehelm, helm_repo_type=oci). Online uses
// registry-1.docker.io for OCI helm pulls; offline swaps in the local registry.
const (
	defImageReg   = "docker.io"
	defHelmReg    = "registry-1.docker.io"
	defDockerRepo = "coredgeio"
	defHelmRepo   = "coredgehelm"
)

// nodePrelude makes helm/kubectl resolve and points kubectl at the LOCAL apiserver
// (admin.conf is rewritten to 127.0.0.1 on masters; this is always valid on a
// control-plane node and avoids cloud-LB hairpin).
const nodePrelude = `export PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin:${PATH:-}
export KUBECONFIG=/etc/kubernetes/admin.conf`

// Action selects install/upgrade (both -> `helm upgrade --install`) or delete.
type Action string

const (
	Install Action = "install"
	Upgrade Action = "upgrade"
	Delete  Action = "delete"
)

// Spec describes one CKP add-on: its Coredge chart, override values, and checks.
//
// Installation always uses the add-on's OFFICIAL, standard lifecycle mechanism —
// see CLAUDE.md invariant #6. The norm is a Helm chart (Chart/Values below). The
// one sanctioned exception is an official operator + CR (Manifests/CR below),
// used ONLY for components that ship no official Helm chart at all (currently
// KubeVirt/CDI) — so their runtime lifecycle stays owned by the upstream
// operator, manageable by anyone with plain kubectl and zero knowledge of ckpctl.
type Spec struct {
	ID        string // add-on id == helm release name (or operator/CR release id)
	Chart     string // Coredge chart name under coredgehelm (e.g. monitoring-stack); empty in manifest mode
	Namespace string
	Version   string // default chart version ("" => latest)

	// VersionByK8s selects the chart version by the cluster's Kubernetes MINOR
	// ("1.34" => "2.34.1"), the same auto-selection the reference ansible roles
	// do (cinder-csi is the first user: the openstack chart tracks the k8s
	// minor). Consulted only when the user passes no --addon-version; a minor
	// not in the map falls back to Version (pinned for ckpctl's default k8s).
	VersionByK8s map[string]string
	Values       string // Go text/template -> values.yaml ("" => none)
	PreCheck     string // read-only shell run on boot BEFORE ensureHelm/the chart (after SSH key bootstrap); non-zero aborts (e.g. monitoring's default-StorageClass check)
	PreCheckWarn bool   // PreCheck exiting preCheckPolicyExitCode downgrades to WARN when --values/--addon-values is set; other non-zero exits stay fatal regardless
	PreNodes     string // shell run on EVERY node before install (e.g. open-iscsi for longhorn)
	PreBoot      string // shell run on the boot master before install (e.g. cert configmaps)
	NoWait       bool   // don't pass --wait (big umbrella charts that we check instead)
	Checks       []string
	CRDPurge     string // delete: best-effort CRD cleanup
	WebhookPurge string // delete: best-effort ValidatingWebhookConfiguration/MutatingWebhookConfiguration cleanup -- a chart-managed one that outlives its own uninstall breaks every later matching object patch cluster-wide, not just this add-on's own (NGCO-534)
	Summary      string
	CloudNote    string // non-empty => printed as a caveat (e.g. metallb needs L2)

	// RefuseDeleteIfExists is a read-only kubectl/shell check run BEFORE any
	// destructive delete step. Non-empty stdout means "resources exist that
	// this delete would take out with it, beyond the add-on's own release" —
	// runDelete then REFUSES (returns an error, no state changed) unless
	// Options.Force is set. For multus: a CRDPurge-style cleanup would
	// otherwise silently nuke every NetworkAttachmentDefinition cluster-wide,
	// including ones owned by other systems layered on top (e.g. Cloud
	// Orbiter's network-operator) — a live-cluster review (PR #71) flagged
	// this as unrecoverable without a reinstall. Empty (the default): no
	// check, delete proceeds as before.
	RefuseDeleteIfExists string
	PostCheck            string // shell run on the boot master AFTER install; its stdout is
	// printed as post-install guidance (e.g. ingress-nginx reporting whether its
	// LoadBalancer Service got an EXTERNAL-IP and, if not, what to do). Must exit 0.

	// PreChart installs one or more official Helm charts BEFORE Chart, in order
	// (e.g. the Rook operator chart, then the ceph-csi-drivers chart, before the
	// rook-ceph-cluster chart), so a project shipped as several upstream charts
	// still installs/uninstalls as one ckpctl add-on id. On delete they are
	// uninstalled in reverse order, after Chart.
	PreChart []SubChart

	// PreApply is a list of raw manifests (embedded YAML) applied with kubectl
	// server-side BEFORE any chart — cluster-scoped prerequisites a chart
	// references but does not ship, e.g. the external-snapshotter CRDs +
	// snapshot-controller that Rook's CSI VolumeSnapshotClasses depend on.
	// Offline, image references beginning with PreApplyImagePrefix are
	// host-swapped to the local registry (same mechanism as ManifestUpstreamPrefix).
	// PreApply resources are intentionally NOT removed on delete (they are usually
	// cluster-shared, e.g. the snapshot-controller other CSI drivers also use).
	PreApply            []string
	PreApplyImagePrefix string

	// Manifests + CR select the operator+CR install path instead of Helm — the
	// sanctioned exception above. When set, Chart/PreChart must be empty.
	// Manifests are the upstream operator YAML (embedded via go:embed), applied in
	// order with `kubectl apply --server-side` — the same mechanism ckpctl's
	// Calico-upstream path already uses for its operator manifest. CR is a
	// Go-template custom-resource YAML applied last with a plain `kubectl apply`,
	// exactly what an operator admin would run by hand.
	Manifests []string
	CR        string

	// ManifestUpstreamPrefix is the upstream image prefix (e.g.
	// "quay.io/kubevirt") to redirect in Manifests when offline. Applied as a
	// plain string replace (NOT text/template — these manifests can be
	// hundreds of KB and every image ref shares one literal prefix, so a
	// targeted string swap is simpler and safer than template-parsing the
	// whole file). Online this is a no-op (passthrough).
	ManifestUpstreamPrefix string

	// UpstreamHelmRepo marks Chart as an OPEN-SOURCE UPSTREAM chart, NOT a
	// Coredge-mirrored one — e.g. Rook's "https://charts.rook.io/release".
	// Empty (the default) means the chart follows the CKP-catalog convention:
	// oci://<reg>/coredgehelm/<chart> (Coredge repackages it). When set:
	// ONLINE installs add the given classic HTTP Helm repo and install
	// "<repo>/<chart>" directly (no OCI involved, matching how a human
	// operator would install this project's chart by hand). OFFLINE installs
	// pull oci://<local>/charts/<chart> — the generic path the standard
	// `bundle create --charts`/`bundle load` delta flow pushes charts to
	// (see CLAUDE.md "Offline application deploys"), NOT coredgehelm.
	UpstreamHelmRepo string
}

// SubChart is a second Helm chart release installed alongside a Spec's main
// chart — before it on install, after it on delete — e.g. the Rook operator
// ahead of the rook-ceph-cluster chart.
type SubChart struct {
	ID        string // release name
	Chart     string
	Namespace string
	Version   string
	Values    string

	// UpstreamHelmRepo — see Spec.UpstreamHelmRepo; applies the same way to
	// this sub-chart (Rook's operator chart is upstream too, same as its
	// cluster chart).
	UpstreamHelmRepo string
}

// Registry is the built-in CKP add-on catalog (Coredge charts).
var Registry = map[string]Spec{
	"monitoring": {
		ID: "monitoring-stack", Chart: "monitoring-stack", Namespace: "monitoring",
		Values: monitoringValues, NoWait: true, PreCheckWarn: true,
		PreCheck: `kget() { local err out; err=$(mktemp); out=$(kubectl "$@" 2>"$err") || { echo "kubectl $*: $(cat "$err")" >&2; rm -f "$err"; return 1; }; rm -f "$err"; echo "$out"; }
sc=$(kget get storageclass) || exit 1
echo "$sc" | grep -q '(default)' && exit 0
# grafana/prometheus-server/storage-loki-0 are the fullnameOverride values set below in monitoringValues - keep them in sync.
for pvc in grafana prometheus-server storage-loki-0; do
  phase=$(kget -n monitoring get pvc "$pvc" --ignore-not-found -o jsonpath='{.status.phase}') || exit 1
  [ "$phase" = "Bound" ] || { echo "monitoring needs a default StorageClass - grafana, prometheus and loki all request a PersistentVolumeClaim by default, and PVC $pvc is not already Bound from a prior install. If you already have a StorageClass, mark it default: kubectl annotate storageclass <name> storageclass.kubernetes.io/is-default-class=true --overwrite - otherwise install one first, e.g. ckpctl addon install longhorn." >&2; exit 3; }
done`,
		PreBoot: `kubectl create ns monitoring --dry-run=client -o yaml | kubectl apply -f -
kubectl -n monitoring create configmap etcd-certs \
  --from-file=/etc/kubernetes/pki/etcd/server.crt \
  --from-file=/etc/kubernetes/pki/etcd/server.key \
  --from-file=/etc/kubernetes/pki/etcd/ca.crt --dry-run=client -o yaml | kubectl apply -f -
kubectl -n monitoring create configmap kubelet-certs \
  --from-file=/etc/kubernetes/pki/apiserver-kubelet-client.crt \
  --from-file=/etc/kubernetes/pki/apiserver-kubelet-client.key \
  --from-file=/etc/kubernetes/pki/ca.crt --dry-run=client -o yaml | kubectl apply -f -`,
		Checks:  []string{`kubectl -n monitoring rollout status deploy/grafana --timeout=300s`},
		Summary: "Coredge monitoring-stack: Grafana + VictoriaMetrics + Loki + Promtail + kube-state-metrics + node-exporter",
	},
	"longhorn": {
		ID: "longhorn", Chart: "longhorn", Namespace: "longhorn-system", Version: "1.11.0",
		Values: longhornValues,
		PreNodes: `export DEBIAN_FRONTEND=noninteractive
if command -v apt-get >/dev/null 2>&1; then apt-get update -y >/dev/null 2>&1 || true; apt-get install -y open-iscsi nfs-common >/dev/null 2>&1 || true
elif command -v dnf >/dev/null 2>&1; then dnf install -y iscsi-initiator-utils nfs-utils >/dev/null 2>&1 || true
fi
modprobe iscsi_tcp || true; systemctl enable --now iscsid >/dev/null 2>&1 || true
systemctl stop multipathd.socket multipathd >/dev/null 2>&1 || true
systemctl disable multipathd.socket multipathd >/dev/null 2>&1 || true`,
		Checks:   []string{`kubectl -n longhorn-system rollout status ds/longhorn-manager --timeout=300s`},
		CRDPurge: `kubectl get crd -o name 2>/dev/null | grep '\.longhorn\.io$' | xargs -r kubectl delete --timeout=120s`,
		WebhookPurge: `for KIND in validatingwebhookconfigurations mutatingwebhookconfigurations; do
  NAMES=$(kubectl get "$KIND" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>&1) || { echo "unable to list $KIND for webhook purge: $NAMES" >&2; exit 1; }
  for CFGNAME in $NAMES; do
    N=$(kubectl get "$KIND" "$CFGNAME" -o jsonpath='{.webhooks[*].name}' 2>&1) || { echo "unable to inspect $KIND/$CFGNAME for webhook purge: $N" >&2; exit 1; }
    N=$(echo "$N" | wc -w)
    REMOVE=""
    i=0
    while [ "$i" -lt "$N" ]; do
      NS=$(kubectl get "$KIND" "$CFGNAME" -o jsonpath="{.webhooks[$i].clientConfig.service.namespace}" 2>&1) || { echo "unable to inspect $KIND/$CFGNAME webhook $i for webhook purge: $NS" >&2; exit 1; }
      [ "$NS" = "longhorn-system" ] && REMOVE="$i $REMOVE"
      i=$((i + 1))
    done
    if [ -n "$REMOVE" ]; then
      RMCOUNT=0
      for i in $REMOVE; do RMCOUNT=$((RMCOUNT + 1)); done
      if [ "$RMCOUNT" -eq "$N" ]; then
        kubectl delete "$KIND" "$CFGNAME" --timeout=60s || exit 1
      else
        for i in $REMOVE; do
          kubectl patch "$KIND" "$CFGNAME" --type=json -p="[{\"op\":\"remove\",\"path\":\"/webhooks/$i\"}]" || exit 1
        done
      fi
    fi
  done
done
true`,
		Summary: "Longhorn distributed block storage (default StorageClass)",
	},
	"metallb": {
		ID: "metallb", Chart: "metallb", Namespace: "metallb-system", Version: "0.15.3",
		// Official upstream chart (metallb.github.io) — the standard add-on lifecycle.
		// Online it installs from the project's own Helm repo; offline it pulls the
		// generic bundle-seeded oci://<reg>/charts/metallb (what `bundle create --charts`
		// pushes), so a plain `addon install metallb` works from an airgapped bundle with
		// no extra plumbing. The Coredge repackage (coredgehelm/metallb) only added a
		// host-ip-config helper + a default IPPool, neither of which we need — the
		// IPAddressPool/L2Advertisement is applied by hand after install.
		Values:           metallbValues,
		UpstreamHelmRepo: "https://metallb.github.io/metallb",
		Checks:           []string{`kubectl -n metallb-system rollout status deploy/metallb-controller --timeout=180s`},
		Summary:          "MetalLB bare-metal LoadBalancer (L2). Configure an IPAddressPool + L2Advertisement after install.",
		CloudNote:        "MetalLB's L2/ARP mode needs the node L2 segment to honor gratuitous ARP. Public clouds (Azure/AWS/GCP) do NOT — same limitation as kube-vip. Use it on OpenStack/baremetal; on cloud use the cloud's native LoadBalancer.",
	},
	// The community kubernetes/ingress-nginx chart — the exact chart+values ckpctl's
	// offline runs validated (RHEL @4.13.3, Ubuntu @4.11.3). Sites that standardized on
	// the OTHER nginx ingress (NGINX Inc `nginx-ingress`, coredgehelm 3.6.2) can still
	// install it with the generic `addon install --chart oci://…/coredgehelm/nginx-ingress`.
	"ingress-nginx": {
		ID: "ingress-nginx", Chart: "ingress-nginx", Namespace: "ingress-nginx", Version: "4.13.3",
		Values: ingressNginxValues, UpstreamHelmRepo: "https://kubernetes.github.io/ingress-nginx",
		// NoWait: the controller Service is type=LoadBalancer, and `helm --wait` blocks
		// until it gets an EXTERNAL-IP — which never happens without an LB provider
		// (a MetalLB pool or a cloud LB), silently hanging the install for the full
		// timeout. The rollout Check below is the real success signal (controller
		// Deployment Available); the LoadBalancer IP is orthogonal and can arrive later.
		NoWait:  true,
		Checks:  []string{`kubectl -n ingress-nginx rollout status deploy/ingress-nginx-controller --timeout=300s`},
		Summary: "NGINX Ingress Controller (community ingress-nginx chart, ingressclass `nginx` as default). Admission webhook off (certgen image not bundled).",
		CloudNote: "The Service is type LoadBalancer — install metallb first (bare-metal/OpenStack) or rely on the " +
			"cloud LB; no LB provider => override `controller.service.type: NodePort` via --values.",
		PostCheck: `IP="$(kubectl -n ingress-nginx get svc ingress-nginx-controller -o jsonpath='{.status.loadBalancer.ingress[0].ip}{.status.loadBalancer.ingress[0].hostname}' 2>/dev/null)"
if [ -n "$IP" ]; then
  echo "controller is up; LoadBalancer EXTERNAL-IP = $IP (ingress reachable there)."
else
  NP="$(kubectl -n ingress-nginx get svc ingress-nginx-controller -o jsonpath='{.spec.ports[?(@.name=="http")].nodePort}' 2>/dev/null)"
  echo "controller is UP and Ready, but its Service (type=LoadBalancer) has NO EXTERNAL-IP — this cluster has no LoadBalancer provider."
  echo "to make ingress reachable, do ONE of:"
  echo "  1) MetalLB: 'ckpctl addon install metallb', then apply an IPAddressPool + L2Advertisement for a free IP range; the Service then gets an EXTERNAL-IP."
  echo "  2) NodePort: 'ckpctl addon upgrade ingress-nginx --values <(printf \"controller:\\n  service:\\n    type: NodePort\\n\")' then reach it at http://<node-ip>:${NP:-<nodePort>}."
  echo "check anytime with: kubectl -n ingress-nginx get svc"
fi`,
	},
	"metrics-server": {
		ID: "metrics-server", Chart: "metrics-server", Namespace: "kube-system", Version: model.DefaultMetricsServerChartVersion,
		Values: metricsServerValues,
		Checks: []string{
			`kubectl -n kube-system rollout status deploy/metrics-server --timeout=300s`,
			`kubectl wait --for=condition=Available apiservice/v1beta1.metrics.k8s.io --timeout=180s`,
		},
		Summary: "Kubernetes Metrics Server (kubectl top / HPA). Kubelet TLS verification off.",
	},
	"cert-manager": {
		ID: "cert-manager", Chart: "cert-manager", Namespace: "cert-manager", Version: "v1.19.2",
		Values:   certManagerValues,
		Checks:   []string{`kubectl -n cert-manager rollout status deploy/cert-manager-webhook --timeout=300s`},
		CRDPurge: `kubectl get crd -o name 2>/dev/null | grep '\.cert-manager\.io$' | xargs -r kubectl delete --timeout=120s`,
		Summary:  "cert-manager (CRDs installed by the chart). Create Issuers/ClusterIssuers after install; ACME solving needs the acmesolver image (see docs/addon-sources.md).",
	},
}

// Names returns the catalog add-on ids, sorted.
func Names() []string {
	out := make([]string, 0, len(Registry))
	for k := range Registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Options configure a Run.
type Options struct {
	Action     Action
	Version    string // overrides Spec.Version
	UserValues string // optional local values.yaml merged AFTER the catalog values (backend creds, NFS server, etc.)
	// ExtraValues is a SECOND optional local values.yaml, merged AFTER
	// UserValues (its own separate `-f`, so Helm's real deep-merge applies,
	// not naive concatenation) — for a caller that generates its own
	// values.yaml as one layer (e.g. `ckpctl velero install`'s S3 backup
	// location config, built from --s3-* flags) and ALSO wants to accept an
	// operator-supplied --values on top as a genuinely distinct layer,
	// rather than string-concatenating both into one file: two full YAML
	// documents sharing a top-level key (e.g. both setting `configuration:`)
	// would have the SECOND one wholesale replace the first's key instead of
	// deep-merging, silently dropping unrelated sibling fields — string
	// concatenation is not the same operation as two `-f` flags.
	ExtraValues string
	Log         io.Writer

	// UseEmulation forces KubeVirt into software-emulation mode (no /dev/kvm
	// needed). Set by the caller after the validate KVM probe WARNs that no node
	// has hardware virtualization; ignored by every add-on except "kubevirt".
	UseEmulation bool

	// VirtControllerImage, when set, overrides ONLY the virt-controller operand
	// image via KubeVirt's official spec.customizeComponents patch — for a
	// site-supplied patched build (docs/addon-sources.md "KubeVirt
	// virt-controller fork"). Empty (the default) keeps every operand stock
	// upstream. Ignored by every add-on except "kubevirt".
	VirtControllerImage string

	// Force overrides Spec.RefuseDeleteIfExists — the operator has seen the
	// refusal (or knows what they're doing) and wants the delete to proceed
	// anyway. Ignored on install/upgrade, and by any add-on with no
	// RefuseDeleteIfExists check.
	Force bool

	// CheckTimeout, when > 0, overrides every `--timeout=<duration>` in
	// spec.Checks before running them. 0 (the default) leaves each check's
	// own baked-in timeout (mostly --timeout=300s) alone.
	//
	// Checks hard-gate install/upgrade success (see runChecks) — a rollout
	// that's still genuinely progressing but slower than the fixed timeout
	// (a large DaemonSet on a slow/airgapped image pull, the scenario this
	// whole feature exists to catch) now fails the deploy instead of
	// silently warning. That's the intended behavior, but an operator who
	// legitimately needs longer previously had no way to get it without
	// editing addon specs in the source. Found in review.
	CheckTimeout time.Duration
}

// checkTimeoutRE matches a kubectl-style --timeout=<duration> flag (e.g.
// --timeout=300s) as used throughout this package's Spec.Checks entries.
var checkTimeoutRE = regexp.MustCompile(`--timeout=[0-9]+[smh]`)

// applyCheckTimeout rewrites every --timeout=<duration> in cmd to override,
// leaving cmd untouched if override is 0 or the command has no such flag to
// begin with (nothing to widen).
func applyCheckTimeout(cmd string, override time.Duration) string {
	if override <= 0 {
		return cmd
	}
	repl := fmt.Sprintf("--timeout=%s", formatKubectlDuration(override))
	return checkTimeoutRE.ReplaceAllString(cmd, repl)
}

// formatKubectlDuration renders d the way kubectl's own --timeout flag
// expects: a bare integer plus a single unit letter (s/m/h), not Go's
// "1h30m0s" form, which kubectl's own duration parser rejects fractional
// components of. Rounds down to whole seconds — sub-second precision has no
// meaning for a check timeout.
func formatKubectlDuration(d time.Duration) string {
	secs := int64(d / time.Second)
	if secs <= 0 {
		secs = 1
	}
	return fmt.Sprintf("%ds", secs)
}

// regCtx resolves the registry coordinates for online (public Coredge) vs offline
// (local mirror), and the values-template context.
type regCtx struct {
	ImageReg   string // image registry host (docker_reg) — used in override values
	HelmReg    string // OCI helm registry host for the chart pull
	DockerRepo string
	HelmRepo   string
	Offline    bool
	Plain      bool
	User, Pass string
}

func resolve(cfg *model.Config) regCtx {
	// A registry equal to the PUBLIC CKP default is NOT a local mirror: every
	// plain online --byoh deploy carries it (ApplyDefaults sets it when no
	// --registry is given), and treating it as a mirror host-swapped every
	// upstream add-on image onto docker.io (e.g. registry.k8s.io/sig-storage/…
	// became docker.io/sig-storage/… → ImagePullBackOff, caught live on the
	// cinder online validation, 2026-07-13). Only a registry that differs from
	// the public default is a real airgap mirror.
	if reg := strings.TrimSpace(cfg.Registry); !cfg.Online && reg != "" && reg != model.DefaultCKPRegistry {
		host := registryHost(reg)
		return regCtx{ImageReg: host, HelmReg: host, DockerRepo: defDockerRepo, HelmRepo: defHelmRepo,
			Offline: true, Plain: cfg.RegistryPlain, User: cfg.RegUser, Pass: cfg.RegPass}
	}
	return regCtx{ImageReg: defImageReg, HelmReg: defHelmReg, DockerRepo: defDockerRepo, HelmRepo: defHelmRepo}
}

// Run performs the add-on action against the cluster described by cfg, driving
// helm (or, for the sanctioned operator+CR exception, kubectl) on the first
// master over SSH.
func Run(spec Spec, cfg *model.Config, run *runner.Runner, o Options) error {
	log := o.Log
	if log == nil {
		log = io.Discard
	}
	if len(cfg.Masters) == 0 {
		return fmt.Errorf("no master node in the inventory to run helm on")
	}
	boot := cfg.Masters[0]
	if err := run.EnsureKeyAuth(cfg.AllNodes()); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	if spec.CloudNote != "" {
		fmt.Fprintf(log, "NOTE [%s]: %s\n", spec.ID, spec.CloudNote)
	}
	rc := resolve(cfg)
	if o.Action == Delete {
		return runDelete(spec, cfg, rc, o, boot, run, log)
	}

	// Read-only, before ensureHelm/the chart - after EnsureKeyAuth above, which every command needs first.
	if strings.TrimSpace(spec.PreCheck) != "" {
		res, err := run.Sudo(boot, nodePrelude+"\nset -e\n"+spec.PreCheck)
		if err != nil {
			if preCheckFailureIsFatal(spec, res, o) {
				return fmt.Errorf("%s pre-check on %s: %w", spec.ID, boot.Name, err)
			}
			fmt.Fprintf(log, "WARN [%s]: pre-check policy refusal (%v) - continuing because you supplied your own values, which this check cannot read\n", spec.ID, err)
		}
	}

	// Manifest mode (KubeVirt/CDI): the sanctioned exception to Helm, used only
	// where no official chart exists — see the Spec doc comment.
	if strings.TrimSpace(spec.Chart) == "" && len(spec.Manifests) > 0 {
		return runManifests(spec, cfg, rc, o, boot, run, log)
	}

	if err := ensureHelm(boot, run, log); err != nil {
		return err
	}
	// per-node prerequisites (e.g. open-iscsi for longhorn).
	if strings.TrimSpace(spec.PreNodes) != "" {
		for _, n := range cfg.AllNodes() {
			fmt.Fprintf(log, "  [%s] %s node prerequisites\n", n.Name, spec.ID)
			if _, err := run.Sudo(n, nodePrelude+"\n"+spec.PreNodes); err != nil {
				return fmt.Errorf("%s prerequisites on %s: %w", spec.ID, n.Name, err)
			}
		}
	}
	// boot-master pre-step (e.g. monitoring cert configmaps).
	if strings.TrimSpace(spec.PreBoot) != "" {
		fmt.Fprintf(log, "  [%s] %s pre-install (namespace/configmaps)\n", boot.Name, spec.ID)
		if _, err := run.Sudo(boot, nodePrelude+"\nset -e\n"+spec.PreBoot); err != nil {
			return fmt.Errorf("%s pre-install on %s: %w", spec.ID, boot.Name, err)
		}
	}

	// PreApply: raw manifests (e.g. external-snapshotter CRDs + snapshot-controller)
	// a chart references but does not ship, applied before any chart.
	if len(spec.PreApply) > 0 {
		if err := applyPreApply(spec, boot, run, rc, log); err != nil {
			return err
		}
	}

	// PreChart: one or more official charts installed first, in order (e.g. the
	// Rook operator chart, then ceph-csi-drivers, ahead of rook-ceph-cluster), so a
	// multi-chart upstream project is still one ckpctl add-on id.
	for _, pc := range spec.PreChart {
		fmt.Fprintf(log, "  [%s] helm %s %q (chart %s) into ns/%s\n",
			boot.Name, o.Action, pc.ID, chartSourceLabel(pc.Chart, pc.UpstreamHelmRepo, rc), pc.Namespace)
		if err := runHelmRelease(pc.ID, pc.Chart, pc.Namespace, pc.Version, pc.Values, false, "", pc.UpstreamHelmRepo, cfg, rc, o, boot, run, log); err != nil {
			return fmt.Errorf("pre-chart %s: %w", pc.ID, err)
		}
	}

	// optional user values (backend creds, NFS server, S3 config…) — merged AFTER
	// the catalog values so they win on conflict. Up to three -f args, in order:
	// catalog values (above), o.UserValues, o.ExtraValues — each its own real
	// Helm -f, so a genuine deep-merge applies between all three rather than
	// ckpctl ever concatenating two YAML documents into one file (see
	// Options.ExtraValues' doc comment for why that's not equivalent).
	extraValuesArg := ""
	var tempValuePaths []string
	// Deferred, not called once after both uploads: if UserValues uploads
	// successfully but reading/uploading ExtraValues then fails, an explicit
	// post-both-uploads call would never run, leaving a credential-bearing
	// file staged on the node indefinitely. The defer covers every return
	// path from here on, including those two upload failures. Caught by
	// Copilot review.
	defer func() { cleanupTempFiles(boot, run, log, tempValuePaths) }()
	if uv := strings.TrimSpace(o.UserValues); uv != "" {
		b, err := os.ReadFile(uv)
		if err != nil {
			return fmt.Errorf("read --values %s: %w", uv, err)
		}
		dst := "/tmp/ckp-addon-" + spec.ID + "-uservalues.yaml"
		// 0600, not 0644: this file can carry real secrets (backend creds,
		// S3 config) — see cleanupTempFiles' doc comment.
		if _, err := run.UploadBytes(boot, b, dst, "0600", true); err != nil {
			return fmt.Errorf("upload %s user values: %w", spec.ID, err)
		}
		extraValuesArg = "-f " + dst
		tempValuePaths = append(tempValuePaths, dst)
	}
	if ev := strings.TrimSpace(o.ExtraValues); ev != "" {
		b, err := os.ReadFile(ev)
		if err != nil {
			return fmt.Errorf("read extra values %s: %w", ev, err)
		}
		dst := "/tmp/ckp-addon-" + spec.ID + "-extravalues.yaml"
		if _, err := run.UploadBytes(boot, b, dst, "0600", true); err != nil {
			return fmt.Errorf("upload %s extra values: %w", spec.ID, err)
		}
		extraValuesArg = strings.TrimSpace(extraValuesArg + " -f " + dst)
		tempValuePaths = append(tempValuePaths, dst)
	}
	version := specVersion(spec, o.Version, cfg.K8sVersion)
	fmt.Fprintf(log, "  [%s] helm %s %q (chart %s) into ns/%s\n",
		boot.Name, o.Action, spec.ID, chartSourceLabel(spec.Chart, spec.UpstreamHelmRepo, rc), spec.Namespace)
	installErr := runHelmRelease(spec.ID, spec.Chart, spec.Namespace, version, spec.Values, spec.NoWait, extraValuesArg, spec.UpstreamHelmRepo, cfg, rc, o, boot, run, log)
	if installErr != nil {
		return installErr
	}
	if err := runChecks(spec, o.Action, o.CheckTimeout, boot, run, log); err != nil {
		return err
	}
	// PostCheck: informational guidance printed after a successful install (e.g.
	// ingress-nginx telling the operator its LoadBalancer Service has no EXTERNAL-IP
	// yet and how to finish). Never fails the install.
	if o.Action != Delete && strings.TrimSpace(spec.PostCheck) != "" {
		if r, _ := run.Sudo(boot, nodePrelude+"\n"+spec.PostCheck); strings.TrimSpace(r.Stdout) != "" {
			for _, line := range strings.Split(strings.TrimRight(r.Stdout, "\n"), "\n") {
				fmt.Fprintf(log, "  [%s] %s\n", spec.ID, line)
			}
		}
	}
	fmt.Fprintf(log, "=== add-on %q %sed ===\n", spec.ID, strings.TrimSuffix(string(o.Action), "e"))
	return nil
}

// runHelmRelease renders valuesTemplate (if any), uploads it, and runs `helm
// upgrade --install` for one chart release. Shared by a Spec's main chart and an
// optional PreChart so both go through identical, already-tested install logic.
func runHelmRelease(id, chart, namespace, version, valuesTemplate string, noWait bool, extraValuesArg, upstreamHelmRepo string, cfg *model.Config, rc regCtx, o Options, boot model.Node, run *runner.Runner, log io.Writer) error {
	valuesArg := ""
	if strings.TrimSpace(valuesTemplate) != "" {
		// the template sees the RESOLVED chart version (renderCtx.ChartVersion) —
		// cinder's sidecar tags vary per chart version, like the ansible template.
		oRender := o
		oRender.Version = version
		rendered, err := renderTemplate(id, valuesTemplate, cfg, rc, oRender)
		if err != nil {
			return err
		}
		dst := "/tmp/ckp-addon-" + id + "-values.yaml"
		if _, err := run.UploadBytes(boot, []byte(rendered), dst, "0600", true); err != nil {
			return fmt.Errorf("upload %s values: %w", id, err)
		}
		valuesArg = "-f " + sh(dst)
		defer cleanupTempFiles(boot, run, log, []string{dst})
	}
	if extraValuesArg != "" {
		valuesArg = strings.TrimSpace(valuesArg + " " + extraValuesArg)
	}
	synth := Spec{ID: id, Chart: chart, Namespace: namespace, NoWait: noWait, UpstreamHelmRepo: upstreamHelmRepo}
	res, err := run.Sudo(boot, installScript(synth, rc, version, valuesArg))
	if s := strings.TrimSpace(res.Stdout); s != "" {
		for _, line := range strings.Split(s, "\n") {
			fmt.Fprintf(log, "    %s\n", line)
		}
	}
	if err != nil {
		return fmt.Errorf("helm %s %s: %w\n%s", o.Action, id, err, errTail(res.Stderr))
	}
	return nil
}

// sudoRunner is the slice of *runner.Runner that runChecks actually needs —
// narrowed to one method so a test can inject a fake returning controlled
// Result/error values per call, without spinning up real SSH. *runner.Runner
// satisfies this implicitly; every real call site is unaffected.
type sudoRunner interface {
	Sudo(node model.Node, cmd string) (runner.Result, error)
}

// runChecks runs each of spec.Checks in order on boot and returns the first
// failure, gating install/upgrade success on them actually passing. Shared by
// both the Helm-chart path and the manifest (operator+CR) path so they can't
// drift out of sync on this. action is folded into the error (e.g. "post-
// install check failed") so a failure reads the same regardless of which
// path produced it. checkTimeout, if > 0, overrides each check's own baked-in
// --timeout=<duration> (see Options.CheckTimeout).
//
// A check opts OUT of failing the whole install by ending its own command
// with `|| true` (e.g. rook-ceph's CephCluster-Ready wait, CDI's
// apiserver-appears poll, KubeVirt's KubeVirt-Available wait — all
// legitimately slower or less deterministic than a fixed timeout should hard
// gate on) — the shell then always exits 0 for that check regardless of the
// wrapped command's real outcome, which is a deliberate per-check decision by
// whoever wrote it, not something this function overrides.
func runChecks(spec Spec, action Action, checkTimeout time.Duration, boot model.Node, run sudoRunner, log io.Writer) error {
	for _, c := range spec.Checks {
		c := applyCheckTimeout(c, checkTimeout)
		r, err := run.Sudo(boot, nodePrelude+"\n"+c)
		if strings.TrimSpace(r.Stdout) != "" {
			fmt.Fprintf(log, "    check: %s\n", firstLine(r.Stdout))
		}
		if err != nil {
			return fmt.Errorf("%s post-%s check failed: %w | %s", spec.ID, action, err, firstLine(r.Stderr))
		}
	}
	return nil
}

// runManifests installs (or upgrades) an add-on via its OFFICIAL operator + CR
// lifecycle — the sanctioned exception to "Helm is the norm" (CLAUDE.md #6),
// used only where no official Helm chart exists (KubeVirt/CDI). The operator
// manifest is applied server-side (mirroring ckpctl's existing Calico-upstream
// operator-manifest path); the CR is applied last with a plain apply — exactly
// what an operator admin would run by hand, so the operator (not ckpctl) owns
// runtime lifecycle from this point on.
func runManifests(spec Spec, cfg *model.Config, rc regCtx, o Options, boot model.Node, run *runner.Runner, log io.Writer) error {
	var apply strings.Builder
	apply.WriteString(nodePrelude + "\nset -euo pipefail\n")
	for i, m := range spec.Manifests {
		m = redirectManifestImages(m, spec.ManifestUpstreamPrefix, rc)
		dst := fmt.Sprintf("/tmp/ckp-addon-%s-manifest-%d.yaml", spec.ID, i)
		if _, err := run.UploadBytes(boot, []byte(m), dst, "0644", true); err != nil {
			return fmt.Errorf("upload %s manifest %d: %w", spec.ID, i, err)
		}
		fmt.Fprintf(&apply, "kubectl apply --server-side --force-conflicts -f %s\n", dst)
	}
	if strings.TrimSpace(spec.CR) != "" {
		cr, err := renderTemplate(spec.ID, spec.CR, cfg, rc, o)
		if err != nil {
			return err
		}
		dst := "/tmp/ckp-addon-" + spec.ID + "-cr.yaml"
		if _, err := run.UploadBytes(boot, []byte(cr), dst, "0644", true); err != nil {
			return fmt.Errorf("upload %s CR: %w", spec.ID, err)
		}
		fmt.Fprintf(&apply, "kubectl apply -f %s\n", dst)
	}
	fmt.Fprintf(&apply, "echo %s\n", sh(spec.ID+" operator+CR applied"))
	fmt.Fprintf(log, "  [%s] apply %q (%d manifest(s) + CR, official operator lifecycle)\n", boot.Name, spec.ID, len(spec.Manifests))
	res, err := run.Sudo(boot, apply.String())
	if s := strings.TrimSpace(res.Stdout); s != "" {
		for _, line := range strings.Split(s, "\n") {
			fmt.Fprintf(log, "    %s\n", line)
		}
	}
	if err != nil {
		return fmt.Errorf("apply %s: %w | %s", spec.ID, err, firstLine(res.Stderr))
	}
	if err := runChecks(spec, o.Action, o.CheckTimeout, boot, run, log); err != nil {
		return err
	}
	fmt.Fprintf(log, "=== add-on %q %sed ===\n", spec.ID, strings.TrimSuffix(string(o.Action), "e"))
	return nil
}

// ChartOptions configure an ad-hoc (non-catalog) chart action: a chart the caller
// supplies directly — an OCI ref in the hosted registry (oci://<reg>/<repo>), an
// http(s) repo URL, or a local packaged chart (.tgz) — plus an optional values file.
// This is how applications beyond the built-in Coredge catalog are installed onto the
// cluster, after their images are seeded with `ckpctl mirror --images`. Helm runs on
// master-1 over SSH, exactly like the catalog path.
type ChartOptions struct {
	Action     Action
	Name       string // helm release name (and default namespace)
	Chart      string // oci://… | http(s)://… | local .tgz path
	ValuesFile string // local path to a values.yaml (optional)
	Namespace  string // default: Name
	Version    string // chart version (optional; for oci/repo charts)
	Log        io.Writer
}

// RunChart installs/upgrades/deletes an ad-hoc chart (see ChartOptions). Local .tgz
// charts are uploaded to master-1; oci://hosted charts are pulled there (with
// --plain-http when the local registry is plain HTTP). Nothing is mirrored here — the
// images must already be in the hosted registry.
func RunChart(cfg *model.Config, run *runner.Runner, o ChartOptions) error {
	log := o.Log
	if log == nil {
		log = io.Discard
	}
	if len(cfg.Masters) == 0 {
		return fmt.Errorf("no master node in the inventory to run helm on")
	}
	if strings.TrimSpace(o.Name) == "" {
		return fmt.Errorf("ad-hoc chart action needs a release name")
	}
	if strings.TrimSpace(o.Chart) == "" && o.Action != Delete {
		return fmt.Errorf("--chart is required (oci://…, http(s)://…, or a local .tgz)")
	}
	ns := strings.TrimSpace(o.Namespace)
	if ns == "" {
		ns = o.Name
	}
	boot := cfg.Masters[0]
	if err := run.EnsureKeyAuth(cfg.AllNodes()); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	rc := resolve(cfg)
	if o.Action == Delete {
		return runDelete(Spec{ID: o.Name, Namespace: ns}, cfg, rc, Options{Action: Delete}, boot, run, log)
	}
	if err := ensureHelm(boot, run, log); err != nil {
		return err
	}
	chartRef := strings.TrimSpace(o.Chart)
	plain := ""
	switch {
	case strings.Contains(chartRef, "://"):
		// oci:// or http(s):// — use verbatim; plain-http for an oci chart on the
		// plain-HTTP local registry.
		if strings.HasPrefix(chartRef, "oci://") && rc.Offline && rc.Plain {
			plain = "--plain-http"
		}
	default:
		// local path — must be a packaged chart (.tgz); upload it to the boot master.
		uploaded, err := uploadLocalChart(boot, run, chartRef)
		if err != nil {
			return err
		}
		chartRef = uploaded
	}

	valuesArg := ""
	if strings.TrimSpace(o.ValuesFile) != "" {
		b, err := os.ReadFile(o.ValuesFile)
		if err != nil {
			return fmt.Errorf("read --values %s: %w", o.ValuesFile, err)
		}
		dst := "/tmp/ckp-addon-" + o.Name + "-values.yaml"
		if _, err := run.UploadBytes(boot, b, dst, "0600", true); err != nil {
			return fmt.Errorf("upload values: %w", err)
		}
		valuesArg = "-f " + sh(dst)
		defer cleanupTempFiles(boot, run, log, []string{dst})
	}
	verArg := ""
	if strings.TrimSpace(o.Version) != "" {
		verArg = "--version " + sh(o.Version)
	}

	var b strings.Builder
	b.WriteString(nodePrelude + "\nset -euo pipefail\n")
	if strings.HasPrefix(chartRef, "oci://") && rc.Offline && rc.User != "" {
		insec := ""
		if rc.Plain {
			insec = "--insecure"
		}
		b.WriteString(helmRegistryLogin(rc, insec))
	}
	fmt.Fprintf(&b, "helm upgrade --install %s %s %s %s -n %s --create-namespace %s --timeout 15m\n",
		sh(o.Name), sh(chartRef), verArg, plain, sh(ns), valuesArg)
	// One quoted argument. An ad-hoc release name comes straight from argv, and
	// inside a double-quoted echo a command substitution in it still expands —
	// so `x"; id; echo "` ran as root even with the helm line itself quoted.
	// Reported in review, the fourth site of this same class.
	fmt.Fprintf(&b, "echo %s\n", sh("helm release "+o.Name+" applied in ns/"+ns))

	fmt.Fprintf(log, "  [%s] %s %q (chart %s) into ns/%s\n", boot.Name, o.Action, o.Name, chartRef, ns)
	res, err := run.Sudo(boot, b.String())
	if s := strings.TrimSpace(res.Stdout); s != "" {
		for _, line := range strings.Split(s, "\n") {
			fmt.Fprintf(log, "    %s\n", line)
		}
	}
	if err != nil {
		return fmt.Errorf("helm %s %s: %w\n%s", o.Action, o.Name, err, errTail(res.Stderr))
	}
	fmt.Fprintf(log, "=== chart %q %sed ===\n", o.Name, strings.TrimSuffix(string(o.Action), "e"))
	return nil
}

// uploadLocalChart copies a local packaged chart (.tgz) to the boot master and returns
// its remote path. A chart DIRECTORY is rejected with guidance — package or push it
// first (helm has no stable "install from uploaded dir tree" contract here, and pushing
// the chart OCI keeps it in the hosted registry like every other artifact).
func uploadLocalChart(boot model.Node, run *runner.Runner, path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("--chart %s: %w", path, err)
	}
	if fi.IsDir() {
		return "", fmt.Errorf("--chart %s is a directory; package it (`helm package %s`) and pass the .tgz, or push it to the hosted registry (`helm push <tgz> oci://<reg>/charts`) and pass the oci:// ref", path, path)
	}
	dst := "/tmp/ckp-addon-" + filepath.Base(path)
	if _, err := run.UploadFile(boot, path, dst, "0644", false); err != nil {
		return "", fmt.Errorf("upload chart %s: %w", path, err)
	}
	return dst, nil
}

// chartSourceLabel describes where a chart install pulls from, for log lines —
// mirrors the two branches installScript actually takes.
func chartSourceLabel(chart, upstreamHelmRepo string, rc regCtx) string {
	if upstreamHelmRepo == "" {
		return fmt.Sprintf("oci://%s/%s/%s", rc.HelmReg, rc.HelmRepo, chart)
	}
	if rc.Offline {
		return fmt.Sprintf("oci://%s/charts/%s", rc.HelmReg, chart)
	}
	return fmt.Sprintf("%s (chart %s)", upstreamHelmRepo, chart)
}

func installScript(spec Spec, rc regCtx, version, valuesArg string) string {
	// EVERY operator-derived value in the commands below is shell-quoted, not
	// just the ones that have been reported.
	//
	// This is the third round on one class. The registry host was quoted, then
	// the chart reference it is embedded in, and each time the value beside it
	// was left — --addon-version reaches `--version %s` here, and on the ad-hoc
	// --chart path the release name, namespace and chart reference are argv too.
	// All of it lands in a script run by run.Sudo as root on the bootstrap node.
	// Quoting them one report at a time is how three rounds happened; this
	// quotes the set. Reported in review.
	verArg := ""
	if version != "" {
		verArg = "--version " + sh(version)
	}
	waitArg := "--wait --timeout 15m"
	if spec.NoWait {
		waitArg = "--timeout 15m"
	}
	var b strings.Builder
	b.WriteString(nodePrelude + "\nset -euo pipefail\n")

	if spec.UpstreamHelmRepo != "" {
		// Open-source upstream chart (NOT Coredge-mirrored) — see
		// docs/addon-sources.md. Online: the project's own classic HTTP Helm
		// repo, exactly how a human operator would install it by hand.
		// Offline: the generic charts/ OCI path the standard bundle-create
		// --charts / bundle load delta flow pushes charts to (NOT the
		// coredgehelm convention the CKP catalog uses).
		if rc.Offline {
			plain := ""
			if rc.Plain {
				plain = "--plain-http"
			}
			if rc.User != "" {
				insec := ""
				if rc.Plain {
					insec = "--insecure"
				}
				b.WriteString(helmRegistryLogin(rc, insec))
			}
			// QUOTED. Quoting the host inside helmRegistryLogin closed one sink
			// and left this one: the same operator-controlled rc.HelmReg is
			// built into chartRef here and emitted into a script that runs as
			// root on the bootstrap node. Fixing the login alone was the "fixed
			// the instance, missed the twin" shape. Reported in review.
			chartRef := fmt.Sprintf("oci://%s/charts/%s", rc.HelmReg, spec.Chart)
			fmt.Fprintf(&b, "helm upgrade --install %s %s %s %s -n %s --create-namespace %s %s\n",
				sh(spec.ID), sh(chartRef), verArg, plain, sh(spec.Namespace), valuesArg, waitArg)
		} else {
			repoName := "ckp-" + spec.ID
			fmt.Fprintf(&b, "helm repo add %s %s >/dev/null 2>&1 || true\nhelm repo update %s >/dev/null 2>&1 || true\n",
				sh(repoName), sh(spec.UpstreamHelmRepo), sh(repoName))
			fmt.Fprintf(&b, "helm upgrade --install %s %s %s -n %s --create-namespace %s %s\n",
				sh(spec.ID), sh(repoName+"/"+spec.Chart), verArg, sh(spec.Namespace), valuesArg, waitArg)
		}
		fmt.Fprintf(&b, "echo %s\n", sh("helm release "+spec.ID+" applied in ns/"+spec.Namespace))
		return b.String()
	}

	// CKP-catalog convention: Coredge repackages the chart under coredgehelm.
	plain := ""
	if rc.Offline && rc.Plain {
		plain = "--plain-http"
	}
	chartRef := fmt.Sprintf("oci://%s/%s/%s", rc.HelmReg, rc.HelmRepo, spec.Chart)
	if rc.Offline && rc.User != "" {
		insec := ""
		if rc.Plain {
			insec = "--insecure"
		}
		b.WriteString(helmRegistryLogin(rc, insec))
	}
	fmt.Fprintf(&b, "helm upgrade --install %s %s %s %s -n %s --create-namespace %s %s\n",
		sh(spec.ID), sh(chartRef), verArg, plain, sh(spec.Namespace), valuesArg, waitArg)
	fmt.Fprintf(&b, "echo %s\n", sh("helm release "+spec.ID+" applied in ns/"+spec.Namespace))
	return b.String()
}

// runDelete removes an add-on. For manifest-mode (KubeVirt/CDI) add-ons it
// re-renders the CR and manifests (rather than relying on a prior install's /tmp
// files still existing) and deletes the CR first so the operator can finalize
// workloads before its own removal. For Helm add-ons it uninstalls the main
// release and, if present, the PreChart release (reverse of install order).
func runDelete(spec Spec, cfg *model.Config, rc regCtx, o Options, boot model.Node, run *runner.Runner, log io.Writer) error {
	if strings.TrimSpace(spec.RefuseDeleteIfExists) != "" && !o.Force {
		checkScript := nodePrelude + "\n" + spec.RefuseDeleteIfExists + "\n"
		res, err := run.Sudo(boot, checkScript)
		if err != nil {
			return fmt.Errorf("%s pre-delete safety check: %w | %s", spec.ID, err, firstLine(res.Stderr))
		}
		if err := deleteRefusal(spec.ID, res.Stdout); err != nil {
			return err
		}
	}

	var b strings.Builder
	b.WriteString(nodePrelude + "\n")

	// Purge webhooks BEFORE anything below can remove their backing Service, and abort here on failure rather than risk creating that dangling state (NGCO-534, Copilot review).
	if spec.WebhookPurge != "" {
		fmt.Fprintf(&b, "if ! ( %s ); then echo %s >&2; exit 1; fi\n",
			spec.WebhookPurge, sh(spec.ID+": webhook purge failed -- aborting before it can remove the Service the webhook still points at"))
	}

	if len(spec.Manifests) > 0 {
		if strings.TrimSpace(spec.CR) != "" {
			cr, err := renderTemplate(spec.ID, spec.CR, cfg, rc, o)
			if err != nil {
				return err
			}
			dst := "/tmp/ckp-addon-" + spec.ID + "-cr.yaml"
			if _, err := run.UploadBytes(boot, []byte(cr), dst, "0644", true); err != nil {
				return fmt.Errorf("upload %s CR: %w", spec.ID, err)
			}
			fmt.Fprintf(&b, "kubectl delete -f %s --ignore-not-found=true --timeout=180s 2>/dev/null || true\n", sh(dst))
		}
		for i := len(spec.Manifests) - 1; i >= 0; i-- {
			dst := fmt.Sprintf("/tmp/ckp-addon-%s-manifest-%d.yaml", spec.ID, i)
			if _, err := run.UploadBytes(boot, []byte(spec.Manifests[i]), dst, "0644", true); err != nil {
				return fmt.Errorf("upload %s manifest %d: %w", spec.ID, i, err)
			}
			fmt.Fprintf(&b, "kubectl delete -f %s --ignore-not-found=true --timeout=120s 2>/dev/null || true\n", sh(dst))
		}
	} else {
		// The ad-hoc delete path builds this Spec straight from argv
		// (Spec{ID: o.Name, Namespace: ns}), so these are operator values too.
		fmt.Fprintf(&b, "helm uninstall %s -n %s --wait --timeout 10m 2>/dev/null || echo %s\n",
			sh(spec.ID), sh(spec.Namespace), sh("release "+spec.ID+" not found"))
		// uninstall pre-charts in REVERSE install order (drivers before operator).
		for i := len(spec.PreChart) - 1; i >= 0; i-- {
			pc := spec.PreChart[i]
			fmt.Fprintf(&b, "helm uninstall %s -n %s --wait --timeout 10m 2>/dev/null || echo %s\n",
				sh(pc.ID), sh(pc.Namespace), sh("release "+pc.ID+" not found"))
		}
	}
	// Re-purge now that the runtime that CREATES these webhooks (still alive during the purge above -- only helm uninstall above tears it down) is gone, so a reconciliation in that window can't have left a recreated one dangling (Copilot review).
	if spec.WebhookPurge != "" {
		fmt.Fprintf(&b, "if ! ( %s ); then echo %s >&2; exit 1; fi\n",
			spec.WebhookPurge, sh(spec.ID+": post-uninstall webhook re-check failed -- a webhook config may have been recreated and left dangling"))
	}
	if spec.CRDPurge != "" {
		b.WriteString(spec.CRDPurge + "\n")
	}
	// never delete a cluster namespace an add-on merely shares (nfs-csi,
	// metrics-server and snapshot-controller live in kube-system).
	if !protectedNamespace(spec.Namespace) {
		// Found by the test, not by a review: the namespace on the ad-hoc path
		// is argv like everything else here.
		fmt.Fprintf(&b, "kubectl delete ns %s --ignore-not-found=true --timeout=120s 2>/dev/null || true\n", sh(spec.Namespace))
	}
	for _, pc := range spec.PreChart {
		if pc.Namespace != "" && pc.Namespace != spec.Namespace && !protectedNamespace(pc.Namespace) {
			fmt.Fprintf(&b, "kubectl delete ns %s --ignore-not-found=true --timeout=120s 2>/dev/null || true\n", sh(pc.Namespace))
		}
	}
	fmt.Fprintf(log, "  [%s] uninstall %q\n", boot.Name, spec.ID)
	res, err := run.Sudo(boot, b.String())
	if s := strings.TrimSpace(res.Stdout); s != "" {
		fmt.Fprintf(log, "    %s\n", firstLine(s))
	}
	if err != nil {
		return fmt.Errorf("uninstall %s: %w | %s", spec.ID, err, firstLine(res.Stderr))
	}
	fmt.Fprintf(log, "=== add-on %q deleted ===\n", spec.ID)
	return nil
}

// deleteRefusal turns a RefuseDeleteIfExists check's stdout into an error (or
// nil, if empty) — pulled out as a pure function (matching this package's
// existing style, e.g. redirectManifestImages) so this decision is
// unit-testable without a live SSH runner; runDelete's own Sudo round trip is
// the untestable part, this decision isn't.
func deleteRefusal(id, checkStdout string) error {
	found := strings.TrimSpace(checkStdout)
	if found == "" {
		return nil
	}
	return fmt.Errorf("refusing to delete %q: found resources this delete would take out with it (beyond %s's own release):\n%s\nre-run with --force once you've confirmed nothing else needs them", id, id, found)
}

// applyPreApply uploads each PreApply manifest (image-redirected under
// spec.PreApplyImagePrefix when offline) to the boot master and applies it
// server-side — used for cluster-scoped prerequisites a chart references but
// does not ship (external-snapshotter CRDs + snapshot-controller for Rook CSI
// VolumeSnapshotClasses). Server-side apply avoids the last-applied annotation
// size limit that the large snapshot CRDs would otherwise hit.
func applyPreApply(spec Spec, boot model.Node, run *runner.Runner, rc regCtx, log io.Writer) error {
	var apply strings.Builder
	apply.WriteString(nodePrelude + "\nset -euo pipefail\n")
	for i, m := range spec.PreApply {
		m = redirectManifestImages(m, spec.PreApplyImagePrefix, rc)
		dst := fmt.Sprintf("/tmp/ckp-addon-%s-preapply-%d.yaml", spec.ID, i)
		if _, err := run.UploadBytes(boot, []byte(m), dst, "0644", true); err != nil {
			return fmt.Errorf("upload %s pre-apply %d: %w", spec.ID, i, err)
		}
		fmt.Fprintf(&apply, "kubectl apply --server-side --force-conflicts -f %s\n", dst)
	}
	fmt.Fprintf(log, "  [%s] apply %q prerequisites (%d manifest(s))\n", boot.Name, spec.ID, len(spec.PreApply))
	res, err := run.Sudo(boot, apply.String())
	if err != nil {
		return fmt.Errorf("pre-apply %s: %w | %s", spec.ID, err, firstLine(res.Stderr))
	}
	return nil
}

// preCheckPolicyExitCode marks monitoring's own refusal, distinct from a command/infra failure.
const preCheckPolicyExitCode = 3

// preCheckFailureIsFatal: only specs opting in via PreCheckWarn, on the policy refusal code, with --values set, can downgrade.
func preCheckFailureIsFatal(spec Spec, res runner.Result, o Options) bool {
	if !spec.PreCheckWarn || res.Code != preCheckPolicyExitCode {
		return true
	}
	return strings.TrimSpace(o.UserValues) == "" && strings.TrimSpace(o.ExtraValues) == ""
}

func ensureHelm(node model.Node, run *runner.Runner, log io.Writer) error {
	script := fmt.Sprintf(`%s
set -e
if command -v helm >/dev/null 2>&1; then echo "helm present: $(helm version --short 2>/dev/null)"; exit 0; fi
ARCH=$(uname -m); case "$ARCH" in x86_64) A=amd64;; aarch64|arm64) A=arm64;; *) A=amd64;; esac
curl -fsSL https://get.helm.sh/helm-%s-linux-${A}.tar.gz -o /tmp/helm.tgz
tar -xzf /tmp/helm.tgz -C /tmp
install -m 0755 /tmp/linux-${A}/helm /usr/local/bin/helm
echo "helm installed: $(helm version --short 2>/dev/null)"`, nodePrelude, helmVersion)
	res, err := run.Sudo(node, script)
	if err != nil {
		return fmt.Errorf("ensure helm on %s: %w | %s", node.Name, err, firstLine(res.Stderr))
	}
	fmt.Fprintf(log, "  [%s] %s\n", node.Name, firstLine(res.Stdout))
	return nil
}

// renderCtx is the template data available to every add-on Values/CR template.
type renderCtx struct {
	// DockerReg/DockerRepo are the Coredge coordinates used by the existing CKP
	// catalog (monitoring/longhorn/metallb/CSI): they FLATTEN every image under
	// one coredgeio repo, e.g. {{.DockerReg}}/{{.DockerRepo}}/<image>:<tag>.
	DockerReg, DockerRepo string
	Replicas              int // len(workers), clamped 1..3
	MasterCount           int
	NodeCount             int
	Workers               []string // worker node names (empty when all-in-one) — Rook pins OSDs here
	OSDDeviceFilter       string   // Rook OSD device regex (override via --values)
	Schedulable           bool     // workloads allowed on control-plane nodes (cfg.Schedulable())
	MetallbVersion        string
	UseEmulation          bool   // KubeVirt: force software emulation (no /dev/kvm)
	ChartVersion          string // resolved chart version of the release being rendered (cinder tags vary by it)
	VirtControllerImage   string // KubeVirt: site-supplied patched virt-controller (see Options)

	offline   bool
	localHost string // internal/local registry host (offline only)
}

// Img maps an upstream image reference to itself when online, or to a
// host-swapped reference under the local/internal registry when offline —
// PRESERVING the upstream repository path, e.g.
// "quay.io/ceph/ceph:v19.2.4" -> "registry:5000/ceph/ceph:v19.2.4".
// Used by add-ons whose images are open-source upstream and NOT re-hosted under
// coredgeio (Kube-OVN, Rook/Ceph, KubeVirt/CDI — see docs/addon-sources.md),
// unlike DockerReg/DockerRepo above.
func (c renderCtx) Img(ref string) string {
	if !c.offline {
		return ref
	}
	if i := strings.IndexByte(ref, '/'); i >= 0 {
		return c.localHost + ref[i:]
	}
	// A bare registry HOST (has a dot/port, e.g. "registry.k8s.io" as a
	// redirect prefix) is swapped wholesale — appending it would mint
	// "<local>/registry.k8s.io/…", a repo path the mirror never wrote
	// (snapshot-controller hit this live: ImagePullBackOff, 2026-07-10).
	if strings.ContainsAny(ref, ".:") {
		return c.localHost
	}
	return c.localHost + "/" + ref
}

// LocalRegistry returns the internal registry host:port when offline (the
// plain-http local registry), else "" — for CRs that must whitelist it, e.g.
// CDI's insecureRegistries (the importer otherwise demands HTTPS from it).
func (c renderCtx) LocalRegistry() string {
	if c.offline {
		return c.localHost
	}
	return ""
}

// ImgHost returns the bare registry host for chart/CR fields that split
// registry and repository path (online: the given upstream host; offline: the
// local registry host).
func (c renderCtx) ImgHost(upstreamHost string) string {
	if c.offline {
		return c.localHost
	}
	return upstreamHost
}

// redirectManifestImages rewrites every upstream image reference under
// upstreamPrefix (e.g. "quay.io/kubevirt") to the local/internal registry when
// offline, preserving the upstream path — the same semantics as renderCtx.Img,
// applied as a plain string replace across a large embedded operator manifest
// rather than parsing it as a Go template. Online (or when upstreamPrefix is
// empty) it is a no-op.
func redirectManifestImages(manifest, upstreamPrefix string, rc regCtx) string {
	if upstreamPrefix == "" {
		return manifest
	}
	redirect := renderCtx{offline: rc.Offline, localHost: rc.ImageReg}.Img(upstreamPrefix)
	if redirect == upstreamPrefix {
		return manifest
	}
	return strings.ReplaceAll(manifest, upstreamPrefix+"/", redirect+"/")
}

func buildRenderCtx(cfg *model.Config, rc regCtx, o Options) renderCtx {
	replicas := len(cfg.Workers)
	if replicas < 1 {
		replicas = 1
	}
	if replicas > 3 {
		replicas = 3
	}
	workers := make([]string, 0, len(cfg.Workers))
	for _, w := range cfg.Workers {
		workers = append(workers, w.Name)
	}
	return renderCtx{
		DockerReg: rc.ImageReg, DockerRepo: rc.DockerRepo,
		Replicas: replicas, MasterCount: len(cfg.Masters), NodeCount: len(cfg.AllNodes()),
		Workers: workers, OSDDeviceFilter: defaultOSDDeviceFilter,
		Schedulable:    cfg.Schedulable(),
		MetallbVersion: "0.15.3", UseEmulation: o.UseEmulation,
		ChartVersion: o.Version, VirtControllerImage: o.VirtControllerImage,
		offline: rc.Offline, localHost: rc.ImageReg,
	}
}

// renderTemplate renders a Go text/template (an add-on's Values or CR) against
// the standard renderCtx. name is used only for error messages.
func renderTemplate(name, tmplText string, cfg *model.Config, rc regCtx, o Options) (string, error) {
	t, err := template.New(name).Parse(tmplText)
	if err != nil {
		return "", fmt.Errorf("parse %s template: %w", name, err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, buildRenderCtx(cfg, rc, o)); err != nil {
		return "", fmt.Errorf("render %s template: %w", name, err)
	}
	return buf.String(), nil
}

// protectedNamespace reports whether ns is a built-in cluster namespace that
// must survive `addon delete` (an add-on installed INTO kube-system doesn't own
// kube-system).
func protectedNamespace(ns string) bool {
	switch ns {
	case "kube-system", "kube-public", "kube-node-lease", "default":
		return true
	}
	return false
}

// specVersion resolves the chart version to install: an explicit user override
// wins; else the k8s-minor auto-selection (Spec.VersionByK8s), matching the
// reference ansible roles; else the Spec's pinned default.
func specVersion(spec Spec, override, k8sVersion string) string {
	if override != "" {
		return override
	}
	if v, ok := spec.VersionByK8s[k8sMinor(k8sVersion)]; ok {
		return v
	}
	return spec.Version
}

// k8sMinor reduces a full k8s version ("1.34.3", "1.35.1-00") to its minor
// ("1.34", "1.35") — the key VersionByK8s maps are indexed by.
func k8sMinor(v string) string {
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	parts := strings.SplitN(strings.TrimSpace(v), ".", 3)
	if len(parts) < 2 {
		return ""
	}
	return parts[0] + "." + parts[1]
}

func registryHost(reg string) string {
	reg = strings.TrimPrefix(reg, "https://")
	reg = strings.TrimPrefix(reg, "http://")
	if i := strings.IndexByte(reg, '/'); i >= 0 {
		reg = reg[:i]
	}
	return strings.TrimSpace(reg)
}

func sh(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// cleanupTempFiles best-effort removes uploaded temp values/CR/manifest
// files from boot's /tmp — called regardless of whether the install/delete
// that used them succeeded, so a failure never leaves them behind
// indefinitely. These can carry real secrets (an operator's --values, or
// ckpctl's own generated backend credentials — e.g. `ckpctl velero
// install`'s S3 access/secret key), so they're also uploaded at 0600, not
// the 0644 every other node-facing file in this package uses — see the
// UploadBytes call sites above. A cleanup failure is logged, not fatal: the
// install itself already succeeded or failed on its own merits.
func cleanupTempFiles(boot model.Node, run *runner.Runner, log io.Writer, paths []string) {
	if len(paths) == 0 {
		return
	}
	quoted := make([]string, len(paths))
	for i, p := range paths {
		quoted[i] = sh(p)
	}
	if _, err := run.Sudo(boot, "rm -f "+strings.Join(quoted, " ")); err != nil {
		fmt.Fprintf(log, "  [%s] WARN: failed to clean up temp values file(s): %v\n", boot.Name, err)
	}
}

// errTail returns the last lines of a command's stderr for error reporting.
// helm writes progress ("Pulled: ...") to stderr FIRST and the real failure
// LAST — reporting only the first line hides the actual error (bit us twice:
// a missing webhook image and an invalid Service both surfaced as "Pulled:").
func errTail(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > 15 {
		lines = lines[len(lines)-15:]
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// ---- Coredge override values (from the reference ansible helm-values/*.j2) ----

const longhornValues = `global:
  tolerations:
    - key: "node-role.kubernetes.io/control-plane"
      operator: "Exists"
      effect: "NoSchedule"
defaultSettings:
  defaultDataPath: /var/lib/longhorn/
  defaultReplicaCount: {{ .Replicas }}
  storageOverProvisioningPercentage: 200
  storageMinimalAvailablePercentage: 15
persistence:
  defaultClassReplicaCount: {{ .Replicas }}
`

const metallbValues = `prometheus:
  scrapeAnnotations: false
  metricsPort: 7472
  # ServiceMonitor/PrometheusRule need the Prometheus-operator CRDs, which a base
  # CKP cluster does not have (helm render fails: "no matches for kind
  # ServiceMonitor"). Off by default; turn on only alongside the monitoring add-on.
  serviceMonitor:
    enabled: false
  podMonitor:
    enabled: false
  prometheusRule:
    enabled: false
controller:
  enabled: true
  logLevel: info
  # controller/speaker are stock UPSTREAM metallb images (quay.io/metallb) — the
  # official chart's own images. .ImgHost keeps quay.io online and swaps to the
  # local registry offline (host-swap preserving the metallb/ path).
  image:
    repository: {{ .ImgHost "quay.io" }}/metallb/controller
    tag: v{{ .MetallbVersion }}
speaker:
  enabled: true
  logLevel: info
  tolerateMaster: true
  excludeInterfaces:
    enabled: true
  ignoreExcludeLB: false
  image:
    repository: {{ .ImgHost "quay.io" }}/metallb/speaker
    tag: v{{ .MetallbVersion }}
  frr:
    enabled: false
`

// ingressNginxValues — the values ckpctl's offline runs validated, made
// online/offline-neutral. UPSTREAM-path images (registry.k8s.io/ingress-nginx/…)
// via .ImgHost, NOT the coredgeio flatten. The chart's pinned multi-arch INDEX
// digests are dropped (offline mirrors flatten to amd64 — pull by tag; online a
// tag pull is equally fine). Admission webhook off: it needs the
// kube-webhook-certgen Job image and is only a syntax checker for Ingress
// objects (bit us live: ImagePullBackOff on the certgen Job, 2026-07-11).
const ingressNginxValues = `controller:
  image:
    registry: {{ .ImgHost "registry.k8s.io" }}
    digest: ""
    pullPolicy: IfNotPresent
  admissionWebhooks:
    enabled: false
  service:
    type: LoadBalancer
  ingressClassResource:
    name: nginx
    enabled: true
    default: true
defaultBackend:
  enabled: false
`

const metricsServerValues = `image:
  repository: {{ .DockerReg }}/{{ .DockerRepo }}/metrics-server
  tag: v0.7.2
  pullPolicy: IfNotPresent
replicas: 1
# kubeadm kubelets serve self-signed certs — same flag the ansible role sets.
args:
  - --kubelet-insecure-tls
resources:
  requests:
    cpu: 100m
    memory: 200Mi
  limits:
    cpu: 200m
    memory: 400Mi
serviceAccount:
  create: true
  name: metrics-server
`

// certManagerValues — one appVersion tag (v1.19.2) across all five images,
// like the ansible template. acmesolver is referenced for ACME challenges only
// (runtime, not install); it is NOT on the public coredgeio registry today —
// see docs/addon-sources.md.
const certManagerValues = `installCRDs: true
image:
  repository: {{ .DockerReg }}/{{ .DockerRepo }}/cert-manager-controller
  tag: v1.19.2
  pullPolicy: IfNotPresent
webhook:
  image:
    repository: {{ .DockerReg }}/{{ .DockerRepo }}/cert-manager-webhook
    tag: v1.19.2
    pullPolicy: IfNotPresent
cainjector:
  enabled: true
  image:
    repository: {{ .DockerReg }}/{{ .DockerRepo }}/cert-manager-cainjector
    tag: v1.19.2
    pullPolicy: IfNotPresent
acmesolver:
  image:
    repository: {{ .DockerReg }}/{{ .DockerRepo }}/cert-manager-acmesolver
    tag: v1.19.2
startupapicheck:
  image:
    repository: {{ .DockerReg }}/{{ .DockerRepo }}/cert-manager-startupapicheck
    tag: v1.19.2
global:
  leaderElection:
    namespace: cert-manager
# no prometheus-operator CRDs on a bare CKP cluster
prometheus:
  enabled: false
`

const monitoringValues = `global:
  region: &region ''
  tlsSecret: &tlsSecret ''
  grafana:
    enabled: true
  victoriaMetrics:
    enabled: false
  kube-state-metrics:
    enabled: true
  prometheusNodeExporter:
    enabled: true
  loki:
    enabled: true
  promtail:
    enabled: true
  # vmalert is VictoriaMetrics-side alerting (and its image is not on the public
  # Coredge registry for offline) — off in Prometheus mode.
  vmalert:
    enabled: false
  prometheus:
    enabled: true
  kubernetesMonitoring:
    general:
      enabled: true
    cni:
      calico: false
      cillium: false
    ingressController:
      nginx: false
    rookCeph: false
  databaseMonitoring:
    postgresql: false
    mongo: false
    mysql: false
  gpuOperator:
    nvidia: false
grafana:
  fullnameOverride: "grafana"
  image:
    repository: {{ .DockerReg }}/{{ .DockerRepo }}/grafana
    tag: "10.4.2"
  testFramework:
    enabled: false
  downloadDashboardsImage:
    repository: {{ .DockerReg }}/{{ .DockerRepo }}/curl
    tag: "8.7.1"
  initChownData:
    enabled: false
    image:
      repository: {{ .DockerReg }}/{{ .DockerRepo }}/busybox
      tag: "1.31.1"
  imageRenderer:
    image:
      repository: {{ .DockerReg }}/{{ .DockerRepo }}/grafana-image-renderer
      tag: 3.10.3
  adminUser: admin
  adminPassword: admin
  service:
    type: NodePort
  persistence:
    size: 10Gi
  sidecar:
    image:
      repository: {{ .DockerReg }}/{{ .DockerRepo }}/k8s-sidecar
      tag: "1.26.0"
    alerts:
      enabled: false
    dashboards:
      enabled: true
    datasources:
      enabled: true
victoria-metrics-cluster:
  vmselect:
    image:
      repository: {{ .DockerReg }}/{{ .DockerRepo }}/vmselect
      tag: v1.100.1-cluster
  vminsert:
    image:
      repository: {{ .DockerReg }}/{{ .DockerRepo }}/vminsert
      tag: v1.100.1-cluster
  vmstorage:
    image:
      repository: {{ .DockerReg }}/{{ .DockerRepo }}/vmstorage
      tag: v1.100.1-cluster
    persistentVolume:
      size: 10Gi
victoria-metrics-agent:
  image:
    repository: {{ .DockerReg }}/{{ .DockerRepo }}/vmagent
    tag: "v1.101.0"
  service:
    type: NodePort
kube-state-metrics:
  image:
    registry: {{ .ImgHost "registry.k8s.io" }}
    repository: kube-state-metrics/kube-state-metrics
    tag: "v2.11.0"
  fullnameOverride: "kube-state-metrics"
prometheus-node-exporter:
  image:
    registry: {{ .ImgHost "quay.io" }}
    repository: prometheus/node-exporter
    tag: "v1.7.0"
  fullnameOverride: "node-exporter"
loki:
  image:
    repository: {{ .DockerReg }}/{{ .DockerRepo }}/loki
    tag: "2.9.7"
  fullnameOverride: "loki"
promtail:
  image:
    registry: {{ .ImgHost "docker.io" }}
    repository: grafana/promtail
    tag: '2.9.3'
  sidecar:
    configReloader:
      enabled: false
      image:
        registry: {{ .DockerReg }}
        repository: {{ .DockerRepo }}/configmap-reload
        tag: v0.8.0
  config:
    clients:
      - url: "http://loki.monitoring.svc:3100/loki/api/v1/push"
  fullnameOverride: "promtail"
# Prometheus (prometheus-community subchart) — enabled instead of VictoriaMetrics.
# The server ServiceAccount is named "prometheus-k8s" (the kube-prometheus/
# OpenShift convention site RBAC + ServiceMonitors reference).
prometheus:
  serviceAccounts:
    server:
      create: true
      name: prometheus-k8s
  server:
    name: prometheus-server
    image:
      repository: {{ .DockerReg }}/{{ .DockerRepo }}/prometheus
      tag: "v2.51.0"
  # This image is not mirrored under coredgeio at all (confirmed live:
  # 401/UNAUTHORIZED against Docker Hub's real registry API, same probe
  # method as nfs-csi's sig-storage images) — this sidecar runs INSIDE the
  # prometheus-server pod, so a bad image here leaves the whole server pod
  # ImagePullBackOff even though its main prometheus container image is
  # fine. .ImgHost keeps it at its real upstream home (quay.io/prometheus-
  # operator, not coredgeio) and swaps to the local mirror offline — same
  # pattern metallb/kubevirt/csi already use for their own never-mirrored
  # upstream images.
  configmapReload:
    prometheus:
      image:
        repository: {{ .ImgHost "quay.io" }}/prometheus-operator/prometheus-config-reloader
        tag: v0.72.0
`

// helmRegistryLogin builds the offline chart-registry login line. One function
// for what were three identical copies, so the caveat below is stated once
// rather than three times — or, as it was, nowhere.
//
// KNOWN EXPOSURE: the password is interpolated into the script this line joins,
// and that script becomes an argv element of the local ssh command AND of the
// remote `sudo bash -c` — so it is readable with ps on the installer and on the
// node for as long as the install runs.
//
// Every path that handles a registry password currently has this shape,
// including deploy.SetRegistryAuth on this branch. Moving them off it — staging
// the value over ssh stdin to a 0600 file, reading it there, then shredding it —
// is in flight for registry-auth (#106) and has not been done for this path or
// for the Calico chart login in internal/deploy/phases.go. The CI workflow's
// help text no longer claims otherwise. Reported in review, where an earlier
// version of this comment described the registry-auth change as already done —
// which is true only on that branch, not here.
func helmRegistryLogin(rc regCtx, insec string) string {
	// The HOST is quoted too. The username and password were, and the host was
	// not — and it is no less operator-supplied: it comes from --registry (or a
	// cluster config's registry field) and lands in a script this code runs as
	// root on the bootstrap node. A value carrying a semicolon or a backtick
	// therefore ran as a root command before helm was ever invoked. Reported in
	// review.
	return fmt.Sprintf("helm registry login %s -u %s -p %s %s >/dev/null 2>&1 || true\n",
		sh(rc.HelmReg), sh(rc.User), sh(rc.Pass), insec)
}
