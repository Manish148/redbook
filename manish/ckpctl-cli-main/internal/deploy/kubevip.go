package deploy

import (
	"fmt"
	"strings"

	"github.com/coredgeio/ckpctl/internal/model"
)

// kube-vip serves the control-plane VIP from a static pod on every master,
// electing a leader via ARP (or BGP). This is what actually makes the VIP that
// kubeadm's controlPlaneEndpoint points at reachable — without it, multi-master
// HA requires an external load balancer.
//
// Lifecycle, run per master:
//
//  1. installKubeVIPManifest — before kubeadm init/join: generate the static-pod
//     manifest, repoint its image from ghcr.io/kube-vip to the airgap mirror,
//     and point its kubeconfig at whichever file the kubeadm verb about to run
//     will actually write before it starts the kubelet: super-admin.conf only
//     for an init on 1.29 or newer, and admin.conf otherwise — for a join,
//     which never writes super-admin.conf, and for an init on an older cluster,
//     which has no such file at all. Naming a file that never appears does not
//     just crashloop the pod: the runtime creates the bind-mount source as a
//     DIRECTORY, which breaks kubeadm for good (NGCO-596). See
//     kubeVIPBootstrapKubeconfig for the full reasoning.
//  2. (kubeadm init or join --control-plane runs)
//  3. swapKubeVIPKubeconfig — after init/join: create admin-localhost.conf
//     (admin.conf with the server rewritten to 127.0.0.1:6443) and swap the
//     manifest onto it. The kubelet notices the file change and restarts the
//     static pod.
//  4. waitKubeVIP (bootstrap only) — wait for the pod to be Ready and the VIP to
//     attach to a local interface.

const (
	kubeVIPManifest = "/etc/kubernetes/manifests/kube-vip.yaml"
	// kube-vip's manifest carries no labels; waitKubeVIP/ckpctl info select on
	// -l component=kube-vip, so inject it.
	kubeVIPLabelSedCmd = `/^  namespace: kube-system$/a\
  labels:\
    component: kube-vip`
	// kubeVIPManifestFreshnessCheck: exits 0 if an existing manifest already
	// has the right label, image AND bootstrap kubeconfig; otherwise falls
	// through to regenerate (never deletes $MANIFEST itself — a named constant
	// so tests run this exact text, not a hand-retyped copy).
	//
	// $WANT_KC is the kubeconfig this node may reference before kubeadm runs
	// (see kubeVIPBootstrapKubeconfig). It has to be part of the predicate, not
	// just of generation: a node re-run with the same image but a manifest
	// written by the OLD code still points at super-admin.conf, and a check on
	// label+image alone skipped regeneration and kept the exact broken path
	// this is meant to remove (Copilot review).
	//
	// admin-localhost.conf is also accepted: that is where swapKubeVIPKubeconfig
	// leaves a node that already finished, and regenerating it back onto a
	// bootstrap kubeconfig would undo a completed step.
	//
	// The image and the kubeconfig are separate reasons to regenerate, so both
	// have to hold. The image comparison is the registry-normalised one from
	// NGCO-668; the kubeconfig comparison is exact, because super-admin.conf
	// and admin.conf are different files and not aliases of one another.
	kubeVIPManifestFreshnessCheck = `if [ -s "$MANIFEST" ]; then
  ACTUAL_IMAGE=$(sed -n 's/^[[:space:]]*image:[[:space:]]*//p' "$MANIFEST" | head -n1)
  # index.docker.io/ and docker.io/ name the same registry; kube-vip's generator can emit either regardless of how $IMAGE was configured, so this false-mismatch restarted the VIP on every otherwise-unchanged run (NGCO-668). Anchored (/#) so it only strips a LEADING host, not any occurrence.
  NORM_ACTUAL=${ACTUAL_IMAGE/#index.docker.io\//docker.io/}
  NORM_IMAGE=${IMAGE/#index.docker.io\//docker.io/}
  ACTUAL_KC=$(sed -n 's#^[[:space:]]*path:[[:space:]]*/etc/kubernetes/##p' "$MANIFEST" | head -n1)
  KC_OK=no
  [ "$ACTUAL_KC" = "$WANT_KC" ] && KC_OK=yes
  [ "$ACTUAL_KC" = "admin-localhost.conf" ] && KC_OK=yes
  if grep -Eq '^[[:space:]]*component:[[:space:]]*kube-vip[[:space:]]*$' "$MANIFEST" && [ "$NORM_ACTUAL" = "$NORM_IMAGE" ] && [ "$KC_OK" = yes ]; then
    echo "kube-vip manifest already present with component label, correct image and kubeconfig ${ACTUAL_KC:-<none>}; skipping generation"
    exit 0
  fi
  echo "kube-vip manifest exists but missing component label and/or correct image and/or expected kubeconfig (found image: ${ACTUAL_IMAGE:-<none>}, kubeconfig: ${ACTUAL_KC:-<none>}, want: $WANT_KC); regenerating..."
fi`
)

// onNodePATH ensures ctr/kubectl/kubeadm/helm are found under `sudo bash -c`,
// whose environment is otherwise minimal.
const onNodePATH = `export PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin:${PATH:-}`

// kubeVIPModeFlag maps the config mode to the kube-vip manifest flag.
func kubeVIPModeFlag(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "arp":
		return "--arp", nil
	case "bgp":
		// BGP additionally needs --bgpRouterID and --bgppeers, which are
		// network data not yet modelled. Emit the flag but warn the operator.
		return "--bgp", nil
	default:
		return "", fmt.Errorf("unsupported kube_vip.mode %q (use arp or bgp)", mode)
	}
}

// kubeVIPBootstrapKubeconfig picks the kubeconfig the static pod may reference
// between being written and kubeadm finishing on this node.
//
// The pod is installed BEFORE kubeadm runs, so it names a file that does not
// exist yet. That is safe only if kubeadm creates it before the kubelet starts
// reading static pods — otherwise the runtime creates the bind-mount source as
// an empty DIRECTORY, and kubeadm's later per-file certificate renewal fails
// with "is a directory" forever after.
//
// The cases differ, and treating them alike is what caused NGCO-596:
//
//   - init (boot master) on v1.29 or newer: `kubeadm init` writes
//     super-admin.conf in its kubeconfig phase, before kubelet-start.
//     Referencing it is fine, and it is preferred over admin.conf because it is
//     the unscoped credential kube-vip needs while RBAC is still bootstrapping.
//   - join (every other master): `kubeadm join --control-plane` NEVER writes
//     super-admin.conf. It is an init-only artefact that kubeadm deliberately
//     keeps on the bootstrap node. So on a joining master the path stayed
//     missing, the runtime made a directory of it at kubelet-start, and every
//     later `kubeadm upgrade node` on that master died on it. Join does write
//     admin.conf, in control-plane-prepare, before kubelet-start — so that is
//     the file to name there.
//   - init on a cluster older than v1.29: super-admin.conf does not exist at
//     all. kubeadm gained it in v1.29; before that admin.conf IS the unscoped
//     cluster-admin credential and is the only kubeconfig init writes of the
//     two. Naming super-admin.conf there is the same bug one version earlier -
//     the path never appears, the runtime makes a directory of it, and kubeadm
//     is broken on that node from then on. ckpctl still publishes a 1.28.3
//     bundle (README version matrix), so this is reachable (Copilot review).
//
// Verified against kubernetes/kubernetes rather than assumed:
// cmd/kubeadm/app/constants/constants.go defines SuperAdminKubeConfigFileName
// on release-1.29 and has no such constant anywhere on release-1.28.
//
// The rule to keep: never name a kubeconfig on this node that the kubeadm verb
// about to run does not itself create.
func kubeVIPBootstrapKubeconfig(joining bool, k8s model.K8sVer) string {
	if joining {
		return "admin.conf"
	}
	if k8s.Major < 1 || (k8s.Major == 1 && k8s.Minor < kubeVIPSuperAdminMinMinor) {
		return "admin.conf"
	}
	return "super-admin.conf"
}

// kubeVIPSuperAdminMinMinor is the 1.x minor that introduced super-admin.conf.
const kubeVIPSuperAdminMinMinor = 29

// installKubeVIPManifest places the kube-vip static pod on a master, before
// kubeadm runs. Idempotent: regenerates from scratch if the label/image is
// missing or wrong, leaves it alone otherwise. The old file is only ever
// replaced (atomically) after the new one is generated and validated, so a
// failure partway through leaves a working manifest untouched.
//
// joining says whether kubeadm will JOIN this node to an existing control plane
// rather than INIT a new one, and it decides which kubeconfig the manifest may
// reference. See kubeVIPBootstrapKubeconfig for why that matters (NGCO-596).
func (d *Deployer) installKubeVIPManifest(node model.Node, joining bool) error {
	vip := d.Cfg.VIP
	kv := d.Cfg.KubeVIP
	if kv.Image == "" {
		return fmt.Errorf("kube-vip image is empty; set --registry (or kube_vip.image)")
	}
	modeFlag, err := kubeVIPModeFlag(kv.Mode)
	if err != nil {
		return err
	}
	if modeFlag == "--bgp" {
		d.logf("    [%s] WARN: kube-vip BGP mode emits --bgp only; peer/router-id config is not yet modelled", node.Name)
	}

	imageRef := kv.Image + ":" + kv.Version

	// ctr image pull does not read containerd's registry.configs auth, so pass
	// "user:pass" via -u when registry creds are set (authenticated CKP registry).
	creds := d.Cfg.RegUser
	if creds != "" && d.Cfg.RegPass != "" {
		creds += ":" + d.Cfg.RegPass
	}

	optFlags := []string{"--controlplane"}
	if kv.Services {
		optFlags = append(optFlags, "--services")
	}
	optFlags = append(optFlags, modeFlag)
	if kv.LeaderElection == nil || *kv.LeaderElection {
		optFlags = append(optFlags, "--leaderElection")
	}

	// An unparseable version means we cannot tell whether super-admin.conf
	// exists, and admin.conf is written by every supported kubeadm on both
	// verbs. A 403 against admin.conf while RBAC is still reconciling is
	// transient and kube-vip retries; a directory at a kubeconfig path is
	// permanent. So the unknown case takes the recoverable failure.
	bootstrapKC := "admin.conf"
	if k8s, err := model.ParseK8sVersion(d.Cfg.K8sVersion); err == nil {
		bootstrapKC = kubeVIPBootstrapKubeconfig(joining, k8s)
	}

	script := fmt.Sprintf(`%s
set -euo pipefail
MANIFEST=%s
IMAGE=%s
WANT_KC=%s
mkdir -p /etc/kubernetes/manifests
%s

IFACE=%s
NODEIP=%s
if [ -z "$IFACE" ]; then
  IFACE=$(ip -o -4 addr show 2>/dev/null | awk -v ip="$NODEIP" '$4 ~ ("^" ip "/") {print $2; exit}')
fi
if [ -z "$IFACE" ]; then
  IFACE=$(ip route get "$NODEIP" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
fi
if [ -z "$IFACE" ]; then
  echo "ERROR: could not auto-detect a network interface for the VIP on this node." >&2
  echo "       Set kube_vip.interface in your inventory (e.g. ens3) and re-run." >&2
  exit 1
fi
echo "kube-vip interface: $IFACE"

CREDS=%s
echo "pulling $IMAGE"
# --hosts-dir makes the ctr client honour containerd's certs.d registry config
# (plain-http / skip-verify / custom-CA) that baseline wrote for the airgap
# mirror. Without it ctr defaults to HTTPS and fails against a plain-http local
# registry. No-op for online pulls (ghcr.io has no hosts.toml).
# ctr does NOT read containerd's registry.configs auth, so pass -u explicitly
# when registry credentials are set (authenticated CKP registry, e.g. registry.coredge.io).
ctr image pull ${CREDS:+-u "$CREDS"} --hosts-dir /etc/containerd/certs.d "$IMAGE" >/dev/null

	VIP=%s
# Staged next to $MANIFEST (same filesystem, for an atomic mv) as a
# dot-prefixed file (kubelet's manifest watcher ignores hidden files).
TMP=$(mktemp /etc/kubernetes/manifests/.kube-vip.yaml.XXXXXX)
trap 'rm -f "$TMP"' EXIT
ctr run --rm --net-host "$IMAGE" kube-vip-gen \
  /kube-vip manifest pod \
    --interface "$IFACE" \
    --address "$VIP" \
    --image "$IMAGE" \
    %s \
  | sed 's#path: /etc/kubernetes/admin.conf#path: /etc/kubernetes/%s#' \
  | sed '%s' \
  > "$TMP"

if ! grep -q 'kube-vip' "$TMP"; then
  echo "ERROR: generated kube-vip manifest is empty/invalid" >&2
  cat "$TMP" >&2 || true
  rm -f "$TMP"
  exit 1
fi
chmod 0644 "$TMP"
mv -f "$TMP" "$MANIFEST"
echo "wrote $MANIFEST (image -> $IMAGE, kubeconfig=%s)"`,
		onNodePATH,
		shq(kubeVIPManifest),
		shq(imageRef),
		shq(bootstrapKC),
		kubeVIPManifestFreshnessCheck,
		shq(kv.Interface),
		shq(node.AdvertiseIP()),
		shq(creds),
		shq(vip),
		strings.Join(optFlags, " "),
		bootstrapKC,
		kubeVIPLabelSedCmd,
		bootstrapKC,
	)

	return d.sudoStep(node, fmt.Sprintf("install kube-vip static pod (vip=%s, %s, %s)", vip, kv.Version, kv.Mode), script)
}

// swapKubeVIPKubeconfig moves the manifest off its bootstrap kubeconfig and
// onto admin-localhost.conf after kubeadm completes on this node. Idempotent.
func (d *Deployer) swapKubeVIPKubeconfig(node model.Node) error {
	return d.sudoStep(node, "swap kube-vip kubeconfig to admin-localhost.conf", swapKubeVIPScript())
}

// swapKubeVIPScript is the swap itself, named so it can be exercised directly —
// the same shape as clearKubeadmScratch and the hardening scripts.
func swapKubeVIPScript() string {
	return fmt.Sprintf(`%s
set -euo pipefail
ADMIN=/etc/kubernetes/admin.conf
LOCAL=/etc/kubernetes/admin-localhost.conf
MANIFEST=%s
if [ ! -f "$ADMIN" ]; then
  echo "ERROR: $ADMIN not found; kubeadm did not complete on this node" >&2
  exit 1
fi
sed 's|server: https://[^:]*:6443|server: https://127.0.0.1:6443|' "$ADMIN" > "$LOCAL"
chmod 0600 "$LOCAL"
# Either bootstrap kubeconfig, since a joining master now starts on admin.conf
# rather than the init-only super-admin.conf (see kubeVIPBootstrapKubeconfig).
# Only the hostPath line matches: the volumeMount above it reads "mountPath: ",
# which this pattern does not touch.
SWAPPED=""
if [ -f "$MANIFEST" ]; then
  for kc in super-admin.conf admin.conf; do
    if grep -q "path: /etc/kubernetes/$kc" "$MANIFEST"; then
      sed -i "s#path: /etc/kubernetes/$kc#path: /etc/kubernetes/admin-localhost.conf#" "$MANIFEST"
      SWAPPED="$kc"
      break
    fi
  done
fi
if [ -n "$SWAPPED" ]; then
  echo "swapped kube-vip kubeconfig: $SWAPPED -> admin-localhost.conf"
else
  echo "kube-vip kubeconfig already on admin-localhost.conf (or manifest absent)"
fi`,
		onNodePATH, shq(kubeVIPManifest))
}

// waitKubeVIP waits, on the bootstrap node, for the kube-vip pod to be Ready and
// the VIP to attach to a local interface. Non-fatal: warns rather than failing,
// because a slow ARP takeover should not abort an otherwise-healthy deploy.
func (d *Deployer) waitKubeVIP(node model.Node) error {
	vip := d.Cfg.VIP
	script := fmt.Sprintf(`%s
set -uo pipefail
export KUBECONFIG=/etc/kubernetes/admin.conf
echo "waiting for kube-vip static pod to be Ready..."
kubectl -n kube-system wait --for=condition=Ready pod -l component=kube-vip --timeout=120s \
  || echo "WARN: kube-vip pod not Ready within 120s (check: kubectl -n kube-system get pod -l component=kube-vip)"
echo "waiting for VIP %s to attach to a local interface..."
VIP=%s
for i in $(seq 1 150); do
  if ip -o addr show 2>/dev/null | grep -q "inet $VIP/"; then
    echo "VIP $VIP is present locally"
    exit 0
  fi
  sleep 2
done
echo "WARN: VIP $VIP not observed on any interface after ~300s" >&2`,
		onNodePATH, shq(vip), shq(vip))

	return d.sudoStep(node, fmt.Sprintf("wait for kube-vip + VIP %s", vip), script)
}

// reconcileBootstrapKubeVIP ensures boot's own kube-vip manifest is healthy
// before any deriveJoin call against it: control-plane-init may be
// checkpoint-skipped on a resumed deploy, so callers can't rely on it having
// run this pass. No-op unless KubeVIPEnabled(); each step is idempotent.
func (d *Deployer) reconcileBootstrapKubeVIP(boot model.Node) error {
	if !d.Cfg.KubeVIPEnabled() {
		return nil
	}
	if err := d.installKubeVIPManifest(boot, false); err != nil {
		return err
	}
	if err := d.swapKubeVIPKubeconfig(boot); err != nil {
		return err
	}
	return d.waitAPIReachable(boot)
}

// waitAPIReachable polls the API through boot's own admin.conf (the VIP, for
// a kube-vip cluster) — what deriveJoin itself needs. Unlike waitKubeVIP, it
// does not require the VIP on boot's own interface: leader election can
// legitimately pick any master, and requiring local ownership here would
// stall every resumed retry whenever a peer already holds it. Non-fatal.
func (d *Deployer) waitAPIReachable(node model.Node) error {
	script := fmt.Sprintf(`%s
set -uo pipefail
export KUBECONFIG=/etc/kubernetes/admin.conf
for i in $(seq 1 30); do
  kubectl get --raw=/healthz >/dev/null 2>&1 && { echo "API reachable"; exit 0; }
  sleep 2
done
echo "WARN: API not reachable via admin.conf after ~60s" >&2`, onNodePATH)
	return d.sudoStep(node, "wait for API reachability", script)
}

// shq single-quotes a value for embedding in a shell script literal.
func shq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// tomlBasic escapes a value for a TOML basic (double-quoted) string. Shell
// quoting alone is not enough for a value that lands INSIDE a TOML string: a
// credential containing " or \ would otherwise close the field early and
// produce a config containerd refuses to parse.
func tomlBasic(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		"\n", `\n`,
		"\r", `\r`,
		"\t", `\t`,
	)
	return r.Replace(s)
}

// joinQuoted shell-quotes each element and joins them with spaces, for safely
// interpolating a slice of values (e.g. package names) into a shell script.
func joinQuoted(ss []string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = shq(s)
	}
	return strings.Join(q, " ")
}
