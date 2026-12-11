package deploy

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/coredgeio/ckpctl/internal/bundle"
	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/oci"
)

// ----------------------------------------------------------------------------
// baseline — system prep on every node (node prerequisites).
// ----------------------------------------------------------------------------

func (d *Deployer) phaseBaseline() error {
	for _, n := range d.Cfg.AllNodes() {
		if d.Cfg.BYOH {
			if err := d.baselineBYOHNode(n); err != nil {
				return err
			}
			continue
		}
		mode := "airgap mirror"
		if d.Cfg.Online {
			mode = "online/upstream"
		}
		label := fmt.Sprintf("baseline [%s] (swap/modules/sysctl/containerd/packages)", mode)
		if err := d.sudoStep(n, label, d.baselineScript()); err != nil {
			return err
		}
	}
	return nil
}

// byohFiles are the artifacts ckpctl extracts from the bundle and fans out — the
// set differs by OS (Ubuntu ships 3 debs + containerd.tar; RedHat ships 5 rpms +
// containerd.tar, since it doesn't flatten CNI/crictl into containerd.tar).
func (d *Deployer) byohFiles() []string { return bundle.Artifacts(d.Cfg.OS) }

// baselineBYOHNode runs the CKP-distro baseline on one node. The bundle is pulled
// ONCE on the bastion (native OCI, see fetchBundle); here we fan out the extracted
// packages + containerd.tar + the embedded coredge GPG key over SSH, then verify
// and install. Nodes need no registry access and no imgpkg.
func (d *Deployer) baselineBYOHNode(n model.Node) error {
	dir, err := d.fetchBundle()
	if err != nil {
		return err
	}
	short := d.k8s.String()[1:]
	remoteDir := "/tmp/" + short
	files := d.byohFiles()

	// embedded coredge signing key (no operator-supplied --byoh-gpg-key)
	key := bundle.GPGKey()
	if d.Cfg.BYOHGPGKey != "" { // optional override
		if b, err := os.ReadFile(d.Cfg.BYOHGPGKey); err == nil {
			key = b
		}
	}
	d.logf("    [%s] upload coredge GPG key + bundle artifacts (%s)", n.Name, strings.Join(files, ", "))
	// sudo=true on these /tmp uploads, deliberately: the destinations are
	// fixed paths that survive across runs, and a previous run in a different
	// context can leave them owned by another user (hit live: a root-owned
	// /tmp/coredge-public-pgp.key made the non-sudo mv fail with EPERM —
	// sticky-bit /tmp forbids replacing another user's file). The consumers
	// (gpg --import, dpkg, tar) all run under sudo anyway.
	if _, err := d.Run.UploadBytes(n, key, "/tmp/coredge-public-pgp.key", "0644", true); err != nil {
		return fmt.Errorf("upload gpg key to %s: %w", n.Name, err)
	}
	// upload the registry CA so containerd trusts a self-signed local registry
	if d.Cfg.RegistryCA != "" {
		caPEM, err := os.ReadFile(d.Cfg.RegistryCA)
		if err != nil {
			return fmt.Errorf("read --registry-ca: %w", err)
		}
		host := registryHost(strings.TrimRight(d.Cfg.Registry, "/"))
		caDst := "/etc/containerd/certs.d/" + host + "/ca.crt"
		d.logf("    [%s] upload registry CA -> %s", n.Name, caDst)
		if _, err := d.Run.UploadBytes(n, caPEM, caDst, "0644", true); err != nil {
			return fmt.Errorf("upload registry CA to %s: %w", n.Name, err)
		}
	}
	if !d.Run.DryRun {
		for _, f := range files {
			if _, err := d.Run.UploadFile(n, filepath.Join(dir, f), remoteDir+"/"+f, "0644", true); err != nil {
				return fmt.Errorf("upload %s to %s: %w", f, n.Name, err)
			}
		}
	}
	label := "baseline [byoh] (GPG verify + containerd.tar + bundle debs)"
	if d.Cfg.IsRHEL() {
		label = "baseline [byoh/rhel] (containerd.tar + bundle rpms via dnf)"
	}
	return d.sudoStep(n, label, d.baselineBYOH())
}

// fetchBundle pulls the signed BYOH bundle ONCE on the bastion via the native
// OCI client and extracts the debs + containerd.tar to a local temp dir. Cached
// for the run. In dry-run it only logs the resolved reference.
func (d *Deployer) fetchBundle() (string, error) {
	if d.bundleDir != "" {
		return d.bundleDir, nil
	}
	short := d.k8s.String()[1:]
	files := d.byohFiles()
	image, tag, pinned := bundle.Lookup(d.Cfg.OS, short)
	if d.Cfg.BYOHImage != "" { // optional overrides
		image, pinned = d.Cfg.BYOHImage, false
	}
	if d.Cfg.BYOHTag != "" {
		tag, pinned = d.Cfg.BYOHTag, false
	}
	// Bundle source as the BASTION reaches it. Normally cfg.Registry; but for a
	// self-hosted registry (on a cluster node, only reachable via the seed tunnel)
	// the bastion fetches the bundle from the public CKP upstream instead — it has
	// internet (it just seeded the node from there). The node still pulls runtime
	// images from cfg.Registry (its own :5000).
	srcReg := strings.TrimRight(d.Cfg.Registry, "/")
	srcPlain, srcInsecure, srcCA := d.Cfg.RegistryPlain, d.Cfg.RegistryInsecure, d.Cfg.RegistryCA
	srcCreds := oci.Creds{User: d.Cfg.RegUser, Pass: d.Cfg.RegPass}
	if d.Cfg.SelfHostedRegistry {
		srcReg = model.DefaultCKPRegistry
		srcPlain, srcInsecure, srcCA = false, false, ""
		srcCreds = oci.Creds{}
	}
	ref, err := oci.ParseRef(srcReg + "/" + image + ":" + tag)
	if err != nil {
		return "", err
	}
	pin := "pinned"
	if !pinned {
		pin = "derived (not in embedded manifest)"
	}
	d.logf("    bundle: %s [%s]", ref, pin)

	dir := filepath.Join(os.TempDir(), "ckpctl-bundle-"+d.Cfg.OS+"-"+short)
	if d.Run.DryRun {
		d.logf("    [dry-run] would pull %s and extract %s to %s", ref, strings.Join(files, ", "), dir)
		d.bundleDir = dir
		return dir, nil
	}

	// Cache: if a prior run already extracted the bundle to this dir, reuse it.
	cached := true
	for _, f := range files {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Size() == 0 {
			cached = false
			break
		}
	}
	if cached {
		d.logf("    bundle already extracted at %s (cached); skipping pull", dir)
		d.bundleDir = dir
		return dir, nil
	}

	want := map[string]bool{}
	for _, f := range files {
		want[f] = true
	}
	d.logf("    pulling bundle on bastion (native OCI, ~one-time download)...")
	opts := oci.Options{Creds: srcCreds, Plain: srcPlain, Insecure: srcInsecure}
	// When the registry is referenced by a DNS name (--registry-name), the bastion may
	// not resolve it yet (the /etc/hosts alias is written per-node during baseline).
	// Dial the registry node's IP directly so no manual hosts entry is ever needed.
	if !d.Cfg.SelfHostedRegistry && d.Cfg.RegistryName != "" && d.Cfg.RegistryNodeIP != "" {
		opts.ResolveHost, opts.ResolveAddr = d.Cfg.RegistryName, d.Cfg.RegistryNodeIP
	}
	if srcCA != "" {
		if b, rerr := os.ReadFile(srcCA); rerr == nil {
			opts.CACertPEM = b
		} else {
			return "", fmt.Errorf("read --registry-ca: %w", rerr)
		}
	}
	written, err := oci.NewWithOptions(opts).ExtractTo(ref, dir, want)
	if err != nil {
		return "", fmt.Errorf("pull bundle %s: %w", ref, err)
	}
	for _, f := range files {
		if !contains(written, f) {
			return "", fmt.Errorf("bundle %s did not contain %s (got: %v)", ref, f, written)
		}
	}
	d.logf("    extracted %s to %s", strings.Join(written, ", "), dir)
	d.bundleDir = dir
	return dir, nil
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// baselineCommon is the OS prep shared by both online and airgap paths.
const baselineCommon = `set -euo pipefail

# 1) swap off (kubelet requires it)
swapoff -a || true
sed -ri 's/^([^#].*\sswap\s)/#\1/' /etc/fstab 2>/dev/null || true

# 2) kernel modules
printf 'overlay\nbr_netfilter\n' > /etc/modules-load.d/k8s.conf
modprobe overlay 2>/dev/null || true
modprobe br_netfilter 2>/dev/null || true

# 3) sysctls — networking + the kubelet-hardening flags that protectKernelDefaults
#    requires (kubelet refuses to start if these aren't already set). The two
#    inotify limits raise the DEFAULT 128 max_user_instances: any pod/daemon
#    that watches files (Multus's thick plugin watches /host/etc/cni/net.d,
#    but this is a general node need, not Multus-specific) can exhaust it on
#    a busy control-plane node — hit live during a Multus PR review (#71) on
#    a node running 60 pods (153 instances wanted, 128 available), crash-
#    looping with "too many open files". Issue #73 is the report that
#    tracked that same incident, and it establishes why this matters more
#    than an ordinary crash-loop: with the THICK plugin, multus-shim sits
#    in every pod's CNI chain, so once the daemon is down the node cannot
#    start ANY pod at all (kubelet's sandbox create just fails with
#    "failed to send CNI request: ... EOF") — a crashing add-on becomes a
#    node-level outage. The thin plugin at v4.1.4 had no such coupling.
#    8192/524288 match the values widely used for busy Linux nodes (e.g.
#    Elasticsearch's own docs).
cat > /etc/sysctl.d/99-kubernetes.conf <<'SYSCTL'
net.bridge.bridge-nf-call-iptables  = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.ipv4.ip_forward                 = 1
vm.overcommit_memory                = 1
vm.panic_on_oom                     = 0
kernel.panic                        = 10
kernel.panic_on_oops                = 1
kernel.keys.root_maxkeys            = 1000000
kernel.keys.root_maxbytes           = 25000000
# inotify: the kernel defaults (128 instances) are sized for a desktop, not for
# a node running dozens of pods that each watch files. A control-plane node
# running a full management plane exhausts 128 on its own, and the failure lands
# on whatever asks next — for us, a CNI plugin that then could not start ANY pod
# on that node. Raised here because every busy node needs it, not because one
# add-on did.
fs.inotify.max_user_instances       = 8192
fs.inotify.max_user_watches         = 524288
SYSCTL
sysctl --system >/dev/null 2>&1 || true
`

func (d *Deployer) baselineScript() string {
	if d.Cfg.Online {
		return d.baselineOnline()
	}
	return d.baselineAirgap()
}

// baselineBYOH installs the CKP distro (BYOH). The bundle
// packages + containerd.tar were extracted on the bastion (native OCI pull) and
// fanned out to /tmp/<ver>/ by baselineBYOHNode, and the coredge key uploaded to
// /tmp. It installs containerd from the bundle's containerd.tar, then the bundle's
// kube packages — GPG-verified debs on Ubuntu, dnf-installed rpms on RHEL.
func (d *Deployer) baselineBYOH() string {
	reg := strings.TrimRight(d.Cfg.Registry, "/") // e.g. docker.io/coredgeio
	pause := reg + "/pause:" + d.k8s.PauseVersion()
	short := d.k8s.String()[1:] // "v1.34.3" -> "1.34.3"

	return fmt.Sprintf(`%s
%s
%s
SHORT=%s
DEST=/tmp/$SHORT

# containerd from the bundle's containerd.tar (runc, crictl; +CNI plugins on Ubuntu)
tar -xf "$DEST/containerd.tar" -C / --exclude='etc/cni/net.d/10-containerd-net.conflist'
mkdir -p /etc/containerd
PAUSE=%s
# Unquoted heredoc delimiter so "$PAUSE" expands — the body contains no other
# $ or backtick, and expanding a VARIABLE never re-parses its value, so this is
# injection-safe. Do NOT reintroduce a placeholder + sed pass here: the template
# already quotes the field, so a sed replacement that also adds quotes yields
# sandbox_image = ""img"" — malformed TOML that stops containerd from starting
# (hit live on master-1: "Failed to start containerd container runtime", node
# went NotReady mid-upgrade). sed would also mangle any value containing & or #.
cat > /etc/containerd/config.toml <<TOML
version = 2
[plugins]
  [plugins."io.containerd.grpc.v1.cri"]
    sandbox_image = "$PAUSE"
    # device nodes in containers take the pod securityContext's runAsUser/fsGroup.
    # Required for non-root pods that consume BLOCK PVCs — KubeVirt virt-launcher
    # and the CDI importer (uid 107) get EPERM on /dev/<rbd> without it (hit live
    # 2026-07-10: importer "blockdev: cannot open /dev/cdi-block-volume").
    device_ownership_from_security_context = true
    [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc]
      runtime_type = "io.containerd.runc.v2"
      [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc.options]
        SystemdCgroup = true
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
TOML
%s
%s
systemctl daemon-reload 2>/dev/null || true
systemctl enable --now containerd
systemctl restart containerd

# install the bundle's kube packages (per-OS: verified debs / dnf rpms)
%s

# kube OS prerequisites NOT in the CKP bundle: conntrack is REQUIRED (kubeadm preflight
# errors without it); socat for kubectl port-forward; +iproute-tc/ebtables on RHEL
# (Calico bandwidth + defensive, matching the ansible Rocky deps). Online only.
%s

# OS prereq/addon packages from the local repo (offline; pkg mgr resolves deps)
%s

# kubelet starts after containerd
mkdir -p /etc/systemd/system/kubelet.service.d
cat > /etc/systemd/system/kubelet.service.d/20-containerd.conf <<UNIT
[Unit]
Wants=containerd.service
After=containerd.service
UNIT
systemctl daemon-reload 2>/dev/null || true
systemctl enable kubelet 2>/dev/null || true
# Fail fast if the BYOH kube packages did not actually install (apt/network/dpkg-lock
# failure): otherwise a broken node only surfaces much later at 'kubeadm join'.
for b in kubeadm kubelet kubectl; do command -v "$b" >/dev/null 2>&1 || { echo "ERROR: $b not installed after baseline (kube package install failed on this node)" >&2; exit 1; }; done
kubeadm version -o short >/dev/null 2>&1 || { echo "ERROR: kubeadm installed but not runnable on this node" >&2; exit 1; }
echo "baseline (byoh) complete: kubeadm $(kubeadm version -o short), containerd $(containerd --version 2>/dev/null | awk '{print $3}')"`,
		onNodePATH, baselineCommon, d.osPrepBlock(),
		short,
		pause,
		d.containerdAuthBlock(),
		d.containerdMirrorBlock(),
		d.kubePkgInstallBlock(),
		d.kubeOSPrereqBlock(),
		d.osPackageInstallBlock(),
	)
}

// kubeOSPrereqBlock installs the OS packages kubeadm/kube-proxy/CNI need that the CKP
// bundle does NOT ship: conntrack (REQUIRED — kubeadm preflight errors without it),
// socat (kubectl port-forward), and on RHEL also iproute-tc + ebtables (Calico
// bandwidth + defensive, matching the ansible Rocky deps; Ubuntu pulls those as kube
// deps). ONLINE only — pulled from the distro's public/system repos. When a local repo
// is configured (offline/--apt-repo), these come via osPackageInstallBlock instead, so
// this is a no-op there. Best-effort with a clear warning: a hard failure surfaces at
// kubeadm preflight (for conntrack) with the same root cause (no working OS repo).
func (d *Deployer) kubeOSPrereqBlock() string {
	if d.Cfg.AptRepo != "" {
		return "# (offline: kube OS prereqs come from the local repo via --apt-packages)"
	}
	if d.Cfg.IsRHEL() {
		return `PM=$(command -v dnf || command -v yum)
"$PM" install -y conntrack-tools socat iproute-tc ebtables openssl \
  || echo "WARN: could not install conntrack-tools/socat/iproute-tc/ebtables/openssl — enable a dnf repo (RHEL needs a subscription or a Rocky/EPEL mirror; Rocky has them by default). kubeadm REQUIRES conntrack, and the CIS profile REQUIRES openssl to validate kubelet serving requests before approving them."`
	}
	return `export DEBIAN_FRONTEND=noninteractive
apt-get update -y >/dev/null 2>&1 || true
apt-get install -y -o DPkg::Lock::Timeout=300 conntrack socat openssl \
  || echo "WARN: could not install conntrack/socat/openssl from apt — kubeadm REQUIRES conntrack, and the CIS profile REQUIRES openssl to validate kubelet serving requests before approving them."`
}

// containerdAuthBlock emits a containerd CRI registry auth stanza for the
// configured registry host when --reg-user is set. ctr's certs.d/hosts.toml
// cannot carry credentials, so kubeadm/CNI image pulls (via the CRI) need this
// to authenticate against a private CKP registry (e.g. registry.coredge.io).
// Returns "" (a comment) for anonymous/public pulls.
func (d *Deployer) containerdAuthBlock() string {
	if d.Cfg.RegUser == "" {
		return "# (no registry auth; anonymous pulls)"
	}
	host := registryHost(strings.TrimRight(d.Cfg.Registry, "/"))
	if host == "" || host == "docker.io" {
		host = "registry-1.docker.io" // CRI auth key for Docker Hub
	}
	// Same rule as the config.toml heredoc above: expand our own variables from
	// an unquoted heredoc rather than post-processing with sed. A sed pass here
	// was doubly wrong — it re-quoted an already-quoted field (username = ""u"")
	// AND corrupted any credential containing sed metacharacters: & expands to
	// the whole match and # ends the expression, so `pa&ss#word` came out as
	// `""pa__PASS__ss"`. Registry passwords routinely contain both (the README
	// warns about exactly this), so that path silently broke authenticated
	// pulls. Values are TOML-escaped in Go, then expanded as shell variables —
	// expanding a variable never re-parses its contents.
	// chmod BEFORE the password is appended: the file was created with `cat >`,
	// so it is 0644, and a registry password in a world-readable file is
	// readable by every local user on the node and by any workload that mounts
	// it. The same fix is in registryAuthScript — the credential reaches this
	// one file by two routes, and hardening only the new one would leave the
	// hole open on every deploy. Found in review.
	// KNOWN EXPOSURE, and named here rather than left to be discovered: this
	// block interpolates the password into the baseline script, and that script
	// becomes an argv element of the local ssh command AND of the remote
	// `sudo bash -c` — so it is readable with ps on the installer and on the
	// node for as long as baseline runs. registry-auth was moved off this shape
	// (staged over ssh stdin to a 0600 file, read, then shredded — see
	// SetRegistryAuth); deploy has not been, because the credential is needed
	// before containerd exists on the node and the staging has to land
	// somewhere else. CKP_REG_PASSWORD keeps the value out of ckpctl's OWN
	// argv, which is a smaller claim than it sounds and the help text now says
	// so. Reported in review; the deploy path is its own change.
	return fmt.Sprintf(`REGHOST=%s
REGUSER=%s
REGPASS=%s
chmod 600 /etc/containerd/config.toml
cat >> /etc/containerd/config.toml <<AUTH
    [plugins."io.containerd.grpc.v1.cri".registry.configs."$REGHOST".auth]
      username = "$REGUSER"
      password = "$REGPASS"
AUTH`, shq(tomlBasic(host)), shq(tomlBasic(d.Cfg.RegUser)), shq(tomlBasic(d.Cfg.RegPass)))
}

// osPrepBlock emits RHEL-only prep that kubeadm requires on RedHat/Rocky: SELinux
// to permissive, firewalld stopped, and — for an offline install — the local yum
// repo written up front (so the kube-rpm install that follows resolves any missing
// deps from it, not the internet). Empty (a comment) on Ubuntu.
func (d *Deployer) osPrepBlock() string {
	if !d.Cfg.IsRHEL() {
		return "# (no RHEL-specific prep)"
	}
	prep := `# RHEL/Rocky: SELinux permissive + stop firewalld (kubeadm prerequisites)
setenforce 0 2>/dev/null || true
sed -ri 's/^SELINUX=enforcing/SELINUX=permissive/' /etc/selinux/config 2>/dev/null || true
systemctl disable --now firewalld 2>/dev/null || true`
	if d.Cfg.AptRepo != "" {
		repo := strings.TrimRight(d.Cfg.AptRepo, "/")
		prep += fmt.Sprintf(`
# local offline yum repo (used for kube-rpm deps + OS packages; internet repos disabled)
cat > /etc/yum.repos.d/ckp-local.repo <<'YUMREPO'
[ckp-local]
name=CKP local offline repo
baseurl=%s/
enabled=1
gpgcheck=0
YUMREPO`, repo)
	}
	return prep
}

// kubePkgInstallBlock installs the bundle's kube packages. Ubuntu: GPG-verify each
// deb (Maintainer=Coredge.io) then apt-install + dpkg hold. RHEL: dnf-install the
// 5 rpms (cri-tools, kubernetes-cni, kubelet, kubectl, kubeadm) with --nogpgcheck
// (bundle authenticity comes from the registry pull, matching the CKP rocky
// path) then versionlock. Both rely on /tmp/<ver>/ populated by baselineBYOHNode.
// kubePkgSet is the kube packages the next baseline/install step should touch.
// Empty (the deploy path) means all three. The upgrade path narrows it so the
// install can follow kubeadm's documented order — kubeadm first, run the
// upgrade, then kubelet/kubectl — instead of installing a kubelet that leads
// its own apiserver (Rakesh review).
func (d *Deployer) kubePkgSet() []string {
	if len(d.kubePkgs) > 0 {
		return d.kubePkgs
	}
	return []string{"kubeadm", "kubelet", "kubectl"}
}

func (d *Deployer) kubePkgHas(name string) bool {
	for _, p := range d.kubePkgSet() {
		if p == name {
			return true
		}
	}
	return false
}

// kubePkgStepScript installs just the named kube packages from the artifacts
// baselineBYOHNode already uploaded to /tmp/<ver>/ — the second half of the
// upgrade's split install, run after `kubeadm upgrade apply|node`.
func (d *Deployer) kubePkgStepScript(pkgs []string) string {
	saved := d.kubePkgs
	d.kubePkgs = pkgs
	block := d.kubePkgInstallBlock()
	d.kubePkgs = saved
	return fmt.Sprintf(`%s
set -e
SHORT=%s
DEST=/tmp/$SHORT
%s
systemctl daemon-reload 2>/dev/null || true
systemctl restart kubelet
echo "installed %s and restarted kubelet"`,
		onNodePATH, d.k8s.String()[1:], block, strings.Join(pkgs, "+"))
}

func (d *Deployer) kubePkgInstallBlock() string {
	pkgs := d.kubePkgSet()
	if d.Cfg.IsRHEL() {
		// When a local yum repo is present (offline), install with ONLY that repo
		// enabled (--disablerepo="*"): internet repos are unreachable on airgapped
		// nodes, and already-installed base packages still satisfy deps; only the
		// genuinely-missing ones (socat/conntrack-tools) come from the local repo.
		// cri-tools/kubernetes-cni ride with the full (deploy) set only; a
		// narrowed upgrade set installs exactly what it names.
		rpms := ""
		if len(d.kubePkgs) == 0 {
			rpms = "$DEST/cri-tools.rpm $DEST/kubernetes-cni.rpm "
		}
		for _, p := range pkgs {
			rpms += "$DEST/" + p + ".rpm "
		}
		return fmt.Sprintf(`PM=$(command -v dnf || command -v yum)
RPMS="%s"
if [ -f /etc/yum.repos.d/ckp-local.repo ]; then
  "$PM" install -y --nogpgcheck --disablerepo="*" --enablerepo=ckp-local $RPMS
else
  "$PM" install -y --nogpgcheck $RPMS
fi
# pin the kube packages (best-effort; versionlock plugin may be absent offline)
for c in %s; do "$PM" versionlock add "$c" 2>/dev/null || true; done
echo "installed kube rpms from bundle: %s"`,
			strings.TrimSpace(rpms), strings.Join(pkgs, " "), strings.Join(pkgs, " "))
	}
	debs := ""
	for _, p := range pkgs {
		debs += `"$DEST/` + p + `.deb" `
	}
	debs = strings.TrimSpace(debs)
	list := strings.Join(pkgs, " ")
	return fmt.Sprintf(`# import coredge signing key (uploaded to /tmp) + verify each deb (Maintainer=Coredge.io)
gpg --import /tmp/coredge-public-pgp.key
for c in %[1]s; do
  f="$DEST/$c.deb"
  if [ ! -f "$f" ]; then echo "$c.deb not in bundle; skipping"; continue; fi
  if ! gpg --verify "$f" 2>/dev/null; then echo "ERROR: GPG verify failed for $c" >&2; exit 1; fi
  m=$(dpkg-deb --field "$f" Maintainer)
  if [ "$m" != "Coredge.io" ]; then echo "ERROR: $c not signed by Coredge.io (Maintainer=$m)" >&2; exit 1; fi
  echo "verified $c (Maintainer=Coredge.io)"
done
export DEBIAN_FRONTEND=noninteractive
systemctl stop unattended-upgrades 2>/dev/null || true
# Fresh cloud/baremetal nodes run apt-daily/unattended-upgrades at boot, which holds
# the dpkg lock; without a wait, apt fails fast with exit 100. Wait up to 5 min.
LOCKWAIT="-o DPkg::Lock::Timeout=300"
apt-get install -y $LOCKWAIT %[2]s \
  || { dpkg -i %[2]s || true; apt-get install -f -y $LOCKWAIT; }
for c in %[1]s; do echo "$c hold" | dpkg --set-selections; done
systemctl start unattended-upgrades 2>/dev/null || true`, list, debs)
}

// osPackageInstallBlock installs OS extras (socat/conntrack/...) from the carried
// local repo: a flat apt repo on Ubuntu, or a createrepo'd yum repo on RHEL. The
// package manager resolves the dependency closure locally, so it's fully offline.
func (d *Deployer) osPackageInstallBlock() string {
	if d.Cfg.IsRHEL() {
		return d.yumInstallBlock()
	}
	return d.aptInstallBlock()
}

// aptInstallBlock emits the shell to install OS packages from the local apt repo
// (socat/conntrack + any addon packages). Both the update AND the install are pinned
// to ONLY the local repo (Dir::Etc::sourcelist=ckp-local.list, sourceparts disabled):
// on an airgapped node the distro's internet archives are unreachable, and without
// this pin apt prefers/falls back to them and the install fails (the local-repo path
// is silently skipped on online nodes, masking the bug). Mirrors the RHEL path's
// --disablerepo="*" --enablerepo=ckp-local. apt still satisfies already-installed
// deps from dpkg status, and gather-debs carries the rest of the closure.
func (d *Deployer) aptInstallBlock() string {
	if d.Cfg.AptRepo == "" || len(d.Cfg.AptPackages) == 0 {
		return "echo '(no local apt repo configured; skipping OS package install)'"
	}
	repo := strings.TrimRight(d.Cfg.AptRepo, "/")
	pkgs := joinQuoted(d.Cfg.AptPackages)
	// A dead repo used to only WARN here — survivable when the node image preships
	// the packages (RHEL 9.6 G-image), fatal-but-silent when it doesn't (Rocky/RHEL
	// 9.7 images ship none of them). Verify presence and hard-fail with the cause.
	// REPO goes through a shell VARIABLE, never a shq()'d value written straight
	// into the sources file: a quoted heredoc does not strip quotes, so the old
	// form emitted `deb [trusted=yes] 'http://host:8080'/ ./` and APT rejected
	// the URI — breaking OS-package install on a fresh airgap node (Copilot
	// review). The test cluster masked it because the packages were already
	// present, so the failure was swallowed by `|| true` and the MISSING check
	// passed. PKGS stays an unquoted expansion on purpose: it is a
	// pre-quoted LIST and must word-split into separate package arguments.
	return fmt.Sprintf(`REPO=%s
PKGS=(%s)
cat > /etc/apt/sources.list.d/ckp-local.list <<APTSRC
deb [trusted=yes] $REPO/ ./
APTSRC
ONLYLOCAL='-o Dir::Etc::sourcelist=sources.list.d/ckp-local.list -o Dir::Etc::sourceparts=-'
apt-get update $ONLYLOCAL 2>/dev/null || true
DEBIAN_FRONTEND=noninteractive apt-get install -y -o DPkg::Lock::Timeout=300 $ONLYLOCAL "${PKGS[@]}" && echo "installed from local apt repo: ${PKGS[*]}" || echo "WARN: local apt install failed for: ${PKGS[*]}"
MISSING=""
for p in "${PKGS[@]}"; do dpkg -s "$p" >/dev/null 2>&1 || MISSING="$MISSING $p"; done
if [ -n "$MISSING" ]; then
  echo "ERROR: required OS packages missing after install:$MISSING"
  echo "       the local apt repo did not provide them — check it serves: curl -s $REPO/Packages | head"
  exit 1
fi`,
		shq(repo), pkgs)
}

// yumInstallBlock emits the shell to install OS packages from the local yum repo
// (the RHEL analog of aptInstallBlock). The repo file itself is written earlier by
// osPrepBlock; here we just dnf-install with ONLY that repo enabled, so it works
// on airgapped nodes (no internet repo refresh). dnf resolves the closure locally.
func (d *Deployer) yumInstallBlock() string {
	if d.Cfg.AptRepo == "" || len(d.Cfg.AptPackages) == 0 {
		return "echo '(no local yum repo configured; skipping OS package install)'"
	}
	pkgs := joinQuoted(d.Cfg.AptPackages)
	repo := strings.TrimRight(d.Cfg.AptRepo, "/")
	// Same hard verification as aptInstallBlock — a WARN-only repo failure surfaces
	// much later as a confusing kubeadm/Rook error on images without the packages.
	// Same shape as aptInstallBlock: an array for the package list so each name
	// stays one argument, and a variable for the repo so no shq()'d value is
	// ever echoed with its quotes into an operator-facing diagnostic.
	return fmt.Sprintf(`REPO=%s
PKGS=(%s)
PM=$(command -v dnf || command -v yum)
"$PM" install -y --nogpgcheck --disablerepo="*" --enablerepo=ckp-local "${PKGS[@]}" && echo "installed from local yum repo: ${PKGS[*]}" || echo "WARN: local yum install failed for: ${PKGS[*]}"
MISSING=""
for p in "${PKGS[@]}"; do rpm -q --whatprovides "$p" >/dev/null 2>&1 || MISSING="$MISSING $p"; done
if [ -n "$MISSING" ]; then
  echo "ERROR: required OS packages missing after install:$MISSING"
  echo "       the local yum repo did not provide them — check it serves: curl -s $REPO/repodata/repomd.xml"
  exit 1
fi`,
		shq(repo), pkgs)
}

// containerdMirrorBlock emits the shell to register a local/airgap registry with
// containerd via certs.d hosts.toml (plain-http / skip-verify / custom-CA). It
// returns "" for the public docker.io path (no mirror needed). The CA cert, when
// set, is uploaded separately by baselineBYOHNode to certs.d/<host>/ca.crt.
func (d *Deployer) containerdMirrorBlock() string {
	host := registryHost(strings.TrimRight(d.Cfg.Registry, "/"))
	if host == "" || host == "docker.io" {
		return "# (no local registry mirror; using public upstream)"
	}
	scheme := "https"
	if d.Cfg.RegistryPlain {
		scheme = "http"
	}
	extra := ""
	if d.Cfg.RegistryInsecure {
		extra += "  skip_verify = true\n"
	}
	if d.Cfg.RegistryCA != "" {
		extra += fmt.Sprintf("  ca = \"/etc/containerd/certs.d/%s/ca.crt\"\n", host)
	}
	var b strings.Builder

	// Registry DNS alias: map the registry name -> the registry node's address in
	// /etc/hosts so nodes resolve the name used in image/chart refs (no external DNS).
	if d.Cfg.RegistryName != "" && d.Cfg.RegistryNodeIP != "" {
		// The trailing "# ckpctl-registry" is a hosts-file comment (ignored by
		// resolvers) that tags the line so `uninstall`/reset can remove exactly it.
		// The header line used to interpolate the name/IP RAW for readability.
		// A shell comment is only inert while the value contains no newline — a
		// --registry-name carrying one would end the comment and run the rest as
		// a command, which is the very class this change exists to close
		// (Copilot review). The values are echoed from the quoted variables
		// instead, so nothing user-controlled is ever emitted unquoted.
		fmt.Fprintf(&b, `# registry DNS alias in /etc/hosts
REGNAME=%[1]s
REGNODEIP=%[2]s
echo "registry DNS alias ($REGNAME -> $REGNODEIP)"
sed -ri "/[[:space:]]\$REGNAME([[:space:]]|$)/d" /etc/hosts 2>/dev/null || true
echo "$REGNODEIP $REGNAME # ckpctl-registry" >> /etc/hosts
`, shq(d.Cfg.RegistryName), shq(d.Cfg.RegistryNodeIP))
	}

	// The local registry itself.
	b.WriteString(hostsTOMLBlock(host, scheme, host, extra))

	// Airgap: mirror the common upstream registries to the LOCAL registry too, so
	// any image ref that was NOT rewritten to the local host (e.g. Rook's CSI
	// imageSet ConfigMap, an operator-embedded ref, the snapshot-controller) still
	// resolves offline. ckpctl's mirror stores every image path-preserving under the
	// local registry, so e.g. quay.io/ceph/ceph -> <local>/ceph/ceph.
	for _, up := range []string{"docker.io", "registry.k8s.io", "quay.io", "gcr.io", "ghcr.io"} {
		if up == host {
			continue
		}
		b.WriteString(hostsTOMLBlock(up, scheme, host, extra))
	}
	// One quoted argument: host comes from --registry. Reported in review.
	fmt.Fprintf(&b, "echo %s", shq("containerd registry mirror configured for "+host+" + upstream aliases ("+scheme+")"))
	return b.String()
}

// hostsTOMLBlock emits the shell to write one containerd certs.d/<dir>/hosts.toml
// that mirrors <dir> to the local registry (server = scheme://serverHost). extra
// carries optional skip_verify / ca lines.
func hostsTOMLBlock(dir, scheme, serverHost, extra string) string {
	return fmt.Sprintf(`mkdir -p /etc/containerd/certs.d/%[1]s
cat > /etc/containerd/certs.d/%[1]s/hosts.toml <<'HOSTS'
server = "%[2]s://%[3]s"
[host."%[2]s://%[3]s"]
  capabilities = ["pull", "resolve"]
%[4]sHOSTS
`, shq(dir), scheme, serverHost, extra)
}

// baselineOnline installs containerd.io (Docker repo) and kube packages from
// pkgs.k8s.io — the standard upstream path. Ubuntu/Debian only.
func (d *Deployer) baselineOnline() string {
	reg := strings.TrimRight(d.Cfg.Registry, "/")
	pause := reg + "/pause:" + d.k8s.PauseVersion()
	minor := fmt.Sprintf("%d.%d", d.k8s.Major, d.k8s.Minor) // pkgs.k8s.io repo is per-minor
	verPin := ""
	if strings.Contains(d.Cfg.K8sVersion, "-") { // only pin if a full apt version (e.g. 1.34.3-1.1) was given
		verPin = strings.TrimSpace(d.Cfg.K8sVersion)
	}

	return fmt.Sprintf(`%s
%s
if ! command -v apt-get >/dev/null 2>&1; then
  echo "ERROR: --online baseline currently supports Ubuntu/Debian only" >&2; exit 1
fi
export DEBIAN_FRONTEND=noninteractive
# Fresh nodes run apt-daily/unattended-upgrades at boot, holding the dpkg lock;
# wait for it instead of failing fast with exit 100.
LOCKWAIT="-o DPkg::Lock::Timeout=300"
install -d -m 0755 /etc/apt/keyrings
apt-get update -y >/dev/null 2>&1 || true
apt-get install -y ca-certificates curl gnupg apt-transport-https >/dev/null 2>&1 || true

# 4) containerd.io from Docker's apt repo
if ! command -v containerd >/dev/null 2>&1; then
  . /etc/os-release
  if [ ! -s /etc/apt/keyrings/docker.gpg ]; then
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    chmod a+r /etc/apt/keyrings/docker.gpg
  fi
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" > /etc/apt/sources.list.d/docker.list
  apt-get update -y >/dev/null 2>&1 || true
  apt-get install -y $LOCKWAIT containerd.io
fi
mkdir -p /etc/containerd
containerd config default > /etc/containerd/config.toml
PAUSE=%s
sed -ri "s#(sandbox_image = ).*#\\1\"$PAUSE\"#" /etc/containerd/config.toml
sed -ri 's#(SystemdCgroup = )false#\1true#' /etc/containerd/config.toml
systemctl daemon-reload 2>/dev/null || true
systemctl enable --now containerd
systemctl restart containerd

# 5) kube packages from pkgs.k8s.io (per-minor repo v%s)
if [ ! -s /etc/apt/keyrings/kubernetes-apt-keyring.gpg ]; then
  curl -fsSL https://pkgs.k8s.io/core:/stable:/v%s/deb/Release.key | gpg --dearmor -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg
fi
echo "deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v%s/deb/ /" > /etc/apt/sources.list.d/kubernetes.list
apt-get update -y $LOCKWAIT
if [ -n "%s" ]; then
  apt-get install -y $LOCKWAIT --allow-downgrades --allow-change-held-packages kubelet=%s kubeadm=%s kubectl=%s || apt-get install -y $LOCKWAIT kubelet kubeadm kubectl
else
  apt-get install -y $LOCKWAIT kubelet kubeadm kubectl
fi
apt-mark hold kubelet kubeadm kubectl containerd.io 2>/dev/null || true
systemctl enable --now kubelet 2>/dev/null || true
# Fail fast if the kube packages did not actually install — see the BYOH path above.
for b in kubeadm kubelet kubectl; do command -v "$b" >/dev/null 2>&1 || { echo "ERROR: $b not installed after baseline (kube package install failed on this node)" >&2; exit 1; }; done
kubeadm version -o short >/dev/null 2>&1 || { echo "ERROR: kubeadm installed but not runnable on this node" >&2; exit 1; }
echo "baseline complete: $(kubeadm version -o short) / $(containerd --version 2>/dev/null | awk '{print $3}')"`,
		onNodePATH, baselineCommon,
		shq(pause),
		minor, minor, minor,
		verPin, verPin, verPin, verPin,
	)
}

// baselineAirgap is the original mirror-based path.
func (d *Deployer) baselineAirgap() string {
	reg := strings.TrimRight(d.Cfg.Registry, "/")
	regHost := registryHost(reg)
	pause := reg + "/pause:" + d.k8s.PauseVersion()
	ver := strings.TrimSpace(d.Cfg.K8sVersion)
	pkgMirror := strings.TrimRight(d.Cfg.PkgMirror, "/")

	return fmt.Sprintf(`%s
%s
# 4) containerd: systemd cgroup + mirrored pause image + registry mirror hosts.toml
mkdir -p /etc/containerd
if [ ! -s /etc/containerd/config.toml ]; then
  containerd config default > /etc/containerd/config.toml 2>/dev/null || true
fi
PAUSE=%s
sed -ri "s#(sandbox_image = ).*#\\1\"$PAUSE\"#" /etc/containerd/config.toml 2>/dev/null || true
sed -ri 's#(SystemdCgroup = )false#\1true#' /etc/containerd/config.toml 2>/dev/null || true
if ! grep -q 'config_path = "/etc/containerd/certs.d"' /etc/containerd/config.toml 2>/dev/null; then
  sed -ri 's#(\[plugins\."io\.containerd\.grpc\.v1\.cri"\.registry\])#\1\n      config_path = "/etc/containerd/certs.d"#' /etc/containerd/config.toml 2>/dev/null || true
fi
mkdir -p /etc/containerd/certs.d/%s
cat > /etc/containerd/certs.d/%s/hosts.toml <<'HOSTS'
server = "https://%s"
[host."https://%s"]
  capabilities = ["pull", "resolve"]
HOSTS
systemctl daemon-reload 2>/dev/null || true
systemctl enable --now containerd 2>/dev/null || true
systemctl restart containerd 2>/dev/null || true

# 5) kube packages from the local mirror, pinned + held
PKGAPT=%s
PKGYUM=%s
if command -v apt-get >/dev/null 2>&1; then
  install -d -m 0755 /etc/apt/keyrings
  cat > /etc/apt/sources.list.d/kubernetes.list <<APT
deb [trusted=yes] $PKGAPT/apt kubernetes-xenial main
APT
  apt-get update -o Dir::Etc::sourcelist=sources.list.d/kubernetes.list -o Dir::Etc::sourceparts=- 2>/dev/null || apt-get update || true
  apt-get install -y --allow-downgrades --allow-change-held-packages \
    kubelet=%s kubeadm=%s kubectl=%s 2>/dev/null || \
    apt-get install -y --allow-downgrades --allow-change-held-packages kubelet kubeadm kubectl || true
  apt-mark hold kubelet kubeadm kubectl 2>/dev/null || true
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  PM=dnf; command -v dnf >/dev/null 2>&1 || PM=yum
  cat > /etc/yum.repos.d/kubernetes.repo <<YUM
[kubernetes]
name=Kubernetes (local mirror)
baseurl=$PKGYUM/yum
enabled=1
gpgcheck=0
repo_gpgcheck=0
YUM
  $PM install -y --disableexcludes=kubernetes \
    kubelet-%s kubeadm-%s kubectl-%s 2>/dev/null || \
    $PM install -y --disableexcludes=kubernetes kubelet kubeadm kubectl || true
  command -v dnf >/dev/null 2>&1 && dnf versionlock add kubelet kubeadm kubectl 2>/dev/null || true
fi
systemctl enable --now kubelet 2>/dev/null || true
echo "baseline complete"`,
		onNodePATH, baselineCommon,
		shq(pause),
		regHost, regHost, regHost, regHost,
		shq(pkgMirror), shq(pkgMirror),
		ver, ver, ver,
		ver, ver, ver,
	)
}

// ----------------------------------------------------------------------------
// control-plane-init — bootstrap master: kube-vip, kubeadm init, kube-vip swap.
// ----------------------------------------------------------------------------

func (d *Deployer) phaseControlPlaneInit() error {
	boot, ok := d.Cfg.Bootstrap()
	if !ok {
		return fmt.Errorf("no masters defined")
	}

	// kube-vip BEFORE init so the VIP (controlPlaneEndpoint) is served while
	// kubeadm brings the apiserver up.
	if d.Cfg.KubeVIPEnabled() {
		if err := d.installKubeVIPManifest(boot, false); err != nil {
			return err
		}
	}

	// optional node-ip drop-in for VLAN-separated advertise addresses
	if strings.TrimSpace(boot.NodeIP) != "" {
		if err := d.setNodeIP(boot); err != nil {
			return err
		}
	}

	// write kubeadm config (ensure the dir exists — a prior `uninstall`/reset may
	// have removed /etc/kubernetes, and WriteFile won't create the parent).
	if _, err := d.Run.Sudo(boot, "mkdir -p /etc/kubernetes"); err != nil {
		return fmt.Errorf("ensure /etc/kubernetes on %s: %w", boot.Name, err)
	}
	// The generated config references the audit policy file and mounts it into
	// the apiserver static pod with pathType: File. It must exist on disk BEFORE
	// kubeadm init, or the apiserver pod never starts.
	if err := d.prepAuditOnMasters(); err != nil {
		return err
	}

	cfgYAML := GenerateInitConfig(d.Cfg, d.k8s)
	d.logf("    [%s] write kubeadm config -> %s", boot.Name, kubeadmConfigPath)
	if _, err := d.Run.WriteFile(boot, kubeadmConfigPath, cfgYAML, "0644", true); err != nil {
		return fmt.Errorf("write kubeadm config: %w", err)
	}

	// Skip init only if the control plane is actually HEALTHY; otherwise reset any
	// leftover/broken state (e.g. from an interrupted init) and init cleanly.
	// NOTE: roadmap item 1 (CNI config) will add --skip-phases=addon/kube-proxy
	// here when kube-proxy-replacement is requested for Cilium.
	healthy, err := d.kubeadmHealthy(boot)
	if err != nil {
		return err
	}
	if healthy {
		d.logf("    [%s] control plane already healthy (/healthz ok); skipping init", boot.Name)
	} else {
		initCmd := fmt.Sprintf(`%s
set -e
if [ -f /etc/kubernetes/admin.conf ] || [ -f /etc/kubernetes/kubelet.conf ] || [ -f /etc/kubernetes/manifests/kube-apiserver.yaml ]; then
  echo "existing/partial control-plane state detected; running kubeadm reset -f"
  kubeadm reset -f >/dev/null 2>&1 || true
fi
kubeadm init --config %s --upload-certs`, onNodePATH, kubeadmConfigPath)
		if err := d.sudoStep(boot, "kubeadm init", initCmd); err != nil {
			return err
		}
	}

	if err := d.configureKubectl(boot); err != nil {
		return err
	}

	if d.Cfg.KubeVIPEnabled() {
		if err := d.swapKubeVIPKubeconfig(boot); err != nil {
			return err
		}
		if err := d.waitKubeVIP(boot); err != nil {
			return err
		}
	}
	if err := d.useLocalAPIOnMaster(boot); err != nil {
		return err
	}
	return nil
}

// useLocalAPIOnMaster points a master's admin.conf (and the ssh user's
// ~/.kube/config copied from it) at that node's OWN advertise IP instead of the
// control-plane VIP — for the external-LB (--no-kube-vip) case only.
//
// Why: an external LB (Azure/AWS/GCP/Octavia) hairpins a request from a backend
// member to the LB frontend back to that same member and drops it, so any
// on-node kubectl/kubeadm/helm call (they all use admin.conf) hangs whenever the
// LB happens to route that master back to itself. kubeadm already points
// kubelet/controller-manager/scheduler at the local IP; admin.conf is the only
// file left on the VIP, so this one rewrite makes every on-node op local. The
// advertise IP is in the apiserver cert SAN, so TLS still verifies. Mirrors
// k8s-ansible's admin-localhost.conf technique.
//
// Applied to EVERY master, not just the bootstrap: a joined secondary's
// admin.conf is written by `kubeadm join --control-plane` pointing at the VIP
// too, so on-node kubectl on m2/m3 would hairpin-hang on a real cloud LB exactly
// like the bootstrap did. (See kubeadm#1955 + kubespray localhost-LB.) The
// shared/off-box kubeconfig still uses the VIP — `ckpctl info` prints that sed.
//
// No-op unless ExternalLB(). Idempotent (the sed only matches the VIP; once
// rewritten it does nothing), so it is safe to call again on a resumed deploy.
func (d *Deployer) useLocalAPIOnMaster(m model.Node) error {
	if !d.Cfg.ExternalLB() {
		return nil
	}
	u := d.Cfg.SSHUser
	if u == "" {
		u = "root"
	}
	script := fmt.Sprintf(`%s
set -uo pipefail
U=%s
VIP=%s
LOCAL=%s
H=$(getent passwd "$U" 2>/dev/null | cut -d: -f6); [ -z "$H" ] && H=/root
for f in /etc/kubernetes/admin.conf "$H/.kube/config"; do
  [ -f "$f" ] && sed -i "s#server: https://\$VIP:6443#server: https://\$LOCAL:6443#" "$f" || true
done
echo "external LB: this master's kubeconfig now targets its local API $LOCAL:6443 (VIP $VIP hairpins on a backend member)"`,
		onNodePATH, shq(u), shq(d.Cfg.VIP), shq(m.AdvertiseIP()))
	return d.sudoStep(m, "point master kubeconfig at local API (external-LB hairpin avoidance)", script)
}

// ----------------------------------------------------------------------------
// control-plane-join — secondary masters: kube-vip, join, kube-vip swap.
// ----------------------------------------------------------------------------

func (d *Deployer) phaseControlPlaneJoin() error {
	secondaries := d.Cfg.SecondaryMasters()
	if len(secondaries) == 0 {
		d.logf("    single master; no control-plane join needed")
		return nil
	}
	boot, _ := d.Cfg.Bootstrap()

	if err := d.reconcileBootstrapKubeVIP(boot); err != nil {
		return err
	}

	if err := d.useLocalAPIOnMaster(boot); err != nil {
		return err
	}

	// Each joining master renders its apiserver manifest from the cluster-wide
	// ClusterConfiguration, which carries --audit-policy-file and the hostPath
	// mounts — so the policy has to be on ITS disk before the join, not just the
	// bootstrap's.
	if err := d.prepAuditOnMasters(); err != nil {
		return err
	}

	joinBase, certKey, err := d.deriveJoin(boot, true)
	if err != nil {
		return fmt.Errorf("derive join command: %w", err)
	}

	for _, m := range secondaries {
		if d.Cfg.KubeVIPEnabled() {
			if err := d.installKubeVIPManifest(m, true); err != nil {
				return err
			}
		}
		// Always pin kubelet --node-ip to the node's known address (AdvertiseIP falls
		// back to MgmtIP). kubeadm join doesn't set it, so kubelet would otherwise
		// auto-detect via the default route — which fails on airgapped / no-default-route
		// / multi-NIC nodes ("can't get ip address ... no default routes found").
		if err := d.setNodeIP(m); err != nil {
			return err
		}

		joined, err := d.nodeJoined(boot, m, d.bootPreexisted)
		if err != nil {
			return err
		}
		if joined {
			d.logf("    [%s] already joined; skipping join", m.Name)
		} else {
			cmd := fmt.Sprintf("%s --control-plane --certificate-key %s --apiserver-advertise-address %s --node-name %s",
				joinBase, certKey, m.AdvertiseIP(), m.Name)
			if err := d.sudoStep(m, "kubeadm join (control-plane)", onNodePATH+"\nset -e\n"+cmd); err != nil {
				return err
			}
		}

		if d.Cfg.KubeVIPEnabled() {
			if err := d.swapKubeVIPKubeconfig(m); err != nil {
				return err
			}
		}
		if err := d.configureKubectl(m); err != nil {
			return err
		}
		// External-LB: this secondary's admin.conf (written by `kubeadm join
		// --control-plane`) points at the VIP; retarget it to the node's own API
		// so on-node kubectl doesn't hairpin through the LB (same fix as bootstrap).
		if err := d.useLocalAPIOnMaster(m); err != nil {
			return err
		}
	}
	return nil
}

// ----------------------------------------------------------------------------
// workers-join.
// ----------------------------------------------------------------------------

func (d *Deployer) phaseWorkersJoin() error {
	if len(d.Cfg.Workers) == 0 {
		d.logf("    no workers defined")
		return nil
	}
	boot, _ := d.Cfg.Bootstrap()

	if err := d.reconcileBootstrapKubeVIP(boot); err != nil {
		return err
	}

	joinBase, _, err := d.deriveJoin(boot, false)
	if err != nil {
		return fmt.Errorf("derive join command: %w", err)
	}

	for _, w := range d.Cfg.Workers {
		// Pin kubelet --node-ip from the known inventory IP (see control-plane-join).
		if err := d.setNodeIP(w); err != nil {
			return err
		}
		joined, err := d.nodeJoined(boot, w, d.bootPreexisted)
		if err != nil {
			return err
		}
		if joined {
			d.logf("    [%s] already joined; skipping join", w.Name)
			continue
		}
		cmd := fmt.Sprintf("%s --node-name %s", joinBase, w.Name)
		if err := d.sudoStep(w, "kubeadm join (worker)", onNodePATH+"\nset -e\n"+cmd); err != nil {
			return err
		}
	}

	// Label workers with the worker role (kubeadm doesn't set one, so they'd show
	// ROLE=<none>). Same path is reused by `node add` so day-2 workers match.
	if err := d.labelWorkerNodes(boot, d.Cfg.Workers); err != nil {
		return err
	}
	return nil
}

// labelWorkerNodes applies node-role.kubernetes.io/worker=worker to the given
// workers from the bootstrap master over admin.conf. kubeadm sets a control-plane
// role label on masters but none on workers, so without this `kubectl get nodes`
// shows workers as ROLE=<none>. Idempotent via --overwrite; no-op for no workers.
func (d *Deployer) labelWorkerNodes(boot model.Node, workers []model.Node) error {
	if len(workers) == 0 {
		return nil
	}
	var labelCmds strings.Builder
	labelCmds.WriteString(onNodePATH + "\nexport KUBECONFIG=/etc/kubernetes/admin.conf\nset -e\n")
	for _, w := range workers {
		fmt.Fprintf(&labelCmds, "kubectl label node %s node-role.kubernetes.io/worker=worker --overwrite\n", shq(w.Name))
	}
	return d.sudoStep(boot, "label worker nodes (node-role.kubernetes.io/worker)", labelCmds.String())
}

// ----------------------------------------------------------------------------
// cni — install the selected CNI (roadmap item 1 expands configurability).
// ----------------------------------------------------------------------------

func (d *Deployer) phaseCNI() error {
	switch d.Cfg.CNI {
	case model.CNICalico:
		return d.cniCalico()
	case model.CNICilium:
		return d.cniCilium()
	case model.CNIKubeOVN:
		return d.cniKubeOVN()
	default:
		d.logf("    cni=none; skipping CNI install (set --cni calico|cilium|kubeovn)")
		return nil
	}
}

// retryApplyFn is the shell "retry_apply" helper used by cniCalico's
// GitHub-fallback path: kubectl apply with retry/backoff, so a transient
// failure fetching a manifest over the network (e.g. GitHub returning a
// 503) doesn't fail the whole CNI phase. Fails fast (no retry) on a 4xx
// from the server, since older single-file Calico releases legitimately
// 404 on operator-crds.yaml and retrying that would just burn time.
//
// Extracted as its own constant (rather than inline template text in
// cniCalico's generated script) specifically so this retry/backoff
// behavior is directly testable — see TestRetryApplyRetriesOn503AndStops
// OnA4xx, which runs this exact shell function via runScript against a
// fake kubectl/sleep on PATH. A test that only checks the surrounding
// script's TEXT can't see a regression in the retry count, the 4xx
// short-circuit, or the backoff control flow — only actually running it
// can. Found in review.
const retryApplyFn = `retry_apply() {
  local n=0 max=5 delay=3 out
  while true; do
    if out=$(kubectl apply "$@" 2>&1); then
      echo "$out"
      return 0
    fi
    n=$((n+1))
    if [ "$n" -ge "$max" ] || echo "$out" | grep -qE 'status code=4[0-9][0-9]'; then
      echo "$out" >&2
      return 1
    fi
    echo "kubectl apply $* failed (attempt $n/$max): $out; retrying in ${delay}s..." >&2
    sleep "$delay"
    delay=$((delay*2))
  done
}`

// calicoNodeAddressAutodetection returns the Installation CR's nodeAddressAutodetectionV4 value: an explicit interface pin when given, else kubernetes: NodeInternalIP -- never firstFound, which a stray leftover interface (e.g. a prior CNI's, NGCO-718) can hijack.
func calicoNodeAddressAutodetection(iface string) string {
	if iface = strings.TrimSpace(iface); iface != "" {
		return fmt.Sprintf("interface: %s", iface)
	}
	return "kubernetes: NodeInternalIP"
}

// cniCalico installs Calico via the tigera-operator + an Installation CR.
// Encapsulation defaults to VXLAN because IPIP is blocked on Azure VNets.
func (d *Deployer) cniCalico() error {
	boot, _ := d.Cfg.Bootstrap()
	reg := strings.TrimRight(d.Cfg.Registry, "/")
	regHost := registryHost(reg)
	local := regHost != "" && regHost != "docker.io"

	// CKP path (a private Coredge registry): install Calico the CKP way — via the
	// Coredge `tigera-operator` HELM CHART (under <project>/coredgehelm) with an
	// imagePath/imagePrefix override, matching the ansible calico-cni role. Coredge
	// FLATTENS the image names (tigera-operator, calico-node, ...) and serves charts
	// under <project>/coredgehelm, so the raw upstream tigera-operator manifest (which
	// references quay.io/tigera/operator + slash paths calico/node) does not work here.
	if local {
		return d.cniCalicoHelm(boot, reg, regHost)
	}

	// Upstream/public path (non-CKP): apply the tigera-operator manifest and let the
	// operator pull from quay.io/docker.io. Prefer the embedded copy (no GitHub fetch,
	// so a GitHub outage/503 can't fail the phase); fall back to fetching it from
	// GitHub, with retry/backoff, only for versions ckpctl doesn't have embedded.
	// Calico >= 3.30 split CRDs out of tigera-operator.yaml into operator-crds.yaml;
	// older single-file releases 404 on operator-crds.yaml, so that fetch is
	// best-effort.
	ver := d.Cfg.CalicoVersion
	encap := d.Cfg.CalicoEncapsulation
	bgp := "Enabled"
	if strings.HasPrefix(strings.ToUpper(encap), "VXLAN") {
		bgp = "Disabled"
	}
	autodetect := calicoNodeAddressAutodetection(d.Cfg.NetworkInterface)

	var operatorApply string
	if manifest, ok := bundle.CalicoOperatorManifest(ver); ok {
		dst := "/tmp/ckp-tigera-operator.yaml"
		if _, err := d.Run.UploadBytes(boot, manifest, dst, "0644", true); err != nil {
			return fmt.Errorf("upload tigera-operator manifest (%s): %w", ver, err)
		}
		// Removed right after use, not left as 2.5MB of residue at a fixed,
		// predictable path on every deploy (found in review) — best-effort
		// only (rm -f, not a trap): if the apply above fails, `set -e`
		// already stops the script before this line, and leaving the file
		// in place for that one case is a feature, not a bug — it's exactly
		// what an operator debugging a failed apply would want to inspect.
		operatorApply = fmt.Sprintf("kubectl apply --server-side -f %s\nrm -f %s", dst, dst)
		d.logf("    Calico (tigera-operator %s) applied from ckpctl's embedded manifest — no GitHub fetch", ver)
	} else {
		// QUOTED, like the private-registry branch beside it. calico_version is
		// operator input and this URL is an argument in a script run as root; the
		// regression test only exercised the other branch, so this one kept the
		// bug the other had fixed. Reported in review.
		base := fmt.Sprintf("https://raw.githubusercontent.com/projectcalico/calico/%s/manifests", ver)
		operatorApply = fmt.Sprintf(
			"retry_apply --server-side -f %s 2>/dev/null || true\nretry_apply --server-side -f %s",
			shq(base+"/operator-crds.yaml"), shq(base+"/tigera-operator.yaml"))
		d.logf("    NOTE: Calico (tigera-operator) pulls from public github/quay.io (no embedded manifest for %s, retrying transient failures)", ver)
	}

	script := fmt.Sprintf(`%s
set -euo pipefail
export KUBECONFIG=/etc/kubernetes/admin.conf
if kubectl get installation default >/dev/null 2>&1; then
  echo "calico Installation already present; skipping"
  exit 0
fi
%s
%s
kubectl -n tigera-operator rollout status deploy/tigera-operator --timeout=180s || true
cat <<'CALICO' | kubectl apply -f -
apiVersion: operator.tigera.io/v1
kind: Installation
metadata:
  name: default
spec:
  calicoNetwork:
    bgp: %s
    nodeAddressAutodetectionV4:
      %s
    ipPools:
    - cidr: %s
      encapsulation: %s
      natOutgoing: Enabled
      nodeSelector: all()
---
apiVersion: operator.tigera.io/v1
kind: APIServer
metadata:
  name: default
spec: {}
CALICO
echo %s`,
		onNodePATH, retryApplyFn, operatorApply, bgp, autodetect, d.Cfg.PodCIDR, encap,
		shq(fmt.Sprintf("calico %s applied (encapsulation=%s, bgp=%s, upstream)", ver, encap, bgp)))

	return d.sudoStep(boot, fmt.Sprintf("install Calico CNI (%s, %s)", ver, encap), script)
}

// calicoHelmValues builds the Coredge tigera-operator override values (matches helm-values/calico-override.yaml.j2), split out so its content is directly testable without a DryRun trace (UploadBytes only traces a byte count, not content).
func calicoHelmValues(reg, bgp, podCIDR, encap, ipipMode, vxlanMode, autodetect, mtuLine, host, projectPath string) string {
	return fmt.Sprintf(`tigeraOperator:
  registry: %s
  image: tigera-operator
installation:
  calicoNetwork:
    bgp: %s
    ipPools:
    - cidr: %s
      encapsulation: %s
      ipipMode: %s
      vxlanMode: %s
    nodeAddressAutodetectionV4:
      %s%s
  registry: %s
  imagePath: %s
  imagePrefix: calico-
`, reg, bgp, podCIDR, encap, ipipMode, vxlanMode, autodetect, mtuLine, host, projectPath)
}

// cniCalicoHelm installs Calico via the Coredge `tigera-operator` helm chart, the
// CKP way (mirrors the ansible calico-cni role + helm-values/calico-override.yaml.j2):
// the chart version == calico version (cfg.CalicoVersion), and the override points
// the operator + operand images at the Coredge image registry using the operator's
// registry/imagePath/imagePrefix fields (Coredge flattens names: tigera-operator,
// calico-node, ...). reg is the full image base (e.g. registry.coredge.io/cdc/coredgeio).
func (d *Deployer) cniCalicoHelm(boot model.Node, reg, host string) error {
	ver := d.Cfg.CalicoVersion // chart version == calico version, e.g. v3.30.6
	encap := d.Cfg.CalicoEncapsulation
	bgp, ipipMode, vxlanMode := "Enabled", "Always", "Never"
	switch strings.ToUpper(encap) {
	case "VXLAN":
		bgp, ipipMode, vxlanMode = "Disabled", "Never", "Always"
	case "VXLANCROSSSUBNET":
		bgp, ipipMode, vxlanMode = "Disabled", "Never", "CrossSubnet"
	case "IPIPCROSSSUBNET":
		ipipMode, vxlanMode = "CrossSubnet", "Never"
	case "NONE":
		ipipMode, vxlanMode = "Never", "Never"
	}

	projectPath := strings.Trim(strings.TrimPrefix(reg, host), "/") // e.g. cdc/coredgeio
	helmBase := coredgeHelmChartBase(reg, host)                     // e.g. registry.coredge.io/cdc/coredgehelm

	// IP autodetection: pin to the operator-chosen NIC when set (multi-NIC nodes), else the
	// same InternalIP kubelet --node-ip already pins (NGCO-718: firstFound picked a stale
	// leftover interface from a prior CNI's uninstall instead of the real NIC).
	autodetect := calicoNodeAddressAutodetection(d.Cfg.NetworkInterface)
	// MTU override (ansible `mtu`): only emit when set (>0); else Calico auto-detects.
	mtuLine := ""
	if d.Cfg.CalicoMTU > 0 {
		mtuLine = fmt.Sprintf("\n    mtu: %d", d.Cfg.CalicoMTU)
	}

	values := calicoHelmValues(reg, bgp, d.Cfg.PodCIDR, encap, ipipMode, vxlanMode, autodetect, mtuLine, host, projectPath)

	if !d.Run.DryRun {
		if _, err := d.Run.UploadBytes(boot, []byte(values), "/tmp/ckp-calico-values.yaml", "0644", false); err != nil {
			return fmt.Errorf("upload calico values: %w", err)
		}
	}

	login := "# (anonymous registry; no helm login)"
	if d.Cfg.RegUser != "" {
		insec := ""
		if d.Cfg.RegistryPlain {
			insec = "--insecure"
		}
		// KNOWN EXPOSURE, same shape as the add-on path (see addon.helmRegistryLogin):
		// the password is interpolated into this script, which becomes an ssh argv
		// element and a remote `sudo bash -c` one, so it is readable with ps on
		// the installer and on the node while the install runs. Reported in review.
		// The HOST is quoted too, not only the credentials. It is built from the
		// operator's --registry and lands in a script this runs as root on the
		// node, so a value carrying a semicolon or a backtick ran as a root
		// command. The same omission was found and fixed on the add-on path;
		// this is its twin. Reported in review.
		login = fmt.Sprintf("helm registry login %s -u %s -p %s %s >/dev/null 2>&1 || true", shq(host), shq(d.Cfg.RegUser), shq(d.Cfg.RegPass), insec)
	}
	plain := ""
	if d.Cfg.RegistryPlain {
		plain = "--plain-http"
	}
	d.logf("    [%s] Calico via Coredge helm chart oci://%s/tigera-operator:%s (images %s/calico-*, encap=%s)", boot.Name, helmBase, ver, reg, encap)

	// helm CLI: prefer one already on the node (bundle install lays /usr/local/bin/helm
	// down for airgapped deploys); otherwise fetch the pinned release (connected box).
	script := fmt.Sprintf(`%s
set -euo pipefail
export KUBECONFIG=/etc/kubernetes/admin.conf
if ! command -v helm >/dev/null 2>&1; then
  ARCH=$(uname -m); case "$ARCH" in x86_64) A=amd64;; aarch64|arm64) A=arm64;; *) A=amd64;; esac
  curl -fsSL https://get.helm.sh/helm-%s-linux-${A}.tar.gz -o /tmp/helm.tgz
  tar -xzf /tmp/helm.tgz -C /tmp
  install -m 0755 /tmp/linux-${A}/helm /usr/local/bin/helm
fi
%s
helm upgrade --install my-tigera-operator %s --version %s %s \
  -f /tmp/ckp-calico-values.yaml -n kube-system --create-namespace
echo %s`,
		// The chart reference is assembled and quoted as ONE argument, for the
		// same reason as the login above: helmBase comes from --registry.
		// ver too, not only the chart reference. calico_version comes straight
		// from the config or --calico-version, reaches `--version %s` and the
		// closing echo, and this whole script runs as root on the node. The
		// add-on path had the identical pair and was fixed one value at a time
		// across three review rounds; both are quoted here together.
		onNodePATH, model.DefaultHelmVersion, login, shq("oci://"+helmBase+"/tigera-operator"),
		shq(ver), plain,
		// The status line is ONE quoted argument rather than a double-quoted
		// string with values interpolated into it: inside double quotes a $( )
		// in either value would still be expanded by the shell.
		shq("calico tigera-operator "+ver+" installed via Coredge helm chart (encap="+encap+")"))

	if err := d.sudoStep(boot, fmt.Sprintf("install Calico via Coredge helm chart (tigera-operator %s, %s)", ver, encap), script); err != nil {
		return err
	}
	// The tigera-operator must first become ready and reconcile the Installation CR
	// before the calico-system namespace + calico-node DaemonSet even exist — so poll
	// for the DaemonSet to APPEAR before waiting on its rollout. (A bare `rollout status`
	// against a not-yet-created DaemonSet returns instantly, which would make the phase
	// report done while nodes are still NotReady.) Best-effort so a slow image pull
	// doesn't fail the phase.
	wait := fmt.Sprintf(`%s
export KUBECONFIG=/etc/kubernetes/admin.conf
echo "waiting for tigera-operator to reconcile and create the calico-node DaemonSet..."
for i in $(seq 1 60); do
  kubectl -n calico-system get ds/calico-node >/dev/null 2>&1 && break
  sleep 5
done
kubectl -n calico-system rollout status ds/calico-node --timeout=300s \
  || echo "WARN: calico-node not Ready within timeout; check 'kubectl -n calico-system get pods'"`, onNodePATH)
	return d.sudoStep(boot, "wait for calico-node rollout", wait)
}

// coredgeHelmChartBase maps the image registry (…/coredgeio) to the OCI helm chart
// base (…/coredgehelm), preserving any project prefix (e.g. registry.coredge.io/cdc),
// and swapping docker.io -> registry-1.docker.io for OCI helm pulls.
func coredgeHelmChartBase(reg, host string) string {
	ociHost := host
	if host == "docker.io" {
		ociHost = "registry-1.docker.io"
	}
	rest := strings.Trim(strings.TrimPrefix(reg, host), "/") // e.g. cdc/coredgeio
	if i := strings.LastIndex(rest, "/"); i >= 0 {
		return ociHost + "/" + rest[:i] + "/coredgehelm" // host/<project>/coredgehelm
	}
	return ociHost + "/coredgehelm" // host/coredgehelm (no project prefix)
}

// cniKubeOVN installs Kube-OVN as a Calico replacement, opt-in via --cni kubeovn.
// Unlike Calico's CKP path (Coredge repackages tigera-operator under its own
// oci://.../coredgehelm chart repo), Kube-OVN has NO Coredge-mirrored chart: it
// is pulled from its own open-source upstream Helm repo
// (https://kubeovn.github.io/kube-ovn) when online, or from a chart already
// pushed into the internal/local registry via the standard bundle-create
// --charts delta-bundle flow when offline (oci://<local>/charts/kube-ovn) — see
// docs/addon-sources.md. All Kube-OVN images stay under their own upstream repo
// path (docker.io/kubeovn/...), host-swapped (not flattened) offline.
func (d *Deployer) cniKubeOVN() error {
	boot, _ := d.Cfg.Bootstrap()
	ver := d.Cfg.KubeOVNVersion
	tunnel := strings.ToLower(strings.TrimSpace(d.Cfg.OVNTunnelType))
	if tunnel == "" {
		tunnel = "geneve"
	}

	// 1. Per-node OVS/tunnel kernel-module prep. The CNI phase has no PreNodes
	// hook (that's an addon-only concept), so loop AllNodes() inline — the same
	// pattern phaseBaseline uses. OVS userspace itself ships in the chart's
	// ovs-ovn DaemonSet; only the kernel modules must be loadable on the host.
	tunnelModule := tunnel
	if tunnel == "stt" {
		tunnelModule = "stt"
	}
	prep := fmt.Sprintf(`%s
modprobe openvswitch 2>/dev/null || true
modprobe %s 2>/dev/null || true
modprobe br_netfilter 2>/dev/null || true
{
  echo openvswitch
  echo %s
  echo br_netfilter
} > /etc/modules-load.d/kube-ovn.conf 2>/dev/null || true`, onNodePATH, tunnelModule, tunnelModule)
	for _, n := range d.Cfg.AllNodes() {
		if err := d.sudoStep(n, "kube-ovn node prerequisites (OVS/tunnel kernel modules)", prep); err != nil {
			return err
		}
	}

	// 2. Label masters: the chart's default MASTER_NODES_LABEL selector
	// ("kube-ovn/role=master") is how it finds nodes to run ovn-central on, so
	// ovn-central's replica count naturally tracks the number of masters.
	var labelCmds strings.Builder
	labelCmds.WriteString(onNodePATH + "\nexport KUBECONFIG=/etc/kubernetes/admin.conf\nset -e\n")
	for _, m := range d.Cfg.Masters {
		fmt.Fprintf(&labelCmds, "kubectl label node %s kube-ovn/role=master --overwrite\n", shq(m.Name))
	}
	if err := d.sudoStep(boot, "label Kube-OVN master nodes", labelCmds.String()); err != nil {
		return err
	}

	// 3. Helm install (online: upstream HTTP repo; offline: local-registry OCI
	// chart from the delta bundle — see the function doc comment above).
	reg := strings.TrimRight(d.Cfg.Registry, "/")
	host := registryHost(reg)
	local := host != "" && host != "docker.io"

	podGW, err := firstHostIP(d.Cfg.PodCIDR)
	if err != nil {
		return fmt.Errorf("kube-ovn: pod CIDR %q: %w", d.Cfg.PodCIDR, err)
	}

	values := fmt.Sprintf(`MASTER_NODES_LABEL: "kube-ovn/role=master"
networking:
  TUNNEL_TYPE: %s
ipv4:
  POD_CIDR: %q
  POD_GATEWAY: %q
  SVC_CIDR: %q
  JOIN_CIDR: %q
`, tunnel, d.Cfg.PodCIDR, podGW, d.Cfg.ServiceCIDR, d.Cfg.JoinCIDR)

	if local {
		ociHost := host
		if host == "docker.io" {
			ociHost = "registry-1.docker.io"
		}
		values += fmt.Sprintf("global:\n  registry:\n    address: %s/kubeovn\n", ociHost)
	}

	if !d.Run.DryRun {
		if _, err := d.Run.UploadBytes(boot, []byte(values), "/tmp/ckp-kubeovn-values.yaml", "0644", false); err != nil {
			return fmt.Errorf("upload kube-ovn values: %w", err)
		}
	}

	var install string
	if local {
		plain := ""
		if d.Cfg.RegistryPlain {
			plain = "--plain-http"
		}
		install = fmt.Sprintf("helm upgrade --install kube-ovn oci://%s/charts/kube-ovn --version %s %s -f /tmp/ckp-kubeovn-values.yaml -n kube-system --create-namespace", host, ver, plain)
	} else {
		install = fmt.Sprintf(`helm repo add kube-ovn https://kubeovn.github.io/kube-ovn >/dev/null 2>&1 || true
helm repo update kube-ovn >/dev/null 2>&1 || true
helm upgrade --install kube-ovn kube-ovn/kube-ovn --version %s -f /tmp/ckp-kubeovn-values.yaml -n kube-system --create-namespace`, ver)
	}

	d.logf("    [%s] Kube-OVN %s (tunnel=%s, join=%s)", boot.Name, ver, tunnel, d.Cfg.JoinCIDR)

	script := fmt.Sprintf(`%s
set -euo pipefail
export KUBECONFIG=/etc/kubernetes/admin.conf
if ! command -v helm >/dev/null 2>&1; then
  ARCH=$(uname -m); case "$ARCH" in x86_64) A=amd64;; aarch64|arm64) A=arm64;; *) A=amd64;; esac
  curl -fsSL https://get.helm.sh/helm-%s-linux-${A}.tar.gz -o /tmp/helm.tgz
  tar -xzf /tmp/helm.tgz -C /tmp
  install -m 0755 /tmp/linux-${A}/helm /usr/local/bin/helm
fi
%s
echo "kube-ovn %s installed (tunnel=%s)"`, onNodePATH, model.DefaultHelmVersion, install, ver, tunnel)

	if err := d.sudoStep(boot, fmt.Sprintf("install Kube-OVN CNI (%s, tunnel=%s)", ver, tunnel), script); err != nil {
		return err
	}

	// ovs-ovn/kube-ovn-cni don't exist until the chart's install job finishes
	// reconciling, so poll for them to APPEAR before waiting on rollout — same
	// reasoning as the Calico calico-node wait above.
	wait := fmt.Sprintf(`%s
export KUBECONFIG=/etc/kubernetes/admin.conf
echo "waiting for kube-ovn to create the ovs-ovn / kube-ovn-cni DaemonSets..."
for i in $(seq 1 60); do
  kubectl -n kube-system get ds/ovs-ovn >/dev/null 2>&1 && kubectl -n kube-system get ds/kube-ovn-cni >/dev/null 2>&1 && break
  sleep 5
done
kubectl -n kube-system rollout status ds/ovs-ovn --timeout=300s \
  || echo "WARN: ovs-ovn not Ready within timeout; check 'kubectl -n kube-system get pods'"
kubectl -n kube-system rollout status ds/kube-ovn-cni --timeout=300s \
  || echo "WARN: kube-ovn-cni not Ready within timeout; check 'kubectl -n kube-system get pods'"`, onNodePATH)
	return d.sudoStep(boot, "wait for kube-ovn rollout", wait)
}

// firstHostIP returns the first usable host address in cidr (network address +
// 1), e.g. "10.244.0.0/16" -> "10.244.0.1" — the pod-gateway address Kube-OVN's
// ipv4.POD_GATEWAY field expects.
func firstHostIP(cidr string) (string, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", err
	}
	ip4 := ipnet.IP.To4()
	if ip4 == nil {
		return "", fmt.Errorf("only IPv4 CIDRs are supported, got %q", cidr)
	}
	next := make(net.IP, len(ip4))
	copy(next, ip4)
	next[3]++
	return next.String(), nil
}

// cniCilium installs Cilium via helm OCI (basic airgap; roadmap item 1 expands).
func (d *Deployer) cniCilium() error {
	boot, _ := d.Cfg.Bootstrap()
	ver := strings.TrimSpace(d.Cfg.CiliumVersion)
	if ver == "" {
		d.logf("    cilium_version not set; skipping CNI install (set --cilium-version)")
		return nil
	}
	reg := strings.TrimRight(d.Cfg.Registry, "/")

	script := fmt.Sprintf(`%s
set -euo pipefail
export KUBECONFIG=/etc/kubernetes/admin.conf
if helm status cilium -n kube-system >/dev/null 2>&1; then
  echo "cilium already installed; skipping"
  exit 0
fi
helm install cilium oci://%s/cilium/cilium --version %s \
  --namespace kube-system \
  --set image.repository=%s/cilium/cilium \
  --set image.useDigest=false \
  --set operator.image.repository=%s/cilium/operator \
  --set operator.image.useDigest=false \
  --set ipam.mode=cluster-pool \
  --set ipam.operator.clusterPoolIPv4PodCIDRList='{%s}'
echo "cilium %s installed"`,
		onNodePATH, reg, ver, reg, reg, d.Cfg.PodCIDR, ver)

	return d.sudoStep(boot, "install Cilium CNI (basic airgap)", script)
}

// ----------------------------------------------------------------------------
// post-validate — health checks on the bootstrap node.
// ----------------------------------------------------------------------------

func (d *Deployer) phasePostValidate() error {
	boot, _ := d.Cfg.Bootstrap()
	// Record every node's real SSH-reachable IP on its own Node object (see
	// mgmtIPAnnotation) — the one piece of this cluster's identity a later,
	// state-file-less --seed discovery could otherwise never recover, since
	// Kubernetes itself only ever knows the advertise IP, not the mgmt one.
	if err := d.annotateMgmtIPs(boot, d.Cfg.AllNodes()); err != nil {
		return err
	}
	// All-in-one / schedule-on-master: drop the control-plane NoSchedule taint so
	// workloads (and CoreDNS, on a single node) actually schedule. Idempotent.
	// The counterpart matters just as much: when this deploy does NOT allow
	// workloads on masters, RE-apply the taint. kubeadm only taints at init time,
	// so a master untainted by an earlier run (e.g. a default single-node
	// `bundle install` before the real HA deploy) would otherwise stay
	// schedulable forever — hit at a customer site 2026-07-15.
	if d.Cfg.Schedulable() {
		if err := d.untaintControlPlane(boot); err != nil {
			return err
		}
	} else if err := d.taintControlPlane(boot); err != nil {
		return err
	}
	// Baseline's /etc/hosts alias covers node-level (kubelet) pulls only; a pod
	// that pulls images ITSELF (e.g. the CDI importer fetching a container-disk)
	// resolves via CoreDNS and gets NXDOMAIN unless cluster DNS also knows the
	// registry name (hit live 2026-07-10).
	if d.Cfg.RegistryName != "" && d.Cfg.RegistryNodeIP != "" {
		if err := d.ensureClusterRegistryDNS(boot); err != nil {
			return err
		}
	}
	expected := len(d.Cfg.AllNodes())
	kubeVIPCheck := ""
	if d.Cfg.KubeVIPEnabled() {
		kubeVIPCheck = fmt.Sprintf(`
echo "-- kube-vip --"
kubectl -n kube-system get pod -l component=kube-vip -o wide 2>/dev/null || echo "WARN: no kube-vip pods found"
if ip -o addr show 2>/dev/null | grep -q "inet %s/"; then echo "VIP %s present on this node"; else echo "INFO: VIP %s not on this node (may be held by another master)"; fi`,
			d.Cfg.VIP, d.Cfg.VIP, d.Cfg.VIP)
	}

	script := fmt.Sprintf(`%s
set -uo pipefail
export KUBECONFIG=/etc/kubernetes/admin.conf
echo "-- nodes --"
kubectl get nodes -o wide || { echo "ERROR: cannot reach apiserver"; exit 1; }
READY=$(kubectl get nodes --no-headers 2>/dev/null | awk '{print $2}' | grep -c '^Ready$' || true)
TOTAL=$(kubectl get nodes --no-headers 2>/dev/null | wc -l | tr -d ' ')
echo "ready=$READY total=$TOTAL expected=%d"
echo "-- non-running system pods (if any) --"
kubectl -n kube-system get pods --no-headers 2>/dev/null | awk '$4 != "Running" && $4 != "Completed" {print}' || true%s
echo "post-validate complete"`,
		onNodePATH, expected, kubeVIPCheck)

	if err := d.sudoStep(boot, "post-validate cluster health", script); err != nil {
		return err
	}
	if d.Cfg.IsCIS() {
		// BEFORE the file controls, not after. The apiserver is already running
		// with --kubelet-certificate-authority, so until these CSRs are approved
		// the kubelets have no serving certificate it will accept and `kubectl
		// logs`/`exec` are broken. Leaving that until after a slower step just
		// widens the window (CIS 1.2.5).
		//
		// Waits for every node, for the same reason node add waits for the ones
		// it joined: they have all just joined, Ready says nothing about whether
		// the kubelet has filed its serving CSR yet, and a sweep that ran first
		// would approve nothing and report a clean deploy.
		// Both steps always run and their errors are joined. Returning on the
		// approval meant an unapprovable CSR also left every node's file modes
		// unasserted, which is a second, unrelated failure hidden behind the
		// first — the same shape the node-add path had (Copilot review).
		csrErr := d.approveKubeletServingCSRsFor(boot, d.Cfg.AllNodes())
		// Node-level file-permission/ownership controls last, once kubeadm has
		// written all the pki/manifests/kubeconfigs they tighten.
		return errors.Join(csrErr, d.applyNodeHardening())
	}
	return nil
}

// untaintControlPlane removes the control-plane NoSchedule taint so workloads run
// on the master(s) — mandatory for a single-node (all-in-one) cluster, and used
// when schedule_workload_to_master is set. Idempotent (the trailing '-' deletes
// the taint; tolerated if it is already gone).
func (d *Deployer) untaintControlPlane(boot model.Node) error {
	script := fmt.Sprintf(`%s
set -uo pipefail
export KUBECONFIG=/etc/kubernetes/admin.conf
kubectl taint nodes --all node-role.kubernetes.io/control-plane:NoSchedule- 2>/dev/null || true
echo "scheduling on control-plane enabled (NoSchedule taint removed)"`, onNodePATH)
	return d.sudoStep(boot, "enable scheduling on control-plane (remove taint)", script)
}

// taintControlPlane (re-)applies the control-plane NoSchedule taint on every
// control-plane node — the convergent counterpart of untaintControlPlane, run
// when the deploy does NOT allow workloads on masters. Targets by the
// control-plane role label so worker nodes are never touched. NoSchedule does
// not evict pods already running there. Idempotent (--overwrite).
func (d *Deployer) taintControlPlane(boot model.Node) error {
	script := fmt.Sprintf(`%s
set -uo pipefail
export KUBECONFIG=/etc/kubernetes/admin.conf
kubectl taint nodes -l node-role.kubernetes.io/control-plane node-role.kubernetes.io/control-plane=:NoSchedule --overwrite
echo "control-plane NoSchedule taint enforced (workloads keep off the masters)"`, onNodePATH)
	return d.sudoStep(boot, "keep workloads off the control-plane (apply taint)", script)
}

// ensureClusterRegistryDNS teaches CLUSTER DNS (CoreDNS) the --registry-name
// alias by inserting a hosts{} block ahead of the forward plugin, then restarts
// CoreDNS. Idempotent (skips when the name is already in the Corefile).
func (d *Deployer) ensureClusterRegistryDNS(boot model.Node) error {
	script := fmt.Sprintf(`%[1]s
set -euo pipefail
export KUBECONFIG=/etc/kubernetes/admin.conf
if kubectl -n kube-system get cm coredns -o jsonpath='{.data.Corefile}' | grep -q '%[2]s'; then
  echo "coredns already resolves %[2]s"
  exit 0
fi
kubectl -n kube-system get cm coredns -o jsonpath='{.data.Corefile}' > /tmp/ckp-Corefile
awk 'BEGIN{done=0} /forward[ \t]/ && !done {print "    hosts {"; print "       %[3]s %[2]s"; print "       fallthrough"; print "    }"; done=1} {print}' /tmp/ckp-Corefile > /tmp/ckp-Corefile.new
kubectl -n kube-system create configmap coredns --from-file=Corefile=/tmp/ckp-Corefile.new --dry-run=client -o yaml | kubectl apply -f -
kubectl -n kube-system rollout restart deploy/coredns
kubectl -n kube-system rollout status deploy/coredns --timeout=120s
rm -f /tmp/ckp-Corefile /tmp/ckp-Corefile.new
echo "coredns resolves %[2]s -> %[3]s"`, onNodePATH, d.Cfg.RegistryName, d.Cfg.RegistryNodeIP)
	return d.sudoStep(boot, fmt.Sprintf("cluster DNS: %s -> %s (CoreDNS hosts block)", d.Cfg.RegistryName, d.Cfg.RegistryNodeIP), script)
}

// ----------------------------------------------------------------------------
// shared step helpers
// ----------------------------------------------------------------------------

// deriveJoin computes a fresh join command (and, for control-plane joins, a
// fresh certificate key) from the bootstrap node at runtime — so no fact needs
// to be passed between the separate ssh sessions.
func (d *Deployer) deriveJoin(boot model.Node, controlPlane bool) (joinBase, certKey string, err error) {
	cpFlag := "0"
	if controlPlane {
		cpFlag = "1"
	}
	script := fmt.Sprintf(`%s
set -euo pipefail
export KUBECONFIG=/etc/kubernetes/admin.conf
JOIN=$(kubeadm token create --print-join-command)
echo "JOIN=$JOIN"
if [ "%s" = "1" ]; then
  # Pass the kubeadm config (carries localAPIEndpoint.advertiseAddress) so upload-certs
  # uses it for the API bind address instead of route-detecting. A node without a
  # default route (e.g. some airgapped/static-routing hosts) otherwise falls back to
  # 0.0.0.0, which kubeadm rejects ("cannot use 0.0.0.0 as the bind address").
  CFG=%s
  if [ -f "$CFG" ]; then
    KEY=$(kubeadm init phase upload-certs --upload-certs --config "$CFG" | tail -n1)
  else
    KEY=$(kubeadm init phase upload-certs --upload-certs | tail -n1)
  fi
  echo "CERTKEY=$KEY"
fi`, onNodePATH, cpFlag, kubeadmConfigPath)

	if d.Run.DryRun {
		// trace the derive commands, then return readable placeholders.
		_, _ = d.Run.Sudo(boot, script)
		joinBase = fmt.Sprintf("kubeadm join %s --token <token> --discovery-token-ca-cert-hash sha256:<hash>", d.Cfg.ControlPlaneEndpoint())
		if controlPlane {
			certKey = "<certificate-key>"
		}
		return joinBase, certKey, nil
	}

	out, err := d.sudoCapture(boot, script)
	if err != nil {
		return "", "", err
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "JOIN="):
			joinBase = strings.TrimPrefix(line, "JOIN=")
		case strings.HasPrefix(line, "CERTKEY="):
			certKey = strings.TrimPrefix(line, "CERTKEY=")
		}
	}
	if joinBase == "" {
		return "", "", fmt.Errorf("could not derive join command from %s (got: %q)", boot.Name, out)
	}
	if controlPlane && certKey == "" {
		return "", "", fmt.Errorf("could not derive certificate key from %s", boot.Name)
	}
	return joinBase, certKey, nil
}

// kubeadmHealthy reports whether the bootstrap already has a COMPLETE control
// plane. presence of admin.conf is not enough (an interrupted init writes it
// early), and /healthz is not enough either (it's unauthenticated and returns ok
// while the RBAC/bootstrap-token/addon phases are still missing — leaving
// admin.conf Forbidden). We make an authenticated, authorized API call ("get
// nodes"): it only succeeds once init created the kubeadm:cluster-admins RBAC
// binding, i.e. init actually finished. Otherwise the caller resets + re-inits.
func (d *Deployer) kubeadmHealthy(node model.Node) (bool, error) {
	script := `test -f /etc/kubernetes/admin.conf || { echo no; exit 0; }
if KUBECONFIG=/etc/kubernetes/admin.conf kubectl get nodes >/dev/null 2>&1; then echo yes; else echo no; fi`
	out, err := d.sudoCapture(node, onNodePATH+"\n"+script)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(out) == "yes", nil
}

// nodeJoinedScript is the kubectl membership query nodeJoined runs on boot.
// --ignore-not-found makes a genuinely absent node exit 0 with empty output
// instead of exit 1, so a nonzero exit/error always means the query itself
// failed (auth, network, API down) — never confused with "not found".
func nodeJoinedScript(name string) string {
	return fmt.Sprintf("%s\nkubectl get node %s --ignore-not-found --no-headers --request-timeout=20s", onNodeKubectl, shq(name))
}

// nodeJoined asks boot's API, not node's own filesystem, whether node has joined.
func (d *Deployer) nodeJoined(boot, node model.Node, requireBootHealthy bool) (bool, error) {
	script := nodeJoinedScript(node.Name)
	out, err := d.sudoCaptureReal(boot, script)
	if err != nil && d.Run.DryRun && d.Run.Password != "" {
		res, pwErr := d.Run.SudoRealPassword(boot, script)
		if pwErr == nil {
			out, err = res.Stdout, nil
		} else {
			err = fmt.Errorf("key auth: %w; password fallback: %w", err, errWithStderr(pwErr, res))
		}
	}
	if err != nil {
		if d.Run.DryRun && !requireBootHealthy {
			return false, nil
		}
		return false, err
	}
	return strings.TrimSpace(out) != "", nil
}

// configureKubectl installs admin.conf as the ssh user's kubeconfig.
func (d *Deployer) configureKubectl(node model.Node) error {
	u := d.Cfg.SSHUser
	if u == "" {
		u = "root"
	}
	script := fmt.Sprintf(`%s
set -e
U=%s
H=$(getent passwd "$U" 2>/dev/null | cut -d: -f6)
if [ -z "$H" ]; then H=/root; U=root; fi
mkdir -p "$H/.kube"
cp -f /etc/kubernetes/admin.conf "$H/.kube/config"
chown -R "$U":"$U" "$H/.kube" 2>/dev/null || chown -R "$U" "$H/.kube" 2>/dev/null || true
chmod 0600 "$H/.kube/config"
echo "kubeconfig installed at $H/.kube/config for $U"`, onNodePATH, shq(u))
	return d.sudoStep(node, "configure kubectl for ssh user", script)
}

// setNodeIP writes a kubelet KUBELET_EXTRA_ARGS=--node-ip drop-in so the node
// advertises its cluster-VLAN IP (used on VLAN-separated networks).
func (d *Deployer) setNodeIP(node model.Node) error {
	adv := node.AdvertiseIP()
	script := fmt.Sprintf(`%s
set -e
ARG="--node-ip=%s"
if command -v apt-get >/dev/null 2>&1; then F=/etc/default/kubelet; else F=/etc/sysconfig/kubelet; fi
mkdir -p "$(dirname "$F")"
if [ -f "$F" ] && grep -q KUBELET_EXTRA_ARGS "$F"; then
  sed -ri "s#^KUBELET_EXTRA_ARGS=.*#KUBELET_EXTRA_ARGS=$ARG#" "$F"
else
  echo "KUBELET_EXTRA_ARGS=$ARG" >> "$F"
fi
echo "node-ip set on $F: $ARG"`, onNodePATH, adv)
	return d.sudoStep(node, fmt.Sprintf("set kubelet node-ip=%s", adv), script)
}

// registryHost strips a scheme from a registry reference, returning host[:port].
func registryHost(reg string) string {
	reg = strings.TrimPrefix(reg, "https://")
	reg = strings.TrimPrefix(reg, "http://")
	if i := strings.IndexByte(reg, '/'); i >= 0 {
		reg = reg[:i]
	}
	return reg
}
