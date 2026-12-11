// Package validate implements the `validate` subcommand and the hard gate that
// `deploy` runs first. Checks are grouped: structural (pure logic), airgap
// (registry + package mirror reachability and image presence), VIP/network,
// DNS split-horizon, and per-node ssh probes. Any error-level finding makes the
// run fail with exit 1 and a specific remediation.
//
// Active probes (anything touching the network or nodes) are skipped under
// dry-run so `deploy --dry-run` can exercise the gate without real targets.
package validate

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// Options tune the checks (wired from CLI flags).
type Options struct {
	MinCPU      int      // minimum vCPU per node
	MinMemMB    int      // minimum RAM (MB) per node
	NoPortCheck bool     // skip inter-node firewall path checks
	MTU         int      // if >0, DF-bit ping at this MTU between nodes
	DNS         []string // FQDN or name=ip assertions to resolve both sides

	// MinNICSpeedMbps fails a node whose cluster NIC negotiated below this.
	// 0 = report the speed but never fail on it, which is the default: a site
	// that genuinely runs 1G should not be blocked by a number we guessed.
	MinNICSpeedMbps int
}

// DefaultOptions returns the documented defaults (2 vCPU / 4 GiB).
func DefaultOptions() Options {
	return Options{MinCPU: 2, MinMemMB: 4096}
}

type level string

const (
	levelErr  level = "FAIL"
	levelWarn level = "WARN"
	levelOK   level = "OK"
	levelSkip level = "SKIP"
)

type finding struct {
	lvl   level
	check string
	msg   string
	fix   string
}

// Validator holds state across checks.
type Validator struct {
	cfg      *model.Config
	run      *runner.Runner
	log      io.Writer
	opt      Options
	k8s      model.K8sVer
	findings []finding
}

// Run is the entry point matching deploy.ValidateFunc; it builds a Validator
// from default options. Use RunWithOptions for tuned checks.
func Run(cfg *model.Config, run *runner.Runner, log io.Writer) error {
	return RunWithOptions(cfg, run, log, DefaultOptions())
}

// RunWithOptions executes all checks and returns an error if any FAIL.
func RunWithOptions(cfg *model.Config, run *runner.Runner, log io.Writer, opt Options) error {
	v := &Validator{cfg: cfg, run: run, log: log, opt: opt}
	if k8s, err := model.ParseK8sVersion(cfg.K8sVersion); err == nil {
		v.k8s = k8s
	}

	v.structural()
	v.vipAndNetwork()
	v.cidrs()

	if run.DryRun {
		v.add(levelSkip, "active-probes", "registry/pkg-mirror/ssh/ports/dns/mtu probes skipped under dry-run", "")
	} else {
		switch {
		case cfg.BYOH:
			v.add(levelSkip, "airgap", "registry/image/pkg-mirror checks skipped (--byoh pulls the signed bundle directly via imgpkg)", "")
		case cfg.Online:
			v.add(levelSkip, "airgap", "registry /v2, image-presence, and pkg-mirror checks skipped (--online uses public sources)", "")
		default:
			v.registry()
			v.pkgMirror()
		}
		v.perNode()
		v.kubeVIPIface()
		v.dnsDefault()
		v.dns()
		v.storage()
		v.virtualization()
		v.rookDevices()
		v.ports()
		v.mtu()
	}

	return v.report()
}

// ---- structural (pure logic) ----

func (v *Validator) structural() {
	c := v.cfg
	if len(c.Masters) == 0 {
		v.add(levelErr, "masters", "no master nodes defined", "pass --masters ip1,ip2,ip3 (or set masters[] in the cluster-config JSON)")
	}
	if strings.TrimSpace(c.K8sVersion) == "" {
		v.add(levelErr, "k8s-version", "k8s version is required", "pass --k8s-version (e.g. 1.34.3)")
	} else if _, err := model.ParseK8sVersion(c.K8sVersion); err != nil {
		v.add(levelErr, "k8s-version", err.Error(), "use a major.minor.patch version, e.g. 1.34.3")
	}
	if strings.TrimSpace(c.Registry) == "" && !c.Online && !c.BYOH {
		v.add(levelErr, "registry", "registry mirror is required for airgap", "pass --registry host:port of your OCI mirror (or --online to use public sources)")
	}

	// certSANs: kubeadm accepts only bare IP addresses or DNS names. A URL,
	// a host:port, or a name with a scheme is rejected by `kubeadm init` AFTER
	// the mutating phases have already run, so catching it here turns a
	// half-deployed cluster into a pre-flight error.
	for _, san := range c.APIServerCertSANs {
		if why := badCertSAN(san); why != "" {
			v.add(levelErr, "apiserver-cert-sans", fmt.Sprintf("%q is not a valid certificate SAN: %s", san, why),
				"pass a bare DNS name (api.example.com) or IP (203.0.113.10) — no scheme, port or path")
		}
	}

	// etcd quorum: even master counts are rejected.
	if n := len(c.Masters); n > 0 && n%2 == 0 {
		v.add(levelErr, "master-count", fmt.Sprintf("%d masters is an even count; etcd needs an odd number for quorum", n),
			"use 1, 3, 5, … masters")
	}

	// multi-master normally needs a VIP (kube-vip serves it). If kube-vip is
	// explicitly disabled (--no-kube-vip, e.g. on a cloud where ARP/L2 VIPs don't
	// work and you either front the masters with a cloud LB or accept a single
	// endpoint), allow it with a warning: the endpoint becomes the bootstrap master.
	if c.MultiMaster() && strings.TrimSpace(c.VIP) == "" {
		if c.KubeVIP.Enabled != nil && !*c.KubeVIP.Enabled {
			ep := ""
			if b, ok := c.Bootstrap(); ok {
				ep = " (" + b.AdvertiseIP() + ":6443)"
			}
			v.add(levelWarn, "vip", "multi-master without a VIP: the control-plane endpoint will be the bootstrap master"+ep+" — not endpoint-HA (etcd is still HA across the masters)",
				"for production HA pass --vip (kube-vip), or front the masters with an external/cloud LB and pass its IP as --vip")
		} else {
			v.add(levelErr, "vip", "multi-master cluster requires a control-plane VIP", "pass --vip <free IP on the cluster VLAN>, or --no-kube-vip to use the bootstrap master as the endpoint")
		}
	}

	// unique node names.
	seen := map[string]string{}
	for _, n := range c.AllNodes() {
		if prev, ok := seen[n.Name]; ok {
			v.add(levelErr, "node-names", fmt.Sprintf("duplicate node name %q (%s and %s)", n.Name, prev, n.MgmtIP), "give each node a unique name")
		}
		seen[n.Name] = n.MgmtIP
	}

	// every node needs a valid mgmt IP.
	for _, n := range c.AllNodes() {
		if !model.IsIP(n.MgmtIP) {
			v.add(levelErr, "node-ip", fmt.Sprintf("node %q has invalid mgmt IP %q", n.Name, n.MgmtIP), "use a valid IPv4/IPv6 address")
		}
		if n.NodeIP != "" && !model.IsIP(n.NodeIP) {
			v.add(levelErr, "node-ip", fmt.Sprintf("node %q has invalid advertise IP %q", n.Name, n.NodeIP), "use a valid IPv4/IPv6 address")
		}
	}
}

// ---- VIP and basic network sanity ----

func (v *Validator) vipAndNetwork() {
	c := v.cfg
	vip := strings.TrimSpace(c.VIP)
	if vip == "" {
		return
	}
	if !model.IsIP(vip) {
		v.add(levelErr, "vip", fmt.Sprintf("VIP %q is not a valid IP", vip), "pass a valid IP for --vip")
		return
	}
	// VIP must not collide with any node IP (kube-vip floats it; it cannot be owned).
	for _, n := range c.AllNodes() {
		if vip == n.MgmtIP || vip == n.NodeIP || vip == n.AdvertiseIP() {
			v.add(levelErr, "vip", fmt.Sprintf("VIP %s is also node %q's IP", vip, n.Name),
				"choose a free IP on the cluster VLAN that no node owns")
		}
	}

	if !c.KubeVIPEnabled() && c.MultiMaster() {
		v.add(levelWarn, "kube-vip", "a VIP is set but kube-vip is disabled; the VIP will not be served unless an external LB fronts it",
			"enable kube-vip (default for multi-master) or provide an external load balancer")
	}

	// VIP-:6443 probe (skipped under dry-run by the caller). Interpretation depends
	// on who serves the VIP:
	//   - kube-vip enabled: ckpctl will bring the VIP up itself, so it MUST be free
	//     now (something already answering = a stale apiserver/LB → error).
	//   - kube-vip disabled (external LB fronts the VIP): the LB legitimately may
	//     already answer — that's expected/healthy, not an error.
	if !v.run.DryRun {
		addr := net.JoinHostPort(vip, "6443")
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		answering := err == nil
		if conn != nil {
			conn.Close()
		}
		switch {
		case c.KubeVIPEnabled():
			if answering {
				v.add(levelErr, "vip-free", fmt.Sprintf("%s already answers — the VIP is in use", addr),
					"pick an unused VIP, or confirm no stale apiserver/LB is holding it")
			} else {
				v.add(levelOK, "vip-free", fmt.Sprintf("VIP %s:6443 is free (kube-vip will serve it)", vip), "")
			}
		default: // external LB
			if answering {
				v.add(levelOK, "vip-lb", fmt.Sprintf("VIP %s:6443 answers (external LB is up)", vip), "")
			} else {
				v.add(levelWarn, "vip-lb", fmt.Sprintf("VIP %s:6443 does not answer yet — ensure the external LB is up before control-plane join", vip),
					"bring up the external load balancer fronting the masters on :6443")
			}
		}
	}
}

func (v *Validator) cidrs() {
	check := func(name, cidr string) {
		if cidr == "" {
			return
		}
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			v.add(levelErr, name, fmt.Sprintf("%s %q is not a valid CIDR", name, cidr), "use CIDR notation, e.g. 10.244.0.0/16")
		}
	}
	check("pod-cidr", v.cfg.PodCIDR)
	check("service-cidr", v.cfg.ServiceCIDR)
	// Reminder of the pod-CIDR ↔ CNI coupling (roadmap item 1).
	v.add(levelOK, "pod-cidr", fmt.Sprintf("pod CIDR %s will be set in kubeadm config (CNI must match)", v.cfg.PodCIDR), "")

	if v.cfg.CNI == model.CNIKubeOVN {
		v.kubeOVNCIDRs()
	}
}

// kubeOVNCIDRs FAILS if Kube-OVN's join subnet (node<->pod traffic) overlaps
// the pod CIDR, the service CIDR, or any node's advertise address — any of
// these misconfigures routing and silently breaks pod networking.
func (v *Validator) kubeOVNCIDRs() {
	join := strings.TrimSpace(v.cfg.JoinCIDR)
	if join == "" {
		v.add(levelErr, "join-cidr", "kube-ovn requires a join CIDR", "pass --join-cidr (default 100.64.0.0/16)")
		return
	}
	_, joinNet, err := net.ParseCIDR(join)
	if err != nil {
		v.add(levelErr, "join-cidr", fmt.Sprintf("join CIDR %q is not a valid CIDR", join), "use CIDR notation, e.g. 100.64.0.0/16")
		return
	}
	ok := true
	if cidrsOverlap(join, v.cfg.PodCIDR) {
		v.add(levelErr, "join-cidr", fmt.Sprintf("join CIDR %s overlaps the pod CIDR %s", join, v.cfg.PodCIDR),
			"choose a join CIDR that does not overlap pod-cidr/service-cidr, e.g. 100.64.0.0/16")
		ok = false
	}
	if cidrsOverlap(join, v.cfg.ServiceCIDR) {
		v.add(levelErr, "join-cidr", fmt.Sprintf("join CIDR %s overlaps the service CIDR %s", join, v.cfg.ServiceCIDR),
			"choose a join CIDR that does not overlap pod-cidr/service-cidr, e.g. 100.64.0.0/16")
		ok = false
	}
	for _, n := range v.cfg.AllNodes() {
		if ip := net.ParseIP(n.AdvertiseIP()); ip != nil && joinNet.Contains(ip) {
			v.add(levelErr, "join-cidr", fmt.Sprintf("join CIDR %s contains node %s's address %s", join, n.Name, n.AdvertiseIP()),
				"choose a join CIDR outside your node network")
			ok = false
		}
	}
	if ok {
		v.add(levelOK, "join-cidr", fmt.Sprintf("kube-ovn join CIDR %s does not overlap pod/service CIDRs or node addresses", join), "")
	}
}

// cidrsOverlap reports whether two CIDR blocks overlap. CIDR blocks are
// power-of-2-aligned, so either one fully contains the other or they are
// disjoint — checking each network's base address against the other's range
// is sufficient to detect any overlap.
func cidrsOverlap(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	_, an, errA := net.ParseCIDR(a)
	_, bn, errB := net.ParseCIDR(b)
	if errA != nil || errB != nil {
		return false
	}
	return an.Contains(bn.IP) || bn.Contains(an.IP)
}

// ---- airgap: registry ----

func (v *Validator) registry() {
	reg := strings.TrimRight(v.cfg.Registry, "/")
	host := reg
	if !strings.HasPrefix(host, "http") {
		host = "https://" + host
	}
	client := insecureClient(5 * time.Second)
	resp, err := client.Get(host + "/v2/")
	if err != nil {
		v.add(levelErr, "registry", fmt.Sprintf("registry %s/v2/ unreachable: %v", reg, err),
			"verify the OCI mirror is up and reachable from the bastion")
		return
	}
	resp.Body.Close()
	// 200 or 401 both mean a working registry endpoint.
	if resp.StatusCode == 200 || resp.StatusCode == 401 {
		v.add(levelOK, "registry", fmt.Sprintf("registry %s/v2/ reachable (HTTP %d)", reg, resp.StatusCode), "")
	} else {
		v.add(levelWarn, "registry", fmt.Sprintf("registry %s/v2/ returned HTTP %d", reg, resp.StatusCode), "expected 200 or 401 from a v2 registry")
	}

	// Image presence: check the images this tool will actually pull directly —
	// kube-vip (only if enabled) and pause. (Full kubeadm image-set verification
	// is best-effort and belongs with the on-node `kubeadm config images list`.)
	if v.cfg.KubeVIPEnabled() {
		v.checkImage("kube-vip", "kube-vip", v.cfg.KubeVIP.Version)
	}
	if v.k8s.Major != 0 {
		v.checkImage("pause", "pause", v.k8s.PauseVersion())
	}
	if v.cfg.CNI == model.CNICilium {
		if cv := strings.TrimSpace(v.cfg.CiliumVersion); cv != "" {
			v.checkImage("cilium", "cilium/cilium", cv)
		}
	}
}

// checkImage HEADs the manifest for repo:tag in the mirror.
func (v *Validator) checkImage(label, repo, tag string) {
	if tag == "" {
		return
	}
	reg := strings.TrimRight(v.cfg.Registry, "/")
	host := reg
	if !strings.HasPrefix(host, "http") {
		host = "https://" + host
	}
	url := fmt.Sprintf("%s/v2/%s/manifests/%s", host, repo, tag)
	req, err := http.NewRequest(http.MethodHead, url, nil)
	if err != nil {
		v.add(levelErr, "image:"+label, fmt.Sprintf("%s/%s:%s — invalid registry URL: %v", reg, repo, tag, err), "check the --registry flag")
		return
	}
	req.Header.Set("Accept", "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json")
	resp, err := insecureClient(5 * time.Second).Do(req)
	if err != nil {
		v.add(levelErr, "image:"+label, fmt.Sprintf("%s/%s:%s — request failed: %v", reg, repo, tag, err), "ensure the image is mirrored into the registry")
		return
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		v.add(levelOK, "image:"+label, fmt.Sprintf("%s:%s present", repo, tag), "")
	} else {
		v.add(levelErr, "image:"+label, fmt.Sprintf("%s/%s:%s missing (HTTP %d)", reg, repo, tag, resp.StatusCode),
			fmt.Sprintf("mirror it: skopeo copy docker://<src>/%s:%s docker://%s/%s:%s", repo, tag, reg, repo, tag))
	}
}

// ---- airgap: package mirror ----

func (v *Validator) pkgMirror() {
	pm := strings.TrimSpace(v.cfg.PkgMirror)
	if pm == "" {
		v.add(levelWarn, "pkg-mirror", "no package mirror set; baseline package install may fail in airgap", "pass --pkg-mirror <base URL>")
		return
	}
	url := pm
	if !strings.HasPrefix(url, "http") {
		url = "http://" + url
	}
	resp, err := insecureClient(5 * time.Second).Get(url)
	if err != nil {
		v.add(levelErr, "pkg-mirror", fmt.Sprintf("package mirror %s unreachable: %v", pm, err), "verify the apt/yum mirror is up and reachable")
		return
	}
	resp.Body.Close()
	v.add(levelOK, "pkg-mirror", fmt.Sprintf("package mirror %s reachable (HTTP %d)", pm, resp.StatusCode), "")
}

// ---- DNS split-horizon ----

func (v *Validator) dns() {
	for _, entry := range v.opt.DNS {
		name, wantIP := entry, ""
		if i := strings.IndexByte(entry, '='); i >= 0 {
			name, wantIP = entry[:i], entry[i+1:]
		}
		// bastion-side resolution
		ips, err := net.LookupHost(name)
		if err != nil {
			v.add(levelErr, "dns", fmt.Sprintf("%s does not resolve from the bastion: %v", name, err), "add the record to the bastion-side resolver")
			continue
		}
		if wantIP != "" && !contains(ips, wantIP) {
			v.add(levelErr, "dns", fmt.Sprintf("%s resolves to %v from bastion, expected %s", name, ips, wantIP), "fix the DNS record or the name=ip assertion")
		} else {
			v.add(levelOK, "dns", fmt.Sprintf("%s resolves from bastion to %v", name, ips), "")
		}
		// cluster-side resolution from the bootstrap master (split-horizon).
		if boot, ok := v.cfg.Bootstrap(); ok {
			out, err := v.run.Sudo(boot, fmt.Sprintf("getent hosts %s | awk '{print $1}' | sort -u | paste -sd, -", shellQuote(name)))
			if err != nil {
				v.add(levelWarn, "dns", fmt.Sprintf("%s: could not resolve cluster-side on %s: %v", name, boot.Name, err), "")
			} else if strings.TrimSpace(out.Stdout) == "" {
				v.add(levelErr, "dns", fmt.Sprintf("%s does not resolve cluster-side (on %s)", name, boot.Name), "add the record to the cluster-side resolver (split-horizon)")
			} else {
				v.add(levelOK, "dns", fmt.Sprintf("%s resolves cluster-side to %s", name, strings.TrimSpace(out.Stdout)), "")
			}
		}
	}
}

// ---- DNS that always runs (no --dns needed) ----
//
// Two assertions every cluster needs and that bite during kubeadm if wrong:
//  1. each node resolves its OWN hostname (kubelet registers by it; kubeadm
//     writes it into certs) — a node whose hostname doesn't resolve fails join;
//  2. if the control-plane endpoint is a DNS name (not a bare IP), it must
//     resolve from the bastion (and is checked cluster-side by dns() too).
func (v *Validator) dnsDefault() {
	for _, n := range v.cfg.AllNodes() {
		out, err := v.run.Run(n, `getent hosts "$(hostname)" 2>/dev/null | awk '{print $1}' | sort -u | paste -sd, -`)
		if err != nil {
			continue // ssh problems already reported by perNode
		}
		got := strings.TrimSpace(out.Stdout)
		if got == "" {
			v.add(levelWarn, "dns-hostname", fmt.Sprintf("%s: own hostname does not resolve on the node", n.Name),
				"add the node hostname to /etc/hosts or DNS; kubelet/kubeadm resolve it during join")
		} else {
			v.add(levelOK, "dns-hostname", fmt.Sprintf("%s hostname resolves to %s", n.Name, got), "")
		}
	}
	// control-plane endpoint, only if it's a name rather than an IP
	ep := v.cfg.ControlPlaneEndpoint()
	host := ep
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	if host != "" && !model.IsIP(host) {
		if ips, err := net.LookupHost(host); err != nil {
			v.add(levelErr, "dns-endpoint", fmt.Sprintf("control-plane endpoint %q does not resolve from the bastion: %v", host, err),
				"add the control-plane FQDN to DNS (bastion and cluster-side resolvers)")
		} else {
			v.add(levelOK, "dns-endpoint", fmt.Sprintf("control-plane endpoint %s resolves to %v", host, ips), "")
		}
	}
}

// ---- storage / CSI backend reachability ----
//
// CSI isn't deployed yet at validate time, but the backend it will talk to must be
// reachable from the nodes that mount volumes. Given --csi-backend (+ --csi-endpoint)
// we TCP-probe the backend's well-known port(s) from the bootstrap node. No backend
// configured = nothing to check.
func (v *Validator) storage() {
	be := strings.ToLower(strings.TrimSpace(v.cfg.StorageBackend))
	if be == "" {
		return
	}
	ep := strings.TrimSpace(v.cfg.StorageEndpoint)
	ports, ok := storagePorts(be)
	if !ok {
		v.add(levelWarn, "storage", fmt.Sprintf("unknown storage backend %q; cannot derive a reachability probe", be),
			"use one of: iscsi, nfs, cinder, ceph, trident (or omit --csi-backend)")
		return
	}
	if ep == "" {
		v.add(levelWarn, "storage", fmt.Sprintf("storage backend %q set but no endpoint given; skipping reachability", be),
			"pass --csi-endpoint host[:port] (the storage portal / array / API)")
		return
	}
	boot, ok := v.cfg.Bootstrap()
	if !ok {
		return
	}
	host := ep
	if h, p, err := net.SplitHostPort(ep); err == nil { // explicit host:port overrides the defaults
		host, ports = h, []int{atoi(p)}
	}
	for _, p := range ports {
		probe := fmt.Sprintf("H=%s P=%d timeout 3 bash -c '</dev/tcp/$H/$P' 2>/dev/null && echo OPEN || echo CLOSED", shellQuote(host), p)
		out, err := v.run.Run(boot, probe)
		if err != nil {
			v.add(levelWarn, "storage", fmt.Sprintf("%s->%s:%d probe error: %v", boot.Name, host, p, err), "")
			continue
		}
		if strings.Contains(out.Stdout, "OPEN") {
			v.add(levelOK, "storage", fmt.Sprintf("%s backend %s:%d reachable from %s", be, host, p, boot.Name), "")
		} else {
			v.add(levelErr, "storage", fmt.Sprintf("%s backend %s:%d NOT reachable from %s", be, host, p, boot.Name),
				fmt.Sprintf("open TCP %d from the nodes to the storage backend (firewall/security-group/routes)", p))
		}
	}
}

// storagePorts maps a backend (or driver alias) to the TCP port(s) the nodes must
// reach. Pure + table-driven so it's unit-tested without a network.
func storagePorts(backend string) ([]int, bool) {
	switch backend {
	case "iscsi", "longhorn", "lightbits", "powerstore", "dell-powerstore", "dell":
		return []int{3260}, true // iSCSI portal
	case "nfs", "nfs-csi":
		return []int{2049}, true // NFS
	case "cinder", "openstack":
		return []int{5000, 8776}, true // Keystone + Cinder API
	case "ceph", "rbd", "cephfs":
		return []int{6789, 3300}, true // Ceph mon (v1 + v2)
	case "trident", "netapp", "ontap":
		return []int{443}, true // ONTAP management API
	default:
		return nil, false
	}
}

// ---- per-node ssh probes ----

func (v *Validator) perNode() {
	for _, n := range v.cfg.AllNodes() {
		// reachability
		res, err := v.run.Run(n, "echo ckpctl-ok")
		if err != nil || !strings.Contains(res.Stdout, "ckpctl-ok") {
			v.add(levelErr, "ssh", fmt.Sprintf("%s (%s) unreachable over ssh: %v", n.Name, n.MgmtIP, err),
				"verify ssh user/key, that sshd is up, and the mgmt route is open")
			continue // skip the rest of this node's probes
		}
		// sudo capability — EVERY privileged step ckpctl runs is `sudo bash -c '…'`
		// (see runner.wrapSudo). A restrictive sudoers (command whitelist without a
		// shell, no NOPASSWD, or requiretty) makes the whole deploy fail deep inside
		// baseline — e.g. "user X is not allowed to execute '/usr/bin/bash'", after
		// which nothing gets configured and kubeadm init later dies on a cryptic
		// "/proc/sys/net/ipv4/ip_forward contents are not set to 1". Catch it here,
		// up front, with an actionable message instead of that cascade.
		if _, err := v.run.Sudo(n, "true"); err != nil {
			v.add(levelErr, "sudo", fmt.Sprintf("%s: cannot run privileged commands via sudo (%v)", n.Name, err),
				"the ssh user needs passwordless sudo able to run a shell — add e.g. "+
					"'"+shellQuote(v.cfg.SSHUser)+" ALL=(ALL) NOPASSWD: ALL' to /etc/sudoers.d/ckpctl "+
					"(ckpctl runs every privileged step as `sudo bash -c`; it does not pass a sudo password)")
			continue // nothing else is meaningful without sudo
		}
		// one combined probe to minimise round trips
		probe := `
echo "SWAP=$(swapon --noheadings 2>/dev/null | wc -l)"
echo "CPU=$(nproc 2>/dev/null || echo 0)"
echo "MEM=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
echo "OVERLAY=$(lsmod 2>/dev/null | grep -c '^overlay' || echo 0)"
echo "BRNF=$(lsmod 2>/dev/null | grep -c '^br_netfilter' || echo 0)"
echo "OVS=$(lsmod 2>/dev/null | grep -c '^openvswitch' || echo 0)"
echo "GENEVE=$(lsmod 2>/dev/null | grep -c '^geneve' || echo 0)"
echo "VXLAN=$(lsmod 2>/dev/null | grep -c '^vxlan' || echo 0)"
echo "CONTAINERD=$(command -v containerd >/dev/null 2>&1 && echo yes || echo no)"
echo "SELINUX=$(getenforce 2>/dev/null || echo none)"
echo "TIMESYNC=$( (timedatectl show -p NTPSynchronized --value 2>/dev/null) || echo unknown)"
NTPACT=no; for s in chronyd chrony systemd-timesyncd ntpd ntp; do [ "$(systemctl is-active $s 2>/dev/null)" = active ] && { NTPACT=yes; break; }; done
echo "NTPACTIVE=$NTPACT"
echo "NTPSRC=$(chronyc -n sources 2>/dev/null | grep -cE '^\^[*+]|^=[*+]' || echo 0)"
# Boot mode. /sys/firmware/efi exists only when the kernel booted via UEFI, so
# its presence IS the answer and needs no tooling. Secure Boot is read from the
# efivar rather than mokutil, which is not installed on a minimal image: the
# variable's 5th byte is 1 when enforcing. Both are plain reads, no packages.
echo "BOOTMODE=$([ -d /sys/firmware/efi ] && echo uefi || echo legacy)"
echo "SECUREBOOT=$( (od -An -t u1 -j 4 -N 1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | tr -d ' ') || echo unknown)"
`
		out, err := v.run.Run(n, probe+nicProbe(v.cfg.NetworkInterface, n.AdvertiseIP()))
		if err != nil {
			v.add(levelWarn, "node-probe", fmt.Sprintf("%s: probe failed: %v", n.Name, err), "")
			continue
		}
		kv := parseKV(out.Stdout)
		if kv["SWAP"] != "0" && kv["SWAP"] != "" {
			v.add(levelErr, "swap", fmt.Sprintf("%s has swap enabled", n.Name), "swapoff -a and comment swap in /etc/fstab (baseline does this)")
		} else {
			v.add(levelOK, "swap", fmt.Sprintf("%s swap off", n.Name), "")
		}
		if cpu := atoi(kv["CPU"]); cpu < v.opt.MinCPU {
			v.add(levelErr, "cpu", fmt.Sprintf("%s has %d vCPU (< %d required)", n.Name, cpu, v.opt.MinCPU), "resize the node or lower --min-cpu")
		}
		// The kernel reserves a slice of physical RAM before userspace sees it, so a
		// nominal-4GB VM reports ~3.9GB — allow 5% under the requirement, else every
		// exactly-at-minimum node hard-fails preflight.
		if mem, minMem := atoi(kv["MEM"]), v.opt.MinMemMB-v.opt.MinMemMB/20; mem < minMem {
			v.add(levelErr, "mem", fmt.Sprintf("%s has %d MB RAM (< %d required = %d nominal - 5%% kernel reserve)", n.Name, mem, minMem, v.opt.MinMemMB), "resize the node or lower --min-mem")
		}
		if kv["OVERLAY"] == "0" || kv["BRNF"] == "0" {
			v.add(levelWarn, "modules", fmt.Sprintf("%s missing kernel modules (overlay/br_netfilter not loaded)", n.Name), "baseline loads them; ensure they are available in the kernel")
		}
		if v.cfg.CNI == model.CNIKubeOVN {
			tunnel := strings.ToLower(strings.TrimSpace(v.cfg.OVNTunnelType))
			if tunnel == "" {
				tunnel = "geneve"
			}
			tunnelLoaded := kv["GENEVE"] != "0"
			if tunnel == "vxlan" {
				tunnelLoaded = kv["VXLAN"] != "0"
			}
			if kv["OVS"] == "0" || !tunnelLoaded {
				v.add(levelWarn, "modules", fmt.Sprintf("%s missing kube-ovn kernel modules (openvswitch/%s not loaded)", n.Name, tunnel),
					"the kube-ovn CNI phase loads these; ensure they are available in the kernel (modprobe openvswitch "+tunnel+")")
			}
		}
		if kv["CONTAINERD"] != "yes" {
			v.add(levelWarn, "containerd", fmt.Sprintf("%s has no containerd yet", n.Name), "baseline installs/configures it from the mirror")
		}
		// SELinux: supported modes are Permissive/Disabled. Enforcing is only a WARN
		// because the RHEL baseline phase itself sets Permissive (setenforce 0 +
		// persists SELINUX=permissive in /etc/selinux/config) before anything runs.
		switch strings.ToLower(strings.TrimSpace(kv["SELINUX"])) {
		case "enforcing":
			v.add(levelWarn, "selinux", fmt.Sprintf("%s SELinux is Enforcing — the baseline phase will set it Permissive (supported: Permissive/Disabled)", n.Name),
				"nothing to do; to pre-set it yourself: sudo setenforce 0 && sudo sed -i 's/^SELINUX=enforcing/SELINUX=permissive/' /etc/selinux/config")
		case "permissive", "disabled":
			v.add(levelOK, "selinux", fmt.Sprintf("%s SELinux %s", n.Name, strings.ToLower(strings.TrimSpace(kv["SELINUX"]))), "")
		}
		v.nicSpeed(n, kv)
		v.bootMode(n, kv)
		v.timeSync(n, kv)
	}
}

// timeSync gates NTP: an unsynchronised clock FAILS (etcd, kubelet TLS, and serving
// certs are all time-sensitive — a skewed node silently breaks the control plane).
// A node whose time-sync state can't be read (minimal image without timedatectl)
// degrades to a warning rather than blocking. Also reports the active sync service
// and how many NTP sources are locked, so "synced but no upstream" is visible.
// nicProbe reads the cluster NIC's operational state and negotiated speed from
// sysfs. sysfs, not ethtool: ethtool is not installed on a minimal RHEL or
// Ubuntu image, and a missing binary would read as a missing NIC.
//
// iface may be empty — the prereq form's network_interface is optional — in
// which case the NIC is derived from the node's own advertise address.
//
// It used to ask `ip route get 1.1.1.1`, which answers a different question:
// that is the DEFAULT route, i.e. the Internet-facing NIC. On any node with a
// separate management VLAN — which the model explicitly supports via NodeIP —
// that is the wrong link, so --min-nic-speed happily measured a NIC the cluster
// never uses. And on an airgapped node with no default route it resolves to
// nothing at all, so the check silently did not run on precisely the
// installations this tool exists for.
//
// Matching the advertise IP to its interface is the same airgap-safe pattern
// deploy/kubevip.go already uses to place the VIP, and for the same reason: the
// cluster NIC is the one carrying the address the cluster is told to use.
func nicProbe(iface, nodeIP string) string {
	// `ip -o addr show`, not `-4`: the model accepts an IPv6 advertise address
	// and validate says so, so scanning only IPv4 found nothing on an IPv6 node.
	// It then fell through to the route lookup — and the route to a node's OWN
	// address is via lo, so validate reported the loopback device with an unknown
	// speed and called it the cluster NIC. Found in review.
	//
	// `show to "$NODEIP"` hands the matching to iproute2 rather than comparing
	// text here. Two earlier attempts got that comparison wrong: a regex, where
	// every dot in an IPv4 address is a wildcard so 10.0.0.5 also matched
	// 10x0y0z5; then an exact string compare, which is right for IPv4 and wrong
	// for IPv6, because one address has many spellings — a config saying
	// fd00:0:0:0:0:0:0:5 never equals the fd00::5 that `ip` prints. Whatever
	// spells it, iproute2 parses both sides into an address and compares those.
	// It also removes the last reason to walk the whole list. Found in review.
	sel := `NODEIP=` + shellQuote(strings.TrimSpace(nodeIP)) + `
IF=$(ip -o addr show to "$NODEIP" 2>/dev/null | awk 'NR==1{print $2; exit}')
if [ -z "$IF" ]; then
  IF=$(ip route get "$NODEIP" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
fi
# A device with a parent prints as "vlan100@bond0"; the parent is display only
# and is not part of the name in sysfs. Stripped HERE, on what ip printed, and
# nowhere else -- see the note below.
IF=${IF%%@*}
# lo is never the cluster NIC. Reporting it would give a confident answer that
# is certainly wrong; "could not determine" sends the operator to the flag.
[ "$IF" = "lo" ] && IF=""`
	if strings.TrimSpace(iface) != "" {
		sel = "IF=" + shellQuote(strings.TrimSpace(iface))
	}
	// The "@parent" strip above applies ONLY to what `ip` printed.
	//
	// `ip` renders a device with a parent as "vlan100@bond0", and the parent is
	// display only — sysfs knows it as "vlan100" — so an auto-detected name had
	// to be trimmed or both sysfs reads missed and a good VLAN NIC came back as
	// "has no NIC".
	//
	// An earlier version trimmed a CONFIGURED name too, reasoning that
	// "vlan100@bond0" is what people copy out of `ip link`. That was worse than
	// the bug it extended: deploy passes the configured string through UNCHANGED
	// — into Calico's autodetect, and inherited by kube-vip — so validate would
	// probe vlan100, report the NIC healthy, and the deploy would then fail to
	// find vlan100@bond0. A check that green-lights a configuration the next step
	// cannot use is worse than no check at all. Reported in review. A name the
	// operator wrote is now checked exactly as written, because that is the
	// string deploy will use.
	//
	// Every expansion below is quoted. Unquoted, a name containing whitespace or
	// a glob character — `--network-interface '*'` being the honest example —
	// is expanded by the shell, which reads several interfaces at once and can
	// pass the existence check instead of reporting the NIC as missing. Found in
	// review.
	return "\n" + sel + `
echo "NIC=${IF:-unknown}"
echo "NICSTATE=$(cat "/sys/class/net/$IF/operstate" 2>/dev/null || echo missing)"
echo "NICSPEED=$(cat "/sys/class/net/$IF/speed" 2>/dev/null || echo unknown)"
`
}

// nicSpeed reports the cluster NIC's negotiated link speed, and fails only when
// the operator has said what they expect (--min-nic-speed).
//
// Why this is worth a check: a 1G link where 10G was assumed does not fail the
// install. It produces a cluster that works and is slow — slow image pulls, slow
// storage replication, timeouts under load — and the cause is invisible from
// inside Kubernetes. It is diagnosed, if at all, weeks later.
//
// A speed of -1 is normal and not a fault: virtual NICs, bonds and some SR-IOV
// VFs report it because there is no negotiated PHY to report. Never fail on it.
func (v *Validator) nicSpeed(n model.Node, kv map[string]string) {
	iface := kv["NIC"]
	if iface == "" || iface == "unknown" {
		v.add(levelWarn, "nic", fmt.Sprintf("%s: could not determine the cluster NIC", n.Name),
			"set network_interface in the prereq form (or --network-interface) to name it explicitly")
		return
	}
	if kv["NICSTATE"] == "missing" {
		v.add(levelErr, "nic", fmt.Sprintf("%s has no NIC %q", n.Name, iface),
			"name a NIC that exists on this node, or drop network_interface to auto-detect")
		return
	}
	// "unknown" is sysfs's answer for a NIC that cannot report state, not a
	// down link, so it is not treated as one.
	st := strings.TrimSpace(kv["NICSTATE"])
	up := st == "up" || st == "unknown"
	if !up {
		v.add(levelWarn, "nic", fmt.Sprintf("%s NIC %s is %s, not up", n.Name, iface, st),
			"check the cable and the switch port — any speed reported below was read from a link that is not up")
	}

	raw := strings.TrimSpace(kv["NICSPEED"])
	speed := atoi(raw)
	switch {
	case raw == "" || raw == "unknown" || speed <= 0:
		// -1 or unreadable: a virtual NIC with no PHY. Say so and move on.
		if up {
			v.add(levelOK, "nic", fmt.Sprintf("%s NIC %s up (no link speed reported — virtual or bonded)", n.Name, iface), "")
		}
	case v.opt.MinNICSpeedMbps > 0 && speed < v.opt.MinNICSpeedMbps:
		// Still enforced on a down link: a NIC that trains below spec is a
		// finding whether or not it happens to be up at this instant.
		v.add(levelErr, "nic", fmt.Sprintf("%s NIC %s negotiated %d Mb/s (< %d required)", n.Name, iface, speed, v.opt.MinNICSpeedMbps),
			"check the cable, the switch port and its auto-negotiation — a link that trains below spec is usually cabling, not the NIC")
	default:
		// Only when the link is actually up. This used to be unconditional, so a
		// down NIC produced a WARN saying it was down followed immediately by an
		// OK saying it was "up at 1000 Mb/s" — contradicting each other and
		// inflating the OK count that the summary line reports. Found in review.
		if up {
			v.add(levelOK, "nic", fmt.Sprintf("%s NIC %s up at %d Mb/s", n.Name, iface, speed), "")
		}
	}
}

// bootMode reports UEFI vs legacy boot, and warns when Secure Boot is enforcing.
//
// Boot mode itself is informational — CKP installs fine either way — but it
// belongs in the pre-flight record, because it is the kind of thing nobody can
// answer later without walking to the machine.
//
// Secure Boot enforcing means the kernel refuses to load out-of-tree modules
// that are not signed by a key the firmware trusts. Warn, never fail: whether
// anything on this node actually needs such a module is not knowable from here.
// secureBootFix says what Secure Boot enforcing does, and does NOT blame the CNI.
//
// This warning has now been wrong twice, in opposite directions.
//
// It first said "kube-ovn needs openvswitch and geneve" whatever was configured,
// so a Calico install got an irrelevant warning about a CNI it was not using and
// a Kube-OVN install on vxlan or stt was sent to check the wrong module. That was
// fixed by naming the modules per CNI — and the fix was built on a premise that
// is simply false.
//
// None of it holds. openvswitch, vxlan, geneve and ipip are IN-TREE modules: they
// ship inside the distribution's own kernel package, signed with the distribution
// key, and they load under Secure Boot exactly as they do without it. Cilium's
// eBPF is not a kernel module at all, so module signature enforcement has no
// bearing on it. So the text told operators to consider disabling Secure Boot to
// fix a problem their CNI was never going to have — advice to weaken a security
// control, given for no reason. Reported in review, and correct.
//
// What Secure Boot does block is an out-of-tree module built on the machine and
// signed by nobody: GPU drivers above all, which matters here because the GPU
// nodes are the ones this product exists to run, plus vendor NIC and storage
// drivers and anything else installed through DKMS. That is worth one line in a
// pre-flight record. It is not worth naming a CNI, so the switch on CNI is gone
// rather than kept and reworded — four branches, each carrying the same wrong
// premise in different words, is four places for it to survive a fix.
func (v *Validator) secureBootFix() string {
	const base = "the kernel will refuse any out-of-tree module that is not signed by a key this " +
		"firmware trusts — locally built GPU, NIC or storage drivers, and anything installed " +
		"through DKMS. "
	const tail = "If this node needs an unsigned module, sign it for this kernel or turn Secure " +
		"Boot off in firmware before deploying; otherwise leave Secure Boot on"

	// The ONE case where this cluster's own network really is at risk, and it is
	// not the one the original version of this check named.
	//
	// stt is Stateless Transport Tunneling. Unlike openvswitch, vxlan, geneve and
	// ipip it is NOT in the mainline kernel — it ships with Open vSwitch as an
	// out-of-tree module — and phaseKubeOVN modprobes the configured tunnel on
	// every node. So `--cni kubeovn --ovn-tunnel-type stt` under Secure Boot is a
	// module that genuinely will not load, and the CNI genuinely does not come
	// up. Reported in review, against the blanket "the CNI is unaffected" this
	// function had just been corrected to say.
	if v.cfg.CNI == model.CNIKubeOVN {
		// Lowercased, exactly as cniKubeOVN does before it modprobes the module.
		// ApplyDefaults fills an empty tunnel in but does NOT normalise case, so
		// `--ovn-tunnel-type STT` reached here as "STT", missed an exact compare,
		// and the node was told its CNI was unaffected while deploy went on to
		// load stt on it. Matching what deploy actually does is the only way this
		// check can be right. Reported in review.
		tunnel := strings.ToLower(strings.TrimSpace(v.cfg.OVNTunnelType))
		if tunnel == "" {
			tunnel = model.DefaultOVNTunnelType
		}
		if tunnel == "stt" {
			return base + "This cluster is configured for kube-ovn with the stt tunnel, and stt is " +
				"the one network module here that is NOT in the distribution kernel — it ships " +
				"with Open vSwitch as an out-of-tree module and is loaded on every node, so " +
				"unsigned it will not load and the CNI will not come up. Either sign it, switch " +
				"to --ovn-tunnel-type geneve or vxlan, which are in-tree, or turn Secure Boot off"
		}
	}
	return base + "The CNI in use here is unaffected: openvswitch, vxlan, geneve and ipip ship in " +
		"the distribution's own kernel and are signed with it, and cilium's eBPF is not a module. " +
		tail
}

func (v *Validator) bootMode(n model.Node, kv map[string]string) {
	mode := strings.TrimSpace(kv["BOOTMODE"])
	if mode != "uefi" && mode != "legacy" {
		return // probe predates this check, or the read failed; say nothing
	}
	switch strings.TrimSpace(kv["SECUREBOOT"]) {
	case "1":
		v.add(levelWarn, "boot", fmt.Sprintf("%s boots %s with Secure Boot ENFORCING", n.Name, mode),
			v.secureBootFix())
	case "0":
		v.add(levelOK, "boot", fmt.Sprintf("%s boots %s, Secure Boot off", n.Name, mode), "")
	default:
		v.add(levelOK, "boot", fmt.Sprintf("%s boots %s", n.Name, mode), "")
	}
}

func (v *Validator) timeSync(n model.Node, kv map[string]string) {
	sync, active, srcs := kv["TIMESYNC"], kv["NTPACTIVE"], atoi(kv["NTPSRC"])
	switch sync {
	case "yes":
		extra := ""
		if srcs > 0 {
			extra = fmt.Sprintf(" (%d source(s) locked)", srcs)
		}
		v.add(levelOK, "time-sync", fmt.Sprintf("%s clock NTP-synchronised%s", n.Name, extra), "")
	case "no":
		if active == "yes" {
			v.add(levelErr, "time-sync", fmt.Sprintf("%s time service is running but the clock is NOT synchronised (no NTP source reachable)", n.Name),
				"open egress to your NTP server(s) (UDP/123) and wait for sync; etcd/TLS require accurate time")
		} else {
			v.add(levelErr, "time-sync", fmt.Sprintf("%s has no active time-sync service and the clock is unsynchronised", n.Name),
				"enable chrony or systemd-timesyncd and point it at a reachable NTP server; etcd/TLS require accurate time")
		}
	default: // unknown — couldn't read state
		if active == "yes" {
			v.add(levelWarn, "time-sync", fmt.Sprintf("%s: time service active but sync state unreadable (no timedatectl)", n.Name),
				"confirm the clock is NTP-synchronised before deploying")
		} else {
			v.add(levelWarn, "time-sync", fmt.Sprintf("%s: could not determine time-sync state and no known service is active", n.Name),
				"enable chrony/systemd-timesyncd; etcd is time-sensitive")
		}
	}
}

// kubeVIPIface guards the ONE place a same-NIC-name-on-every-node assumption can
// enter: an operator-pinned --kube-vip-interface is applied verbatim to every
// master. Default (unset) needs no check — kube-vip auto-detects the NIC per
// master from its advertise IP, and Kube-OVN autodetects too, so differing NIC
// names across nodes are fine.
func (v *Validator) kubeVIPIface() {
	iface := strings.TrimSpace(v.cfg.KubeVIP.Interface)
	if iface == "" {
		return
	}
	for _, m := range v.cfg.Masters {
		out, err := v.run.Run(m, fmt.Sprintf(`ip -o link show dev %s >/dev/null 2>&1 && echo present || echo absent`, shellQuote(iface)))
		if err != nil {
			continue // unreachable already reported by perNode
		}
		if strings.Contains(out.Stdout, "absent") {
			v.add(levelErr, "kube-vip-iface", fmt.Sprintf("%s has no NIC %q (--kube-vip-interface pins one name on EVERY master)", m.Name, iface),
				"drop --kube-vip-interface to let kube-vip auto-detect per master, or pin a NIC name that exists on all masters")
		} else {
			v.add(levelOK, "kube-vip-iface", fmt.Sprintf("%s: pinned VIP NIC %q present", m.Name, iface), "")
		}
	}
}

// ---- KubeVirt hardware-virtualization ----
//
// KubeVirt needs /dev/kvm (or a CPU exposing vmx/svm) to run VMs at reasonable
// speed. Its absence is never fatal — KubeVirt falls back to software
// emulation — so this only WARNs, never FAILs.

// hasVirt reports whether node n exposes /dev/kvm or a vmx/svm CPU flag.
func hasVirt(run *runner.Runner, n model.Node) bool {
	out, err := run.Run(n, `[ -e /dev/kvm ] && echo yes || (grep -Eq 'vmx|svm' /proc/cpuinfo 2>/dev/null && echo yes || echo no)`)
	return err == nil && strings.Contains(out.Stdout, "yes")
}

// HasHardwareVirt reports whether at least one node in cfg supports hardware
// virtualization. Exported so the deploy/addon pipeline can decide KubeVirt's
// useEmulation toggle independent of whether the full validate report ran.
func HasHardwareVirt(cfg *model.Config, run *runner.Runner) bool {
	for _, n := range cfg.AllNodes() {
		if hasVirt(run, n) {
			return true
		}
	}
	return false
}

func (v *Validator) virtualization() {
	if !contains(v.cfg.Addons, "kubevirt") {
		return
	}
	any := false
	for _, n := range v.cfg.AllNodes() {
		if hasVirt(v.run, n) {
			any = true
			v.add(levelOK, "kvm", fmt.Sprintf("%s supports hardware virtualization (/dev/kvm or vmx/svm)", n.Name), "")
		} else {
			v.add(levelWarn, "kvm", fmt.Sprintf("%s has no hardware virtualization (/dev/kvm, vmx/svm)", n.Name),
				"KubeVirt will fall back to software emulation on this node — slow, not for production")
		}
	}
	if !any {
		v.add(levelWarn, "kvm", "no node supports hardware virtualization; KubeVirt will run under software emulation (useEmulation=true) — NOT recommended for production",
			"use nodes/instance types with nested virtualization enabled (vmx/svm exposed) for production KubeVirt")
	}
}

// ---- Rook-Ceph raw-disk availability ----
//
// Rook needs at least one empty, unpartitioned, unmounted disk somewhere in
// the cluster to create an OSD. Per-node absence only WARNs (that node simply
// won't host an OSD); cluster-wide absence FAILs, since rook-ceph was
// explicitly requested and would otherwise silently deploy with zero storage.
func (v *Validator) rookDevices() {
	if !contains(v.cfg.Addons, "rook-ceph") {
		return
	}
	any := false
	for _, n := range v.cfg.AllNodes() {
		out, err := v.run.Run(n, `lsblk -dnro NAME,TYPE,FSTYPE,MOUNTPOINT 2>/dev/null | awk '$2=="disk" && $3=="" && $4==""{print $1}'`)
		if err != nil {
			v.add(levelWarn, "rook-disk", fmt.Sprintf("%s: could not enumerate block devices: %v", n.Name, err), "")
			continue
		}
		disks := strings.Fields(out.Stdout)
		if len(disks) > 0 {
			any = true
			v.add(levelOK, "rook-disk", fmt.Sprintf("%s has %d empty raw disk(s) available for Ceph OSDs: %s", n.Name, len(disks), strings.Join(disks, ",")), "")
		} else {
			v.add(levelWarn, "rook-disk", fmt.Sprintf("%s has no empty raw disk for a Ceph OSD", n.Name),
				"attach a raw, unpartitioned, unformatted disk for Rook to consume, or accept this node won't host OSDs")
		}
	}
	if !any {
		v.add(levelErr, "rook-disk", "rook-ceph requested but NO node in the cluster has an empty raw disk for OSDs",
			"attach at least one empty raw disk to a node, or drop rook-ceph from --addons")
	}
}

// ---- inter-node firewall path checks ----
//
// For each (src -> dst, port) we start a short-lived nc listener on dst, then
// probe it from src via /dev/tcp. This validates the actual firewall PATH, not
// just that something is already listening.
func (v *Validator) ports() {
	if v.opt.NoPortCheck {
		v.add(levelSkip, "ports", "inter-node port checks skipped (--no-port-check)", "")
		return
	}
	boot, ok := v.cfg.Bootstrap()
	if !ok {
		return
	}
	// The path check starts an `nc` listener on the bootstrap node, then probes it.
	// Minimal images (RHEL/Rocky cloud) often ship WITHOUT nc — the listener then
	// silently never comes up and every probe reports a FALSE "blocked", which would
	// abort the deploy. Detect a missing nc and skip these checks instead of failing
	// (the real firewall path is exercised by the joins; baseline disables firewalld).
	if out, err := v.run.Run(boot, "command -v nc >/dev/null 2>&1 && echo yes || echo no"); err != nil || !strings.Contains(out.Stdout, "yes") {
		v.add(levelSkip, "ports", fmt.Sprintf("inter-node port path checks skipped: nc not installed on %s", boot.Name),
			"install nmap-ncat on the nodes for firewall-path validation, or pass --no-port-check")
		return
	}
	// secondary masters -> bootstrap
	for _, m := range v.cfg.SecondaryMasters() {
		for _, port := range []int{6443, 2379, 2380, 10250, 10257, 10259} {
			v.portPath(m, boot, port)
		}
	}
	// workers -> bootstrap
	for _, w := range v.cfg.Workers {
		for _, port := range []int{6443, 10250} {
			v.portPath(w, boot, port)
		}
	}
}

func (v *Validator) portPath(src, dst model.Node, port int) {
	// start listener on dst (detached, self-terminating). setsid + closed stdio +
	// `&` so it SURVIVES our ssh session closing — a bare `&` gets SIGHUP'd when the
	// Sudo channel ends, killing the listener before the probe connects, which made
	// every check report a false "blocked".
	listen := fmt.Sprintf("setsid sh -c 'timeout 8 nc -l -p %d >/dev/null 2>&1 || timeout 8 nc -l %d >/dev/null 2>&1' </dev/null >/dev/null 2>&1 &", port, port)
	if _, err := v.run.Sudo(dst, listen); err != nil {
		v.add(levelWarn, "ports", fmt.Sprintf("%s: could not start test listener on %d: %v", dst.Name, port, err), "ensure nc is available on nodes for path checks (or use --no-port-check)")
		return
	}
	// give the listener a moment, then probe from src
	probe := fmt.Sprintf("sleep 1; H=%s P=%d timeout 3 bash -c '</dev/tcp/$H/$P' 2>/dev/null && echo OPEN || echo CLOSED", shellQuote(dst.AdvertiseIP()), port)
	out, err := v.run.Run(src, probe)
	if err != nil {
		v.add(levelWarn, "ports", fmt.Sprintf("%s->%s:%d probe error: %v", src.Name, dst.Name, port, err), "")
		return
	}
	if strings.Contains(out.Stdout, "OPEN") {
		v.add(levelOK, "ports", fmt.Sprintf("%s->%s:%d open", src.Name, dst.Name, port), "")
	} else {
		v.add(levelErr, "ports", fmt.Sprintf("%s->%s:%d blocked", src.Name, dst.Name, port),
			fmt.Sprintf("open TCP %d from %s to %s (mgmt/cluster firewall, F5, security groups)", port, src.Name, dst.Name))
	}
}

// ---- MTU DF-bit ping ----

func (v *Validator) mtu() {
	if v.opt.MTU <= 0 {
		return
	}
	payload := v.opt.MTU - 28 // minus IP(20)+ICMP(8) headers
	nodes := v.cfg.AllNodes()
	if len(nodes) < 2 {
		return
	}
	src := nodes[0]
	for _, dst := range nodes[1:] {
		cmd := fmt.Sprintf("ping -c 2 -M do -s %d %s >/dev/null 2>&1 && echo OK || echo FAIL", payload, shellQuote(dst.AdvertiseIP()))
		out, err := v.run.Run(src, cmd)
		if err != nil || strings.Contains(out.Stdout, "FAIL") {
			v.add(levelErr, "mtu", fmt.Sprintf("%s->%s: DF-bit ping at MTU %d failed", src.Name, dst.Name, v.opt.MTU),
				"lower the MTU or fix the underlay path MTU (jumbo frames / encapsulation overhead)")
		} else {
			v.add(levelOK, "mtu", fmt.Sprintf("%s->%s: MTU %d OK", src.Name, dst.Name, v.opt.MTU), "")
		}
	}
}

// ---- reporting ----

func (v *Validator) add(lvl level, check, msg, fix string) {
	v.findings = append(v.findings, finding{lvl, check, msg, fix})
}

func (v *Validator) report() error {
	var fails, warns int
	fmt.Fprintln(v.log, "=== VALIDATE ===")
	for _, f := range v.findings {
		switch f.lvl {
		case levelErr:
			fails++
		case levelWarn:
			warns++
		}
		fmt.Fprintf(v.log, "  [%-4s] %-14s %s\n", f.lvl, f.check, f.msg)
		// Warnings carry a fix too, and used not to print it. The Secure Boot
		// warning is the case that proves it: on its own, "Secure Boot is
		// enforcing" tells an operator nothing about whether it affects them, and
		// the remedy is the half naming which drivers will refuse to load. Found
		// in review. (This used to say kube-ovn needs two unsigned modules. It
		// does not — see secureBootFix. Reported in review.)
		if f.lvl != levelOK && f.fix != "" {
			fmt.Fprintf(v.log, "         ↳ fix: %s\n", f.fix)
		}
	}
	fmt.Fprintf(v.log, "--- %d ok, %d warn, %d fail ---\n",
		countLevel(v.findings, levelOK), warns, fails)
	if fails > 0 {
		return fmt.Errorf("validation failed: %d error(s) — resolve the items above and re-run", fails)
	}
	return nil
}

// ---- small helpers ----

func insecureClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // airgap mirrors often use self-signed certs
		},
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func parseKV(s string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		if i := strings.IndexByte(line, '='); i >= 0 {
			m[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
		}
	}
	return m
}

func atoi(s string) int {
	n := 0
	for _, r := range strings.TrimSpace(s) {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func countLevel(fs []finding, lvl level) int {
	n := 0
	for _, f := range fs {
		if f.lvl == lvl {
			n++
		}
	}
	return n
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// badCertSAN reports why san is unusable as a kubeadm certSANs entry, or "" if
// it is fine. kubeadm takes bare IPs and DNS names only — anything carrying a
// scheme, port, path or userinfo is rejected at `kubeadm init`.
func badCertSAN(san string) string {
	s := strings.TrimSpace(san)
	switch {
	case s == "":
		return "empty"
	case strings.Contains(s, "://"):
		return "it looks like a URL; drop the scheme"
	case strings.ContainsAny(s, "/?#@ "):
		return "it contains a path, query, userinfo or space"
	}
	if net.ParseIP(s) != nil {
		return "" // bare IP, valid
	}
	// Reject host:port early: the colon makes it neither an IP nor a DNS name.
	if strings.Contains(s, ":") {
		return "it contains a port or is a malformed address; use the host only"
	}
	// DNS name: labels of [A-Za-z0-9-], not starting/ending with '-', <=63 each.
	if len(s) > 253 {
		return "it is longer than 253 characters"
	}
	for _, label := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if label == "" || len(label) > 63 {
			return "it has an empty or over-long DNS label"
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "a DNS label may not start or end with '-'"
		}
		for _, r := range label {
			if !(r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
				return "it contains a character that is not valid in a DNS name"
			}
		}
	}
	return ""
}
