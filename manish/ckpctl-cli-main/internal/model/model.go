// Package model holds the inventory and cluster configuration that drives
// validate / deploy / info. It is pure data plus light normalization helpers;
// it has no dependency on ssh, the runner, or any phase logic.
package model

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// Role identifies what a node does in the cluster.
type Role string

const (
	RoleMaster Role = "master"
	RoleWorker Role = "worker"
)

// Node is a single machine in the inventory.
//
// MgmtIP is the address ckpctl SSHes to (the management VLAN). NodeIP is the
// address Kubernetes advertises on (the cluster VLAN). On flat networks they
// are equal; on VLAN-separated networks they differ and the
// VIP must live on the same L2 segment as the NodeIPs, not the MgmtIPs.
type Node struct {
	Name   string `json:"name"`
	MgmtIP string `json:"mgmt_ip"`
	NodeIP string `json:"node_ip,omitempty"` // advertise IP; defaults to MgmtIP
	Role   Role   `json:"role"`
}

// AdvertiseIP returns the cluster-VLAN address (NodeIP) or falls back to MgmtIP.
func (n Node) AdvertiseIP() string {
	if strings.TrimSpace(n.NodeIP) != "" {
		return n.NodeIP
	}
	return n.MgmtIP
}

// KubeVIP configures the control-plane virtual IP daemon (kube-vip static pod).
//
// See internal/deploy/kubevip.go for how these fields map to the generated
// static-pod manifest and the super-admin.conf bootstrap sequence.
type KubeVIP struct {
	// Enabled controls whether the kube-vip static pod is installed on masters.
	// nil means "auto": enabled when there is a VIP and more than one master.
	// Use a pointer so an explicit "enabled": false in JSON is distinguishable
	// from the field being absent.
	Enabled *bool `json:"enabled,omitempty"`

	// Version of the kube-vip image, e.g. "v1.1.1". Empty => auto-selected from
	// the Kubernetes version (k8s minor >= 34 -> v1.1.1, else v0.6.2).
	Version string `json:"version,omitempty"`

	// Image is the full image reference (without tag) for kube-vip. Empty =>
	// "<registry>/kube-vip". The generated manifest's ghcr.io/kube-vip path is
	// rewritten to the directory of this reference so it pulls from the mirror.
	Image string `json:"image,omitempty"`

	// Interface is the NIC kube-vip binds the VIP to. Empty => auto-detect from
	// each master's advertise IP at runtime (airgap-safe; lands on cluster VLAN).
	Interface string `json:"interface,omitempty"`

	// Mode is "arp" (layer-2, default) or "bgp".
	Mode string `json:"mode,omitempty"`

	// Services additionally advertises Service type=LoadBalancer IPs via kube-vip.
	// Default false in ckpctl because MetalLB is the dedicated service LB; set
	// true only when running kube-vip standalone without MetalLB.
	Services bool `json:"services,omitempty"`

	// LeaderElection enables leader election among masters. Default true.
	// Pointer to distinguish explicit false from absent.
	LeaderElection *bool `json:"leader_election,omitempty"`
}

// Config is the full deployment description.
type Config struct {
	// Inventory
	Masters []Node `json:"masters"`
	Workers []Node `json:"workers"`
	VIP     string `json:"vip,omitempty"`

	// ScheduleOnMaster removes the control-plane NoSchedule taint so workloads run
	// on the master(s). Auto-enabled for a single-node cluster (1 master, 0 workers,
	// the all-in-one case) since otherwise CoreDNS/workloads stay Pending.
	ScheduleOnMaster bool `json:"schedule_on_master,omitempty"`

	// APIServerCertSANs are EXTRA Subject Alternative Names to bake into the
	// kube-apiserver serving certificate, on top of the ones kubeadm always adds
	// (the node names, the service IP, each master's advertise IP and the
	// controlPlaneEndpoint/VIP).
	//
	// Set this when the API will be reached over a name or address that is not
	// the VIP — typically a public DNS record in front of a cloud load balancer.
	// Without a matching SAN, TLS verification fails and every client has to fall
	// back to --insecure-skip-tls-verify.
	//
	// This renders into ClusterConfiguration.apiServer.certSANs, so kubeadm stores
	// it in the kubeadm-config ConfigMap and **upgrades preserve it**. Adding a SAN
	// after the fact is a manual per-master certificate regeneration, so it is much
	// cheaper to get right at install time.
	//
	// Entries may be DNS names or IP addresses. Order is irrelevant.
	APIServerCertSANs []string `json:"apiserver_cert_sans,omitempty"`

	// Cluster
	K8sVersion  string `json:"k8s_version"`
	Registry    string `json:"registry"`   // OCI registry mirror, e.g. registry.local:5000
	PkgMirror   string `json:"pkg_mirror"` // apt/yum mirror base URL
	PodCIDR     string `json:"pod_cidr,omitempty"`
	ServiceCIDR string `json:"service_cidr,omitempty"`

	// Hardening selects the security profile applied at deploy:
	//   "baseline" (default) — the light-touch CKP defaults (profiling off, audit
	//     log, protectKernelDefaults);
	//   "cis" — the full CIS-aligned control set: tightened apiserver/cm/scheduler
	//     /kubelet flags PLUS the node-level file perms/ownership (etcd dir, pki
	//     crts, kubelet config, kubeadm.conf) that k8s-ansible's k8s_hardening does.
	Hardening string `json:"hardening,omitempty"`

	// OS is the node operating-system family: "ubuntu" (.deb, default) or "rhel"
	// (RedHat/Rocky, .rpm). It selects the per-OS BYOH bundle and the on-node
	// install path (apt/dpkg vs dnf/yum). Operator aliases (rocky/redhat) are
	// normalized to "rhel" in ApplyDefaults. The cluster is assumed homogeneous.
	OS string `json:"os,omitempty"`

	// Online switches baseline/cni to standard upstream sources (pkgs.k8s.io,
	// Docker's containerd repo, registry.k8s.io, public CNI manifests) instead of
	// the airgap mirror. It does NOT use the CKP BYOH bundle path.
	Online bool `json:"online,omitempty"`

	// BYOH selects the real CKP distribution path: pull the signed BYOH bundle
	// with imgpkg, GPG-verify the debs (Maintainer=Coredge.io), install containerd
	// from the bundle's containerd.tar and the bundle's kube debs, and pull all
	// container images from the CKP registry (imageRepository=<registry>).
	// Takes precedence over Online for the baseline phase.
	BYOH bool `json:"byoh,omitempty"`

	// BYOHImage is the bundle repository name under <registry>, e.g.
	// "byoh-bundle-ubuntu_20.04.1_x86-64_k8s". BYOHTag is an optional suffix
	// appended after "v<k8s-version>" (usually empty).
	BYOHImage string `json:"byoh_image,omitempty"`
	BYOHTag   string `json:"byoh_tag,omitempty"`

	// BYOHImgpkg / BYOHGPGKey are LOCAL paths (on the bastion) to the imgpkg
	// binary (linux, node arch) and the coredge public GPG key; ckpctl uploads
	// them to each node before pulling/verifying the bundle.
	BYOHImgpkg string `json:"-"`
	BYOHGPGKey string `json:"-"`

	// RegUser/RegPass authenticate to the image/bundle registry (empty =
	// anonymous, which works for the public docker.io/coredgeio).
	RegUser string `json:"reg_user,omitempty"`
	RegPass string `json:"reg_pass,omitempty"`

	// Registry TLS posture for a local/airgap registry. RegistryPlain uses http
	// (e.g. registry:2 on :5000); RegistryInsecure skips TLS verification
	// (self-signed); RegistryCA is a PEM CA file path to trust. These configure
	// both the bastion's native bundle pull and the nodes' containerd.
	RegistryPlain    bool   `json:"registry_plain,omitempty"`
	RegistryInsecure bool   `json:"registry_insecure,omitempty"`
	RegistryCA       string `json:"registry_ca,omitempty"`

	// RegistryName, when set, is a DNS alias for the local/airgap registry (e.g.
	// registry.ckp.local) that ckpctl uses in every NODE-facing reference —
	// containerd certs.d, helm OCI, image redirects — in place of a bare IP:port,
	// so the registry is not IP-coupled. Nodes resolve it via an /etc/hosts entry
	// ckpctl writes mapping the name to RegistryNodeIP (defaults to the bootstrap
	// master, where a self-hosted registry lives). TLS stays optional: plain-http
	// by default, or supply --registry-ca for a self-signed cert whose SAN is this
	// name. Set --registry to "<name>:<port>" and pass --registry-name to enable.
	RegistryName   string `json:"registry_name,omitempty"`
	RegistryNodeIP string `json:"registry_node_ip,omitempty"`

	// SelfHostedRegistry means the local registry (--registry) lives ON a cluster
	// node rather than a separate pre-seeded infra host, so ckpctl stands up and
	// seeds the registry + package repo on that node before installing — the node
	// is its own offline seed. Auto-detected (the registry host is a cluster node).
	SelfHostedRegistry bool `json:"-"`

	// Offline OS packages: AptRepo is a local flat apt repository URL (served from
	// the offline bundle, e.g. http://10.20.1.4:8080/); when set, baseline adds it
	// as an apt source and installs AptPackages (socat/conntrack + any addon
	// packages). apt resolves the dependency closure from the local repo.
	AptRepo     string   `json:"apt_repo,omitempty"`
	AptPackages []string `json:"apt_packages,omitempty"`

	// CNI (roadmap item 1 — minimal placeholder for the cni phase here)
	CNI                 string `json:"cni,omitempty"` // "cilium" | "calico" | "kubeovn" | "none"
	CiliumVersion       string `json:"cilium_version,omitempty"`
	CalicoVersion       string `json:"calico_version,omitempty"`       // tigera-operator/Calico version, e.g. v3.29.1
	CalicoEncapsulation string `json:"calico_encapsulation,omitempty"` // VXLAN (Azure-safe default) | VXLANCrossSubnet | IPIP | IPIPCrossSubnet | None

	// CalicoMTU overrides the Calico veth/tunnel MTU. 0 => let Calico auto-detect
	// (node MTU minus encapsulation overhead). Mirrors k8s-ansible's `mtu` var; only
	// emitted into the Installation CR when > 0.
	CalicoMTU int `json:"calico_mtu,omitempty"`

	// NetworkInterface is the host NIC the cluster networks bind to. Like
	// k8s-ansible's single `network_interface` var it drives BOTH: (a) Calico's
	// nodeAddressAutodetectionV4 (interface=<name>; empty => firstFound) and
	// (b) the kube-vip VIP NIC (KubeVIP.Interface inherits it when unset). Empty =>
	// auto-detect. Set it on multi-NIC nodes so Calico/kube-vip pick the right link.
	NetworkInterface string `json:"network_interface,omitempty"`

	// Kube-OVN (selected_cni=kubeovn): an OVN/OVS SDN CNI offered as a Calico
	// replacement. JoinCIDR is the node<->pod join subnet and must NOT overlap the
	// pod CIDR, service CIDR, or any node subnet. OVNTunnelType is the overlay type.
	KubeOVNVersion string `json:"kube_ovn_version,omitempty"` // e.g. v1.15.17
	JoinCIDR       string `json:"join_cidr,omitempty"`
	OVNTunnelType  string `json:"ovn_tunnel_type,omitempty"` // geneve (default) | vxlan | stt

	// Addons
	KubeVIP KubeVIP `json:"kube_vip,omitempty"`

	// NoMetricsServer opts out of metrics-server (installed by default post-
	// deploy — see cmd/ckpctl installAddonsPostDeploy — so kubectl top/HPA
	// work out of the box). Also read by the self-hosted-registry deploy
	// path (internal/deploy/stores.go's seedNodeRegistry) to decide whether
	// to mirror the chart+image into the node's own registry — without this
	// field that path had no way to know the operator's intent at all and
	// silently never carried metrics-server, regardless of --no-metrics-server.
	NoMetricsServer bool `json:"no_metrics_server,omitempty"`

	// SSH / access
	SSHUser string `json:"ssh_user,omitempty"`
	SSHKey  string `json:"ssh_key,omitempty"`

	// SSHPassword bootstraps password auth: ckpctl connects once with the password,
	// installs a generated key on the node, then uses key auth for everything else.
	// Never persisted (it is supplied at runtime via flag/env/prompt, not the form).
	SSHPassword string `json:"-"`

	// Addons lists catalog add-on ids to install right after the cluster comes up
	// (deploy --addons metallb,longhorn,monitoring, or an `addons:` list / enabled
	// components in the prereq form). Each installs the same way `ckpctl addon
	// install <name>` would; add-ons needing backend creds still take --values.
	Addons []string `json:"addons,omitempty"`

	// AddonValues maps an add-on id from Addons to a local values.yaml merged
	// after its catalog defaults (deploy --addon-values metallb=/tmp/m.yaml,...)
	// — the same semantics as `ckpctl addon install <name> --values <file>`.
	AddonValues map[string]string `json:"addon_values,omitempty"`

	// DNS assertions for validate (name=ip or FQDN), populated from --dns.
	DNS []string `json:"dns,omitempty"`

	// StorageBackend / StorageEndpoint drive the pre-deploy CSI/storage
	// reachability check (and are consumed by the CSI add-on catalog). Backend is
	// one of iscsi|nfs|cinder|ceph|trident (or a driver alias); Endpoint is the
	// portal/array/API as host or host:port. Empty backend = no storage probe.
	StorageBackend  string `json:"storage_backend,omitempty"`
	StorageEndpoint string `json:"storage_endpoint,omitempty"`

	// Operational toggles (not usually persisted in ckp.json; set via flags).
	DryRun bool `json:"-"`
}

// Defaults applied when fields are empty.
const (
	DefaultPodCIDR     = "10.244.0.0/16"
	DefaultServiceCIDR = "10.96.0.0/12"

	// Hardening profiles (Config.Hardening).
	HardeningBaseline    = "baseline"
	HardeningCIS         = "cis"
	DefaultSSHUser       = "ubuntu"
	DefaultKubeVIPMode   = "arp"
	APIServerPort        = 6443
	DefaultCalicoVersion = "v3.30.6" // chart+images both present in the Coredge registry (cdc/coredgehelm tigera-operator + cdc/coredgeio calico-*); operator v1.38.11
	DefaultCalicoEncap   = "VXLAN"   // IPIP is blocked on Azure VNets; VXLAN works everywhere
	// DefaultHelmVersion: CVE-2026-50163 (oras-go v2 hardlink tar escape,
	// GHSA-fxhp-mv3v-67qp) is FIXED upstream in oras-go v2.6.2 (2026-07-10); no
	// official helm release vendors it yet, so our vendored helm build bumps the
	// module itself (hack/build-vendored-binaries.sh). The finding was
	// not-affected anyway — helm never links the vulnerable content/file
	// extractor (see docs/vendored-binaries.md + the VEX at
	// security/vex/CVE-2026-50163.openvex.json). Bump helm here once an official
	// release vendors >= v2.6.2, and downloaded-official-binary bakes inherit it.
	DefaultHelmVersion = "v3.21.2" // helm CLI ckpctl installs/bundles for helm-based CNI + add-ons
	// DefaultVeleroCLIVersion pins the vmware-tanzu/velero CLI release ckpctl
	// installs/bundles for `ckpctl velero` day-2 backup/restore commands.
	// Kept EQUAL to DefaultVeleroImageTag (the server chart's own image tag,
	// below) on purpose — `velero version` itself compares CLI against server
	// and prints a mismatch warning, and `velero install` derives the server
	// version from the CLI. A prior version of this comment argued the two
	// "are not required to move together, only to stay compatible," but
	// that's not how Velero treats it: since every `ckpctl velero <verb>` is
	// a passthrough to this exact CLI against that exact server, a mismatch
	// here means the first thing an operator sees after a correct, fresh
	// install is a warning that reads as a broken one. Bump both together.
	DefaultVeleroCLIVersion = "v1.17.1"
	PublicImageRegistry     = "registry.k8s.io"
	DefaultCKPRegistry      = "docker.io/coredgeio"
	DefaultBYOHImage        = "byoh-bundle-ubuntu_20.04.1_x86-64_k8s"

	// Kube-OVN defaults. Chart from the open-source upstream repo
	// kubeovn.github.io/kube-ovn (NOT Coredge) — see docs/addon-sources.md.
	DefaultKubeOVNVersion = "v1.16.2"       // chart from kubeovn.github.io/kube-ovn (v1.15.x pruned from the repo); values keys unchanged vs v1.15
	DefaultJoinCIDR       = "100.64.0.0/16" // must not overlap pod/service/node CIDRs
	DefaultOVNTunnelType  = "geneve"

	// metrics-server defaults. Single source of truth for both the online add-on
	// install (internal/addon) and the offline bundle mirror (internal/pack,
	// internal/mirror), which must carry the SAME chart+image versions so a
	// `bundle install` finds them already staged in the local registry.
	// Registry["metrics-server"].Version reads DefaultMetricsServerChartVersion
	// directly, so the chart version can't drift. metricsServerValues' `tag:`
	// line is still hand-typed template text, not Go-templated off
	// DefaultMetricsServerImageTag — TestMetricsServerVersionMatchesBundleMirror
	// (internal/addon/addon_test.go) is what catches the two drifting apart.
	DefaultMetricsServerChartVersion = "3.13.0" // coredgehelm/metrics-server chart version
	DefaultMetricsServerImageTag     = "v0.7.2" // coredgeio/metrics-server image tag

	// Velero SERVER-chart defaults (NOT the CLI — DefaultVeleroCLIVersion
	// above is a separate release train). Single source of truth for both
	// the online chart values (internal/addon/csi.go's veleroValues,
	// Registry["velero"].Version) and the offline bundle mirror
	// (internal/pack's --with-velero, internal/mirror), which must carry
	// the SAME chart+image versions so `bundle install` finds them already
	// staged in the local registry — a fresh airgapped `ckpctl velero
	// install` otherwise fails to pull its chart/images despite --with-velero
	// having been requested at bake time (caught by Copilot review).
	// veleroValues' `tag:`/`image:` lines are still hand-typed template
	// text, not Go-templated off these constants (same tradeoff as
	// metrics-server above) — a drift test is what catches the two moving
	// apart.
	DefaultVeleroChartVersion = "11.4.0" // coredgehelm/velero chart version
	// kube-bench, for `ckpctl cis-scan`. v0.16.0's benchmark table covers
	// Kubernetes 1.32-1.34; the previous v0.10.7 stopped at 1.31, below every
	// version this bundle ships, so a scan could not run at all. The fallback tag
	// exists so cis-scan's --image escape hatch is usable offline: with one tag
	// in the registry the operator can name an alternative and nothing pulls.
	DefaultKubeBenchTag    = "v0.16.0" // docker.io/aquasec/kube-bench
	DefaultKubeBenchAltTag = "v0.15.6" // fallback tag, also carried in the bundle

	DefaultVeleroImageTag  = "v1.17.1" // docker.io/velero/velero server + node-agent image tag
	DefaultVeleroPluginTag = "v1.13.1" // docker.io/velero/velero-plugin-for-aws image tag
	// DefaultVeleroKubectlTag pins docker.io/bitnamilegacy/kubectl's tag — a
	// FIXED version, not derived from the target cluster's own k8s version:
	// confirmed live 2026-08-17 that bitnamilegacy is a frozen/legacy image
	// repo with no tag newer than 1.33, so a cluster on k8s 1.34+ pulling
	// the chart's own dynamic default (unset tag -> live cluster version)
	// gets a 404.
	//
	// 1.33 is NOT safely within kubectl's documented version-skew policy
	// against every CKP-supported k8s version — that policy is ONE minor
	// (older or newer), not "several" as an earlier version of this comment
	// claimed (caught in review). CKP already supports 1.34/1.35, so 1.33 is
	// at or past that edge today, and every future CKP version bump widens
	// the gap further, permanently — bitnamilegacy is frozen and will never
	// publish a tag to close it. In practice this stays working because the
	// image is only ever used for a handful of `kubectl apply`/`delete`
	// calls against CRDs during install/uninstall (see veleroValues below),
	// not full cluster administration, which is far more skew-tolerant than
	// the documented policy assumes — but that's a "likely fine in practice"
	// argument, not a real skew guarantee. The durable fix is pointing this
	// at a maintained image that tracks the cluster's own version (e.g.
	// CKP's own mirrored kubectl) instead of a frozen upstream; tracked as
	// follow-up, not done here.
	DefaultVeleroKubectlTag = "1.33"
)

// OS families. The bundle, package manager, and baseline install path branch on these.
const (
	OSUbuntu = "ubuntu"
	OSRHEL   = "rhel"
)

// NormalizeOS maps operator-friendly aliases to a canonical family. Empty -> ubuntu.
func NormalizeOS(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "rhel", "redhat", "red_hat", "rocky":
		return OSRHEL
	default:
		return OSUbuntu
	}
}

// CNI types.
const (
	CNICilium  = "cilium"
	CNICalico  = "calico"
	CNIKubeOVN = "kubeovn"
	CNINone    = "none"
)

// ApplyDefaults fills in zero-value fields with sensible defaults and assigns
// node names where missing. It does NOT validate; call Validate (in the
// validate package) for that.
// IsCIS reports whether the CIS hardening profile is selected.
func (c *Config) IsCIS() bool { return strings.EqualFold(c.Hardening, HardeningCIS) }

func (c *Config) ApplyDefaults() {
	if c.PodCIDR == "" {
		c.PodCIDR = DefaultPodCIDR
	}
	if c.ServiceCIDR == "" {
		c.ServiceCIDR = DefaultServiceCIDR
	}
	if c.SSHUser == "" {
		c.SSHUser = DefaultSSHUser
	}
	c.Hardening = strings.ToLower(strings.TrimSpace(c.Hardening))
	if c.Hardening == "" {
		c.Hardening = HardeningBaseline
	}

	// Extra apiserver SANs: trim, drop empties, de-duplicate (case-insensitively
	// for DNS names) while keeping the operator's order. A duplicate SAN is not
	// fatal to kubeadm, but it makes the rendered config confusing to read.
	if len(c.APIServerCertSANs) > 0 {
		seen := make(map[string]bool, len(c.APIServerCertSANs))
		out := c.APIServerCertSANs[:0]
		for _, s := range c.APIServerCertSANs {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			k := strings.ToLower(s)
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, s)
		}
		c.APIServerCertSANs = out
	}

	// Normalize the OS family (rocky/redhat -> rhel; empty/unknown -> ubuntu).
	c.OS = NormalizeOS(c.OS)

	// BYOH (CKP distro): default the registry to the public CKP org and the
	// bundle image name. The registry doubles as kubeadm's imageRepository and
	// the bundle's location (<registry>/<byoh-image>:v<ver>).
	if c.BYOH && c.Registry == "" {
		c.Registry = DefaultCKPRegistry
	}
	// BYOHImage/BYOHTag are left empty by default on purpose: the embedded bundle
	// manifest (internal/bundle) owns the image+tag per k8s version; a non-empty
	// value here is treated as an explicit operator override.

	// In online mode, default the image registry to the public upstream so
	// kubeadm's imageRepository resolves without a local mirror.
	if c.Online && !c.BYOH && c.Registry == "" {
		c.Registry = PublicImageRegistry
	}

	// Registry DNS alias: when a name is used for the registry but no address is
	// given for the /etc/hosts mapping, default it to the bootstrap master (where a
	// self-hosted / bundle-installed registry lives).
	if c.RegistryName != "" && c.RegistryNodeIP == "" && len(c.Masters) > 0 {
		c.RegistryNodeIP = c.Masters[0].MgmtIP
	}

	// CNI defaults: explicit type wins; otherwise infer from a set version, else none.
	c.CNI = strings.ToLower(strings.TrimSpace(c.CNI))
	if c.CNI == "" {
		switch {
		case c.CalicoVersion != "":
			c.CNI = CNICalico
		case c.CiliumVersion != "":
			c.CNI = CNICilium
		default:
			c.CNI = CNINone
		}
	}
	if c.CNI == CNICalico {
		if c.CalicoVersion == "" {
			c.CalicoVersion = DefaultCalicoVersion
		}
		if c.CalicoEncapsulation == "" {
			c.CalicoEncapsulation = DefaultCalicoEncap
		}
	}
	if c.CNI == CNIKubeOVN {
		if c.KubeOVNVersion == "" {
			c.KubeOVNVersion = DefaultKubeOVNVersion
		}
		if c.JoinCIDR == "" {
			c.JoinCIDR = DefaultJoinCIDR
		}
		if c.OVNTunnelType == "" {
			c.OVNTunnelType = DefaultOVNTunnelType
		}
	}

	assignNames(c.Masters, "master")
	assignNames(c.Workers, "worker")
	for i := range c.Masters {
		c.Masters[i].Role = RoleMaster
	}
	for i := range c.Workers {
		c.Workers[i].Role = RoleWorker
	}

	// kube-vip defaults.
	if c.KubeVIP.Mode == "" {
		c.KubeVIP.Mode = DefaultKubeVIPMode
	}
	if c.KubeVIP.Version == "" {
		c.KubeVIP.Version = DefaultKubeVIPVersion(c.K8sVersion)
	}
	if c.KubeVIP.Image == "" && c.Registry != "" {
		c.KubeVIP.Image = strings.TrimRight(c.Registry, "/") + "/kube-vip"
	}
	// kube-vip inherits the shared NetworkInterface unless it has its own explicit
	// NIC (--kube-vip-interface wins). Mirrors k8s-ansible's single network_interface.
	if c.KubeVIP.Interface == "" {
		c.KubeVIP.Interface = c.NetworkInterface
	}
	if c.KubeVIP.LeaderElection == nil {
		c.KubeVIP.LeaderElection = boolPtr(true)
	}

	// A single-node (all-in-one) cluster must run workloads on its one
	// control-plane node, or CoreDNS/workloads never schedule.
	if c.SingleNode() {
		c.ScheduleOnMaster = true
	}
}

// SingleNode reports an all-in-one topology: exactly one master and no workers.
func (c *Config) SingleNode() bool { return len(c.Masters) == 1 && len(c.Workers) == 0 }

// Schedulable reports whether workloads may run on the control-plane node(s):
// either requested (ScheduleOnMaster) or implied by a single-node cluster.
func (c *Config) Schedulable() bool { return c.ScheduleOnMaster || c.SingleNode() }

// assignNames gives unnamed nodes a deterministic name like "master-1".
// assignNames fills in blank node names as "<prefix>-<n>", picking the smallest
// positive n not already taken by an explicitly-named node. This is offset-aware:
// adding an unnamed node to a list that already holds worker-1 yields worker-2,
// never a duplicate worker-1 (NGCO-204).
func assignNames(nodes []Node, prefix string) {
	used := make(map[string]bool)
	for i := range nodes {
		if n := strings.TrimSpace(nodes[i].Name); n != "" {
			used[n] = true
		}
	}
	next := 1
	for i := range nodes {
		if strings.TrimSpace(nodes[i].Name) != "" {
			continue
		}
		for used[fmt.Sprintf("%s-%d", prefix, next)] {
			next++
		}
		name := fmt.Sprintf("%s-%d", prefix, next)
		nodes[i].Name = name
		used[name] = true
		next++
	}
}

// AllNodes returns masters followed by workers.
func (c *Config) AllNodes() []Node {
	out := make([]Node, 0, len(c.Masters)+len(c.Workers))
	out = append(out, c.Masters...)
	out = append(out, c.Workers...)
	return out
}

// Bootstrap returns the first master (the kubeadm init node).
func (c *Config) Bootstrap() (Node, bool) {
	if len(c.Masters) == 0 {
		return Node{}, false
	}
	return c.Masters[0], true
}

// SecondaryMasters returns masters that join the control plane (all but the
// bootstrap node).
func (c *Config) SecondaryMasters() []Node {
	if len(c.Masters) <= 1 {
		return nil
	}
	return c.Masters[1:]
}

// ControlPlaneEndpoint is what kubeadm advertises as controlPlaneEndpoint.
// With a VIP it is the VIP; single-master without a VIP uses the bootstrap IP.
func (c *Config) ControlPlaneEndpoint() string {
	if strings.TrimSpace(c.VIP) != "" {
		return fmt.Sprintf("%s:%d", c.VIP, APIServerPort)
	}
	if b, ok := c.Bootstrap(); ok {
		return fmt.Sprintf("%s:%d", b.AdvertiseIP(), APIServerPort)
	}
	return ""
}

// MultiMaster reports whether this is an HA (>1 master) topology.
func (c *Config) MultiMaster() bool { return len(c.Masters) > 1 }

// IsRHEL reports whether the target OS family is RedHat/Rocky (.rpm, dnf/yum).
func (c *Config) IsRHEL() bool { return c.OS == OSRHEL }

// KubeVIPEnabled resolves the auto/explicit kube-vip toggle. kube-vip is the
// thing that actually serves the VIP, so a multi-master cluster with a VIP and
// no external LB needs it.
func (c *Config) KubeVIPEnabled() bool {
	if c.KubeVIP.Enabled != nil {
		return *c.KubeVIP.Enabled
	}
	return strings.TrimSpace(c.VIP) != "" && len(c.Masters) >= 1
}

// ExternalLB reports that the control-plane VIP is served by an EXTERNAL load
// balancer (a VIP is set but kube-vip is disabled) — the --no-kube-vip case on
// clouds like Azure/AWS/GCP. It matters because an external internal-LB hairpins
// a backend member's request to the VIP back to itself and drops it, so ckpctl's
// own on-bootstrap kubectl/kubeadm calls must target the node's local API, not
// the VIP.
func (c *Config) ExternalLB() bool {
	return strings.TrimSpace(c.VIP) != "" && !c.KubeVIPEnabled()
}

// KubeVIPManagedVIP returns VIP only when kube-vip itself owns it, "" otherwise
// (ExternalLB — ckpctl has no business touching an address it never bound: an
// external LB may be a co-located keepalived instance running ON a control-plane
// node, not necessarily off-box, so VIP being set is not by itself proof kube-vip
// put it there). Use this, not VIP directly, anywhere that would delete/modify
// the address kube-vip binds — e.g. day-2 teardown removing a stale VIP left on
// an interface after kube-vip's container dies without its own cleanup.
func (c *Config) KubeVIPManagedVIP() string {
	if c.KubeVIPEnabled() {
		return c.VIP
	}
	return ""
}

// IsIP reports whether s parses as an IP address.
func IsIP(s string) bool { return net.ParseIP(strings.TrimSpace(s)) != nil }

// SortedNodeNames returns node names sorted, for stable reporting.
func SortedNodeNames(nodes []Node) []string {
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		names = append(names, n.Name)
	}
	sort.Strings(names)
	return names
}

func boolPtr(b bool) *bool { return &b }
