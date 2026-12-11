package deploy

import (
	"fmt"
	"strings"

	"github.com/coredgeio/ckpctl/internal/bundle"
	"github.com/coredgeio/ckpctl/internal/model"
)

// kubeadmConfigPath is where the generated config lives on the bootstrap node.
const kubeadmConfigPath = "/etc/kubernetes/ckpctl-kubeadm.yaml"

// extraArg is one apiserver/controller/scheduler/kubelet flag.
type extraArg struct{ name, value string }

// renderExtraArgs emits extraArgs in v1beta4 (list) or v1beta3 (map) form,
// indented under the given prefix.
func renderExtraArgs(args []extraArg, beta4 bool, indent string) string {
	var b strings.Builder
	for _, a := range args {
		if beta4 {
			fmt.Fprintf(&b, "%s- name: %s\n", indent, a.name)
			fmt.Fprintf(&b, "%s  value: %q\n", indent, a.value)
		} else {
			fmt.Fprintf(&b, "%s%s: %q\n", indent, a.name, a.value)
		}
	}
	return b.String()
}

// GenerateInitConfig renders the kubeadm config for the bootstrap master:
// imageRepository pinned to the airgap mirror,
// controlPlaneEndpoint set to the VIP, per-node advertiseAddress, and the CKP
// hardening flags (profiling off, audit log, bound metrics addresses).
func GenerateInitConfig(cfg *model.Config, k8s model.K8sVer) string {
	beta4 := k8s.KubeadmAPIVersion() == "v1beta4"
	api := k8s.KubeadmAPIVersion()
	bootstrap, _ := cfg.Bootstrap()
	adv := bootstrap.AdvertiseIP()
	imageRepo := strings.TrimRight(cfg.Registry, "/")

	// kubernetesVersion drives kubeadm's control-plane image TAG. For BYOH it must
	// equal the release tag the CKP bundle was built/mirrored at (e.g. a
	// pre-release "v1.35.6-rc1"), NOT a bare "v1.35.6" — otherwise kubeadm pulls a
	// tag that doesn't exist in the airgap registry. Take it from --byoh-tag, else
	// the pinned manifest tag, else the plain version.
	kubeVer := k8s.String()
	if cfg.BYOH {
		if t := strings.TrimSpace(cfg.BYOHTag); t != "" {
			kubeVer = t
		} else if _, tag, pinned := bundle.Lookup(cfg.OS, cfg.K8sVersion); pinned && tag != "" {
			kubeVer = tag
		}
	}

	cis := cfg.IsCIS()
	// controller-manager / scheduler bind-address: the metrics/health endpoints
	// listen here. Baseline binds 0.0.0.0 (scrapeable); CIS binds 127.0.0.1
	// (CIS 1.3.7 / 1.4.2 — not reachable off-host).
	cmBind := "0.0.0.0"
	if cis {
		cmBind = "127.0.0.1"
	}
	cm := []extraArg{{"profiling", "false"}, {"bind-address", cmBind}}
	// Audit: the log path and rotation trio were here from the start, but with
	// no --audit-policy-file the apiserver records NOTHING, and without the
	// extraVolumes below neither the policy nor the log directory is visible
	// inside the static pod. All three are required for audit to function; any
	// one of them missing yields a config that reads as correct and logs
	// nothing (verified live before this fix). Rotation caps the total at
	// ~1.1GB per master: 100MB x 10 backups plus the live file.
	apiArgs := []extraArg{
		{"profiling", "false"},
		{"audit-policy-file", auditPolicyPath},
		{"audit-log-path", auditLogPath},
		{"audit-log-maxage", "30"},
		{"audit-log-maxbackup", "10"},
		{"audit-log-maxsize", "100"},
	}
	sched := []extraArg{{"profiling", "false"}, {"bind-address", cmBind}}
	if cis {
		// CIS 1.2.x apiserver controls. NodeRestriction limits what kubelets can edit;
		// service-account-lookup validates tokens against etcd; strong TLS ciphers (1.2.32).
		//
		// NOTE: we deliberately do NOT set --anonymous-auth=false. kubeadm requires
		// anonymous auth: `kubeadm join` reads the kube-public/cluster-info ConfigMap
		// ANONYMOUSLY during discovery (it has no credentials yet), so disabling it
		// breaks every control-plane/worker join with "cluster-info: Unauthorized".
		// CIS 1.2.1 is a documented kubeadm exception — the exposure is limited by the
		// minimal RBAC kubeadm puts on cluster-info (anonymous can read nothing else).
		apiArgs = append(apiArgs,
			extraArg{"enable-admission-plugins", "NodeRestriction"},
			extraArg{"service-account-lookup", "true"},
			// CIS 1.2.30. The flag extends the lifetime of the PROJECTED
			// tokens the ServiceAccount admission plugin injects into pods,
			// stretching them to a year so workloads still reading a token
			// from disk keep working while they migrate off legacy
			// Secret-backed tokens. Upstream: "admission injected tokens
			// would be extended up to 1 year ... ignoring the value of
			// service-account-max-token-expiration". It is a migration shim
			// that silently undoes the bounded lifetime projected tokens
			// exist to give, and it does NOT bound legacy Secret-backed
			// tokens - nothing here does (Copilot review). Reported FAIL by
			// the first live scan.
			extraArg{"service-account-extend-token-expiration", "false"},
			// CIS 1.2.5. Only safe because serverTLSBootstrap below makes the
			// kubelets serve CA-signed certificates and ckpctl approves the
			// CSRs that produces — see kubeletcerts.go. Setting this without
			// those two breaks every logs/exec/port-forward call.
			extraArg{"kubelet-certificate-authority", "/etc/kubernetes/pki/ca.crt"},
			extraArg{"request-timeout", "300s"},
			extraArg{"tls-cipher-suites", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
		)
		cm = append(cm, extraArg{"terminated-pod-gc-threshold", "10"})
	}

	var b strings.Builder
	// InitConfiguration
	fmt.Fprintf(&b, "apiVersion: kubeadm.k8s.io/%s\n", api)
	b.WriteString("kind: InitConfiguration\n")
	b.WriteString("localAPIEndpoint:\n")
	fmt.Fprintf(&b, "  advertiseAddress: %s\n", adv)
	fmt.Fprintf(&b, "  bindPort: %d\n", model.APIServerPort)
	b.WriteString("nodeRegistration:\n")
	fmt.Fprintf(&b, "  name: %s\n", bootstrap.Name)
	b.WriteString("  kubeletExtraArgs:\n")
	b.WriteString(renderExtraArgs([]extraArg{{"node-ip", adv}}, beta4, "    "))
	b.WriteString("---\n")

	// ClusterConfiguration
	fmt.Fprintf(&b, "apiVersion: kubeadm.k8s.io/%s\n", api)
	b.WriteString("kind: ClusterConfiguration\n")
	fmt.Fprintf(&b, "kubernetesVersion: %s\n", kubeVer)
	fmt.Fprintf(&b, "imageRepository: %s\n", imageRepo)
	fmt.Fprintf(&b, "controlPlaneEndpoint: %s\n", cfg.ControlPlaneEndpoint())
	b.WriteString("dns:\n")
	fmt.Fprintf(&b, "  imageRepository: %s\n", imageRepo)
	b.WriteString("networking:\n")
	fmt.Fprintf(&b, "  podSubnet: %s\n", cfg.PodCIDR)
	fmt.Fprintf(&b, "  serviceSubnet: %s\n", cfg.ServiceCIDR)
	b.WriteString("controllerManager:\n  extraArgs:\n")
	b.WriteString(renderExtraArgs(cm, beta4, "    "))
	b.WriteString("apiServer:\n")
	// certSANs — extra names/IPs the apiserver cert must be valid for, on top of
	// kubeadm's own (node names, service IP, advertise IPs, controlPlaneEndpoint).
	// Emitted here rather than patched later so it lands in the kubeadm-config
	// ConfigMap and survives upgrades.
	if len(cfg.APIServerCertSANs) > 0 {
		b.WriteString("  certSANs:\n")
		for _, san := range cfg.APIServerCertSANs {
			// Quoted: a bare IPv4 is fine unquoted, but a name like "1.2.3.4" or
			// one starting with a digit can trip YAML scalar typing.
			fmt.Fprintf(&b, "  - %q\n", san)
		}
	}
	b.WriteString("  extraArgs:\n")
	b.WriteString(renderExtraArgs(apiArgs, beta4, "    "))
	// extraVolumes has the same shape in v1beta3 and v1beta4, so no branch here.
	// pathType File on the policy is deliberate: if the file is missing the pod
	// fails loudly instead of silently mounting an empty directory over it,
	// which would put us straight back to "configured but logging nothing".
	b.WriteString(apiServerAuditVolumes())
	b.WriteString("scheduler:\n  extraArgs:\n")
	b.WriteString(renderExtraArgs(sched, beta4, "    "))
	if cis {
		b.WriteString(etcdCISArgs(beta4))
	}
	b.WriteString("---\n")

	// KubeletConfiguration
	b.WriteString("apiVersion: kubelet.config.k8s.io/v1beta1\n")
	b.WriteString("kind: KubeletConfiguration\n")
	b.WriteString("protectKernelDefaults: true\n")
	b.WriteString("cgroupDriver: systemd\n")
	if cis {
		// CIS section 4.2 kubelet controls. readOnlyPort 0 (4.2.4) closes the
		// unauthenticated :10255; idle-timeout (4.2.5); iptables chains (4.2.7);
		// eventRecordQPS>0 (4.2.9); client-cert rotation (4.2.11).
		//
		// serverTLSBootstrap USED to be left off here, with the comment "so
		// kubelet serving certs don't sit unapproved" — which was the right
		// worry and the wrong conclusion. Off, the kubelet serves a self-signed
		// certificate and CIS 1.2.5 cannot be met at all, because there is
		// nothing for the apiserver to verify against. The unapproved-CSR
		// problem is real, so it is solved rather than avoided: ckpctl approves
		// kubelet-serving CSRs on deploy, node add and upgrade. See
		// kubeletcerts.go, including what that does NOT cover.
		b.WriteString("serverTLSBootstrap: true\n")
		b.WriteString("readOnlyPort: 0\n")
		b.WriteString("streamingConnectionIdleTimeout: 5m\n")
		b.WriteString("makeIPTablesUtilChains: true\n")
		b.WriteString("eventRecordQPS: 5\n")
		b.WriteString("rotateCertificates: true\n")
		b.WriteString("tlsCipherSuites:\n")
		for _, cs := range []string{
			"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		} {
			fmt.Fprintf(&b, "  - %s\n", cs)
		}
	}
	b.WriteString("---\n")

	// KubeProxyConfiguration
	b.WriteString("apiVersion: kubeproxy.config.k8s.io/v1alpha1\n")
	b.WriteString("kind: KubeProxyConfiguration\n")
	b.WriteString("metricsBindAddress: 0.0.0.0:10249\n")

	return b.String()
}

// apiServerAuditVolumes renders the hostPath mounts the audit flags depend on:
// the policy file read-only, the log directory writable. Without these the
// apiserver static pod cannot see either path, and audit silently does nothing.
func apiServerAuditVolumes() string {
	return "  extraVolumes:\n" +
		"    - name: audit-policy\n" +
		"      hostPath: " + auditPolicyPath + "\n" +
		"      mountPath: " + auditPolicyPath + "\n" +
		"      readOnly: true\n" +
		"      pathType: File\n" +
		"    - name: audit-logs\n" +
		"      hostPath: " + auditLogDir + "\n" +
		"      mountPath: " + auditLogDir + "\n" +
		"      readOnly: false\n" +
		"      pathType: DirectoryOrCreate\n"
}

// etcdCISArgs states the CIS section 2 etcd controls explicitly in the kubeadm
// config, under etcd.local.extraArgs.
//
// Every one of these is ALREADY what kubeadm produces on its own — measured on
// a live v1.35.6 CIS cluster, etcd ran with --client-cert-auth=true,
// --peer-client-cert-auth=true, its own CA under pki/etcd, and neither
// --auto-tls nor --peer-auto-tls set. So this changes no behaviour today. It
// exists so the requirement is stated by OUR configuration rather than
// inherited from kubeadm's defaults: an upstream default flip, or someone
// editing this file, then shows up as a diff here instead of silently
// weakening etcd until the next scan notices.
//
// Only the four booleans are set. The cert/key PATHS (CIS 2.1, 2.4) and the
// separate etcd CA (2.7) are deliberately NOT restated: those are kubeadm's own
// PKI layout, and pinning them here would not guard anything — it would just
// hard-code paths that break if kubeadm ever reorganises them.
//
// Nothing automated covers those three. TestCISEtcdDoesNotRestateKubeadmPKIPaths
// only asserts that WE do not emit them; it never invokes kubeadm and says
// nothing about what kubeadm produces. The paths were confirmed by hand against
// a live v1.35.6 master (`kubeadm init phase etcd local --dry-run`), and a
// kubeadm PKI-layout change would NOT be caught by any test here — it would
// surface at deploy time, or at the next scan. Stating that plainly so nobody
// reads the test name and assumes more coverage than exists.
//
// auto-tls / peer-auto-tls are the two that are genuinely absent rather than
// merely defaulted. Self-signed auto-TLS would let any peer that can reach the
// port negotiate a connection without presenting a certificate we issued, which
// defeats client-cert-auth above it. "Absent" and "explicitly false" read the
// same to etcd but not to a reviewer, and not to a diff.
func etcdCISArgs(beta4 bool) string {
	args := []extraArg{
		{"client-cert-auth", "true"},      // CIS 2.2
		{"auto-tls", "false"},             // CIS 2.3
		{"peer-client-cert-auth", "true"}, // CIS 2.5
		{"peer-auto-tls", "false"},        // CIS 2.6
	}
	return "etcd:\n  local:\n    extraArgs:\n" + renderExtraArgs(args, beta4, "      ")
}
