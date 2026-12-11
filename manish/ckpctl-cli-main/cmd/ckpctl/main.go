// Command ckpctl manages the lifecycle of CKP (Coredge Kubernetes Platform):
// a single, airgapped, dependency-free (stdlib-only) Go binary that drives
// kubeadm-based clusters over the OS ssh client.
//
// Subcommands:
//
//	validate  — check all prerequisites; exit 1 with remediation on any failure
//	deploy    — validate (hard gate) then run the phased, resumable install
//	info      — print all kube-API endpoints, node table, kubeconfig fetch
//	version   — print build info
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/coredgeio/ckpctl/internal/addon"
	"github.com/coredgeio/ckpctl/internal/bundle"
	"github.com/coredgeio/ckpctl/internal/cis"
	"github.com/coredgeio/ckpctl/internal/deploy"
	"github.com/coredgeio/ckpctl/internal/gather"
	"github.com/coredgeio/ckpctl/internal/mirror"
	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/oci"
	"github.com/coredgeio/ckpctl/internal/pack"
	"github.com/coredgeio/ckpctl/internal/platform"
	"github.com/coredgeio/ckpctl/internal/prereq"
	"github.com/coredgeio/ckpctl/internal/report"
	"github.com/coredgeio/ckpctl/internal/runner"
	"github.com/coredgeio/ckpctl/internal/validate"
)

// build metadata (set via -ldflags).
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	// Long/mutating commands tee their full transcript (every remote step + output)
	// to a run log next to the state file, and print a failure summary pointing at
	// it — so a failure in the field is diagnosable and manually recoverable
	// without rerunning anything.
	var finishRunLog func(error)
	switch cmd {
	case "deploy", "bundle", "addon", "node", "uninstall", "mirror", "velero",
		// Both of these rewrite configuration on EVERY node, and registry-auth
		// restarts containerd to make it take effect. They were the only
		// mutating commands with no transcript, so a partial failure across a
		// multi-node cluster — three nodes done, one unreachable — left nothing
		// to say which was which, and no failure summary pointing anywhere.
		// Found in review.
		"registry-auth", "registry-mirror":
		finishRunLog = teeRunLog(cmd)
	case "cis":
		// `cis approve-kubelet-certs` signs serving certificates for kubelets,
		// one CSR at a time against a live cluster, so a run can get part of
		// the way through and stop. It was added without a transcript even
		// though its own flag-parsing comment says main() wraps it in one —
		// which left the operator of a degraded cluster, the only person who
		// runs this command, with no record of which nodes now have a
		// certificate and which are still waiting (Copilot review).
		finishRunLog = teeRunLog(cmd)
	case "platform":
		// `platform status` is read-only; only the mutating handovers get a transcript.
		if len(args) == 0 || args[0] != "status" {
			finishRunLog = teeRunLog(cmd)
		}
	case "cluster-backup":
		// status/verify are read-only; only backup/restore/schedule mutate.
		if len(args) == 0 || (args[0] != "status" && args[0] != "verify") {
			finishRunLog = teeRunLog(cmd)
		}
	case "upgrade":
		// status/history are read-only; only the actual roll gets a transcript.
		if len(args) == 0 || (args[0] != "status" && args[0] != "history") {
			finishRunLog = teeRunLog(cmd)
		}
	}

	var err error
	switch cmd {
	case "validate":
		err = cmdValidate(args)
	case "deploy":
		err = cmdDeploy(args)
	case "info":
		err = cmdInfo(args)
	case "mirror":
		err = cmdMirror(args)
	case "gather-debs":
		err = cmdGatherDebs(args)
	case "gather-rpms":
		err = cmdGatherRpms(args)
	case "serve-repo":
		err = cmdServeRepo(args)
	case "bundle":
		err = cmdBundle(args)
	case "addon":
		err = cmdAddon(args)
	case "node":
		err = cmdNode(args)
	case "velero":
		err = cmdVelero(args)
	case "upgrade":
		err = cmdUpgrade(args)
	case "uninstall":
		err = cmdUninstall(args)
	case "registry-auth":
		err = cmdRegistryAuth(args)
	case "registry-mirror":
		err = cmdRegistryMirror(args)
	case "platform":
		err = cmdPlatform(args)
	case "cluster-backup":
		err = cmdClusterBackup(args)
	case "cis-scan":
		err = cmdCISScan(args)
	case "cis":
		err = cmdCIS(args)
	case "inputs", "reference":
		cmdInputs()
		return
	case "versions":
		cmdVersions()
		return
	case "version", "--version", "-v":
		fmt.Printf("ckpctl %s (commit %s, built %s)\n", version, commit, buildDate)
		return
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", cmd)
		usage()
		os.Exit(2)
	}

	// Mutating subcommands use flag.ContinueOnError so a bad flag surfaces a real
	// error instead of os.Exit-ing from inside flag.Parse — which would jump past
	// finishRunLog (the stderr tee below) and swallow the message entirely (a
	// customer running `bundle install ... --no-kube-vip` on the wrong subcommand
	// saw a silent exit 2 with no output). The price is that -h/-help returns
	// flag.ErrHelp after printing usage; treat that as a clean exit, not a failure.
	if err == flag.ErrHelp {
		err = nil
	}
	if finishRunLog != nil {
		finishRunLog(err)
	}
	// Already in the requested state: report it and succeed. `ckpctl upgrade
	// --k8s-version X` is idempotent, so asking for a version you are already
	// running is not a failure — and returning non-zero for it makes the command
	// unusable in any automation that re-runs to converge.
	if e, ok := deploy.AsNothingToDo(err); ok {
		fmt.Fprintf(os.Stderr, "\n%s\n", e.Msg)
		if e.Hint != "" {
			fmt.Fprintf(os.Stderr, "%s\n", e.Hint)
		}
		return
	}
	// The request cannot be carried out, but nothing was changed. Say what and
	// why, without the failure framing.
	if e, ok := deploy.AsRefusal(err); ok {
		fmt.Fprintf(os.Stderr, "\n%s\n", e.Msg)
		if e.Hint != "" {
			fmt.Fprintf(os.Stderr, "%s\n", e.Hint)
		}
		fmt.Fprintf(os.Stderr, "\nthe cluster was not modified.\n")
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nerror: %v\n", err)
		os.Exit(1)
	}
}

// teeRunLog duplicates everything the command writes to stderr (all step output)
// into ckpctl-run-<cmd>-<timestamp>.log in the working directory. The returned
// finisher restores stderr and, on failure, prints a FAILURE SUMMARY with the
// cause, the transcript path, and the manual-recovery pointer. Best-effort: if
// the log can't be created the command runs exactly as before.
// untee is the real stderr while a run log is active, or nil when there is no
// transcript. Anything written here reaches the operator's terminal and is NOT
// copied into ckpctl-run-*.log.
var untee *os.File

// secretOut returns the writer to use for something that must be shown to the
// operator but never written to disk. With a transcript active that is the real
// terminal; without one, ordinary stderr.
func secretOut() *os.File {
	if untee != nil {
		return untee
	}
	return os.Stderr
}

func teeRunLog(cmd string) func(error) {
	name := fmt.Sprintf("ckpctl-run-%s-%s.log", cmd, time.Now().Format("20060102-150405"))
	// 0600, not os.Create's 0666&umask (0644 in practice). This transcript is a
	// step-by-step record of a cluster install — node addresses, registry hosts,
	// kubectl output — and it is written into whatever directory the operator
	// happened to run from. It has no business being world-readable. Found in
	// review, alongside the admin password that used to be copied into it.
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return func(error) {}
	}
	orig := os.Stderr
	// Kept so a caller with a genuine secret to show the operator can write to
	// the terminal only, bypassing the transcript. See platform.Options.Secret.
	untee = orig
	r, w, perr := os.Pipe()
	if perr != nil {
		f.Close()
		return func(error) {}
	}
	os.Stderr = w
	done := make(chan struct{})
	go func() {
		io.Copy(io.MultiWriter(orig, f), r)
		close(done)
	}()
	return func(runErr error) {
		w.Close()
		<-done
		os.Stderr = orig
		untee = nil
		// A clean refusal is not a failure: nothing was attempted, so there is no
		// half-changed cluster, no step to re-run by hand, and no transcript worth
		// reading. Record it and skip the FAILURE SUMMARY — printing recovery
		// advice for "you are already on that version" is noise that buries the
		// one line that matters (NGCO-405).
		if runErr != nil && deploy.IsClean(runErr) {
			fmt.Fprintf(f, "\nREFUSED (cluster unchanged): %v\n", runErr)
			f.Close()
			return
		}
		if runErr != nil {
			// Resume advice depends on the command: deploy/upgrade are phased and
			// checkpointed (re-run resumes; --from forces), the other mutating
			// commands are simply safe to re-run (completed work is skipped).
			resume := "re-running the same `ckpctl " + cmd + " …` command is safe — completed work is skipped"
			switch cmd {
			case "deploy":
				resume = "resume by re-running the same command (completed phases are skipped), or force with: ckpctl deploy --from <phase>"
			case "upgrade":
				resume = "resume by re-running the same command (completed phases/nodes are skipped), or force with: ckpctl upgrade --from <phase>; `ckpctl upgrade status` shows where it stopped"
			}
			fmt.Fprintf(f, "\nFAILURE: %v\n", runErr)
			fmt.Fprintf(orig, `
=== FAILURE SUMMARY ===
cause:      %v
transcript: ./%s   (every remote step and its full output)
next steps: the failed step is an ordinary ssh/kubeadm/helm/kubectl command — it can be
            run by hand straight from the transcript, and a fixed ckpctl binary is a ~10MB
            swap, never a re-bake (README: "Upgrading the ckpctl binary").
            %s
`, runErr, name, resume)
		} else {
			fmt.Fprintf(f, "\nSUCCESS\n")
		}
		f.Close()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `ckpctl — CKP (kubeadm) lifecycle, single airgapped binary

usage:
  ckpctl validate [flags]
  ckpctl deploy   [flags]
  ckpctl info     [flags]
  ckpctl mirror      [flags]   # seed a local registry from CKP upstream (images, for airgap)
  ckpctl gather-debs [flags]   # build a local apt repo (Ubuntu OS packages + deps) for airgap
  ckpctl gather-rpms [flags]   # build a local yum repo (RHEL/Rocky OS packages + deps) for airgap
  ckpctl serve-repo  [flags]   # serve the local apt/yum repo over HTTP in the airgapped DC
  ckpctl bundle create  [flags]   # bake a portable airgap bundle (images+packages+binaries) on a connected box
  ckpctl bundle install [flags]   # on the airgapped target: unpack the bundle, serve it locally, and deploy
  ckpctl addon    [flags]   # install/upgrade/delete cluster add-ons via Helm (list: ckpctl addon list)
  ckpctl node     [flags]   # day-2: add or delete a master/worker node
  ckpctl registry-auth [flags] # day-2: set a private-registry credential on every node
  ckpctl registry-mirror [flags] # day-2: pull one registry's images from a mirror instead (--upstream/--mirror)
  ckpctl velero install [--s3-* flags]   # install Velero (backup/restore) + configure its S3 backup location
  ckpctl velero <verb> [args...]         # passed straight through to the real velero CLI (backup/restore/schedule/get/...)
  ckpctl upgrade  [flags]   # day-2: rolling Kubernetes upgrade (canary + pause/resume; also: upgrade status|history)
  ckpctl uninstall [flags]  # tear the cluster down (kubeadm reset + cleanup on every node)
  ckpctl cluster-backup backup   [flags]   # snapshot etcd + cluster PKI to S3, independent of the API server
  ckpctl cluster-backup restore  [flags]   # restore control-plane state from a backup (works even if masters are down)
  ckpctl cluster-backup schedule [flags]   # install/remove a systemd timer on the masters for automatic backups
  ckpctl cluster-backup status   [flags]   # list recent scheduled-backup results
  ckpctl cluster-backup verify   [flags]   # decrypt + validate recent backups
  ckpctl cis-scan  [flags]  # run a CIS Benchmark scan (kube-bench) and print the pass/fail summary
  ckpctl cis approve-kubelet-certs [flags]  # approve pending kubelet serving CSRs (CIS 1.2.5)
  ckpctl inputs     # list EVERY input ckpctl accepts (flags, --prereq form, --cluster-config) + how to pass them
  ckpctl versions   # CKP k8s versions the embedded bundle manifest pins
  ckpctl version

run `+"`ckpctl <subcommand> -h`"+` for subcommand flags.
`)
}

// cmdInputs is the self-describe reference: it prints the three ways to drive
// ckpctl (CLI flags, the --prereq YAML form, and a --cluster-config JSON) and dumps
// every shared flag (name / default / purpose) by walking the actual flag sets,
// so it never drifts from the code. Subcommand-specific flags are pointed at
// `ckpctl <cmd> -h`, so an operator can see, from the binary, every value they
// can set.
func cmdInputs() {
	fmt.Println(`ckpctl inputs — everything you can pass, and how

Three ways to provide input (highest precedence first):
  1. CLI flags            e.g. ckpctl deploy --masters ... --vip ... --no-kube-vip
  2. --prereq <form.yaml> the readiness form (recommended); see examples/ckp-prereqs.yaml
  3. --cluster-config <ckp.json> a cluster-config JSON, same shape as ckpctl-state.json (advanced)
Day-2 commands (addon/node/uninstall) auto-read the cluster config from ./ckpctl-state.json
when run from the deploy directory. CLI flags override the form/config. SSH password is
runtime-only ($CKP_SSH_PASSWORD
or --ssh-password), never read from the form.`)

	// Build the shared flag sets and print them, grouped, straight from the code.
	var c cliFlags
	fsCommon := flag.NewFlagSet("common", flag.ContinueOnError)
	registerCommon(fsCommon, &c)
	registerValidate(fsCommon, &c)

	type frow struct{ name, def, usage string }
	var rows []frow
	fsCommon.VisitAll(func(f *flag.Flag) {
		def := f.DefValue
		if def == "" {
			def = "-"
		}
		rows = append(rows, frow{"--" + f.Name, def, f.Usage})
	})
	sort.Slice(rows, func(i, j int) bool { return rows[i].name < rows[j].name })

	fmt.Println("\nShared flags (accepted by validate/deploy and most subcommands):")
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  FLAG\tDEFAULT\tPURPOSE")
	fmt.Fprintln(tw, "  ----\t-------\t-------")
	for _, r := range rows {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", r.name, r.def, r.usage)
	}
	tw.Flush()

	fmt.Println(`
Subcommand-specific flags — run:  ckpctl <subcommand> -h
  (deploy: --from/--state/--addons/--addon-values/--skip-validation;
   bundle create/install, mirror, addon, node, uninstall, cluster-backup have their own too.)

--prereq form fields (see examples/ckp-prereqs.yaml for a complete commented sample):
  customer.name
  ckp: selected_os, k8s_version, ckp_distro, master_nodes[], worker_nodes[], vip,
       network_interface, selected_cni, cni_version, calico_encapsulation, join_cidr,
       ovn_tunnel_type, pod_network_cidr, schedule_workload_to_master, ansible_user,
       apiserver_cert_sans[],
       auth_method, ansible_ssh_key_path, addons[], metallb.enabled
  ckp.registry: docker_reg, docker_repo, reg_username, reg_password, registry_name,
                registry_node_ip, use_local_reg, plain_http, insecure, ca_file
  ckp.packages: local_repo/apt_repo/yum_repo, install[]
  components: k8s_csi_driver, csi_endpoint/storage_endpoint

Add-ons:            ckpctl addon list        (names + versions)
Pinned k8s versions: ckpctl versions
Full reference:      README.md ("Inputs reference")`)
}

// cmdVersions prints the k8s versions the embedded BYOH bundle manifest pins,
// for both OS families (Ubuntu .deb bundle and RedHat/Rocky .rpm bundle).
func cmdVersions() {
	fmt.Printf("CKP BYOH bundle — default images:\n  ubuntu: %s\n  rhel:   %s\n",
		bundle.DefaultImage(), bundle.DefaultImageRedhat())
	fmt.Println("pinned k8s versions (use --k8s-version <v> [--os ubuntu|rhel]; others derive tag v<version>):")
	for _, v := range bundle.Versions() {
		ui, tag, _ := bundle.Lookup(model.OSUbuntu, v)
		ri, _, _ := bundle.Lookup(model.OSRHEL, v)
		fmt.Printf("  %-10s tag %-10s ubuntu=%s  rhel=%s\n", v, tag, ui, ri)
	}
}

// ---- shared flags ----

type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// csvSlice is a repeatable flag that ALSO splits each occurrence on commas, so
// both "--f a,b" and "--f a --f b" yield [a b]. stringSlice (repeat-only) is
// left alone because --dns relies on its exact behaviour.
type csvSlice []string

func (s *csvSlice) String() string { return strings.Join(*s, ",") }
func (s *csvSlice) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

type cliFlags struct {
	clusterConfig string
	prereq        string

	masters       string
	workers       string
	masterNodeIPs string
	workerNodeIPs string
	vip           string

	k8sVersion     string
	osName         string
	registry       string
	pkgMirror      string
	podCIDR        string
	serviceCIDR    string
	online         bool
	byoh           bool
	byohImage      string
	byohTag        string
	byohImgpkg     string
	byohGPGKey     string
	regUser        string
	regPass        string
	regPlain       bool
	regInsecure    bool
	regCA          string
	regName        string
	regNodeIP      string
	cni            string
	ciliumVersion  string
	calicoVersion  string
	calicoEncap    string
	calicoMTU      int
	kubeOVNVer     string
	joinCIDR       string
	ovnTunnel      string
	sshUser        string
	sshKey         string
	sshPassword    string
	dryRun         bool
	skipValidation bool

	scheduleOnMaster bool

	apiServerCertSANs csvSlice

	kubeVIP          bool
	noKubeVIP        bool
	kubeVIPVer       string
	kubeVIPIface     string
	networkInterface string
	kubeVIPMode      string
	kubeVIPSvc       bool

	// validate-only
	minCPU      int
	minMem      int
	minNICSpeed int
	noPortCheck bool
	mtu         int
	dns         stringSlice
	csiBackend  string
	csiEndpoint string

	hardening string

	// deploy-only
	from      string
	state     string
	addonsCSV string

	// mirror-only
	to         string
	toPlain    bool
	toInsecure bool
	toCA       string
	images     string // mirror: file of arbitrary image refs (delta mode)

	// addon-only (ad-hoc chart)
	chart             string
	chartValues       string
	namespace         string
	addonValuesCSV    string
	noMetricsServer   bool
	addonCheckTimeout time.Duration

	// apt repo (offline OS packages)
	aptRepo     string
	aptPackages string
	gatherOut   string
	serveDir    string
	serveAddr   string
}

func registerCommon(fs *flag.FlagSet, c *cliFlags) {
	fs.StringVar(&c.clusterConfig, "cluster-config", "", "path to a cluster-config JSON (same shape as ckpctl-state.json); flags override its values")
	fs.StringVar(&c.prereq, "prereq", "", "path to a CKP readiness-form YAML; maps it to a cluster config (alternative to --cluster-config; flags still override)")

	fs.StringVar(&c.masters, "masters", "", "comma-separated master mgmt IPs")
	fs.StringVar(&c.workers, "workers", "", "comma-separated worker mgmt IPs")
	fs.StringVar(&c.masterNodeIPs, "master-node-ips", "", "comma-separated master advertise (cluster-VLAN) IPs, aligned with --masters")
	fs.StringVar(&c.workerNodeIPs, "worker-node-ips", "", "comma-separated worker advertise IPs, aligned with --workers")
	fs.StringVar(&c.vip, "vip", "", "control-plane VIP (required for multi-master)")
	fs.BoolVar(&c.scheduleOnMaster, "schedule-workload-to-master", false, "allow ordinary workloads on control-plane nodes (removes the NoSchedule taint). Implicit for a single-node cluster; set it explicitly for a masters-only cluster with NO workers, or nothing (incl. CoreDNS) can schedule.")

	fs.Var(&c.apiServerCertSANs, "apiserver-cert-extra-sans", "extra SANs (DNS names or IPs) for the kube-apiserver serving cert, on top of kubeadm's own. Comma-separated and/or repeatable. Needed when the API is reached over a public DNS name or load-balancer address that is not the VIP; set it at INSTALL time — adding one later means regenerating certs on every master.")

	fs.StringVar(&c.k8sVersion, "k8s-version", "", "Kubernetes version, e.g. 1.35.6")
	fs.StringVar(&c.osName, "os", "", "node OS family: ubuntu (default, .deb) | rhel (RedHat/Rocky, .rpm); aliases rocky/redhat accepted")
	fs.StringVar(&c.registry, "registry", "", "OCI registry mirror, e.g. registry.local:5000")
	fs.StringVar(&c.pkgMirror, "pkg-mirror", "", "apt/yum package mirror base URL")
	fs.StringVar(&c.podCIDR, "pod-cidr", "", "pod network CIDR (default "+model.DefaultPodCIDR+")")
	fs.StringVar(&c.serviceCIDR, "service-cidr", "", "service network CIDR (default "+model.DefaultServiceCIDR+")")
	fs.BoolVar(&c.online, "online", false, "use public upstream sources (pkgs.k8s.io, Docker repo, registry.k8s.io) instead of the airgap mirror")
	fs.BoolVar(&c.byoh, "byoh", false, "CKP distro: install kubeadm/kubelet/kubectl + containerd from the signed BYOH bundle via imgpkg (not public kubeadm)")
	fs.StringVar(&c.byohImage, "byoh-image", "", "BYOH bundle repo under --registry (default "+model.DefaultBYOHImage+")")
	fs.StringVar(&c.byohTag, "byoh-tag", "", "optional tag suffix after v<k8s-version> for the BYOH bundle")
	fs.StringVar(&c.byohImgpkg, "byoh-imgpkg", "", "(unused; ckpctl pulls the bundle natively — kept for compatibility)")
	fs.StringVar(&c.byohGPGKey, "byoh-gpg-key", "", "optional override for the embedded coredge GPG key (local path)")
	fs.StringVar(&c.regUser, "reg-user", "", "registry username for image/bundle pulls (default anonymous)")
	fs.StringVar(&c.regPass, "reg-pass", "", "registry password for image/bundle pulls (default anonymous); or set CKP_REG_PASSWORD to keep it out of ckpctl's own argv")
	fs.BoolVar(&c.regPlain, "registry-plain-http", false, "the --registry is plain HTTP (airgap local registry, e.g. host:5000)")
	fs.BoolVar(&c.regInsecure, "registry-insecure", false, "skip TLS verification for --registry (self-signed local registry)")
	fs.StringVar(&c.regCA, "registry-ca", "", "PEM CA file to trust for --registry TLS (uploaded to nodes' containerd)")
	fs.StringVar(&c.regName, "registry-name", "", "DNS alias for the local registry (e.g. registry.ckp.local); used in all node-facing refs and resolved via an /etc/hosts entry ckpctl writes. Set --registry to <name>:<port> too.")
	fs.StringVar(&c.regNodeIP, "registry-node-ip", "", "address --registry-name resolves to on the nodes (default: the bootstrap master)")
	fs.StringVar(&c.aptRepo, "apt-repo", "", "local flat apt repo URL for offline OS packages (e.g. http://10.20.1.4:8080)")
	fs.StringVar(&c.aptPackages, "apt-packages", "", "comma-separated OS packages to install from --apt-repo (e.g. socat,conntrack,nfs-common)")
	fs.StringVar(&c.cni, "cni", "", "CNI to install: calico | cilium | kubeovn | none (default: inferred from version flags)")
	fs.StringVar(&c.ciliumVersion, "cilium-version", "", "Cilium chart/image version for the cni phase")
	fs.StringVar(&c.calicoVersion, "calico-version", "", "Calico/tigera-operator version, e.g. v3.29.1 (default "+model.DefaultCalicoVersion+")")
	fs.StringVar(&c.calicoEncap, "calico-encapsulation", "", "Calico encapsulation: VXLAN | VXLANCrossSubnet | IPIP | IPIPCrossSubnet | None (default "+model.DefaultCalicoEncap+"; IPIP is blocked on Azure)")
	fs.IntVar(&c.calicoMTU, "calico-mtu", 0, "Calico veth/tunnel MTU (0 = auto-detect; like k8s-ansible mtu)")
	fs.StringVar(&c.kubeOVNVer, "kube-ovn-version", "", "Kube-OVN chart/image version, e.g. v1.15.17 (default "+model.DefaultKubeOVNVersion+"); Calico replacement, --cni kubeovn")
	fs.StringVar(&c.joinCIDR, "join-cidr", "", "Kube-OVN join subnet (node<->pod traffic); must not overlap pod/service CIDRs or the node network (default "+model.DefaultJoinCIDR+")")
	fs.StringVar(&c.ovnTunnel, "ovn-tunnel-type", "", "Kube-OVN overlay tunnel type: geneve | vxlan | stt (default "+model.DefaultOVNTunnelType+")")
	fs.StringVar(&c.sshUser, "ssh-user", "", "ssh user (default "+model.DefaultSSHUser+")")
	fs.StringVar(&c.sshKey, "ssh-key", "", "ssh private key path")
	fs.StringVar(&c.sshPassword, "ssh-password", "", "ssh password — bootstraps a key on first connect, then uses key auth (or set $CKP_SSH_PASSWORD)")
	fs.StringVar(&c.hardening, "hardening", "", "security profile: baseline (default) | cis (full CIS control set + node file-permission hardening)")
	fs.BoolVar(&c.dryRun, "dry-run", false, "print actions without changing anything")

	fs.BoolVar(&c.kubeVIP, "kube-vip", false, "force-enable the kube-vip control-plane VIP daemon")
	fs.BoolVar(&c.noKubeVIP, "no-kube-vip", false, "disable kube-vip (use an external LB for the VIP)")
	fs.StringVar(&c.kubeVIPVer, "kube-vip-version", "", "kube-vip image version (default auto: k8s>=1.34 -> v1.1.1 else v0.6.2)")
	fs.StringVar(&c.networkInterface, "network-interface", "", "host NIC for cluster networking — Calico autodetection + kube-vip VIP (default: auto-detect; like k8s-ansible network_interface)")
	fs.StringVar(&c.kubeVIPIface, "kube-vip-interface", "", "NIC for the VIP only (overrides --network-interface for kube-vip; default: auto-detect from each master's advertise IP)")
	fs.StringVar(&c.kubeVIPMode, "kube-vip-mode", "", "kube-vip mode: arp (default) or bgp")
	fs.BoolVar(&c.kubeVIPSvc, "kube-vip-services", false, "also advertise Service type=LoadBalancer via kube-vip (default off; MetalLB is the service LB)")
}

// stateFileOf returns the deploy state path a command should read. Only some
// commands register --state; the rest leave c.state empty and must keep the
// historical default rather than reading a path of "".
func stateFileOf(c *cliFlags) string {
	if s := strings.TrimSpace(c.state); s != "" {
		return s
	}
	return "ckpctl-state.json"
}

func registerValidate(fs *flag.FlagSet, c *cliFlags) {
	d := validate.DefaultOptions()
	fs.IntVar(&c.minCPU, "min-cpu", d.MinCPU, "minimum vCPU per node")
	fs.IntVar(&c.minMem, "min-mem", d.MinMemMB, "minimum RAM (MB) per node")
	fs.IntVar(&c.minNICSpeed, "min-nic-speed", d.MinNICSpeedMbps, "minimum negotiated cluster-NIC speed in Mb/s (0 = report it, never fail). "+
		"Set it to what the site was specified at: a link that trains to 1G where 10G was ordered installs fine and is simply slow, "+
		"which is near-impossible to diagnose from inside Kubernetes later")
	fs.BoolVar(&c.noPortCheck, "no-port-check", false, "skip inter-node firewall path checks")
	fs.IntVar(&c.mtu, "mtu", 0, "if >0, DF-bit ping between nodes at this MTU")
	fs.Var(&c.dns, "dns", "DNS assertion to resolve from bastion AND cluster-side; repeatable; FQDN or name=ip")
	fs.StringVar(&c.csiBackend, "csi-backend", "", "storage backend to probe for reachability before deploy: iscsi|nfs|cinder|ceph|trident")
	fs.StringVar(&c.csiEndpoint, "csi-endpoint", "", "storage backend endpoint to probe as host[:port] (portal/array/API)")
}

// resolveAddonValues makes an addon_values path in a cluster config mean what
// its reader assumes: beside the config that names it.
//
// A path typed as --addon-values is relative to the shell's working directory,
// which is where the operator typed it. A path INSIDE a config file is not: the
// config is committed next to the values file it names, and it is read from
// wherever ckpctl happens to run. A pipeline composes the config into a scratch
// directory and runs from another, so every relative path pointed at nothing —
// and the add-on installed with catalog defaults, quietly, while the site values
// it was supposed to use sat beside the config all along. Reported in review.
//
// Missing files are NOT rejected here. This runs for every command that takes a
// cluster config, and `info` or `validate` have no business failing over a
// values file they will never read; the check belongs where the file is used,
// which is installAddonsPostDeploy.
func resolveAddonValues(cfg *model.Config, configPath string) {
	if cfg == nil || len(cfg.AddonValues) == 0 {
		return
	}
	// ABSOLUTE, not merely joined. filepath.Join keeps a relative base, so
	// `--cluster-config environments/dev.json` produced `environments/vals.yaml`
	// — still relative. deploy saves that into its state snapshot, and reading
	// that snapshot back later as a cluster config resolves it a SECOND time,
	// against wherever the snapshot lives. The path then points at a file that
	// is not there, or worse at a different one. A path resolved once must stop
	// being resolvable. Reported in review.
	dir, err := filepath.Abs(filepath.Dir(configPath))
	if err != nil {
		// Nothing to fall back to but the old behaviour, which is still better
		// than dropping the mapping entirely.
		dir = filepath.Dir(configPath)
	}
	for name, p := range cfg.AddonValues {
		if p != "" && !filepath.IsAbs(p) {
			cfg.AddonValues[name] = filepath.Join(dir, p)
		}
	}
}

// regPassword resolves the registry password: the flag if given, the
// environment otherwise.
//
// registerCommon installs the --reg-pass help text — including the sentence
// promising CKP_REG_PASSWORD — for deploy, mirror, addon, upgrade and the rest,
// so a fallback that only one command read meant every other command advertised
// an escape it silently ignored. Putting it in buildConfig fixed most of them
// and missed `mirror`, which never builds a Config and read the flag field
// directly: the help still promised the variable and mirror still ignored it.
// Reported in review, twice.
//
// So the rule lives in ONE function and every path asks it, whether or not that
// path has a Config. It also matters beyond the help text: deploy authenticates
// to fetch the bundle and writes containerd auth during baseline, so a pipeline
// building a cluster on a private registry needs this on deploy, not only on
// registry-auth.
func regPassword(flagValue string, given bool) string {
	// GIVEN, not non-empty. Testing the value could not tell an omitted flag from
	// an explicitly empty one, so a pipeline running `--reg-pass "$SECRET"` with
	// SECRET unset — the ordinary way that goes wrong — silently pulled a
	// different, stale credential out of the environment instead of reaching the
	// empty-password refusal this PR exists for. An explicit flag wins whatever
	// it says: that is what flag-over-environment means, and it is the only rule
	// under which the refusal can ever fire. Reported in review.
	if given {
		return flagValue
	}
	return os.Getenv("CKP_REG_PASSWORD")
}

// srcCreds is the credential for the SOURCE registry, for the commands that
// pull without building a Config.
func (c *cliFlags) srcCreds(fs *flag.FlagSet) oci.Creds {
	return oci.Creds{User: c.regUser, Pass: regPassword(c.regPass, flagSet(fs, "reg-pass"))}
}

// buildConfig loads the base cluster config (a --prereq form YAML or a --cluster-config
// JSON, if any) then overlays explicitly-set flags on top.
func buildConfig(fs *flag.FlagSet, c *cliFlags) (*model.Config, error) {
	// Leftover positional args mean flag parsing stopped early — the classic
	// case is a space-separated node list (`--masters ip1 ip2`), which silently
	// drops every flag after the first bare value and surfaces as a baffling
	// downstream error ("empty kubernetes version"). Name the real cause here.
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q — every flag after it was ignored. Node lists are COMMA-separated: --masters m1,m2,m3 --workers w1,w2", fs.Arg(0))
	}
	cfg := &model.Config{}
	switch {
	case c.prereq != "" && c.clusterConfig != "":
		return nil, fmt.Errorf("use either --prereq or --cluster-config, not both")
	case c.prereq != "":
		loaded, rep, err := prereq.LoadFile(c.prereq)
		if err != nil {
			return nil, err
		}
		cfg = loaded
		fmt.Fprintln(os.Stderr, rep.String())
	case c.clusterConfig != "":
		// Two shapes reach this flag, and the help text promises both work:
		// a bare cluster config, and ckpctl-state.json — which wraps that same
		// config under a "config" key alongside the deploy journal. Unmarshalling
		// the wrapper straight into Config silently produced an EMPTY config, and
		// the failure surfaced much later as "no master in the cluster config",
		// pointing at the file rather than at the parse.
		//
		// Try the state shape first: it is the file operators actually have in
		// front of them, since ckpctl writes it.
		if loaded, err := deploy.LoadConfigFromState(c.clusterConfig); err == nil {
			cfg = loaded
			fmt.Fprintf(os.Stderr, "using cluster config from %s (--cluster-config, deploy-state shape)\n", c.clusterConfig)
			// NOT re-based. A state snapshot is not a config file that names
			// paths beside itself: a path that arrived via --addon-values is
			// relative to the working directory the operator typed it in, on
			// purpose, and it is that string which gets persisted. One that came
			// from a config file was already made absolute before the snapshot
			// was written, so it needs nothing here either.
			//
			// Re-basing made the SAME state resolve differently depending on how
			// it was loaded — through --cluster-config it moved, through the
			// implicit state fallback below it did not, and the fallback does not
			// call this function at all. Reported in review.
			break
		}
		b, err := os.ReadFile(c.clusterConfig)
		if err != nil {
			return nil, fmt.Errorf("read cluster-config: %w", err)
		}
		if err := json.Unmarshal(b, cfg); err != nil {
			return nil, fmt.Errorf("parse cluster-config %s: %w", c.clusterConfig, err)
		}
		if len(cfg.Masters) == 0 {
			return nil, fmt.Errorf("cluster-config %s has no masters — it parsed, but no cluster came out of it. "+
				"Expected either a bare cluster config or a ckpctl-state.json written by a deploy", c.clusterConfig)
		}
		resolveAddonValues(cfg, c.clusterConfig)
		fmt.Fprintf(os.Stderr, "using cluster config from %s (--cluster-config, bare config shape)\n", c.clusterConfig)
	default:
		// No cluster config given: fall back to the deploy's saved state in the
		// working directory, so day-2 commands (addon/node/uninstall) run from the
		// deploy directory without re-passing --masters/--ssh-* every time.
		// Explicit flags still overlay whatever the snapshot holds.
		// c.state where the command registers --state, the default otherwise.
		// Commands without that flag leave it empty, which must keep meaning
		// ./ckpctl-state.json rather than becoming a read of "".
		sp := stateFileOf(c)
		if st, err := deploy.LoadConfigFromState(sp); err == nil {
			fmt.Fprintf(os.Stderr, "using cluster config from %s (deploy state); pass --cluster-config/--prereq/--masters to override\n", sp)
			cfg = st
		}
	}

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	if set["masters"] {
		cfg.Masters = nodesFromIPs(c.masters, model.RoleMaster)
	}
	if set["workers"] {
		cfg.Workers = nodesFromIPs(c.workers, model.RoleWorker)
	}
	if set["master-node-ips"] {
		applyNodeIPs(cfg.Masters, c.masterNodeIPs)
	}
	if set["worker-node-ips"] {
		applyNodeIPs(cfg.Workers, c.workerNodeIPs)
	}
	overlayStr(set, "vip", c.vip, &cfg.VIP)
	if set["schedule-workload-to-master"] {
		cfg.ScheduleOnMaster = c.scheduleOnMaster
	}
	if set["apiserver-cert-extra-sans"] {
		cfg.APIServerCertSANs = c.apiServerCertSANs
	}
	overlayStr(set, "k8s-version", c.k8sVersion, &cfg.K8sVersion)
	overlayStr(set, "os", c.osName, &cfg.OS)
	overlayStr(set, "registry", c.registry, &cfg.Registry)
	overlayStr(set, "pkg-mirror", c.pkgMirror, &cfg.PkgMirror)
	overlayStr(set, "pod-cidr", c.podCIDR, &cfg.PodCIDR)
	overlayStr(set, "service-cidr", c.serviceCIDR, &cfg.ServiceCIDR)
	if c.calicoMTU != 0 {
		cfg.CalicoMTU = c.calicoMTU
	}
	if set["online"] {
		cfg.Online = c.online
	}
	if set["byoh"] {
		cfg.BYOH = c.byoh
	}
	overlayStr(set, "byoh-image", c.byohImage, &cfg.BYOHImage)
	overlayStr(set, "byoh-tag", c.byohTag, &cfg.BYOHTag)
	overlayStr(set, "byoh-imgpkg", c.byohImgpkg, &cfg.BYOHImgpkg)
	overlayStr(set, "byoh-gpg-key", c.byohGPGKey, &cfg.BYOHGPGKey)
	overlayStr(set, "reg-user", c.regUser, &cfg.RegUser)
	overlayStr(set, "reg-pass", c.regPass, &cfg.RegPass)
	if set["registry-plain-http"] {
		cfg.RegistryPlain = c.regPlain
	}
	if set["registry-insecure"] {
		cfg.RegistryInsecure = c.regInsecure
	}
	overlayStr(set, "registry-ca", c.regCA, &cfg.RegistryCA)
	overlayStr(set, "registry-name", c.regName, &cfg.RegistryName)
	overlayStr(set, "registry-node-ip", c.regNodeIP, &cfg.RegistryNodeIP)
	overlayStr(set, "apt-repo", c.aptRepo, &cfg.AptRepo)
	if set["apt-packages"] {
		cfg.AptPackages = splitCSV(c.aptPackages)
	}
	overlayStr(set, "cni", c.cni, &cfg.CNI)
	overlayStr(set, "cilium-version", c.ciliumVersion, &cfg.CiliumVersion)
	overlayStr(set, "calico-version", c.calicoVersion, &cfg.CalicoVersion)
	overlayStr(set, "calico-encapsulation", c.calicoEncap, &cfg.CalicoEncapsulation)
	overlayStr(set, "kube-ovn-version", c.kubeOVNVer, &cfg.KubeOVNVersion)
	overlayStr(set, "join-cidr", c.joinCIDR, &cfg.JoinCIDR)
	overlayStr(set, "ovn-tunnel-type", c.ovnTunnel, &cfg.OVNTunnelType)
	overlayStr(set, "ssh-user", c.sshUser, &cfg.SSHUser)
	overlayStr(set, "ssh-key", c.sshKey, &cfg.SSHKey)
	overlayStr(set, "ssh-password", c.sshPassword, &cfg.SSHPassword)
	if cfg.SSHPassword == "" {
		cfg.SSHPassword = os.Getenv("CKP_SSH_PASSWORD") // keep the secret out of argv/history
	}
	// The environment is the LAST resort, not an override.
	//
	// This replaced cfg.RegPass wholesale whenever --reg-pass was not typed, so a
	// password that came from --prereq or --cluster-config was thrown away: with
	// no variable set it became empty, and with one set it was silently
	// overridden by a different credential. The flag still wins even when empty
	// — that is what makes an explicitly blank --reg-pass reach the
	// empty-password refusal — but a value some other source already supplied
	// must survive. Reported in review.
	if !set["reg-pass"] && cfg.RegPass == "" {
		cfg.RegPass = os.Getenv("CKP_REG_PASSWORD")
	}

	overlayStr(set, "kube-vip-version", c.kubeVIPVer, &cfg.KubeVIP.Version)
	overlayStr(set, "network-interface", c.networkInterface, &cfg.NetworkInterface)
	overlayStr(set, "kube-vip-interface", c.kubeVIPIface, &cfg.KubeVIP.Interface)
	overlayStr(set, "kube-vip-mode", c.kubeVIPMode, &cfg.KubeVIP.Mode)
	if set["kube-vip-services"] {
		cfg.KubeVIP.Services = c.kubeVIPSvc
	}
	if set["no-kube-vip"] && c.noKubeVIP {
		b := false
		cfg.KubeVIP.Enabled = &b
	} else if set["kube-vip"] && c.kubeVIP {
		b := true
		cfg.KubeVIP.Enabled = &b
	}
	if set["no-metrics-server"] {
		cfg.NoMetricsServer = c.noMetricsServer
	}
	if len(c.dns) > 0 {
		cfg.DNS = append(cfg.DNS, c.dns...)
	}
	overlayStr(set, "csi-backend", c.csiBackend, &cfg.StorageBackend)
	overlayStr(set, "csi-endpoint", c.csiEndpoint, &cfg.StorageEndpoint)
	overlayStr(set, "hardening", c.hardening, &cfg.Hardening)
	if set["addons"] {
		cfg.Addons = splitCSV(c.addonsCSV)
	}
	if set["addon-values"] {
		m := map[string]string{}
		for _, pair := range splitCSV(c.addonValuesCSV) {
			name, path, ok := strings.Cut(pair, "=")
			if !ok || strings.TrimSpace(name) == "" || strings.TrimSpace(path) == "" {
				return nil, fmt.Errorf("--addon-values: want <addon>=<values.yaml>[,...], got %q", pair)
			}
			if _, err := os.Stat(path); err != nil {
				return nil, fmt.Errorf("--addon-values %s: %w", name, err)
			}
			// ABSOLUTE before it goes any further. The flag is relative to the
			// working directory the operator typed it in, which is right — but
			// the deploy snapshot persists whatever string it was given, and a
			// later run loading that state from a different directory then reads
			// a different file, or none. Resolving here means everything stored
			// is already absolute, so the state needs no re-basing when it is
			// read back (and re-basing it there was its own bug). Reported in
			// review.
			if abs, err := filepath.Abs(path); err == nil {
				path = abs
			}
			m[strings.TrimSpace(name)] = path
		}
		cfg.AddonValues = m
	}

	cfg.DryRun = c.dryRun
	cfg.ApplyDefaults()
	return cfg, nil
}

// flagSet reports whether name was typed on THIS command line (as opposed to
// arriving from a config/state file default).
func flagSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// detectStatePath finds the local ckpctl-state.json a day-2 command (node
// add/cordon/uncordon/drain/remove) should read/write, unless an explicit
// --prereq/--cluster-config already names a different source of truth for
// the inventory (in which case there's no local state file to associate
// with — the caller is describing the cluster some other way). NOT used by
// uninstall — see uninstallCheckpointPath, which has different requirements.
// Returns "" (not an error) when the file simply doesn't exist — that's the
// normal case for a fresh working directory. A present-but-unreadable file
// (permissions/IO) fails loudly rather than silently skipping persistence,
// which would otherwise look identical to "no state file here" and quietly
// drop whatever the caller was about to save into it.
func detectStatePath(c *cliFlags) (string, error) {
	if c.prereq != "" || c.clusterConfig != "" {
		return "", nil
	}
	switch _, statErr := os.Stat("ckpctl-state.json"); {
	case statErr == nil:
		return "ckpctl-state.json", nil
	case os.IsNotExist(statErr):
		return "", nil
	default:
		return "", fmt.Errorf("stat ckpctl-state.json: %w", statErr)
	}
}

// uninstallCheckpointPath finds the checkpoint file for uninstall to clear,
// independent of how THIS invocation's inventory was supplied. statePath is
// `uninstall --state` (defaults to "ckpctl-state.json", same default `deploy
// --state` uses) — deploy already supports an arbitrary checkpoint path via
// `deploy --state custom.json`, and uninstall must clear that SAME file, not
// always the literal default, or a cluster deployed with a custom --state
// gets reset while custom.json still claims every phase done and the next
// deploy using that state silently no-ops (caught in review).
//
// Unlike detectStatePath, it does NOT skip on --prereq/--cluster-config: an
// operator who passes one of those to describe the teardown target may
// still have a checkpoint file sitting in this directory from an earlier
// plain `ckpctl deploy` here, and leaving that untouched reproduces the
// exact bug this exists to fix — the next plain `ckpctl deploy` in this
// directory reads the stale "every phase done" checkpoint map and silently
// no-ops (issue #75). Returns "" (not an error) when the file simply
// doesn't exist.
//
// Known, accepted scope gap: this does NOT verify the local file describes
// the SAME cluster --cluster-config/--prereq just tore down — a directory
// reused across two genuinely different clusters' deploys could get its
// unrelated checkpoint map cleared. Considered checking the two inventories
// match; not worth the complexity here, since the worst outcome is that
// OTHER cluster's next deploy re-runs already-completed phases (checkpoint
// bookkeeping, not data loss or damage to a live cluster), and reusing one
// directory for multiple distinct clusters is already an unusual practice
// this tool doesn't otherwise guard against.
func uninstallCheckpointPath(statePath string) (string, error) {
	switch _, statErr := os.Stat(statePath); {
	case statErr == nil:
		return statePath, nil
	case os.IsNotExist(statErr):
		return "", nil
	default:
		return "", fmt.Errorf("stat %s: %w", statePath, statErr)
	}
}

func overlayStr(set map[string]bool, name, val string, dst *string) {
	if set[name] {
		*dst = val
	}
}

func nodesFromIPs(csv string, role model.Role) []model.Node {
	var out []model.Node
	for _, ip := range splitCSV(csv) {
		out = append(out, model.Node{MgmtIP: ip, Role: role})
	}
	return out
}

func applyNodeIPs(nodes []model.Node, csv string) {
	ips := splitCSV(csv)
	for i := range nodes {
		if i < len(ips) {
			nodes[i].NodeIP = ips[i]
		}
	}
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// readImageList reads a newline-delimited file of image refs for `mirror --images`.
// Blank lines and `#` comments (whole-line or trailing) are ignored.
func readImageList(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read --images %s: %w", path, err)
	}
	var out []string
	for _, ln := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(ln, '#'); i >= 0 {
			ln = ln[:i]
		}
		if ln = strings.TrimSpace(ln); ln != "" {
			out = append(out, ln)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--images file %s has no image refs", path)
	}
	return out, nil
}

func newRunner(cfg *model.Config) *runner.Runner {
	r := runner.New(cfg)
	r.Log = os.Stderr
	return r
}

// ---- subcommands ----

func cmdValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	registerValidate(fs, c)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	run := newRunner(cfg)
	// Password-only auth: bootstrap the generated key ONCE (same as deploy) before
	// probing. Without this, validate's SSH is BatchMode=yes (key-only) with no key
	// yet installed, so every node fails "Permission denied (publickey,password)"
	// even when the password is correct. No-op when a key is used / no password set.
	if err := run.EnsureKeyAuth(cfg.AllNodes()); err != nil {
		return err
	}
	opt := validate.Options{MinCPU: c.minCPU, MinMemMB: c.minMem, NoPortCheck: c.noPortCheck, MTU: c.mtu, DNS: cfg.DNS, MinNICSpeedMbps: c.minNICSpeed}
	return validate.RunWithOptions(cfg, run, os.Stderr, opt)
}

func cmdDeploy(args []string) error {
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	registerValidate(fs, c)
	fs.BoolVar(&c.skipValidation, "skip-validation", false, "skip the preflight validation gate entirely (escape hatch — failures it would have caught surface mid-deploy instead)")
	fs.StringVar(&c.from, "from", "", "force re-run starting at this phase ("+strings.Join(deploy.Order, ", ")+")")
	fs.StringVar(&c.state, "state", "ckpctl-state.json", "checkpoint state file (resume support)")
	fs.StringVar(&c.addonsCSV, "addons", "", "comma-separated catalog add-ons to install right after the cluster is up (e.g. metallb,longhorn,monitoring); run `ckpctl addon list` for names")
	fs.StringVar(&c.addonValuesCSV, "addon-values", "", "per-add-on values for --addons, as <addon>=<values.yaml> pairs (e.g. metallb=/tmp/metallb.yaml,monitoring=/tmp/mon.yaml); merged after each add-on's catalog defaults, same as `addon install --values`")
	fs.BoolVar(&c.noMetricsServer, "no-metrics-server", false, "do NOT install metrics-server (installed by default so `kubectl top` / HPA work; its install is best-effort — offline needs it bundled)")
	fs.DurationVar(&c.addonCheckTimeout, "addon-check-timeout", 0, "override every --addons post-install check's own --timeout (e.g. 15m) — for a slow or airgapped site where a rollout is still genuinely progressing past an add-on's fixed default (mostly 300s). Default: each check's own baked-in timeout.")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if c.from != "" && !deploy.ValidPhase(c.from) {
		return fmt.Errorf("invalid --from %q; valid phases: %s", c.from, strings.Join(deploy.Order, ", "))
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	run := newRunner(cfg)

	// the validate gate uses the same tuned options as the validate subcommand.
	opt := validate.Options{MinCPU: c.minCPU, MinMemMB: c.minMem, NoPortCheck: c.noPortCheck, MTU: c.mtu, DNS: cfg.DNS, MinNICSpeedMbps: c.minNICSpeed}
	gate := func(cfg *model.Config, r *runner.Runner, log io.Writer) error {
		return validate.RunWithOptions(cfg, r, log, opt)
	}
	if c.skipValidation {
		gate = func(_ *model.Config, _ *runner.Runner, log io.Writer) error {
			fmt.Fprintln(log, "!!! preflight validation SKIPPED (--skip-validation) — problems it would have caught will surface mid-deploy")
			return nil
		}
	}

	d, err := deploy.New(cfg, run, c.state, c.from, os.Stderr, gate)
	if err != nil {
		return err
	}
	if err := d.Deploy(); err != nil {
		return err
	}
	return installAddonsPostDeploy(cfg, run, os.Stderr, !c.noMetricsServer, c.addonCheckTimeout)
}

// addonWeight orders post-deploy add-on installs so dependents land after what
// they need — Rook before CDI/KubeVirt (default StorageClass for DataVolumes),
// CDI before KubeVirt (DataVolume CRDs) — regardless of --addons/form order.
// Not a full DAG: a small, explicit weight table is enough for the handful of
// add-ons with a real ordering constraint today.
func addonWeight(name string) int {
	switch name {
	case "multus":
		// No real ordering dependency on the others below — just installed
		// early since it's a CNI-layer prerequisite other systems (Cloud
		// Orbiter's network-operator) expect present before anything that
		// might create a NetworkAttachmentDefinition.
		return 5
	case "rook-ceph":
		return 10
	case "cdi":
		return 20
	case "kubevirt":
		return 30
	default:
		return 15
	}
}

// installAddonsPostDeploy installs the catalog add-ons requested via --addons /
// the prereq form, once the cluster is up. Unknown names warn and are skipped;
// add-ons needing backend creds (some CSI drivers) are better installed separately
// with `addon install <name> --values …`.
func installAddonsPostDeploy(cfg *model.Config, run *runner.Runner, log io.Writer, installMetrics bool, checkTimeout time.Duration) error {
	ordered := append([]string(nil), cfg.Addons...)
	// metrics-server ships by default so `kubectl top` / HPA work out of the box.
	// Prepend it unless the user already listed it or opted out with
	// --no-metrics-server. Its install is BEST-EFFORT (see the loop): a failure only
	// warns, because it's a nice-to-have and an offline bundle may not carry it.
	if installMetrics && !slices.Contains(ordered, "metrics-server") {
		ordered = append([]string{"metrics-server"}, ordered...)
	}
	if len(ordered) == 0 {
		return nil
	}
	sort.SliceStable(ordered, func(i, j int) bool { return addonWeight(ordered[i]) < addonWeight(ordered[j]) })

	for name := range cfg.AddonValues {
		if !slices.Contains(cfg.Addons, name) {
			fmt.Fprintf(log, "WARN: --addon-values given for %q, which is not in --addons — ignored\n", name)
		}
	}
	// The values files must be there BEFORE anything installs. An add-on whose
	// values file is missing installs with catalog defaults instead — a cluster
	// that comes up looking healthy and is configured for the wrong site — so
	// this is a refusal, not a warning, and it happens before the first install
	// rather than partway through. The flag path has always checked; a path from
	// a config file never did. Reported in review.
	for _, name := range ordered {
		p := cfg.AddonValues[name]
		if p == "" {
			continue
		}
		// metrics-server, when it was PREPENDED rather than requested, keeps its
		// best-effort contract. It is installed by default and its failure only
		// warns, because it is a nice-to-have and an offline bundle may not
		// carry it — so a stale values path for it must not abort a deploy that
		// nobody asked to include it in. Refusing here would have turned the one
		// add-on documented as never fatal into the one that stops everything.
		// Reported in review.
		if name == "metrics-server" && !slices.Contains(cfg.Addons, name) {
			continue
		}
		// An add-on nobody recognises is warned about and skipped further down,
		// and no install ever consumes its values. Refusing here turned a typo in
		// an add-on NAME into a hard stop, on the strength of a values file that
		// was never going to be read — changing documented "warn and skip"
		// behaviour for a case that is not this check's business. Reported in
		// review.
		if _, known := addon.Registry[name]; !known {
			continue
		}
		st, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("add-on %s names the values file %s, which is not there: %w\n"+
				"A path in a cluster config is read relative to that config, not to the working "+
				"directory", name, p, err)
		}
		// A REGULAR file. os.Stat succeeds for a directory too, so a directory
		// named here passed this precheck, earlier add-ons installed, and the
		// run failed partway through when helm could not read it — which is
		// exactly the half-configured cluster checking up front exists to
		// prevent. Reported in review.
		if !st.Mode().IsRegular() {
			return fmt.Errorf("add-on %s names %s as its values file, but that is not a file "+
				"(mode %s) — helm cannot read it, and finding out partway through leaves the "+
				"cluster half configured", name, p, st.Mode().Type())
		}
	}
	fmt.Fprintf(log, "\n=== post-deploy: installing %d add-on(s): %s ===\n", len(ordered), strings.Join(ordered, ", "))
	for _, name := range ordered {
		spec, ok := addon.Registry[name]
		if !ok {
			fmt.Fprintf(log, "WARN: skipping unknown add-on %q (run `ckpctl addon list`)\n", name)
			continue
		}
		opts := addon.Options{Action: addon.Install, Log: log, UserValues: cfg.AddonValues[name], CheckTimeout: checkTimeout}
		if name == "kubevirt" {
			opts.UseEmulation = !validate.HasHardwareVirt(cfg, run)
			if opts.UseEmulation {
				fmt.Fprintf(log, "NOTE [kubevirt]: no node exposes /dev/kvm or vmx/svm — falling back to software emulation (slow, not for production)\n")
			}
		}
		if err := addon.Run(spec, cfg, run, opts); err != nil {
			// metrics-server is a default nice-to-have — don't fail the whole deploy
			// over it (e.g. offline without it bundled). Warn and carry on.
			if name == "metrics-server" && !slices.Contains(cfg.Addons, "metrics-server") {
				fmt.Fprintf(log, "WARN: metrics-server (installed by default) failed — kubectl top / HPA won't work until it's installed; offline runs must bundle it or pass --no-metrics-server. Cause: %v\n", err)
				continue
			}
			return fmt.Errorf("add-on %s: %w", name, err)
		}
	}
	return nil
}

func cmdMirror(args []string) error {
	fs := flag.NewFlagSet("mirror", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c) // reuses --registry (=source), --k8s-version, --cni, --calico-version, --reg-user/pass
	fs.StringVar(&c.to, "to", "", "target local registry host[:port] to mirror into (required)")
	fs.StringVar(&c.from, "from", "", "pull the CKP (coredgeio) images from your CKP registry (e.g. registry.coredge.io/cdc/coredgeio) instead of docker.io/coredgeio; Calico/tigera still come from quay.io. Avoids Docker Hub rate limits; use with --reg-user/--reg-pass")
	fs.BoolVar(&c.toPlain, "to-plain-http", false, "target registry is plain HTTP (e.g. localhost:5000)")
	fs.BoolVar(&c.toInsecure, "to-insecure", false, "skip TLS verification for the target registry (self-signed)")
	fs.StringVar(&c.toCA, "to-ca", "", "PEM CA file to trust for the target registry's TLS")
	fs.StringVar(&c.images, "images", "", "delta mode: file of arbitrary image refs (one per line, # comments) to mirror into --to, preserving repo paths; bypasses the CKP image set. Group images by source registry/creds and run once per group (--reg-user/--reg-pass apply to the source).")
	var noMetricsServer bool
	fs.BoolVar(&noMetricsServer, "no-metrics-server", false, "do NOT mirror the metrics-server chart+image (mirrored by default, matching `bundle create`'s install-by-default contract — a registry seeded by this command is what `ckpctl deploy --registry <mirror>` pulls from, so leaving it out here reproduces the same 'metrics-server silently missing offline' bug this command's --to path exists to avoid)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(c.to) == "" {
		return fmt.Errorf("--to <registry host:port> is required")
	}
	var caPEM []byte
	if c.toCA != "" {
		b, err := os.ReadFile(c.toCA)
		if err != nil {
			return fmt.Errorf("read --to-ca: %w", err)
		}
		caPEM = b
	}
	// delta mode: mirror an explicit list of arbitrary images (e.g. an add-on chart's
	// images) into the hosted registry. No k8s-version / CKP set involved.
	if strings.TrimSpace(c.images) != "" {
		imgs, err := readImageList(c.images)
		if err != nil {
			return err
		}
		return mirror.Images(mirror.ImagesOptions{
			Images:     imgs,
			To:         c.to,
			ToPlain:    c.toPlain,
			ToInsecure: c.toInsecure,
			ToCAPEM:    caPEM,
			SrcCreds:   c.srcCreds(fs),
			DstCreds:   oci.Creds{}, // the hosted local registry is anonymous
			Log:        os.Stderr,
		})
	}
	if strings.TrimSpace(c.k8sVersion) == "" {
		return fmt.Errorf("--k8s-version is required")
	}
	src := c.registry
	if src == "" {
		src = model.DefaultCKPRegistry
	}
	calVer := c.calicoVersion
	if calVer == "" {
		calVer = model.DefaultCalicoVersion
	}
	cni := strings.ToLower(strings.TrimSpace(c.cni))
	kubeVIPVer := c.kubeVIPVer
	if kubeVIPVer == "" {
		kubeVIPVer = model.DefaultKubeVIPVersion(c.k8sVersion)
	}
	return mirror.Run(mirror.Options{
		K8sVersion:        c.k8sVersion,
		OS:                model.NormalizeOS(c.osName),
		Source:            src,
		To:                c.to,
		WithCalico:        cni != "none" && cni != model.CNICilium,
		CalicoVer:         calVer,
		WithKubeVIP:       !c.noKubeVIP, // deploy enables kube-vip by default; mirror it unless explicitly disabled
		KubeVIPVer:        kubeVIPVer,
		WithMetricsServer: !noMetricsServer, // deploy installs it by default; mirror it unless explicitly disabled, matching bundle create
		MetricsServerVer:  model.DefaultMetricsServerChartVersion,
		MetricsServerTag:  model.DefaultMetricsServerImageTag,
		From:              c.from, // consolidated source registry (empty = canonical public upstreams)
		ToPlain:           c.toPlain,
		ToInsecure:        c.toInsecure,
		ToCAPEM:           caPEM,
		SrcCreds:          c.srcCreds(fs),
		DstCreds:          c.srcCreds(fs),
		Log:               os.Stderr,
	})
}

func cmdGatherDebs(args []string) error {
	fs := flag.NewFlagSet("gather-debs", flag.ExitOnError)
	c := &cliFlags{}
	fs.StringVar(&c.aptPackages, "packages", strings.Join(pack.DefaultPackages(model.OSUbuntu), ","),
		"comma-separated packages to gather (closure auto-resolved)")
	fs.StringVar(&c.gatherOut, "out", "./apt-repo", "output directory for the local apt repo (debs + Packages.gz)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pkgs := splitCSV(c.aptPackages)
	if len(pkgs) == 0 {
		return fmt.Errorf("--packages must list at least one package")
	}
	fmt.Fprintf(os.Stderr, "=== gather-debs: %s -> %s (run on Ubuntu matching the target) ===\n", strings.Join(pkgs, ","), c.gatherOut)
	return gather.Debs(pkgs, c.gatherOut, os.Stderr)
}

func cmdGatherRpms(args []string) error {
	fs := flag.NewFlagSet("gather-rpms", flag.ExitOnError)
	c := &cliFlags{}
	var pkgBaseline string
	fs.StringVar(&c.aptPackages, "packages", strings.Join(pack.DefaultPackages(model.OSRHEL), ","),
		"comma-separated packages to gather (closure auto-resolved)")
	fs.StringVar(&c.gatherOut, "out", "./yum-repo", "output directory for the local yum repo (rpms + repodata)")
	fs.StringVar(&pkgBaseline, "pkg-baseline", "", "file of rpms already on the target node image (`NAME EPOCH:VER-REL` per line, or name-only); matching rpms are trimmed after download unless still required at a newer version")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pkgs := splitCSV(c.aptPackages)
	if len(pkgs) == 0 {
		return fmt.Errorf("--packages must list at least one package")
	}
	fmt.Fprintf(os.Stderr, "=== gather-rpms: %s -> %s (run on RHEL/Rocky matching the target) ===\n", strings.Join(pkgs, ","), c.gatherOut)
	return gather.Rpms(pkgs, c.gatherOut, pkgBaseline, os.Stderr)
}

func cmdServeRepo(args []string) error {
	fs := flag.NewFlagSet("serve-repo", flag.ExitOnError)
	c := &cliFlags{}
	fs.StringVar(&c.serveDir, "dir", "./apt-repo", "directory to serve as a flat apt repo (or a createrepo'd yum repo)")
	fs.StringVar(&c.serveAddr, "addr", ":8080", "listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return gather.Serve(c.serveDir, c.serveAddr, os.Stderr)
}

// cmdBundle dispatches `ckpctl bundle create|install`.
func cmdBundle(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: ckpctl bundle <create|install> [flags]")
	}
	switch args[0] {
	case "create":
		return cmdBundleCreate(args[1:])
	case "install":
		return cmdBundleInstall(args[1:])
	case "load":
		return cmdBundleLoad(args[1:])
	case "-h", "--help", "help":
		fmt.Fprint(os.Stderr, "ckpctl bundle <create|install|load>\n  create  — bake a portable airgap bundle on a connected box (CKP, or an app DELTA via --images/--charts/--packages)\n  install — unpack + serve + deploy a CKP bundle on the airgapped target\n  load    — merge an app DELTA bundle into a running cluster's hosted registry + repo (offline)\nrun `ckpctl bundle <sub> -h` for flags.\n")
		return nil
	default:
		return fmt.Errorf("unknown `bundle` subcommand %q (want: create | install | load)", args[0])
	}
}

// cmdBundleCreate bakes the portable bundle (one command for the whole bake flow:
// stand up a registry, mirror images, gather OS packages, pack with the binaries).
func cmdBundleCreate(args []string) error {
	fs := flag.NewFlagSet("bundle create", flag.ContinueOnError)
	var k8s, osName, cni, calico, kubeOVNVer, from, regUser, regPass, aptPkgs, stageDir, tarPath, regBin, helmBin, ckpctlBin, veleroBin string
	var pkgBaseline, bundleVersion string
	var noMetricsServer bool
	var noKubeOVNFetch bool
	var withVelero, withKubeBench bool
	fs.StringVar(&k8s, "k8s-version", "", "Kubernetes version, e.g. 1.35.6 (required)")
	fs.StringVar(&osName, "os", "ubuntu", "target OS family: ubuntu | rhel (RHEL/Rocky)")
	fs.StringVar(&cni, "cni", "calico", "CNI to bundle: calico | cilium | kubeovn | none (kubeovn: chart+images auto-fetched from kubeovn.github.io at bake time — requires network on the bake box; see --no-kubeovn-fetch)")
	fs.StringVar(&calico, "calico-version", "", "Calico version (default "+model.DefaultCalicoVersion+")")
	fs.StringVar(&kubeOVNVer, "kube-ovn-version", "", "Kube-OVN chart/image version to fetch for --cni kubeovn (default "+model.DefaultKubeOVNVersion+")")
	fs.BoolVar(&noKubeOVNFetch, "no-kubeovn-fetch", false, "do NOT auto-fetch the Kube-OVN chart+images for --cni kubeovn — use when the bake box has no network access to kubeovn.github.io; supply them yourself via --charts/--images, see examples/images/kube-ovn.txt (a --charts chart of your OWN Kube-OVN build is detected automatically and skips the fetch on its own — this flag isn't needed for that case)")
	fs.StringVar(&from, "from", "", "CKP source registry for coredgeio images, e.g. registry.coredge.io/cdc/coredgeio (Calico/tigera still come from quay.io)")
	fs.StringVar(&regUser, "reg-user", "", "username for the CKP source registry")
	fs.StringVar(&regPass, "reg-pass", "", "password for the CKP source registry; or set CKP_REG_PASSWORD to keep it out of ckpctl's own argv")
	fs.StringVar(&aptPkgs, "apt-packages", "", "comma-separated OS packages to bundle (default: "+strings.Join(pack.DefaultPackages(model.OSUbuntu), ",")+" — rhel: "+strings.Join(pack.DefaultPackages(model.OSRHEL), ",")+")")
	fs.StringVar(&stageDir, "stage-dir", "./ckp-bundle", "working dir for the bundle contents (registry-data, pkgs, binaries)")
	fs.StringVar(&tarPath, "bundle", "./ckp-bundle.tgz", "output bundle tarball")
	fs.StringVar(&regBin, "registry-bin", "", "path to a `registry` binary (default: found on PATH, else downloaded). Use to carry a CVE-patched from-source build (see docs/vendored-binaries.md).")
	fs.StringVar(&helmBin, "helm-bin", "", "path to a `helm` binary (default: found on PATH, else downloaded). Use to carry a CVE-patched from-source build (see docs/vendored-binaries.md).")
	fs.StringVar(&ckpctlBin, "ckpctl-bin", "", "path to the ckpctl binary to pack into the bundle (default: this binary)")
	fs.BoolVar(&withKubeBench, "with-kube-bench", false, "also carry the kube-bench images in the bundle, so `ckpctl cis-scan` works offline (opt-in — two tags, ~"+"180MB)")
	fs.BoolVar(&withVelero, "with-velero", false, "also carry the velero CLI binary in the bundle, for `ckpctl velero` day-2 commands offline (opt-in — most bundles don't need it, ~50MB)")
	fs.StringVar(&veleroBin, "velero-bin", "", "path to a `velero` binary (default: found on PATH, else downloaded). Ignored unless --with-velero.")
	fs.StringVar(&pkgBaseline, "pkg-baseline", "", "file of rpms already on the target node image (one `NAME EPOCH:VER-REL` per line: `rpm -qa --qf '%{NAME} %{EPOCH}:%{VERSION}-%{RELEASE}\\n'` on a fresh node; name-only lines also accepted); matching rpms are trimmed from the bundle so it doesn't re-ship the base OS, keeping any a shipped rpm still requires at a newer version (rhel only)")
	fs.StringVar(&bundleVersion, "bundle-version", "", "operator-assigned bundle version label (e.g. v4), recorded in the bundle manifest and shown by `bundle install`")
	fs.BoolVar(&noMetricsServer, "no-metrics-server", false, "do NOT carry the metrics-server chart+image in the bundle (it's included by default, matching `ckpctl deploy`'s install-by-default). If you set this, also pass `bundle install`'s own --no-metrics-server — otherwise its best-effort metrics-server install will fail and warn (not silently skip), since the bundle won't have what it needs")
	var images, charts, imageTars string
	fs.StringVar(&images, "images", "", "file of extra image refs to bundle (one per line, # comments; localhost/127.0.0.1 sources pulled plain-http+anon, others HTTPS+--reg-user/pass). WITH --k8s-version: add-on images embedded in the ONE CKP bundle (single-tarball). WITHOUT --k8s-version: an app-delta bundle (load with `ckpctl bundle load`).")
	fs.StringVar(&charts, "charts", "", "comma-separated local chart .tgz paths to include (helm-pushed to the local registry by `bundle install`, or `bundle load` for a delta). Combine with --k8s-version for a single CKP+add-ons bundle.")
	fs.StringVar(&imageTars, "image-tars", "", "comma-separated docker/podman `save` tarballs to carry as images — for an image that exists only as a tar file (e.g. a site-patched virt-controller). Each entry is <path> (named by the repo:tag saved in the tar) or <path>=<repo>:<tag>. Works with and without --k8s-version.")
	if err := fs.Parse(args); err != nil {
		return err
	}
	regPass = regPassword(regPass, flagSet(fs, "reg-pass"))

	var imgList []string
	if strings.TrimSpace(images) != "" {
		list, lerr := readImageList(images)
		if lerr != nil {
			return lerr
		}
		imgList = list
	}
	// FULL bundle: --k8s-version is set. Any --charts/--images then embed the add-on
	// charts + images INTO the one CKP bundle (single-tarball flow) — `bundle install`
	// seeds every image and pushes the charts; no separate `bundle load` needed.
	if strings.TrimSpace(k8s) != "" {
		return pack.Create(pack.CreateOptions{
			OutDir:           stageDir,
			TarPath:          tarPath,
			K8sVersion:       k8s,
			OS:               model.NormalizeOS(osName),
			CNI:              cni,
			CalicoVer:        calico,
			KubeOVNVer:       kubeOVNVer,
			SkipKubeOVNFetch: noKubeOVNFetch,
			NoMetricsServer:  noMetricsServer,
			From:             from,
			SrcCreds:         oci.Creds{User: regUser, Pass: regPass},
			AptPackages:      splitCSV(aptPkgs),
			RegistryBin:      regBin,
			HelmBin:          helmBin,
			CKPCtlBin:        ckpctlBin,
			WithVelero:       withVelero,
			WithKubeBench:    withKubeBench,
			VeleroBin:        veleroBin,
			Images:           imgList,
			ImageTars:        splitCSV(imageTars),
			Charts:           splitCSV(charts),
			Version:          version,
			BundleVersion:    bundleVersion,
			PkgBaseline:      pkgBaseline,
			Log:              os.Stderr,
		})
	}
	// DELTA bundle: no --k8s-version — arbitrary app images + charts + OS packages for
	// an already-running cluster. Carried as one file, loaded with `bundle load`.
	if strings.TrimSpace(images) != "" || strings.TrimSpace(charts) != "" || strings.TrimSpace(imageTars) != "" {
		if strings.TrimSpace(stageDir) == "./ckp-bundle" {
			stageDir = "./ckp-delta"
		}
		if strings.TrimSpace(tarPath) == "./ckp-bundle.tgz" {
			tarPath = "./delta.tgz"
		}
		return pack.CreateDelta(pack.DeltaCreateOptions{
			OutDir:      stageDir,
			TarPath:     tarPath,
			Images:      imgList,
			ImageTars:   splitCSV(imageTars),
			Charts:      splitCSV(charts),
			Packages:    splitCSV(aptPkgs),
			OS:          model.NormalizeOS(osName),
			SrcCreds:    oci.Creds{User: regUser, Pass: regPass},
			RegistryBin: regBin,
			Version:     version,
			Log:         os.Stderr,
		})
	}
	return fmt.Errorf("--k8s-version is required (or pass --images/--image-tars/--charts for an app delta bundle)")
}

// cmdBundleLoad merges an app DELTA bundle (images + charts + OS packages) into a
// running cluster's hosted registry + package repo — offline, on the registry node.
func cmdBundleLoad(args []string) error {
	fs := flag.NewFlagSet("bundle load", flag.ContinueOnError)
	var tarPath, dir string
	var regPort int
	fs.StringVar(&tarPath, "bundle", "", "delta bundle tarball to load (required)")
	fs.StringVar(&dir, "dir", "", "extract dir (default ~/ckp-delta)")
	fs.IntVar(&regPort, "registry-port", 5000, "hosted registry port (used to helm-push carried charts)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(tarPath) == "" {
		return fmt.Errorf("--bundle <delta tarball> is required")
	}
	man, err := pack.Load(pack.LoadOptions{Tar: tarPath, Dir: dir, RegistryPort: regPort, Log: os.Stderr})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "loaded into the hosted stores: %d image(s), %d chart(s), %d package(s)\n",
		man.LoadedImages(), len(man.Charts), len(man.AptPackages))
	return nil
}

// cmdBundleInstall unpacks a bundle on the airgapped target, brings up the local
// registry + package repo from the carried data, and runs the normal deploy
// against those local endpoints (single-node all-in-one by default).
func cmdBundleInstall(args []string) error {
	fs := flag.NewFlagSet("bundle install", flag.ContinueOnError)
	var tarPath, dir, node, masters, workers, vip, sshUser, sshKey, sshPass, state string
	var regPort, repoPort int
	var noDeploy, skipValidation, noKubeVIP, noMetricsServer bool
	var checkTimeout time.Duration
	fs.StringVar(&tarPath, "bundle", "", "bundle tarball to install (required)")
	fs.StringVar(&dir, "dir", "", "extract dir (default ~/ckp-bundle)")
	fs.IntVar(&regPort, "registry-port", 5000, "local image registry port")
	fs.IntVar(&repoPort, "repo-port", 8080, "local OS-package repo port")
	fs.StringVar(&node, "node", "", "this node's reachable IP (default: auto-detect)")
	fs.StringVar(&masters, "masters", "", "master IPs (default: this node — single-node all-in-one)")
	fs.StringVar(&workers, "workers", "", "worker IPs (default: none)")
	fs.StringVar(&vip, "vip", "", "control-plane VIP (required for multi-master)")
	fs.BoolVar(&noKubeVIP, "no-kube-vip", false, "disable kube-vip; the control-plane --vip is served by an EXTERNAL load balancer that must front all masters:6443 (cloud LB / haproxy). Default: kube-vip serves the --vip on the masters.")
	fs.StringVar(&sshUser, "ssh-user", "", "ssh user (default "+model.DefaultSSHUser+")")
	fs.StringVar(&sshKey, "ssh-key", "", "ssh private key path")
	fs.StringVar(&sshPass, "ssh-password", "", "ssh password — bootstraps a key on first connect (or set $CKP_SSH_PASSWORD)")
	fs.StringVar(&state, "state", "ckpctl-state.json", "deploy checkpoint state file (resume support)")
	fs.BoolVar(&noDeploy, "no-deploy", false, "stage the bundle + start the local stores, but skip deploy (print the deploy command instead)")
	fs.BoolVar(&skipValidation, "skip-validation", false, "skip the preflight validation gate entirely (escape hatch — failures it would have caught surface mid-deploy instead)")
	fs.BoolVar(&noMetricsServer, "no-metrics-server", false, "do NOT install metrics-server after deploy (installed by default, same as `ckpctl deploy`; best-effort — only works if the bundle carries it, see `bundle create --no-metrics-server`)")
	fs.DurationVar(&checkTimeout, "addon-check-timeout", 0, "override every post-install check's own --timeout (e.g. 15m) — for a slow or airgapped site where a rollout is still genuinely progressing past its fixed default (mostly 300s). Default: each check's own baked-in timeout.")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(tarPath) == "" {
		return fmt.Errorf("--bundle <tarball> is required")
	}

	st, err := pack.Stage(pack.StageOptions{Tar: tarPath, Dir: dir, NodeIP: node, RegistryPort: regPort, RepoPort: repoPort, Log: os.Stderr})
	if err != nil {
		return err
	}
	verNote := ""
	if st.Manifest.BundleVersion != "" {
		verNote = " bundle " + st.Manifest.BundleVersion + ","
	}
	fmt.Fprintf(os.Stderr, "bundle staged on %s:%s registry %s, apt-repo %s (k8s %s, %s, %d images)\n",
		st.NodeIP, verNote, st.RegistryRef, st.AptRepoURL, st.Manifest.K8sVersion, st.Manifest.OS, st.Manifest.ImageCount)

	// A bundle create --cni kubeovn --no-kubeovn-fetch bake with no chart
	// supplied deliberately records an EMPTY kube_ovn_version in the
	// manifest (see pack.Create's kubeOVNWarnMissing case) — a real,
	// meaningful "this bundle has no working Kube-OVN chart" signal.
	// buildBundleInstallConfig's ApplyDefaults() call backfills any empty
	// KubeOVNVersion to the default the moment it builds cfg, which doesn't
	// change the OUTCOME (the cni phase fails either way, since no chart
	// was ever staged) but silently erases that signal — so warn here,
	// before it's gone, rather than let the operator hit a confusing
	// chart-not-found failure with no link back to what bundle.json already
	// told them at bake time.
	if st.Manifest.CNI == model.CNIKubeOVN && st.Manifest.KubeOVNVer == "" {
		fmt.Fprintln(os.Stderr, "WARN: this bundle's manifest has no Kube-OVN chart version recorded — it was baked with --no-kubeovn-fetch and no Kube-OVN chart in --charts, so it does NOT carry one. The cni phase below will fail; re-bake with a --charts kube-ovn-<ver>.tgz (see examples/images/kube-ovn.txt) or without --no-kubeovn-fetch.")
	}
	if st.Manifest.WithVelero {
		fmt.Fprintln(os.Stderr, "this bundle carries the velero CLI binary — `ckpctl velero` commands work offline with no further setup.")
	}

	// Build the deploy config from the manifest + the local endpoints. Single-node
	// all-in-one by default (this one node); --masters/--workers/--vip scale out.
	cfg := buildBundleInstallConfig(st, masters, workers, vip, sshUser, sshKey, sshPass, noKubeVIP)

	// BEFORE the no-deploy return, not only on the deploy path below. The
	// operator runs the printed `ckpctl deploy` next, and that deploy has no
	// way to learn where the bundle was staged — so record it now, into the
	// state file that deploy will pick up (Copilot review).
	if err := deploy.RecordBundleDir(state, st.Dir); err != nil {
		return fmt.Errorf("recording the bundle location in %s: %w", state, err)
	}
	if noDeploy {
		// Carry --state into the printed command when it is not the default.
		// The bundle location was just recorded there, and a deploy run without
		// it writes a fresh state that has none.
		stateArg := ""
		if state != "ckpctl-state.json" {
			stateArg = fmt.Sprintf(" \\\n    --state %s", state)
		}
		fmt.Fprintf(os.Stderr, "\nstores are up. Deploy with:\n  ckpctl deploy --byoh --os %s --cni %s \\\n    --registry %s --registry-plain-http \\\n    --apt-repo %s --apt-packages %s \\\n    --masters %s --k8s-version %s --ssh-user %s --ssh-password '<pw>'%s\n",
			cfg.OS, cfg.CNI, st.RegistryRef, st.AptRepoURL, strings.Join(cfg.AptPackages, ","),
			st.NodeIP, cfg.K8sVersion, cfg.SSHUser, stateArg)
		return nil
	}

	run := newRunner(cfg)
	opt := validate.Options{MinCPU: validate.DefaultOptions().MinCPU, MinMemMB: validate.DefaultOptions().MinMemMB}
	gate := func(cfg *model.Config, r *runner.Runner, log io.Writer) error {
		return validate.RunWithOptions(cfg, r, log, opt)
	}
	if skipValidation {
		gate = func(_ *model.Config, _ *runner.Runner, log io.Writer) error {
			fmt.Fprintln(log, "!!! preflight validation SKIPPED (--skip-validation) — problems it would have caught will surface mid-deploy")
			return nil
		}
	}
	d, err := deploy.New(cfg, run, state, "", os.Stderr, gate)
	if err != nil {
		return err
	}
	// Record where the bundle was staged, before deploying: --dir means it is
	// not always ~/ckp-bundle, and day-2 commands have no other way to find
	// bundle.json afterwards.
	d.State.BundleDir = st.Dir
	if err := d.Deploy(); err != nil {
		return err
	}
	// Match `ckpctl deploy`'s install-by-default for metrics-server (see
	// installAddonsPostDeploy) — a plain deploy gets this, so a bundle install
	// must too, or `kubectl top` silently doesn't work after an airgapped
	// install. Gated on BOTH the manifest (did this bundle actually carry the
	// chart+image? — st.Manifest.MetricsServer, false for a bundle baked with
	// --no-metrics-server AND for any bundle baked by an older ckpctl that
	// predates this field entirely, correctly skipping the attempt instead of
	// warning "not found" every time) and the operator's own choice at install
	// time (!noMetricsServer).
	return installAddonsPostDeploy(cfg, run, os.Stderr, st.Manifest.MetricsServer && !noMetricsServer, checkTimeout)
}

// buildBundleInstallConfig assembles the deploy config for `bundle install` from
// the staged bundle's manifest/endpoints plus the topology flags. Kept a pure
// function (no I/O beyond the $CKP_SSH_PASSWORD fallback) so the flag wiring —
// notably --no-kube-vip flipping the cluster onto the external-LB path — is
// unit-testable without staging a real bundle.
func buildBundleInstallConfig(st *pack.Staged, masters, workers, vip, sshUser, sshKey, sshPass string, noKubeVIP bool) *model.Config {
	cfg := &model.Config{
		K8sVersion:     st.Manifest.K8sVersion,
		OS:             st.Manifest.OS,
		BYOH:           true,
		CNI:            st.Manifest.CNI,
		CalicoVersion:  st.Manifest.CalicoVer,
		KubeOVNVersion: st.Manifest.KubeOVNVer,
		Registry:       st.RegistryRef,
		RegistryPlain:  true,
		AptRepo:        st.AptRepoURL,
		AptPackages:    st.Manifest.AptPackages,
		VIP:            vip,
		SSHUser:        sshUser,
		SSHKey:         sshKey,
		SSHPassword:    sshPass,
	}
	if masters != "" {
		cfg.Masters = nodesFromIPs(masters, model.RoleMaster)
	} else {
		cfg.Masters = []model.Node{{MgmtIP: st.NodeIP, Role: model.RoleMaster}}
	}
	if workers != "" {
		cfg.Workers = nodesFromIPs(workers, model.RoleWorker)
	}
	// --no-kube-vip: the VIP is served by an external LB, so disable the kube-vip
	// daemon. This flips cfg.ExternalLB() on, which also routes the on-bootstrap
	// kubectl/kubeadm calls at the node-local API (an external LB hairpins a
	// backend's request to the VIP back to itself). Without this, a --vip is
	// auto-served by kube-vip on the masters (KubeVIPEnabled default).
	if noKubeVIP {
		disabled := false
		cfg.KubeVIP.Enabled = &disabled
	}
	if cfg.SSHPassword == "" {
		cfg.SSHPassword = os.Getenv("CKP_SSH_PASSWORD")
	}
	cfg.ApplyDefaults()
	return cfg
}

// cmdAddon manages cluster add-ons via Helm: `ckpctl addon <list|install|upgrade|delete> [name] [flags]`.
// addonDisplayVersion is the version shown by `addon list`: the pinned default
// chart version, "per-k8s" when it's auto-selected by Kubernetes minor, or
// "latest" when unpinned. (The exact install-time version still resolves via
// specVersion() with any --addon-version override.)
func addonDisplayVersion(s addon.Spec) string {
	if strings.TrimSpace(s.Version) != "" {
		return s.Version
	}
	if len(s.VersionByK8s) > 0 {
		return "per-k8s"
	}
	return "latest"
}

func cmdAddon(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: ckpctl addon <list|install|upgrade|delete> [name] [flags]")
	}
	sub := args[0]
	if sub == "list" || sub == "-h" || sub == "--help" || sub == "help" {
		fmt.Println("Available add-ons — install with: ckpctl addon install <name> [flags]")
		fmt.Println()
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  NAME\tVERSION\tDESCRIPTION")
		fmt.Fprintln(tw, "  ----\t-------\t-----------")
		for _, n := range addon.Names() {
			fmt.Fprintf(tw, "  %s\t%s\t%s\n", n, addonDisplayVersion(addon.Registry[n]), addon.Registry[n].Summary)
		}
		tw.Flush()
		fmt.Println()
		fmt.Println("VERSION is the default chart/app version; override with --addon-version <v>.")
		fmt.Println("\"per-k8s\" means the version is auto-selected from the cluster's Kubernetes minor.")
		return nil
	}
	var action addon.Action
	switch sub {
	case "install":
		action = addon.Install
	case "upgrade":
		action = addon.Upgrade
	case "delete":
		action = addon.Delete
	default:
		return fmt.Errorf("unknown `addon` subcommand %q (want: list | install | upgrade | delete)", sub)
	}
	if len(args) < 2 {
		return fmt.Errorf("usage: ckpctl addon %s <name> [flags]; run `ckpctl addon list` for catalog names, or pass --chart for an arbitrary chart", sub)
	}
	name := args[1]
	fs := flag.NewFlagSet("addon "+sub, flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	var addonVer string
	fs.StringVar(&addonVer, "addon-version", "", "override the add-on chart version (default: the catalog version, or latest)")
	fs.StringVar(&c.chart, "chart", "", "ad-hoc: install an arbitrary chart instead of a catalog add-on — an oci://<reg>/<repo> ref (e.g. a chart pushed to the hosted registry), an http(s):// repo URL, or a local packaged chart (.tgz). Images must already be seeded (see `ckpctl mirror --images`).")
	fs.StringVar(&c.chartValues, "values", "", "path to a values.yaml — for --chart, or to supply a catalog add-on's backend config (CSI creds, NFS server, S3) merged after the catalog defaults")
	fs.StringVar(&c.namespace, "namespace", "", "ad-hoc: target namespace for --chart (default: the release name)")
	var virtCtrlImg string
	fs.StringVar(&virtCtrlImg, "virt-controller-image", "", "kubevirt only: site-supplied patched virt-controller image ref, applied via KubeVirt's official customizeComponents patch (see docs/addon-sources.md); default: the stock upstream operand")
	var force bool
	fs.BoolVar(&force, "force", false, "delete only: override an add-on's safety refusal (e.g. multus refuses to delete while any NetworkAttachmentDefinition still exists — deleting it removes the NAD CRD cluster-wide). Ignored by add-ons with no such check.")
	var checkTimeout time.Duration
	fs.DurationVar(&checkTimeout, "addon-check-timeout", 0, "override every post-install/upgrade check's own --timeout (e.g. 15m) — for a slow or airgapped site where a rollout is still genuinely progressing past the add-on's fixed default (mostly 300s). Default: each check's own baked-in timeout.")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	if virtCtrlImg != "" && name != "kubevirt" {
		return fmt.Errorf("--virt-controller-image applies only to the kubevirt add-on (got %q)", name)
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	run := newRunner(cfg)
	// ad-hoc chart (any app beyond the Coredge catalog).
	if strings.TrimSpace(c.chart) != "" {
		return addon.RunChart(cfg, run, addon.ChartOptions{
			Action:     action,
			Name:       name,
			Chart:      c.chart,
			ValuesFile: c.chartValues,
			Namespace:  c.namespace,
			Version:    addonVer,
			Log:        os.Stderr,
		})
	}
	// catalog add-on.
	if spec, ok := addon.Registry[name]; ok {
		opts := addon.Options{Action: action, Version: addonVer, UserValues: c.chartValues, Log: os.Stderr, VirtControllerImage: virtCtrlImg, Force: force, CheckTimeout: checkTimeout}
		if name == "kubevirt" && action == addon.Install {
			opts.UseEmulation = !validate.HasHardwareVirt(cfg, run)
			if opts.UseEmulation {
				fmt.Fprintf(os.Stderr, "NOTE [kubevirt]: no node exposes /dev/kvm or vmx/svm — falling back to software emulation (slow, not for production)\n")
			}
		}
		return addon.Run(spec, cfg, run, opts)
	}
	// not in the catalog: delete-by-name still works for an ad-hoc release (helm
	// uninstall <name> -n <namespace|name>); install/upgrade needs --chart.
	if action == addon.Delete {
		return addon.RunChart(cfg, run, addon.ChartOptions{Action: action, Name: name, Namespace: c.namespace, Log: os.Stderr})
	}
	return fmt.Errorf("unknown add-on %q; run `ckpctl addon list`, or pass --chart for an arbitrary chart", name)
}

// cmdUpgrade runs the phased rolling Kubernetes upgrade:
// upgrade-validate -> etcd-backup -> control-plane-upgrade -> workers-canary ->
// workers-upgrade -> post-validate. `upgrade status` / `upgrade history` are
// read-only views over the state file.
func cmdUpgrade(args []string) error {
	// `upgrade restore` — disaster recovery: rebuild etcd from a snapshot the
	// etcd-backup phase took. Distinct from `rollback`, which moves VERSIONS
	// with the data intact; restore rewinds the DATA to the snapshot.
	if len(args) > 0 && args[0] == "restore" {
		return cmdUpgradeRestore(args[1:])
	}

	// Read-only subcommands first (no flags beyond the implicit state path).
	if len(args) > 0 && (args[0] == "status" || args[0] == "history") {
		var out string
		var err error
		if args[0] == "status" {
			out, err = deploy.UpgradeStatusString("ckpctl-state.json")
		} else {
			out, err = deploy.UpgradeHistoryString("ckpctl-state.json")
		}
		if err != nil {
			return err
		}
		fmt.Print(out)
		return nil
	}

	// `upgrade rollback` = the same phased roll, pointed BACK at the previous
	// version (default: the From of the in-flight or last recorded upgrade).
	rollback := false
	if len(args) > 0 && args[0] == "rollback" {
		rollback = true
		args = args[1:]
	}

	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	var (
		canary       string
		noCanary     bool
		drainTimeout time.Duration
		pauseAfter   string
		skipBackup   bool
	)
	fs.StringVar(&canary, "canary", "", "canary worker (name/IP) or a count; default: the first worker. The roll pauses after the canary for inspection")
	fs.BoolVar(&noCanary, "no-canary", false, "skip the canary pause (fully unattended roll)")
	fs.DurationVar(&drainTimeout, "drain-timeout", 5*time.Minute, "per-worker drain timeout (PDBs are respected)")
	fs.StringVar(&pauseAfter, "pause-after", "", "stop cleanly after this phase ("+strings.Join(deploy.UpgradeOrder, ", ")+"); resume by re-running")
	fs.BoolVar(&skipBackup, "skip-etcd-backup", false, "skip the etcd snapshot phase (NOT recommended — it is the rollback anchor)")
	fs.BoolVar(&c.skipValidation, "skip-validation", false, "skip the pre-upgrade validation gate (escape hatch)")
	fs.StringVar(&c.from, "from", "", "force re-run starting at this upgrade phase ("+strings.Join(deploy.UpgradeOrder, ", ")+")")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	// The target comes from --k8s-version; buildConfig also overlaid it onto
	// cfg.K8sVersion, which is fine — the Upgrade path reads the RUNNING version
	// live from the cluster, never from the flag or the state file.
	if rollback && strings.TrimSpace(c.k8sVersion) == "" {
		prev, err := deploy.RollbackTarget("ckpctl-state.json")
		if err != nil {
			return err
		}
		c.k8sVersion = strings.TrimPrefix(prev, "v")
		fmt.Fprintf(os.Stderr, "rollback target from upgrade history: %s\n", prev)
	}
	if strings.TrimSpace(c.k8sVersion) == "" {
		return fmt.Errorf("pass the target version: ckpctl upgrade --k8s-version <target> (current cluster: `ckpctl upgrade status`)")
	}
	// BYOHTag is rehydrated from ckpctl-state.json — it is the tag of the
	// ORIGINAL deploy, so on a cluster deployed at an older tag it would win
	// over the target the operator just asked for and quietly install that old
	// bundle. An explicitly-typed --byoh-tag on THIS command still wins; an
	// inherited one is dropped (Rakesh review).
	if !flagSet(fs, "byoh-tag") && strings.TrimSpace(cfg.BYOHTag) != "" {
		fmt.Fprintf(os.Stderr, "note: ignoring byoh-tag %q inherited from the deploy state; the tag for %s comes from the bundle manifest (pass --byoh-tag to override)\n", cfg.BYOHTag, c.k8sVersion)
		cfg.BYOHTag = ""
	}
	if pauseAfter != "" && !deploy.ValidUpgradePhase(pauseAfter) {
		return fmt.Errorf("invalid --pause-after %q; upgrade phases: %s", pauseAfter, strings.Join(deploy.UpgradeOrder, ", "))
	}
	if _, err := os.Stat("ckpctl-state.json"); err != nil {
		return fmt.Errorf("upgrade runs from the deploy folder (ckpctl-state.json not found here): %w", err)
	}
	run := newRunner(cfg)
	d, err := deploy.New(cfg, run, "ckpctl-state.json", "", os.Stderr, nil)
	if err != nil {
		return err
	}
	return d.Upgrade(deploy.UpgradeOptions{
		Target:         c.k8sVersion,
		Canary:         canary,
		NoCanary:       noCanary,
		DrainTimeout:   drainTimeout,
		PauseAfter:     pauseAfter,
		SkipEtcdBackup: skipBackup,
		SkipValidation: c.skipValidation,
		From:           c.from,
		Rollback:       rollback,
	})
}

// cmdUpgradeRestore rebuilds every master's etcd from an upgrade snapshot. It
// is the disaster half of the rollback story: `upgrade rollback` moves versions
// and keeps the data; this rewinds the data itself and is DESTRUCTIVE, so it
// requires --yes.
func cmdUpgradeRestore(args []string) error {
	fs := flag.NewFlagSet("upgrade restore", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	var backup string
	var yes bool
	fs.StringVar(&backup, "backup", "", "snapshot directory as `<node>:<dir>` or `<dir>` on the bootstrap master (default: the newest backup ckpctl knows of — the in-flight upgrade's anchor first, then the upgrade history, then a scan of /var/lib/ckpctl-backups)")
	fs.BoolVar(&yes, "yes", false, "confirm: the restore DISCARDS every cluster change made after the snapshot")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	if _, err := os.Stat("ckpctl-state.json"); err != nil {
		return fmt.Errorf("upgrade restore runs from the deploy folder (ckpctl-state.json not found here): %w", err)
	}
	run := newRunner(cfg)
	d, err := deploy.New(cfg, run, "ckpctl-state.json", "", os.Stderr, nil)
	if err != nil {
		return err
	}
	return d.RestoreEtcd(deploy.RestoreOptions{Backup: backup, Yes: yes})
}

// cmdUninstall tears the whole cluster down (kubeadm reset + cleanup on every node).
func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	var yes, purge bool
	var statePath string
	fs.BoolVar(&yes, "yes", false, "confirm teardown: kubeadm-reset EVERY node in the inventory")
	fs.BoolVar(&purge, "purge-packages", false, "also remove the k8s/containerd packages")
	fs.StringVar(&statePath, "state", "ckpctl-state.json", "checkpoint state file to clear (must match the --state this cluster was deployed with)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	if !yes {
		return fmt.Errorf("refusing to uninstall without --yes (this kubeadm-resets every node in the inventory: %d node(s))", len(cfg.AllNodes()))
	}
	run := newRunner(cfg)
	// Without this, deploy.New never associates with the real checkpoint
	// file at all (StatePath "" loads a FRESH empty State, disconnected from
	// the file on disk), so Uninstall clearing its own in-memory checkpoints
	// has nothing to persist and the file's stale "every phase done" map
	// survives the teardown untouched — the next `ckpctl deploy` reads it,
	// skips every phase, and reports DEPLOY COMPLETE against a cluster that
	// no longer exists (issue #75).
	//
	// Deliberately uninstallCheckpointPath, not detectStatePath: this must
	// find the checkpoint file even when --prereq/--cluster-config was
	// passed on THIS invocation — an operator describing the teardown
	// target that way may still have a stale checkpoint file sitting in
	// this directory from an earlier plain `ckpctl deploy` here, and
	// skipping it (as detectStatePath does for other day-2 commands)
	// reproduces issue #75 the moment they next run a plain `ckpctl deploy`
	// in this same directory (caught in review). statePath itself defaults
	// to "ckpctl-state.json" but is a real --state flag, matching `deploy
	// --state`, so a cluster deployed with a custom --state gets that same
	// file cleared rather than always the default (caught in review).
	resolvedStatePath, err := uninstallCheckpointPath(statePath)
	if err != nil {
		return err
	}
	d, err := deploy.New(cfg, run, resolvedStatePath, "", os.Stderr, nil)
	if err != nil {
		return err
	}
	return d.Uninstall(purge)
}

// cmdCIS groups the CIS day-2 operations that are not themselves a scan.
func cmdCIS(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: ckpctl cis approve-kubelet-certs [flags]")
	}
	switch args[0] {
	case "approve-kubelet-certs":
		return cmdCISApproveKubeletCerts(args[1:])
	default:
		return fmt.Errorf("unknown `cis` subcommand %q (known: approve-kubelet-certs)", args[0])
	}
}

// cmdCISApproveKubeletCerts clears pending kubelet-serving CSRs.
//
// The CIS profile sets --kubelet-certificate-authority (1.2.5), so a kubelet
// without an approved serving certificate is one the apiserver cannot reach:
// `kubectl logs` and `exec` against that node fail. ckpctl approves on deploy,
// node add and upgrade, but certificate rotation raises a fresh CSR whenever
// the old certificate nears expiry — which on a cluster nobody has deployed to
// for months is the case nothing else covers. This is that gap's handle.
func cmdCISApproveKubeletCerts(args []string) error {
	// ContinueOnError, like every other MUTATING command: ExitOnError makes a
	// bad flag exit from inside Parse, which walks past the run-log and error
	// handling main() wraps every command in (see main's contract above), so a
	// command that changes the cluster would leave no record of the attempt.
	fs := flag.NewFlagSet("cis approve-kubelet-certs", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	if len(cfg.Masters) == 0 {
		return fmt.Errorf("no master node in the inventory to approve certificates from")
	}
	run := newRunner(cfg)
	// Scoped to the ONE master this command contacts, not the whole inventory.
	// This is a recovery command: it exists for a cluster that is already
	// degraded, so requiring every node to be reachable first is the wrong
	// precondition. With a persisted key that already works on the master, an
	// unreachable worker and --ssh-password, EnsureKeyAuth treated that worker
	// as the only node needing installation and failed the whole command with
	// an all-failed error — before ever reaching the healthy master it was
	// going to run on (Copilot review).
	boot := cfg.Masters[0]
	// keyErr, not err: the outer err from buildConfig is still in scope here, and
	// a shadow means anything below that reads err gets the OLDER value rather
	// than this call's. Nothing does today -- the next use is the := on line
	// below, which reassigns it -- so this is a rename rather than a behaviour
	// change, and it keeps that true (Rakesh review).
	if keyErr := run.EnsureKeyAuth([]model.Node{boot}); keyErr != nil {
		return fmt.Errorf("ssh key bootstrap: %w", keyErr)
	}
	// Empty state path: this command reads nothing from the checkpoint and
	// writes nothing to it. Opening ./ckpctl-state.json anyway meant an
	// unrelated malformed or unreadable file in the working directory failed
	// the approval before it ever contacted the cluster — even when the
	// operator had supplied a perfectly good --cluster-config (Copilot review).
	d, err := deploy.New(cfg, run, "", "", os.Stderr, nil)
	if err != nil {
		return err
	}
	return d.ApproveKubeletServingCSRs(boot)
}

func cmdCISScan(args []string) error {
	fs := flag.NewFlagSet("cis-scan", flag.ExitOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	var image, benchmark, waiverPath string
	var reportOnly, deviations, writeWaivers bool
	fs.StringVar(&image, "image", "", "kube-bench image (default: <registry>/aquasec/kube-bench:"+cis.KubeBenchVersion+" offline, else public)")
	fs.StringVar(&benchmark, "benchmark", "", "CIS benchmark to run (e.g. cis-1.12); default: resolved from the cluster version")
	fs.StringVar(&waiverPath, "waivers", "cis-waivers.conf", "deviation list: rules expected to FAIL, each with a written justification. "+
		"The scan fails on any FAIL not listed here. Not created by ckpctl and not shipped at this path: "+
		"run `cis-scan --write-waivers` to drop the reviewed starting set here")
	fs.BoolVar(&reportOnly, "report-only", false, "print the report without failing on unwaived FAILs (the old behaviour; use in exploratory runs, not in CI)")
	fs.BoolVar(&deviations, "deviations", false, "print the deviation list generated from the waiver file and exit, without running a scan")
	// Needed to find the bundle manifest: `bundle install --state <path>`
	// records BundleDir there, and a scan that only ever read
	// ./ckpctl-state.json missed it whenever --state and --dir were both
	// customised (Copilot review).
	fs.BoolVar(&writeWaivers, "write-waivers", false, "write the reviewed starting deviation list to --waivers and exit, without scanning (refuses to overwrite)")
	fs.StringVar(&c.state, "state", "ckpctl-state.json", "deploy state file to read the cluster config and bundle location from")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Before buildConfig: writing a local file needs no cluster inventory, and
	// refusing it for want of --masters would be absurd.
	if writeWaivers {
		if err := cis.WriteExampleWaivers(waiverPath); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote the reviewed starting deviation list to %s.\n"+
			"Read it before relying on it: every entry is an accepted risk, and the "+
			"justifications are what an auditor will read.\n", waiverPath)
		return nil
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	// c.state, not a hardcoded path: `bundle install --state <path>` records
	// BundleDir in the state file the operator chose, and reading only
	// ./ckpctl-state.json missed it whenever both --state and --dir were
	// customised (Copilot review).

	run := newRunner(cfg)
	// The image goes in because a waiver's `benchmark:` scope has to be judged
	// against the scanner that will actually run, not against the table ckpctl
	// carries -- otherwise a pinned image can select a revision that no waiver
	// is allowed to name (Copilot review).
	w, err := loadWaivers(waiverPath, flagSet(fs, "waivers"), image)
	if err != nil {
		return err
	}
	// The image guard applies to a SCAN. --deviations reads the local waiver
	// file and prints it; it applies no Job and pulls nothing, so refusing it
	// on a site whose bundle omitted kube-bench blocked a read-only command for
	// a reason that does not apply to it (Copilot review).
	if deviations {
		// The image still has to reach the resolution, even though no Job is
		// applied: Deviations prints "kube-bench <version>" into a document
		// meant to be cited, and reading it off the default constant meant
		// `--deviations --image ...:v0.15.6` published "kube-bench v0.16.0" —
		// the exact wrong-scanner claim WithImage exists to prevent (Copilot
		// review). The raw flag goes in, NOT DefaultImage(cfg): the default
		// always carries KubeBenchVersion so it changes nothing, and deriving
		// it here would make this local, read-only command depend on a registry
		// it never contacts.
		// The parse error is NOT discarded. On the error path k8s is the zero
		// value, and ResolveBenchmark then reports on "Kubernetes 0.0.0" — a
		// claim about a cluster nobody runs, printed into a document whose
		// whole purpose is to be cited by an auditor.
		//
		// Absent and unreadable are separated deliberately. Nothing validates
		// k8s_version and this command needs no cluster, so a config that never
		// named a version is a legitimate state: the resolution says no
		// benchmark applies and marks itself for reference only, which is
		// honest. A version that WAS supplied and does not parse is different —
		// the operator meant something by it, and printing a benchmark chosen
		// for 0.0.0 answers a question they did not ask.
		k8s, verr := model.ParseK8sVersion(cfg.K8sVersion)
		if verr != nil && strings.TrimSpace(cfg.K8sVersion) != "" {
			return fmt.Errorf("k8s_version %q cannot be read, so the deviation document cannot say "+
				"which CIS benchmark it was written against: %w", cfg.K8sVersion, verr)
		}
		bm, err := cis.DeviationBenchmark(k8s, image, benchmark)
		if err != nil {
			return err
		}
		fmt.Print(w.Deviations(bm))
		return nil
	}
	if err := refuseScanWithoutMirroredKubeBench(cfg, image, c); err != nil {
		return err
	}
	return cis.Scan(cfg, run, image, benchmark, w, reportOnly, os.Stderr)
}

// loadWaivers reads the deviation list. A MISSING file at the default path is
// not an error — a cluster with no recorded deviations is a legitimate state,
// and it simply means every FAIL gates. A file the operator NAMED and that does
// not exist is an error, because they clearly expected it to be read.
func loadWaivers(path string, explicit bool, image string) (*cis.Waivers, error) {
	f, err := os.Open(path)
	if err != nil {
		// Comparing against the default STRING treated `--waivers cis-waivers.conf`
		// as "not asked for", so a missing file the operator named explicitly was
		// silently ignored (Copilot review). Only an unset flag tolerates ENOENT.
		if os.IsNotExist(err) && !explicit {
			// Name the shipped example. Nothing copies it to the default
			// path and a release binary does not contain it, so an operator
			// who never went looking gets an empty waiver set and the known
			// 1.1.12 scanner false positive gates their scan, with nothing in
			// the output to suggest a curated list exists (Copilot review).
			//
			// It is deliberately NOT loaded automatically: a deviation is an
			// accepted risk, and accepting one on the operator's behalf
			// because it shipped in the repo is worse than making them copy
			// the file.
			return &cis.Waivers{Source: "(no waiver file at " + path + "; every FAIL gates, " +
				"including the 1.1.12 scanner false positive. `cis-scan --write-waivers` " +
				"writes the reviewed starting set here)"}, nil
		}
		return nil, fmt.Errorf("read waiver file: %w", err)
	}
	defer f.Close()
	return cis.ParseWaivers(f, path, image)
}

// refuseScanWithoutMirroredKubeBench stops a scan the site cannot possibly run.
//
// WithKubeBench was recorded in the manifest and read nowhere, which is what
// separated it from WithVelero above. So on a disconnected site whose bundle
// was baked without --with-kube-bench, cis-scan applied the Job, sat out the
// full 240s wait, and then printed "no logs (image pull failed? ensure ... is
// mirrored)" — a four-minute wait and a guess with a question mark on it, while
// the manifest already held the certain answer (Rakesh review). It matters more
// with the gating in NGCO-339 on top, where the same path exits non-zero.
//
// Deliberately narrow. It refuses only when the bundle SAYS it carries no
// kube-bench and the operator has not named an image: a registry can be seeded
// by hand — which is how the first CIS scan on our own cluster was run, with
// kube-bench mirrored into a registry no bundle put it in — so an explicit
// --image means the operator has taken that on and the manifest no longer has
// standing to refuse.
// Takes the parsed flags rather than a state PATH: with a path parameter the
// caller could still hand it a literal, and a test of this function would keep
// passing while cmdCISScan went back to hardcoding ./ckpctl-state.json — which
// is exactly what happened when the same shape was tried on the marker strip in
// NGCO-339. Resolving the path in here removes the choice.
func refuseScanWithoutMirroredKubeBench(cfg *model.Config, image string, c *cliFlags) error {
	statePath := stateFileOf(c)
	// A NON-BLANK explicit value, not merely a typed flag. `--image=` (or an
	// environment expansion that came back empty) set the flag without naming
	// an image, so the operator had taken on nothing and Scan went straight
	// back to its own default — the guard waved through the exact case it
	// exists for (Copilot review).
	if cfg.Online || strings.TrimSpace(image) != "" {
		return nil
	}
	// Resolve the default too, so the refusal names the image that would
	// actually have been pulled instead of printing an empty string. Scan does
	// this itself; the message is useless without it.
	image = cis.DefaultImage(cfg)
	// The staged directory comes from the deploy state, not a guess: `bundle
	// install --dir` puts bundle.json wherever the operator asked, and probing
	// only the default meant the guard silently skipped after any custom-dir
	// install, leaving the 240s pull failure it exists to prevent (Copilot
	// review). An empty value falls back to the default inside ManifestFromDir.
	man, err := pack.ManifestFromDir(deploy.BundleDirFromState(statePath))
	if err != nil || man == nil || man.WithKubeBench {
		// An unreadable or absent manifest is not evidence of anything: most
		// clusters were never installed from a bundle. Say nothing and let the
		// scan try, which is the pre-existing behaviour.
		return nil
	}
	return fmt.Errorf("this site's bundle was baked without --with-kube-bench, so %s was never mirrored "+
		"and the scan Job cannot pull it.\n"+
		"  Re-bake with `ckpctl bundle create --with-kube-bench`, or mirror the image yourself "+
		"(`ckpctl mirror --images <file> --to %s --to-plain-http`) and re-run with --image <ref>.",
		image, cfg.Registry)
}

func cmdInfo(args []string) error {
	fs := flag.NewFlagSet("info", flag.ExitOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	var statePath string
	fs.StringVar(&statePath, "state", "", "read the cluster config from a deploy state file (instead of passing --masters/etc.)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var cfg *model.Config
	if statePath != "" {
		// Refuse before even loading the inventory: `info`'s whole job is
		// reporting whether this describes a LIVE cluster, and a state
		// `ckpctl uninstall` already tore down isn't one, even though its
		// Config snapshot is still intact and readable. Deliberately a
		// separate check from LoadConfigFromState below — that function is
		// also the shared day-2 fallback every other command uses to
		// re-target the same nodes (e.g. `ckpctl deploy` right after
		// `ckpctl uninstall`, the "clean redeploy" flow), which must keep
		// working on a destroyed state; only `info`'s reporting use case
		// needs to refuse (caught in review).
		if destroyedAt, err := deploy.DestroyedAt(statePath); err != nil {
			return err
		} else if destroyedAt != "" {
			return fmt.Errorf("state %s describes a cluster torn down by `ckpctl uninstall` at %s — its inventory is stale, not a live cluster", statePath, destroyedAt)
		}
		// Reconstruct the inventory from the deploy's state snapshot — no need to
		// re-pass --masters/--workers/--vip. Runtime-only flags can still override.
		c2, err := deploy.LoadConfigFromState(statePath)
		if err != nil {
			return err
		}
		cfg = c2
		if c.sshPassword != "" {
			cfg.SSHPassword = c.sshPassword // not persisted in state; supply at runtime if needed
		}
		cfg.ApplyDefaults()
	} else {
		// Same refusal as the --state branch above, for the same reason:
		// buildConfig's own fallback (no --masters/--workers/--prereq/--cluster-config
		// given) silently reads this exact file, and its LoadConfigFromState
		// call deliberately does NOT refuse on DestroyedAt (that would break
		// every other command's day-2 fallback). `info` specifically still
		// needs to know before it reports anything — checked directly here
		// rather than through buildConfig, and only when buildConfig would
		// actually consult the local file (mirrors its own trigger
		// condition: neither --prereq nor --cluster-config nor explicit
		// --masters/--workers inventory given). Missed in
		// the first pass — `ckpctl info` with no --state flag at all takes
		// this branch too (caught in a Copilot re-review).
		if c.prereq == "" && c.clusterConfig == "" &&
			strings.TrimSpace(c.masters) == "" && strings.TrimSpace(c.workers) == "" {
			if destroyedAt, err := deploy.DestroyedAt("ckpctl-state.json"); err != nil {
				return err
			} else if destroyedAt != "" {
				return fmt.Errorf("state ckpctl-state.json describes a cluster torn down by `ckpctl uninstall` at %s — its inventory is stale, not a live cluster", destroyedAt)
			}
		}
		var err error
		if cfg, err = buildConfig(fs, c); err != nil {
			return err
		}
	}
	run := newRunner(cfg)
	return report.Report(cfg, run, os.Stdout)
}

// cmdPlatform handles the Cloud Orbiter handover:
// `ckpctl platform <bootstrap|upgrade|status|preflight> [flags]`.
//
// ckpctl builds the cluster and the substrate; the Platform Version Operator
// (PVO), running inside the cluster, installs Cloud Orbiter itself. These
// subcommands only start PVO and report on it — the staged install stays PVO's
// (the Cloud Orbiter rules forbid a CLI install path for the platform).
func cmdPlatform(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: ckpctl platform <bootstrap|upgrade|uninstall|status|preflight> [flags]")
	}
	sub := args[0]
	switch sub {
	case "bootstrap", "upgrade", "status", "preflight", "uninstall":
	case "-h", "--help", "help":
		fmt.Println(`ckpctl platform — install and update Cloud Orbiter on a CKP cluster

  bootstrap   day-0: install the CRDs + Platform Version Operator from the payload,
              seed the trust root, and create the PlatformVersion that starts the install
  upgrade     point an existing cluster at a new payload digest (re-seeds the trust root,
              so a rebuilt dev payload lands without editing the ConfigMap by hand)
  status      what PVO is doing right now (runlevel, readiness, conditions)
  preflight   check the substrate only, change nothing
  uninstall   remove Cloud Orbiter, leaving the CKP cluster and substrate intact.
              DESTRUCTIVE — it deletes the platform's namespaces, CRDs and cluster
              RBAC, and the tenant data (projects, VMs, volumes) inside them.
              Needs --yes. Run it WITHOUT --yes to survey the cluster and print
              the real plan, then refuse — that, not --dry-run, is the preview.

The payload must be digest-pinned — the PlatformVersion CRD rejects tags:
  ckpctl platform bootstrap --payload <registry>/coredgeio/ckp-payload@sha256:… [--plain-http]`)
		return nil
	default:
		return fmt.Errorf("unknown `platform` subcommand %q (want: bootstrap | upgrade | status | preflight | uninstall)", sub)
	}

	fs := flag.NewFlagSet("platform "+sub, flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	var (
		payloadRef        string
		version           string
		adminPassword     string
		pvoImage          string
		plainHTTP         bool
		insecure          bool
		regUser           string
		regPass           string
		skipChecks        bool
		requireReleaseKey bool
		waitFor           time.Duration
		kubeconfig        string
	)
	fs.StringVar(&payloadRef, "payload", "", "digest-pinned payload artifact, e.g. <registry>/coredgeio/ckp-payload@sha256:… (required for bootstrap/upgrade)")
	fs.StringVar(&version, "version", "", "desiredVersion to record (default: the payload's own version; a mismatch is rejected)")
	fs.StringVar(&pvoImage, "pvo-image", "", "platform-version-operator image (default: derived from the payload registry and version)")
	fs.BoolVar(&plainHTTP, "plain-http", false, "the payload registry speaks plain HTTP (e.g. a build-host registry on :5000)")
	fs.BoolVar(&insecure, "insecure-registry", false, "skip TLS verification when pulling the payload (self-signed registry)")
	fs.StringVar(&regUser, "registry-user", "", "registry username for pulling the payload")
	fs.StringVar(&regPass, "registry-password", "", "registry password for pulling the payload; or set CKP_REGISTRY_PASSWORD to keep it out of argv")
	fs.StringVar(&adminPassword, "admin-password", "", "password for the platform's first admin account (bootstrap only); or set CKP_ADMIN_PASSWORD to keep it out of argv. Left unset, one is generated and printed once at the end. Needs at least 12 characters and 3 of 4 character classes — ckp-auth enforces that itself and ignores a seed that fails it, leaving no way to log in.")
	fs.BoolVar(&skipChecks, "skip-preflight", false, "bootstrap: skip the substrate checks (recovery only)")
	fs.BoolVar(&requireReleaseKey, "require-release-key", false, "refuse a payload that does not carry the pinned CKP release key, instead of warning and continuing. This is a key-pinning check, not signature verification. Off by default because Cloud Orbiter has not run its signing ceremony yet, so every payload buildable today carries a per-build dev key and cannot match. Turn it on for a release pipeline.")
	fs.StringVar(&kubeconfig, "kubeconfig", "", "talk to the cluster's API with this kubeconfig instead of over ssh to a control-plane node. Everything `platform` does is an ordinary kubectl call, so this needs no route to the machines and no ssh key — only the API endpoint. Leave unset to keep the ssh path, which is the only one that still works when the API is unreachable.")
	var (
		assumeYes       bool
		forceFinalizers bool
	)
	fs.BoolVar(&assumeYes, "yes", false, "uninstall: confirm the deletion (required — it destroys tenant data)")
	fs.BoolVar(&forceFinalizers, "force-finalizers", false, "uninstall: strip finalizers from platform resources whose controller is already gone (else the namespaces stay Terminating)")
	fs.DurationVar(&waitFor, "wait", 0, "wait up to this long for the platform to become Ready (e.g. 30m); 0 = return immediately")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if regPass == "" {
		// Same reason as CKP_ADMIN_PASSWORD and CKP_SSH_PASSWORD: a password in
		// argv is visible to every local user through ps for as long as the
		// command runs, and lands in the shell history of whoever typed it. The
		// admin password already had a way out; this one did not, so the
		// documentation had to recommend the flag it warns about elsewhere.
		// Found in review.
		regPass = os.Getenv("CKP_REGISTRY_PASSWORD")
	}
	if adminPassword == "" {
		// Same reason as CKP_SSH_PASSWORD: a password on the command line is in
		// this process's argv, which `ps` shows to every local user, and in the
		// shell history of whoever typed it. It also gives a CI runner a way to
		// pass the credential without it appearing in a job log.
		adminPassword = os.Getenv("CKP_ADMIN_PASSWORD")
	}
	if (sub == "bootstrap" || sub == "upgrade") && strings.TrimSpace(payloadRef) == "" {
		return fmt.Errorf("--payload is required for `platform %s` (digest-pinned: …/ckp-payload@sha256:…)", sub)
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	run := newRunner(cfg)

	workDir, err := os.MkdirTemp("", "ckp-payload-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(workDir)

	opts := platform.Options{
		Secret:            secretOut(),
		RequireReleaseKey: requireReleaseKey,
		PayloadRef:        payloadRef,
		AdminPassword:     adminPassword,
		Version:           version,
		PVOImage:          pvoImage,
		WorkDir:           workDir,
		PlainHTTP:         plainHTTP,
		SkipChecks:        skipChecks,
		Wait:              waitFor,
		Kubeconfig:        kubeconfig,
		Log:               os.Stderr,
		Fetch: platform.FetchOptions{
			Creds:    oci.Creds{User: regUser, Pass: regPass},
			Plain:    plainHTTP,
			Insecure: insecure,
			DryRun:   cfg.DryRun,
		},
	}
	switch sub {
	case "bootstrap":
		return platform.Bootstrap(cfg, run, opts)
	case "upgrade":
		return platform.Upgrade(cfg, run, opts)
	case "preflight":
		return platform.Preflight(cfg, run, kubeconfig, os.Stderr)
	case "uninstall":
		return platform.Uninstall(cfg, run, platform.UninstallOptions{
			Yes:             assumeYes,
			ForceFinalizers: forceFinalizers,
			Kubeconfig:      kubeconfig,
			Log:             os.Stderr,
		})
	default: // status
		return platform.Status(cfg, run, kubeconfig, os.Stdout)
	}
}

// cmdRegistryAuth adds a private-registry credential to a cluster that already
// exists. Credentials could previously only be set at deploy time, so a running
// cluster that had to pull from somewhere new meant editing containerd's config
// on every node by hand.
func cmdRegistryAuth(args []string) error {
	fs := flag.NewFlagSet("registry-auth", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	// --registry, --reg-user and --reg-pass are the flags registerCommon already
	// provides and deploy already uses. Defining a second --registry here would
	// be one flag name meaning two things; reusing them means a credential is
	// named the same way whenever it is named.
	if cfg.Registry == "" {
		return fmt.Errorf("--registry is required: name the registry these credentials are for " +
			"(e.g. --registry registry.coredge.io), or set ckp.registry.docker_reg in the --prereq form")
	}
	// --reg-user/--reg-pass are the same flags deploy uses, so there is one way
	// to name a credential rather than two.
	// os.Stderr, not os.Stdout: teeRunLog captures stderr only, so per-node
	// progress written to stdout never reached the run transcript — which made
	// the transcript this command was just given record nothing, leaving a
	// partial multi-node failure exactly as undiagnosable as before. Found in
	// review.
	return deploy.SetRegistryAuth(cfg, newRunner(cfg), cfg.Registry, cfg.RegUser, cfg.RegPass, os.Stderr)
}

// cmdRegistryMirror points a running cluster's pulls for one registry somewhere
// else, without renaming a single image.
//
// The need is structural. A Cloud Orbiter payload bakes its registry host into
// every image reference when it is built, so an artifact built against one
// registry cannot be installed at a site that pulls from another — the same
// build has to be produced again per site, and "which registry was this one
// for?" becomes a property of the file. Configuring the mirror on the nodes
// instead keeps one artifact usable everywhere.
func cmdRegistryMirror(args []string) error {
	fs := flag.NewFlagSet("registry-mirror", flag.ContinueOnError)
	c := &cliFlags{}
	var upstream, mirror string
	// Deliberately NOT --registry: this command names two registries, and
	// reusing a flag that means "the registry" for one of them would make which
	// one a matter of memory. --upstream/--mirror say which is which.
	fs.StringVar(&upstream, "upstream", "", "the registry the images are NAMED after (e.g. docker.io)")
	fs.StringVar(&mirror, "mirror", "", "where they should actually be pulled from; a proxy-project path is fine (e.g. registry.coredge.io/cdc)")
	registerCommon(fs, c)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	// os.Stderr — see cmdRegistryAuth: the transcript tees stderr only.
	return deploy.SetRegistryMirror(cfg, newRunner(cfg), upstream, mirror, os.Stderr)
}
