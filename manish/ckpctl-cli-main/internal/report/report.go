// Package report implements the `info` subcommand: it prints the complete set
// of kube-API endpoints (the HA VIP, every master's apiserver, and the
// in-cluster kubernetes Service backends), kube-vip status, the node table,
// cluster-info, and how to fetch the kubeconfig.
package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// Report prints cluster details. Static facts (configured endpoints) are always
// shown; live facts (nodes, endpoints, cluster-info) are read from the bootstrap
// node via kubectl unless running in dry-run.
func Report(cfg *model.Config, run *runner.Runner, log io.Writer) error {
	boot, ok := cfg.Bootstrap()
	if !ok {
		return fmt.Errorf("no masters defined; cannot report")
	}

	fmt.Fprintln(log, "=== CKP CLUSTER INFO ===")
	fmt.Fprintf(log, "k8s version : %s\n", cfg.K8sVersion)
	fmt.Fprintf(log, "registry    : %s\n", cfg.Registry)
	fmt.Fprintf(log, "pod CIDR    : %s\n", cfg.PodCIDR)
	fmt.Fprintf(log, "service CIDR: %s\n", cfg.ServiceCIDR)

	// ---- kube-API endpoints (static, always available) ----
	fmt.Fprintln(log, "\n-- kube-API endpoints --")
	if cfg.ControlPlaneEndpoint() != "" {
		kind := "HA VIP (kube-vip)"
		switch {
		case cfg.ExternalLB():
			kind = "HA VIP (external LB)"
		case !cfg.MultiMaster() && strings.TrimSpace(cfg.VIP) == "":
			kind = "single-master apiserver"
		}
		fmt.Fprintf(log, "  controlPlaneEndpoint : https://%s   [%s]\n", cfg.ControlPlaneEndpoint(), kind)
	}
	for _, m := range cfg.Masters {
		fmt.Fprintf(log, "  master apiserver     : https://%s:%d   (%s)\n", m.AdvertiseIP(), model.APIServerPort, m.Name)
	}
	if cfg.KubeVIPEnabled() {
		fmt.Fprintf(log, "  kube-vip             : serving VIP %s in %s mode (version %s)\n", cfg.VIP, kubeVIPMode(cfg), cfg.KubeVIP.Version)
	} else if cfg.MultiMaster() {
		fmt.Fprintln(log, "  kube-vip             : DISABLED — VIP must be fronted by an external load balancer")
	}

	// ---- live cluster facts ----
	if run.DryRun {
		fmt.Fprintln(log, "\n-- live cluster facts --")
		fmt.Fprintln(log, "  [dry-run] would run on bootstrap:")
		fmt.Fprintln(log, "    kubectl get endpoints kubernetes -n default -o wide")
		fmt.Fprintln(log, "    kubectl cluster-info")
		fmt.Fprintln(log, "    kubectl get nodes -o wide")
		fmt.Fprintln(log, "    kubectl -n kube-system get pods -l component=kube-vip -o wide")
	} else {
		section(log, "in-cluster kubernetes Service backends", run, boot,
			"kubectl --kubeconfig /etc/kubernetes/admin.conf get endpoints kubernetes -n default -o wide")
		section(log, "cluster-info", run, boot,
			"kubectl --kubeconfig /etc/kubernetes/admin.conf cluster-info")
		section(log, "nodes", run, boot,
			"kubectl --kubeconfig /etc/kubernetes/admin.conf get nodes -o wide")
		if cfg.KubeVIPEnabled() {
			section(log, "kube-vip pods", run, boot,
				"kubectl --kubeconfig /etc/kubernetes/admin.conf -n kube-system get pods -l component=kube-vip -o wide")
		}
	}

	// ---- kubeconfig fetch instructions ----
	fmt.Fprintln(log, "\n-- fetch kubeconfig --")
	user := cfg.SSHUser
	if user == "" {
		user = "<ssh-user>"
	}
	key := ""
	if cfg.SSHKey != "" {
		key = "-i " + cfg.SSHKey + " "
	}
	fmt.Fprintf(log, "  scp %s%s@%s:/etc/kubernetes/admin.conf ./ckp.kubeconfig\n", key, user, boot.MgmtIP)
	switch {
	case cfg.ExternalLB():
		// Every master's admin.conf was rewritten to that master's OWN API
		// (useLocalAPIOnMaster) so on-node kubectl doesn't hairpin through the
		// external LB. That IP is fine locally but is NOT what you share: a remote
		// client should target the LB VIP for HA. The VIP is in the apiserver cert
		// SANs (controlPlaneEndpoint), so TLS still verifies after the rewrite.
		local := fmt.Sprintf("%s:%d", boot.AdvertiseIP(), model.APIServerPort)
		fmt.Fprintf(log, "  # NOTE: the fetched admin.conf points at this master's OWN API (%s), not the VIP —\n", local)
		fmt.Fprintln(log, "  #       ckpctl rewrites it so on-node kubectl doesn't hairpin through the external LB.")
		fmt.Fprintf(log, "  # To SHARE it / use it from outside (HA via the LB), retarget the VIP (it's in the cert SANs):\n")
		fmt.Fprintf(log, "  sed -i 's#server: https://%s#server: https://%s#' ./ckp.kubeconfig\n", local, cfg.ControlPlaneEndpoint())
	case strings.TrimSpace(cfg.VIP) != "":
		fmt.Fprintf(log, "  # admin.conf points at the VIP (%s); usable from anywhere that can reach the VIP\n", cfg.ControlPlaneEndpoint())
	default:
		fmt.Fprintf(log, "  # admin.conf points at the bootstrap apiserver (%s)\n", cfg.ControlPlaneEndpoint())
	}
	fmt.Fprintln(log, "  export KUBECONFIG=$PWD/ckp.kubeconfig && kubectl get nodes")

	return nil
}

func section(log io.Writer, title string, run *runner.Runner, boot model.Node, cmd string) {
	fmt.Fprintf(log, "\n-- %s --\n", title)
	res, err := run.Sudo(boot, cmd)
	if err != nil {
		fmt.Fprintf(log, "  (unavailable: %v)\n", err)
		return
	}
	for _, line := range strings.Split(strings.TrimRight(res.Stdout, "\n"), "\n") {
		fmt.Fprintf(log, "  %s\n", line)
	}
}

func kubeVIPMode(cfg *model.Config) string {
	if cfg.KubeVIP.Mode == "" {
		return model.DefaultKubeVIPMode
	}
	return cfg.KubeVIP.Mode
}
