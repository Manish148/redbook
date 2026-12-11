package deploy

// Live cluster discovery: day-2 node-lifecycle commands (cordon/uncordon/
// drain/remove) need to know the cluster's CURRENT topology, but must not
// require ckpctl to be invoked from the exact directory holding a possibly
// stale/absent ckpctl-state.json — the same way `kubectl` never needs a
// "state file," only API reachability. A single reachable node (any role) is
// enough: its own kubectl already knows the live, authoritative node list.

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/coredgeio/ckpctl/internal/model"
)

// onNodeKubectl is onNodePATH plus an explicit KUBECONFIG. kubectl run
// directly under `sudo bash -c` cannot reliably find /root/.kube/config on
// its own — it falls back to client-go's legacy default and fails with
// "dial tcp 127.0.0.1:8080: connect: connection refused", deterministically
// on a host with no root kubeconfig at all. Any script that runs kubectl
// directly (not through an already-authenticated helper) should use this
// instead of onNodePATH.
const onNodeKubectl = onNodePATH + "\nexport KUBECONFIG=/etc/kubernetes/admin.conf"

// mgmtIPAnnotation records each Node object's SSH-reachable management IP —
// model.Node.MgmtIP at the time it joined — as a live, cluster-visible fact,
// not just something written to a LOCAL ckpctl-state.json. Kubernetes itself
// has no concept of this address: kubelet only ever reports the IP it was
// told to advertise on (status.addresses[InternalIP], from --node-ip), which
// on a cluster deployed with --master-node-ips/--worker-node-ips is the
// INTERNAL/cluster-VLAN address, not necessarily the one an operator can SSH
// to from outside that network (e.g. a floating/elastic IP, NAT'd and never
// bound to the guest NIC). Before this, --seed discovery (parseLiveNodes)
// had no choice but to guess MgmtIP == InternalIP, which is simply wrong on
// any split-IP cluster — confirmed live 2026-08-17 against a real 3-master
// cluster using floating mgmt IPs (172.16.105.x) over internal advertise IPs
// (10.0.x.x): every node's InternalIP was the internal one, and would have
// pointed `node add --seed`/`node cordon|drain|remove --seed`'s SSH layer
// (runner.Sudo — always node.MgmtIP, never NodeIP) at an address genuinely
// unreachable from outside that specific network. This annotation is the
// fix: written once as every node joins, read back by parseLiveNodes, so
// --seed discovery recovers the REAL mgmt IP instead of reconstructing a
// guess from data the live API was never able to carry in the first place.
const mgmtIPAnnotation = "ckpctl.io/mgmt-ip"

// annotateMgmtIPs records nodes' current MgmtIP on their own Node objects
// (see mgmtIPAnnotation) so a later, state-file-less --seed discovery can
// recover it. Driven from boot; idempotent (--overwrite) so it's safe to
// call on every deploy/add, including a resumed one re-touching
// already-annotated nodes. No-op for an empty nodes list.
func (d *Deployer) annotateMgmtIPs(boot model.Node, nodes []model.Node) error {
	if len(nodes) == 0 {
		return nil
	}
	var cmds strings.Builder
	cmds.WriteString(onNodeKubectl + "\nset -e\n")
	for _, n := range nodes {
		fmt.Fprintf(&cmds, "kubectl annotate node %s %s=%s --overwrite\n",
			shq(n.Name), mgmtIPAnnotation, shq(n.MgmtIP))
	}
	return d.sudoStep(boot, "record management IPs on node objects", cmds.String())
}

// liveNodeJSON mirrors only the `kubectl get nodes -o json` fields discovery
// needs — deliberately not the full corev1.Node type, since this module is
// stdlib-only (no k8s.io/api dependency, per go.mod).
type liveNodeJSON struct {
	Metadata struct {
		Name        string            `json:"name"`
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Status struct {
		Addresses []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"addresses"`
	} `json:"status"`
}

// DiscoverLiveTopology queries seed's own kubectl for the cluster's CURRENT
// node list, split into masters (node-role.kubernetes.io/control-plane
// label present) and workers, each with its live name and management IP.
//
// seed MUST be a master, not just "any joined, reachable cluster member of
// any role" as this used to claim: onNodeKubectl points kubectl at
// /etc/kubernetes/admin.conf, which kubeadm only ever writes on control-plane
// nodes (bootstrap via `kubeadm init`, secondaries via `kubeadm join
// --control-plane`) — a plain worker's `kubeadm join` never receives it, only
// the far-narrower kubelet.conf (Node-authorization-scoped, nowhere near
// enough RBAC for `kubectl get nodes` cluster-wide). Without the explicit
// pre-check below, pointing --seed at a worker used to fail several layers
// down inside the kubectl call itself, as a generic-looking "no such file"
// error with no hint that the actual problem is "wrong role." Caught by
// Copilot review, 2026-08-17.
func (d *Deployer) DiscoverLiveTopology(seed model.Node) (masters, workers []model.Node, err error) {
	// sudoCaptureReal, not sudoCapture: this whole function is read-only
	// (two probes, zero writes), so it always actually runs — including
	// under --dry-run, where the normal DryRun short-circuit would otherwise
	// return empty/always-successful output without connecting, breaking
	// --seed's state-less workflow specifically when someone tries to
	// PREVIEW it (parseLiveNodes erroring on the empty stub JSON). Caught by
	// Copilot review, 2026-08-17.
	hasAdminConf, err := d.sudoCaptureReal(seed, onNodePATH+"\n[ -f /etc/kubernetes/admin.conf ] && echo yes || echo no")
	if err != nil {
		return nil, nil, fmt.Errorf("check %s for a control-plane kubeconfig: %w", seed.Name, err)
	}
	if strings.TrimSpace(hasAdminConf) != "yes" {
		return nil, nil, fmt.Errorf("--seed %s has no /etc/kubernetes/admin.conf — it must be a MASTER (a worker never receives one), not just any cluster member", seed.MgmtIP)
	}
	out, err := d.sudoCaptureReal(seed, onNodeKubectl+"\nkubectl get nodes -o json")
	if err != nil {
		return nil, nil, fmt.Errorf("discover live cluster nodes via %s: %w", seed.Name, err)
	}
	var guessed []string
	masters, workers, guessed, err = parseLiveNodes(out)
	if err != nil {
		return nil, nil, fmt.Errorf("parse live node list from %s: %w", seed.Name, err)
	}
	// Silence here is exactly what let a guessed MgmtIP travel all the way to
	// a real kubeadm-reset attempt against an unreachable address before
	// anyone noticed (see mgmtIPAnnotation's own doc comment, and the PR
	// review this fixes) — every guess gets a line, not just a debug log.
	for _, name := range guessed {
		fmt.Fprintf(d.Log, "WARN: no recorded management IP for %q — using its cluster IP as a guess; if this cluster predates ckpctl.io/mgmt-ip (any deploy/node-add before this release), re-run a deploy or pass --cluster-config with the real address instead of trusting this guess\n", name)
	}
	return masters, workers, nil
}

// DiscoverClusterMetadata probes seed for the two cluster-wide facts
// --seed's state-less discovery otherwise has NO way to learn: the OS family
// and the kube-vip-managed VIP (if any). buildConfig defaults OS to Ubuntu
// and VIP to "" for a --seed run with no ckpctl-state.json/--cluster-config
// — silently wrong wherever the real answer differs, and both feed
// genuinely destructive decisions later: RemoveNodes' --purge-packages path
// branches on IsRHEL() to choose apt vs dnf/rpm commands (running apt
// purge logic against a RHEL node fails loudly at best, corrupts package
// state at worst), and KubeVIPManagedVIP() gates whether a departing
// master's VIP gets cleaned up at all — silently skipping it on a real
// kube-vip cluster leaves the VIP floating with no live owner. Caught by
// Copilot review, 2026-08-17.
//
// Both probes are read-only and best-effort: an OS that isn't recognized
// leaves cfg.OS at its existing value (Ubuntu, buildConfig's own default),
// and no kube-vip manifest just means no VIP — either way this never turns
// an absence into an error, since a masters-only-no-VIP or a
// worker-scheduled deploy without kube-vip are both entirely normal
// clusters, not something --seed discovery should refuse to operate on.
func (d *Deployer) DiscoverClusterMetadata(seed model.Node) (os, vip string) {
	osID, err := d.sudoCaptureReal(seed, osProbeScript())
	if err == nil {
		switch strings.ToLower(strings.TrimSpace(osID)) {
		case "ubuntu":
			os = model.OSUbuntu
		case "rhel", "rocky", "centos", "almalinux":
			os = model.OSRHEL
		}
	}
	vipOut, err := d.sudoCaptureReal(seed, vipProbeScript())
	if err == nil {
		vip = strings.TrimSpace(vipOut)
	}
	return os, vip
}

// osProbeScript is DiscoverClusterMetadata's OS-detection half, split out
// pure/testable.
func osProbeScript() string {
	return onNodePATH + `
. /etc/os-release 2>/dev/null
echo "$ID"`
}

// vipProbeScript is DiscoverClusterMetadata's VIP-detection half, split out
// pure/testable. The kube-vip static pod manifest has ONE env entry per line
// pair (name: X / value: Y) for SEVERAL env vars (vip_arp, port, address,
// ...) — grepping for the first bare "value:" line in the whole file would
// silently grab vip_arp's "true" instead of the VIP. -A1 on the specific
// "name: address" line, THEN filtering to its paired value line, is what
// actually targets the right one — a real bug caught and fixed in review
// BEFORE shipping, confirmed against a live-generated manifest, 2026-08-17.
func vipProbeScript() string {
	return onNodePATH + `
grep -A1 'name: address' /etc/kubernetes/manifests/kube-vip.yaml 2>/dev/null | grep 'value:' | awk '{print $2}' | tr -d '"'`
}

// parseLiveNodes is DiscoverLiveTopology's pure parsing half, split out so it
// can be unit-tested against fixture JSON without a live SSH target.
//
// guessed names every node whose MgmtIP had no recorded mgmtIPAnnotation and
// fell back to the advertise IP — true for every node from a pre-#62 deploy,
// not just an edge case, so the caller logs it per node rather than treating
// silence as fine (a wrong guess here means the eventual kubeadm-reset step
// SSHes an unreachable address while every earlier step, driven by name
// through the boot master, silently succeeds — see the PR review this fixes).
func parseLiveNodes(jsonOut string) (masters, workers []model.Node, guessed []string, err error) {
	var list struct {
		Items []liveNodeJSON `json:"items"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &list); err != nil {
		return nil, nil, nil, err
	}
	for _, item := range list.Items {
		n := model.Node{Name: item.Metadata.Name}
		for _, addr := range item.Status.Addresses {
			if addr.Type == "InternalIP" {
				n.NodeIP = addr.Address // the cluster/advertise address — always correct, kubelet reported it itself
				break
			}
		}
		if n.NodeIP == "" {
			continue // no InternalIP reported yet (still joining) — not a usable target
		}
		// Prefer the real, ckpctl-recorded management IP (see mgmtIPAnnotation)
		// over guessing. Falls back to the advertise IP for a cluster deployed
		// by an older ckpctl that never wrote the annotation — matches this
		// function's old, only-ever-correct-when-mgmt==advertise behavior, so
		// an upgrade never makes an already-working --seed discovery worse.
		n.MgmtIP = item.Metadata.Annotations[mgmtIPAnnotation]
		if n.MgmtIP == "" {
			n.MgmtIP = n.NodeIP
			guessed = append(guessed, n.Name)
		}
		if _, isMaster := item.Metadata.Labels["node-role.kubernetes.io/control-plane"]; isMaster {
			n.Role = model.RoleMaster
			masters = append(masters, n)
		} else {
			n.Role = model.RoleWorker
			workers = append(workers, n)
		}
	}
	if len(masters) == 0 {
		return nil, nil, nil, fmt.Errorf("found zero control-plane nodes in the live cluster (unexpected)")
	}
	return masters, workers, guessed, nil
}
