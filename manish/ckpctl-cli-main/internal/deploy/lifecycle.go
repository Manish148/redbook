package deploy

// Day-2 lifecycle operations layered on the same phase internals as a fresh
// install: add a node (baseline + kubeadm join), the guarded node-lifecycle
// commands (cordon/uncordon/drain/remove), and uninstall the whole cluster
// (kubeadm reset + cleanup everywhere). These mirror the reference ansible
// playbooks (Add-worker-node / Add-master-node / Delete-node / Delete-cluster)
// and reuse deriveJoin/nodeJoined/baseline so a node added on day 2 is
// identical to one from the initial deploy.

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// AddNodes baselines + joins every node in d.Cfg that is not already in the
// cluster, minting the join command from the existing master d.Cfg.Masters[0].
// Already-joined nodes are skipped, so it is safe to pass the full desired
// inventory (existing + new). Masters[0] MUST be an existing, healthy master.
func (d *Deployer) AddNodes() error {
	k8s, err := model.ParseK8sVersion(d.Cfg.K8sVersion)
	if err != nil {
		return fmt.Errorf("invalid --k8s-version: %w", err)
	}
	d.k8s = k8s
	boot, ok := d.Cfg.Bootstrap()
	if !ok {
		return fmt.Errorf("need at least one existing master in --masters to mint the join command")
	}
	// Bootstrap boot's OWN key auth and preflight BEFORE the wider EnsureKeyAuth below, which can otherwise write authorized_keys on a new candidate node first (NGCO-534, Copilot review).
	if err := WithPreservedPassword(d.Run, func() error { return d.Run.EnsureKeyAuth([]model.Node{boot}) }); err != nil {
		return fmt.Errorf("ssh key bootstrap for %s: %w", boot.Name, err)
	}
	if err := d.checkDanglingAdmissionWebhooks(boot); err != nil {
		return err
	}

	if err := d.Run.EnsureKeyAuth(d.Cfg.AllNodes()); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	if d.Run.Key != "" {
		d.Cfg.SSHKey = d.Run.Key
	}

	var newMasters, newWorkers []model.Node
	for _, m := range d.Cfg.SecondaryMasters() {
		joined, err := d.nodeJoined(boot, m, true)
		if err != nil {
			return err
		}
		if joined {
			d.logf("--- master %-12s already joined; skipping", m.Name)
			continue
		}
		newMasters = append(newMasters, m)
	}
	for _, w := range d.Cfg.Workers {
		joined, err := d.nodeJoined(boot, w, true)
		if err != nil {
			return err
		}
		if joined {
			d.logf("--- worker %-12s already joined; skipping", w.Name)
			continue
		}
		newWorkers = append(newWorkers, w)
	}
	if len(newMasters)+len(newWorkers) == 0 {
		d.logf("=== no new nodes to add (everything already joined) ===")
		// The CIS post-steps still run. AddNodes saves the enlarged inventory
		// BEFORE them, so a run that joined a node and then failed in the post
		// steps leaves every node "already joined" — and a retry used to return
		// here, before reaching the work that failed. With no standalone
		// hardening command, that made those controls unreachable until the
		// next deploy or upgrade (Copilot review).
		//
		// They are idempotent by construction: the approval skips CSRs that
		// already carry a condition, and the hardening re-asserts modes that are
		// already correct. So running them on a fully-joined cluster is a
		// no-op, which is what makes this safe to do unconditionally.
		//
		// The wait list is the whole inventory, not nil.
		//
		// This branch IS the retry path. The inventory is saved before the post
		// steps run, so the run that reaches here is very often the one after a
		// run that joined a node and then failed waiting for its certificate —
		// exactly the case where a node may still have filed nothing. Passing
		// nil performed one empty sweep and reported success, which undid the
		// fail-closed behaviour the first run provided (Copilot review).
		//
		// This is safe to do for the WHOLE inventory only because the wait asks
		// the apiserver whether it can verify each kubelet right now, rather
		// than looking for a CSR object. Approved requests are garbage-collected
		// an hour after approval, so an established healthy node has none — a
		// CSR-based wait would have failed here on every cluster older than an
		// hour (Copilot review). A node already serving a certificate the
		// apiserver accepts satisfies this on the first look.
		return d.cisPostJoinSteps(boot, d.Cfg.AllNodes())
	}

	// baseline the new nodes (same path as a fresh install).
	for _, n := range append(append([]model.Node{}, newMasters...), newWorkers...) {
		d.logf("--- baseline new node %s", n.Name)
		if d.Cfg.BYOH {
			if err := d.baselineBYOHNode(n); err != nil {
				return err
			}
		} else if err := d.sudoStep(n, "baseline (online)", d.baselineScript()); err != nil {
			return err
		}
	}

	// join new control-plane nodes.
	if len(newMasters) > 0 {
		if err := d.reconcileBootstrapKubeVIP(boot); err != nil {
			return err
		}
		joinBase, certKey, err := d.deriveJoin(boot, true)
		if err != nil {
			return fmt.Errorf("derive control-plane join: %w", err)
		}
		for _, m := range newMasters {
			if d.Cfg.KubeVIPEnabled() {
				if err := d.installKubeVIPManifest(m, true); err != nil {
					return err
				}
			}
			if strings.TrimSpace(m.NodeIP) != "" {
				if err := d.setNodeIP(m); err != nil {
					return err
				}
			}
			// The cluster's ClusterConfiguration carries --audit-policy-file and a
			// pathType: File mount, so this node needs the policy on ITS disk
			// before it joins — otherwise its apiserver static pod references a
			// file that is not there and never starts (Copilot review).
			if err := d.prepAuditOnMaster(m); err != nil {
				return err
			}
			cmd := fmt.Sprintf("%s --control-plane --certificate-key %s --apiserver-advertise-address %s --node-name %s",
				joinBase, certKey, m.AdvertiseIP(), m.Name)
			if err := d.sudoStep(m, "kubeadm join (control-plane)", onNodePATH+"\nset -e\n"+cmd); err != nil {
				return err
			}
			if d.Cfg.KubeVIPEnabled() {
				if err := d.swapKubeVIPKubeconfig(m); err != nil {
					return err
				}
			}
			if err := d.configureKubectl(m); err != nil {
				return err
			}
			// Best-effort, not fatal: an otherwise-successful master join
			// shouldn't fail just because propagating the (optional)
			// cluster-backup schedule hit a hiccup — the operator can always
			// re-run `cluster-backup schedule` by hand to fix coverage.
			if err := d.SyncBackupTimerToNewMaster(boot, m); err != nil {
				d.logf("    WARN: cluster-backup schedule not propagated to %s: %v", m.Name, err)
			}
		}
	}

	// join new workers.
	if len(newWorkers) > 0 {
		if err := d.reconcileBootstrapKubeVIP(boot); err != nil {
			return err
		}
		joinBase, _, err := d.deriveJoin(boot, false)
		if err != nil {
			return fmt.Errorf("derive worker join: %w", err)
		}
		for _, w := range newWorkers {
			if strings.TrimSpace(w.NodeIP) != "" {
				if err := d.setNodeIP(w); err != nil {
					return err
				}
			}
			cmd := fmt.Sprintf("%s --node-name %s", joinBase, w.Name)
			if err := d.sudoStep(w, "kubeadm join (worker)", onNodePATH+"\nset -e\n"+cmd); err != nil {
				return err
			}
		}
		// Label the new workers with the worker role, same as a fresh deploy —
		// otherwise a day-2 worker shows ROLE=<none> unlike its peers. NGCO-204.
		if err := d.labelWorkerNodes(boot, newWorkers); err != nil {
			return err
		}
	}
	// Record the new nodes' real SSH IP on their own Node objects too (see
	// mgmtIPAnnotation) — a fresh deploy does this in post-validate, but a
	// day-2 addition never runs that phase, so without this a node joined
	// via `node add` would be invisible to a LATER --seed discovery's
	// mgmt-IP recovery even though every node added at initial deploy time
	// works correctly.
	if err := d.annotateMgmtIPs(boot, append(append([]model.Node{}, newMasters...), newWorkers...)); err != nil {
		return err
	}
	// Record the enlarged inventory so ckpctl-state.json now lists the new
	// node(s) (e.g. worker-2) for later day-2 commands. The in-memory snapshot
	// always runs; only the write-back (saveState) is skipped when there is no
	// state file (StatePath == "") or during a dry-run. NGCO-204.
	d.snapshotConfigToState()
	if err := d.saveState(); err != nil {
		return fmt.Errorf("save state after node add: %w", err)
	}
	// CIS: a node that just joined has requested a serving certificate and has
	// no approved one, so on a cluster whose apiserver verifies kubelet certs
	// (1.2.5) `kubectl logs` and `exec` fail against it from the moment it goes
	// Ready. The README promised this happened on node add and nothing here did
	// it — AddNodes joined, labelled, annotated and saved, and stopped (Copilot
	// review). The file controls apply for the same reason a fresh deploy runs
	// them in post-validate: the new node has kubeadm-written files at kubeadm's
	// modes.
	//
	// Waits for the nodes THIS run joined: kubeadm join and the labelling and
	// annotation after it only establish that the Node object exists, not that
	// the kubelet's serving-certificate manager has filed its CSR yet. Without
	// the wait a sweep that ran first approved nothing and reported success
	// (Copilot review).
	if err := d.cisPostJoinSteps(boot, append(append([]model.Node{}, newMasters...), newWorkers...)); err != nil {
		return err
	}
	d.logf("=== added %d master(s) + %d worker(s) ===", len(newMasters), len(newWorkers))
	return nil
}

// cisPostJoinSteps runs what a newly joined node needs on a CIS cluster, and
// nothing on any other profile.
//
// A node that just joined has requested a serving certificate and has none
// approved, so on a cluster whose apiserver verifies kubelet certs (1.2.5)
// `kubectl logs` and `exec` fail against it from the moment it goes Ready. The
// file controls apply for the same reason a fresh deploy runs them in
// post-validate: the new node has kubeadm-written files at kubeadm's modes.
//
// Called from BOTH the joined-something path and the nothing-to-join path, so a
// retry after a partial failure can still reach them.
//
// waitFor is the nodes whose kubelet certificate must be confirmed before this
// reports success: the nodes this run joined on the normal path, and the WHOLE
// inventory on the retry path, where the run that joined them is precisely the
// one that may have failed here.
//
// The two steps are INDEPENDENT and both always run. Chaining them meant a
// persistently unapprovable CSR — a node whose request this approver refuses,
// say — left that node's file modes unasserted forever: the inventory is saved
// before this, every retry takes the already-joined path back to here, and
// there is no standalone hardening command to reach them with (Copilot review).
// The errors are joined so neither failure hides the other, which is the same
// shape the upgrade path settled on.
func (d *Deployer) cisPostJoinSteps(boot model.Node, waitFor []model.Node) error {
	if !d.Cfg.IsCIS() {
		return nil
	}
	csrErr := d.approveKubeletServingCSRsFor(boot, waitFor)
	return errors.Join(csrErr, d.applyNodeHardening())
}

// danglingAdmissionWebhookCheck: an admission webhook whose backing Service is gone blocks ANY matching object patch, including kubeadm's own node label/taint -- a named constant so tests run this exact text.
const danglingAdmissionWebhookCheck = `DANGLING=""
for KIND in validatingwebhookconfigurations mutatingwebhookconfigurations; do
  LIST=$(kubectl get "$KIND" -o jsonpath='{range .items[*]}{.metadata.name}{"|"}{range .webhooks[*]}{.name}{"="}{.clientConfig.service.namespace}{"/"}{.clientConfig.service.name}{"@"}{.failurePolicy}{" "}{end}{"\n"}{end}' 2>&1)
  if [ $? -ne 0 ]; then
    echo "unable to list $KIND, cannot verify admission webhooks are healthy: $LIST" >&2
    exit 1
  fi
  while IFS='|' read -r CFGNAME ENTRIES; do
    [ -z "$CFGNAME" ] && continue
    for E in $ENTRIES; do
      WHNAME=${E%%=*}; REST=${E#*=}
      FP=${REST##*@}; T=${REST%@*}
      [ "$FP" = "Ignore" ] && continue
      [ "$T" = "/" ] && continue
      NS=${T%/*}; SVCNAME=${T#*/}
      SVC=$(kubectl get svc -n "$NS" "$SVCNAME" --ignore-not-found -o name 2>&1)
      if [ $? -ne 0 ]; then
        echo "unable to check Service $NS/$SVCNAME, cannot verify admission webhooks are healthy: $SVC" >&2
        exit 1
      fi
      [ -z "$SVC" ] && DANGLING="$DANGLING $KIND/$CFGNAME webhook=$WHNAME(missing Service $T)"
    done
  done < <(printf '%s\n' "$LIST")
done
if [ -n "$DANGLING" ]; then
  echo "dangling admission webhook(s):$DANGLING" >&2
  echo "restore the missing Service, or remove just that webhook entry (kubectl edit/patch) rather than the whole config if it has other entries, then retry" >&2
  exit 1
fi`

// checkDanglingAdmissionWebhooks refuses BEFORE any node is touched -- see danglingAdmissionWebhookCheck.
func (d *Deployer) checkDanglingAdmissionWebhooks(boot model.Node) error {
	script := onNodeKubectl + "\n" + danglingAdmissionWebhookCheck
	_, err := d.sudoCaptureReal(boot, script)
	// Same password fallback as nodeJoined: EnsureKeyAuth intentionally
	// skips installing a key under --dry-run, so a password-only dry-run
	// has no key yet for sudoCaptureReal's BatchMode/key-only connection.
	if err != nil && d.Run.DryRun && d.Run.Password != "" {
		res, pwErr := d.Run.SudoRealPassword(boot, script)
		if pwErr == nil {
			err = nil
		} else {
			err = fmt.Errorf("key auth: %w; password fallback: %w", err, errWithStderr(pwErr, res))
		}
	}
	if err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	return nil
}

// WithPreservedPassword restores r.Password to its value before fn ran, since EnsureKeyAuth clears it on success -- a caller doing a narrower bootstrap first (e.g. just the seed/boot node) still needs it for a later, wider one (NGCO-534, Copilot review). Exported so cmd/ckpctl's own earlier seed-only bootstrap (node.go) can use it too.
func WithPreservedPassword(r *runner.Runner, fn func() error) error {
	orig := r.Password
	err := fn()
	r.Password = orig
	return err
}

// CordonNodes marks each target unschedulable (kubectl cordon), driven from
// boot. Nothing running is disturbed and nothing new schedules there until
// UncordonNodes reverses it — the only fully risk-free operation in this file.
func (d *Deployer) CordonNodes(boot model.Node, targets []model.Node) error {
	if err := d.Run.EnsureKeyAuth(append([]model.Node{boot}, targets...)); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	for _, n := range targets {
		cmd := fmt.Sprintf("%s\nkubectl cordon %s", onNodeKubectl, n.Name)
		if err := d.sudoStep(boot, "cordon "+n.Name, cmd); err != nil {
			return fmt.Errorf("cordon %s: %w", n.Name, err)
		}
	}
	d.logf("=== cordoned %d node(s) ===", len(targets))
	return nil
}

// UncordonNodes reverses CordonNodes.
func (d *Deployer) UncordonNodes(boot model.Node, targets []model.Node) error {
	if err := d.Run.EnsureKeyAuth(append([]model.Node{boot}, targets...)); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	for _, n := range targets {
		cmd := fmt.Sprintf("%s\nkubectl uncordon %s", onNodeKubectl, n.Name)
		if err := d.sudoStep(boot, "uncordon "+n.Name, cmd); err != nil {
			return fmt.Errorf("uncordon %s: %w", n.Name, err)
		}
	}
	d.logf("=== uncordoned %d node(s) ===", len(targets))
	return nil
}

// drainNode cordons n, live-migrates any KubeVirt VMs off it, then evicts its
// pods — shared by DrainNodes (the standalone command) and RemoveNodes (as
// its mandatory first phase), so the two can never drift apart.
func (d *Deployer) drainNode(boot, n model.Node) error {
	cordon := fmt.Sprintf("%s\nkubectl cordon %s", onNodeKubectl, n.Name)
	if err := d.sudoStep(boot, "cordon "+n.Name, cordon); err != nil {
		// Not fatal: `kubectl drain` below cordons the node itself as part of
		// its own operation, so an explicit cordon failing here doesn't skip
		// protection — it's just belt-and-suspenders against new pods landing
		// on n WHILE migrateVMs runs, a narrower window than the whole drain.
		d.logf("    WARN: cordon %s: %v", n.Name, err)
	}
	// Fatal, unlike cordon above: a failed/timed-out migration must stop
	// drain here, not just get logged. `kubectl drain` evicts ordinary pods
	// unconditionally — including a VM's virt-launcher pod, which is not a
	// DaemonSet — so proceeding to drain after migration failed would evict
	// (forcibly kill) the VM instead of live-migrating it, the exact opposite
	// of the guarantee buildNodeWarning advertises to the operator ("Any
	// KubeVirt VMs will be LIVE-MIGRATED off first"). Caught by Copilot
	// review, 2026-08-17.
	if err := d.migrateVMs(boot, n); err != nil {
		return fmt.Errorf("VM migration off %s: %w (drain aborted — draining now would forcibly evict any VM that failed to migrate, not live-migrate it)", n.Name, err)
	}
	// set +e, then explicitly re-propagate kubectl drain's own exit code:
	// without it, the trailing echo is the script's last command, so it
	// always exits 0 regardless of whether drain itself timed out or
	// refused (e.g. a PDB that can never be satisfied within 120s) —
	// sudoStep would report success, and RemoveNodes would proceed straight
	// into deleting/resetting a node whose workloads were never actually
	// evicted. Caught by Copilot review, 2026-08-17.
	drain := fmt.Sprintf(`%s
set +e
kubectl drain %s --ignore-daemonsets --delete-emptydir-data --force --timeout=120s
RC=$?
if [ $RC -eq 0 ]; then echo "drained %s"; else echo "WARN: drain %s failed (exit $RC)" >&2; fi
exit $RC`, onNodeKubectl, n.Name, n.Name, n.Name)
	return d.sudoStep(boot, "drain "+n.Name, drain)
}

// DrainNodes cordons, live-migrates VMs off, and evicts pods from each
// target — nothing is deleted, everything just moves. Safe to run
// repeatedly; a node stays cordoned afterward until explicitly uncordoned.
func (d *Deployer) DrainNodes(boot model.Node, targets []model.Node) error {
	if err := d.Run.EnsureKeyAuth(append([]model.Node{boot}, targets...)); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	var failed []string
	for _, n := range targets {
		if err := d.drainNode(boot, n); err != nil {
			d.logf("    WARN: drain %s: %v", n.Name, err)
			failed = append(failed, n.Name)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("drain failed on %d node(s): %s", len(failed), strings.Join(failed, ", "))
	}
	d.logf("=== drained %d node(s) ===", len(targets))
	return nil
}

// EtcdHealthy reports whether the API server's own etcd health aggregation
// (`/healthz/etcd`) currently reports "ok", queried via boot. Used as a
// pre-flight gate before removing a master: removing one on top of an
// already-degraded control plane risks dropping below quorum entirely.
func (d *Deployer) EtcdHealthy(boot model.Node) (bool, error) {
	out, err := d.sudoCapture(boot, onNodeKubectl+"\nkubectl get --raw='/healthz/etcd' 2>&1")
	if err != nil {
		return false, fmt.Errorf("query etcd health via %s: %w", boot.Name, err)
	}
	return strings.TrimSpace(out) == "ok", nil
}

// removeEtcdMember removes n's etcd raft membership from the cluster via
// boot's own etcd pod, so a departing master's peer entry doesn't linger
// forever. kubeadm reset (run on n itself, right after this in RemoveNodes)
// only wipes n's OWN local etcd data directory — it never tells the
// SURVIVING members to drop n from raft membership. Without this step, every
// master removal leaves a permanently orphaned member behind, which then
// counts toward etcd's quorum arithmetic forever (etcd requires a majority
// of its REGISTERED member count, not of nodes that actually still exist) —
// silently eroding the cluster's real fault tolerance with every master
// removed, and compounding across repeated remove/add cycles. Verified live
// 2026-08-16: `ckpctl node remove` on a healthy 3-master cluster left
// `etcdctl member list` still showing the removed master (unreachable,
// connection refused) as a full voting member. No-op for a worker target —
// workers don't run etcd, and no-op if the member is already gone (e.g. a
// retried remove after a partial earlier failure).
func (d *Deployer) removeEtcdMember(boot, n model.Node) error {
	if n.Role != model.RoleMaster {
		return nil
	}
	peerURL := fmt.Sprintf("https://%s:2380", n.AdvertiseIP())
	script := fmt.Sprintf(`%s
set -e
ETCD_POD=$(kubectl -n kube-system get pods -l component=etcd --field-selector spec.nodeName=%s -o jsonpath='{.items[0].metadata.name}')
[ -n "$ETCD_POD" ] || { echo "no etcd pod running on boot node %s — cannot resolve %s's etcd member id" >&2; exit 1; }
ETCDCTL="kubectl -n kube-system exec $ETCD_POD -- etcdctl --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key"
MEMBER_ID=$($ETCDCTL member list | awk -F', *' -v peer="%s" '$4==peer {print $1}')
MATCHES=$(printf "%%s\n" "$MEMBER_ID" | sed '/^$/d' | wc -l | tr -d ' ')
if [ "$MATCHES" -gt 1 ]; then
  echo "multiple etcd members matched peer URL %s; refusing ambiguous remove" >&2
  exit 1
fi
if [ -z "$MEMBER_ID" ]; then
  echo "no etcd member found for %s (%s) — already removed or never joined etcd"
  exit 0
fi
$ETCDCTL member remove "$MEMBER_ID"
echo "removed etcd member $MEMBER_ID for %s"`,
		onNodeKubectl, boot.Name, boot.Name, n.Name, peerURL, peerURL, n.Name, peerURL, n.Name)
	return d.sudoStep(boot, "remove etcd member for "+n.Name, script)
}

// RemoveNodes permanently removes targets from the cluster, driven from boot
// (which must not itself be a target). Per target: drain (cordon + migrate
// VMs + evict pods) -> wait for Ceph to re-replicate any OSD it was running
// (a no-op for NFS/NetApp/no-Ceph/externally-managed Ceph, since none of
// those run OSDs on the k8s nodes themselves) -> remove its etcd raft
// membership (a no-op for a worker) -> delete from the API -> kubeadm reset.
//
// The first three are safety GATES, not best-effort steps: a failure in any
// of them aborts the rest of THIS node's pipeline outright — it is neither
// deleted from the API nor reset, and stays in returned (so the caller's
// inventory keeps listing it as still-present) — rather than being logged
// and silently proceeded past into the actually-destructive steps. Before
// this, all three were warn-and-continue: a drain that never evicted
// anything, VMs that were never live-migrated (drain would then forcibly
// evict — kill — them instead), or Ceph re-replication that never finished,
// each still let the node get wiped anyway, and the CLI reported the whole
// operation as a clean success. Caught by Copilot review, 2026-08-17.
//
// One target's gate failure never blocks the others — the loop always
// finishes the full target list — matching the pre-existing "best-effort
// per node" design for the LOCAL-cleanup steps (API delete / reset), which
// still apply per node independent of any other target's outcome.
func (d *Deployer) RemoveNodes(boot model.Node, targets []model.Node, purgePackages bool) (removed []model.Node, err error) {
	if err := d.Run.EnsureKeyAuth(append([]model.Node{boot}, targets...)); err != nil {
		return nil, fmt.Errorf("ssh key bootstrap: %w", err)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no nodes to remove")
	}
	vipToClean := d.Cfg.KubeVIPManagedVIP()
	if vipToClean == "" && strings.TrimSpace(d.Cfg.VIP) != "" {
		// Not silent: --no-kube-vip/--kube-vip on THIS command always wins
		// over whatever was persisted at deploy time (the documented CLI-flag
		// precedence) — if it disagrees with how the cluster was actually
		// deployed, VIP cleanup below is skipped with no other trace at all.
		d.logf("    NOTE: VIP %s configured but kube-vip is disabled for this command (ExternalLB) — not touching it; if this cluster was deployed WITH kube-vip, check --no-kube-vip/--kube-vip against how it was actually deployed", d.Cfg.VIP)
	}
	var skipped, apiDeleteFailed, resetFailed []string
	for _, n := range targets {
		if err := d.drainNode(boot, n); err != nil {
			d.logf("    WARN: drain %s: %v — SKIPPING removal for this node; it remains in the cluster, untouched", n.Name, err)
			skipped = append(skipped, n.Name+" (drain failed)")
			continue
		}
		d.warnLocalStorage(boot, n)
		if err := d.waitForCephRebalance(boot, n); err != nil {
			d.logf("    WARN: Ceph rebalance check on %s: %v — SKIPPING removal for this node; it remains in the cluster, untouched (its OSD data may not be safe to lose yet)", n.Name, err)
			skipped = append(skipped, n.Name+" (Ceph rebalance check failed)")
			continue
		}
		// A no-op for a worker target (removeEtcdMember checks Role itself).
		// Deliberately BEFORE the API delete + local kubeadm reset below, and
		// gates them too: resetting/deleting a master whose etcd membership
		// couldn't be confirmed removed would leave the surviving cluster
		// with a stale voting member AND make the failure easy to miss (the
		// node looks cleanly gone everywhere else). Leaving the node
		// otherwise untouched here — API object present, kubelet/etcd still
		// running — is itself the visible signal that membership repair
		// (`etcdctl member remove`, by hand) is needed before retrying.
		if err := d.removeEtcdMember(boot, n); err != nil {
			d.logf("    WARN: remove etcd member for %s: %v — SKIPPING removal for this node; it remains in the cluster, untouched (etcd membership repair needed — check `etcdctl member list` — before retrying)", n.Name, err)
			skipped = append(skipped, n.Name+" (etcd member removal failed)")
			continue
		}
		apiDeleteOK := true
		del := fmt.Sprintf("%s\nkubectl delete node %s --ignore-not-found=true", onNodeKubectl, n.Name)
		if err := d.sudoStep(boot, "delete node "+n.Name+" from the API", del); err != nil {
			d.logf("    WARN: delete %s from the API: %v", n.Name, err)
			apiDeleteOK = false
		}
		// Remove the cluster-backup timer from a departing MASTER before
		// reset — best-effort/non-fatal (same reasoning as the WARNs around
		// it: a node otherwise cleanly removed shouldn't be reported as
		// failed over this) and deliberately does NOT touch
		// State.ClusterBackup.ScheduleInstalled (see RemoveBackupTimer's own
		// doc comment — the schedule is still active on the survivors).
		if n.Role == model.RoleMaster {
			if err := d.RemoveBackupTimer([]model.Node{n}); err != nil {
				d.logf("    WARN: cluster-backup timer not removed from %s: %v", n.Name, err)
			}
		}
		// reset the node itself.
		if err := d.sudoStep(n, "kubeadm reset + cleanup", resetScript(purgePackages, d.Cfg.IsRHEL(), vipToClean)); err != nil {
			d.logf("    WARN: reset %s: %v", n.Name, err)
			resetFailed = append(resetFailed, n.Name)
		}
		// The drain/delete above can eat the whole step's time budget, leaving
		// a stale (eventually NotReady) Node object. Now that the node is
		// reset, remove the object unconditionally.
		ensure := fmt.Sprintf("%s\nkubectl delete node %s --ignore-not-found=true", onNodeKubectl, n.Name)
		if err := d.sudoStep(boot, "ensure node object removed "+n.Name, ensure); err != nil {
			d.logf("    WARN: post-reset node delete %s: %v", n.Name, err)
			apiDeleteOK = false
		}
		if !apiDeleteOK {
			apiDeleteFailed = append(apiDeleteFailed, n.Name)
		}
		removed = append(removed, n)
	}
	d.logf("=== removed %d of %d node(s) ===", len(removed), len(targets))
	var errs []string
	if len(skipped) > 0 {
		errs = append(errs, fmt.Sprintf("%d node(s) NOT removed — still fully present in the cluster: %s", len(skipped), strings.Join(skipped, ", ")))
	}
	if len(apiDeleteFailed) > 0 {
		errs = append(errs, fmt.Sprintf("could not confirm the Node API object is gone for: %s", strings.Join(apiDeleteFailed, ", ")))
	}
	// resetScript's own `set +e` means the ONLY way that step's exit code is
	// non-zero is either an SSH/connectivity failure or its own deliberate
	// `exit 1` when a configured VIP is still present after removal — either
	// way, silently treating this as success would hide a real, actionable
	// problem (this node IS gone from the cluster by this point, though —
	// only its own local cleanup is incomplete, so it's still in `removed`).
	if len(resetFailed) > 0 {
		errs = append(errs, fmt.Sprintf("reset failed on %d node(s) (see WARN above — may include a VIP still present): %s", len(resetFailed), strings.Join(resetFailed, ", ")))
	}
	if len(errs) > 0 {
		return removed, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return removed, nil
}

// migrateVMs live-migrates any KubeVirt VMIs off node n before it's drained.
// No-op if KubeVirt isn't installed on the cluster at all.
//
// The "is KubeVirt installed" probe is a live sudoCapture, which under
// --dry-run always reads back empty (DryRun's SSH layer never actually
// connects — runner.RunHost short-circuits) — so a DryRun run of this always
// takes the "not installed" early return, and a script-content test built
// only around a live *Deployer would NEVER exercise the actual migration
// script at all. migrateVMsScript is split out as a pure function
// specifically so that real script — the part that matters, the part that
// actually creates a VirtualMachineInstanceMigration rather than just
// warning — has direct test coverage independent of that DryRun blind spot.
func (d *Deployer) migrateVMs(boot, n model.Node) error {
	hasCRD, err := d.sudoCapture(boot, fmt.Sprintf(
		"%s\nkubectl get crd virtualmachineinstances.kubevirt.io >/dev/null 2>&1 && echo yes || echo no", onNodeKubectl))
	if err != nil {
		return fmt.Errorf("check for KubeVirt: %w", err)
	}
	if strings.TrimSpace(hasCRD) != "yes" {
		return nil // KubeVirt not installed; nothing to migrate.
	}
	return d.sudoStep(boot, "live-migrate VMs off "+n.Name, migrateVMsScript(n.Name))
}

// migrateVMsScript is migrateVMs' actual work, split out pure/testable (see
// migrateVMs' doc comment for why). For every VMI currently running on
// nodeName it creates a real KubeVirt VirtualMachineInstanceMigration object
// (not a dry description of one — `kubectl create -f -` against the live
// API) and polls that migration's own .status.phase until the API reports
// Succeeded or Failed, rather than assuming success once the object exists.
//
// The per-VM loop reads via process substitution (`< <(...)`), not a
// trailing pipe (`... | while read`) — bash runs a piped while loop's BODY
// in a subshell, so a failure flag set inside it would silently vanish the
// moment the loop ends, and the script would always exit 0 even when a
// migration genuinely failed or timed out. sudoStep only echoes stderr (and
// therefore this script's own "WARN: migration ... failed" lines) when the
// step's exit code is non-zero — confirmed by executing this script for
// real against a fake API: without FAILED/exit 1 here, a failed migration
// produced no error and no visible warning at all, and the node would have
// gone on to be drained and removed anyway with the operator none the wiser.
func migrateVMsScript(nodeName string) string {
	return fmt.Sprintf(`%s
set +e
# KubeVirt's aggregated API server does not support a field-selector on
# status.nodeName (it 400s: "field label not supported"), so filtering has to
# happen client-side rather than via --field-selector.
VMIS=$(kubectl get vmi -A -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" "}{.status.nodeName}{"\n"}{end}' | awk -v node="%s" '$3==node{print $1, $2}')
if [ -z "$VMIS" ]; then
  echo "no VMIs on %s"
  exit 0
fi
FAILED=0
while read -r ns name; do
  [ -z "$name" ] && continue
  echo "migrating $ns/$name off %s..."
  cat <<MIGRATION | kubectl create -f - >/dev/null
apiVersion: kubevirt.io/v1
kind: VirtualMachineInstanceMigration
metadata:
  generateName: remove-$name-
  namespace: $ns
spec:
  vmiName: $name
MIGRATION
  PHASE=""
  for i in $(seq 1 60); do
    PHASE=$(kubectl get vmim -n "$ns" -l kubevirt.io/vmi-name="$name" --sort-by=.metadata.creationTimestamp -o jsonpath='{.items[-1:].status.phase}' 2>/dev/null)
    case "$PHASE" in
      Succeeded) echo "  migrated $ns/$name"; break ;;
      Failed) echo "  WARN: migration of $ns/$name failed" >&2; FAILED=1; break ;;
    esac
    sleep 5
  done
  if [ "$PHASE" != "Succeeded" ] && [ "$PHASE" != "Failed" ]; then
    echo "  WARN: migration of $ns/$name did not finish within 5m (last phase: $PHASE)" >&2
    FAILED=1
  fi
done < <(echo "$VMIS")
if [ "$FAILED" = "1" ]; then
  exit 1
fi`, onNodeKubectl, nodeName, nodeName, nodeName)
}

// warnLocalStorage flags PVs bound on node n whose StorageClass provisions
// node-LOCAL volumes (hostpath/local-path style — the volume's data lives
// only on n's own disk), which removing the node would destroy. Advisory
// only: NFS/NetApp/Ceph-via-CSI volumes are all network storage and never
// trigger this. Finding none here is the expected, healthy case for this
// project's supported backends.
func (d *Deployer) warnLocalStorage(boot, n model.Node) {
	script := localStorageWarningScript(n.Name)
	if err := d.sudoStep(boot, "check for node-local storage on "+n.Name, script); err != nil {
		d.logf("    WARN: node-local storage check on %s: %v", n.Name, err)
	}
}

// localStorageWarningScript builds warnLocalStorage's full on-node script.
func localStorageWarningScript(nodeName string) string {
	return onNodeKubectl + "\n" + localStoragePVCheckCmd(nodeName)
}

// localStoragePVCheckCmd is localStorageWarningScript's bare pipeline, split
// out (same reason as cephNamespaceCheckCmd/cephNamespaceCheckScript just
// above) so a test can execute it directly against a fake kubectl without
// fighting onNodeKubectl's own PATH export, which hardcodes /usr/local/bin
// etc. BEFORE anything a test prepends — a real kubectl already on the test
// machine there would beat any fake stub.
//
// Both WARN lines print to STDOUT, deliberately: sudoStep (see its own
// comment) only ever echoes stdout on a script that exits 0, and this always
// exits 0 (advisory, never blocking) via the trailing `true`. A `>&2` here is
// silently discarded every single time — caught live with a stub kubectl
// returning one node-local PV: exit 0, "STDOUT: []", the warning sitting
// unread on stderr. Same reasoning covers a missing python3: `2>/dev/null`
// on the old version swallowed "command not found" the identical way, so the
// check silently reported "no local storage" instead of "could not check" —
// now it says so.
func localStoragePVCheckCmd(nodeName string) string {
	return fmt.Sprintf(`set +e
if ! command -v python3 >/dev/null 2>&1; then
  echo "WARN: python3 not found on %s -- cannot check for node-local storage before removal; verify manually that no PV here uses a node-local StorageClass (hostpath/local-path)"
else
  kubectl get pv -o json 2>/dev/null | python3 -c '
import json,sys
pvs=json.load(sys.stdin)["items"]
hits=[p["metadata"]["name"] for p in pvs if any(
    t.get("key")=="kubernetes.io/hostname" and t.get("values",[None])[0]=="%s"
    for term in p.get("spec",{}).get("nodeAffinity",{}).get("required",{}).get("nodeSelectorTerms",[])
    for t in term.get("matchExpressions",[]))]
print("\n".join(hits))
' | while read -r pv; do
    [ -z "$pv" ] && continue
    echo "WARN: PV $pv appears node-local to %s -- its data will NOT survive node removal"
  done
fi
true`, nodeName, nodeName, nodeName)
}

// waitForCephRebalance checks whether n is running a Rook-Ceph OSD pod
// (namespace "rook-ceph", the fixed namespace this project's own "rook-ceph"
// add-on installs into — internal/addon/rook.go) and, if so, marks each OSD
// "out" — triggering Ceph's own re-replication of that OSD's placement
// groups onto the remaining OSDs — and waits for Ceph to report healthy
// before returning, so the node's disks aren't wiped while Ceph still needs
// to read from them to rebuild redundancy elsewhere. A no-op (logged, not
// silent) for NFS, NetApp, no Ceph at all, or an externally-managed Ceph
// cluster — none of those run OSD pods on this cluster's own nodes.
// cephNamespaceCheckScript is waitForCephRebalance's namespace-existence
// gate, split out pure/testable — see waitForCephRebalance's own comment for
// why --ignore-not-found is load-bearing here, not decorative: without it,
// this exact command exits 1 (a real sudoCapture error) on the large
// majority of clusters that simply don't run Ceph at all, which would hard-
// refuse every master/worker removal on them — caught live, before merge,
// 2026-08-17.
func cephNamespaceCheckScript() string {
	return onNodeKubectl + "\n" + cephNamespaceCheckCmd
}

// cephNamespaceCheckCmd is cephNamespaceCheckScript's actual kubectl
// invocation, split out from the onNodeKubectl PATH/KUBECONFIG preamble so
// it can be run locally against a fake kubectl in tests without that
// preamble's own hardcoded `/usr/local/bin:...` search order fighting a
// REAL kubectl a developer's machine may have installed there (which is
// exactly what happened testing this fix, 2026-08-17: the preamble's PATH
// always searches system dirs before anything a test could prepend, so a
// fake stub placed only via PATH prepending silently lost to a real
// /usr/local/bin/kubectl instead of ever being reached).
const cephNamespaceCheckCmd = `kubectl get ns rook-ceph --ignore-not-found -o name 2>/dev/null`

func (d *Deployer) waitForCephRebalance(boot, n model.Node) error {
	// Confirm rook-ceph is genuinely absent BEFORE treating a query failure
	// as "nothing to rebalance": the old code redirected the OSD query's
	// stderr to /dev/null and treated ANY error (SSH failure, RBAC denial,
	// apiserver outage, a typo'd query) the same as "no OSDs found" — a real
	// query failure would silently bypass this entire safety check rather
	// than blocking the node's removal, exactly backwards for a check whose
	// whole purpose is refusing to destroy data that isn't confirmed safe to
	// lose. Caught by Copilot review, 2026-08-17.
	//
	// --ignore-not-found is required here, not optional: plain `kubectl get
	// ns rook-ceph` exits 1 (a real error, per sudoCapture) when the
	// namespace genuinely doesn't exist — which is the EXPECTED case on the
	// large majority of clusters (no Ceph at all). Without it, the fix above
	// backfired live on the very first real test: every Ceph-less cluster
	// would hard-fail this check and refuse ALL master/worker removal,
	// worse than the silent-bypass bug it was meant to fix. Caught live
	// 2026-08-17, before merge.
	nsOut, err := d.sudoCapture(boot, cephNamespaceCheckScript())
	if err != nil {
		return fmt.Errorf("check for the rook-ceph namespace via %s: %w", boot.Name, err)
	}
	if strings.TrimSpace(nsOut) == "" {
		d.logf("    [%s] no rook-ceph namespace — Ceph not installed, nothing to rebalance", n.Name)
		return nil
	}
	osdIDs, err := d.sudoCapture(boot, fmt.Sprintf(`%s
kubectl get pods -n rook-ceph -l app=rook-ceph-osd -o jsonpath='{range .items[?(@.spec.nodeName=="%s")]}{.metadata.labels.ceph-osd-id}{"\n"}{end}'`, onNodeKubectl, n.Name))
	if err != nil {
		return fmt.Errorf("query Ceph OSD pods on %s via %s: %w", n.Name, boot.Name, err)
	}
	if strings.TrimSpace(osdIDs) == "" {
		d.logf("    [%s] rook-ceph is installed but has no OSD on this node — nothing to rebalance", n.Name)
		return nil
	}
	ids := strings.Fields(osdIDs)
	for _, id := range ids {
		markOut := fmt.Sprintf("%s\nkubectl exec -n rook-ceph deploy/rook-ceph-tools -- ceph osd out osd.%s", onNodeKubectl, id)
		if err := d.sudoStep(boot, fmt.Sprintf("mark ceph osd.%s out (%s)", id, n.Name), markOut); err != nil {
			return fmt.Errorf("mark osd.%s out: %w", id, err)
		}
	}
	d.logf("    [%s] waiting for Ceph to re-replicate %d OSD(s)...", n.Name, len(ids))
	wait := fmt.Sprintf(`%s
set +e
for i in $(seq 1 60); do
  STATE=$(kubectl exec -n rook-ceph deploy/rook-ceph-tools -- ceph health 2>/dev/null)
  if [ "$STATE" = "HEALTH_OK" ]; then echo "ceph healthy"; exit 0; fi
  sleep 10
done
echo "WARN: ceph did not report HEALTH_OK within 10m (last: $STATE) -- check 'ceph status' before trusting this node's OSD data is safe to lose" >&2
exit 1`, onNodeKubectl)
	return d.sudoStep(boot, "wait for Ceph rebalance ("+n.Name+")", wait)
}

// resetNodeWasTouched reports whether resetScript actually ran on a node,
// regardless of whether it ultimately succeeded — as opposed to ssh never
// reaching the node at all. code is the raw exit code sudoStepCode returns
// (0 when err is nil). code 255 is OpenSSH's own convention for "ssh itself
// failed before running anything remote" (connection refused/timeout/auth/
// DNS) — resetScript's own `set +e` plus its deliberate `exit 1` for a
// lingering VIP never produces 255, so this reliably tells "never touched"
// apart from "touched, but the script's own final check failed" (caught in
// a Copilot re-review: treating resetFailed alone as "nothing happened"
// meant that on a single-node cluster where the ONLY node hit the
// VIP-check's exit 1, Uninstall looked identical to total connectivity
// loss — a real, destructive teardown got treated as if nothing had
// happened at all). Extracted as its own function so this exact boundary
// is unit-testable without needing a real reachable SSH target to produce
// a genuine non-255 remote exit.
//
// code == 0 combined with a non-nil err is ALSO "never touched", same as
// 255 — runner.runExec only leaves Result.Code at its zero value when it
// never obtained a real exit code from the remote process at all: the
// local ssh invocation itself failing to start (binary missing) or a
// context-deadline timeout, both controller-side failures distinct from
// resetScript ever running. This is safe, not just a heuristic: cmd.Run()
// only returns a non-nil error for a non-zero exit (or one of these two
// non-ExitError cases), so a genuine remote exit code can never be 0 at
// this point — err != nil with code == 0 can only be the controller-side
// case (caught in a further Copilot re-review).
func resetNodeWasTouched(code int, err error) bool {
	return err == nil || (code != 0 && code != 255)
}

// Uninstall tears the whole cluster down: kubeadm reset + cleanup on every node,
// workers first, then secondary masters, the boot master last. Best-effort per
// node so one unreachable node doesn't block the rest.
func (d *Deployer) Uninstall(purgePackages bool) error {
	if err := d.Run.EnsureKeyAuth(d.Cfg.AllNodes()); err != nil {
		return fmt.Errorf("ssh key bootstrap: %w", err)
	}
	var order []model.Node
	order = append(order, d.Cfg.Workers...)
	order = append(order, d.Cfg.SecondaryMasters()...)
	if boot, ok := d.Cfg.Bootstrap(); ok {
		order = append(order, boot)
	}
	vipToClean := d.Cfg.KubeVIPManagedVIP()
	if vipToClean == "" && strings.TrimSpace(d.Cfg.VIP) != "" {
		// Not silent: --no-kube-vip/--kube-vip on THIS command always wins
		// over whatever was persisted at deploy time (the documented CLI-flag
		// precedence) — if it disagrees with how the cluster was actually
		// deployed, VIP cleanup below is skipped with no other trace at all.
		d.logf("    NOTE: VIP %s configured but kube-vip is disabled for this command (ExternalLB) — not touching it; if this cluster was deployed WITH kube-vip, check --no-kube-vip/--kube-vip against how it was actually deployed", d.Cfg.VIP)
	}
	// Tear the cluster-backup timer down on every master BEFORE reset —
	// found in self-review: unlike DeleteNodes (which does this per departing
	// master), a full `ckpctl uninstall` never called this at all, leaving
	// the systemd timer enabled, the pushed ckpctl binary, the operator's GPG
	// pubkey, and ClusterBackupS3EnvPath (a 0600 file holding the S3 secret
	// key in CLEARTEXT) on every node the operator believes is fully
	// decommissioned — the timer keeps firing forever on a host with no
	// etcd/kubelet, and the S3 credential is exfiltratable from a "torn
	// down" machine. Best-effort/non-fatal, same reasoning as DeleteNodes:
	// a cluster otherwise cleanly uninstalled shouldn't be reported as
	// failed over this.
	if masters := d.Cfg.Masters; len(masters) > 0 {
		if err := d.RemoveBackupTimer(masters); err != nil {
			d.logf("    WARN: cluster-backup timer not removed from one or more masters: %v", err)
		}
	}
	var resetFailed, nodesTouched []string
	for _, n := range order {
		code, err := d.sudoStepCode(n, "kubeadm reset + cleanup", resetScript(purgePackages, d.Cfg.IsRHEL(), vipToClean))
		if err != nil {
			d.logf("    WARN: cleanup on %s: %v", n.Name, err)
			resetFailed = append(resetFailed, n.Name)
		}
		if resetNodeWasTouched(code, err) {
			nodesTouched = append(nodesTouched, n.Name)
		}
	}
	// resetScript's own `set +e` means the ONLY way that step's exit code is
	// non-zero is either an SSH/connectivity failure or its own deliberate
	// `exit 1` when a configured VIP is still present after removal — either
	// way, silently returning nil here would report success (exit 0) despite
	// a real, actionable problem, exactly what the bug report's "verify
	// before reporting success" asks to avoid. Every node still gets
	// processed (no early abort) — only the final result changes.
	var uninstallErr error
	if len(resetFailed) > 0 {
		d.logf("=== cluster uninstalled on %d node(s), reset FAILED on: %s (see WARN above — may include a VIP still present) ===", len(order), strings.Join(resetFailed, ", "))
		uninstallErr = fmt.Errorf("reset failed on %d node(s): %s", len(resetFailed), strings.Join(resetFailed, ", "))
	} else {
		d.logf("=== cluster uninstalled on %d node(s) ===", len(order))
	}

	// Every mutation below is gated on nodesTouched, not resetFailed/order:
	// if NOTHING was actually touched (e.g. every node unreachable — pure
	// SSH transport failure, the script itself never ran anywhere), the
	// cluster may still be fully live and none of this state is stale
	// (caught in a Copilot re-review — an earlier version cleared
	// Completed/Upgrade/ClusterBackup unconditionally "regardless of
	// resetFailed", which silently discarded a live cluster's real
	// checkpoints on pure connectivity loss and made a following `ckpctl
	// deploy` rerun every phase against a cluster that never needed it).
	// d.State can be nil for a hand-built Deployer (some tests construct
	// one directly rather than via New) — nothing to clear in that case,
	// and saveState would no-op anyway without a StatePath.
	if d.State != nil && len(nodesTouched) > 0 {
		d.State.Completed = map[string]bool{}
		d.State.Upgrade = nil
		// Left untouched (the case above), a following `ckpctl deploy`
		// reads a stale "every phase done" map, skips every phase, and
		// reports DEPLOY COMPLETE against a cluster that's actually gone or
		// broken — reported as success on a destroyed cluster (issue #75).
		// An in-flight upgrade checkpoint is equally meaningless once at
		// least one node has actually been reset.
		d.State.DestroyedAt = time.Now().UTC().Format(time.RFC3339)
		// Same reasoning as the total-loss bootstrap path (see
		// BootstrapClusterFromPayload): at least one node here was actually
		// kubeadm-reset, so any cluster-backup schedule, pubkey, or S3 env
		// this state still claims is installed may no longer exist on disk
		// — only the systemd timer itself gets removed above
		// (RemoveBackupTimer), the state object doesn't follow along on its
		// own. Left stale, `status` reports a schedule that isn't there,
		// and a later `node add` (SyncBackupTimerToNewMaster, gated on
		// ScheduleInstalled) tries to download the pubkey/S3 env off a host
		// that was just reset (caught in review). Tied to the same
		// nodesTouched signal as everything else here rather than tracking
		// RemoveBackupTimer's own per-master result separately: it runs
		// against the same masters over the same connectivity, so a total
		// transport failure that leaves nodesTouched empty almost certainly
		// means RemoveBackupTimer failed too, and the schedule metadata is
		// still accurate to leave alone. Only clear when it's already set —
		// don't manufacture a ClusterBackup block for a cluster that never
		// had one.
		if d.State.ClusterBackup != nil {
			d.State.ClusterBackup.ScheduleInstalled = false
			d.State.ClusterBackup.Interval = ""
			d.State.ClusterBackup.S3Bucket = ""
		}
		if err := d.saveState(); err != nil {
			saveErr := fmt.Errorf("failed to clear deploy checkpoints in %s: %w — delete it by hand before redeploying, or the next deploy will silently no-op and report success", d.StatePath, err)
			if uninstallErr != nil {
				return fmt.Errorf("%w; additionally, %v", uninstallErr, saveErr)
			}
			return saveErr
		}
	}
	return uninstallErr
}

// resetScript is the per-node teardown: kubeadm reset, stop kubelet, scrub CNI
// state + iptables, remove the kube-vip VIP if this node is holding it, and
// (optionally) purge the k8s/containerd packages.
func resetScript(purge, rhel bool, vip string) string {
	purgeBlock := ""
	if purge {
		// The old one-liner failed silently on EVERY byoh node (hit live,
		// 2026-07-13): deploy PINS the kube packages (dpkg hold / dnf
		// versionlock), which makes plain remove refuse — and the refusal was
		// swallowed by >/dev/null || true. And byoh containerd is NOT a
		// package at all (official tarball extracted under /), so no package
		// manager can clean it. Unpin first, purge visibly, then tear the
		// tarball-installed runtime down file-by-file, and report anything
		// still on PATH.
		//
		// The purge list is built dynamically from what the package manager
		// ACTUALLY has installed, not a hardcoded superset: a BYOH node's .deb
		// bundle only ever apt-installs kubeadm/kubelet/kubectl themselves —
		// cri-tools/kubernetes-cni/containerd.io are never apt packages there
		// (containerd ships as a tarball, cri-tools/kubernetes-cni aren't in
		// the bundle at all) — so `apt-get purge` on the old hardcoded list
		// hit "E: Unable to locate package cri-tools" and failed ATOMICALLY,
		// purging NOTHING, not even the kubeadm/kubelet/kubectl that really
		// were installed. The unconditional `rm -f` a few lines below then
		// deleted those binaries directly anyway, leaving dpkg's own database
		// still claiming them "ii" (fully installed) while the files were
		// gone. On the next `node add`, baseline's `apt-get install` trusted
		// that database, saw "already the newest version", skipped
		// reinstalling, and the node could never actually rejoin — the exact
		// failure verified live 2026-08-17 on ckp-server3: `command -v
		// kubeadm` came back empty after a `--purge-packages` removal, and a
		// subsequent `node add` for the same node failed baseline outright.
		if rhel {
			purgeBlock = `for c in kubelet kubeadm kubectl; do (dnf versionlock delete "$c" 2>/dev/null || yum versionlock delete "$c" 2>/dev/null) >/dev/null || true; done
PURGE_PKGS=""
for p in kubeadm kubelet kubectl cri-tools kubernetes-cni; do
  rpm -q "$p" >/dev/null 2>&1 && PURGE_PKGS="$PURGE_PKGS $p"
done
if [ -n "$PURGE_PKGS" ] && ! dnf remove -y $PURGE_PKGS >/tmp/ckp-purge.log 2>&1; then
  echo "WARN: package purge failed:"; tail -n 5 /tmp/ckp-purge.log
fi`
		} else {
			purgeBlock = `for c in kubeadm kubelet kubectl containerd.io; do echo "$c install" | dpkg --set-selections 2>/dev/null; done
apt-mark unhold kubeadm kubelet kubectl containerd.io >/dev/null 2>&1 || true
PURGE_PKGS=""
for p in kubeadm kubelet kubectl cri-tools kubernetes-cni containerd.io; do
  dpkg -s "$p" 2>/dev/null | grep -q '^Status:.*installed' && PURGE_PKGS="$PURGE_PKGS $p"
done
if [ -n "$PURGE_PKGS" ] && ! apt-get purge -y $PURGE_PKGS >/tmp/ckp-purge.log 2>&1; then
  echo "WARN: package purge failed:"; tail -n 5 /tmp/ckp-purge.log
fi`
		}
		purgeBlock += `
systemctl stop containerd 2>/dev/null; systemctl disable containerd 2>/dev/null
rm -f /etc/systemd/system/containerd.service /usr/local/bin/containerd /usr/local/bin/containerd-shim* \
      /usr/local/bin/containerd-stress /usr/local/bin/ctr /usr/local/bin/crictl /usr/local/bin/critest \
      /usr/local/sbin/runc /etc/crictl.yaml
rm -rf /var/lib/containerd /run/containerd /etc/containerd /opt/cni/bin
rm -f /usr/bin/kubeadm /usr/bin/kubelet /usr/bin/kubectl
rm -rf /etc/systemd/system/kubelet.service.d /usr/lib/systemd/system/kubelet.service /var/lib/kubelet
systemctl daemon-reload 2>/dev/null
# hash -r: this same shell already ran kubeadm/crictl earlier in this script
# (the reset + rm -af calls above) — bash caches a resolved command's path in
# its hash table, so without this the command -v check below reports stale
# hits for binaries that were just deleted a few lines up, a false "still on
# PATH" warning even on a fully successful purge. Verified live 2026-08-17.
hash -r 2>/dev/null
LEFT=""; for b in kubeadm kubelet kubectl containerd ctr crictl runc; do command -v "$b" >/dev/null 2>&1 && LEFT="$LEFT $b"; done
if [ -n "$LEFT" ]; then echo "WARN: still on PATH after purge:$LEFT"; else echo "packages + container runtime purged"; fi`
	}

	// kube-vip binds the configured VIP directly to whichever interface it's
	// currently leading from, via netlink (ip addr add) — NOT something
	// kubeadm reset, stopping kubelet, or deleting the static pod manifest
	// (below) ever touches: kubelet abandons the pod when its manifest
	// disappears, containerd/crictl tear the container down hard, and
	// neither path runs kube-vip's own shutdown cleanup (if it even has
	// one). Confirmed live: after a plain uninstall, the container and
	// manifest are both gone, but `ip addr` still shows the VIP, `scope
	// global deprecated`, on whichever master held it — a stale VIP left
	// advertised on the network, and a VIP-in-use failure on the next
	// deploy. Every node runs this (not just masters) since it's a no-op
	// wherever the VIP isn't present; harmless to check on a worker.
	vipBlock := ""
	if v := strings.TrimSpace(vip); v != "" {
		// TrimSpace here specifically: the whole point of trimming is that
		// the STRING EMBEDDED IN THE SCRIPT below must be the trimmed one —
		// gating on a trimmed check while embedding the raw, possibly
		// whitespace-padded original would make the match never hit a real
		// interface address, silently reproducing this exact bug with zero
		// warning output.
		//
		// `ip addr show to "$VIP"` — not a textual match against `ip`'s
		// output — filters by PARSED address value, which matters for two
		// reasons: (1) --vip validates via net.ParseIP (model.IsIP), which
		// accepts non-canonical IPv6 spellings (e.g. 2001:0DB8::1) that the
		// kernel reports back in a different, canonical form (2001:db8::1)
		// — a textual comparison against the raw configured string would
		// never match; (2) it sidesteps needing to know or assume kube-vip's
		// actual bound CIDR (never configured by ckpctl — no --cidr passed
		// in kubevip.go, no CIDR field on model.KubeVIP): "to" with a bare
		// address matches that address regardless of the prefix length it's
		// actually configured with, the same looseness waitKubeVIP already
		// relies on via its own `inet <vip>/` grep (kubevip.go). Works
		// identically for IPv4 and IPv6 with no family-specific flags.
		vipBlock = fmt.Sprintf(`
VIP=%s
VIP_REMOVAL_FAILED=""
VIP_IFACE=$(ip -o addr show to "$VIP" 2>/dev/null | awk '{print $2; exit}')
if [ -n "$VIP_IFACE" ]; then
  VIP_CIDR=$(ip -o addr show to "$VIP" 2>/dev/null | awk '{print $4; exit}')
  # Capture stderr (not discard it): if the WARN below fires, the reason
  # (permission, wrong device, already gone) is what makes it diagnosable
  # instead of just "still present" with no clue why.
  VIP_DEL_ERR=$(ip addr del "$VIP_CIDR" dev "$VIP_IFACE" 2>&1 >/dev/null)
  # Verify it's actually gone before reporting success — don't just trust
  # ip addr del's exit code (the bug report explicitly asks for this).
  # VIP_REMOVAL_FAILED is a shell variable scoped to THIS invocation, not a
  # file: a persistent marker (e.g. under /tmp) would let a stale leftover
  # from an earlier interrupted run (or another local user) fail a later,
  # unrelated, otherwise-successful reset — checked at the very end of the
  # whole script, after cleanup below still runs to completion either way.
  if ip -o addr show to "$VIP" 2>/dev/null | grep -q .; then
    echo "WARN: attempted to remove VIP $VIP from $VIP_IFACE but it is still present${VIP_DEL_ERR:+ (ip addr del: $VIP_DEL_ERR)}"
    VIP_REMOVAL_FAILED=1
  else
    echo "removed VIP $VIP from $VIP_IFACE"
  fi
fi`, shq(v))
	}

	return fmt.Sprintf(`%s
set +e
kubeadm reset -f --cri-socket=unix:///run/containerd/containerd.sock 2>/dev/null || kubeadm reset -f 2>/dev/null
systemctl stop kubelet 2>/dev/null
crictl rm -af 2>/dev/null; crictl rmp -af 2>/dev/null
# containerd-level orphans crictl no longer sees once CRI pod-sandbox teardown has failed
for c in $(ctr -n k8s.io containers list -q 2>/dev/null); do ctr -n k8s.io containers delete "$c" 2>/dev/null; done
rm -rf /etc/kubernetes/* /etc/kubernetes/.[!.]* /var/lib/etcd /etc/cni/net.d /var/lib/cni ~/.kube /root/.kube
%s
# Registry mirror config + the registry-name /etc/hosts alias baseline may have
# written — both are re-created on the next deploy, so clearing them keeps a
# redeploy (esp. one that changes the registry IP/name) from inheriting stale
# state. The alias line is tagged "# ckpctl-registry" by baseline.
rm -rf /etc/containerd/certs.d/* 2>/dev/null
sed -i '/# ckpctl-registry/d' /etc/hosts 2>/dev/null
# kubelet state, after lazily unmounting anything still mounted under it (pod
# volumes) or any ceph/rbd fs — else "rm -rf /var/lib/kubelet" hits a busy mount
# and a redeploy trips over half-removed state. kubeadm reset stops here short.
for m in $(awk '$2 ~ "^/var/lib/kubelet" || $3 ~ "^(ceph|rbd)" {print $2}' /proc/mounts 2>/dev/null | sort -r); do umount -l "$m" 2>/dev/null; done
rm -rf /var/lib/kubelet 2>/dev/null
for l in cni0 flannel.1 vxlan.calico cilium_host cilium_net ovn0 genev_sys_6081 vxlan_sys_4789; do ip link del "$l" 2>/dev/null; done
# kube-ovn per-pod veths: randomly named, so matched by their cni-* netns instead
for l in $(ip -o link show 2>/dev/null | awk '/link-netns cni-/{print $2}'); do l="${l%%%%@*}"; ip link del "${l%%:}" 2>/dev/null; done
# ovn0/br-int/mirror0 are OVS-owned netdevices the ip-link-del loop above can't remove (kernel: "Operation not supported"); ovs-dpctl needs no ovsdb-server, unlike ovs-vsctl.
if ip link show ovs-system >/dev/null 2>&1; then
  OVN_IMG=$(ctr -n k8s.io images ls -q 2>/dev/null | grep -m1 'kubeovn/kube-ovn:')
  if [ -n "$OVN_IMG" ]; then
    ctr -n k8s.io run --rm --net-host --privileged "$OVN_IMG" ckp-ovs-dp-cleanup-$$ ovs-dpctl del-dp ovs-system >/dev/null 2>&1 \
      && echo "removed orphaned OVS datapath (ovn0/br-int/mirror0)" \
      || echo "WARN: could not remove orphaned OVS datapath ovs-system -- ovn0 may still be present after reset"
  else
    echo "WARN: ovs-system datapath present but no cached kube-ovn image found to clean it up"
  fi
fi
# Kube-OVN / OVS + Rook leftovers (so a re-deploy with --cni kubeovn / rook starts clean)
rm -rf /var/run/openvswitch /var/run/ovn /etc/origin/openvswitch /etc/origin/ovn \
       /var/log/openvswitch /var/log/ovn /var/log/kube-ovn /var/lib/rook 2>/dev/null
(iptables -F; iptables -t nat -F; iptables -t mangle -F; iptables -X) 2>/dev/null
%s
echo "node reset complete"
if [ -n "${VIP_REMOVAL_FAILED:-}" ]; then exit 1; fi`, onNodePATH, vipBlock, purgeBlock)
}
