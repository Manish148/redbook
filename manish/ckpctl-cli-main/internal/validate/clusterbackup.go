package validate

import (
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// preflightCmdTimeout bounds every reachability/health probe below. Left
// unbounded, each one inherited the shared Runner's normal 20-minute
// default (sized for legitimate long operations elsewhere in this feature,
// e.g. a multi-GB snapshot restore) — across a few masters' worth of
// SSH-reachable + etcd-health checks, a single hung/wedged target could
// stall a DR decision for close to an hour, at exactly the moment speed
// matters most. 20s is generous over a working SSH connection plus one
// "true"/etcdctl-health call. Found in review.
const preflightCmdTimeout = 20 * time.Second

// withPreflightTimeout returns a shallow copy of run with CmdTimeout capped
// at preflightCmdTimeout — never LOOSENED, so a caller that already set a
// shorter timeout (e.g. a test) keeps it. A shallow copy is safe: Runner's
// only unexported field (dialed, dry-run trace de-dup) is fine shared by
// reference, and every other field is a plain value or already-shared
// pointer/handle.
func withPreflightTimeout(run *runner.Runner) *runner.Runner {
	cp := *run
	if cp.CmdTimeout <= 0 || cp.CmdTimeout > preflightCmdTimeout {
		cp.CmdTimeout = preflightCmdTimeout
	}
	return &cp
}

// RestoreReport summarizes per-master reachability and etcd health for
// `ckpctl cluster-backup restore` — deliberately NOT wired through this
// package's Validator/report machinery (that's built for printing a
// pass/fail findings list; restore needs structured data to branch on: which
// path applies, and whether --force is required).
type RestoreReport struct {
	Reachable     []model.Node
	Unreachable   []model.Node
	QuorumHealthy bool
}

// RestorePath returns which restore path this report implies:
//   - "bootstrap"        — zero masters reachable (total loss)
//   - "single-survivor"  — some masters unreachable, at least one is up
//   - "in-place"         — every master reachable
func (r RestoreReport) RestorePath() string {
	switch {
	case len(r.Reachable) == 0:
		return "bootstrap"
	case len(r.Unreachable) > 0:
		return "single-survivor"
	default:
		return "in-place"
	}
}

// NeedsForce reports whether a restore should refuse without --force: every
// master is reachable and etcd quorum looks healthy, so restoring would
// discard live cluster changes an operator may not intend to lose.
func (r RestoreReport) NeedsForce() bool {
	return len(r.Unreachable) == 0 && r.QuorumHealthy
}

// ClusterBackupRestorePreflight probes every configured master. Reachability
// is a plain SSH check; etcd health is checked DIRECTLY (ctr run etcdctl
// endpoint health), never via kubectl/the apiserver — consistent with the
// rest of this feature's independence from the API server, and more precise
// than a kubectl-based check would be: an apiserver-only outage (e.g. an
// expired serving cert) would make a kubectl-based probe falsely report
// "unhealthy" even though etcd's own data is fine, which would wrongly push
// an operator toward a destructive restore for a problem restore can't fix.
//
// QuorumHealthy checks etcd health on EVERY reachable master and requires a
// MAJORITY of the ORIGINAL total (len(cfg.Masters), not just of the
// reachable ones) to report healthy — matching etcd's own raft quorum
// requirement. Checking only a single node (the old behavior: reachable[0]
// alone) meant that node's own local etcd having a transient hiccup — its
// own independent failure domain, unrelated to whether the REST of the
// cluster has a healthy quorum — would report the whole cluster unhealthy.
// Since NeedsForce requires QuorumHealthy to demand --force, that false
// negative had it backwards: it let an in-place restore proceed WITHOUT
// --force against a cluster that was never actually in trouble, discarding
// live data instead of refusing to (found in review, since this defeats the
// entire purpose of the --force gate).
func ClusterBackupRestorePreflight(cfg *model.Config, run *runner.Runner) RestoreReport {
	run = withPreflightTimeout(run)
	var report RestoreReport
	for _, m := range cfg.Masters {
		if masterReachable(run, m) {
			report.Reachable = append(report.Reachable, m)
		} else {
			report.Unreachable = append(report.Unreachable, m)
		}
	}
	healthy := 0
	for _, m := range report.Reachable {
		if etcdEndpointHealthy(run, m) {
			healthy++
		}
	}
	report.QuorumHealthy = healthy >= quorumThreshold(len(cfg.Masters))
	return report
}

// quorumThreshold is etcd's own raft majority rule (floor(n/2)+1), pulled
// out as its own pure function so the exact threshold — 3 masters need 2
// healthy, 5 need 3, a degenerate 0/1-master config still needs 1 — is
// directly testable without needing to fake per-node SSH/etcd health
// across a shared Runner.
func quorumThreshold(totalMasters int) int {
	return totalMasters/2 + 1
}

func masterReachable(run *runner.Runner, m model.Node) bool {
	_, err := run.Run(m, "true")
	return err == nil
}

// etcdHealthScript is a pure function (testable without SSH) so the exact
// ctr invocation shape can be pinned the same way the rest of this feature's
// scripts are — mirrors internal/deploy/clusterbackup.go's
// snapshotEtcdDirectScript: plain argv to etcdctl, never `sh -c` (the etcd
// container image ships with no shell, confirmed live).
//
// gsub strips any surrounding double quotes: a Path-C-bootstrapped node's
// manifest is permanently in renderEtcdManifest's YAML-double-quoted form
// (see its doc comment), not kubeadm's own unquoted one — without this, a
// preflight probe against such a node fails every time with $IMG containing
// literal quote characters, not a valid image reference. Found in review.
func etcdHealthScript() string {
	return `export PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin:${PATH:-}
set -e
IMG=$(grep -E '^\s+image:' /etc/kubernetes/manifests/etcd.yaml | head -1 | awk '{gsub(/"/,"",$2); print $2}')
[ -n "$IMG" ]
ctr -n k8s.io run --rm --net-host --mount type=bind,src=/etc/kubernetes/pki,dst=/etc/kubernetes/pki,options=rbind:ro "$IMG" ckpctl-preflight-$$ etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key endpoint health`
}

func etcdEndpointHealthy(run *runner.Runner, node model.Node) bool {
	_, err := run.Sudo(node, etcdHealthScript())
	return err == nil
}
