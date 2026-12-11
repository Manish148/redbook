package deploy

import (
	"fmt"

	"github.com/coredgeio/ckpctl/internal/model"
)

// API-server audit logging.
//
// The audit flags (--audit-log-path and the rotation trio) were always emitted
// into the kubeadm config, but three things were missing, so the apiserver
// logged NOTHING while the configuration read as correct on review:
//
//  1. no --audit-policy-file. With no policy the apiserver records no events at
//     all — the log path alone does nothing.
//  2. no extraVolumes. The apiserver is a static pod; neither the policy file
//     nor the log directory was mounted into it.
//  3. the log directory was never created on the host.
//
// Verified on a live cluster before the fix: the flags were present in
// /etc/kubernetes/manifests/kube-apiserver.yaml, the volume list held only the
// CA/PKI mounts, and /var/log/apiserver did not exist.
//
// This file supplies the policy and the host-side preparation; kubeadm.go wires
// the flag and the mounts.

const (
	auditPolicyPath = "/etc/kubernetes/audit-policy.yaml"
	auditLogDir     = "/var/log/apiserver"
	auditLogPath    = auditLogDir + "/audit.log"
)

// auditPolicyYAML is the audit policy the apiserver runs with.
//
// Tiered rather than blanket-Metadata: masters in the field have finite disk,
// and the rotation flags cap the total at roughly 1.1GB (100MB x 10 backups +
// the live file), so what is worth keeping has to earn its place.
//
// SECRETS ARE LOGGED AT Metadata, NEVER RequestResponse. RequestResponse writes
// the request and response BODIES into the log — for a Secret that is the
// secret material itself, in plaintext, in a file that outlives the object and
// is not protected by the same RBAC. Logging secret contents to disk would
// create a worse exposure than the one audit logging exists to detect. The same
// applies to configmaps, which routinely carry credentials in practice.
//
// RequestResponse is reserved for RBAC objects, where the body IS the security
// decision ("who was granted what") and carries no credential material.
func auditPolicyYAML() string {
	return `# Managed by ckpctl. Edits are overwritten on deploy/upgrade.
apiVersion: audit.k8s.io/v1
kind: Policy
# RequestReceived doubles the event count and adds nothing a Response stage
# does not already carry.
omitStages:
  - RequestReceived
rules:
  # ---- sensitive resources FIRST -------------------------------------------
  # First match wins, so this rule has to sit above the identity drops below.
  # It previously sat under them, and the consequence was the opposite of the
  # intent: a kubelet GETting a Secret matched "system:nodes get/list/watch ->
  # None" first, so the single access most worth auditing left no event at all
  # (Copilot review). Same for the control-plane identities.
  #
  # METADATA ONLY, never RequestResponse: that would write the secret material
  # itself into the log, in plaintext, in a file outliving the object.
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets", "configmaps"]
      - group: ""
        resources: ["serviceaccounts/token"]

  # ---- then drop the high-volume, low-value noise ---------------------------
  # Everything below is ordinary chatter. The catch-all must stay last or these
  # drops become dead.

  # Health/version probes: every kubelet, every load balancer, every few seconds.
  - level: None
    nonResourceURLs:
      - /healthz*
      - /readyz*
      - /livez*
      - /version
      - /metrics
      - /openapi/*
      - /swagger*

  # Control-plane components reading their own config in a hot loop.
  - level: None
    users:
      - system:kube-scheduler
      - system:kube-proxy
      - system:apiserver
      - system:kube-controller-manager
      - system:serviceaccount:kube-system:endpoint-controller
    verbs: ["get", "list", "watch"]

  # Kubelets watching their own node and the pods bound to it.
  - level: None
    userGroups: ["system:nodes"]
    verbs: ["get", "list", "watch"]

  # Lease renewals: leader election writes one every few seconds, forever.
  - level: None
    resources:
      - group: "coordination.k8s.io"
        resources: ["leases"]

  # Events are already a first-class, queryable object.
  - level: None
    resources:
      - group: ""
        resources: ["events"]

  # ---- keep what matters ---------------------------------------------------

  # RBAC changes in full: the body is the security decision itself, and it
  # contains no credentials. This is the record that answers "who granted this".
  - level: RequestResponse
    verbs: ["create", "update", "patch", "delete"]
    resources:
      - group: "rbac.authorization.k8s.io"
        resources: ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]

  # Workload and node mutations at Request level: enough to reconstruct what was
  # applied, without the response bloat.
  - level: Request
    verbs: ["create", "update", "patch", "delete"]
    resources:
      - group: ""
        resources: ["pods", "nodes", "namespaces", "persistentvolumes", "persistentvolumeclaims"]
      - group: "apps"
      - group: "batch"
      - group: "policy"
      - group: "networking.k8s.io"
      - group: "storage.k8s.io"
      - group: "admissionregistration.k8s.io"

  # CRD DEFINITIONS ARE DELIBERATELY NOT AT Request LEVEL.
  #
  # apiextensions.k8s.io was in the list above until a live measurement showed
  # what it costs. A CRD's body is an OpenAPI schema — Calico's run to hundreds
  # of KB — and an operator that re-applies its CRDs in a reconcile loop writes
  # that whole body into the log every time.
  #
  # Measured on the 5-node CIS cluster after 5 days: on the master where the
  # tigera-operator was active, 84 MB of the live 99 MB file (85%) was one
  # source — tigera-operator updating customresourcedefinitions at Request
  # level, 2119 events averaging 40 KB, the largest single event 620 KB. That
  # master burned 751 MB/day against 79 MB/day on a master without it, and at
  # the rotation cap it retained only ~35 hours of history versus 115+.
  #
  # That is the opposite of what audit logging is for: the noisiest node keeps
  # the shortest history, so an incident opened on Monday about Friday's
  # activity finds the evidence already rotated away.
  #
  # Dropping the group here lets CRD changes fall through to the Metadata
  # catch-all, which still records who changed which CRD and when — the part
  # that is a security decision. The schema body is not.
  # (Found while measuring for NGCO-342.)

  # Exec/attach/portforward into a running container — the classic hands-on
  # access path, and the one an investigation asks about first.
  - level: Request
    resources:
      - group: ""
        resources: ["pods/exec", "pods/attach", "pods/portforward"]

  # ---- catch-all -----------------------------------------------------------
  # Everything not dropped above is recorded at Metadata: who, what, when, from
  # where, and the outcome — without bodies.
  - level: Metadata
`
}

// auditPrepScript creates the log directory and installs the policy file on a
// master. Idempotent: safe to re-run on every deploy and every upgrade, which
// is what keeps an added master or a reset node from silently losing audit.
//
// Permissions are deliberate. The audit log records who touched what across the
// whole cluster; it is a high-value target in its own right, so the directory
// is root-only (700) and the policy is 600. The apiserver runs as root in a
// static pod and reads both through hostPath mounts, so nothing else needs
// access.
func auditPrepScript(policy string) string {
	return `set -eu
# The policy's parent directory too, not just the log dir. prepAuditOnMasters
# runs on EVERY master during control-plane init, but only the bootstrap node
# has had /etc/kubernetes created by then — a secondary reaches this before its
# join makes the directory, so the heredoc below failed under set -e and
# blocked every multi-master deploy (Copilot review).
mkdir -p /etc/kubernetes
mkdir -p ` + auditLogDir + `
chown root:root ` + auditLogDir + `
chmod 700 ` + auditLogDir + `
umask 077
cat > ` + auditPolicyPath + `.tmp <<'CKPCTL_AUDIT_POLICY_EOF'
` + policy + `CKPCTL_AUDIT_POLICY_EOF
chown root:root ` + auditPolicyPath + `.tmp
chmod 600 ` + auditPolicyPath + `.tmp
# Rename last: the apiserver may be reading the old file, and a partial write
# would make it fail to start on the next restart.
mv -f ` + auditPolicyPath + `.tmp ` + auditPolicyPath + `
echo "audit policy installed at ` + auditPolicyPath + `, log dir ` + auditLogDir + ` (700)"`
}

// prepAuditOnMasters installs the policy and log directory on every master.
//
// Every master, not just the bootstrap one: the ClusterConfiguration that
// carries --audit-policy-file and the hostPath mounts is shared cluster-wide,
// so a joining or upgrading master renders an apiserver manifest referencing a
// file that must already be on ITS disk. A missing hostPath File mount stops
// the static pod from starting at all.
func (d *Deployer) prepAuditOnMasters() error {
	for _, m := range d.Cfg.Masters {
		if err := d.prepAuditOnMaster(m); err != nil {
			return err
		}
	}
	return nil
}

// prepAuditOnMaster does the same for a single node. Day-2 `node add` joins
// control-plane nodes through its own loop in lifecycle.go, which never went
// through prepAuditOnMasters — so an added master rendered a static pod
// referencing a pathType: File policy that was never installed, and could not
// start (Copilot review).
func (d *Deployer) prepAuditOnMaster(n model.Node) error {
	if err := d.sudoStep(n, "audit policy + log dir", auditPrepScript(auditPolicyYAML())); err != nil {
		return fmt.Errorf("prepare audit logging on %s: %w", n.Name, err)
	}
	return nil
}
