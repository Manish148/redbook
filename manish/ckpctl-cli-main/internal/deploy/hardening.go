package deploy

import (
	"fmt"
	"strings"
)

// hardeningNodeScript returns the idempotent node-level CIS file-permission /
// ownership controls. It ports k8s-ansible's k8s_hardening role (etcd dir owner,
// CNI dir, pki crts, kubelet config, kubeadm drop-in) and adds the CIS Benchmark
// file controls for the control-plane kubeconfigs and static-pod manifests.
//
// One script runs on every node; existence guards make the master-only paths
// (etcd, pki, manifests) no-ops on workers.
//
// The two halves have opposite error contracts, which is worth stating because
// the second one was appended later and the header kept describing only the
// first. The MUTATION half is best-effort (|| true): a missing path or an
// already-correct perm never fails the deploy. The VERIFY half appended after
// it is fail-closed: it re-reads what is on disk and exits 1 naming every path
// that exists at the wrong mode.
func hardeningNodeScript() string {
	return `set -uo pipefail
# --- etcd data dir ownership (masters; CIS 1.1.11/1.1.12) ---
` + etcdDataDirOwnershipScript() + `
# --- CNI config dir root:root, not world-traversable ---
if [ -d /etc/cni/net.d ]; then
  chown -R root:root /etc/cni/net.d 2>/dev/null || true
  chmod 700 /etc/cni/net.d 2>/dev/null || true
  for f in /etc/cni/net.d/*; do [ -f "$f" ] && chmod 600 "$f" 2>/dev/null || true; done
fi
# --- pki certificate files 600 (CIS 1.1.20) ---
if [ -d /etc/kubernetes/pki ]; then
  # -H FOLLOWS the starting path. find defaults to -P, which does not descend
  # into a symlinked starting directory: it matches nothing, exits 0, and every
  # certificate under a pki directory that is a symlink keeps its mode while
  # the sweep looks like it ran. [ -d ] above follows the link, so nothing else
  # here notices. -H rather than -L deliberately: follow the one path we were
  # given, not arbitrary nested symlinks underneath it.
  find -H /etc/kubernetes/pki -name '*.crt' -exec chmod 600 {} \; 2>/dev/null || true
  find -H /etc/kubernetes/pki -name '*.key' -exec chmod 600 {} \; 2>/dev/null || true
  chown -R root:root /etc/kubernetes/pki 2>/dev/null || true
fi
# --- kubelet config + kubeadm drop-in (all nodes; CIS 4.1.x) ---
[ -f /var/lib/kubelet/config.yaml ] && chmod 600 /var/lib/kubelet/config.yaml 2>/dev/null || true
# The kubelet SERVICE FILE as well as the drop-in (CIS 4.1.1). The first
# version tightened 10-kubeadm.conf and left the unit at the packaged 0644,
# which the first live scan reported as a FAIL — a hole in our own hardening
# rather than a scanner artefact, which is why it was deliberately not waived.
#
# /lib as well as /usr/lib: on a merged-/usr host the two are the same file and
# the second pass is a no-op, but a 20.04 host upgraded from 18.04 is not
# merged, and there the packaged unit lives ONLY under /lib. Skipping it there
# leaves the unit at 0644 while this block reports success — and the scanner
# would still see it, because the kube-bench Job mounts /lib/systemd and not
# /usr/lib/systemd, so /lib is the copy 4.1.1 is actually read from.
for f in /etc/systemd/system/kubelet.service /usr/lib/systemd/system/kubelet.service /lib/systemd/system/kubelet.service \
         /etc/systemd/system/kubelet.service.d/10-kubeadm.conf /usr/lib/systemd/system/kubelet.service.d/10-kubeadm.conf /lib/systemd/system/kubelet.service.d/10-kubeadm.conf; do
  if [ -f "$f" ]; then chmod 600 "$f" 2>/dev/null || true; chown root:root "$f" 2>/dev/null || true; fi
done
# --- control-plane kubeconfigs 600 (masters; CIS 1.1.13-1.1.16) ---
for f in admin.conf scheduler.conf controller-manager.conf kubelet.conf super-admin.conf; do
  [ -f "/etc/kubernetes/$f" ] && chmod 600 "/etc/kubernetes/$f" 2>/dev/null || true
done
# --- static pod manifests 600 root:root (masters; CIS 1.1.1-1.1.10) ---
if [ -d /etc/kubernetes/manifests ]; then
  for f in /etc/kubernetes/manifests/*.yaml; do
    if [ -f "$f" ]; then chmod 600 "$f" 2>/dev/null || true; chown root:root "$f" 2>/dev/null || true; fi
  done
fi

` + hardeningVerifyScript() + `echo "node hardening applied and verified ($(hostname))"`
}

// etcdDataDirOwnershipScript sets /var/lib/etcd to etcd:etcd mode 700
// (CIS 1.1.11 / 1.1.12), creating the etcd user and group if the distro has not.
//
// Shared with the restore path, and shared rather than copied. Restore replaces
// the data directory and used to chown the replacement to root:root, which
// undid this control on every restored cluster — kube-bench then reported a
// GENUINE 1.1.12 failure, and the shipped waiver, written for a scanner that
// cannot resolve uid 998 to a name, covered it. A real regression sat behind a
// waiver for a false positive (Copilot review). Two independent statements of
// one ownership rule is how that happened; there is now one statement.
//
// Best-effort throughout (|| true). On a distro where the etcd user cannot be
// created the chown legitimately fails, and turning that into a hard stop would
// block a deploy or abort a restore over a control that a scan reports better
// than a refusal to finish. cis-scan checks the outcome on the host instead —
// see CheckEtcdDataDirOwnership.
func etcdDataDirOwnershipScript() string {
	return `if [ -d /var/lib/etcd ]; then
  getent group etcd >/dev/null 2>&1 || groupadd -r etcd 2>/dev/null || true
  id -u etcd >/dev/null 2>&1 || useradd -r -g etcd -s /sbin/nologin -d /var/lib/etcd etcd 2>/dev/null || true
  chown -R etcd:etcd /var/lib/etcd 2>/dev/null || true
  chmod 700 /var/lib/etcd 2>/dev/null || true
fi`
}

// hardeningVerifyScript re-reads the modes the block above just set and fails
// if a file that EXISTS is at the wrong one.
//
// Split out so it can be tested on its own against a temporary tree: it honours
// $CKPCTL_HARDENING_ROOT as a path prefix, which is empty in production and a
// temp dir under test. Without that the new logic would be the one part of this
// file with no coverage, which is how it slipped through the first time.
//
// Modes only. Ownership is applied above but deliberately not asserted:
// /var/lib/etcd wants etcd:etcd, and on a distro where the etcd user cannot be
// created that chown legitimately fails. Turning that into a hard stop would
// block deploys over a control a scan reports better than a refusal to finish.
func hardeningVerifyScript() string {
	return `ROOT="${CKPCTL_HARDENING_ROOT:-}"
BAD=""
# GNU stat on the nodes; the BSD form keeps this runnable on a dev machine and
# in tests, which is where this logic gets exercised at all.
#
# -L DEREFERENCES. Without it stat reads the link while the chmod above follows
# it, so a governed path that is a symlink has its target corrected and the
# link read back: /var/lib/etcd pointing at a dedicated disk reported the
# link's own 0777 against a want of 700 and failed every CIS deploy and upgrade
# on that node, with nothing the operator could chmod to fix it. The [ -e ]
# guard already follows links, so a dangling one stays absent, not unreadable.
mode_of() { stat -L -c %a "$1" 2>/dev/null || stat -L -f %Lp "$1" 2>/dev/null; }

want_mode() {
  # $1 path (under $ROOT), $2 expected mode. Silent when the path is absent —
  # that is the worker case for the master-only paths, not a fault.
  p="$ROOT$1"
  [ -e "$p" ] || return 0
  actual=$(mode_of "$p")
  # An UNREADABLE mode is a violation, not a pass. Treating it as compliant is
  # the same mistake this whole block exists to fix, one level down: it would
  # report success for a file we never actually managed to check.
  if [ -z "$actual" ]; then
    BAD="$BAD
  $p mode could not be read"
    return 0
  fi
  [ "$actual" = "$2" ] || BAD="$BAD
  $p is $actual, want $2"
}
want_mode /var/lib/etcd 700
want_mode /etc/cni/net.d 700
for f in "$ROOT"/etc/cni/net.d/*; do [ -f "$f" ] && want_mode "${f#$ROOT}" 600; done
# The PKI sweep, done two ways it previously got wrong.
#
# NUL-delimited: an unquoted $(find ...) split paths on whitespace, so a
# governed file named "custom cert.crt" was checked as two paths that do not
# exist, both silently skipped, and the node reported compliant for a file
# nothing ever looked at.
#
# And find's exit status is CHECKED. A process substitution hid it, so a missing
# or untraversable find left BAD empty and the node reported "applied and
# verified" with every certificate unchecked. Reading from a temp file keeps the
# status visible and keeps the loop in this shell, where BAD survives.
#
# The directory only exists on masters, so ABSENCE is fine; a find that FAILS
# while the directory is there is not.
if [ -d "$ROOT/etc/kubernetes/pki" ]; then
  # FAIL CLOSED if a secure temp file cannot be created, and only ask for one
  # when there is a pki directory to sweep. The first version fell back to a
  # predictable /tmp/...$$ name; this script runs as root, so a local user who
  # pre-creates that path as a symlink turns the redirection below into "root
  # truncates a file of my choosing". runner.go carries this exact lesson a few
  # files away — a $$-based scratch name replaced by mktemp for the same reason
  # — and it was reintroduced here (Copilot review).
  PKI_LIST=$(mktemp 2>/dev/null) || PKI_LIST=""
  if [ -z "$PKI_LIST" ]; then
    BAD="$BAD
  no secure temporary file could be created, so $ROOT/etc/kubernetes/pki certificates were NOT checked"
  elif ! find -H "$ROOT/etc/kubernetes/pki" \( -name '*.crt' -o -name '*.key' \) -print0 > "$PKI_LIST" 2>/dev/null; then
    BAD="$BAD
  $ROOT/etc/kubernetes/pki could not be listed; its certificates were NOT checked"
  else
    while IFS= read -r -d "" f; do
      want_mode "${f#$ROOT}" 600
    done < "$PKI_LIST"
  fi
  [ -n "$PKI_LIST" ] && rm -f "$PKI_LIST"
fi
want_mode /var/lib/kubelet/config.yaml 600
for f in /etc/systemd/system/kubelet.service /usr/lib/systemd/system/kubelet.service /lib/systemd/system/kubelet.service \
         /etc/systemd/system/kubelet.service.d/10-kubeadm.conf /usr/lib/systemd/system/kubelet.service.d/10-kubeadm.conf /lib/systemd/system/kubelet.service.d/10-kubeadm.conf; do
  want_mode "$f" 600
done
for f in admin.conf scheduler.conf controller-manager.conf kubelet.conf super-admin.conf; do
  want_mode "/etc/kubernetes/$f" 600
done
for f in "$ROOT"/etc/kubernetes/manifests/*.yaml; do [ -f "$f" ] && want_mode "${f#$ROOT}" 600; done

if [ -n "$BAD" ]; then
  # The full list goes to STDOUT, not stderr. sudoStep echoes stdout in full but
  # passes stderr through errWithStderr, which truncates to three lines — the
  # heading plus two paths. On a node with more violations than that the rest
  # were silently dropped, so "report every violation in one pass" was true of
  # the script and false of the CLI (Copilot review).
  echo "CIS node hardening could not be applied on $(hostname):$BAD"
  echo "CIS node hardening failed on $(hostname); see the paths listed above" >&2
  exit 1
fi
`
}

// applyNodeHardening runs the file-permission controls on every node. Called
// from post-validate — the deploy's and the upgrade's — only when the CIS
// profile is selected.
//
// The upgrade caller exists because an upgrade rewrites the files these
// controls govern: `kubeadm upgrade apply` moves new static-pod manifests into
// /etc/kubernetes/manifests and renews the control-plane kubeconfigs, and the
// kubelet install rewrites /var/lib/kubelet/config.yaml.
//
// It is a forward-looking guard, NOT the repair of an observed regression, and
// the distinction matters enough to state here. Measured on a live v1.35.6 CIS
// cluster mid-upgrade — sampled after the workers phase, before post-validate —
// every one of those files had been rewritten (fresh mtimes, kubeadm backup
// directory present) and kubeadm had written all of them at 0600. Nothing
// drifted. The 0644 behaviour NGCO-341 describes is older kubeadm.
//
// What this buys is that the modes are asserted after an upgrade rather than
// assumed to have survived one: the script now re-reads them and fails if a
// file that exists is at the wrong mode. It cost 4.61s on a 5-node cluster —
// cheap, but not free.
func (d *Deployer) harden() error {
	if d.hardenFn != nil {
		return d.hardenFn()
	}
	return d.applyNodeHardening()
}

func (d *Deployer) applyNodeHardening() error {
	// Every node, then report once. Returning on the first failure meant a
	// five-node cluster could need five fix-and-resume cycles, which sits badly
	// next to a verify script that goes to real trouble to name every offending
	// path on a node in a single pass (Rakesh review).
	var failed []string
	for _, n := range d.Cfg.AllNodes() {
		if err := d.sudoStep(n, "cis: node file-permission hardening", hardeningNodeScript()); err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", n.Name, err))
		}
	}
	return hardeningFailureSummary(failed, len(d.Cfg.AllNodes()))
}

// hardeningFailureSummary turns the per-node failures into one error naming all
// of them. Split out so the reporting is testable without a runner that can be
// made to fail.
func hardeningFailureSummary(failed []string, total int) error {
	if len(failed) == 0 {
		return nil
	}
	return fmt.Errorf("CIS file controls could not be asserted on %d of %d node(s):\n  %s",
		len(failed), total, strings.Join(failed, "\n  "))
}
