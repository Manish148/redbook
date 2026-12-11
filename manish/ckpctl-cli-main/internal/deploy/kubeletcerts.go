package deploy

import (
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/coredgeio/ckpctl/internal/model"
)

// CIS 1.2.5 wants the apiserver to VERIFY the kubelet's serving certificate
// (--kubelet-certificate-authority) instead of trusting whatever it is
// presented. That flag alone would break the cluster, and the coupling is the
// whole difficulty of this control:
//
//   - By default kubeadm kubelets serve a SELF-SIGNED certificate. Point the
//     apiserver at the cluster CA and every `kubectl logs`, `exec`, `port-forward`
//     and metrics scrape fails certificate verification.
//   - Getting a CA-signed serving cert means serverTLSBootstrap: true, which makes
//     the kubelet request one via a CSR.
//   - kube-controller-manager signs those CSRs but does NOT auto-approve them.
//     Nothing in a stock kubeadm cluster does. An unapproved CSR means no serving
//     certificate at all, which is a harder failure than the one we started with.
//
// So the three move together or not at all. This file is the third part.
//
// The rotation caveat, stated here because it is the operational cost of the
// control: rotateCertificates keeps the kubelet asking for a NEW serving cert as
// the old one nears expiry, and each request is a fresh CSR needing approval.
// ckpctl approves on deploy, on node add and after an upgrade — the moments it
// is running. It is not a controller and does not watch. A cluster left alone
// past its serving-cert lifetime will have kubelets sitting on pending CSRs, so
// `ckpctl cis approve-kubelet-certs` exists to clear them.
const kubeletServingSigner = "kubernetes.io/kubelet-serving"

// How long to wait for a newly joined node's kubelet to file its serving CSR,
// and how often to look. Generous, because the cost of being wrong is
// asymmetric: waiting a few extra seconds on a slow node costs nothing, while
// giving up early leaves a node the apiserver cannot reach and a command that
// said it succeeded.
const (
	kubeletCSRWaitDisabled = ""
)

// Vars, not consts, so a test can shorten the poll without waiting real seconds.
var (
	kubeletCSRWaitSecs = 180
	kubeletCSRPollSecs = 5
)

// scriptSafeNodeName rejects anything that is not a plain DNS-label-ish name.
// The wait list is embedded in a single-quoted shell string and then word-split,
// so a name carrying a quote or whitespace would not merely fail to match — it
// would change the script.
var scriptSafeNodeName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// approveKubeletServingCSRsScript approves pending kubelet-serving CSRs.
//
// waitFor names the nodes whose serving certificate must exist before this
// reports success, space separated, empty for a plain one-shot sweep.
//
// The wait is not decoration. `kubeadm join`, labelling and annotation
// establish that the Node OBJECT exists; none of them waits for the kubelet's
// asynchronous serving-certificate manager to file its CSR. A single sweep that
// ran first approved nothing, printed "approved: 0" — indistinguishable from
// "there was nothing to do" — and returned success, after which the request
// appeared pending and `kubectl logs`/`exec` stayed broken against a node the
// command had just reported as added (Copilot review).
//
// A node counts as settled when the APISERVER can complete a TLS handshake with
// its kubelet AND no kubelet-serving request from it is still pending, both
// re-read from the apiserver after approving rather than inferred from the
// approval counter.
//
// Deliberately NOT "has an Approved CSR object". Approved requests are garbage
// collected an hour after approval, so every node on a cluster older than an
// hour has none, and requiring one made the retry path fail on healthy clusters
// (Copilot review). The handshake is the thing 1.2.5 actually asks about, and
// it cannot be satisfied by a certificate a previous node of the same name left
// behind, because the apiserver checks the address it dialled as well as the
// signature.
//
// The narrowing matters because this hands out a certificate signed by the
// CLUSTER CA, and three separate things have to hold before that is safe:
//
//   - The signer must be kubernetes.io/kubelet-serving. Approving
//     kubernetes.io/kube-apiserver-client the same way would let anything that
//     can file a CSR mint a client credential, which is an authentication
//     bypass, not a hardening step.
//   - The requester must be a system:node:* identity IN THE system:nodes GROUP.
//     The username alone is a naming convention, not a privilege: an OIDC or
//     webhook authenticator, or a client certificate with that CN and no O,
//     produces the name without the membership. Upstream tests the membership,
//     not the name — csrapproving raises a SubjectAccessReview carrying the
//     CSR's groups against a subresource default RBAC grants to system:nodes.
//   - THE REQUEST ITSELF must match that requester. spec.username says who
//     submitted the CSR; it says nothing about what the CSR asks for. The
//     PKCS#10 body carries its own subject and its own SANs, so a kubelet whose
//     credential had been stolen could file a request naming a DIFFERENT node,
//     or arbitrary DNS names and IPs, and walk away with a CA-signed serving
//     certificate for an endpoint it does not own — enough to impersonate
//     another node's kubelet to the apiserver (Copilot review).
//
// So the request is decoded and checked against the requester and against the
// addresses Kubernetes has actually registered for that Node. This is the same
// check a purpose-built kubelet-serving approver performs; doing it here keeps
// the airgapped install from needing another component, at the cost of the
// rotation gap documented at the top of this file.
//
// Fails CLOSED throughout. A CSR that cannot be decoded, a Node that cannot be
// read, a missing openssl — each leaves the request pending and says why,
// rather than approving something unverified.
func approveKubeletServingCSRsScript(waitFor, invAddr string) string {
	return approveKubeletServingCSRsScriptSettling(waitFor, invAddr, 0)
}

// approveKubeletServingCSRsScriptSettling is the same approval, but it keeps
// sweeping for settleSecs after it has nothing left to do.
//
// For the upgrade hook, where the sweep is the LAST thing to run and the thing
// it is sweeping up after — a kubelet restarted by the roll deciding to request
// a fresh serving certificate — happens on the kubelet's own schedule. A single
// sweep races that: a request filed a second after it finishes is never seen,
// the upgrade is recorded complete, and the node is left unreachable for logs
// and exec on a cluster whose apiserver verifies kubelet certificates
// (Copilot review).
//
// The wait list is the wrong instrument for this, which is why the hook does
// not simply pass one. It is satisfied when the apiserver can complete a
// handshake with the kubelet, and during a rotation the node is still serving
// its perfectly valid OLD certificate — so the wait returns at once and proves
// nothing about the request that has not been filed yet.
//
// settleSecs of 0 is one sweep and is the behaviour everywhere else: deploy and
// node-add key their wait to nodes they just joined, and the day-2 rotation
// command is run BY someone who will look at its output.
func approveKubeletServingCSRsScriptSettling(waitFor, invAddr string, settleSecs int) string {
	return fmt.Sprintf(`%s
set -uo pipefail
export KUBECONFIG=/etc/kubernetes/admin.conf

command -v openssl >/dev/null 2>&1 || {
  echo "ERROR: openssl is not available, so kubelet serving requests cannot be validated before approval; refusing to approve any"
  exit 1
}

# Nodes whose serving certificate must EXIST before this reports success, space
# separated, empty when there is nothing to wait for. See the doc comment: a
# single sweep can legitimately approve nothing because the kubelet has not
# filed its request yet, and "approved 0" is indistinguishable from "there was
# nothing to do" (Copilot review).
WAIT_NODES='%s'
DEADLINE=$(( $(date +%%s) + %d ))

# How long to keep sweeping after there is nothing left to do, for the caller
# that runs this immediately after restarting kubelets. Zero everywhere else,
# which makes the check below true on the first pass and the loop a single
# sweep, exactly as it was.
SETTLE_UNTIL=$(( $(date +%%s) + %d ))
SETTLE_SECS=%d

# The endpoints ckpctl itself configured for each node, written out from the
# cluster inventory. This is the administrator's list, and it is the authority
# for what a node is allowed to ask for.
#
# The Node object is NOT such an authority. A system:node:<name> credential may
# update its own Node's status, and status.addresses is exactly the field the
# kubelet is supposed to report, so NodeRestriction does not police it —
# checked against the upstream admission plugin, which restricts labels,
# taints, configSource and ownerReferences and never mentions addresses. Under
# the stolen-credential threat model this script is written for, the attacker
# could therefore write the endpoint it wanted into its own Node status and
# then request a certificate matching it, and the check below would agree. The
# allowlist has to come from somewhere the requester cannot write.
%s

# only_in prints the lines of $1 that also appear in $2. Both lists have to
# agree: the inventory says the operator gave the node that endpoint, and the
# Node object says the node is actually using it.
#
# -- guards the pattern for the same reason it does at the point of use: these
# lines come from the Node object and a leading dash would otherwise be read as
# an option by GNU grep.
only_in() {
  printf '%%s\n' "$1" | while IFS= read -r l; do
    [ -n "$l" ] || continue
    printf '%%s\n' "$2" | grep -qxF -- "$l" && printf '%%s\n' "$l"
  done
}

# NAME<TAB>SIGNER<TAB>CONDITIONS. An empty condition column means
# the request is still pending: an approved or denied one carries Approved or
# Denied there, so this re-runs safely and never overturns a human's denial.
#
# CONDITIONS MUST STAY LAST, because it is the only column that is ever empty
# and tab is IFS whitespace: bash collapses a run of it into ONE delimiter, so
# an empty column in the middle shifts every field after it and a pending
# request reads as though it already carried a condition. Trailing, it simply
# reads as empty.
#
# THE REQUESTER IS DELIBERATELY NOT A COLUMN HERE. Every field this listing does
# carry is validated by the apiserver before it is stored — a name is a DNS
# subdomain, a signer is a qualified name, a condition type is one of a fixed
# set — so none of them can contain a tab or a newline. spec.username is not:
# it is whatever string the authenticator produced for the principal that
# created the object, and an x509 CN or an OIDC claim can carry anything. A
# requester whose name embedded a newline could therefore print a SECOND,
# entirely fabricated row naming another node, and that row was then trusted
# for the requester check below — enough to have a serving certificate for a
# node it does not own approved (Copilot review). It is read one object at a
# time instead, where it is a whole value and can forge nothing.
list_csrs() {
  kubectl get csr -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.signerName}{"\t"}{.status.conditions[*].type}{"\n"}{end}' 2>/dev/null
}

# csr_user NAME — the requester of one request, as one value.
#
# Rendered with %%q, so the value comes back as a Go quoted string and every
# character that is not printable ASCII arrives as an ESCAPE rather than as
# itself. That is the point: $( ) strips trailing newlines, so a requester
# authenticating as "system:node:worker-1\n" was indistinguishable here from
# "system:node:worker-1", and the approver would treat one principal's request
# as another's (Copilot review). Under %%q the first renders with a literal
# backslash and is refused by csr_user_plain below; the second has none.
csr_user() {
  kubectl get csr "$1" -o go-template='{{printf "%%q" .spec.username}}' 2>/dev/null
}

# csr_user_plain QUOTED — the username inside a %%q rendering, but only when it
# holds no surprises.
#
# A quoted value containing a backslash carries an escape. %%q escapes the two
# delimiters, a double quote and a backslash, plus everything Go considers
# non-printable -- a newline, a tab, a control character, or a non-ASCII space
# such as U+00A0. Verified against strconv.Quote rather than assumed. Each of
# those defeats a shell comparison in a different way and no kubelet identity
# has one, so refuse the lot.
#
# What %%q does NOT escape is a printable non-ASCII letter, an ASCII space, or a
# glob character: "worker 1" and "wörker-1" come back with no backslash and pass
# this gate. That is deliberate and safe, and the reason is structural rather
# than lucky -- every later use of $NODE is QUOTED ("$NODE", inv_addr "$NODE",
# kubectl get node "$NODE"), so none of them word-splits or globs. Such a name
# reaches the allowlist intact and is refused there for naming no known node.
# TestTheRequesterGateFailsClosedOnAnythingUnusual pins both halves.
#
# An unreadable or absent username renders as something that is not a quoted
# string at all, so it fails the same test and this fails closed.
csr_user_plain() {
  case "$1" in
    *\\*) return 1 ;;
    '"'*'"') ;;
    *) return 1 ;;
  esac
  u=${1#\"}
  printf '%%s' "${u%%\"}"
}

# csr_usages NAME — spec.usages, sorted and comma-joined, as one comparable value.
#
# The values are a closed enum the apiserver validates on creation, so none can
# contain a comma or a newline and joining them is unambiguous.
csr_usages() {
  kubectl get csr "$1" -o jsonpath='{range .spec.usages[*]}{@}{"\n"}{end}' 2>/dev/null \
    | sed -e 's/^ *//' -e 's/ *$//' | grep -v '^$' | sort | tr '\n' ',' 
}

# csr_in_node_group NAME — "yes" when the requester is in the system:nodes group.
#
# The comparison is done INSIDE kubectl, by go-template, rather than by printing
# the group list and matching a line of it here. Groups have the same problem
# spec.username has and one more: they are whatever strings the authenticator
# produced, AND there are several of them, so any text format needs a separator
# a group is free to contain. A group named "system:nodes\nevil" printed one per
# line yields a line reading exactly "system:nodes", and the caller believes it.
# "eq" compares whole values and cannot be split.
#
# Everything else about it fails closed: an absent, null or empty groups field
# ranges zero times and prints nothing, and a groups field that is not a list at
# all makes the template error out with empty output and a non-zero status. The
# "head -n 1" is for a group list that repeats system:nodes, which would
# otherwise answer "yesyes" and be read as a mismatch.
csr_in_node_group() {
  kubectl get csr "$1" -o go-template='{{range .spec.groups}}{{if eq . "system:nodes"}}yes{{"\n"}}{{end}}{{end}}' 2>/dev/null | head -n 1
}

# kubelet_verified NODE — true when the APISERVER can complete a TLS handshake
# with that node's kubelet.
#
# This is the direct question, asked of the only party whose opinion matters.
# kubeadm.go starts the apiserver with --kubelet-certificate-authority, so this
# call succeeds only if the kubelet is serving a certificate signed by the
# cluster CA and valid for the address the apiserver dialled. That is precisely
# what 1.2.5 requires, and it is the same code path 'kubectl logs' and 'exec'
# take.
#
# Asking this rather than looking for a CSR object matters, because CSR objects
# do not last: kube-controller-manager's csrcleaner deletes an approved and
# issued request one hour after approval (approvedExpiration). An established,
# perfectly healthy node therefore has NO request to find, so any confirmation
# that requires one reports failure on exactly the clusters that are fine
# (Copilot review).
#
# Only success settles a node. An unreachable or unhealthy kubelet does not
# prove its certificate, so it keeps waiting and the timeout below prints what
# the apiserver actually said.
kubelet_verified() {
  kubectl get --raw "/api/v1/nodes/$1/proxy/healthz" >/dev/null 2>&1
}

# Reads addresses on stdin, one per line, and writes each in a canonical form,
# so that two SPELLINGS of one address compare equal.
#
# openssl prints an IPv6 SAN fully expanded and uppercase (FD00:0:0:0:0:0:0:1)
# while Kubernetes registers the compressed lowercase form (fd00::1). Comparing
# those as text refuses a request that is in fact valid, and because the node
# then never gets a serving certificate, the wait above turns that refusal into
# a failed deploy on every IPv6 cluster (Copilot review).
#
# Anything NOT recognisable as an IPv6 literal is passed through unchanged, so
# an IPv4 address or an unparseable value still has to match exactly. Failing to
# understand an address must never widen the set of things it matches.
norm_ip() {
  awk '
    # Empty return means "not a hex group", which makes the whole address
    # unparseable. Interval regexes are avoided: not every awk has them.
    function pad(g) {
      if (g !~ /^[0-9a-f][0-9a-f]?[0-9a-f]?[0-9a-f]?$/) { return "" }
      while (length(g) < 4) { g = "0" g }
      return g
    }
    function norm(a,   s, i, k, n, p, q, g, left, right, L, R, lg, rg, out, fill) {
      s = tolower(a)
      if (index(s, ":") == 0) { return s }
      # A trailing dotted quad (::ffff:10.0.0.5) is two more hex groups.
      if (index(s, ".") > 0) {
        n = split(s, p, ":")
        if (p[n] ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
          split(p[n], q, ".")
          if (q[1] > 255 || q[2] > 255 || q[3] > 255 || q[4] > 255) { return s }
          p[n]   = sprintf("%%x", q[1] * 256 + q[2])
          p[n+1] = sprintf("%%x", q[3] * 256 + q[4])
          s = p[1]
          for (i = 2; i <= n + 1; i++) { s = s ":" p[i] }
        } else { return s }
      }
      i = index(s, "::")
      if (i > 0) {
        if (index(substr(s, i + 2), "::") > 0) { return s }
        left = substr(s, 1, i - 1)
        right = substr(s, i + 2)
        L = (left  == "" ? 0 : split(left,  lg, ":"))
        R = (right == "" ? 0 : split(right, rg, ":"))
        fill = 8 - L - R
        if (fill < 1) { return s }
        out = ""
        for (k = 1; k <= L; k++) {
          g = pad(lg[k]); if (g == "") { return s }
          out = out g ":"
        }
        for (k = 1; k <= fill; k++) { out = out "0000:" }
        for (k = 1; k <= R; k++) {
          g = pad(rg[k]); if (g == "") { return s }
          out = out g ":"
        }
        return substr(out, 1, length(out) - 1)
      }
      n = split(s, p, ":")
      if (n != 8) { return s }
      out = ""
      for (k = 1; k <= 8; k++) {
        g = pad(p[k]); if (g == "") { return s }
        out = out g ":"
      }
      return substr(out, 1, length(out) - 1)
    }
    { print norm($0) }
  '
}

APPROVED=0
# Nodes whose request THIS run approved. Approving is not issuing: the Approved
# condition and status.certificate are written by different controllers, so a
# request whose signer never got to it leaves the pending listing looking
# exactly like one that succeeded. Without this list the settle branch below has
# nothing to re-check and reports success for a kubelet that never received a
# certificate (Copilot review).
TOUCHED=""
while : ; do
PENDING=$(list_csrs) || {
  echo "ERROR: could not list certificate signing requests"
  exit 1
}

SKIPPED=""
skip() {
  SKIPPED="$SKIPPED
  $1: $2"
}

while IFS="$(printf '\t')" read -r name signer conds; do
  [ -n "$name" ] || continue
  [ "$signer" = "%s" ] || continue
  [ -z "$conds" ] || continue
  userq=$(csr_user "$name")
  user=$(csr_user_plain "$userq") || {
    skip "$name" "its requester [$userq] could not be read, or holds characters no node identity has"
    continue
  }
  [ -n "$user" ] || { skip "$name" "its requester could not be read" ; continue ; }
  case "$user" in
    system:node:*) ;;
    *) skip "$name" "requested by $user, which is not a node identity" ; continue ;;
  esac
  # AND the requester must actually be in system:nodes.
  #
  # A username is only as trustworthy as the authenticator that produced it, and
  # "system:node:<name>" is a naming convention, not a privilege. A principal
  # from a webhook or OIDC authenticator, or holding a client certificate with
  # CN=system:node:worker-1 and no O, authenticates under exactly that username
  # while belonging to no node group at all — and passed this check, because the
  # check was a string prefix (Copilot review).
  #
  # Upstream requires the same thing, one level down: kube-controller-manager's
  # csrapproving recognisers do not compare usernames, they raise a
  # SubjectAccessReview carrying spec.username AND spec.groups against the
  # "selfnodeclient" subresource, which default RBAC grants to the system:nodes
  # group. Group membership is what upstream is really testing.
  #
  # spec.groups carries the same weight as spec.username here: both are
  # "populated by the API server on creation and immutable" in the CSR type.
  [ "$(csr_in_node_group "$name")" = "yes" ] || {
    skip "$name" "requested by $user, which is not in the system:nodes group"
    continue
  }
  NODE="${user#system:node:}"
  [ -n "$NODE" ] || { skip "$name" "requester names no node" ; continue ; }

  # What the certificate may be USED for was never looked at (Copilot review).
  #
  # spec.usages is what the signer writes into the certificate's key usage and
  # extended key usage extensions, and it is entirely requester-supplied. A
  # request carrying "cert sign" or "client auth" passed every check here and
  # was approved, and the approval is the part that matters: whether or not the
  # signer then refuses it, the CSR now carries an Approved condition, so the
  # next sweep skips it as already handled and the node is left without a
  # serving certificate and without anything pending to look at. That is the
  # same shape as the empty-SAN hole found earlier on this branch.
  #
  # The two accepted sets are upstream's, read from
  # pkg/apis/certificates/helpers.go (ValidateKubeletServingCSR): exactly
  # {digital signature, key encipherment, server auth}, or the same without key
  # encipherment for keys that cannot do it. Equality, not containment -- an
  # extra usage is an extra power.
  USAGES=$(csr_usages "$name")
  case "$USAGES" in
    "digital signature,key encipherment,server auth,") ;;
    "digital signature,server auth,") ;;
    *) skip "$name" "requests key usages [${USAGES%%,}], but a kubelet serving certificate carries digital signature and server auth, with key encipherment for an RSA key, and nothing else" ; continue ;;
  esac

  REQ=$(mktemp) || { skip "$name" "no secure temporary file to decode the request into" ; continue ; }
  if ! kubectl get csr "$name" -o jsonpath='{.spec.request}' 2>/dev/null | base64 -d > "$REQ" 2>/dev/null; then
    rm -f "$REQ"; skip "$name" "the request body could not be read"; continue
  fi

  # RFC2253 so the subject is one deterministic string across openssl versions.
  SUBJ=$(openssl req -in "$REQ" -noout -subject -nameopt RFC2253 2>/dev/null | sed 's/^subject= *//')
  if [ -z "$SUBJ" ]; then
    rm -f "$REQ"; skip "$name" "the request could not be decoded"; continue
  fi
  # The certificate must be FOR the node that asked for it, and must carry the
  # node group. A kubelet builds exactly two RDNs — CommonName and a single
  # Organization — and RFC2253 renders them most-specific first, so the whole
  # subject is CN=system:node:<name>,O=system:nodes and nothing else.
  #
  # Compare the whole string. Substring tests accepted a subject that merely
  # CONTAINED the expected text, so CN=system:node:<name>.evil,O=system:nodes-evil
  # passed both of them while naming neither this node nor the node group.
  # Upstream is equally strict about the group: ValidateKubeletServingCSR
  # requires Subject.Organization to equal ["system:nodes"] exactly, so
  # refusing anything else costs a real kubelet nothing (Copilot review).
  WANTSUBJ="CN=system:node:$NODE,O=system:nodes"
  if [ "$SUBJ" != "$WANTSUBJ" ]; then
    rm -f "$REQ"; skip "$name" "requested by $user but its subject is [$SUBJ], not [$WANTSUBJ]"; continue
  fi

  # Every SAN must be an endpoint Kubernetes has registered for this Node, or
  # the node's own name. Anything else is a request for an endpoint the
  # requester does not own.
  #
  # Names and addresses are kept APART. Stripping the DNS: and IP Address:
  # prefixes pooled them, so a certificate could claim DNS:<an ip> or an IP SAN
  # matching a hostname entry and still pass (Copilot review).
  NODEADDR=$(kubectl get node "$NODE" -o jsonpath='{range .status.addresses[*]}{.type}{"="}{.address}{"\n"}{end}' 2>/dev/null)
  if [ -z "$(printf '%%s' "$NODEADDR" | tr -d '[:space:]')" ]; then
    rm -f "$REQ"; skip "$name" "node $NODE has no registered addresses to validate the request against"; continue
  fi
  # Kubernetes address types: InternalIP and ExternalIP are addresses; Hostname,
  # InternalDNS and ExternalDNS are names.
  ADDR_IPS=$(printf '%%s\n' "$NODEADDR" | sed -n 's/^[A-Za-z]*IP=//p' | norm_ip)
  ADDR_DNS=$(printf '%%s\n' "$NODEADDR" | sed -n -e 's/^Hostname=//p' -e 's/^[A-Za-z]*DNS=//p' | tr 'A-Z' 'a-z')
  ADDR_DNS="$ADDR_DNS
$(printf '%%s' "$NODE" | tr 'A-Z' 'a-z')"

  # A node ckpctl does not know about has no administrator-controlled list of
  # endpoints, and the Node object alone is not one. Refusing leaves the
  # request pending and names it in the report, which is what an operator can
  # act on; approving it would be trusting the requester about itself.
  INVADDR=$(inv_addr "$NODE")
  if [ -z "$(printf '%%s' "$INVADDR" | tr -d '[:space:]')" ]; then
    rm -f "$REQ"; skip "$name" "node $NODE is not in the ckpctl inventory, so there is no administrator-controlled list of the endpoints it owns"; continue
  fi
  # The inventory's addresses go through the SAME norm_ip as the Node object's.
  # Canonicalising them in Go instead would compare two spellings of one
  # address: norm_ip expands IPv6 to padded groups, and Go's net.IP.String
  # compresses it, so ::1 would be 0000:...:0001 on one side and ::1 on the
  # other and a legitimate request would be refused.
  INV_IPS=$(printf '%%s\n' "$INVADDR" | sed -n 's/^ip=//p' | norm_ip)
  INV_DNS=$(printf '%%s\n' "$INVADDR" | sed -n 's/^dns=//p' | tr 'A-Z' 'a-z')
  ADDR_IPS=$(only_in "$ADDR_IPS" "$INV_IPS")
  ADDR_DNS=$(only_in "$ADDR_DNS" "$INV_DNS")

  # The type prefix is kept, but rewritten to a token with no space in it, so
  # the case arms below have something to match on. It used to be what stopped
  # "IP Address:" from being word-split into two by the loop; the loop reads
  # lines now and splits nothing, but the rewrite is still what lets the ip:
  # arm recognise an address at all.
  # KNOWN LIMIT, stated rather than papered over.
  #
  # This reads openssl's DISPLAY rendering of the extension, and that rendering
  # is ambiguous: openssl joins SAN entries with ", " and does not escape a ", "
  # occurring inside a value. So a single dNSName whose literal value is
  # "worker-1, DNS:worker-1" is indistinguishable here from two entries, and
  # splitting on the comma turns it into two fragments that each pass the check
  # while the name actually requested passed nothing (Copilot review).
  #
  # It is NOT a privilege escalation, and the reason is structural rather than
  # lucky: $NODE comes from the AUTHENTICATED username, and every allowlist
  # below is built from that node's own Node object and its own inventory entry.
  # A fragment can therefore only ever re-state a name this node already owns.
  # What the requester gets is a certificate carrying one malformed dNSName that
  # no TLS client will match -- a self-inflicted broken certificate, not another
  # node's identity. TestASANCannotBeSplitIntoAnotherNodesName pins that.
  #
  # It cannot be closed here. Splitting on ", " instead of "," moves the
  # ambiguity rather than removing it, because a value may contain ", " too;
  # nothing in the display output distinguishes a separator from a byte. A
  # lossless check needs the PKCS#10 structure, which means decoding the request
  # in Go on the ckpctl host rather than with openssl on the node -- a change to
  # where approval happens, not to this line. Tracked separately; deliberately
  # not folded into this branch, where it would be an unreviewed rewrite of the
  # approval path riding along with a set of fixes.
  SANS=$(openssl req -in "$REQ" -noout -text 2>/dev/null \
    | awk '/X509v3 Subject Alternative Name/{getline; gsub(/^[ \t]+/,""); print}' \
    | tr ',' '\n' | sed -e 's/^ *//' -e 's/ *$//' -e 's/^IP Address:/ip:/' -e 's/^DNS:/dns:/')
  rm -f "$REQ"

  # An EMPTY set is a refusal, not a pass. With no SANs the loop ran zero
  # times, BADSAN stayed empty and the request was approved — a certificate
  # that cannot serve any endpoint, and worse, one that is no longer pending
  # for the retry command, so the node stays unreachable with nothing left to
  # look at (Copilot review). This also covers a request whose extensions
  # could not be parsed, which is indistinguishable from here.
  if [ -z "$(printf '%%s' "$SANS" | tr -d '[:space:]')" ]; then
    skip "$name" "requests no subject alternative names, or they could not be read; a serving certificate without them is unusable"
    continue
  fi
  BADSAN=""
  # Read the list a LINE at a time rather than "for san in $SANS".
  #
  # An unquoted expansion is both word-split and glob-expanded, and this list is
  # attacker-controlled. Word-splitting was already known about — the sed above
  # rewrites "IP Address:" to "ip:" precisely so the space in it would not split
  # one SAN into two — but that fixed the one case that had been noticed rather
  # than the splitting itself, so any OTHER SAN carrying a space still split.
  # A dNSName whose literal value is "worker-1 dns:worker-1" became two
  # fragments that each passed, and the request was approved although the name
  # it actually asks for is registered nowhere. Globbing was live too: with a
  # file named "dns:anything" in the working directory, a SAN of "dns:*"
  # expanded to it.
  #
  # Neither was exploitable — $NODE comes from the AUTHENTICATED username, so
  # no fragment can ever name another node, and a glob would have to match a
  # file on the control-plane node's own filesystem. But both let a request
  # through that does not satisfy the rule this loop exists to enforce, which
  # is the same shape as the two holes already found here. Reading lines ends
  # both at once: no expansion happens, so a SAN containing a space, a tab or a
  # glob character stays one value and fails the exact match below.
  while IFS= read -r san; do
    [ -n "$san" ] || continue
    case "$san" in
      dns:?*)
        want=$(printf '%%s' "${san#dns:}" | tr 'A-Z' 'a-z')
        # -- before the pattern: a SAN is attacker-controlled, and GNU grep
        # reads a leading dash as an option. DNS:--help makes it print its
        # usage and exit 0, which this reads as "the name is registered", so
        # an endpoint the node does not own passes validation and gets the
        # cluster CA's signature. Verified against GNU grep 3.12: -qxF --help
        # exits 0, -qxF -- --help exits 1. BSD grep exits 2 instead, so a
        # developer machine fails closed and never sees it (Copilot review).
        printf '%%s\n' "$ADDR_DNS" | grep -qxF -- "$want" || BADSAN="$BADSAN $san"
        ;;
      ip:?*)
        want=$(printf '%%s\n' "${san#ip:}" | norm_ip)
        # The same -- here is precautionary and, unlike the DNS arm, cannot be
        # reached today: this branch is entered only for a SAN openssl rendered
        # as "IP Address:", which it does only for an address it encoded
        # numerically, so $want cannot begin with a dash. It is written this way
        # so the two arms cannot drift, and because the thing that makes it
        # unreachable is how SANS is parsed several lines above rather than
        # anything visible from here. There is deliberately no test: a test
        # would have to reach past openssl to construct the input, and would
        # then be asserting about a fixture rather than about a request.
        if [ -z "$want" ] || ! printf '%%s\n' "$ADDR_IPS" | grep -qxF -- "$want"; then
          BADSAN="$BADSAN $san"
        fi
        ;;
      *)
        # An email, URI or otherName SAN — or a type prefix openssl rendered in
        # a way this does not recognise. Either way it is not something this
        # approver is willing to put the cluster CA's signature behind.
        BADSAN="$BADSAN $san"
        ;;
    esac
  done <<SANLIST
$SANS
SANLIST
  if [ -n "$BADSAN" ]; then
    skip "$name" "requests name(s)/address(es) not registered for node $NODE:$BADSAN"
    continue
  fi

  if kubectl certificate approve "$name" >/dev/null 2>&1; then
    APPROVED=$((APPROVED+1))
    case " $TOUCHED " in *" $NODE "*) ;; *) TOUCHED="$TOUCHED $NODE" ;; esac
  else
    echo "ERROR: kubelet-serving CSR $name could not be approved; without it that node has no serving certificate and the apiserver cannot reach its kubelet"
    exit 1
  fi
done <<CSRS
$PENDING
CSRS

# Nothing to wait for: one sweep is the whole job, unless the caller asked this
# to settle. This is the rotation command and the upgrade hook, where the nodes
# already hold approved certificates and there is no "new" node to key a wait
# to. With a settle window the sweep runs again, so a request the kubelet files
# a moment after the roll is still approved rather than left pending.
if [ -z "$(printf '%%s' "$WAIT_NODES" | tr -d '[:space:]')" ]; then
  # A settle window means a caller restarted kubelets and is waiting on the
  # result, so the same handshake the WAIT_NODES path uses has to hold here
  # before this reports success. Only for nodes this run approved: a settle
  # sweep that approved nothing has nothing to prove, and demanding a handshake
  # from every node would turn one unrelated unhealthy kubelet into a failed
  # upgrade.
  #
  # Without a settle window the contract above is one sweep, and that is left
  # alone: the deploy passes WAIT_NODES and is covered, and the standalone
  # rotation command stays a command that returns rather than one that blocks
  # for three minutes on a node that was already unreachable when it started.
  UNPROVEN=""
  if [ "$SETTLE_SECS" -gt 0 ]; then
    for want in $TOUCHED; do
      kubelet_verified "$want" || UNPROVEN="$UNPROVEN $want"
    done
  fi
  if [ -z "$UNPROVEN" ] && [ "$(date +%%s)" -ge "$SETTLE_UNTIL" ]; then
    break
  fi
  if [ -n "$UNPROVEN" ] && [ "$(date +%%s)" -ge "$DEADLINE" ]; then
    echo "ERROR: approved kubelet-serving CSRs for:$UNPROVEN but %ds later the apiserver still cannot verify a kubelet certificate on those nodes"
    for want in $UNPROVEN; do
      echo "  $want: $(kubectl get --raw "/api/v1/nodes/$want/proxy/healthz" 2>&1 | head -n 1)"
    done
    echo "  An approved request is not an issued one. kube-controller-manager's csrsigning controller"
    echo "  populates status.certificate, and while it is unhealthy the request drops out of the pending"
    echo "  listing without the kubelet ever receiving its certificate. Check that controller, then re-run"
    echo "  'ckpctl cis approve-kubelet-certs'."
    exit 1
  fi
  sleep %d
  continue
fi

# Re-list AFTER approving rather than trusting the counter: the question is
# what the apiserver now holds, not what this script believes it did.
STATE=$(list_csrs) || {
  echo "ERROR: could not re-read certificate signing requests to confirm the new node(s)"
  exit 1
}
MISSING=""
for want in $WAIT_NODES; do
  still_pending=0
  while IFS="$(printf '\t')" read -r name signer conds; do
    [ -n "$name" ] || continue
    [ "$signer" = "%s" ] || continue
    # Only a PENDING request can hold this wait open, and by now there are
    # usually none, so reading each requester on its own costs nothing and
    # keeps a forged row out of the wait as well as out of the approval.
    [ -n "$conds" ] && continue
    # csr_user renders %%q, so the comparison is against the quoted form. Doing
    # it this way rather than unquoting keeps the wait exact: a requester whose
    # name merely ends in a newline renders differently and does not hold the
    # wait open for a node it is not.
    [ "$(csr_user "$name")" = "\"system:node:$want\"" ] && still_pending=1
  done <<STATE_CSRS
$STATE
STATE_CSRS
  # BOTH. A request still pending means this sweep has not finished its work —
  # the node may be mid-rotation, serving a valid old certificate while a new
  # request waits, and returning now would report a job that is not done. A
  # verified handshake means the certificate the kubelet is serving RIGHT NOW is
  # one the apiserver accepts, which is the thing being waited for; it needs no
  # CSR object to still exist, and it cannot be satisfied by a certificate a
  # previous node of the same name left behind, because the apiserver checks the
  # address it dialled as well as the signature.
  if [ "$still_pending" -eq 0 ] && kubelet_verified "$want"; then
    continue
  fi
  MISSING="$MISSING $want"
done
if [ -z "$MISSING" ]; then
  break
fi

if [ "$(date +%%s)" -ge "$DEADLINE" ]; then
  echo "ERROR: waited %ds and the apiserver still cannot verify the kubelet certificate on:$MISSING"
  for want in $MISSING; do
    echo "  $want: $(kubectl get --raw "/api/v1/nodes/$want/proxy/healthz" 2>&1 | head -n 1)"
  done
  echo "  On a CIS cluster the apiserver verifies kubelet certificates (1.2.5), so 'kubectl logs' and"
  echo "  'exec' against them will fail. If a request above was left pending on purpose, fix what it"
  echo "  reports and re-run 'ckpctl cis approve-kubelet-certs'."
  if [ -n "$SKIPPED" ]; then
    echo "left pending, NOT approved by ckpctl:$SKIPPED"
  fi
  exit 1
fi
sleep %d
done

echo "kubelet-serving CSRs approved: $APPROVED"
if [ -n "$SKIPPED" ]; then
  echo "left pending, NOT approved by ckpctl:$SKIPPED"
fi`, onNodePATH, waitFor, kubeletCSRWaitSecs, settleSecs, settleSecs, invAddr, kubeletServingSigner,
		kubeletCSRWaitSecs, kubeletCSRPollSecs, kubeletServingSigner, kubeletCSRWaitSecs, kubeletCSRPollSecs)
}

// kubeletSANAllowlist renders the inv_addr shell function the approver consults
// to decide which endpoints a node is entitled to ask for.
//
// It exists because the Node object cannot answer that question. status.addresses
// is written by the kubelet itself, so under the threat model the approver is
// built for — a stolen node credential — the requester controls the very list
// its request would be checked against.
//
// Refuses rather than skipping a node it cannot render safely, exactly as
// kubeletCSRWaitList does: a node quietly missing from this list is a node whose
// certificates stop being approved, and the operator would meet that as an
// unreachable kubelet rather than as an error.
func kubeletSANAllowlist(nodes []model.Node) (string, error) {
	var b strings.Builder
	b.WriteString("inv_addr() {\n  case \"$1\" in\n")
	seen := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		nm := strings.TrimSpace(n.Name)
		if nm == "" {
			continue
		}
		if !scriptSafeNodeName.MatchString(nm) {
			return "", fmt.Errorf("node name %q cannot be used to validate a kubelet serving certificate: "+
				"expected a plain name like worker-2", nm)
		}
		if seen[nm] {
			continue
		}
		seen[nm] = true
		// The address text is passed through UNCHANGED. Both sides are
		// canonicalised by the script's own norm_ip, so the two spellings
		// cannot drift; net.ParseIP is here to reject a value that is not an
		// address at all, not to rewrite one that is.
		lines := []string{"dns=" + strings.ToLower(nm)}
		for _, addr := range []string{n.MgmtIP, n.NodeIP} {
			addr = strings.TrimSpace(addr)
			if addr == "" {
				continue
			}
			if net.ParseIP(addr) == nil {
				return "", fmt.Errorf("node %q has address %q, which is not an IP address, so the endpoints "+
					"it is entitled to serve cannot be established", nm, addr)
			}
			lines = append(lines, "ip="+addr)
		}
		fmt.Fprintf(&b, "    %s) printf '%%s\\n'", nm)
		for _, l := range lines {
			fmt.Fprintf(&b, " '%s'", l)
		}
		b.WriteString(" ;;\n")
	}
	b.WriteString("    *) return 1 ;;\n  esac\n}")
	return b.String(), nil
}

// kubeletCSRWaitList validates and renders the wait list the script embeds.
func kubeletCSRWaitList(nodes []model.Node) (string, error) {
	var names []string
	for _, n := range nodes {
		nm := strings.TrimSpace(n.Name)
		if nm == "" {
			continue
		}
		if !scriptSafeNodeName.MatchString(nm) {
			return "", fmt.Errorf("node name %q cannot be used to wait for a kubelet serving certificate: "+
				"expected a plain name like worker-2", nm)
		}
		names = append(names, nm)
	}
	return strings.Join(names, " "), nil
}

// approveKubeletServingCSRs runs the approval on the bootstrap master.
//
// Failure is fatal on a CIS cluster rather than a warning: --kubelet-certificate-authority
// is already set by the time this runs, so a node whose CSR was not approved has
// no serving certificate the apiserver will accept — `kubectl logs` and `exec`
// against it are broken. Reporting that as a warning at the end of a successful
// deploy would leave the operator to discover it later, from a symptom.
// kubeletCSRSettleSecs is how long the upgrade hook keeps sweeping after it has
// nothing left to approve, so a kubelet the roll restarted a moment earlier
// still gets its serving certificate. See
// approveKubeletServingCSRsScriptSettling for why a wait list cannot do this.
//
// It is spent in full on every CIS upgrade, which is a rounding error against
// draining and rolling the nodes, and it buys the case that is otherwise silent.
const kubeletCSRSettleSecs = 90

func (d *Deployer) approveKubeletServingCSRs(boot model.Node) error {
	inv, err := kubeletSANAllowlist(d.Cfg.AllNodes())
	if err != nil {
		return err
	}
	return d.sudoStep(boot, "cis: approve kubelet serving certificates (1.2.5)",
		approveKubeletServingCSRsScriptSettling(kubeletCSRWaitDisabled, inv, kubeletCSRSettleSecs))
}

// approveKubeletServingCSRsFor is the same approval, but it does not report
// success until each of the named nodes actually holds an approved serving
// certificate. Used where ckpctl has just joined those nodes and therefore
// knows what it is waiting for; see approveKubeletServingCSRsScript.
func (d *Deployer) approveKubeletServingCSRsFor(boot model.Node, waitFor []model.Node) error {
	list, err := kubeletCSRWaitList(waitFor)
	if err != nil {
		return err
	}
	inv, err := kubeletSANAllowlist(d.Cfg.AllNodes())
	if err != nil {
		return err
	}
	return d.sudoStep(boot, "cis: approve kubelet serving certificates (1.2.5)",
		approveKubeletServingCSRsScript(list, inv))
}

// ApproveKubeletServingCSRs is the day-2 entry point (`ckpctl cis
// approve-kubelet-certs`), for the rotation case no deploy-time hook covers.
//
// No wait list: rotation has no "new" node to key one to, and the nodes already
// hold approved certificates, so a wait would be satisfied on sight and prove
// nothing.
func (d *Deployer) ApproveKubeletServingCSRs(boot model.Node) error {
	inv, err := kubeletSANAllowlist(d.Cfg.AllNodes())
	if err != nil {
		return err
	}
	return d.sudoStep(boot, "cis: approve kubelet serving certificates (1.2.5)",
		approveKubeletServingCSRsScript(kubeletCSRWaitDisabled, inv))
}
