package deploy

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// A newly joined node's kubelet files its serving CSR asynchronously. kubeadm
// join, labelling and annotation only establish that the Node OBJECT exists, so
// a single approval sweep could run first, approve nothing, print "approved: 0"
// — indistinguishable from "there was nothing to do" — and report success,
// after which the request appeared pending and kubectl logs/exec stayed broken
// against a node the command had just reported as added (Copilot review).
//
// runApprovalRace drives the REAL script against a kubectl stub whose answers
// change over time: the listing returns nothing for the first `blankLists`
// calls, then the request, and reports it Approved once the script has approved
// it. That is the race reproduced, not described.
func runApprovalRace(t *testing.T, waitFor string, blankLists int, req string) (int, string) {
	t.Helper()
	bin := t.TempDir()
	state := t.TempDir()

	stub := fmt.Sprintf(`#!/bin/sh
COUNT=%s/count
APPROVED=%s/approved
case "$1 $2" in
  'get csr')
    if [ "$3" = '-o' ]; then
      N=$(cat $COUNT 2>/dev/null || echo 0)
      N=$((N+1)); echo $N > $COUNT
      [ "$N" -le %d ] && exit 0
      if grep -qxF 'csr-race' $APPROVED 2>/dev/null; then
        printf 'csr-race\t%s\tApproved\n'
      else
        printf 'csr-race\t%s\t\n'
      fi
    else
      case "$5" in
        *spec.usages*) printf 'digital signature\nkey encipherment\nserver auth\n' ;;
        *spec.username*) case "$3" in csr-race) printf '"system:node:worker-2"' ;; esac ;;
        *spec.groups*) case "$3" in csr-race) printf 'yes' ;; esac ;;
        *) case "$3" in csr-race) printf '%%s' %s ;; esac ;;
      esac
    fi ;;
  'get --raw')
    # Only worker-2 exists here, and its kubelet only serves a certificate the
    # apiserver accepts once this script has approved its request.
    case "$3" in
      */nodes/worker-2/proxy/*)
        grep -qxF 'csr-race' $APPROVED 2>/dev/null || {
          echo 'Error from server: x509: certificate signed by unknown authority' >&2
          exit 1
        }
        printf 'ok' ;;
      *) echo 'Error from server (NotFound): nodes "unknown" not found' >&2
         exit 1 ;;
    esac ;;
  'get node')
    case "$3" in worker-2) printf '%%s\n' 'Hostname=worker-2
InternalIP=10.0.3.58' ;; esac ;;
  'certificate approve') echo "$3" >> $APPROVED ;;
esac
exit 0
`, state, state, blankLists, kubeletServingSigner, kubeletServingSigner, shQuote(req))

	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", approvalScriptWithStub(t, bin, waitFor, testInv(t, model.Node{Name: "worker-2", MgmtIP: "10.0.3.58"})))
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running approval script: %v", err)
	}
	return code, string(out)
}

// shortCSRWait makes the poll cheap so the race can be tested in real time
// rather than asserted about.
func shortCSRWait(t *testing.T, waitSecs int) {
	t.Helper()
	oldWait, oldPoll := kubeletCSRWaitSecs, kubeletCSRPollSecs
	kubeletCSRWaitSecs, kubeletCSRPollSecs = waitSecs, 1
	t.Cleanup(func() { kubeletCSRWaitSecs, kubeletCSRPollSecs = oldWait, oldPoll })
}

// The race itself: the CSR is not there when the first sweep looks, and the
// script must keep looking rather than report success having approved nothing.
func TestApprovalWaitsForACSRThatArrivesLate(t *testing.T) {
	shortCSRWait(t, 30)
	req := makeCSR(t, "system:node:worker-2", "DNS:worker-2,IP:10.0.3.58")

	code, out := runApprovalRace(t, "worker-2", 2, req)
	if code != 0 {
		t.Fatalf("a CSR that arrived late was not waited for (exit %d):\n%s", code, out)
	}
	if !strings.Contains(out, "approved: 1") {
		t.Errorf("the late request was never approved:\n%s", out)
	}
}

// The failure this makes visible: the request never appears, so the node has no
// serving certificate. That must FAIL, and must name the node — reporting
// success here is the whole defect.
func TestApprovalFailsWhenTheCSRNeverAppears(t *testing.T) {
	shortCSRWait(t, 2)
	// 999 blank lists: the kubelet never files anything.
	code, out := runApprovalRace(t, "worker-2", 999, "")
	if code == 0 {
		t.Fatalf("a node that never obtained a serving certificate was reported as a success:\n%s", out)
	}
	if !strings.Contains(out, "worker-2") {
		t.Errorf("the failure does not say which node is affected:\n%s", out)
	}
	if !strings.Contains(out, "approve-kubelet-certs") {
		t.Errorf("the failure does not tell the operator how to recover:\n%s", out)
	}
}

// The other half, which a fix that simply always waited would destroy: with no
// wait list the script is a single sweep and must return promptly even when
// there is nothing to approve. That is the rotation command (`ckpctl cis
// approve-kubelet-certs`) and the upgrade hook, where the nodes already hold
// approved certificates and there is no new node to key a wait to.
func TestApprovalWithoutAWaitListDoesNotWait(t *testing.T) {
	shortCSRWait(t, 60)
	code, out := runApprovalRace(t, kubeletCSRWaitDisabled, 999, "")
	if code != 0 {
		t.Fatalf("a plain sweep with nothing to approve failed (exit %d):\n%s", code, out)
	}
	if !strings.Contains(out, "approved: 0") {
		t.Errorf("unexpected output from a plain sweep:\n%s", out)
	}
}

// ...and it must not acquire a NEW way to fail. The confirmation re-reads the
// CSR list, and a plain sweep has nothing to confirm, so it must not be exposed
// to that second call at all: a transient listing failure after a successful
// sweep would otherwise fail `ckpctl cis approve-kubelet-certs` for a reason
// that has nothing to do with the work it just did.
func TestPlainSweepIsNotExposedToTheConfirmationListing(t *testing.T) {
	shortCSRWait(t, 60)
	bin, state := t.TempDir(), t.TempDir()
	stub := fmt.Sprintf(`#!/bin/sh
COUNT=%s/count
case "$1 $2" in
  'get csr')
    if [ "$3" = '-o' ]; then
      N=$(cat $COUNT 2>/dev/null || echo 0)
      N=$((N+1)); echo $N > $COUNT
      # The first listing works; any later one does not.
      [ "$N" -gt 1 ] && exit 1
      exit 0
    fi ;;
esac
exit 0
`, state)
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", approvalScriptWithStub(t, bin, kubeletCSRWaitDisabled, testInv(t, model.Node{Name: "worker-2", MgmtIP: "10.0.3.58"})))
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("a plain sweep failed on a listing it never needed to make:\n%s", out)
	}
}

// A node holding an approved certificate with a NEWER request still pending is
// mid-rotation, not settled. Treating "has an approved one" as sufficient would
// return while the node's current request is unapproved.
func TestApprovalDoesNotSettleWhileARequestIsStillPending(t *testing.T) {
	shortCSRWait(t, 2)
	bin, state := t.TempDir(), t.TempDir()
	stub := fmt.Sprintf(`#!/bin/sh
case "$1 $2" in
  'get csr')
    if [ "$3" = '-o' ]; then
      printf 'csr-old\t%s\tApproved\n'
      printf 'csr-new\t%s\t\n'
    else
      case "$5" in
        *spec.usages*) printf 'digital signature\nkey encipherment\nserver auth\n' ;;
        *spec.username*) printf '"system:node:worker-2"' ;;
        *spec.groups*) printf 'yes' ;;
        *) case "$3" in csr-new) printf '%%s' '' ;; esac ;;
      esac
    fi ;;
  # The node IS serving an accepted certificate — the old one. The pending
  # request alone must keep the wait open.
  'get --raw') printf 'ok' ;;
  'get node')
    case "$3" in worker-2) printf '%%s\n' 'Hostname=worker-2' ;; esac ;;
  'certificate approve') echo "$3" >> %s/approved ;;
esac
exit 0
`, kubeletServingSigner, kubeletServingSigner, state)
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", approvalScriptWithStub(t, bin, "worker-2", testInv(t, model.Node{Name: "worker-2", MgmtIP: "10.0.3.58"})))
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("a node with an unapproved pending request was reported as settled:\n%s", out)
	}
}

// The wait must be keyed to the node it is waiting FOR. Another node's approved
// certificate says nothing about this one, and accepting it would make the wait
// pass on exactly the cluster where it matters most: several nodes added at
// once, one of them slow.
func TestApprovalWaitIsKeyedToTheRightNode(t *testing.T) {
	shortCSRWait(t, 2)
	req := makeCSR(t, "system:node:worker-2", "DNS:worker-2,IP:10.0.3.58")

	// worker-2's request is present and gets approved; worker-3 filed nothing.
	code, out := runApprovalRace(t, "worker-3", 0, req)
	if code == 0 {
		t.Fatalf("worker-3 was reported settled on the strength of worker-2's certificate:\n%s", out)
	}
	if !strings.Contains(out, "worker-3") {
		t.Errorf("the failure does not name the node that is actually missing:\n%s", out)
	}
}

// The wait list is embedded in a single-quoted shell string and then word
// split, so a name carrying a quote would not merely fail to match — it would
// change the script. Refuse it rather than build it.
func TestWaitListRefusesNamesThatWouldEscapeTheScript(t *testing.T) {
	for _, bad := range []string{"worker'; rm -rf /; '", "worker 2", "worker\n2", "-worker"} {
		if _, err := kubeletCSRWaitList([]model.Node{{Name: bad}}); err == nil {
			t.Errorf("an unsafe node name was accepted into the script: %q", bad)
		}
	}
	got, err := kubeletCSRWaitList([]model.Node{{Name: "worker-2"}, {Name: ""}, {Name: "master-1.lab"}})
	if err != nil {
		t.Fatalf("ordinary node names were rejected: %v", err)
	}
	if got != "worker-2 master-1.lab" {
		t.Errorf("wait list rendered as %q", got)
	}
}

// The approval is a shell script assembled in Go, so a syntax error in it is
// invisible until it runs on a real master — as a step that fails after the
// nodes have already joined. Parse both shapes without executing them.
func TestApprovalScriptIsValidShell(t *testing.T) {
	for _, waitFor := range []string{kubeletCSRWaitDisabled, "worker-2", "worker-2 master-1.lab"} {
		cmd := exec.Command("bash", "-n")
		cmd.Stdin = strings.NewReader(approveKubeletServingCSRsScript(waitFor, testInv(t, model.Node{Name: "worker-2", MgmtIP: "10.0.3.58"})))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("the approval script is not valid shell with waitFor=%q: %v\n%s", waitFor, err, out)
		}
	}
}

// runConfirm drives the script against a stub kubectl described entirely by the
// caller, for the cases the race harness cannot express: what the confirmation
// loop does when the apiserver can or cannot verify a node's kubelet, and when
// a request is still pending.
//
// verified names the nodes whose proxy handshake succeeds. Everything else gets
// the error a real apiserver returns when the kubelet is not serving a
// certificate signed by the cluster CA.
func runConfirm(t *testing.T, waitFor, csrLines string, verified ...string) (int, string) {
	t.Helper()
	bin := t.TempDir()
	pattern := "@@none@@"
	if len(verified) > 0 {
		var pats []string
		for _, n := range verified {
			pats = append(pats, "*/nodes/"+n+"/proxy/*")
		}
		pattern = strings.Join(pats, "|")
	}
	stub := fmt.Sprintf(`#!/bin/sh
case "$1 $2" in
  'get csr')
    TABLE=%s
    if [ "$3" = '-o' ]; then
      # The apiserver returns the columns it was ASKED for, and the requester is
      # no longer one of them, so project it out of the stub's own table.
      printf '%%s' "$TABLE" | awk -F'\t' 'NF{print $1 "\t" $2 "\t" $4}'
    else
      case "$5" in
        *spec.usages*) printf 'digital signature\nkey encipherment\nserver auth\n' ;;
        *spec.username*) printf '%%s' "$TABLE" | awk -F'\t' -v n="$3" 'NF && $1==n{printf "\"%%s\"", $3}' ;;
        *spec.groups*) printf 'yes' ;;
      esac
    fi ;;
  'get --raw')
    case "$3" in
      %s) printf 'ok' ;;
      *) echo 'Error from server: x509: certificate signed by unknown authority' >&2
         exit 1 ;;
    esac ;;
  'get node') printf '%%s\n' 'Hostname=worker-2' ;;
esac
exit 0
`, shQuote(csrLines), pattern)
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", approvalScriptWithStub(t, bin, waitFor, testInv(t, model.Node{Name: "worker-2", MgmtIP: "10.0.3.58"})))
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running approval script: %v", err)
	}
	return code, string(out)
}

// csrLine renders one row of the STUB'S OWN table, which still carries the
// requester so the stub can answer a per-object lookup for it. The stub projects
// the columns the script actually asks for, the way the apiserver does.
//
// CONDITIONS is last on purpose — tab is IFS whitespace, so an empty column
// anywhere else shifts every field after it and a pending request reads as
// though it already carried a condition.
func csrLine(name, user, conds string) string {
	return fmt.Sprintf("%s\t%s\t%s\t%s\n", name, kubeletServingSigner, user, conds)
}

// The question is whether the kubelet is serving a certificate the APISERVER
// accepts, and only the apiserver can answer it. An approved request is not
// that answer: the signer populates the certificate afterwards, and the kubelet
// has to fetch and install it.
func TestANodeTheAPIServerCannotVerifyIsNotSettled(t *testing.T) {
	shortCSRWait(t, 2)
	code, out := runConfirm(t, "worker-2",
		csrLine("csr-a", "system:node:worker-2", "Approved"))

	if code == 0 {
		t.Fatalf("a node whose kubelet the apiserver cannot verify was reported settled:\n%s", out)
	}
	if !strings.Contains(out, "worker-2") {
		t.Errorf("the failure does not name the node:\n%s", out)
	}
	// The operator needs to know it was the certificate, not a missing request.
	if !strings.Contains(out, "x509") {
		t.Errorf("the failure does not report what the apiserver said:\n%s", out)
	}
}

// The same listing with the handshake succeeding must settle, or the test above
// would pass just as well against a wait that never settles at all.
func TestANodeTheAPIServerVerifiesIsSettled(t *testing.T) {
	shortCSRWait(t, 2)
	code, out := runConfirm(t, "worker-2",
		csrLine("csr-a", "system:node:worker-2", "Approved"), "worker-2")

	if code != 0 {
		t.Fatalf("a node the apiserver could verify was not accepted as settled:\n%s", out)
	}
}

// THE REGRESSION THIS DESIGN EXISTS FOR. kube-controller-manager deletes an
// approved and issued request an hour after approval, so an established healthy
// node has no CSR object at all. A wait that needs one to exist fails on every
// cluster older than an hour — including the retry path in AddNodes, which
// passes the whole inventory (Copilot review).
func TestANodeWithNoCSRAtAllIsSettledIfTheAPIServerVerifiesIt(t *testing.T) {
	shortCSRWait(t, 2)
	code, out := runConfirm(t, "worker-2", "", "worker-2")

	if code != 0 {
		t.Fatalf("a healthy node whose request was garbage-collected was reported as "+
			"having no certificate:\n%s", out)
	}
}

// A certificate left behind by a previous node of the same name cannot settle
// its replacement, because the apiserver checks the address it dialled as well
// as the signature — so the stale certificate fails the handshake and this
// needs no timestamp reasoning of its own.
func TestAStaleCertificateFromAPreviousNodeDoesNotSettleIt(t *testing.T) {
	shortCSRWait(t, 2)
	code, out := runConfirm(t, "worker-2",
		csrLine("csr-old", "system:node:worker-2", "Approved"))

	if code == 0 {
		t.Fatalf("a node was settled without the apiserver verifying its kubelet:\n%s", out)
	}
}

// A pending request holds the wait open even when the handshake already
// succeeds: the node is mid-rotation, serving a valid old certificate while its
// current request is unapproved, and returning now reports a job not done.
func TestAPendingRequestHoldsTheWaitEvenWhenTheKubeletVerifies(t *testing.T) {
	shortCSRWait(t, 2)
	code, out := runConfirm(t, "worker-2",
		csrLine("csr-p", "system:node:worker-2", ""), "worker-2")

	if code == 0 {
		t.Fatalf("a node with an unapproved pending request was reported settled:\n%s", out)
	}
	// The stub has no request body, so the sweep must reach the decode and say
	// so — which it only does for a request it considered PENDING. That is what
	// proves the empty CONDITIONS column was read as empty.
	if !strings.Contains(out, "csr-p") {
		t.Fatalf("a pending request was skipped as though it already carried a condition:\n%s", out)
	}
}

// The wait is keyed to the node. Another node's verified kubelet must not
// settle this one, which is the case that matters on the cluster where several
// nodes are added at once and one is slow.
func TestVerificationOfAnotherNodeDoesNotSettleThisOne(t *testing.T) {
	shortCSRWait(t, 2)
	code, out := runConfirm(t, "worker-2", "", "worker-3")

	if code == 0 {
		t.Fatalf("another node's verified kubelet settled worker-2:\n%s", out)
	}
}

// The listing's column order and the order the script READS it in are written
// in two different places, and nothing at runtime compares them — a stub cannot
// evaluate a jsonpath. A swap would put timestamps in the conditions variable
// and go unnoticed until a real cluster, so check the two agree here.
//
// This is also what pins CONDITIONS last. Tab is IFS whitespace, so bash
// collapses a run of it: an empty column anywhere but the end shifts every
// field after it, and every pending request would read as already conditioned.
func TestTheCSRListingIsReadInTheOrderItIsWritten(t *testing.T) {
	script := approveKubeletServingCSRsScript("worker-2", testInv(t, model.Node{Name: "worker-2", MgmtIP: "10.0.3.58"}))

	jsonpath := regexp.MustCompile(`\{range \.items\[\*\]\}(.*?)\{end\}`).FindStringSubmatch(script)
	if jsonpath == nil {
		t.Fatal("the CSR listing jsonpath could not be found in the script")
	}
	field := map[string]string{
		".metadata.name":             "name",
		".spec.signerName":           "signer",
		".spec.username":             "user",
		".status.conditions[*].type": "conds",
	}
	var written []string
	for _, m := range regexp.MustCompile(`\{([^{}"]+)\}`).FindAllStringSubmatch(jsonpath[1], -1) {
		v, ok := field[m[1]]
		if !ok {
			t.Fatalf("the listing carries an unmapped column %q; teach this test about it "+
				"before shipping it, or the read order stops being checked", m[1])
		}
		written = append(written, v)
	}
	if len(written) == 0 {
		t.Fatal("no columns were recognised in the listing jsonpath")
	}
	if written[len(written)-1] != "conds" {
		t.Errorf("CONDITIONS is not the last column (%v) — it is the only one that is ever "+
			"empty, and tab is IFS whitespace, so anywhere else it shifts every field after "+
			"it and pending requests read as conditioned", written)
	}

	// A loop that reads the listing is identifiable by the fields it names, not
	// by being the only read in the script: the SAN list is read line by line
	// too, and reads a single value that has no column order to check.
	reads := regexp.MustCompile(`(IFS=.*?) read -r ([a-z ]+); do`).FindAllStringSubmatch(script, -1)
	want := strings.Join(written, " ")
	tabIFS := `IFS="$(printf '\t')"`
	listing := 0
	for _, r := range reads {
		got := strings.TrimSpace(r[2])
		if !strings.Contains(got, "name") {
			continue
		}
		listing++
		if r[1] != tabIFS {
			t.Errorf("the listing is read with [%s] rather than with tab as IFS, so a "+
				"name or a signer containing a space would be split across fields", r[1])
		}
		if got != want {
			t.Errorf("the listing is written as [%s] and read as [%s]", want, got)
		}
	}
	if listing == 0 {
		t.Fatal("the script reads the listing nowhere")
	}
}
