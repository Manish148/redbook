package deploy

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// runApprove drives the real approval script against a stub kubectl, so what is
// tested is the script's behaviour rather than its text. `csr` is what the stub
// returns for the jsonpath listing; the file it writes records every CSR the
// script actually approved.
// makeCSR produces a REAL PKCS#10 request, so the validation is exercised
// against something openssl actually has to decode rather than a string the
// test made up. cn is the requested subject CN; sans is an openssl
// subjectAltName expression.
func makeCSR(t *testing.T, cn, sans string) string {
	t.Helper()
	return makeCSRWithSubject(t, "/O=system:nodes/CN="+cn, sans)
}

// makeCSRWithSubject is makeCSR for the cases that have to vary the whole
// subject, not just the CN — the organization is half of what the approver
// checks.
func makeCSRWithSubject(t *testing.T, subj, sans string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "req.csr")
	args := []string{
		"req", "-new", "-newkey", "rsa:2048", "-nodes",
		"-keyout", os.DevNull, "-subj", subj, "-out", out,
	}
	if sans != "" {
		args = append(args, "-addext", "subjectAltName="+sans)
	}
	if err := exec.Command("openssl", args...).Run(); err != nil {
		t.Skipf("openssl unavailable, cannot build a request to validate: %v", err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// csrCase is one pending request plus the Node the cluster knows about.
type csrCase struct {
	name     string // CSR object name
	signer   string
	user     string // spec.username
	conds    string // "" = pending
	request  string // base64 PKCS#10, "" = none
	nodeName string // Node whose addresses the stub returns
	addrs    []string
	// inv is what the ckpctl INVENTORY says this node's endpoints are, which
	// is a different thing from what the Node object says: the Node object is
	// written by the kubelet and the inventory is written by the operator.
	// Empty means they agree, which is the ordinary case; a test that wants
	// them to differ says so. notInInv leaves the node out of the inventory
	// altogether.
	inv      []string
	notInInv bool
	// notInNodeGroup makes the apiserver report the requester as belonging to
	// no system:nodes group, which is what an OIDC or webhook authenticator
	// producing a system:node:<name> username looks like. Ordinary cases are in
	// the group, as a kubeadm-issued kubelet credential is.
	notInNodeGroup bool
	// usages is spec.usages, which the requester chooses and the signer writes
	// into the certificate. Empty means the set a kubelet with an RSA key
	// actually asks for, so an ordinary case does not have to say it.
	usages []string
}

// nodeAddressLines renders what `kubectl get node -o jsonpath=...` returns for
// .status.addresses — TYPE=address per line.
//
// A test may state the type itself ("ExternalIP=1.2.3.4"); a bare address is
// typed the way Kubernetes types it at registration, an address as an
// InternalIP and anything else as a Hostname. That is the apiserver being
// simulated, not the script's own classification — the script reads the type
// Kubernetes reports and never guesses.
func nodeAddressLines(addrs []string) string {
	var b strings.Builder
	for _, a := range addrs {
		if a == "" {
			continue
		}
		if strings.Contains(a, "=") {
			fmt.Fprintf(&b, "%s\n", a)
			continue
		}
		kind := "Hostname"
		if net.ParseIP(a) != nil {
			kind = "InternalIP"
		}
		fmt.Fprintf(&b, "%s=%s\n", kind, a)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// invAddrLines renders one node's inventory entry the way the generated
// inv_addr function carries it: dns= for a name, ip= for an address.
//
// This is the operator's list being simulated, not ckpctl's renderer being
// reused, because a test needs to be able to state an inventory that the real
// renderer would reject — an address the normaliser cannot parse can sit in a
// Node object even though config validation would never let it into an
// inventory, and that is exactly the comparison those tests are about.
// TestTheInventoryTheHarnessBuildsMatchesTheOneCkpctlWrites keeps the two
// shapes from drifting apart.
func invAddrLines(node string, addrs []string) []string {
	lines := []string{"dns=" + strings.ToLower(node)}
	for _, a := range addrs {
		if a == "" {
			continue
		}
		kind, val := "", a
		if i := strings.Index(a, "="); i >= 0 {
			kind, val = a[:i], a[i+1:]
		}
		switch {
		case kind != "":
			if strings.Contains(kind, "IP") {
				lines = append(lines, "ip="+val)
			} else {
				lines = append(lines, "dns="+strings.ToLower(val))
			}
		case net.ParseIP(val) != nil:
			lines = append(lines, "ip="+val)
		default:
			lines = append(lines, "dns="+strings.ToLower(val))
		}
	}
	return lines
}

// invArm renders one node's arm of the inv_addr case statement.
func invArm(node string, addrs []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "    %s) printf '%%s\\n'", node)
	for _, l := range invAddrLines(node, addrs) {
		fmt.Fprintf(&b, " %s", shQuote(l))
	}
	b.WriteString(" ;;\n")
	return b.String()
}

// invAddrFunc wraps rendered arms in the inv_addr function the script calls.
func invAddrFunc(arms string) string {
	return "inv_addr() {\n  case \"$1\" in\n" + arms + "    *) return 1 ;;\n  esac\n}"
}

// testInv is the inventory ckpctl itself would write for these nodes, used
// where a test needs one but has nothing to say about it.
func testInv(t *testing.T, nodes ...model.Node) string {
	t.Helper()
	inv, err := kubeletSANAllowlist(nodes)
	if err != nil {
		t.Fatalf("rendering the test inventory: %v", err)
	}
	return inv
}

// runApproveCases drives the real approval script against a stub kubectl, so
// what is tested is the script's behaviour rather than its text. The file the
// stub writes records every CSR the script actually approved.
func runApproveCases(t *testing.T, cases ...csrCase) (int, string, []string) {
	t.Helper()
	return runApproveCasesIn(t, t.TempDir(), cases...)
}

// runApproveCasesIn runs the script with a chosen working directory, so a test
// can put files where an unquoted expansion would glob against them. The
// default is a fresh empty directory rather than the package directory, so no
// test can accidentally depend on what happens to be checked in next to it.
func runApproveCasesIn(t *testing.T, dir string, cases ...csrCase) (int, string, []string) {
	t.Helper()
	bin := t.TempDir()
	approved := filepath.Join(bin, "approved.txt")

	var withUser, withoutUser, reqArms, userArms, userRawArms, usageArms, groupArms, nodeArms, invArms strings.Builder
	for _, c := range cases {
		signer := c.signer
		if signer == "" {
			signer = kubeletServingSigner
		}
		// The apiserver returns the columns it was ASKED for, so the stub does
		// too. That is what lets a test tell the two shapes apart: the requester
		// is only ever in the listing if the script put it there.
		fmt.Fprintf(&withUser, "%s\t%s\t%s\t%s\n", c.name, signer, c.user, c.conds)
		fmt.Fprintf(&withoutUser, "%s\t%s\t%s\n", c.name, signer, c.conds)
		if c.request != "" {
			fmt.Fprintf(&reqArms, "      %s) printf '%%s' %s ;;\n", c.name, shQuote(c.request))
		}
		if c.name != "" {
			// The stub answers the way the APISERVER would for the query it was
			// actually asked, not the way this branch happens to ask today.
			//
			// It used to return the %q form for anything mentioning
			// spec.username, which quietly baked the fix into the harness:
			// reverting csr_user to a plain jsonpath still got a quoted answer,
			// so every test kept passing for a script that no longer escapes
			// anything (found by mutating this). Two arms, and the raw one is
			// what a jsonpath read really returns.
			fmt.Fprintf(&userArms, "      %s) printf '%%s' %s ;;\n", c.name, shQuote(strconv.Quote(c.user)))
			fmt.Fprintf(&userRawArms, "      %s) printf '%%s' %s ;;\n", c.name, shQuote(c.user))
			use := c.usages
			if use == nil {
				use = []string{"digital signature", "key encipherment", "server auth"}
			}
			fmt.Fprintf(&usageArms, "      %s) printf '%%s' %s ;;\n", c.name,
				shQuote(strings.Join(use, "\n")+"\n"))
			// The apiserver answers the group query for every CSR it holds.
			// A requester outside system:nodes gets an empty answer, which is
			// what the field looks like when the authenticator never put it
			// there.
			ans := "yes\n"
			if c.notInNodeGroup {
				ans = ""
			}
			fmt.Fprintf(&groupArms, "      %s) printf '%%s' %s ;;\n", c.name, shQuote(ans))
		}
		if c.nodeName != "" {
			fmt.Fprintf(&nodeArms, "    %s) printf '%%s\\n' %s ;;\n", c.nodeName, shQuote(nodeAddressLines(c.addrs)))
			if !c.notInInv {
				known := c.inv
				if known == nil {
					known = c.addrs
				}
				invArms.WriteString(invArm(c.nodeName, known))
			}
		}
	}

	stub := "#!/bin/sh\n" +
		"case \"$1 $2\" in\n" +
		"  'get csr')\n" +
		"    if [ \"$3\" = '-o' ]; then\n" +
		"      case \"$4\" in\n" +
		"        *spec.username*) cat <<'LISTU'\n" + withUser.String() + "LISTU\n" +
		"        ;;\n" +
		"        *) cat <<'LIST'\n" + withoutUser.String() + "LIST\n" +
		"        ;;\n" +
		"      esac\n" +
		"    else\n" +
		"      case \"$5\" in\n" +
		"        *spec.usages*) case \"$3\" in\n" + usageArms.String() + "      esac ;;\n" +
		"        *%q*spec.username*) case \"$3\" in\n" + userArms.String() + "      esac ;;\n" +
		"        *spec.username*) case \"$3\" in\n" + userRawArms.String() + "      esac ;;\n" +
		"        *spec.groups*) case \"$3\" in\n" + groupArms.String() + "      esac ;;\n" +
		"        *) case \"$3\" in\n" + reqArms.String() + "      esac ;;\n" +
		"      esac\n" +
		"    fi ;;\n" +
		"  'get node') case \"$3\" in\n" + nodeArms.String() + "    esac ;;\n" +
		"  'certificate approve') echo \"$3\" >> " + approved + " ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	installGrepModel(t, bin)
	cmd := exec.Command("bash", "-c", approvalScriptWithStub(t, bin, kubeletCSRWaitDisabled, invAddrFunc(invArms.String())))
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running approval script: %v", err)
	}
	var got []string
	if b, rerr := os.ReadFile(approved); rerr == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if l != "" {
				got = append(got, l)
			}
		}
	}
	return code, string(out), got
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }

// shellFunc lifts ONE function definition out of the generated script so a test
// can drive it directly.
//
// Some guards cannot be reached from the outside. csr_user_plain refuses a
// value carrying a backslash, but under %q an escaped username never matches a
// node name anyway, so removing the refusal changes no end-to-end verdict and
// every black-box test keeps passing while the guard is dead (found by mutating
// it). The condition is the thing worth pinning, so it is exercised as itself.
func shellFunc(t *testing.T, script, name string) string {
	t.Helper()
	re := regexp.MustCompile(`(?ms)^` + regexp.QuoteMeta(name) + `\(\) \{\n.*?^\}$`)
	m := re.FindString(script)
	if m == "" {
		t.Fatalf("%s is no longer a shell function in the generated script, so the test "+
			"that pins its behaviour cannot run", name)
	}
	return m
}

// callShellFunc runs one lifted function with one argument, returning its stdout
// and its exit status.
func callShellFunc(t *testing.T, script, name, arg string) (string, int) {
	t.Helper()
	prog := shellFunc(t, script, name) + "\n" + name + " " + shQuote(arg) + "\n"
	cmd := exec.Command("sh", "-c", prog)
	out, err := cmd.Output()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), code
}

// csr_user_plain is the gate between "what the apiserver said the requester is"
// and the string this script then treats as a node identity. Everything after
// it -- the system:node: prefix test, NODE, and every allowlist built from NODE
// -- trusts that it returned something ordinary.
//
// It has to fail closed on two separate things, and NEITHER is observable from
// an end-to-end run, which is why they are asserted here:
//
//   - a quoted value carrying an ESCAPE, because the real username then holds a
//     newline, tab, quote or non-ASCII rune. On its own an escaped value simply
//     fails to match any node name, so dropping this arm looks harmless; it
//     stops looking harmless the moment the value reaches the shell unquoted,
//     where an embedded newline is a second line rather than four characters.
//   - a value that is not a quoted string AT ALL, which is what an unreadable
//     or absent username renders as. Accepting it would hand the caller a raw,
//     unescaped string through the door the %q rendering exists to close.
func TestTheRequesterGateFailsClosedOnAnythingUnusual(t *testing.T) {
	script := approveKubeletServingCSRsScript(kubeletCSRWaitDisabled,
		testInv(t, model.Node{Name: "worker-1", MgmtIP: "10.0.0.222"}))

	// The ordinary case: a %q rendering of a plain name comes back unwrapped.
	if got, code := callShellFunc(t, script, "csr_user_plain", strconv.Quote("system:node:worker-1")); code != 0 || got != "system:node:worker-1" {
		t.Fatalf("an ordinary requester was not accepted: %q exit %d", got, code)
	}

	for _, tc := range []struct{ label, in string }{
		{"escaped newline", strconv.Quote("system:node:worker-1\n")},
		{"escaped tab", strconv.Quote("system:node:worker-1\t")},
		{"escaped quote", strconv.Quote(`system:node:worker-1"`)},
		{"escaped backslash", strconv.Quote(`system:node:worker-1\`)},
		{"non-ASCII space", strconv.Quote("system:node:worker\u00a01")},
		{"not quoted at all", "system:node:worker-1"},
		{"empty", ""},
		{"opening quote only", `"system:node:worker-1`},
		{"closing quote only", `system:node:worker-1"`},
	} {
		t.Run(tc.label, func(t *testing.T) {
			got, code := callShellFunc(t, script, "csr_user_plain", tc.in)
			if code == 0 {
				t.Errorf("accepted %s (%q) and returned %q, so a value the %%q rendering "+
					"exists to catch is treated as a node identity", tc.label, tc.in, got)
			}
		})
	}

	// The OTHER half, and the one worth stating explicitly because it is a
	// boundary rather than a rule: %q escapes what Go calls non-printable, and
	// a printable non-ASCII letter, an ASCII space and a glob character are all
	// printable. They come back with no backslash and this gate passes them.
	//
	// That was checked against strconv.Quote rather than assumed -- an earlier
	// version of the comment above claimed %q caught "a non-ASCII rune", and it
	// does not: "wörker-1" survives unescaped. Pinning the real boundary here
	// keeps the comment honest.
	for _, tc := range []struct{ label, raw string }{
		{"printable non-ASCII", "system:node:wörker-1"},
		{"ascii space", "system:node:worker 1"},
		{"glob character", "system:node:worker*"},
	} {
		t.Run("passes the gate: "+tc.label, func(t *testing.T) {
			got, code := callShellFunc(t, script, "csr_user_plain", strconv.Quote(tc.raw))
			if code != 0 {
				t.Skipf("%s is now refused by the gate; that is a tightening, not a "+
					"regression, so move this case up into the refusal table", tc.label)
			}
			if got != tc.raw {
				t.Errorf("the gate altered the value it passed through: %q, want %q", got, tc.raw)
			}
		})
	}
}

// ...and the containment argument for the values the gate deliberately lets
// through. They are safe because every later use of $NODE is quoted, so nothing
// word-splits or globs; the name arrives at the allowlist intact and is refused
// there for naming no node the cluster knows.
//
// This is the assertion that would break if someone dropped the quotes around
// a "$NODE" expansion, which is the only thing making the gate's boundary safe.
func TestAnUnusualButPrintableRequesterNameIsStillNotApproved(t *testing.T) {
	for _, user := range []string{
		"system:node:wörker-1",
		"system:node:worker 1",
		"system:node:worker*",
	} {
		t.Run(user, func(t *testing.T) {
			c := nodeCSR(t, "csr-odd-print", "worker-1", "DNS:worker-1", "worker-1")
			c.user = user
			_, out, approved := runApproveCases(t, c)
			if len(approved) != 0 {
				t.Fatalf("approved a request from %q, which is not node worker-1's "+
					"identity: %v\n%s", user, approved, out)
			}
			if !strings.Contains(out, "csr-odd-print") {
				t.Errorf("the request was dropped without being reported:\n%s", out)
			}
		})
	}
}

// approvalScriptWithStub is the real approval script with its on-node PATH line
// rewritten to search stubBin first, so the stub kubectl is the one that runs.
//
// Without this the harness only appeared to work. onNodePATH exports a fixed
// PATH beginning /usr/local/bin and appends the inherited one, which is right
// on a node — sudo may hand the script almost no environment, and where kubectl
// is found should not depend on what the operator's shell was configured with.
// The consequence here is that a stub placed on PATH by a test is SHADOWED by
// any real kubectl sitting in one of those directories. A developer machine
// usually has none there, so the stub won and these tests passed; the CI runner
// ships kubectl in /usr/local/bin, so every one of them ran against the real
// binary, found no cluster, and failed on the listing.
//
// Putting stubBin in front is the smallest change that makes the harness test
// what it claims to. The rest of the line is left exactly as the script writes
// it, so the production ordering is still what the script carries.
func approvalScriptWithStub(t *testing.T, stubBin, waitFor, invAddr string) string {
	t.Helper()
	return approvalScriptWithStubSettling(t, stubBin, waitFor, invAddr, 0)
}

// approvalScriptWithStubSettling is the same rewrite for the settling variant,
// so a test can exercise the upgrade hook's repeated sweep.
func approvalScriptWithStubSettling(t *testing.T, stubBin, waitFor, invAddr string, settleSecs int) string {
	t.Helper()
	const prefix = "export PATH="
	script := approveKubeletServingCSRsScriptSettling(waitFor, invAddr, settleSecs)
	rest := strings.TrimPrefix(onNodePATH, prefix)
	if rest == onNodePATH {
		t.Fatalf("onNodePATH no longer begins %q, so the rewrite below would produce a PATH whose "+
			"first entry is not a directory at all; update this helper", prefix)
	}
	stubbed := strings.Replace(script, onNodePATH, prefix+`"`+stubBin+":"+rest+`"`, 1)
	if stubbed == script {
		t.Fatalf("the approval script no longer contains the onNodePATH line this helper rewrites, "+
			"so the stub kubectl in %s would be shadowed by a real one and the test would pass or "+
			"fail for reasons that have nothing to do with the script; update the helper", stubBin)
	}
	return stubbed
}

// nodeCSR is the ordinary case: worker-1 asking for its own certificate.
func nodeCSR(t *testing.T, csrName, node string, sans string, addrs ...string) csrCase {
	return csrCase{
		name: csrName, user: "system:node:" + node,
		request:  makeCSR(t, "system:node:"+node, sans),
		nodeName: node, addrs: addrs,
	}
}

// The control this exists for: a node's pending serving CSR must be approved,
// or the apiserver cannot reach that kubelet at all once 1.2.5 is on.
func TestPendingKubeletServingCSRIsApproved(t *testing.T) {
	code, out, approved := runApproveCases(t,
		nodeCSR(t, "csr-1", "worker-1", "DNS:worker-1,IP:10.0.0.222", "10.0.0.222", "worker-1"))

	if code != 0 {
		t.Fatalf("approval failed: %s", out)
	}
	if len(approved) != 1 || approved[0] != "csr-1" {
		t.Fatalf("the node's own valid request was not approved, so it has no serving certificate: %v\n%s", approved, out)
	}
}

// Approving the client signer the same way would let anything that can create a
// CSR mint a credential — an authentication bypass wearing a hardening badge.
func TestOnlyTheKubeletServingSignerIsApproved(t *testing.T) {
	client := nodeCSR(t, "csr-client", "worker-1", "DNS:worker-1", "worker-1")
	client.signer = "kubernetes.io/kube-apiserver-client"

	_, out, approved := runApproveCases(t, client,
		nodeCSR(t, "csr-kubelet", "worker-1", "DNS:worker-1", "worker-1"))

	for _, a := range approved {
		if a == "csr-client" {
			t.Error("a kube-apiserver-client CSR was approved; that mints a client credential, not a serving cert")
		}
	}
	if len(approved) != 1 || approved[0] != "csr-kubelet" {
		t.Errorf("expected only the kubelet-serving CSR, got %v\n%s", approved, out)
	}
}

// A serving CSR from something that is not a node is not a kubelet renewing its
// own certificate. It must be reported, not approved on ckpctl's authority.
func TestNonNodeRequesterIsNotApproved(t *testing.T) {
	code, out, approved := runApproveCases(t, csrCase{
		name: "csr-evil", user: "system:serviceaccount:default:builder",
		request: makeCSR(t, "system:node:worker-1", "DNS:worker-1"),
	})

	if len(approved) != 0 {
		t.Errorf("a kubelet-serving CSR from a non-node identity was approved: %v", approved)
	}
	if code != 0 {
		t.Errorf("an unexpected requester should be reported, not fail the deploy:\n%s", out)
	}
	if !strings.Contains(out, "not a node identity") {
		t.Errorf("the operator is not told the request was left pending:\n%s", out)
	}
}

// THE ONE THAT MATTERS MOST. spec.username says who submitted the request; the
// PKCS#10 body says what it asks for, and nothing tied the two together. A
// kubelet whose credential had been stolen could file a request naming another
// node and receive a CA-signed serving certificate for it — enough to
// impersonate that node's kubelet to the apiserver (Copilot review).
func TestRequestForAnotherNodeIsNotApproved(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-impersonate", user: "system:node:worker-1",
		// worker-1 asks for master-1's certificate.
		request:  makeCSR(t, "system:node:master-1", "DNS:master-1"),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("worker-1 was issued a serving certificate for master-1: %v\n%s", approved, out)
	}
	if !strings.Contains(out, "subject is") {
		t.Errorf("the mismatch is not reported to the operator:\n%s", out)
	}
}

// SANs are the other half: the subject can be correct while the request claims
// addresses the node does not have.
func TestRequestForAnUnregisteredAddressIsNotApproved(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-extra-san", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "DNS:worker-1,IP:10.9.9.9"),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a request naming an address the node does not have was approved: %v\n%s", approved, out)
	}
	if !strings.Contains(out, "10.9.9.9") {
		t.Errorf("the offending address is not named:\n%s", out)
	}
}

// Fail closed: a Node the apiserver cannot tell us about leaves nothing to
// validate the request against, so there is no basis on which to approve it.
func TestUnknownNodeLeavesTheRequestPending(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-ghost", user: "system:node:ghost",
		request: makeCSR(t, "system:node:ghost", "DNS:ghost"),
		// No nodeName, so `kubectl get node ghost` returns nothing.
	})

	if len(approved) != 0 {
		t.Errorf("a request was approved for a node with no registered addresses: %v", approved)
	}
	if !strings.Contains(out, "no registered addresses") {
		t.Errorf("the operator is not told why it was left pending:\n%s", out)
	}
}

// Already-approved CSRs carry a condition. Re-running must be a no-op, since
// this runs on every deploy, node add and upgrade.
func TestAlreadyApprovedCSRsAreLeftAlone(t *testing.T) {
	c := nodeCSR(t, "csr-old", "worker-1", "DNS:worker-1", "worker-1")
	c.conds = "Approved"

	_, out, approved := runApproveCases(t, c)
	if len(approved) != 0 {
		t.Errorf("an already-approved CSR was approved again: %v", approved)
	}
	if !strings.Contains(out, "approved: 0") {
		t.Errorf("the run should report nothing to do:\n%s", out)
	}
}

// A denied CSR was denied by a human. Re-approving it would silently overturn
// that decision on every subsequent deploy.
func TestDeniedCSRsAreNotReApproved(t *testing.T) {
	c := nodeCSR(t, "csr-denied", "worker-1", "DNS:worker-1", "worker-1")
	c.conds = "Denied"

	_, _, approved := runApproveCases(t, c)
	if len(approved) != 0 {
		t.Errorf("a CSR a human denied was re-approved: %v", approved)
	}
}

// Fail closed on a request that cannot be decoded, rather than approving
// something unread.
//
// The missing-openssl guard is the same shape but is not reachable from a unit
// test: the script exports its own PATH (onNodePATH) before anything else, so a
// test cannot take openssl away from it. It is asserted textually below instead,
// which is weaker and deliberately labelled as such.
func TestUndecodableRequestIsLeftPending(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-garbage", user: "system:node:worker-1",
		request:  base64.StdEncoding.EncodeToString([]byte("not a certificate request")),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a request that could not be decoded was approved: %v\n%s", approved, out)
	}
	if !strings.Contains(out, "could not be decoded") {
		t.Errorf("the operator is not told why:\n%s", out)
	}
}

// Weaker than the rest, and only because the script sets its own PATH: without
// openssl nothing can be validated, so nothing may be approved.
func TestMissingOpensslIsRefusedNotIgnored(t *testing.T) {
	script := approveKubeletServingCSRsScript(kubeletCSRWaitDisabled, testInv(t, model.Node{Name: "worker-1", MgmtIP: "10.0.0.222"}))
	if !strings.Contains(script, "command -v openssl") {
		t.Fatal("nothing checks that openssl is present before validation is attempted")
	}
	// It has to REFUSE, not warn: the approval loop must not be reachable.
	i := strings.Index(script, "command -v openssl")
	j := strings.Index(script[i:], "PENDING=")
	if j < 0 || !strings.Contains(script[i:i+j], "exit 1") {
		t.Error("a missing openssl does not stop the script before it starts approving")
	}
}

// A request with NO subject alternative names must be refused.
//
// The loop over SANs ran zero times, BADSAN stayed empty, and the CSR was
// approved — a certificate that can serve no endpoint at all, and one that is
// no longer pending, so the retry command has nothing to find and the node
// stays unreachable (Copilot review).
func TestRequestWithNoSANsIsNotApproved(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-nosan", user: "system:node:worker-1",
		// Correct subject, no subjectAltName extension at all.
		request:  makeCSR(t, "system:node:worker-1", ""),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a request with no SANs was approved: %v\n%s", approved, out)
	}
	if !strings.Contains(out, "no subject alternative names") {
		t.Errorf("the operator is not told why it was left pending:\n%s", out)
	}
}

// openssl prints an IPv6 SAN fully expanded and uppercase while Kubernetes
// registers the compressed lowercase form, so comparing the two as TEXT refuses
// a request that is perfectly valid. With the wait in place that refusal is not
// cosmetic: the node never gets a serving certificate and the deploy fails, on
// every IPv6 cluster (Copilot review).
func TestIPv6SANMatchesTheSameAddressWrittenTheShortWay(t *testing.T) {
	code, out, approved := runApproveCases(t,
		nodeCSR(t, "csr-v6", "worker-1", "DNS:worker-1,IP:fd00::1", "fd00::1", "worker-1"))

	if code != 0 {
		t.Fatalf("approval failed: %s", out)
	}
	if len(approved) != 1 {
		t.Fatalf("a valid IPv6 request was refused, so that node has no serving certificate: %v\n%s", approved, out)
	}
}

// The reverse spelling, in case the normalisation only works one way round: the
// Node carries the expanded form and the request the compressed one.
func TestIPv6NodeAddressMatchesAShortSANEitherWayRound(t *testing.T) {
	code, out, approved := runApproveCases(t,
		nodeCSR(t, "csr-v6b", "worker-1", "DNS:worker-1,IP:2001:db8::1",
			"2001:0DB8:0000:0000:0000:0000:0000:0001", "worker-1"))

	if code != 0 {
		t.Fatalf("approval failed: %s", out)
	}
	if len(approved) != 1 {
		t.Fatalf("the same address written two ways was treated as two addresses: %v\n%s", approved, out)
	}
}

// The normalisation must make two spellings of ONE address equal, not make
// different addresses equal. Without this, "compare them loosely" would pass
// the test above just as well.
func TestADifferentIPv6AddressIsStillRefused(t *testing.T) {
	_, out, approved := runApproveCases(t,
		nodeCSR(t, "csr-v6-wrong", "worker-1", "DNS:worker-1,IP:fd00::2", "fd00::1", "worker-1"))

	if len(approved) != 0 {
		t.Fatalf("a request for an IPv6 address the node does not have was approved: %v\n%s", approved, out)
	}
	if !strings.Contains(out, "csr-v6-wrong") {
		t.Errorf("the refusal does not name the request:\n%s", out)
	}
}

// A node may legitimately hold several addresses; each SAN is checked against
// the whole set, not against the first entry.
func TestADualStackNodeCanHaveBothOfItsAddresses(t *testing.T) {
	code, out, approved := runApproveCases(t,
		nodeCSR(t, "csr-dual", "worker-1", "DNS:worker-1,IP:10.0.0.5,IP:fd00::1",
			"10.0.0.5", "fd00::1", "worker-1"))

	if code != 0 {
		t.Fatalf("approval failed: %s", out)
	}
	if len(approved) != 1 {
		t.Fatalf("a dual-stack node's own request was refused: %v\n%s", approved, out)
	}
}

// Stripping the DNS: and IP Address: prefixes pooled names and addresses, so a
// certificate could claim a DNS name that is really the node's IP and pass
// (Copilot review). The types are Kubernetes' own, not inferred here.
func TestADNSSANNamingTheNodesAddressIsNotApproved(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-dns-as-ip", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "DNS:10.0.0.222"),
		nodeName: "worker-1",
		addrs:    []string{"InternalIP=10.0.0.222", "Hostname=worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a DNS name matching only an IP entry was approved: %v\n%s", approved, out)
	}
}

// The same separation the other way round: an address entry is not satisfied by
// a name that happens to read like one.
func TestAnIPSANNamingAHostnameEntryIsNotApproved(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-ip-as-dns", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "IP:10.0.0.222"),
		nodeName: "worker-1",
		addrs:    []string{"Hostname=10.0.0.222"},
	})

	if len(approved) != 0 {
		t.Fatalf("an IP SAN matching only a Hostname entry was approved: %v\n%s", approved, out)
	}
}

// ExternalIP is an address type too; only Hostname, InternalDNS and ExternalDNS
// are names.
func TestAnExternalIPIsAnAddressTheNodeMayClaim(t *testing.T) {
	code, out, approved := runApproveCases(t, csrCase{
		name: "csr-ext", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "IP:203.0.113.7"),
		nodeName: "worker-1",
		addrs:    []string{"Hostname=worker-1", "ExternalIP=203.0.113.7"},
	})

	if code != 0 {
		t.Fatalf("approval failed: %s", out)
	}
	if len(approved) != 1 {
		t.Fatalf("a node's registered ExternalIP was treated as unregistered: %v\n%s", approved, out)
	}
}

// DNS names are case-insensitive, so refusing on case alone would refuse a
// valid request for exactly the reason the IPv6 comparison did.
func TestADNSSANMatchesTheNodeNameWhateverItsCase(t *testing.T) {
	code, out, approved := runApproveCases(t,
		nodeCSR(t, "csr-case", "worker-1", "DNS:WORKER-1", "worker-1"))

	if code != 0 {
		t.Fatalf("approval failed: %s", out)
	}
	if len(approved) != 1 {
		t.Fatalf("a DNS SAN differing only in case was refused: %v\n%s", approved, out)
	}
}

// Anything that is neither a name nor an address has no business in a kubelet
// serving certificate, and must not be waved through just because it does not
// look like an address the node lacks.
func TestASANOfAnUnexpectedTypeIsNotApproved(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-email", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "DNS:worker-1,email:root@example.com"),
		nodeName: "worker-1", addrs: []string{"worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a request carrying an email SAN was approved: %v\n%s", approved, out)
	}
}

// An address the normaliser cannot parse must be left as it is, never
// "repaired" into one it can. `fd00:0:0:0:0:0:0:1::` is not a valid address —
// treating the trailing :: as zero more groups would make it compare equal to
// fd00::1 and hand that node's certificate to a request naming garbage.
func TestAnUnparseableNodeAddressIsNotRepairedIntoAMatch(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-garbled", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "IP:fd00::1"),
		nodeName: "worker-1",
		addrs:    []string{"InternalIP=fd00:0:0:0:0:0:0:1::"},
	})

	if len(approved) != 0 {
		t.Fatalf("a malformed node address was normalised into a match: %v\n%s", approved, out)
	}
}

// The same principle for an EMPTY group: padding "" out to 0000 would turn
// fd00:::1 into fd00::1. A group that is not hex is not a group.
func TestAnEmptyAddressGroupIsNotPaddedIntoAMatch(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-empty-group", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "IP:fd00::1"),
		nodeName: "worker-1",
		addrs:    []string{"InternalIP=fd00:::1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a malformed node address was padded into a match: %v\n%s", approved, out)
	}
}

// Kubernetes normally registers the node's own name as a Hostname address, but
// nothing guarantees it — a cloud provider may report addresses only. The name
// the request was made under is acceptable on its own account.
func TestTheNodesOwnNameIsAcceptableWithoutAHostnameEntry(t *testing.T) {
	code, out, approved := runApproveCases(t, csrCase{
		name: "csr-noname", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "DNS:worker-1"),
		nodeName: "worker-1",
		addrs:    []string{"InternalIP=10.0.0.222"},
	})

	if code != 0 {
		t.Fatalf("approval failed: %s", out)
	}
	if len(approved) != 1 {
		t.Fatalf("a node asking for its own name was refused: %v\n%s", approved, out)
	}
}

// The comparison is whole-line. A prefix of a registered address is a DIFFERENT
// address, and 10.0.0.22 is a prefix of 10.0.0.222.
func TestAnAddressThatIsMerelyAPrefixIsNotApproved(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-prefix-ip", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "IP:10.0.0.22"),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("an address that is only a prefix of a registered one was approved: %v\n%s", approved, out)
	}
}

// And the same for names: worker is not worker-1.
func TestANameThatIsMerelyAPrefixIsNotApproved(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-prefix-dns", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "DNS:worker"),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a name that is only a prefix of the node's was approved: %v\n%s", approved, out)
	}
}

// The failure this exists for: every test in this file passed locally and ALL
// of them failed in CI, on "could not list certificate signing requests".
//
// onNodePATH searches /usr/local/bin before the PATH it inherits, so a stub
// kubectl placed on PATH by a test is shadowed by any real kubectl installed
// there. A developer machine typically keeps kubectl somewhere else, so the
// stub won and the tests looked fine; the GitHub runner image ships kubectl in
// /usr/local/bin, so the script ran the real binary, found no cluster to talk
// to, and failed on the listing before reaching anything under test.
//
// This stands up that machine — a kubectl in the directory the script searches
// first — and pins both halves: that the unrewritten script really is shadowed,
// so the reproduction cannot quietly stop reproducing, and that the harness is
// not.
func TestTheStubKubectlIsNotShadowedByARealKubectl(t *testing.T) {
	bin, system := t.TempDir(), t.TempDir()
	// What the runner's kubectl does when there is no cluster to talk to.
	if err := os.WriteFile(filepath.Join(system, "kubectl"), []byte(
		"#!/bin/sh\necho 'The connection to the server localhost:8080 was refused' >&2\nexit 1\n"),
		0o755); err != nil {
		t.Fatal(err)
	}
	// The stub answers the listing with no pending requests, which is enough to
	// tell the two apart: reaching it at all means it was not shadowed.
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	run := func(script string) string {
		// Stand the fake system directory where the runner's kubectl lives.
		script = strings.Replace(script, "/usr/local/bin", system, 1)
		cmd := exec.Command("bash", "-c", script)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, _ := cmd.CombinedOutput()
		return string(out)
	}

	const listingFailed = "could not list certificate signing requests"
	if got := run(approveKubeletServingCSRsScript(kubeletCSRWaitDisabled, testInv(t, model.Node{Name: "worker-1", MgmtIP: "10.0.0.222"}))); !strings.Contains(got, listingFailed) {
		t.Fatalf("a kubectl in the first directory the script searches did not shadow the stub, "+
			"so this no longer reproduces what broke CI and proves nothing about the harness:\n%s", got)
	}
	if got := run(approvalScriptWithStub(t, bin, kubeletCSRWaitDisabled, testInv(t, model.Node{Name: "worker-1", MgmtIP: "10.0.0.222"}))); strings.Contains(got, listingFailed) {
		t.Errorf("the harness stub is still shadowed by a real kubectl, which is the CI failure:\n%s", got)
	}
}

// installGrepModel puts a grep in bin that models the one GNU behaviour these
// scripts have to survive: an argument beginning with a dash is an OPTION until
// -- says otherwise, and --help/--version are answered and exit 0.
//
// This is not decoration. The script runs on nodes, where grep is GNU; a
// developer machine's BSD grep rejects the same input with exit 2 and so fails
// closed, which is why an option reaching grep as a pattern could never show up
// locally. Everything else is handed to the real grep, so only the difference
// that matters is simulated.
func installGrepModel(t *testing.T, bin string) {
	t.Helper()
	real, err := exec.LookPath("grep")
	if err != nil {
		t.Fatalf("no grep to hand the modelled calls on to: %v", err)
	}
	model := "#!/bin/sh\n" +
		"for a in \"$@\"; do\n" +
		"  case \"$a\" in\n" +
		"    --) break ;;\n" +
		"    --help|--version) exit 0 ;;\n" +
		"  esac\n" +
		"done\n" +
		"exec " + real + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "grep"), []byte(model), 0o755); err != nil {
		t.Fatal(err)
	}
}

// Before trusting the test below, check the model reproduces the hazard at all:
// a dash-leading pattern must be read as an option, and -- must stop that.
// Verified against GNU grep 3.12, where `grep -qxF --help` prints its usage and
// exits 0 while `grep -qxF -- --help` exits 1.
func TestTheModelledGrepReadsALeadingDashAsAnOption(t *testing.T) {
	bin := t.TempDir()
	installGrepModel(t, bin)

	run := func(args ...string) int {
		cmd := exec.Command(filepath.Join(bin, "grep"), args...)
		cmd.Stdin = strings.NewReader("worker-1\n")
		cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
		var ee *exec.ExitError
		if err := cmd.Run(); errors.As(err, &ee) {
			return ee.ExitCode()
		} else if err != nil {
			t.Fatalf("running the modelled grep: %v", err)
		}
		return 0
	}

	if got := run("-qxF", "--help"); got != 0 {
		t.Fatalf("the model does not read --help as an option (exit %d), so the test below "+
			"would pass on a grep that never had the problem", got)
	}
	if got := run("-qxF", "--", "--help"); got == 0 {
		t.Fatalf("the model matched --help as DATA against a line that is not it (exit %d), "+
			"so it cannot tell the fix from the bug", got)
	}
	if got := run("-qxF", "--", "worker-1"); got != 0 {
		t.Errorf("the model failed to hand an ordinary pattern on to the real grep (exit %d)", got)
	}
}

// The hole this closes: every SAN is compared with `grep -qxF "$want"`, and a
// SAN is whatever the requester put in the PKCS#10 body. GNU grep reads a
// leading dash as an option, so DNS:--help made grep print its usage and exit
// 0 — which this code reads as "that name is registered for the node".
//
// The approver's whole claim is that it signs nothing but endpoints Kubernetes
// has registered, and this let a name it has never heard of through that check
// and into a certificate carrying the cluster CA's signature (Copilot review).
func TestASANCannotSmuggleItselfPastTheCheckAsAGrepOption(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-optlike", user: "system:node:worker-1",
		// The IP is genuinely registered, so the request fails only on the SAN
		// that is trying to be an option rather than for some unrelated reason.
		request:  makeCSR(t, "system:node:worker-1", "DNS:--help,IP:10.0.0.222"),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a request for a name the node does not own was approved because the name "+
			"was read as a grep option: %v\n%s", approved, out)
	}
	if !strings.Contains(out, "--help") {
		t.Errorf("the operator is not told which SAN the request was refused for:\n%s", out)
	}
}

// The subject guards used to be substring tests, so a subject that merely
// CONTAINED the expected text satisfied them. worker-1 could ask for
// CN=system:node:worker-1.evil,O=system:nodes-evil and be handed a CA-signed
// certificate whose subject names neither this node nor the node group. The
// SANs here are ones worker-1 really owns, so only the subject check can
// refuse this request (Copilot review).
func TestASubjectThatMerelyContainsTheNodeIdentityIsNotApproved(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-subject-suffix", user: "system:node:worker-1",
		request: makeCSRWithSubject(t,
			"/O=system:nodes-evil/CN=system:node:worker-1.evil", "DNS:worker-1"),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a subject naming neither the node nor the node group was signed: %v\n%s", approved, out)
	}
	if !strings.Contains(out, "not [CN=system:node:worker-1,O=system:nodes]") {
		t.Errorf("the operator is not told which subject was required:\n%s", out)
	}
}

// The organization is the half that is easiest to lose sight of: the CN can be
// exactly right while the group is not the one the kubelet serving signer
// requires. Upstream's ValidateKubeletServingCSR insists Subject.Organization
// equals ["system:nodes"], so a request carrying anything else is not a kubelet
// serving request at all.
func TestACorrectCommonNameInTheWrongGroupIsNotApproved(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-wrong-org", user: "system:node:worker-1",
		request: makeCSRWithSubject(t,
			"/O=system:nodes-evil/CN=system:node:worker-1", "DNS:worker-1"),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a request outside the system:nodes group was signed: %v\n%s", approved, out)
	}
	if !strings.Contains(out, "subject is") {
		t.Errorf("the group mismatch is not reported to the operator:\n%s", out)
	}
}

// The SAN list used to be iterated as `for san in $SANS`, which word-splits.
// The sed above the loop rewrites "IP Address:" to "ip:" precisely BECAUSE of
// that splitting — so the splitting was known about, and only the one case
// anybody had noticed was worked around.
//
// Any other SAN carrying a space still split. A dNSName whose literal value is
// `worker-1 dns:worker-1` renders as `dns:worker-1 dns:worker-1` once the
// prefix is lowercased, and that splits into two tokens which are each a
// perfectly good registered name — so every fragment passed and the request was
// approved, although the name it actually asks for is registered nowhere.
func TestASANContainingASpaceIsNotSplitIntoTwoValidOnes(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-split-san", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "DNS:worker-1 dns:worker-1"),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a SAN that is registered nowhere was approved by being split into "+
			"fragments that are: %v\n%s", approved, out)
	}
	if !strings.Contains(out, "not registered for node worker-1") {
		t.Errorf("the operator is not told the request was refused for its SANs:\n%s", out)
	}
}

// The other half of the same defect: an unquoted expansion is glob-expanded as
// well as word-split, so a SAN of `DNS:*` was matched against the filenames in
// whatever directory the script happened to run from. A file named for a
// registered address turned the wildcard into that address, and the request was
// approved. Reading the list a line at a time removes the expansion entirely.
func TestASANIsNotGlobbedAgainstTheWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	// A decoy named exactly as the loop's own token for a registered address.
	if err := os.WriteFile(filepath.Join(dir, "dns:worker-1"), []byte("decoy"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, out, approved := runApproveCasesIn(t, dir, csrCase{
		name: "csr-glob-san", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "DNS:*"),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a wildcard SAN was approved by expanding against a filename on the "+
			"control-plane node: %v\n%s", approved, out)
	}
	if !strings.Contains(out, "not registered for node worker-1") {
		t.Errorf("the operator is not told the request was refused for its SANs:\n%s", out)
	}
}

// makeCSRWithRawDNSNames builds the request in Go rather than by shelling out
// to openssl, because the input these next tests need CANNOT be produced by the
// openssl CLI at all: `-addext subjectAltName=...` splits its argument on the
// comma before encoding, and neither quoting the value nor backslash-escaping
// the comma suppresses that. Both spellings were tried; both encode TWO
// dNSNames (30 15 82 08 "worker-1" 82 09 "evil-node"), which is the opposite of
// what has to be tested.
//
// Go's x509 marshals whatever string it is handed — a comma is valid IA5 — so
// this produces ONE dNSName of 23 bytes (30 19 82 17 "worker-1, DNS:evil-node").
// That is not an exotic construction: a kubelet builds its own CSR with this
// same library, so anything reachable from here is reachable from a real
// requester.
func makeCSRWithRawDNSNames(t *testing.T, cn string, dns []string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn, Organization: []string{"system:nodes"}},
		DNSNames: dns,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// The SAN list is read from openssl's DISPLAY rendering, and that rendering is
// ambiguous: entries are joined with ", " and a ", " occurring INSIDE a value is
// not escaped. So one dNSName whose literal value is `worker-1, DNS:evil-node`
// and two dNSNames `worker-1` + `evil-node` render as the same bytes, and
// splitting on the comma cannot tell them apart. Verified at the DER level
// rather than assumed — the two encodings differ (one 23-byte entry vs. two
// entries) and both display as `DNS:worker-1, DNS:evil-node`.
//
// That ambiguity is real and is documented as a known limit in the script. What
// this test pins is the reason it is not a privilege escalation, because that
// is the part a future edit could quietly break: $NODE comes from the
// AUTHENTICATED username, and every allowlist is built from that node's own
// Node object and its own inventory entry. A fragment can therefore only ever
// re-state a name this node ALREADY owns. The moment a fragment names anything
// else — which is the whole point of crafting the value — it is checked against
// worker-1's allowlist like any other name, and refused.
func TestASANCannotBeSplitIntoAnotherNodesName(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-smuggle-san", user: "system:node:worker-1",
		request:  makeCSRWithRawDNSNames(t, "system:node:worker-1", []string{"worker-1, DNS:evil-node"}),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a crafted dNSName was split into a fragment naming ANOTHER node and "+
			"approved for worker-1: %v\n%s", approved, out)
	}
	if !strings.Contains(out, "not registered for node worker-1") {
		t.Errorf("the operator is not told the request was refused for its SANs:\n%s", out)
	}
	if !strings.Contains(out, "evil-node") {
		t.Errorf("the refusal does not name the fragment that caused it, so an operator "+
			"cannot see what was actually asked for:\n%s", out)
	}
}

// The other half of the same argument, and the honest half: when the crafted
// value re-states only names the node already owns, every fragment passes and
// the request IS approved. This test exists to pin that as a DELIBERATE,
// understood outcome rather than leaving the limit described only in a comment.
//
// What the requester gained by doing it is nothing. The signed certificate
// carries the literal dNSName `worker-1, DNS:worker-1`, which is not a hostname
// any TLS client will ever match — the apiserver dialling this kubelet compares
// against `worker-1`. So the reward for the craft is a broken certificate for
// its own node, which is self-inflicted, and NOT another node's identity.
//
// If this test ever starts failing because the request is refused, that is an
// IMPROVEMENT (the structural PKCS#10 parse landed) and the assertion should be
// inverted rather than the change reverted.
func TestACraftedSANCanOnlyEverRestateThisNodesOwnNames(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-selfharm-san", user: "system:node:worker-1",
		request:  makeCSRWithRawDNSNames(t, "system:node:worker-1", []string{"worker-1, DNS:worker-1"}),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
	})

	if len(approved) != 1 {
		// The skip is deliberately NARROW. A loose one hid a real failure while
		// this test was being written: the request was rejected as undecodable
		// and the skip reported it as "the structural parse landed". Only a
		// refusal that is actually ABOUT the SANs may be treated that way;
		// anything else is this test being broken and must fail.
		if !strings.Contains(out, "not registered for node worker-1") {
			t.Fatalf("the crafted request was not approved and not refused for its SANs "+
				"either, so this test is no longer exercising the split at all: %v\n%s",
				approved, out)
		}
		t.Skipf("the display-level split no longer approves a self-referential crafted "+
			"SAN, which means the structural parse landed; invert this assertion: %v\n%s",
			approved, out)
	}
	// The point of the whole exercise: it bought worker-1 a worker-1 name.
	if strings.Contains(out, "evil") {
		t.Errorf("a name outside this node's own allowlist reached the approval:\n%s", out)
	}
}

// Every column the listing carries is validated by the apiserver before it is
// stored, EXCEPT the requester: spec.username is whatever string the
// authenticator produced, and an x509 CN or an OIDC claim can hold a newline.
//
// So a requester could print a second, entirely fabricated row. Here the
// attacker's own request carries a username that closes its row and opens
// another one naming csr-forged as a request from system:node:worker-1. The
// script then validated and approved csr-forged against worker-1 — a
// CA-signed serving certificate for a node the attacker does not own, which is
// exactly what the requester check exists to prevent.
//
// The requester is read one object at a time now, where it is a whole value.
func TestARequesterCannotForgeASecondRowInTheListing(t *testing.T) {
	forged := "system:node:nobody\ncsr-forged\t" + kubeletServingSigner + "\tsystem:node:worker-1"

	_, out, approved := runApproveCases(t,
		csrCase{name: "csr-attacker", user: forged},
		csrCase{
			// Its REAL requester is not a node at all. It is only ever
			// mistaken for worker-1's through the row forged above.
			name: "csr-forged", user: "system:serviceaccount:default:attacker",
			request:  makeCSR(t, "system:node:worker-1", "DNS:worker-1"),
			nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
		},
	)

	if len(approved) != 0 {
		t.Fatalf("a request was approved for a node whose identity was forged into the "+
			"listing by a requester string: %v\n%s", approved, out)
	}
	if !strings.Contains(out, "not a node identity") {
		t.Errorf("the request's real requester was never reported:\n%s", out)
	}
}

// The allowlist cannot come from the Node object, because the requester writes
// it. A system:node:<name> credential may update its own Node, and
// status.addresses is the field the kubelet is meant to report, so
// NodeRestriction does not police it: the upstream admission plugin restricts
// labels, taints, configSource and ownerReferences and never mentions
// addresses at all.
//
// So the attack this whole approver exists to stop was still open. With a
// stolen kubelet credential, add the endpoint you want to your own Node's
// status, then ask for a certificate naming it: every check here agreed,
// because both sides of the comparison were yours. What comes back is signed
// by the cluster CA.
func TestAnAddressTheNodeWroteIntoItsOwnStatusIsNotEnough(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-selfclaim", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "IP:203.0.113.9"),
		nodeName: "worker-1",
		// What the node put in its own status.
		addrs: []string{"InternalIP=10.0.0.222", "ExternalIP=203.0.113.9"},
		// What the operator actually gave it.
		inv: []string{"InternalIP=10.0.0.222"},
	})

	if len(approved) != 0 {
		t.Fatalf("an address the node added to its own status was treated as one it owns: %v\n%s", approved, out)
	}
}

// The same through a name, which is the more useful half of the attack: a
// certificate for a name is a certificate for whatever that name resolves to.
func TestANameTheNodeWroteIntoItsOwnStatusIsNotEnough(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-selfname", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "DNS:kubernetes.default.svc"),
		nodeName: "worker-1",
		addrs:    []string{"Hostname=worker-1", "ExternalDNS=kubernetes.default.svc"},
		inv:      []string{"Hostname=worker-1"},
	})

	if len(approved) != 0 {
		t.Fatalf("a name the node added to its own status was treated as one it owns: %v\n%s", approved, out)
	}
}

// A node ckpctl does not know about has no operator-written list of endpoints,
// and the Node object is not a substitute for one. Refuse and say so: the
// request stays pending and is named in the report, which is something an
// operator can act on.
func TestANodeMissingFromTheInventoryIsNotApproved(t *testing.T) {
	_, out, approved := runApproveCases(t, csrCase{
		name: "csr-unknown", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "DNS:worker-1"),
		nodeName: "worker-1",
		addrs:    []string{"Hostname=worker-1", "InternalIP=10.0.0.222"},
		notInInv: true,
	})

	if len(approved) != 0 {
		t.Fatalf("a node that is not in the inventory was approved anyway: %v\n%s", approved, out)
	}
	if !strings.Contains(out, "not in the ckpctl inventory") {
		t.Errorf("the refusal does not tell the operator the node is missing from the inventory:\n%s", out)
	}
}

// The inventory these tests write has to be the same shape ckpctl writes, or
// they are exercising a format the script will never actually be given. The
// harness renders its own because a test needs to be able to state an address
// the real renderer would reject — see invAddrLines — so the two are pinned
// together here instead.
func TestTheInventoryTheHarnessBuildsMatchesTheOneCkpctlWrites(t *testing.T) {
	got := invAddrFunc(invArm("worker-1", []string{"InternalIP=10.0.0.222", "InternalIP=10.1.0.4"}))
	want := testInv(t, model.Node{Name: "worker-1", MgmtIP: "10.0.0.222", NodeIP: "10.1.0.4"})

	if got != want {
		t.Errorf("the harness inventory and ckpctl's have drifted apart:\nharness:\n%s\nckpctl:\n%s", got, want)
	}
}

// Addresses are passed through unchanged so that BOTH sides are canonicalised
// by the script's own norm_ip. Canonicalising in Go would compare two spellings
// of one address: norm_ip pads IPv6 out to full groups and net.IP.String
// compresses it, so a node whose address is written ::1 in one place and
// 0000:...:0001 in the other would have its own request refused.
func TestTheInventoryKeepsAddressesAsTheyWereWritten(t *testing.T) {
	got := testInv(t, model.Node{Name: "worker-1", MgmtIP: "FD00:0:0:0:0:0:0:1"})

	if !strings.Contains(got, "ip=FD00:0:0:0:0:0:0:1") {
		t.Errorf("the inventory rewrote the address instead of leaving it for norm_ip:\n%s", got)
	}
}

// Refuse rather than skip, for the same reason kubeletCSRWaitList does: a node
// quietly missing from the allowlist is a node whose certificates stop being
// approved, and the operator would meet that as an unreachable kubelet rather
// than as an error.
func TestAnInventoryCkpctlCannotWriteIsRefusedNotSkipped(t *testing.T) {
	for _, tc := range []struct {
		what string
		node model.Node
	}{
		{"a name the script cannot carry", model.Node{Name: "worker 1; rm -rf /", MgmtIP: "10.0.0.222"}},
		{"an address that is not one", model.Node{Name: "worker-1", MgmtIP: "10.0.0.999"}},
		{"an address that is a name", model.Node{Name: "worker-1", NodeIP: "worker-1.lab"}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			if _, err := kubeletSANAllowlist([]model.Node{tc.node}); err == nil {
				t.Errorf("%s was accepted into the allowlist", tc.what)
			}
		})
	}
}

// A username shaped like a node is not a node.
//
// `system:node:<name>` is a naming convention. The privilege that goes with it
// is membership of the system:nodes group, and the two come apart: a principal
// authenticated by an OIDC or webhook authenticator, or holding a client
// certificate with CN=system:node:worker-1 and no O, presents exactly that
// username while belonging to no node group at all. It would then pass every
// remaining check in this script, because every one of them is derived from the
// name — the subject it asks for, the node it names, the addresses that node
// owns — and walk away with a CA-signed serving certificate for a node it is
// not (Copilot review).
//
// Upstream tests the membership rather than the name: kube-controller-manager's
// csrapproving recognisers raise a SubjectAccessReview carrying spec.groups
// against a subresource default RBAC grants to system:nodes. spec.groups is
// "populated by the API server on creation and immutable", exactly as
// spec.username is, so it is the same quality of evidence.
func TestARequesterOutsideTheNodeGroupIsNotApproved(t *testing.T) {
	code, out, approved := runApproveCases(t, csrCase{
		// Everything here is otherwise correct: the right name, its own
		// subject, an address the node really owns.
		name: "csr-nogroup", user: "system:node:worker-1",
		request:  makeCSR(t, "system:node:worker-1", "DNS:worker-1,IP:10.0.0.222"),
		nodeName: "worker-1", addrs: []string{"10.0.0.222", "worker-1"},
		notInNodeGroup: true,
	})

	if len(approved) != 0 {
		t.Errorf("a request from a principal merely NAMED like a node was approved: %v", approved)
	}
	if code != 0 {
		t.Errorf("an unexpected requester should be reported, not fail the deploy:\n%s", out)
	}
	if !strings.Contains(out, "not in the system:nodes group") {
		t.Errorf("the operator is not told why the request was left pending:\n%s", out)
	}
}

// The group answer must be a whole-value comparison, not a line match.
//
// Groups are whatever strings the authenticator produced, and unlike every
// field in the CSR listing they are a LIST, so printing them for the shell to
// match needs a separator a group is free to contain. A group named
// "system:nodes\nevil" printed one per line yields a line reading exactly
// "system:nodes". The comparison is done inside kubectl by go-template for that
// reason, and this pins it: the script must never ask for the group list itself.
func TestTheNodeGroupIsComparedInsideKubectl(t *testing.T) {
	script := approveKubeletServingCSRsScript(kubeletCSRWaitDisabled,
		testInv(t, model.Node{Name: "worker-1", MgmtIP: "10.0.0.222"}))

	// One contiguous string, flag included. Asserting on the template body
	// alone was not enough: swapping `-o go-template=` for `-o jsonpath=`
	// leaves the body untouched, so the check passed for a command that no
	// longer compares anything (found by mutating this).
	const query = `-o go-template='{{range .spec.groups}}{{if eq . "system:nodes"}}yes`
	if !strings.Contains(script, query) {
		t.Error("the system:nodes membership is no longer decided by a whole-value comparison " +
			"inside kubectl, so a group carrying a newline can forge one")
	}
	// jsonpath cannot compare, so reaching .spec.groups through it means the
	// list is being printed and matched here — the shape this avoids. Scoped to
	// ONE expression: the script asks for spec.username through jsonpath quite
	// legitimately, so a plain "contains jsonpath= and contains spec.groups"
	// pair is true of the correct script too (it was, and this test failed on
	// unmutated source until it was written this way).
	if jsonpathGroups.MatchString(script) {
		t.Error("the group list is printed for the shell to match, which a group value can split")
	}
}

var jsonpathGroups = regexp.MustCompile(`jsonpath='[^']*spec\.groups`)

// spec.usages says what the signed certificate may DO, it is chosen entirely by
// the requester, and nothing here looked at it (Copilot review).
//
// The sets are upstream's, from ValidateKubeletServingCSR in
// pkg/apis/certificates/helpers.go: exactly {digital signature, key
// encipherment, server auth}, or that set without key encipherment for a key
// that cannot do it. Anything else is refused by the signer anyway -- but by
// then this has already stamped an Approved condition on the request, so the
// next sweep passes over it as handled and the node is left with no serving
// certificate and nothing pending for the operator to see.
func TestACSRAskingForUsagesAKubeletDoesNotNeedIsNotApproved(t *testing.T) {
	for _, tc := range []struct {
		name   string
		usages []string
	}{
		{"cert-sign", []string{"digital signature", "key encipherment", "server auth", "cert sign"}},
		{"client-auth", []string{"digital signature", "key encipherment", "client auth", "server auth"}},
		{"only-client-auth", []string{"digital signature", "key encipherment", "client auth"}},
		{"missing-server-auth", []string{"digital signature", "key encipherment"}},
		{"empty", []string{}},
		{"any", []string{"any"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := nodeCSR(t, "csr-usage", "worker-1", "DNS:worker-1", "worker-1")
			c.usages = tc.usages
			if tc.usages != nil && len(tc.usages) == 0 {
				c.usages = []string{}
			}
			_, out, approved := runApproveCases(t, c)
			if len(approved) != 0 {
				t.Fatalf("approved a request for usages %v; the certificate it produces is not "+
					"a kubelet serving certificate: %v\n%s", tc.usages, approved, out)
			}
			if !strings.Contains(out, "key usages") {
				t.Errorf("the refusal does not say the usages were the problem, so an operator "+
					"cannot act on it:\n%s", out)
			}
		})
	}
}

// The other half: the two sets upstream accepts must both be approved, or a
// node with a key that cannot do key encipherment never gets a certificate.
func TestBothUsageSetsUpstreamAcceptsAreApproved(t *testing.T) {
	for _, use := range [][]string{
		{"digital signature", "key encipherment", "server auth"},
		{"digital signature", "server auth"},
	} {
		c := nodeCSR(t, "csr-ok", "worker-1", "DNS:worker-1", "worker-1")
		c.usages = use
		code, out, approved := runApproveCases(t, c)
		if code != 0 || len(approved) != 1 {
			t.Fatalf("refused %v, which upstream accepts, so that node has no serving "+
				"certificate: %v\n%s", use, approved, out)
		}
	}
	// Order is the requester's choice and means nothing; the set is what counts.
	c := nodeCSR(t, "csr-order", "worker-1", "DNS:worker-1", "worker-1")
	c.usages = []string{"server auth", "digital signature", "key encipherment"}
	if _, out, approved := runApproveCases(t, c); len(approved) != 1 {
		t.Fatalf("the same set written in another order was refused: %v\n%s", approved, out)
	}
}

// $( ) strips every trailing newline, so a requester authenticating as
// "system:node:worker-1\n" read back here as "system:node:worker-1" and was
// treated as that node (Copilot review). The username is now read through
// go-template's %q, where the two differ, and anything carrying an escape at
// all is refused rather than guessed at.
func TestARequesterWhoseNameIsNotPlainIsNotApproved(t *testing.T) {
	for _, tc := range []struct{ label, user string }{
		{"trailing newline", "system:node:worker-1\n"},
		{"leading newline", "\nsystem:node:worker-1"},
		{"embedded newline", "system:node:worker-1\nsystem:node:worker-2"},
		{"tab", "system:node:worker-1\t"},
		{"quote", "system:node:worker-1\""},
		{"backslash", "system:node:worker-1\\"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			c := nodeCSR(t, "csr-odd", "worker-1", "DNS:worker-1", "worker-1")
			c.user = tc.user
			_, out, approved := runApproveCases(t, c)
			if len(approved) != 0 {
				t.Fatalf("approved a request from %q, which is not the identity of node "+
					"worker-1: %v\n%s", tc.user, approved, out)
			}
			if !strings.Contains(out, "csr-odd") {
				t.Errorf("the request was dropped without being reported:\n%s", out)
			}
		})
	}

	// And the ordinary name still works, so the guard is not simply refusing
	// everything.
	ok := nodeCSR(t, "csr-plain", "worker-1", "DNS:worker-1", "worker-1")
	if code, out, approved := runApproveCases(t, ok); code != 0 || len(approved) != 1 {
		t.Fatalf("an ordinary requester was refused: %v\n%s", approved, out)
	}
}
