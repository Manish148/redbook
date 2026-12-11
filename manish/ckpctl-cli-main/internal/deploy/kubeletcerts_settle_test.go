package deploy

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The upgrade hook runs this sweep straight after rolling the nodes, and a
// kubelet the roll restarted files its serving request on its own schedule. A
// single sweep therefore races it: the request lands a moment later, nothing
// looks again, and the upgrade is recorded complete with that node unreachable
// for logs and exec on a cluster whose apiserver verifies kubelet certificates
// (Copilot review).
//
// runLateCSR stands the race up: the CSR listing is EMPTY the first time the
// script asks and holds one ordinary, valid request every time after, so only a
// script that looks again can approve it.
func runLateCSR(t *testing.T, settleSecs int) (int, string, []string) {
	t.Helper()
	bin := t.TempDir()
	approved := filepath.Join(bin, "approved.txt")
	// Which sweep this is. A file rather than a variable because each kubectl
	// call is a separate process.
	seen := filepath.Join(bin, "listed.txt")

	const node = "worker-1"
	const csr = "csr-late"
	req := makeCSR(t, "system:node:"+node, "DNS:"+node+",IP:10.0.0.222")

	// Only the LIST call advances the sweep counter. The per-CSR reads that
	// follow it must not, or the listing would flap mid-sweep.
	stub := "#!/bin/sh\n" +
		"case \"$1 $2\" in\n" +
		"  'get csr')\n" +
		"    if [ \"$3\" = '-o' ]; then\n" +
		"      if [ -f " + seen + " ]; then\n" +
		"        case \"$4\" in\n" +
		"          *spec.username*) printf '%s\\t%s\\t%s\\t\\n' " + csr + " " + kubeletServingSigner + " system:node:" + node + " ;;\n" +
		"          *) printf '%s\\t%s\\t\\n' " + csr + " " + kubeletServingSigner + " ;;\n" +
		"        esac\n" +
		"      else\n" +
		"        : > " + seen + "\n" +
		"      fi\n" +
		"    else\n" +
		"      case \"$5\" in\n" +
		"        *spec.usages*) printf 'digital signature\\nkey encipherment\\nserver auth\\n' ;;\n" +
		"        *spec.username*) printf '%s' '\"system:node:" + node + "\"' ;;\n" +
		"        *spec.groups*) printf '%s\\n' 'yes' ;;\n" +
		"        *) printf '%s' " + shQuote(req) + " ;;\n" +
		"      esac\n" +
		"    fi ;;\n" +
		"  'get node') printf '%s\\n' " + shQuote(nodeAddressLines([]string{"10.0.0.222", node})) + " ;;\n" +
		"  'certificate approve') echo \"$3\" >> " + approved + " ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	installGrepModel(t, bin)

	inv := invAddrFunc(invArm(node, []string{"10.0.0.222", node}))
	cmd := exec.Command("bash", "-c",
		approvalScriptWithStubSettling(t, bin, kubeletCSRWaitDisabled, inv, settleSecs))
	cmd.Dir = t.TempDir()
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

// The control: with a settle window the request that arrives after the first
// sweep is still approved, which is the whole reason the upgrade hook asks for
// one. Three seconds is longer than a sweep over an empty listing and shorter
// than the poll, so the script sleeps once and sweeps exactly twice.
func TestARequestFiledAfterTheFirstSweepIsStillApproved(t *testing.T) {
	code, out, approved := runLateCSR(t, 3)

	if code != 0 {
		t.Fatalf("approval failed: %s", out)
	}
	if len(approved) != 1 || approved[0] != "csr-late" {
		t.Fatalf("a valid request filed just after the first sweep was never approved, so that node "+
			"has no serving certificate and the apiserver cannot reach its kubelet: %v\n%s", approved, out)
	}
}

// The other half, and the thing that proves the test above is measuring the
// settle window rather than a stub that was going to answer anyway: with no
// settle window this is one sweep, and one sweep is what loses the race.
func TestWithoutASettleWindowTheSweepLooksExactlyOnce(t *testing.T) {
	code, out, approved := runLateCSR(t, 0)

	if code != 0 {
		t.Fatalf("approval failed: %s", out)
	}
	if len(approved) != 0 {
		t.Fatalf("a single sweep approved %v, so the stub is not withholding the request on the first "+
			"listing and TestARequestFiledAfterTheFirstSweepIsStillApproved proves nothing\n%s", approved, out)
	}
}

// The wiring, which no rendered script can show: the upgrade hook has to ASK
// for the settle window. It used to be a one-line delegation to the day-2
// command, and collapsing it back would restore the race silently — every test
// above would still pass, because they call the script directly.
func TestTheUpgradeHookAsksForASettleWindow(t *testing.T) {
	if kubeletCSRSettleSecs <= 0 {
		t.Fatalf("kubeletCSRSettleSecs is %d, so the upgrade hook sweeps once and races the kubelets "+
			"the roll just restarted", kubeletCSRSettleSecs)
	}
	src, err := os.ReadFile("kubeletcerts.go")
	if err != nil {
		t.Fatal(err)
	}
	const sig = "func (d *Deployer) approveKubeletServingCSRs(boot model.Node) error {"
	i := strings.Index(string(src), sig)
	if i < 0 {
		t.Fatalf("cannot find %s; if the upgrade hook was renamed, point this guard at the new name "+
			"rather than deleting it", sig)
	}
	body := string(src)[i:]
	if end := strings.Index(body, "\n}\n"); end >= 0 {
		body = body[:end]
	}
	if !strings.Contains(body, "kubeletCSRSettleSecs") {
		t.Fatalf("the upgrade hook no longer passes a settle window, so a kubelet that files its "+
			"serving request a moment after the roll is left pending and the upgrade is still "+
			"recorded complete:\n%s", body)
	}
}

// Approving a request is not the same as the certificate being issued, and the
// settle path used to treat it as if it were.
//
// The Approved condition and status.certificate are written by different
// controllers. While kube-controller-manager's csrsigning controller is
// unhealthy the request carries an Approved condition and no certificate, which
// takes it out of the PENDING listing this sweep looks at — so the settle window
// expires over an empty listing, the script reports success, and finishUpgrade
// records the upgrade complete with a kubelet that never received its
// replacement certificate (Copilot review).
//
// runSettleWithHealthz answers the apiserver's kubelet handshake either way and
// reports whether the script finished inside the window it is given.
func runSettleWithHealthz(t *testing.T, healthzOK bool, settleSecs int, within time.Duration) (bool, int, string, []string) {
	t.Helper()
	bin := t.TempDir()
	approved := filepath.Join(bin, "approved.txt")

	const node = "worker-1"
	const csr = "csr-rotating"
	req := makeCSR(t, "system:node:"+node, "DNS:"+node+",IP:10.0.0.222")

	// The listing empties once the request has been approved, which is what the
	// apiserver really looks like: an approved request is no longer pending.
	// That is precisely the state the old settle branch read as "done".
	raw := "exit 1"
	if healthzOK {
		raw = "exit 0"
	}
	stub := "#!/bin/sh\n" +
		"case \"$1 $2\" in\n" +
		"  'get --raw') " + raw + " ;;\n" +
		"  'get csr')\n" +
		"    if [ \"$3\" = '-o' ]; then\n" +
		"      if [ -f " + approved + " ]; then exit 0; fi\n" +
		"      case \"$4\" in\n" +
		"        *spec.username*) printf '%s\\t%s\\t%s\\t\\n' " + csr + " " + kubeletServingSigner + " system:node:" + node + " ;;\n" +
		"        *) printf '%s\\t%s\\t\\n' " + csr + " " + kubeletServingSigner + " ;;\n" +
		"      esac\n" +
		"    else\n" +
		"      case \"$5\" in\n" +
		"        *spec.usages*) printf 'digital signature\\nkey encipherment\\nserver auth\\n' ;;\n" +
		"        *spec.username*) printf '%s' '\"system:node:" + node + "\"' ;;\n" +
		"        *spec.groups*) printf '%s\\n' 'yes' ;;\n" +
		"        *) printf '%s' " + shQuote(req) + " ;;\n" +
		"      esac\n" +
		"    fi ;;\n" +
		"  'get node') printf '%s\\n' " + shQuote(nodeAddressLines([]string{"10.0.0.222", node})) + " ;;\n" +
		"  'certificate approve') echo \"$3\" >> " + approved + " ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	installGrepModel(t, bin)

	inv := invAddrFunc(invArm(node, []string{"10.0.0.222", node}))
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c",
		approvalScriptWithStubSettling(t, bin, kubeletCSRWaitDisabled, inv, settleSecs))
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()

	finished, code := true, 0
	var ee *exec.ExitError
	if ctx.Err() != nil {
		// Killed by the deadline: the script was still working, which for the
		// unhealthy signer is the correct answer, not a failure of the test.
		finished = false
	} else if errors.As(err, &ee) {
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
	return finished, code, string(out), got
}

// The bug: with the signer unhealthy the script must NOT report success. It
// keeps sweeping toward its deadline instead, so being alive well past the
// settle window is the observable difference — the old branch broke out the
// moment the window expired.
func TestSettlingDoesNotReportSuccessWhenNoCertificateWasIssued(t *testing.T) {
	finished, code, out, approved := runSettleWithHealthz(t, false, 3, 12*time.Second)

	if len(approved) != 1 {
		t.Fatalf("the fixture never got as far as approving the request, so this test is not "+
			"exercising the settle branch at all: %v\n%s", approved, out)
	}
	if finished && code == 0 {
		t.Fatalf("the sweep reported success while the apiserver still cannot verify the kubelet's "+
			"certificate; finishUpgrade would record this upgrade complete with that node unreachable "+
			"for logs and exec:\n%s", out)
	}
}

// The control, and the thing that proves the test above measures issuance
// rather than a script that simply never finishes: once the apiserver can
// verify the kubelet, the same fixture settles inside the same window.
func TestSettlingReportsSuccessOnceTheCertificateIsInUse(t *testing.T) {
	finished, code, out, approved := runSettleWithHealthz(t, true, 3, 12*time.Second)

	if !finished {
		t.Fatalf("the sweep never returned even though the apiserver can verify the kubelet, so the "+
			"settle window now blocks a healthy rotation:\n%s", out)
	}
	if code != 0 {
		t.Fatalf("approval failed on a healthy cluster: %s", out)
	}
	if len(approved) != 1 || approved[0] != "csr-rotating" {
		t.Fatalf("the request was not approved: %v\n%s", approved, out)
	}
}
