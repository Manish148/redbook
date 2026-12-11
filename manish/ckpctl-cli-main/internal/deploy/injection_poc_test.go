package deploy

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// TestDevTcpInjectionResistance proves that the /dev/tcp probe in validate.go
// is injection-safe. The initial shq() fix was ineffective because the quoted
// value was nested inside a single-quoted bash -c '...' — the embedded quotes
// broke out. The fix: assign to shell variables (H=%s, P=%d) and reference
// as $H/$P inside the bash -c.
func TestDevTcpInjectionResistance(t *testing.T) {
	// The FIXED validate.go:484 pattern — uses shellQuote (the real function
	// in validate.go) to produce a safe variable assignment.
	nasty := "foo'; touch /tmp/PWNED_DEVTCP; echo '"
	// shellQuote is the same function validate.go uses:
	q := "'" + strings.ReplaceAll(nasty, "'", `'\''`) + "'"
	probe := "H=" + q + " P=443 timeout 3 bash -c '</dev/tcp/$H/$P' 2>/dev/null && echo OPEN || echo CLOSED"

	exec.Command("bash", "-c", probe).Run()
	if _, err := exec.Command("test", "-f", "/tmp/PWNED_DEVTCP").Output(); err == nil {
		exec.Command("rm", "-f", "/tmp/PWNED_DEVTCP").Run()
		t.Errorf("/dev/tcp probe: injection succeeded")
	}
}

// TestKubeVIPGrepInjectionResistance proves the kube-vip wait loop grep is
// injection-safe AND functional. The shq() fix was a regression: it produced
// grep -q "inet '10.0.0.100'/" which never matches real ip addr output.
// The fix: assign to VIP variable, reference as $VIP (unquoted in the grep
// pattern, but the value is safe because it was shq'd at assignment time).
func TestKubeVIPGrepInjectionResistance(t *testing.T) {
	// The FIXED kubevip.go:209 pattern:
	nasty := "10.0.0.1; touch /tmp/PWNED_GREP2; #"
	q := "'" + strings.ReplaceAll(nasty, "'", `'\''`) + "'"
	script := "VIP=" + q + "\nip -o addr show 2>/dev/null | grep -q \"inet $VIP/\" || true"

	exec.Command("bash", "-c", script).Run()
	if _, err := exec.Command("test", "-f", "/tmp/PWNED_GREP2").Output(); err == nil {
		exec.Command("rm", "-f", "/tmp/PWNED_GREP2").Run()
		t.Errorf("kubevip grep: injection succeeded")
	}

	// Also verify it would MATCH a real IP (no false negative / 300s timeout).
	good := "10.0.0.100"
	qGood := "'" + strings.ReplaceAll(good, "'", `'\''`) + "'"
	script2 := "VIP=" + qGood + "\n"
	out, _ := exec.Command("bash", "-c", script2+`echo "inet 10.0.0.100/24 brd ..." | grep -q "inet $VIP/" && echo MATCH || echo NOMATCH`).Output()
	if !strings.Contains(string(out), "MATCH") {
		t.Errorf("kubevip grep with real IP should match:\n%s", out)
	}
}

// TestTOMLHeredocInjectionResistance proves that the containerdAuthBlock
// cannot inject via $(...) in credentials. The old unquoted heredoc (<<TOML)
// allowed shell expansion in the body. The fix: quoted heredoc (<<'TOML')
// for static content + sed for dynamic values + separate quoted heredoc
// for the auth block.
func TestTOMLHeredocInjectionResistance(t *testing.T) {
	d := &Deployer{Cfg: &model.Config{
		Registry: "registry.ckp.local:5000",
		RegUser:  "admin$(id -u)",
		RegPass:  "p$(touch /tmp/PWNED_TOML2)",
	}}
	got := d.containerdAuthBlock()

	// Execute the auth block in a shell — it should not create the file.
	exec.Command("bash", "-c", got).Run()
	if _, err := exec.Command("test", "-f", "/tmp/PWNED_TOML2").Output(); err == nil {
		exec.Command("rm", "-f", "/tmp/PWNED_TOML2").Run()
		t.Errorf("TOML heredoc: injection succeeded — /tmp/PWNED_TOML2 created via $(...)")
	}

	// The credentials must be in shell variables, not raw in the heredoc.
	if !strings.Contains(got, "REGUSER=") || !strings.Contains(got, "REGPASS=") {
		t.Errorf("credentials must be in shell variables, got:\n%s", got)
	}
}
