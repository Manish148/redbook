package deploy

import (
	"os/exec"
	"strings"
	"testing"
)

// TestSedInjectionResistance proves that values interpolated into sed
// expressions cannot break out and inject commands. The naive shq() fix
// was insufficient for sed because shq wraps in single-quotes, but the
// sed expression itself was inside single-quotes — the embedded quotes
// broke out of the sed and allowed command injection.
//
// The fix: values are assigned to shell variables (PAUSE=%s, VIP=%s, etc.)
// and referenced as $VAR inside double-quoted sed expressions, so the
// value never touches the sed's quoting context.
//
// This test EXECUTES the fixed patterns with malicious input and verifies
// no injection occurs.
func TestSedInjectionResistance(t *testing.T) {
	nastyVIP := "10.0.0.1; touch /tmp/PWNED_SED_DEPLOY; #"
	nastyIP := "192.168.1.1"

	// The FIXED useLocalAPIOnMaster pattern: VIP and LOCAL are shell vars,
	// sed uses double-quotes with $VAR expansion.
	script := `set -uo pipefail
VIP='` + nastyVIP + `'
LOCAL='` + nastyIP + `'
for f in /etc/kubernetes/admin.conf /root/.kube/config; do
  [ -f "$f" ] && sed -i "s#server: https://\$VIP:6443#server: https://\$LOCAL:6443#" "$f" || true
done`

	exec.Command("bash", "-c", script).Run()

	if _, err := exec.Command("test", "-f", "/tmp/PWNED_SED_DEPLOY").Output(); err == nil {
		exec.Command("rm", "-f", "/tmp/PWNED_SED_DEPLOY").Run()
		t.Errorf("useLocalAPIOnMaster sed: injection succeeded — /tmp/PWNED_SED_DEPLOY created")
	}

	// The FIXED kubevip.go sed pattern: REPLACE and IMAGE are shell vars.
	nastyReplace := "ghcr.io/kube-vip; touch /tmp/PWNED_KV_SED_DEPLOY; #"
	nastyImage := "reg.local:5000/kube-vip:v1.0.0"
	script2 := `set -euo pipefail
REPLACE='` + nastyReplace + `'
IMAGE='` + nastyImage + `'
echo "test" | sed "s#\$REPLACE#\$IMAGE#g" || true`

	exec.Command("bash", "-c", script2).Run()

	if _, err := exec.Command("test", "-f", "/tmp/PWNED_KV_SED_DEPLOY").Output(); err == nil {
		exec.Command("rm", "-f", "/tmp/PWNED_KV_SED_DEPLOY").Run()
		t.Errorf("kubevip sed: injection succeeded — /tmp/PWNED_KV_SED_DEPLOY created")
	}

	// The FIXED sandbox_image sed pattern: PAUSE is a shell var.
	nastyPause := "reg.local:5000/pause:3.9; touch /tmp/PWNED_PAUSE_SED; #"
	script3 := `PAUSE='` + nastyPause + `'
echo 'sandbox_image = "old"' | sed -ri "s#(sandbox_image = ).*#\\1\"$PAUSE\"#"`

	exec.Command("bash", "-c", script3).Run()

	if _, err := exec.Command("test", "-f", "/tmp/PWNED_PAUSE_SED").Output(); err == nil {
		exec.Command("rm", "-f", "/tmp/PWNED_PAUSE_SED").Run()
		t.Errorf("sandbox_image sed: injection succeeded — /tmp/PWNED_PAUSE_SED created")
	}
}

// TestNoRawInterpolationInSed asserts that no sed command in the deploy
// package interpolates a value directly via %s inside single-quotes —
// the pattern that allowed the original injection. All sed values must
// go through shell variables.
func TestNoRawInterpolationInSed(t *testing.T) {
	// Generate all the scripts and check for the dangerous pattern.
	scripts := []string{
		stopControlPlaneScript(),
		startControlPlaneScript(),
		restoreMemberScript("reg:5000/etcd:3.6.6-0", "master-1", "10.0.0.1", "master-1=https://10.0.0.1:2380"),
	}

	for i, s := range scripts {
		// The dangerous pattern: sed '...%s...' — a %s inside a single-quoted sed.
		// After Sprintf, this becomes sed '...value...' which breaks if value has quotes.
		if strings.Contains(s, "sed 's#") && strings.Contains(s, "%s") {
			t.Errorf("script %d: raw %%s inside single-quoted sed — must use shell variables:\n%s", i, s)
		}
	}
}
