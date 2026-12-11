package pack

import (
	"os/exec"
	"strings"
	"testing"
)

// TestScriptShellQuoting proves that user-controlled values (the --dir flag)
// are shell-quoted before interpolation into root-run scripts, so a path
// containing shell metacharacters cannot inject commands.
//
// Aikido SAST flagged NGCO-268: stageScript/loadScript/ckpctlInstallBlock
// interpolated `dir` raw via fmt.Sprintf into a `sudo bash -c` script. A
// --dir value like `/tmp/x; touch /tmp/pwned; #` would execute `touch`
// as root.
//
// The fix: all values are now passed through shq() which wraps them in
// POSIX single-quotes. This test EXECUTES the scripts with a nasty path
// and verifies no injection occurs.
func TestScriptShellQuoting(t *testing.T) {
	nasty := "/tmp/x; touch /tmp/pwned; #"

	// --- ckpctlInstallBlock: execute it and verify no file is created ---
	block := ckpctlInstallBlock(nasty, "/usr/local/bin/ckpctl")
	out, err := exec.Command("sh", "-c", block).CombinedOutput()
	_ = err
	_ = out

	if _, err := exec.Command("sh", "-c", "test -f /tmp/pwned && echo EXISTS").Output(); err == nil {
		exec.Command("rm", "-f", "/tmp/pwned").Run()
		t.Errorf("ckpctlInstallBlock: injection succeeded — /tmp/pwned was created")
	}

	// --- stageScript: assert the quoted form is present ---
	s := stageScript(nasty, nasty+"/registry-data", nasty+"/pkgs", 5000, 8080)
	if !strings.Contains(s, "'"+nasty+"'") {
		t.Errorf("stageScript: path not shell-quoted:\n%s", s)
	}
	if unquoted := `install -m 0755 ` + nasty + `/registry`; strings.Contains(s, unquoted) {
		t.Errorf("stageScript: unquoted path present — injection possible:\n%s", s)
	}

	// --- loadScript: assert the quoted form is present ---
	l := loadScript(nasty, 5000)
	if !strings.Contains(l, "DIR='"+nasty+"'") {
		t.Errorf("loadScript: DIR assignment not shell-quoted:\n%s", l)
	}
}
