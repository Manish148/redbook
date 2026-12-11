package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// runScript executes a generated shell fragment in a sandbox and returns its
// stdout. Shell quoting bugs are only visible AFTER the shell has run — a test
// that inspects the Go template cannot see a literal quote that survives into
// an argv or a config file, which is exactly how three of these shipped.
func runScript(t *testing.T, script string) (string, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ckpctl-quote")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	cmd := exec.Command("bash", "-c", script)
	cmd.Dir = dir
	out, _ := cmd.CombinedOutput()
	return string(out), dir
}

// The etcd restore builds its argv by hand. Bash performs NO quote removal on
// the result of a parameter expansion, so assembling
// ARGS="... --name 'master-1' ..." and word-splitting it via an unquoted $ARGS
// handed etcdutl the literal argument 'master-1' — quotes included. The member
// name, the peer list and the snapshot path all arrived malformed and the
// restore failed outright. Assert on the ACTUAL argv the shell produces.
func TestRestoreMemberScriptBuildsCleanArgv(t *testing.T) {
	script := restoreMemberScript(
		"reg.local:5000/etcd:3.6.6-0",
		"master-1",
		"10.0.1.164",
		"master-1=https://10.0.1.164:2380,master-2=https://10.0.1.60:2380",
	)
	// Take just the variable assignments and the two arrays, then print the
	// argv the shell actually produces. Running the rest would need root and a
	// container runtime, and the bug lives entirely in argument construction.
	probe := ""
	for _, line := range strings.Split(script, "\n") {
		switch {
		case strings.HasPrefix(line, "STAGE="), strings.HasPrefix(line, "NAME="),
			strings.HasPrefix(line, "CLUSTER="), strings.HasPrefix(line, "PEER="),
			strings.HasPrefix(line, "IMAGE="),
			strings.HasPrefix(line, "MOUNTS=("), strings.HasPrefix(line, "ARGS=("):
			probe += line + "\n"
		}
	}
	probe += `printf 'ARG[%s]\n' "${ARGS[@]}" "${MOUNTS[@]}" "$IMAGE"`
	out, _ := runScript(t, probe)

	// A stray quote anywhere in the emitted argv means the restore would run
	// with a malformed member name / peer list / snapshot path.
	for _, bad := range []string{"'master-1'", "'/tmp/ckpctl-restore'", "'https://"} {
		if strings.Contains(out, bad) {
			t.Errorf("restore argv contains a literal shell quote %q — etcdutl would receive it verbatim:\n%s", bad, out)
		}
	}
	// Each argv element prints on its own line, so assert on the elements.
	for _, want := range []string{
		"ARG[--name]",
		"ARG[master-1]",
		"ARG[/tmp/ckpctl-restore/etcd-snapshot.db]",
		"ARG[master-1=https://10.0.1.164:2380,master-2=https://10.0.1.60:2380]",
		"ARG[https://10.0.1.164:2380]",
		"ARG[type=bind,src=/tmp/ckpctl-restore,dst=/tmp/ckpctl-restore,options=rbind:rw]",
		"ARG[reg.local:5000/etcd:3.6.6-0]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("restore argv missing %s:\n%s", want, out)
		}
	}
}

// The apt sources file is written from a heredoc, and a quoted heredoc does not
// strip shell quotes — so a shq()'d repo emitted
// `deb [trusted=yes] 'http://host:8080'/ ./` and APT rejected the URI. This
// only bites on a node that does not already have the packages, which is why a
// green E2E on a warm cluster missed it.
func TestAptInstallBlockWritesUsableSourcesFile(t *testing.T) {
	d := &Deployer{Cfg: &model.Config{
		AptRepo:     "http://10.0.1.164:8080",
		AptPackages: []string{"socat", "conntrack", "iptables"},
	}}
	// Run only the file-writing part; the apt-get calls are not available here.
	script := d.aptInstallBlock()
	cut := strings.Index(script, "ONLYLOCAL=")
	if cut < 0 {
		t.Fatalf("unexpected aptInstallBlock shape:\n%s", script)
	}
	_, dir := runScript(t, "mkdir -p etc/apt/sources.list.d\n"+
		strings.ReplaceAll(script[:cut], "/etc/apt/sources.list.d/", "etc/apt/sources.list.d/"))

	b, err := os.ReadFile(filepath.Join(dir, "etc/apt/sources.list.d/ckp-local.list"))
	if err != nil {
		t.Fatalf("sources file not written: %v", err)
	}
	got := strings.TrimSpace(string(b))
	if strings.Contains(got, "'") || strings.Contains(got, `"`) {
		t.Errorf("apt sources line contains shell quotes — APT will reject the URI:\n%s", got)
	}
	if got != "deb [trusted=yes] http://10.0.1.164:8080/ ./" {
		t.Errorf("apt sources line = %q, want the bare URI form", got)
	}
}

// Package names must survive as SEPARATE arguments (a list), and the repo must
// appear unquoted in operator-facing diagnostics.
func TestPackageListStaysSeparateArguments(t *testing.T) {
	for _, c := range []struct {
		name  string
		block func(*Deployer) string
		os    string
	}{
		{"apt", (*Deployer).aptInstallBlock, "ubuntu"},
		{"yum", (*Deployer).yumInstallBlock, "rhel"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := &Deployer{Cfg: &model.Config{
				OS: c.os, AptRepo: "http://repo:8080",
				AptPackages: []string{"socat", "conntrack", "iptables"},
			}}
			script := c.block(d)
			probe := ""
			for _, line := range strings.Split(script, "\n") {
				if strings.HasPrefix(line, "REPO=") || strings.HasPrefix(line, "PKGS=(") {
					probe += line + "\n"
				}
			}
			probe += `printf 'PKG[%s]\n' "${PKGS[@]}"` + "\n" + `echo "REPO=$REPO"`
			out, _ := runScript(t, probe)

			for _, want := range []string{"PKG[socat]", "PKG[conntrack]", "PKG[iptables]", "REPO=http://repo:8080"} {
				if !strings.Contains(out, want) {
					t.Errorf("%s: missing %q in:\n%s", c.name, want, out)
				}
			}
			if strings.Contains(out, "PKG['") || strings.Contains(out, "REPO='") {
				t.Errorf("%s: values carry literal quotes:\n%s", c.name, out)
			}
		})
	}
}

// A package name containing shell metacharacters must stay ONE argument and
// must not execute — the property the quoting exists for in the first place.
func TestPackageListResistsInjection(t *testing.T) {
	d := &Deployer{Cfg: &model.Config{
		AptRepo:     "http://repo:8080",
		AptPackages: []string{"socat; touch pwned", "conntrack"},
	}}
	script := d.aptInstallBlock()
	probe := ""
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(line, "PKGS=(") {
			probe += line + "\n"
		}
	}
	probe += `printf 'PKG[%s]\n' "${PKGS[@]}"`
	out, dir := runScript(t, probe)

	if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
		t.Error("injection succeeded — a package name executed a command")
	}
	if !strings.Contains(out, "PKG[socat; touch pwned]") {
		t.Errorf("metacharacter package name did not stay one argument:\n%s", out)
	}
}

// The /etc/hosts registry alias used to interpolate the name and IP RAW into a
// shell comment for readability. A comment is only inert while the value has no
// newline; one carrying a newline ends the comment and runs the remainder.
func TestRegistryAliasEmitsNoRawUserValue(t *testing.T) {
	d := &Deployer{Cfg: &model.Config{
		Registry:       "reg.local:5000/coredgeio",
		RegistryName:   "reg.local\necho INJECTED",
		RegistryNodeIP: "10.0.1.164",
	}}
	block := d.containerdMirrorBlock()
	for _, line := range strings.Split(block, "\n") {
		if strings.Contains(line, "INJECTED") && !strings.Contains(line, `'`) {
			t.Errorf("a user-controlled value is emitted unquoted, so a newline breaks out:\n%s", block)
		}
	}
}
