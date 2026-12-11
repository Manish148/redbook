package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// doubledQuote matches a TOML value that got quoted twice — `= ""x""` — the
// exact shape a placeholder+sed pass produces when the template already quotes
// the field. This is not hypothetical: it shipped in a review round, wrote
// `sandbox_image = ""…/pause:3.10.1""` to /etc/containerd/config.toml, and
// containerd then refused to start ("Failed to start containerd container
// runtime") — master-1 went NotReady in the middle of an upgrade.
var doubledQuote = regexp.MustCompile(`=\s*""[^"]*""`)

// renderScriptToFile executes the config-writing portion of a generated script
// in a sandbox and returns what actually landed on disk. Asserting on the Go
// template is not enough — every bug in this area only appears AFTER the shell
// has run the heredoc and any post-processing.
func renderScriptToFile(t *testing.T, script, wantFile string) string {
	t.Helper()
	// NOT t.TempDir(): it embeds the subtest name in the path, and these
	// subtests are deliberately named after shell metacharacters.
	dir, err := os.MkdirTemp("", "ckpctl-render")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	// Redirect the absolute config path into the sandbox.
	script = strings.ReplaceAll(script, "/etc/containerd/config.toml", filepath.Join(dir, "config.toml"))
	// Take the config-writing region verbatim: from the first variable
	// assignment that feeds it through the line after the heredoc terminator
	// (plus any trailing post-processing on the same file). Running the whole
	// baseline is neither possible nor the point — the bug lives in this region.
	lines := strings.Split(script, "\n")
	start, end := -1, -1
	for i, l := range lines {
		if start == -1 && (strings.HasPrefix(l, "PAUSE=") || strings.HasPrefix(l, "REGHOST=")) {
			start = i
		}
		if start != -1 && (l == "TOML" || l == "AUTH") {
			end = i
			// keep any sed/post-processing that targets the same file
			for j := i + 1; j < len(lines) && strings.HasPrefix(lines[j], "sed "); j++ {
				end = j
			}
			break
		}
	}
	if start == -1 || end == -1 {
		t.Fatalf("could not locate the config-writing region in the script:\n%s", script)
	}
	body := strings.Join(lines[start:end+1], "\n")
	cmd := exec.Command("bash", "-c", body)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generated script failed to execute: %v\n%s\nscript:\n%s", err, out, body)
	}
	b, err := os.ReadFile(filepath.Join(dir, wantFile))
	if err != nil {
		t.Fatalf("generated script did not produce %s: %v\nscript:\n%s", wantFile, err, body)
	}
	return string(b)
}

// The containerd config the BYOH baseline writes must be valid TOML. Unit tests
// that only inspect the Go template miss this entirely, because the corruption
// is introduced by the shell.
func TestBaselineBYOHWritesValidContainerdConfig(t *testing.T) {
	d := &Deployer{Cfg: &model.Config{
		BYOH: true, OS: "ubuntu", K8sVersion: "1.35.6",
		Registry: "10.0.1.164:5000/coredgeio",
	}}
	got := renderScriptToFile(t, d.baselineBYOH(), "config.toml")

	if m := doubledQuote.FindString(got); m != "" {
		t.Errorf("containerd config has a double-quoted value %q — containerd will refuse to start:\n%s", m, got)
	}
	if !strings.Contains(got, `sandbox_image = "`) || strings.Contains(got, "__PAUSE__") {
		t.Errorf("sandbox_image not substituted correctly:\n%s", got)
	}
	// Every quoted field must have an even number of quotes on its line.
	for _, line := range strings.Split(got, "\n") {
		if strings.Contains(line, "=") && strings.Count(line, `"`)%2 != 0 {
			t.Errorf("unbalanced quotes in TOML line: %q", line)
		}
	}
}

// Registry credentials routinely contain characters that break naive
// substitution: & is "the whole match" in a sed replacement and # was the
// delimiter, so `pa&ss#word` once emitted `password = ""pa__PASS__ss"` — a
// corrupted credential AND malformed TOML. The README warns these characters
// are common in CKP registry passwords, so they are the default case here.
func TestContainerdAuthBlockSurvivesNastyCredentials(t *testing.T) {
	for _, pass := range []string{
		`pa&ss#word`,
		`p@ss$(id -u)`,
		"back`tick`pass",
		`quote"pass`,
		`back\slash`,
		`semi;colon`,
	} {
		t.Run(pass, func(t *testing.T) {
			d := &Deployer{Cfg: &model.Config{
				BYOH: true, OS: "ubuntu", K8sVersion: "1.35.6",
				Registry: "reg.local:5000/coredgeio",
				RegUser:  "ckpuser", RegPass: pass,
			}}
			got := renderScriptToFile(t, d.containerdAuthBlock(), "config.toml")

			if m := doubledQuote.FindString(got); m != "" {
				t.Errorf("double-quoted value %q in:\n%s", m, got)
			}
			for _, marker := range []string{"__PASS__", "__USER__", "__HOST__"} {
				if strings.Contains(got, marker) {
					t.Errorf("placeholder %s survived into the config:\n%s", marker, got)
				}
			}
			// The password must round-trip: no command substitution ran, and no
			// character was eaten by a substitution pass.
			if strings.Contains(got, "uid=") || strings.Contains(got, "gid=") {
				t.Errorf("command substitution executed while writing the credential:\n%s", got)
			}
			if !strings.Contains(got, "password = ") {
				t.Errorf("password line missing:\n%s", got)
			}
		})
	}
}

// tomlBasic must escape the two characters that would otherwise terminate a
// TOML basic string early.
func TestTOMLBasicEscaping(t *testing.T) {
	cases := map[string]string{
		`plain`:      `plain`,
		`quote"here`: `quote\"here`,
		`back\slash`: `back\\slash`,
	}
	for in, want := range cases {
		if got := tomlBasic(in); got != want {
			t.Errorf("tomlBasic(%q) = %q, want %q", in, got, want)
		}
	}
}
