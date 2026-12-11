package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestValidateRejectsShellAndYAMLMetacharacters is the point of the whole file:
// a payload's version and the image reference derived from it reach a root shell
// (`kubectl set image … manager=<img>`) and a hand-emitted YAML document. Until
// Cloud Orbiter's signing ceremony nothing authenticates a payload, so both are
// untrusted input.
func TestValidateRejectsShellAndYAMLMetacharacters(t *testing.T) {
	// Each of these, unvalidated, does something: runs a command as root,
	// injects a sibling YAML key, or breaks out of a quoted scalar.
	hostile := map[string]string{
		"command substitution":   "ckp-0.1.0$(touch /tmp/pwned)",
		"backticks":              "ckp-0.1.0`id`",
		"command separator":      "ckp-0.1.0; rm -rf /",
		"background":             "ckp-0.1.0 & curl evil.example",
		"pipe":                   "ckp-0.1.0 | sh",
		"newline (YAML sibling)": "ckp-0.1.0\n  payloadRef: evil/img:latest",
		"double quote":           `ckp-0.1.0" evil: "x`,
		"single quote":           "ckp-0.1.0' evil",
		"backslash":              `ckp-0.1.0\x41`,
		"carriage return":        "ckp-0.1.0\revil",
		"leading space":          " ckp-0.1.0",
		"redirect":               "ckp-0.1.0 > /etc/passwd",
		"subshell":               "ckp-0.1.0$(id)",
		"env expansion":          "ckp-0.1.0${HOME}",
	}
	for name, v := range hostile {
		if err := validateVersion(v); err == nil {
			t.Errorf("validateVersion accepted %s: %q", name, v)
		}
		if err := validateImageRef(v); err == nil {
			t.Errorf("validateImageRef accepted %s: %q", name, v)
		}
	}
}

// TestValidateAcceptsRealValues: a guard that rejects everything is not a guard,
// it is an outage. These are the shapes actually in use.
func TestValidateAcceptsRealValues(t *testing.T) {
	for _, v := range []string{
		"ckp-0.1.0",
		"ckp-0.1.0-chennai",
		"ckp-1.2.3+build.7",
		"0.1.0",
		"ckp-0.1.0-main-8d89896",
	} {
		if err := validateVersion(v); err != nil {
			t.Errorf("validateVersion rejected a real version %q: %v", v, err)
		}
	}
	for _, r := range []string{
		"docker.io/coredgeio/ckp-payload@sha256:1b55dfe76d735792ed96f9907b91c0b58f855b51ceeac80d2c81d2376a73b8d8",
		"10.30.1.4:5000/coredgeio/ckp-payload@sha256:00206adfb955655daccc1e87d72238db8112a16e90bbce9fac4bcea475d2f2d2",
		"registry.local:5000/coredgeio/ckp-platform-version-operator:0.1.0",
		"quay.io/cephcsi/cephcsi:v3.17.0",
	} {
		if err := validateImageRef(r); err != nil {
			t.Errorf("validateImageRef rejected a real reference %q: %v", r, err)
		}
	}
}

// TestValidateRejectsEmptyAndOversized covers the two boring ends.
func TestValidateRejectsEmptyAndOversized(t *testing.T) {
	for _, v := range []string{"", "   ", "\n", strings.Repeat("a", maxRefLen+1)} {
		if err := validateVersion(v); err == nil {
			t.Errorf("validateVersion accepted %q", v)
		}
		if err := validateImageRef(v); err == nil {
			t.Errorf("validateImageRef accepted %q", v)
		}
	}
}

// TestErrorNamesTheOffendingCharacterPrintably: the message is read off a
// terminal and out of a log. Echoing a raw control character there is its own
// small problem, and "a newline" is more use to an operator than a broken line.
func TestErrorNamesTheOffendingCharacterPrintably(t *testing.T) {
	err := validateVersion("ckp-0.1.0\nevil: true")
	if err == nil {
		t.Fatal("expected rejection")
	}
	if !strings.Contains(err.Error(), "a newline") {
		t.Errorf("error should name the newline in words, got: %v", err)
	}
	if strings.Contains(err.Error(), "\n"+"evil") {
		t.Error("error message echoes the raw newline instead of describing it")
	}
}

// TestReadVersionRejectsAHostileManifest pins validation at the BOUNDARY, not
// only at the use sites. A new consumer of Payload.Version must not be able to
// inherit the hole by forgetting to validate.
func TestReadVersionRejectsAHostileManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.yaml")
	if err := os.WriteFile(path, []byte("version: ckp-0.1.0$(touch /tmp/x)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readVersion(path); err == nil {
		t.Error("readVersion accepted a version containing command substitution")
	}

	if err := os.WriteFile(path, []byte("version: ckp-0.1.0-chennai\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := readVersion(path)
	if err != nil {
		t.Fatalf("readVersion rejected a legitimate manifest: %v", err)
	}
	if v != "ckp-0.1.0-chennai" {
		t.Errorf("version = %q, want ckp-0.1.0-chennai", v)
	}
}

// TestConfigurePVOQuotesTheImageAndFailsFast: validation is one layer; the
// command must also quote, and must not mask a failed step.
func TestConfigurePVOQuotesTheImageAndFailsFast(t *testing.T) {
	src, err := os.ReadFile("bootstrap.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	fn := body[strings.Index(body, "func configurePVO"):]
	if end := strings.Index(fn, "\nfunc "); end > 0 {
		fn = fn[:end]
	}
	fn = stripGoComments(fn)
	if !strings.Contains(fn, "validateImageRef(img)") {
		t.Error("configurePVO must validate the image reference before putting it in a root command")
	}
	if !strings.Contains(fn, "shellQuote(img)") {
		t.Error("configurePVO must quote the image reference as well as validate it")
	}
	if !strings.Contains(fn, `"set -e\n"`) {
		t.Error("the generated block runs several kubectl commands in one shell; without set -e a " +
			"failed `set image` is masked by the rollout status that follows")
	}
}

// TestPlatformVersionScalarsAreQuoted: the document is parsed, so an unquoted
// payload-derived scalar is an injection even after validation narrows it.
func TestPlatformVersionScalarsAreQuoted(t *testing.T) {
	src, _ := os.ReadFile("bootstrap.go")
	body := string(src)
	fn := body[strings.Index(body, "func applyPlatformVersion"):]
	if end := strings.Index(fn, "\nfunc "); end > 0 {
		fn = fn[:end]
	}
	fn = stripGoComments(fn)
	for _, want := range []string{"validateVersion(version)", "validateImageRef(payloadRef)"} {
		if !strings.Contains(fn, want) {
			t.Errorf("applyPlatformVersion must call %s", want)
		}
	}
	if strings.Contains(fn, `"  desiredVersion: " + version`) {
		t.Error("desiredVersion is still an unquoted YAML scalar")
	}
}
