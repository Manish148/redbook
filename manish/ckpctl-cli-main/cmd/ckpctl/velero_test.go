package main

import (
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

func TestVeleroShellQuote(t *testing.T) {
	cases := map[string]string{
		"daily":                        "'daily'",
		"0 2 * * *":                    "'0 2 * * *'",
		"it's":                         `'it'\''s'`,
		"":                             "''",
		"--include-namespaces=default": "'--include-namespaces=default'",
	}
	for in, want := range cases {
		if got := veleroShellQuote(in); got != want {
			t.Errorf("veleroShellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestS3URL(t *testing.T) {
	if got := s3URL("s3.amazonaws.com"); got != "https://s3.amazonaws.com" {
		t.Errorf("s3URL(no scheme) = %q, want https:// default", got)
	}
	// A self-signed HTTPS endpoint must stay reachable via https:// even
	// with no scheme given — --s3-insecure (TLS verification) is a
	// separate concern from scheme, pinning the fix for a real bug where
	// --s3-insecure used to force http:// unconditionally, making a
	// self-signed HTTPS target impossible to configure.
	if got := s3URL("minio.internal:9000"); got != "https://minio.internal:9000" {
		t.Errorf("s3URL(no scheme) = %q, want https:// default regardless of --s3-insecure", got)
	}
	// An explicit scheme in --s3-endpoint is honored verbatim — this is now
	// the only way to request plain HTTP.
	if got := s3URL("http://minio.internal:9000"); got != "http://minio.internal:9000" {
		t.Errorf("s3URL(explicit http) = %q, want the scheme preserved", got)
	}
	if got := s3URL("https://s3.example.com"); got != "https://s3.example.com" {
		t.Errorf("s3URL(explicit https) = %q, want the scheme preserved", got)
	}
}

func TestVeleroS3FlagsValidate(t *testing.T) {
	valid := veleroS3Flags{endpoint: "s3.example.com", bucket: "b", accessKey: "ak", secretKey: "sk"}
	if err := valid.validate(); err != nil {
		t.Errorf("expected valid S3 flags to pass, got: %v", err)
	}

	missing := veleroS3Flags{bucket: "b"}
	err := missing.validate()
	if err == nil {
		t.Fatal("expected an error for missing required fields")
	}
	for _, want := range []string{"--s3-endpoint", "--s3-access-key", "--s3-secret-key"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("expected missing-field error to mention %q, got: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "--s3-bucket") {
		t.Errorf("bucket WAS supplied — must not be listed as missing, got: %v", err)
	}

	// TestValidateBackupTimerInputsRejectsEmbeddedNewline-style hardening: a
	// newline embedded in any S3 value must not reach the generated Helm
	// values YAML unrejected.
	newline := veleroS3Flags{endpoint: "s3.example.com\nEvilKey: true", bucket: "b", accessKey: "ak", secretKey: "sk"}
	if err := newline.validate(); err == nil {
		t.Error("expected an error for a newline embedded in an S3 flag value")
	}
}

// TestVeleroInstallValuesYAML pins the exact vmware-tanzu/helm-charts "velero"
// chart shape (configuration.backupStorageLocation + credentials.secretContents)
// this renders — a real, well-known chart schema, not something to drift from
// silently.
func TestVeleroInstallValuesYAML(t *testing.T) {
	s := veleroS3Flags{
		endpoint: "http://minio.internal:9000", bucket: "ckp-backups", region: "us-east-1",
		accessKey: "AKIAEXAMPLE", secretKey: "supersecret", pathStyle: true, insecure: true,
	}
	got := veleroInstallValuesYAML(s)
	for _, want := range []string{
		"provider: aws",
		`bucket: "ckp-backups"`,
		`region: "us-east-1"`,
		`s3Url: "http://minio.internal:9000"`, // explicit http:// scheme honored verbatim
		// Quoted strings, not bare YAML booleans: BackupStorageLocation.spec.config
		// is a Kubernetes string map — a bare `true` passes `helm template` but
		// is rejected by the API server on CR creation. Caught by Copilot review.
		`s3ForcePathStyle: "true"`,
		`insecureSkipTLSVerify: "true"`,
		"aws_access_key_id = AKIAEXAMPLE",
		"aws_secret_access_key = supersecret",
		"useSecret: true",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("veleroInstallValuesYAML() missing %q:\n%s", want, got)
		}
	}
}

// TestVeleroInstallValuesYAMLInsecureDoesNotForceHTTP pins the fix for a
// real bug: --s3-insecure (TLS verification skip) used to also force the
// scheme to http://, making a self-signed-cert HTTPS endpoint — the
// documented --s3-insecure use case — impossible to configure. Scheme now
// comes only from --s3-endpoint (defaulting to https://); --s3-insecure
// affects only insecureSkipTLSVerify. Caught by Copilot review.
func TestVeleroInstallValuesYAMLInsecureDoesNotForceHTTP(t *testing.T) {
	s := veleroS3Flags{endpoint: "minio.internal:9000", bucket: "b", region: "us-east-1", accessKey: "ak", secretKey: "sk", insecure: true}
	got := veleroInstallValuesYAML(s)
	if !strings.Contains(got, `s3Url: "https://minio.internal:9000"`) {
		t.Errorf("expected https scheme preserved even with --s3-insecure (self-signed cert case), got:\n%s", got)
	}
	if !strings.Contains(got, `insecureSkipTLSVerify: "true"`) {
		t.Errorf("expected insecureSkipTLSVerify true when --s3-insecure is set, got:\n%s", got)
	}
}

func TestVeleroInstallValuesYAMLSecureEndpoint(t *testing.T) {
	s := veleroS3Flags{endpoint: "s3.amazonaws.com", bucket: "b", region: "us-east-1", accessKey: "ak", secretKey: "sk", insecure: false}
	got := veleroInstallValuesYAML(s)
	if !strings.Contains(got, `s3Url: "https://s3.amazonaws.com"`) {
		t.Errorf("expected https scheme by default, got:\n%s", got)
	}
	if !strings.Contains(got, `insecureSkipTLSVerify: "false"`) {
		t.Errorf("expected insecureSkipTLSVerify false when --s3-insecure is not set, got:\n%s", got)
	}
}

// TestEnsureVeleroScriptUsesPinnedVersionAndArchDetect pins the generated
// script's shape without a network call: PATH check first, arch-detect
// (matching internal/addon's ensureHelm), the pinned model.DefaultVeleroCLIVersion,
// and that it cleans up after itself.
func TestEnsureVeleroScriptUsesPinnedVersionAndArchDetect(t *testing.T) {
	script := ensureVeleroScript()
	for _, want := range []string{
		"command -v velero",
		"uname -m",
		"x86_64) A=amd64",
		"aarch64|arm64) A=arm64",
		model.DefaultVeleroCLIVersion,
		"install -m 0755",
		"/usr/local/bin/velero",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("ensureVeleroScript() missing %q:\n%s", want, script)
		}
	}
}

// TestEnsureVeleroScriptDownloadsUnderPrivateTempDir pins the fix for a
// symlink-precreation risk found in review: the download/extract used to
// run against fixed /tmp paths (/tmp/velero.tgz, /tmp/velero-<ver>-linux-
// <arch>) as root — /tmp is world-writable, so a local attacker could
// pre-create either as a symlink and have curl/tar follow it. mktemp -d
// gives every install its own unguessable, root-only (0700) directory, so
// nothing else on the box can pre-create anything inside it; the trap
// removes it unconditionally, success or failure.
func TestEnsureVeleroScriptDownloadsUnderPrivateTempDir(t *testing.T) {
	script := ensureVeleroScript()
	for _, want := range []string{
		"mktemp -d",
		`trap 'rm -rf "$tmpdir"' EXIT`,
		`-o "$tmpdir/velero.tgz"`,
		`tar -xzf "$tmpdir/velero.tgz" -C "$tmpdir"`,
		`install -m 0755 "$tmpdir`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("ensureVeleroScript() missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "/tmp/velero") {
		t.Errorf("ensureVeleroScript() still references a fixed /tmp/velero* path:\n%s", script)
	}
}

// TestYAMLDoubleQuote pins a real gap a review pass caught: bucket/region/
// s3Url were spliced into the generated values.yaml as unquoted YAML
// scalars — a value containing ": " (e.g. a fat-fingered --s3-bucket "x: y")
// produced invalid YAML on that line instead of a clean error. Quoting with
// proper backslash/double-quote escaping fixes this.
func TestYAMLDoubleQuote(t *testing.T) {
	cases := map[string]string{
		"ckp-backups": `"ckp-backups"`,
		`x: y`:        `"x: y"`,
		`a"b`:         `"a\"b"`,
		`a\b`:         `"a\\b"`,
		"":            `""`,
	}
	for in, want := range cases {
		if got := yamlDoubleQuote(in); got != want {
			t.Errorf("yamlDoubleQuote(%q) = %q, want %q", in, got, want)
		}
	}
}
