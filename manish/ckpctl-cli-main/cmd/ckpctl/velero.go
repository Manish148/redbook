// ckpctl velero: a thin, consistent-UX wrapper around the official `velero`
// CLI — NOT a reimplementation of Velero's backup/restore/schedule logic.
// `ckpctl velero install` gets the binary in place (online: downloaded
// directly; offline: extracted from the bundle, see internal/pack's
// WithVelero/--with-velero) and installs the in-cluster server via the
// existing `internal/addon` catalog entry ("velero", internal/addon/csi.go),
// building its S3 backup-storage-location values from --s3-* flags so the
// operator doesn't hand-write Helm values for that. Every OTHER subcommand
// (backup/restore/schedule/get/describe/logs/...) is passed straight through
// to the real `velero` binary on the bootstrap master — Velero's own
// controller/CRDs do 100% of the actual work; ckpctl only gets you there.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/coredgeio/ckpctl/internal/addon"
	"github.com/coredgeio/ckpctl/internal/deploy"
	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// veleroNodePrelude mirrors internal/addon's unexported nodePrelude (PATH +
// KUBECONFIG pointed at the local apiserver) — duplicated rather than
// exported across the package boundary, matching this codebase's existing
// convention of small per-package prelude constants (internal/deploy's
// onNodePATH, internal/addon's nodePrelude) over a shared one.
const veleroNodePrelude = `export PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin:${PATH:-}
export KUBECONFIG=/etc/kubernetes/admin.conf`

// veleroShellQuote single-quotes s safely for POSIX shells — same idiom as
// internal/runner's/internal/validate's own shellQuote, internal/deploy's
// shq: duplicated per package in this codebase rather than exported, so this
// follows suit.
func veleroShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// cmdVelero handles `ckpctl velero <verb> [args...]`. install/uninstall are
// ckpctl-specific convenience commands; everything else passes straight
// through to the real velero CLI.
func cmdVelero(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: ckpctl velero <install|uninstall|backup|restore|schedule|get|describe|logs|...> [flags]; anything other than install/uninstall is passed straight through to the real `velero` CLI on the bootstrap master")
	}
	switch args[0] {
	case "install":
		return cmdVeleroInstall(args[1:])
	case "uninstall":
		return cmdVeleroUninstall(args[1:])
	case "-h", "--help":
		// "help" itself is deliberately NOT intercepted here: it's a real
		// Velero verb (`velero help backup`, etc.) and must reach
		// cmdVeleroPassthrough via the default case below like every other
		// passthrough verb. Only the wrapper's own -h/--help forms
		// short-circuit to this ckpctl-specific summary. Caught by Copilot
		// review.
		fmt.Println("ckpctl velero <verb> [args...]")
		fmt.Println()
		fmt.Println("  install [--s3-* flags]   install the Velero server (Helm chart) + configure the backup storage location")
		fmt.Println("  uninstall                remove the Velero server")
		fmt.Println("  <anything else>          passed straight through to the real `velero` CLI on the bootstrap master,")
		fmt.Println("                           e.g. `ckpctl velero backup create daily`")
		fmt.Println("                           `ckpctl velero schedule create nightly --schedule \"0 2 * * *\"`")
		fmt.Println("                           `ckpctl velero restore create --from-backup daily`")
		fmt.Println("                           `ckpctl velero get backups` / `ckpctl velero backup logs <name>`")
		fmt.Println("                           `ckpctl velero help [command]` — Velero's own help")
		return nil
	default:
		return cmdVeleroPassthrough(args)
	}
}

// veleroS3Flags is the S3-compatible backup-storage-location config shared by
// `ckpctl velero install` — same flag shape `ckpctl cluster-backup` uses
// (internal/etcdbackup.S3Target/cmd/ckpctl/clusterbackup.go's
// clusterBackupS3Flags), deliberately: an operator who configured one
// already knows this shape. The two features are complementary, not
// alternatives — this one is in-cluster, namespace-granular, and needs a
// live API server; `ckpctl cluster-backup` is control-plane disaster
// recovery that works even when the API server is down, which this
// structurally cannot do. See internal/deploy/clusterbackup.go's package
// doc for the full split.
type veleroS3Flags struct {
	endpoint, bucket, region, accessKey, secretKey string
	pathStyle, insecure                            bool
}

func registerVeleroS3Flags(fs *flag.FlagSet, s *veleroS3Flags) {
	fs.StringVar(&s.endpoint, "s3-endpoint", "", "S3-compatible endpoint host[:port], e.g. s3.amazonaws.com or minio.internal:9000 (required) — defaults to https://; prefix with http:// for a plain-HTTP endpoint")
	fs.StringVar(&s.bucket, "s3-bucket", "", "bucket Velero stores backups in (required)")
	fs.StringVar(&s.region, "s3-region", "us-east-1", "region — required by the S3 API even for non-AWS targets")
	fs.StringVar(&s.accessKey, "s3-access-key", "", "S3 access key (required)")
	fs.StringVar(&s.secretKey, "s3-secret-key", "", "S3 secret key (required)")
	fs.BoolVar(&s.pathStyle, "s3-path-style", true, "path-style S3 addressing (https://host/bucket/key) — the default for MinIO/most self-hosted S3-compatible targets; set false for AWS-style virtual-hosted addressing")
	fs.BoolVar(&s.insecure, "s3-insecure", false, "the S3 endpoint has a self-signed cert (skip TLS verification) — does NOT change scheme; for plain HTTP, prefix --s3-endpoint with http://")
}

func (s veleroS3Flags) validate() error {
	var missing []string
	for flagName, v := range map[string]string{"--s3-endpoint": s.endpoint, "--s3-bucket": s.bucket, "--s3-access-key": s.accessKey, "--s3-secret-key": s.secretKey} {
		if strings.TrimSpace(v) == "" {
			missing = append(missing, flagName)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required flag(s): %s", strings.Join(missing, ", "))
	}
	if strings.ContainsAny(s.endpoint+s.bucket+s.region+s.accessKey+s.secretKey, "\r\n") {
		return fmt.Errorf("--s3-* values must not contain a newline")
	}
	return nil
}

// veleroInstallValuesYAML renders the Velero Helm chart's own
// backupStorageLocation/credentials shape — vmware-tanzu/helm-charts'
// "velero" chart, the same one Registry["velero"] installs. provider "aws" is
// used generically here, matching Velero's own documented convention for ANY
// S3-compatible target (not literally AWS) via s3Url/s3ForcePathStyle.
// yamlDoubleQuote renders s as a YAML double-quoted scalar (escaping the two
// characters that matter inside one: backslash and the closing quote itself)
// — bucket/region/s3Url are plain scalars here (unlike the credentials file
// content below, which lives inside a `|` literal block and is preserved
// close to verbatim), so an unquoted value containing e.g. ": " would
// otherwise produce a YAML parse error instead of a clean ckpctl-level one.
func yamlDoubleQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

// veleroInstallValuesYAML renders the Velero Helm chart's own
// backupStorageLocation/credentials shape — vmware-tanzu/helm-charts'
// "velero" chart, the same one Registry["velero"] installs. provider "aws" is
// used generically here, matching Velero's own documented convention for ANY
// S3-compatible target (not literally AWS) via s3Url/s3ForcePathStyle.
//
// Deliberately does NOT set an initContainers plugin image or any image
// routing here — that's Registry["velero"]'s job (internal/addon/csi.go's
// veleroValues), which every install path goes through (this function only
// adds the S3-specific layer on top, via Options.UserValues, see
// cmdVeleroInstall) — verified against the real chart that it's needed and
// correctly redirects offline, see that file's own doc comment for details.
func veleroInstallValuesYAML(s veleroS3Flags) string {
	// s3ForcePathStyle/insecureSkipTLSVerify are rendered as QUOTED strings
	// ("true"/"false"), not bare YAML booleans: BackupStorageLocation.spec.config
	// is a Kubernetes string map, and a bare boolean there passes `helm
	// template` but is rejected by the API server when the CR is actually
	// created — examples/velero-values.yaml already does this correctly.
	// Caught by Copilot review.
	return fmt.Sprintf(`configuration:
  backupStorageLocation:
    - name: default
      provider: aws
      bucket: %s
      config:
        region: %s
        s3Url: %s
        s3ForcePathStyle: "%t"
        insecureSkipTLSVerify: "%t"
credentials:
  useSecret: true
  secretContents:
    cloud: |
      [default]
      aws_access_key_id = %s
      aws_secret_access_key = %s
`, yamlDoubleQuote(s.bucket), yamlDoubleQuote(s.region), yamlDoubleQuote(s3URL(s.endpoint)), s.pathStyle, s.insecure, s.accessKey, s.secretKey)
}

// s3URL honors an explicit scheme already present in endpoint (operator
// wrote --s3-endpoint http://... or https://...); otherwise defaults to
// https. --s3-insecure ONLY controls insecureSkipTLSVerify — it must never
// silently rewrite https to http, or a self-signed-cert HTTPS endpoint
// (the documented --s3-insecure use case) becomes impossible to configure,
// since there would be no way left to ask for "verify off, scheme still
// https". Caught by Copilot review.
func s3URL(endpoint string) string {
	if strings.Contains(endpoint, "://") {
		return endpoint
	}
	return "https://" + endpoint
}

func cmdVeleroInstall(args []string) error {
	fs := flag.NewFlagSet("velero install", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	var s3 veleroS3Flags
	registerVeleroS3Flags(fs, &s3)
	var addonVer, userValues string
	fs.StringVar(&addonVer, "addon-version", "", "override the velero chart version (default: the catalog version)")
	fs.StringVar(&userValues, "values", "", "path to additional values.yaml, layered on TOP of the generated S3 config as its own real Helm -f (a genuine deep-merge, not a raw file concatenation) — its keys win on any overlap")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := s3.validate(); err != nil {
		return fmt.Errorf("velero install: %w", err)
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	run := newRunner(cfg)
	boot, ok := cfg.Bootstrap()
	if !ok {
		return fmt.Errorf("velero install: no master configured to install onto")
	}
	// ensureVelero is this command's first remote command — must bootstrap
	// key auth before it, not rely on addon.Run doing so later: a fresh
	// --ssh-password invocation with no key already trusted otherwise fails
	// here outright (Runner.Sudo uses BatchMode, which refuses password
	// auth). Caught by Copilot review.
	if err := run.EnsureKeyAuth(cfg.AllNodes()); err != nil {
		return fmt.Errorf("velero install: ssh key bootstrap: %w", err)
	}
	if err := ensureVelero(boot, run, os.Stderr); err != nil {
		return fmt.Errorf("velero install: %w", err)
	}

	// The generated S3 config goes in as its OWN values file (opts.UserValues)
	// rather than string-concatenated with the operator's own --values
	// (opts.ExtraValues, a SEPARATE -f): both set configuration:/credentials:
	// top-level keys, and concatenating two YAML documents that share a
	// top-level key makes the second wholesale REPLACE the first's key
	// instead of deep-merging — an operator overriding just
	// configuration.logLevel, say, would otherwise silently wipe out
	// backupStorageLocation (the whole point of this command) with no error.
	// Two real Helm -f flags let Helm's own merge do this correctly.
	tmp, err := os.CreateTemp("", "ckp-velero-install-values-*.yaml")
	if err != nil {
		return fmt.Errorf("velero install: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(veleroInstallValuesYAML(s3)); err != nil {
		tmp.Close()
		return fmt.Errorf("velero install: write generated values: %w", err)
	}
	tmp.Close()

	spec := addon.Registry["velero"]
	opts := addon.Options{Action: addon.Install, Version: addonVer, UserValues: tmp.Name(), ExtraValues: userValues, Log: os.Stderr}
	if err := addon.Run(spec, cfg, run, opts); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "=== velero installed — try `ckpctl velero backup create daily` or `ckpctl velero schedule create nightly --schedule \"0 2 * * *\"` ===\n")
	return nil
}

func cmdVeleroUninstall(args []string) error {
	fs := flag.NewFlagSet("velero uninstall", flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	run := newRunner(cfg)
	spec := addon.Registry["velero"]
	return addon.Run(spec, cfg, run, addon.Options{Action: addon.Delete, Log: os.Stderr})
}

// cmdVeleroPassthrough runs `velero <args...>` verbatim on the bootstrap
// master and prints whatever it prints — every actual backup/restore/
// schedule/status decision is Velero's own, not ckpctl's.
//
// Deliberately does NOT accept --masters/--ssh-*/--prereq the way other day-2
// commands do: velero's own flags (e.g. --schedule, --from-backup) can't be
// reliably told apart from ckpctl's common flags in one combined argument
// stream (both use plain --flag-name parsing, and nothing stops a future
// velero flag from colliding with one of ckpctl's), so trying to split them
// would be fragile in exactly the way that's bitten this feature elsewhere
// this session. Instead this ALWAYS resolves cfg purely from
// ckpctl-state.json in the working directory — run it from the deploy
// directory, same as every other day-2 command's dominant use case; there's
// no config-override flag to fall back on here on purpose.
func cmdVeleroPassthrough(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: ckpctl velero <verb> [args...] (e.g. backup create, restore create, get backups, schedule create) — run from the deploy directory so ckpctl-state.json resolves the bootstrap master")
	}
	cfg, err := deploy.LoadConfigFromState("ckpctl-state.json")
	if err != nil {
		return fmt.Errorf("ckpctl velero: load ckpctl-state.json (run this from the deploy directory): %w", err)
	}
	run := newRunner(cfg)
	boot, ok := cfg.Bootstrap()
	if !ok {
		return fmt.Errorf("ckpctl velero: no master configured in ckpctl-state.json")
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = veleroShellQuote(a)
	}
	script := veleroNodePrelude + "\nvelero " + strings.Join(quoted, " ")
	// SudoTimeout(..., 0), not Sudo: this is a synchronous, operator-invoked
	// command, not a scheduled/unattended one — `backup create --wait` or
	// `restore create --wait` can legitimately run far longer than
	// Runner's fixed 20-minute CmdTimeout, and killing the SSH session
	// early would report a false failure while Velero's own controller
	// keeps working in the background regardless. Caught by Copilot review.
	res, err := run.SudoTimeout(boot, script, 0)
	if strings.TrimSpace(res.Stdout) != "" {
		fmt.Fprint(os.Stdout, res.Stdout)
	}
	if strings.TrimSpace(res.Stderr) != "" {
		fmt.Fprint(os.Stderr, res.Stderr)
	}
	if err != nil {
		return fmt.Errorf("velero %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

// ensureVelero makes sure /usr/local/bin/velero exists on node: a no-op if
// bundle install already staged one (internal/pack's WithVelero), else
// downloads the pinned release for the node's own arch — same PATH-check-
// then-fetch shape as internal/addon's ensureHelm, duplicated here rather
// than exported across the package boundary (matching that file's own
// precedent).
//
// Downloaded and extracted under mktemp -d, not fixed /tmp paths: this runs
// as root (via sudo), and /tmp is world-writable — a local attacker could
// pre-create /tmp/velero.tgz (curl -o follows an existing symlink, same as
// a shell `>` redirect) or the fixed /tmp/velero-<ver>-linux-<arch>
// extraction dir as a symlink, redirecting root's write to an arbitrary
// path. mktemp -d creates a fresh directory with an unguessable name and
// mode 0700 (root-only), so nothing else on the box can pre-create anything
// inside it; the trap removes it unconditionally (a harmless no-op if the
// script already failed and exited under set -e). Found in review.
func ensureVeleroScript() string {
	return fmt.Sprintf(`%s
set -e
if command -v velero >/dev/null 2>&1; then echo "velero present: $(velero version --client-only 2>/dev/null)"; exit 0; fi
ARCH=$(uname -m); case "$ARCH" in x86_64) A=amd64;; aarch64|arm64) A=arm64;; *) A=amd64;; esac
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
curl -fsSL https://github.com/vmware-tanzu/velero/releases/download/%[2]s/velero-%[2]s-linux-${A}.tar.gz -o "$tmpdir/velero.tgz"
tar -xzf "$tmpdir/velero.tgz" -C "$tmpdir"
install -m 0755 "$tmpdir/velero-%[2]s-linux-${A}/velero" /usr/local/bin/velero
echo "velero installed: $(velero version --client-only 2>/dev/null)"`, veleroNodePrelude, model.DefaultVeleroCLIVersion)
}

func ensureVelero(node model.Node, run *runner.Runner, log *os.File) error {
	res, err := run.Sudo(node, ensureVeleroScript())
	if err != nil {
		return fmt.Errorf("ensure velero on %s: %w | %s", node.Name, err, firstLineOf(res.Stderr))
	}
	fmt.Fprintf(log, "  [%s] %s\n", node.Name, firstLineOf(res.Stdout))
	return nil
}

func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
