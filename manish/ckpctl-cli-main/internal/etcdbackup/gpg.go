package etcdbackup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/coredgeio/ckpctl/internal/runner"
)

// Encrypt GPG-encrypts plaintext for the recipient named by the public key at
// pubKeyFile. Asymmetric: the caller needs only the PUBLIC key, never the
// private one — masters run the equivalent as a shell one-liner (see
// internal/deploy/clusterbackup.go's node-side script) with no Go involved;
// this Go version is used by the bastion for manual `cluster-backup backup`.
// The ciphertext is written to a file and read back rather than captured off
// stdout: Runner.Local's Result.Stdout trims trailing bytes as if they were a
// shell newline, which would silently corrupt binary GPG output.
func Encrypt(run *runner.Runner, pubKeyFile string, plaintext []byte) ([]byte, error) {
	if run.DryRun {
		run.Local(fmt.Sprintf("gpg --batch --yes --recipient-file %s --encrypt", shq(pubKeyFile)))
		return nil, nil
	}
	dir, err := os.MkdirTemp("", "ckpctl-gpg-enc-*")
	if err != nil {
		return nil, fmt.Errorf("gpg encrypt: temp dir: %w", err)
	}
	defer os.RemoveAll(dir)

	in := filepath.Join(dir, "plain")
	out := filepath.Join(dir, "cipher.gpg")
	if err := os.WriteFile(in, plaintext, 0o600); err != nil {
		return nil, fmt.Errorf("gpg encrypt: write plaintext: %w", err)
	}
	cmd := fmt.Sprintf("gpg --batch --yes --trust-model always --recipient-file %s --output %s --encrypt %s",
		shq(pubKeyFile), shq(out), shq(in))
	if res, err := run.Local(cmd); err != nil {
		return nil, fmt.Errorf("gpg encrypt: %w: %s", err, res.Stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		return nil, fmt.Errorf("gpg encrypt: read ciphertext: %w", err)
	}
	return data, nil
}

// ValidatePublicKeyOnly rejects key if it contains a SECRET key packet.
// Guards against InstallBackupTimer's own use (internal/deploy/
// clusterbackup.go): a `gpg --export-secret-keys` export still contains a
// usable public component, so it would encrypt correctly and the mistake
// would ship silently — the operator's private key would be copied to
// every master (staged as ClusterBackupPubKeyPath), the exact key-
// separation guarantee ("masters can encrypt but never decrypt") this
// feature exists to provide. Inspects with `gpg --batch --with-colons
// --show-keys` — read-only, parses the key without importing it into any
// keyring — and checks for a "sec"/"ssb" record, which is present
// regardless of whether the file is ASCII-armored or a binary export (a
// byte-content check for an armor header alone would miss the binary
// case). Caught by Copilot review.
func ValidatePublicKeyOnly(run *runner.Runner, key []byte) error {
	if run.DryRun {
		return nil
	}
	dir, err := os.MkdirTemp("", "ckpctl-gpg-check-*")
	if err != nil {
		return fmt.Errorf("validate public key: temp dir: %w", err)
	}
	defer os.RemoveAll(dir)
	f := filepath.Join(dir, "key")
	if err := os.WriteFile(f, key, 0o600); err != nil {
		return fmt.Errorf("validate public key: write temp file: %w", err)
	}
	res, err := run.Local(fmt.Sprintf("gpg --batch --with-colons --show-keys %s", shq(f)))
	if err != nil {
		return fmt.Errorf("validate public key: %w: %s", err, res.Stderr)
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		if strings.HasPrefix(line, "sec:") || strings.HasPrefix(line, "ssb:") {
			return fmt.Errorf("this key file contains a SECRET key, not just a public one (found a %q record) — export with `gpg --export`, not `--export-secret-keys`; a secret key here would be copied to every master", strings.SplitN(line, ":", 2)[0])
		}
	}
	return nil
}

// Decrypt reverses Encrypt using the private key at privKeyFile — bastion-only,
// the only place the private key is ever read. Imports the key into a
// throwaway, isolated GNUPGHOME (never the operator's real keyring, and
// removed afterward) so this can run unattended without polluting or
// depending on any pre-existing gpg state on the bastion.
//
// passphrase unlocks a passphrase-protected private key ("" for a bare key,
// the common case for an unattended DR credential, but a passphrase on an
// offline disaster-recovery key is normal practice too — found in review:
// this used to have no way to supply one at all, so it only surfaced during
// an actual restore, the worst possible moment to discover it). Passed to
// gpg via --passphrase-file rather than piping stdin: gpg's own mechanism
// for a non-interactive passphrase that doesn't require plumbing stdin
// through Runner.Local (which doesn't carry it today), written to the same
// throwaway, 0700 GNUPGHOME-adjacent dir this function already removes on
// every return path.
func Decrypt(run *runner.Runner, privKeyFile string, encrypted []byte, passphrase string) ([]byte, error) {
	if run.DryRun {
		run.Local(fmt.Sprintf("gpg --batch --yes --import %s && gpg --batch --yes --decrypt", shq(privKeyFile)))
		return nil, nil
	}
	dir, err := os.MkdirTemp("", "ckpctl-gpg-dec-*")
	if err != nil {
		return nil, fmt.Errorf("gpg decrypt: temp dir: %w", err)
	}
	defer os.RemoveAll(dir)

	// Short subdir name: gpg-agent's control socket is a UNIX domain socket
	// with a small path-length ceiling on most platforms (~108 bytes) — a
	// long GNUPGHOME can blow past that.
	gnupgHome := filepath.Join(dir, "gh")
	if err := os.Mkdir(gnupgHome, 0o700); err != nil {
		return nil, fmt.Errorf("gpg decrypt: gnupg home: %w", err)
	}
	in := filepath.Join(dir, "cipher.gpg")
	out := filepath.Join(dir, "plain")
	if err := os.WriteFile(in, encrypted, 0o600); err != nil {
		return nil, fmt.Errorf("gpg decrypt: write ciphertext: %w", err)
	}

	importCmd := fmt.Sprintf("GNUPGHOME=%s gpg --batch --yes --import %s", shq(gnupgHome), shq(privKeyFile))
	if res, err := run.Local(importCmd); err != nil {
		return nil, fmt.Errorf("gpg decrypt: import private key: %w: %s", err, res.Stderr)
	}
	passArg := ""
	if passphrase != "" {
		passFile := filepath.Join(dir, "passphrase")
		if err := os.WriteFile(passFile, []byte(passphrase), 0o600); err != nil {
			return nil, fmt.Errorf("gpg decrypt: write passphrase file: %w", err)
		}
		passArg = "--passphrase-file " + shq(passFile)
	}
	decryptCmd := fmt.Sprintf("GNUPGHOME=%s gpg --batch --yes --pinentry-mode loopback %s --output %s --decrypt %s",
		shq(gnupgHome), passArg, shq(out), shq(in))
	if res, err := run.Local(decryptCmd); err != nil {
		return nil, fmt.Errorf("gpg decrypt: %w: %s", err, res.Stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		return nil, fmt.Errorf("gpg decrypt: read plaintext: %w", err)
	}
	return data, nil
}

// shq single-quotes s safely for POSIX shells — duplicated per package rather
// than exported from internal/runner, matching this codebase's existing
// convention (internal/runner's own shellQuote, internal/deploy's shq,
// cmd/ckpctl/velero.go's veleroShellQuote all do the same).
func shq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
