package runner

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
)

// EnsureKeyAuth bootstraps key-based SSH when a password was supplied. It
// installs a public key on every node that doesn't already trust one — reusing
// the configured --ssh-key if there is one, otherwise generating a throwaway
// ed25519 keypair — using the password ONCE per node, then switches the Runner
// to key auth for the rest of the run. The password is fed to the OS `ssh`
// client via OpenSSH's SSH_ASKPASS mechanism (SSH_ASKPASS_REQUIRE=force) — no
// `sshpass`, no Go SSH library, so the stdlib-only / OS-ssh design is preserved.
//
// A key already being configured does NOT mean every node in nodes trusts it:
// day-2 commands (node add, addon, uninstall) commonly inherit r.Key from a
// previous deploy's saved state, but a node added since then has never seen
// that key. So each node is probed individually rather than skipping the whole
// bootstrap on a single global "a key is configured" flag — otherwise a
// --ssh-password passed for a brand-new node is silently ignored and the SSH
// call fails with "Permission denied (publickey,password)".
//
// A node that can't be reached during bootstrap (down, network blip, sshd
// restarting) doesn't abort the run for nodes that ARE reachable — it's
// skipped with a warning, and whatever operation actually needs it will
// surface its own clear SSH error when it gets there. Only a total failure
// (no node could be bootstrapped) is treated as fatal.
//
// No-op when no password was given. Under dry-run it logs and skips connecting.
// Idempotent on the node (appends the key only if absent).
func (r *Runner) EnsureKeyAuth(nodes []model.Node) error {
	if r.Password == "" {
		return nil
	}
	if r.DryRun {
		fmt.Fprintf(r.logw(), "  [dry-run] would bootstrap SSH key auth via the password on any node that doesn't already trust the configured key\n")
		return nil
	}

	need, total := nodesNeedingKeyBootstrap(r.Key != "", func(h string) bool {
		_, err := r.RunHost(h, "true")
		return err == nil
	}, nodes)
	if len(need) == 0 {
		return nil
	}
	// The configured key is PROVEN to work on at least one node when the probe
	// excluded it from `need` (len(need) < total). Once that's true,
	// resolveBootstrapKey must never silently substitute a different key —
	// EnsureKeyAuth has to finish with a SINGLE key that authenticates every
	// node, and swapping it out would break the node(s) that already trust it.
	mustReuseKey := r.Key != "" && len(need) < total

	dir, err := os.MkdirTemp("", "ckpctl-ssh-")
	if err != nil {
		return fmt.Errorf("mktemp for ssh bootstrap: %w", err)
	}
	pwPath := filepath.Join(dir, "pw")
	askPath := filepath.Join(dir, "askpass.sh")
	// One cleanup decided lazily at exit (not at registration time) so every
	// return path is covered — including an error from resolveBootstrapKey
	// after it has already written a keypair to disk, and a failure on either
	// of the writes below. keepGeneratedKey is only set true once the run
	// actually succeeds with a freshly generated key as the result.
	keepGeneratedKey := false
	defer func() {
		if keepGeneratedKey {
			os.Remove(pwPath)
			os.Remove(askPath)
			return
		}
		os.RemoveAll(dir)
	}()

	// Reuse r.Key when possible. Falls through to generating a new keypair
	// only when configuredKey is empty, or is unreadable AND not proven to
	// work anywhere yet (!mustReuseKey) — missing entirely (e.g. a /tmp
	// bootstrap key from a prior run, lost since a reboot) or
	// passphrase-protected with no .pub sibling (ssh-keygen -y needs the
	// passphrase to read the public half, same as decrypting the key itself —
	// it does NOT expose it for free). When mustReuseKey is true and the key
	// can't be read, that's a hard stop: generating a substitute here would
	// silently orphan the node(s) that already trust the real one.
	keyPath, pubLine, err := resolveBootstrapKey(
		r.Key,
		filepath.Join(dir, "id_ckpctl"),
		mustReuseKey,
		func(pubPath string) (string, error) {
			b, err := os.ReadFile(pubPath)
			return string(b), err
		},
		func(keyPath string) (string, error) {
			out, err := runExec("ssh-keygen", []string{"-y", "-f", keyPath}, "", 10*time.Second)
			return out.Stdout, err
		},
		func(keyPath string) error {
			_, err := runExec("ssh-keygen", []string{"-t", "ed25519", "-N", "", "-q", "-f", keyPath, "-C", "ckpctl-bootstrap"}, "", 30*time.Second)
			return err
		},
	)
	if err != nil {
		return err
	}
	reused := r.Key != "" && keyPath == r.Key
	if r.Key != "" && !reused {
		fmt.Fprintf(r.logw(), "  [ssh] configured key %s could not be read; generated a new bootstrap key instead\n", r.Key)
	}

	// write an askpass helper that prints the password (secret 0600, helper 0700).
	if err := os.WriteFile(pwPath, []byte(r.Password), 0o600); err != nil {
		return fmt.Errorf("write askpass secret: %w", err)
	}
	if err := os.WriteFile(askPath, []byte("#!/bin/sh\ncat "+shellQuote(pwPath)+"\n"), 0o700); err != nil {
		return fmt.Errorf("write askpass helper: %w", err)
	}

	// install the public key on every node that needs it, using the password.
	var failed []string
	for _, n := range need {
		h := n.MgmtIP
		if err := r.passwordInstallKey(h, pubLine, askPath); err != nil {
			fmt.Fprintf(r.logw(), "  [ssh] WARNING: could not install bootstrap key on %s (check ssh user/password and that it allows password auth): %v\n", h, err)
			failed = append(failed, h)
			continue
		}
		fmt.Fprintf(r.logw(), "  [ssh] installed bootstrap key on %s\n", h)
	}
	if len(failed) == len(need) {
		return fmt.Errorf("could not install the bootstrap key on any node (%s): check ssh user/password and that the node(s) allow password auth", strings.Join(failed, ", "))
	}

	// switch to key auth and forget the password. Only now — on confirmed
	// success — does the deferred cleanup keep a freshly generated keypair.
	if !reused {
		keepGeneratedKey = true
	}
	r.Key = keyPath
	r.Password = ""
	return nil
}

// resolveBootstrapKey decides which key to bootstrap onto nodes that need it.
// It reuses configuredKey (an explicit --ssh-key, or one inherited from a
// previous deploy's saved state) when its public half can be read — directly
// via readPub, or via sshKeygenY for a key with no sibling .pub file — so the
// run finishes with the SAME key already trusted elsewhere.
//
// When mustReuse is false, it falls through to sshKeygenGenerate at
// newKeyPath if configuredKey is empty or unreadable by both methods — safe
// because nothing yet depends on configuredKey.
//
// When mustReuse is true, configuredKey is already known to authenticate to
// at least one node, so silently substituting a different key would orphan
// it. In that case an unreadable configuredKey is a hard error instead of a
// fallback: the caller needs to supply a key ckpctl can actually read the
// public half of.
func resolveBootstrapKey(
	configuredKey, newKeyPath string,
	mustReuse bool,
	readPub func(pubPath string) (string, error),
	sshKeygenY func(keyPath string) (string, error),
	sshKeygenGenerate func(keyPath string) error,
) (keyPath, pubLine string, err error) {
	if configuredKey != "" {
		if line, err := readPub(configuredKey + ".pub"); err == nil {
			return configuredKey, strings.TrimSpace(line), nil
		}
		if line, err := sshKeygenY(configuredKey); err == nil {
			return configuredKey, strings.TrimSpace(line), nil
		}
		if mustReuse {
			return "", "", fmt.Errorf("the configured SSH key %s already authenticates to at least one node, but its public half can't be read (no readable %s.pub, and `ssh-keygen -y` failed — e.g. a passphrase-protected key with no .pub file); supply a key with a readable .pub so it can also be installed on the remaining node(s)", configuredKey, configuredKey)
		}
	}
	if err := sshKeygenGenerate(newKeyPath); err != nil {
		return "", "", fmt.Errorf("generate bootstrap keypair (need ssh-keygen): %w", err)
	}
	line, err := readPub(newKeyPath + ".pub")
	if err != nil {
		return "", "", fmt.Errorf("read generated bootstrap public key: %w", err)
	}
	return newKeyPath, strings.TrimSpace(line), nil
}

// nodesNeedingKeyBootstrap returns the subset of nodes (deduplicated by
// MgmtIP, order preserved) that still need a public key installed via
// password, plus the total number of unique nodes considered. When hasKey is
// false, every node needs it — there's nothing to probe. When hasKey is true,
// each node is probed (via probe, which reports whether the
// currently-configured key already authenticates to that host) so a key that
// only some nodes trust doesn't cause the rest to be skipped. total lets the
// caller tell "the key doesn't work anywhere yet" (len(need) == total, safe
// to replace) apart from "the key works on some nodes already" (len(need) <
// total, must not be replaced).
func nodesNeedingKeyBootstrap(hasKey bool, probe func(mgmtIP string) bool, nodes []model.Node) (need []model.Node, total int) {
	seen := map[string]bool{}
	for _, n := range nodes {
		h := n.MgmtIP
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		total++
		if hasKey && probe(h) {
			continue
		}
		need = append(need, n)
	}
	return need, total
}

// sudoRealPasswordArgs builds SudoRealPassword's ssh argv: forces password
// auth regardless of the operator's own ~/.ssh/config (e.g. BatchMode yes).
func sudoRealPasswordArgs(target, cmd string, connectTimeoutSecs int) []string {
	return []string{
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", fmt.Sprintf("ConnectTimeout=%d", connectTimeoutSecs),
		"-o", "BatchMode=no",
		"-o", "PasswordAuthentication=yes",
		"-o", "PreferredAuthentications=password",
		"-o", "PubkeyAuthentication=no",
		"-o", "NumberOfPasswordPrompts=1",
		target, wrapSudo(cmd),
	}
}

// sudoRealPasswordEnv builds the SSH_ASKPASS environment SudoRealPassword runs under.
func sudoRealPasswordEnv(askPath string) []string {
	return append(os.Environ(), "SSH_ASKPASS="+askPath, "SSH_ASKPASS_REQUIRE=force", "DISPLAY=:0")
}

// SudoRealPassword runs cmd on node over password-authenticated SSH, no key installed or required.
func (r *Runner) SudoRealPassword(node model.Node, cmd string) (Result, error) {
	if r.Password == "" {
		return Result{}, fmt.Errorf("no password configured")
	}
	dir, err := os.MkdirTemp("", "ckpctl-ssh-pw-")
	if err != nil {
		return Result{}, fmt.Errorf("mktemp for password probe: %w", err)
	}
	defer os.RemoveAll(dir)
	pwPath := filepath.Join(dir, "pw")
	askPath := filepath.Join(dir, "askpass.sh")
	if err := os.WriteFile(pwPath, []byte(r.Password), 0o600); err != nil {
		return Result{}, fmt.Errorf("write askpass secret: %w", err)
	}
	if err := os.WriteFile(askPath, []byte("#!/bin/sh\ncat "+shellQuote(pwPath)+"\n"), 0o700); err != nil {
		return Result{}, fmt.Errorf("write askpass helper: %w", err)
	}
	secs := int(r.ConnectTimeout.Seconds())
	if secs <= 0 {
		secs = 15
	}
	args := sudoRealPasswordArgs(r.target(node.MgmtIP), cmd, secs)
	ctx, cancel := context.WithTimeout(context.Background(), r.cmdTimeout())
	defer cancel()
	ec := exec.CommandContext(ctx, "ssh", args...)
	ec.Env = sudoRealPasswordEnv(askPath)
	ec.Stdin = nil
	var out, errb bytes.Buffer
	ec.Stdout, ec.Stderr = &out, &errb
	runErr := ec.Run()
	res := Result{Stdout: strings.TrimRight(out.String(), "\n"), Stderr: strings.TrimRight(errb.String(), "\n")}
	if ctx.Err() == context.DeadlineExceeded {
		return res, fmt.Errorf("password probe timed out after %s", r.cmdTimeout())
	}
	if ee, ok := runErr.(*exec.ExitError); ok {
		res.Code = ee.ExitCode()
	}
	return res, runErr
}

// passwordInstallKey connects to host with password auth (via SSH_ASKPASS) and
// appends pubLine to ~/.ssh/authorized_keys (idempotent).
func (r *Runner) passwordInstallKey(host, pubLine, askPath string) error {
	install := fmt.Sprintf(
		"mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && grep -qxF %s ~/.ssh/authorized_keys || printf '%%s\\n' %s >> ~/.ssh/authorized_keys",
		shellQuote(pubLine), shellQuote(pubLine),
	)
	secs := int(r.ConnectTimeout.Seconds())
	if secs <= 0 {
		secs = 15
	}
	args := []string{
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", fmt.Sprintf("ConnectTimeout=%d", secs),
		"-o", "PreferredAuthentications=password",
		"-o", "PubkeyAuthentication=no",
		"-o", "NumberOfPasswordPrompts=1",
		r.target(host), install,
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.cmdTimeout())
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", args...)
	// SSH_ASKPASS_REQUIRE=force makes ssh use the helper even with a tty (OpenSSH
	// >= 8.4); DISPLAY is set for older clients. Detach stdin so ssh can't fall
	// back to prompting on the terminal.
	cmd.Env = append(os.Environ(),
		"SSH_ASKPASS="+askPath,
		"SSH_ASKPASS_REQUIRE=force",
		"DISPLAY=:0",
	)
	cmd.Stdin = nil
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("timed out connecting with password")
		}
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		return fmt.Errorf("%v: %s", err, firstLine(msg))
	}
	return nil
}
