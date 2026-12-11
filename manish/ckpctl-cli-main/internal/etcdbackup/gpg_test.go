package etcdbackup

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// genTestKeypair creates an ephemeral GPG keypair in its own isolated
// GNUPGHOME (never the machine's real keyring) and exports the public/
// private keys to files, for a real Encrypt/Decrypt round trip.
func genTestKeypair(t *testing.T) (pubFile, privFile string) {
	t.Helper()
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not on PATH; skipping real GPG round-trip test")
	}
	// A short, top-level temp dir, not nested under t.TempDir(): gpg-agent's
	// control socket is a UNIX domain socket, capped at ~108 bytes on most
	// platforms, and t.TempDir()'s deeply nested per-test path (macOS
	// especially: /var/folders/.../TestName.../001/...) blows past that with
	// "File name too long" — a test-environment artifact, not a product bug
	// (real GNUPGHOME paths in production are ordinary /tmp paths).
	dir, err := os.MkdirTemp("", "ckpctl-gpgtest-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	home := filepath.Join(dir, "h")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	genScript := fmt.Sprintf(`GNUPGHOME=%s gpg --batch --passphrase '' --quick-generate-key ckpctl-test@example.invalid default default never`, home)
	cmd := exec.Command("bash", "-c", genScript)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("keygen: %v: %s", err, errb.String())
	}

	pubFile = filepath.Join(dir, "pub.asc")
	privFile = filepath.Join(dir, "priv.asc")
	export := fmt.Sprintf(
		`GNUPGHOME=%s gpg --batch --export ckpctl-test@example.invalid > %s && GNUPGHOME=%s gpg --batch --pinentry-mode loopback --passphrase '' --export-secret-keys ckpctl-test@example.invalid > %s`,
		home, shq(pubFile), home, shq(privFile))
	cmd = exec.Command("bash", "-c", export)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("export: %v: %s", err, errb.String())
	}
	return pubFile, privFile
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	pub, priv := genTestKeypair(t)
	run := runner.New(&model.Config{})

	plaintext := bytes.Repeat([]byte("etcd snapshot bytes + pki tarball "), 200)
	ciphertext, err := Encrypt(run, pub, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(ciphertext, plaintext) {
		t.Fatal("ciphertext equals plaintext — not actually encrypted")
	}

	got, err := Decrypt(run, priv, ciphertext, "")
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("round-trip mismatch: got %d bytes, want %d bytes", len(got), len(plaintext))
	}
}

// genTestKeypairWithPassphrase is genTestKeypair, but the exported private
// key is locked with passphrase — for testing that Decrypt can actually
// unlock a passphrase-protected key, not just a bare one. A passphrase on an
// offline DR key is normal practice (found in review: this was previously
// impossible to exercise at all, since Decrypt had no way to supply one).
func genTestKeypairWithPassphrase(t *testing.T, passphrase string) (pubFile, privFile string) {
	t.Helper()
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not on PATH; skipping real GPG round-trip test")
	}
	dir, err := os.MkdirTemp("", "ckpctl-gpgtest-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	home := filepath.Join(dir, "h")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	genScript := fmt.Sprintf(`GNUPGHOME=%s gpg --batch --pinentry-mode loopback --passphrase %s --quick-generate-key ckpctl-test@example.invalid default default never`,
		home, shq(passphrase))
	cmd := exec.Command("bash", "-c", genScript)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("keygen: %v: %s", err, errb.String())
	}

	pubFile = filepath.Join(dir, "pub.asc")
	privFile = filepath.Join(dir, "priv.asc")
	export := fmt.Sprintf(
		`GNUPGHOME=%s gpg --batch --export ckpctl-test@example.invalid > %s && GNUPGHOME=%s gpg --batch --pinentry-mode loopback --passphrase %s --export-secret-keys ckpctl-test@example.invalid > %s`,
		home, shq(pubFile), home, shq(passphrase), shq(privFile))
	cmd = exec.Command("bash", "-c", export)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("export: %v: %s", err, errb.String())
	}
	return pubFile, privFile
}

// TestDecryptWithPassphraseProtectedKey pins the fix for a real gap: Decrypt
// used to have no way to unlock a passphrase-protected private key at all —
// it would hang/fail on any key an operator locked, which for an offline
// disaster-recovery credential is normal practice, and the failure would
// only surface during an actual restore. Runs a genuine encrypt/decrypt
// round trip against a REAL passphrase-locked key, not a bare one.
func TestDecryptWithPassphraseProtectedKey(t *testing.T) {
	const passphrase = "correct horse battery staple"
	pub, priv := genTestKeypairWithPassphrase(t, passphrase)
	run := runner.New(&model.Config{})

	plaintext := []byte("etcd snapshot bytes + pki tarball")
	ciphertext, err := Encrypt(run, pub, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got, err := Decrypt(run, priv, ciphertext, passphrase)
	if err != nil {
		t.Fatalf("Decrypt with the correct passphrase: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("round-trip mismatch: got %q, want %q", got, plaintext)
	}
}

// TestDecryptWithWrongPassphraseFails proves the passphrase is actually
// checked, not merely accepted as an unused parameter.
func TestDecryptWithWrongPassphraseFails(t *testing.T) {
	pub, priv := genTestKeypairWithPassphrase(t, "correct horse battery staple")
	run := runner.New(&model.Config{})

	ciphertext, err := Encrypt(run, pub, []byte("secret"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := Decrypt(run, priv, ciphertext, "wrong passphrase"); err == nil {
		t.Error("expected decrypt to fail with the wrong passphrase")
	}
}

func TestDecryptWrongKeyFails(t *testing.T) {
	pub, _ := genTestKeypair(t)
	_, wrongPriv := genTestKeypair(t) // a second, unrelated keypair
	run := runner.New(&model.Config{})

	ciphertext, err := Encrypt(run, pub, []byte("secret"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := Decrypt(run, wrongPriv, ciphertext, ""); err == nil {
		t.Error("expected decrypt to fail with the wrong private key")
	}
}

func TestEncryptDecryptDryRunNoOp(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	ct, err := Encrypt(run, "/nonexistent/pub.asc", []byte("x"))
	if err != nil {
		t.Fatalf("Encrypt dry-run should not error: %v", err)
	}
	if ct != nil {
		t.Errorf("Encrypt dry-run should return nil, got %v", ct)
	}
	pt, err := Decrypt(run, "/nonexistent/priv.asc", []byte("x"), "")
	if err != nil {
		t.Fatalf("Decrypt dry-run should not error: %v", err)
	}
	if pt != nil {
		t.Errorf("Decrypt dry-run should return nil, got %v", pt)
	}
}

// TestValidatePublicKeyOnlyAcceptsRealPublicKey uses a REAL generated
// keypair (not a fixture) so this exercises actual gpg parsing, not just a
// description of it.
func TestValidatePublicKeyOnlyAcceptsRealPublicKey(t *testing.T) {
	pub, _ := genTestKeypair(t)
	run := runner.New(&model.Config{})
	pubBytes, err := os.ReadFile(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePublicKeyOnly(run, pubBytes); err != nil {
		t.Errorf("expected a real public key to pass, got: %v", err)
	}
}

// TestValidatePublicKeyOnlyRejectsSecretKey pins the fix for a real bug: a
// `gpg --export-secret-keys` export still contains a usable public
// component (so it would encrypt correctly), so passing one to
// InstallBackupTimer by mistake used to ship silently — the operator's
// private key would be copied to every master. Caught by Copilot review.
func TestValidatePublicKeyOnlyRejectsSecretKey(t *testing.T) {
	_, priv := genTestKeypair(t)
	run := runner.New(&model.Config{})
	privBytes, err := os.ReadFile(priv)
	if err != nil {
		t.Fatal(err)
	}
	err = ValidatePublicKeyOnly(run, privBytes)
	if err == nil {
		t.Fatal("expected an error for a secret key file")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "secret") {
		t.Errorf("expected the error to mention the secret key, got: %v", err)
	}
}

func TestValidatePublicKeyOnlyDryRunNoOp(t *testing.T) {
	run := runner.New(&model.Config{DryRun: true})
	// Not even a well-formed key — dry-run must never shell out to gpg at all.
	if err := ValidatePublicKeyOnly(run, []byte("not a key")); err != nil {
		t.Errorf("expected dry-run to no-op, got: %v", err)
	}
}
