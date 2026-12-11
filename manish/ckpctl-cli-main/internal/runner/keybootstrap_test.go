package runner

import (
	"errors"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

func TestNodesNeedingKeyBootstrap(t *testing.T) {
	nodes := []model.Node{
		{Name: "m1", MgmtIP: "10.0.0.1"},
		{Name: "w1", MgmtIP: "10.0.0.2"},
		{Name: "dup", MgmtIP: "10.0.0.1"}, // duplicate mgmt IP must be deduped
		{Name: "no-ip", MgmtIP: ""},       // no mgmt IP must be skipped
	}

	t.Run("no key configured: every node needs bootstrapping without probing", func(t *testing.T) {
		got, total := nodesNeedingKeyBootstrap(false, func(string) bool {
			t.Fatal("probe must not run when no key is configured")
			return false
		}, nodes)
		if total != 2 {
			t.Fatalf("want total=2 (deduped, no-ip excluded), got %d", total)
		}
		if len(got) != 2 {
			t.Fatalf("want 2 nodes needing bootstrap, got %d: %+v", len(got), got)
		}
	})

	t.Run("key configured but trusted nowhere: every node needs bootstrapping", func(t *testing.T) {
		got, total := nodesNeedingKeyBootstrap(true, func(string) bool { return false }, nodes)
		if len(got) != 2 || len(got) != total {
			t.Fatalf("want len(need)==total==2, got need=%d total=%d", len(got), total)
		}
	})

	// This is the reported bug: a day-2 command (e.g. `node add`) inherits an
	// SSH key from a previous deploy's saved state. That key already works on
	// the existing master, but a brand-new worker has never seen it. Only the
	// new node should be bootstrapped via the supplied --ssh-password — the
	// working master must be left alone.
	t.Run("key already works on the existing node: only the new node needs bootstrapping", func(t *testing.T) {
		got, total := nodesNeedingKeyBootstrap(true, func(h string) bool { return h == "10.0.0.1" }, nodes)
		if total != 2 {
			t.Fatalf("want total=2, got %d", total)
		}
		if len(got) != 1 || got[0].MgmtIP != "10.0.0.2" {
			t.Fatalf("want only the worker at 10.0.0.2, got %+v", got)
		}
	})

	t.Run("key already works everywhere: nothing needs bootstrapping", func(t *testing.T) {
		got, total := nodesNeedingKeyBootstrap(true, func(string) bool { return true }, nodes)
		if total != 2 {
			t.Fatalf("want total=2, got %d", total)
		}
		if len(got) != 0 {
			t.Fatalf("want no nodes, got %+v", got)
		}
	})
}

func TestResolveBootstrapKey(t *testing.T) {
	errNotCalled := func(t *testing.T) func(string) error {
		return func(string) error {
			t.Helper()
			t.Fatal("sshKeygenGenerate must not run when the configured key is usable, or when mustReuse forces a hard error instead")
			return nil
		}
	}
	strErrNotCalled := func(t *testing.T) func(string) (string, error) {
		return func(string) (string, error) {
			t.Helper()
			t.Fatal("this fallback must not run")
			return "", nil
		}
	}

	t.Run("configured key's .pub is readable: reused directly, ssh-keygen never invoked", func(t *testing.T) {
		keyPath, pubLine, err := resolveBootstrapKey(
			"/home/user/.ssh/id_ed25519", "/tmp/x/id_ckpctl", false,
			func(p string) (string, error) {
				if p != "/home/user/.ssh/id_ed25519.pub" {
					t.Fatalf("unexpected readPub path %q", p)
				}
				return "ssh-ed25519 AAAA... user@host\n", nil
			},
			strErrNotCalled(t),
			errNotCalled(t),
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if keyPath != "/home/user/.ssh/id_ed25519" {
			t.Errorf("want the configured key reused, got %q", keyPath)
		}
		if pubLine != "ssh-ed25519 AAAA... user@host" {
			t.Errorf("want trimmed pub line, got %q", pubLine)
		}
	})

	// Item 4 from review, corrected: `ssh-keygen -y` does NOT sidestep a
	// passphrase — verified empirically (ssh-keygen -y against a real
	// passphrase-protected key with empty stdin fails in ~1s with "incorrect
	// passphrase supplied to decrypt private key", it does not hang and it
	// does not succeed). This test only covers the case where sshKeygenY
	// genuinely succeeds — e.g. an unencrypted key with no .pub sibling — not
	// a passphrase-protected one. A passphrase-protected key with no .pub
	// sibling falls through exactly like any other unreadable key: see the
	// mustReuse tests below for what happens to it.
	t.Run("configured key has no .pub sibling but ssh-keygen -y succeeds (unencrypted key): still reused", func(t *testing.T) {
		keyPath, pubLine, err := resolveBootstrapKey(
			"/home/user/.ssh/id_rsa", "/tmp/x/id_ckpctl", false,
			func(string) (string, error) { return "", errors.New("no such file") },
			func(p string) (string, error) {
				if p != "/home/user/.ssh/id_rsa" {
					t.Fatalf("unexpected sshKeygenY path %q", p)
				}
				return "ssh-rsa BBBB...\n", nil
			},
			errNotCalled(t),
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if keyPath != "/home/user/.ssh/id_rsa" {
			t.Errorf("want the configured key reused, got %q", keyPath)
		}
		if pubLine != "ssh-rsa BBBB..." {
			t.Errorf("want trimmed pub line, got %q", pubLine)
		}
	})

	// Item 1 from review: a key inherited from ckpctl-state.json that no
	// longer exists on disk (e.g. a /tmp bootstrap key lost since a reboot),
	// and NOT proven to work on any node yet (mustReuse=false — the caller's
	// probe found nothing trusting it). Falling through to a fresh key is
	// safe here: nothing depends on the old one.
	t.Run("mustReuse=false, configured key unreadable by both methods: falls through to generating a new key", func(t *testing.T) {
		generated := false
		keyPath, pubLine, err := resolveBootstrapKey(
			"/tmp/ckpctl-ssh-old/id_ckpctl", "/tmp/x/id_ckpctl", false,
			func(p string) (string, error) {
				if p == "/tmp/x/id_ckpctl.pub" {
					if !generated {
						t.Fatal("read of the generated key's .pub happened before generation")
					}
					return "ssh-ed25519 CCCC... ckpctl-bootstrap\n", nil
				}
				return "", errors.New("no such file or directory")
			},
			func(string) (string, error) { return "", errors.New("no such file or directory") },
			func(p string) error {
				if p != "/tmp/x/id_ckpctl" {
					t.Fatalf("unexpected generate path %q", p)
				}
				generated = true
				return nil
			},
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !generated {
			t.Fatal("want a new key to have been generated")
		}
		if keyPath != "/tmp/x/id_ckpctl" {
			t.Errorf("want the freshly generated key, got %q", keyPath)
		}
		if pubLine != "ssh-ed25519 CCCC... ckpctl-bootstrap" {
			t.Errorf("want trimmed pub line, got %q", pubLine)
		}
	})

	// Item A from the second review round: the configured key IS already
	// proven to authenticate to at least one node (mustReuse=true), but its
	// public half can't be read — e.g. passphrase-protected with no .pub
	// sibling. Generating a substitute here would silently orphan the node(s)
	// that already trust the real key once r.Key gets reassigned, so this
	// must be a hard error, not a fallback.
	t.Run("mustReuse=true, configured key unreadable: hard error, never generates a substitute", func(t *testing.T) {
		_, _, err := resolveBootstrapKey(
			"/home/user/.ssh/id_passphrase", "/tmp/x/id_ckpctl", true,
			func(string) (string, error) { return "", errors.New("no such file") },
			func(string) (string, error) {
				return "", errors.New("incorrect passphrase supplied to decrypt private key")
			},
			errNotCalled(t),
		)
		if err == nil {
			t.Fatal("want an error instead of silently generating a substitute key")
		}
	})

	t.Run("mustReuse=true but configured key IS readable: reused normally, no error", func(t *testing.T) {
		keyPath, _, err := resolveBootstrapKey(
			"/home/user/.ssh/id_ed25519", "/tmp/x/id_ckpctl", true,
			func(string) (string, error) { return "ssh-ed25519 EEEE...\n", nil },
			strErrNotCalled(t),
			errNotCalled(t),
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if keyPath != "/home/user/.ssh/id_ed25519" {
			t.Errorf("want the configured key reused, got %q", keyPath)
		}
	})

	t.Run("no configured key at all: generates directly, no reuse attempt, mustReuse irrelevant", func(t *testing.T) {
		keyPath, _, err := resolveBootstrapKey(
			"", "/tmp/x/id_ckpctl", true, // mustReuse=true with no configured key must still generate — there's nothing to reuse.
			func(p string) (string, error) { return "ssh-ed25519 DDDD...\n", nil },
			strErrNotCalled(t),
			func(p string) error { return nil },
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if keyPath != "/tmp/x/id_ckpctl" {
			t.Errorf("want the freshly generated key, got %q", keyPath)
		}
	})

	t.Run("generation itself fails: error surfaced, no panic", func(t *testing.T) {
		_, _, err := resolveBootstrapKey(
			"", "/tmp/x/id_ckpctl", false,
			func(string) (string, error) { t.Fatal("readPub must not run when generation failed"); return "", nil },
			nil,
			func(string) error { return errors.New("ssh-keygen: no such file or directory") },
		)
		if err == nil {
			t.Fatal("want an error when key generation fails")
		}
	})
}

func TestSudoRealPasswordRequiresPassword(t *testing.T) {
	r := &Runner{}
	if _, err := r.SudoRealPassword(model.Node{MgmtIP: "10.0.0.1"}, "true"); err == nil {
		t.Error("expected an error when no password is configured")
	}
}

func TestSudoRealPasswordArgs(t *testing.T) {
	args := sudoRealPasswordArgs("user@10.0.0.1", "kubectl get node x", 15)
	got := strings.Join(args, " ")
	for _, want := range []string{
		"BatchMode=no",
		"PasswordAuthentication=yes",
		"PreferredAuthentications=password",
		"PubkeyAuthentication=no",
		"ConnectTimeout=15",
		"user@10.0.0.1",
		wrapSudo("kubectl get node x"),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %q in ssh args, got: %s", want, got)
		}
	}
}

func TestSudoRealPasswordEnv(t *testing.T) {
	env := sudoRealPasswordEnv("/tmp/askpass.sh")
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"SSH_ASKPASS=/tmp/askpass.sh",
		"SSH_ASKPASS_REQUIRE=force",
		"DISPLAY=:0",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected %q in environment", want)
		}
	}
}
