package platform

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"strings"
)

// The platform seeds its first administrator from a Secret that ckp-auth mounts
// as OPTIONAL: absent means "no bootstrap", not an error. So without this the
// install completes, every component reports Ready, the console loads — and
// nobody can log in. Every password is rejected, with nothing anywhere saying
// why. That is the worst possible shape for a failure, and it is why seeding is
// done here rather than left as a documented step.
const (
	adminSecret   = "ckp-auth-bootstrap"
	adminSecretNS = ckpNamespace
	adminKey      = "password"

	// Matches ckp-auth's own policy (FR-IAM-006): at least 12 characters and
	// three of four character classes. Checked here so a bad password fails
	// immediately, with the reason, instead of being written to a Secret that
	// ckp-auth then silently refuses to use.
	adminMinLength = 12
)

// generatedAdminPassword builds one that satisfies the policy by construction —
// one character from each class first, then fill. Generating at random and
// hoping is how you get a rare install that fails the policy check.
func generatedAdminPassword() (string, error) {
	const (
		lower  = "abcdefghijkmnopqrstuvwxyz" // no l
		upper  = "ABCDEFGHJKLMNPQRSTUVWXYZ"  // no I, O
		digits = "23456789"                  // no 0, 1
		syms   = "@#%^*-_=+?"                // shell-safe: no quotes, $, backtick, !
	)
	all := lower + upper + digits + syms
	out := make([]byte, 0, 20)
	for _, set := range []string{lower, upper, digits, syms} {
		c, err := pick(set)
		if err != nil {
			return "", err
		}
		out = append(out, c)
	}
	for len(out) < 20 {
		c, err := pick(all)
		if err != nil {
			return "", err
		}
		out = append(out, c)
	}
	// Shuffle so the class order is not fixed and guessable.
	for i := len(out) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return string(out), nil
}

func pick(set string) (byte, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
	if err != nil {
		return 0, fmt.Errorf("generate admin password: %w", err)
	}
	return set[n.Int64()], nil
}

// checkAdminPassword mirrors ckp-auth's policy. Rejecting here, by name, beats
// writing a Secret the platform will quietly decline to use.
func checkAdminPassword(pw string) error {
	var problems []string
	if len(pw) < adminMinLength {
		problems = append(problems, fmt.Sprintf("must be at least %d characters", adminMinLength))
	}
	var l, u, d, s bool
	for _, r := range pw {
		switch {
		case r >= 'a' && r <= 'z':
			l = true
		case r >= 'A' && r <= 'Z':
			u = true
		case r >= '0' && r <= '9':
			d = true
		default:
			s = true
		}
	}
	classes := 0
	for _, ok := range []bool{l, u, d, s} {
		if ok {
			classes++
		}
	}
	if classes < 3 {
		problems = append(problems, "must use at least 3 of: lowercase, uppercase, digits, symbols")
	}
	if strings.Contains(strings.ToLower(pw), "admin") {
		problems = append(problems, "must not contain the username")
	}
	if len(problems) > 0 {
		return fmt.Errorf("the admin password %s.\nckp-auth enforces this itself and would ignore the "+
			"seed, leaving the platform with no way to log in", strings.Join(problems, "; and "))
	}
	return nil
}

// seedAdmin creates the bootstrap Secret before the PlatformVersion, so ckp-auth
// finds it the first time it starts. Re-running is safe: the Secret is replaced,
// but ckp-auth only seeds an admin when none exists, so an established password
// is never reset behind the operator's back.
func seedAdmin(k kubectx, password string, log io.Writer) (string, error) {
	generated := false
	if password == "" {
		var err error
		if password, err = generatedAdminPassword(); err != nil {
			return "", err
		}
		generated = true
	}
	if err := checkAdminPassword(password); err != nil {
		return "", err
	}

	// Staged as a file, never interpolated into the command.
	//
	// The previous form carried a comment claiming "through stdin, never on the
	// command line" while doing the opposite: the heredoc holding the password
	// was part of the `cmd` STRING, and k.do hands that string to `bash -c` (or
	// to ssh as an argument). So the password sat in the argv of a running
	// process, visible in `ps` to every local user, exactly as the comment said
	// it must not be. Found in review.
	//
	// k.stage streams the document over stdin via UploadBytes and lands it 0600,
	// so the password never appears in any process's arguments. The Secret is
	// built here rather than by `kubectl create secret` for the same reason —
	// --from-literal would put it back on a command line.
	doc := fmt.Sprintf("apiVersion: v1\nkind: Secret\nmetadata:\n  name: %s\n  namespace: %s\ntype: Opaque\ndata:\n  %s: %s\n",
		adminSecret, adminSecretNS, adminKey, base64.StdEncoding.EncodeToString([]byte(password)))
	remote, err := k.stage([]byte(doc), "admin-seed")
	if err != nil {
		return "", fmt.Errorf("stage the bootstrap admin password: %w", err)
	}
	// Removed whether or not the apply succeeds: a failure here must not leave a
	// file holding the admin password on the node.
	defer func() { _, _ = k.do("rm -f " + shellQuote(remote)) }()
	if _, err := k.do(fmt.Sprintf("kubectl apply -f %s", shellQuote(remote))); err != nil {
		return "", fmt.Errorf("seed the bootstrap admin password: %w", err)
	}
	switch {
	case k.run.DryRun:
		// Neither branch below is true under --dry-run: nothing was applied.
		logf(log, "[dry-run] an admin password would be seeded here")
	case generated:
		logf(log, "generated an admin password — it is shown once, at the end")
	default:
		logf(log, "seeded the admin password you supplied")
	}
	return password, nil
}
