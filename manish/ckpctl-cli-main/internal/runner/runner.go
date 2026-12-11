// Package runner executes commands on cluster nodes over the OS `ssh` client
// (so nodes need nothing but sshd + sudo) and on the local bastion. Every
// mutating call honours dry-run, which is what makes ckpctl fully testable
// without real nodes: in dry-run it logs the exact command and returns success
// without connecting.
package runner

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
)

// Result captures the outcome of a single command.
type Result struct {
	Stdout string
	Stderr string
	Code   int
}

// Runner runs commands on nodes (via ssh) and locally (on the bastion).
type Runner struct {
	User           string
	Key            string
	Password       string // for the one-time password->key bootstrap; cleared after (see EnsureKeyAuth)
	ConnectTimeout time.Duration
	CmdTimeout     time.Duration // ceiling for a single remote command (kubeadm init can take minutes)
	DryRun         bool
	Log            io.Writer // where command traces go; defaults to os.Stderr

	// dialed tracks hosts we've emitted a connection line for, to keep
	// dry-run output readable without re-printing ssh options every call.
	dialed map[string]bool
}

// New builds a Runner from the resolved config plus operational flags.
func New(cfg *model.Config) *Runner {
	return &Runner{
		User:           cfg.SSHUser,
		Key:            cfg.SSHKey,
		Password:       cfg.SSHPassword,
		ConnectTimeout: 15 * time.Second,
		CmdTimeout:     20 * time.Minute, // generous: kubeadm init/join, image pulls, large uploads
		DryRun:         cfg.DryRun,
		Log:            os.Stderr,
		dialed:         map[string]bool{},
	}
}

func (r *Runner) cmdTimeout() time.Duration {
	if r.CmdTimeout <= 0 {
		return 20 * time.Minute
	}
	return r.CmdTimeout
}

func (r *Runner) logw() io.Writer {
	if r.Log == nil {
		return os.Stderr
	}
	return r.Log
}

// sshBaseArgs returns the ssh options common to every remote invocation.
func (r *Runner) sshBaseArgs() []string {
	secs := int(r.ConnectTimeout.Seconds())
	if secs <= 0 {
		secs = 15
	}
	args := []string{
		"-o", "BatchMode=yes", // never prompt for a password
		"-o", "StrictHostKeyChecking=accept-new", // trust on first connect (airgap, no known_hosts)
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", fmt.Sprintf("ConnectTimeout=%d", secs),
	}
	if r.Key != "" {
		args = append(args, "-i", r.Key, "-o", "IdentitiesOnly=yes")
	}
	return args
}

func (r *Runner) target(host string) string {
	if r.User != "" {
		return r.User + "@" + host
	}
	return host
}

// Run executes cmd on the node's management IP and returns the result.
// Non-zero exit is returned as an error with stderr attached.
func (r *Runner) Run(node model.Node, cmd string) (Result, error) {
	return r.RunHost(node.MgmtIP, cmd)
}

// Sudo runs cmd as root on the node via `sudo bash -c`.
func (r *Runner) Sudo(node model.Node, cmd string) (Result, error) {
	return r.RunHost(node.MgmtIP, wrapSudo(cmd))
}

// SudoTimeout is Sudo with an explicit timeout instead of the Runner's fixed
// CmdTimeout (20 minutes) — for a command whose real duration ckpctl cannot
// bound, such as an operator-invoked passthrough (`ckpctl velero backup
// create --wait`, `restore create --wait`). timeout <= 0 means no deadline
// at all. Caught by Copilot review: the passthrough path used to inherit
// CmdTimeout unconditionally, killing the SSH session (and reporting
// failure) on a Velero operation that was still legitimately running.
func (r *Runner) SudoTimeout(node model.Node, cmd string, timeout time.Duration) (Result, error) {
	return r.runHost(node.MgmtIP, wrapSudo(cmd), timeout, false)
}

// SudoReal is Sudo, but ALWAYS actually connects and runs cmd for real, even
// under --dry-run. For genuinely read-only probes only (e.g. live topology
// discovery's `kubectl get nodes`) — never for anything that changes state.
// Without this, --seed discovery had no way to work under --dry-run at all:
// RunHost's normal DryRun short-circuit returns an empty, always-successful
// Result without connecting, so DiscoverLiveTopology fed empty JSON into
// parseLiveNodes and the whole state-less workflow this flag exists for
// could never actually be previewed. Caught by Copilot review, 2026-08-17.
func (r *Runner) SudoReal(node model.Node, cmd string) (Result, error) {
	return r.runHost(node.MgmtIP, wrapSudo(cmd), r.cmdTimeout(), true)
}

// RunHost executes cmd on an arbitrary host (used by the runner internals and
// for ad-hoc probes).
func (r *Runner) RunHost(host, cmd string) (Result, error) {
	return r.runHost(host, cmd, r.cmdTimeout(), false)
}

// runHost is RunHost's real implementation; timeout lets SudoTimeout override
// the Runner's fixed CmdTimeout, and forceReal bypasses the DryRun
// short-circuit (see SudoReal) — independent knobs, since a passthrough
// command needing a different deadline has nothing to do with whether it
// should also skip dry-run.
func (r *Runner) runHost(host, cmd string, timeout time.Duration, forceReal bool) (Result, error) {
	args := append(r.sshBaseArgs(), r.target(host), cmd)
	if r.DryRun && !forceReal {
		r.trace(host, cmd)
		return Result{}, nil
	}
	return runExec("ssh", args, "", timeout)
}

// Local runs cmd on the bastion — DNS resolution from the controller side,
// GPG encrypt/decrypt (internal/etcdbackup/gpg.go), and, when this process
// IS itself the node (cluster-backup's scheduled tick, running locally on a
// master rather than over SSH), the same ctr-run snapshot/txn commands the
// SSH-driven paths issue elsewhere. Honors r.CmdTimeout, same as every
// other Runner method — this used to hardcode a 2-minute ceiling regardless
// of CmdTimeout, which reliably killed a real multi-GB etcd snapshot
// save/upload partway through. Caught by Copilot review.
func (r *Runner) Local(cmd string) (Result, error) {
	if r.DryRun {
		fmt.Fprintf(r.logw(), "  [dry-run] local$ %s\n", cmd)
		return Result{}, nil
	}
	return runExec("bash", []string{"-c", cmd}, "", r.cmdTimeout())
}

// WriteFile uploads content to path on the node. It base64-encodes the payload
// so arbitrary YAML (quotes, newlines, $) survives the shell unscathed, then
// decodes it remotely. When sudo is true the file is written as root.
func (r *Runner) WriteFile(node model.Node, path, content string, mode string, sudo bool) (Result, error) {
	if mode == "" {
		mode = "0644"
	}
	enc := base64.StdEncoding.EncodeToString([]byte(content))
	// Decode from stdin to avoid a giant argv; install atomically via a temp file.
	tmp := path + ".ckpctl.tmp"
	script := fmt.Sprintf(
		"set -e; umask 077; printf '%%s' %s | base64 -d > %s && chmod %s %s && mv -f %s %s",
		shellQuote(enc), shellQuote(tmp), mode, shellQuote(tmp), shellQuote(tmp), shellQuote(path),
	)
	if sudo {
		script = wrapSudo(script)
	}
	if r.DryRun {
		r.trace(node.MgmtIP, fmt.Sprintf("write %s (%d bytes, mode %s, sudo=%v)", path, len(content), mode, sudo))
		return Result{}, nil
	}
	args := append(r.sshBaseArgs(), r.target(node.MgmtIP), script)
	return runExec("ssh", args, "", r.cmdTimeout())
}

// UploadFile copies a local file to remotePath on the node (see UploadBytes).
func (r *Runner) UploadFile(node model.Node, localPath, remotePath, mode string, sudo bool) (Result, error) {
	data, err := os.ReadFile(localPath)
	if err != nil {
		return Result{}, fmt.Errorf("read %s: %w", localPath, err)
	}
	return r.uploadBytes(node, data, remotePath, mode, sudo, localPath)
}

// UploadBytes writes in-memory bytes to remotePath on the node by streaming them
// over ssh stdin (so it works for large payloads — extracted debs, the imgpkg-
// free containerd.tar, the embedded GPG key — that would blow ARG_MAX in argv).
func (r *Runner) UploadBytes(node model.Node, data []byte, remotePath, mode string, sudo bool) (Result, error) {
	return r.uploadBytes(node, data, remotePath, mode, sudo, "<bytes>")
}

func (r *Runner) uploadBytes(node model.Node, data []byte, remotePath, mode string, sudo bool, src string) (Result, error) {
	if mode == "" {
		mode = "0644"
	}
	// The temp name must be unique PER INVOCATION, not per filename: an
	// interrupted run's remote `cat > tmp; mv` keeps running after the local
	// ssh dies, and a prompt resume uploading the same file then races it on
	// the shared name — the zombie's mv steals the file out from under the new
	// run's chmod (hit live: a rollback resumed seconds after a Ctrl-C failed
	// with "chmod: cannot access '/tmp/.ckpctl-up-kubeadm.deb'"). $$ is the
	// REMOTE shell's pid, so every upload gets its own scratch file.
	//
	// $$ must stay OUTSIDE the quotes to expand, so only the basename is
	// quoted; the shell concatenates the two halves ( .../-$$-'name.deb' ).
	//
	// Staged in the DESTINATION directory, not /tmp: this closes two things
	// found in review, applying to every upload site (credential-bearing
	// values files, GPG keys, S3 env files, not just Velero's). First, /tmp
	// is world-writable with a predictable ($$-based) name, so it could be
	// pre-created as a symlink and root's `mv` would follow it wherever it
	// points. Second, `cat > $tmp` used to create the file with the shell's
	// own umask (022 on both supported OSes) BEFORE the chmod below ran,
	// so a 0600-destined secret briefly existed at 0644 in a world-readable
	// spot; `(umask 077; ...)` closes that window too, for belt-and-braces
	// (chmod still runs, so an already-restrictive mode is unaffected).
	// Same-directory staging also makes the final mv a pure rename instead
	// of a possible cross-filesystem copy (/tmp is very often tmpfs).
	//
	// That fix doesn't help when the DESTINATION directory itself IS /tmp
	// (the sensitive upload sites this comment already calls out — S3 env
	// files, GPG keys — legitimately stage there as their final home): the
	// scratch name was still $$-based, so still predictable and still
	// pre-creatable as a symlink regardless of which directory it's in.
	// mktemp closes this properly: it creates the scratch file itself
	// (mkstemp under the hood — O_CREAT|O_EXCL, refuses to follow or
	// overwrite anything already at that path) with an unguessable random
	// suffix, not a shell redirect (`cat >`, which DOES follow an existing
	// symlink) against a name an attacker could pre-create. The trap
	// guarantees the scratch file is removed on any exit path (a failed
	// cat/chmod under `set -e`), and is a harmless no-op after a
	// successful mv (nothing left at that path to remove). mv -T stops mv
	// from treating the destination as "move INTO it" if it's ever a
	// symlink to a directory. Found in review.
	dir := shellQuote(path.Dir(remotePath))
	inner := fmt.Sprintf(`set -e; mkdir -p %s; tmp=$(umask 077; mktemp %s/.ckpctl-up-XXXXXX); trap 'rm -f "$tmp"' EXIT; cat > "$tmp"; chmod %s "$tmp"; mv -T -f "$tmp" %s`,
		dir, dir, mode, shellQuote(remotePath))
	if sudo {
		inner = wrapSudo(inner)
	}
	if r.DryRun {
		r.trace(node.MgmtIP, fmt.Sprintf("upload %s -> %s (%d bytes, mode %s, sudo=%v)", src, remotePath, len(data), mode, sudo))
		return Result{}, nil
	}
	args := append(r.sshBaseArgs(), r.target(node.MgmtIP), inner)
	return runExec("ssh", args, string(data), r.cmdTimeout())
}

// Download retrieves a file from a node as bytes — the download-direction
// mirror of UploadBytes. Base64-encodes remotely (-w0, no line wraps) so
// runExec's stdout newline-trimming never corrupts binary content, then
// decodes locally. Not for multi-gigabyte files (the whole payload is held in
// memory, twice — once as base64 text, once decoded) — use StreamFile for
// those; this is for small artifacts (a few MB) like an etcd snapshot staged
// through the bastion for encryption.
func (r *Runner) Download(node model.Node, remotePath string, sudo bool) ([]byte, error) {
	cmd := "base64 -w0 " + shellQuote(remotePath)
	if sudo {
		cmd = wrapSudo(cmd)
	}
	if r.DryRun {
		r.trace(node.MgmtIP, fmt.Sprintf("download %s (sudo=%v)", remotePath, sudo))
		return nil, nil
	}
	args := append(r.sshBaseArgs(), r.target(node.MgmtIP), cmd)
	res, err := runExec("ssh", args, "", r.cmdTimeout())
	if err != nil {
		return nil, fmt.Errorf("download %s from %s: %w", remotePath, node.Name, err)
	}
	data, err := base64.StdEncoding.DecodeString(res.Stdout)
	if err != nil {
		return nil, fmt.Errorf("decode downloaded %s from %s: %w", remotePath, node.Name, err)
	}
	return data, nil
}

// remoteReadCmd / remoteWriteCmd are the two halves of StreamFile, split out so
// the command construction is testable without shelling out.
func remoteReadCmd(path string) string { return wrapSudo("cat " + shellQuote(path)) }

func remoteWriteCmd(path, mode string) string {
	return wrapSudo(fmt.Sprintf("mkdir -p %s && cat > %s && chmod %s %s",
		shellQuote(pathDir(path)), shellQuote(path), mode, shellQuote(path)))
}

func pathDir(p string) string { return path.Dir(p) }

// StreamFile copies a file from one node to another by piping one ssh into
// another, so the payload never lands in this process's memory. Reading a file
// with Sudo/UploadBytes would materialise it (and a base64 copy of it) in RAM —
// fine for a deb, not for an etcd snapshot, which can be gigabytes on a busy
// cluster (Copilot review). When src and dst are the same host the copy is done
// locally on that node instead of over two hops.
func (r *Runner) StreamFile(src model.Node, srcPath string, dst model.Node, dstPath, mode string) error {
	if mode == "" {
		mode = "0600"
	}
	if r.DryRun {
		r.trace(dst.MgmtIP, fmt.Sprintf("stream %s:%s -> %s (mode %s)", src.MgmtIP, srcPath, dstPath, mode))
		return nil
	}
	if src.MgmtIP == dst.MgmtIP {
		cp := wrapSudo(fmt.Sprintf("mkdir -p %s && cp -f %s %s && chmod %s %s",
			shellQuote(path.Dir(dstPath)), shellQuote(srcPath), shellQuote(dstPath), mode, shellQuote(dstPath)))
		_, err := r.RunHost(src.MgmtIP, cp)
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), r.cmdTimeout())
	defer cancel()
	read := exec.CommandContext(ctx, "ssh", append(r.sshBaseArgs(), r.target(src.MgmtIP), remoteReadCmd(srcPath))...)
	write := exec.CommandContext(ctx, "ssh", append(r.sshBaseArgs(), r.target(dst.MgmtIP), remoteWriteCmd(dstPath, mode))...)
	pipe, err := read.StdoutPipe()
	if err != nil {
		return err
	}
	write.Stdin = pipe
	var rErr, wErr bytes.Buffer
	read.Stderr, write.Stderr = &rErr, &wErr
	if err := write.Start(); err != nil {
		return fmt.Errorf("start write to %s: %w", dst.Name, err)
	}
	if err := read.Run(); err != nil {
		write.Wait()
		return fmt.Errorf("read %s on %s: %w: %s", srcPath, src.Name, err, firstLine(rErr.String()))
	}
	if err := write.Wait(); err != nil {
		return fmt.Errorf("write %s on %s: %w: %s", dstPath, dst.Name, err, firstLine(wErr.String()))
	}
	return nil
}

// trace prints a readable dry-run line, emitting the ssh target once per host.
func (r *Runner) trace(host, cmd string) {
	if r.dialed == nil { // zero-value Runner (tests, callers not using New)
		r.dialed = map[string]bool{}
	}
	if !r.dialed[host] {
		fmt.Fprintf(r.logw(), "  [dry-run] ssh %s %s\n", strings.Join(r.sshBaseArgs(), " "), r.target(host))
		r.dialed[host] = true
	}
	for _, line := range strings.Split(strings.TrimRight(cmd, "\n"), "\n") {
		fmt.Fprintf(r.logw(), "  [dry-run]   %s: %s\n", host, line)
	}
}

// wrapSudo runs an arbitrary (possibly multi-line) script as root.
func wrapSudo(cmd string) string {
	return "sudo bash -c " + shellQuote(cmd)
}

// shellQuote single-quotes s safely for POSIX shells.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// runExec runs a command with a timeout and returns its Result. A non-zero exit
// code is surfaced as an error so callers can branch on success cleanly.
//
// Declared as a var (not a plain func) so tests can substitute a fake and
// exercise the exec-shelling paths above it deterministically.
// timeout <= 0 means no deadline — used by callers whose command's real
// duration ckpctl cannot bound (e.g. an operator-invoked `velero backup
// create --wait`), where imposing any fixed ceiling risks killing a
// legitimately longer-running remote operation while it's still making
// progress.
var runExec = func(name string, args []string, stdin string, timeout time.Duration) (Result, error) {
	// Exactly one context+cancel pair, not one created then discarded when
	// the timeout branch replaces it — harmless with a bare Background()
	// parent (nothing to leak), but the discarded-cancel shape is exactly
	// what go vet's lostcancel check exists to catch (review).
	var ctx context.Context
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), timeout)
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()

	res := Result{
		Stdout: strings.TrimRight(out.String(), "\n"),
		Stderr: strings.TrimRight(errb.String(), "\n"),
	}
	if ctx.Err() == context.DeadlineExceeded {
		return res, fmt.Errorf("command timed out after %s", timeout)
	}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			res.Code = ee.ExitCode()
			// Summarize stderr first, THEN check for emptiness — not the
			// other way around. lastLines deliberately collapses
			// whitespace-only input to "" (same trailing-blank-line skip
			// as lastLine), so a raw res.Stderr == "" check would miss a
			// stderr that's present but entirely whitespace, falling
			// through to "exit N: " instead of stdout's real reason
			// (caught in review).
			msg := lastLines(res.Stderr, 3)
			if msg == "" {
				msg = lastLines(res.Stdout, 3)
			}
			// lastLines, not firstLine: a long-running remote
			// command (kubeadm init, helm, apt) routinely prints non-fatal
			// preflight warnings or progress on its EARLIEST output lines
			// and its actual, specific fatal reason on its LAST lines right
			// before exiting. firstLine here would surface exactly the
			// wrong end — hit live: a kubeadm init that successfully
			// generated certs, started the kubelet, and brought up a
			// healthy control plane, then failed at a later step, reported
			// only two early, non-fatal preflight [WARNING ...] lines as
			// "the" cause, completely hiding the real failure.
			//
			// A single lastLine is NOT enough here, unlike the tail window
			// errWithStderr (deploy.go) already uses: kubeadm's own
			// convention is to print the real reason as "error execution
			// phase X: <reason>" immediately followed by a generic "To see
			// the stack trace of this error execute with --v=5 or higher"
			// hint line — so a single-line grab reliably returns the
			// USELESS hint, not the reason, for this common, real failure
			// shape (verified against kubeadm's actual documented
			// behavior, not assumed). Many callers across this codebase
			// call Sudo/RunHost/Local directly and read this error without
			// ever going through errWithStderr's own 5-line window, so
			// this needed the same fix here, not just in deploy.go (caught
			// in review).
			//
			// Scope note (review): firstLine's other callers IN THIS FILE
			// (upload/download errors, keybootstrap.go) are untouched —
			// checked directly, both are short single-purpose commands
			// where first and last line are the same line anyway. That is
			// NOT a claim about firstLine everywhere: internal/addon,
			// internal/platform, internal/cis, internal/pack,
			// internal/etcdbackup, and cmd/ckpctl/clusterbackup_tick.go
			// each keep their own separate copy of this exact function,
			// unaffected by this fix. At least internal/addon/addon.go's
			// (used to summarize a failed multi-manifest `kubectl apply`,
			// e.g. KubeVirt/CDI/cert-manager installs) looks like the same
			// early-warnings/late-real-reason shape and is a plausible
			// candidate for the identical fix — deliberately not touched
			// here to keep this PR scoped to the incident that motivated
			// it, not a sweep of every firstLine in the codebase.
			return res, fmt.Errorf("exit %d: %s", res.Code, msg)
		}
		return res, err
	}
	return res, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// lastLines returns the last n lines of s, trailing blank/whitespace-only
// lines dropped before windowing (interior blank lines are left alone),
// joined with "; ". Used instead of a single lastLine at runExec's own
// error-construction call site above — see that comment for why one line
// alone isn't enough for kubeadm's real "reason line, then a generic
// stack-trace hint line" failure shape. This is deploy.go's lastLines,
// duplicated here rather than imported: internal/deploy already imports
// internal/runner, so the reverse import would be a cycle, and this
// codebase's own established convention (per review) is a small per-package
// copy of exactly this kind of helper rather than a shared internal/textutil
// package — firstLine itself already has ~7 independent copies across the
// codebase for the same reason.
func lastLines(s string, n int) string {
	if n <= 0 {
		return ""
	}
	lines := strings.Split(strings.TrimRight(s, "\r\n"), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, "\r")
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "; ")
}
