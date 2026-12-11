package deploy

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// randomSuffix names the staging file for one invocation. crypto/rand rather
// than a timestamp or a pid: two pipeline jobs starting in the same second on
// the same runner would collide on either of those, which is the race this is
// here to remove.
// regPassStagePrefix is where the password is staged on a node, and it is tmpfs
// on purpose — see the comment at its use. Named here so the tests assert the
// real path rather than a copy of it that a move would leave behind, still
// passing.
const regPassStagePrefix = "/run/.ckpctl-regpass-"

// stageBytes is the upload the password travels through, as a variable so a test
// can observe the BYTES that actually leave. The first version of the escaping
// test recomputed tomlBasic itself and asserted on its own arithmetic, so it
// passed with the production call reverted to the raw password — the exact shape
// of test this repo keeps getting caught by. Found while revert-testing.
var stageBytes = func(run *runner.Runner, n model.Node, b []byte, path, mode string, sudo bool) (runner.Result, error) {
	return run.UploadBytes(n, b, path, mode, sudo)
}

func randomSuffix() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// SetRegistryAuth adds (or replaces) a private-registry credential on every node
// of an EXISTING cluster.
//
// Credentials could only ever be set at deploy time. That is fine until the day
// a running cluster has to pull from somewhere new — a shared registry it was
// not built against, or a rotated password — and then the only route was editing
// containerd's config on every node by hand. On a cluster of any size that is
// both tedious and the sort of thing that gets half-done.
//
// The credential goes in containerd's CRI config, not in certs.d/hosts.toml,
// because hosts.toml cannot carry one. It is read at containerd start, so
// containerd is restarted — node by node, never all at once. Restarting
// containerd does not stop running containers, but it does briefly interrupt
// image pulls and kubelet's connection to it, so the nodes are done in sequence
// and each is checked before moving on.
func SetRegistryAuth(cfg *model.Config, run *runner.Runner, registry, user, pass string, log io.Writer) error {
	if strings.TrimSpace(registry) == "" {
		return fmt.Errorf("--registry is required: name the registry these credentials are for")
	}
	if strings.TrimSpace(user) == "" {
		return fmt.Errorf("--reg-user is required")
	}
	// The password is checked too, and this is not symmetry for its own sake.
	//
	// It used to be the one field nobody validated, so an empty value wrote
	//     password = ""
	// into containerd's config on EVERY node and then printed "done — credentials
	// are in place on every node". That is worse than passing no credential at
	// all: containerd goes on to offer a broken login where it would otherwise
	// have fallen back to pulling anonymously, so a registry that would have
	// worked now fails, and the run that broke it reported success.
	//
	// It matters most from a pipeline, where the value arrives from a secret. A
	// secret that is unset, or whose name was mistyped, expands to an empty string
	// in silence — there is no error for GitHub to report — and the first symptom
	// is pods failing to pull on the machines, long after the run went green.
	if strings.TrimSpace(pass) == "" {
		return fmt.Errorf("--reg-pass is required (or CKP_REG_PASSWORD): an empty password is " +
			"written to every node as a broken login, which fails pulls that would otherwise " +
			"have succeeded anonymously. For an anonymous registry, do not run registry-auth at all")
	}
	host := registryHost(strings.TrimRight(registry, "/"))
	if host == "" || host == "docker.io" {
		// Docker Hub authenticates under its API host, not its display name. A
		// credential filed under "docker.io" is simply never consulted.
		host = "registry-1.docker.io"
	}

	nodes := append(append([]model.Node{}, cfg.Masters...), cfg.Workers...)
	if len(nodes) == 0 {
		return fmt.Errorf("no nodes in the cluster config")
	}
	fmt.Fprintf(log, "setting credentials for %s on %d node(s), one at a time\n", host, len(nodes))

	// Staged per node, over ssh stdin, at 0600, and shredded by the script that
	// reads it. UploadBytes is the only path here that does NOT put its payload
	// in an argv — WriteFile base64s the content INTO the script, which is the
	// same exposure one step removed.
	//
	// Named per RUN. The name used to be a fixed constant while this comment
	// already claimed it was per-run — and the gap was not cosmetic: UploadBytes
	// randomises only its temporary file before atomically replacing the
	// destination, so two registry-auth runs against the same cluster raced on
	// one path. One run could read the OTHER run's password and install it, then
	// shred the file before its owner read it. A per-invocation name removes the
	// shared object entirely. Found in review.
	//
	// Under /run, which is tmpfs. It was under /etc/containerd, on the node's
	// disk. The staging and the script that consumes it are two separate ssh
	// commands, so a ckpctl killed between them — a cancelled pipeline job, a
	// closed laptop — never reaches the cleanup below, and the password stayed on
	// disk with nothing left to remove it. On tmpfs it is gone at the next boot
	// at the latest, and it never touches persistent storage at all. The window
	// itself closes properly only by streaming the value into the consuming shell
	// so no file exists; that is a change to how ckpctl talks to a node and is
	// not this one. Reported in review.
	suffix, err := randomSuffix()
	if err != nil {
		return fmt.Errorf("could not name the staging file: %w", err)
	}
	passPath := regPassStagePrefix + suffix
	for i, n := range nodes {
		fmt.Fprintf(log, "  [%d/%d] %s\n", i+1, len(nodes), n.Name)
		// TOML-ESCAPED, not raw. Moving the password out of the script kept it
		// off the process list but dropped the escaping the old inline path had
		// (tomlBasic), so a password containing " or \ closed the TOML field
		// early and containerd refused to parse the config — and one ending in a
		// newline lost it to $(cat), silently installing a different password
		// from the one given. Escaping here rather than in the script keeps the
		// staged bytes exactly what the config file needs. Found in review.
		stageErr := func() error {
			// Cleanup runs whatever happened, not only on a reported failure.
			//
			// The script shreds the file on its way through, so this is normally
			// a no-op. It matters when the report is wrong: an upload or a script
			// whose ssh response was lost is reported as an ERROR while the
			// remote side already completed, and an upload reported as an error
			// may still have landed — so a 0600 password could stay on the node
			// indefinitely, with the run believing it had failed before writing
			// anything. Removing it unconditionally costs one command and cannot
			// be wrong. Reported in review.
			defer func() {
				_, _ = run.Sudo(n, "shred -u "+shq(passPath)+" 2>/dev/null || rm -f "+shq(passPath))
			}()
			if _, err := stageBytes(run, n, []byte(tomlBasic(pass)), passPath, "0600", true); err != nil {
				return fmt.Errorf("stage the registry password: %w", err)
			}
			if _, err := run.Sudo(n, registryAuthScript(host, user, passPath)); err != nil {
				return err
			}
			return nil
		}()
		if stageErr != nil {
			return fmt.Errorf("%s: %w", n.Name, stageErr)
		}
	}
	fmt.Fprintf(log, "done — %s credentials are in place on every node\n", host)
	return nil
}

// registryAuthScript is idempotent: it strips any stanza for this host before
// writing one. Appending blindly — which is what the deploy-time path does, on a
// file it has just created — would stack duplicate blocks on every run, and
// containerd takes the LAST one, so a stale password could silently win.
func registryAuthScript(host, user, passPath string) string {
	return fmt.Sprintf(`set -euo pipefail
CFG=/etc/containerd/config.toml
[ -f "$CFG" ] || { echo "no $CFG on this node — is containerd installed?" >&2; exit 1; }

REGHOST=%s
REGUSER=%s
# The password is NOT in this script. It is streamed to a 0600 file over ssh
# stdin and read here, because this whole script becomes an argument to the
# local ssh command and to the remote sudo bash -c — so anything interpolated
# into it is readable with ps on the installer AND on this node for as long as
# the command runs. Moving the value from a ckpctl flag to an environment
# variable did not change that; only keeping it out of the script does.
# Reported in review.
REGPASS="$(cat %s)"
shred -u %s 2>/dev/null || rm -f %s

# 0600 BEFORE the password goes in, and on the backup too. The baseline creates
# config.toml with a plain redirect, so it is 0644 - and a registry password in a
# world-readable file is readable by every local user on the node and by any
# workload that mounts it. cp -a would otherwise carry that 0644 onto the backup,
# which keeps the PREVIOUS password after a rotation. Found in review.
cp -a "$CFG" "${CFG}.bak-ckpctl"
chmod 600 "$CFG" "${CFG}.bak-ckpctl"

# Drop an existing stanza for this host: the auth header line and the two
# key lines under it. Anything else in the file is left untouched.
python3 - "$CFG" "$REGHOST" <<'PY'
import re, sys
path, host = sys.argv[1], sys.argv[2]
src = open(path).read()
pat = re.compile(
    r'\n[ \t]*\[plugins\."io\.containerd\.grpc\.v1\.cri"\.registry\.configs\."'
    + re.escape(host) + r'"\.auth\][^\[]*', re.S)
open(path, 'w').write(pat.sub('\n', src))
PY

cat >> "$CFG" <<AUTH
    [plugins."io.containerd.grpc.v1.cri".registry.configs."$REGHOST".auth]
      username = "$REGUSER"
      password = "$REGPASS"
AUTH

# containerd reads this at start. Restarting does not stop running containers.
systemctl restart containerd
for i in $(seq 1 30); do
  crictl --runtime-endpoint unix:///run/containerd/containerd.sock version >/dev/null 2>&1 && break
  sleep 2
done
crictl --runtime-endpoint unix:///run/containerd/containerd.sock version >/dev/null 2>&1 \
  || { echo "containerd did not come back after the restart; config saved at ${CFG}.bak-ckpctl" >&2; exit 1; }
`, shq(tomlBasic(host)), shq(tomlBasic(user)), shq(passPath), shq(passPath), shq(passPath))
}
