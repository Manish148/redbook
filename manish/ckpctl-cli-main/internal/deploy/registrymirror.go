package deploy

import (
	"fmt"
	"io"
	"strings"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// SetRegistryMirror points an EXISTING cluster's pulls for one upstream registry
// at a mirror, without touching the images' names.
//
// This exists because a payload bakes its registry host into every image
// reference at build time. That makes an artifact site-specific: the same
// Cloud Orbiter build cannot be installed at a site that pulls from somewhere
// else, and the only remedies were to rebuild per site or to hand-edit
// containerd on every node.
//
// A mirror removes the problem at the right layer. The payload keeps naming
// docker.io; the nodes are told that docker.io is served from the local Harbor,
// and containerd rewrites the request as it pulls. One artifact, any site.
//
// Two details that are easy to get wrong, and silent when they are:
//
//   - A Harbor proxy-cache project lives under a path (…/v2/<project>), not at
//     the host root, so the mirror URL carries that prefix and override_path
//     must be set. Without override_path containerd appends the full upstream
//     path to the prefix and every pull 404s.
//   - hosts.toml cannot hold a credential. A private mirror needs
//     SetRegistryAuth for the MIRROR's host as well, which is a separate call
//     against a different file. Configuring only the mirror gives an
//     unauthorized pull; configuring only the credential leaves pulls going
//     upstream. This function says so rather than letting it be discovered later.
//
// certs.d is read at pull time, so unlike a credential this needs no containerd
// restart — which is why nothing here interrupts the node.
func SetRegistryMirror(cfg *model.Config, run *runner.Runner, upstream, mirror string, log io.Writer) error {
	up := registryHost(strings.TrimRight(strings.TrimSpace(upstream), "/"))
	if up == "" {
		return fmt.Errorf("--upstream is required: the registry the images are NAMED after (e.g. docker.io)")
	}
	mir := strings.TrimRight(strings.TrimSpace(mirror), "/")
	if mir == "" {
		return fmt.Errorf("--mirror is required: where those images should actually be pulled from " +
			"(e.g. registry.coredge.io/cdc)")
	}
	// The mirror is given the way a person writes it — host, optionally followed
	// by a proxy project path. Split it back into the URL containerd wants.
	scheme := "https://"
	if cfg.RegistryPlain {
		scheme = "http://"
	}
	mirrorHost, path, hasPath := strings.Cut(mir, "/")
	url := scheme + mirrorHost + "/v2"
	if hasPath && path != "" {
		url += "/" + strings.Trim(path, "/")
	}

	// The fallback server, used when the mirror does not have the image. For
	// Docker Hub the directory is named docker.io — that is the name in image
	// references — but the registry actually answers on registry-1.docker.io.
	// Writing the display name here makes every fallback pull fail to resolve,
	// and only when the mirror misses, which is the hardest case to reproduce.
	upstreamAPI := up
	if upstreamAPI == "docker.io" {
		upstreamAPI = "registry-1.docker.io"
	}

	nodes := append(append([]model.Node{}, cfg.Masters...), cfg.Workers...)
	if len(nodes) == 0 {
		return fmt.Errorf("no nodes in the cluster config")
	}

	fmt.Fprintf(log, "pointing %s at %s on %d node(s)\n", up, url, len(nodes))
	for i, n := range nodes {
		fmt.Fprintf(log, "  [%d/%d] %s\n", i+1, len(nodes), n.Name)
		if _, err := run.Sudo(n, registryMirrorScript(up, upstreamAPI, url)); err != nil {
			return fmt.Errorf("%s: %w", n.Name, err)
		}
	}
	fmt.Fprintf(log, "done — pulls for %s now go to %s\n", up, url)
	fmt.Fprintf(log, "note: if %s needs a login, set it too:\n"+
		"  ckpctl registry-auth --registry %s --reg-user <user> --reg-pass <pass>\n",
		mirrorHost, mirrorHost)
	return nil
}

// registryMirrorScript writes certs.d/<upstream>/hosts.toml. It replaces the
// file rather than editing it: hosts.toml describes one upstream and nothing
// else, so there is no unrelated content to preserve, and rewriting keeps a
// re-run idempotent.
func registryMirrorScript(upstream, upstreamAPI, mirrorURL string) string {
	return fmt.Sprintf(`set -euo pipefail
UP=%s
UPAPI=%s
URL=%s
DIR="/etc/containerd/certs.d/$UP"

[ -d /etc/containerd ] || { echo "no /etc/containerd on this node — is containerd installed?" >&2; exit 1; }
mkdir -p "$DIR"
[ -f "$DIR/hosts.toml" ] && cp -a "$DIR/hosts.toml" "$DIR/hosts.toml.bak-ckpctl"

cat > "$DIR/hosts.toml" <<TOML
server = "https://$UPAPI"

[host."$URL"]
  capabilities = ["pull", "resolve"]
  override_path = true
TOML

# certs.d is consulted at PULL time, so this takes effect immediately and no
# containerd restart is needed. Confirm containerd can still be talked to
# anyway, so a broken node is reported here and not at the next deploy.
crictl --runtime-endpoint unix:///run/containerd/containerd.sock version >/dev/null 2>&1 \
  || { echo "containerd is not responding on this node" >&2; exit 1; }
echo "wrote $DIR/hosts.toml"
`, shq(upstream), shq(upstreamAPI), shq(mirrorURL))
}
