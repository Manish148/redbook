package deploy

import (
	"bytes"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

func mirrorCfg() *model.Config {
	return &model.Config{
		DryRun:  true,
		Masters: []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}},
	}
}

// A Harbor proxy-cache project is served under a path, not at the host root.
// Without override_path containerd appends the whole upstream path to that
// prefix and every pull 404s — while the config looks perfectly reasonable.
func TestMirrorURLCarriesTheProxyPathAndOverridesIt(t *testing.T) {
	script := registryMirrorScript("docker.io", "registry-1.docker.io",
		"https://registry.coredge.io/v2/cdc")
	for _, want := range []string{
		`URL='https://registry.coredge.io/v2/cdc'`,
		"override_path = true",
		`capabilities = ["pull", "resolve"]`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("missing %q in:\n%s", want, script)
		}
	}
}

// The certs.d DIRECTORY is named for the registry as images spell it, but the
// fallback `server` must be the host that actually answers. For Docker Hub those
// differ, and using the display name breaks only the fallback path — the case
// that shows up rarely and is hardest to reproduce.
func TestDockerHubFallbackUsesTheAPIHostNotTheDisplayName(t *testing.T) {
	script := registryMirrorScript("docker.io", "registry-1.docker.io", "https://h/v2/cdc")
	if !strings.Contains(script, `UP='docker.io'`) {
		t.Error("the certs.d directory must be named docker.io, as images spell it")
	}
	if !strings.Contains(script, `UPAPI='registry-1.docker.io'`) {
		t.Error("the fallback server must be registry-1.docker.io, which is what answers")
	}
	if strings.Contains(script, `server = "https://$UP"`) {
		t.Error("server must use the API host, not the display name")
	}
}

// A mirror that needs no restart is the whole reason certs.d is used for this
// rather than containerd's main config.
func TestMirrorDoesNotRestartContainerd(t *testing.T) {
	script := registryMirrorScript("docker.io", "registry-1.docker.io", "https://h/v2/cdc")
	if strings.Contains(script, "systemctl restart containerd") {
		t.Error("certs.d is read at pull time; restarting would interrupt the node for nothing")
	}
}

func TestMirrorRequiresBothRegistries(t *testing.T) {
	var out bytes.Buffer
	cfg := mirrorCfg()
	run := runner.New(cfg)
	if err := SetRegistryMirror(cfg, run, "", "registry.coredge.io/cdc", &out); err == nil {
		t.Error("an empty --upstream must be refused, not silently mirror nothing")
	}
	if err := SetRegistryMirror(cfg, run, "docker.io", "", &out); err == nil {
		t.Error("an empty --mirror must be refused")
	}
}

// A bare host, with no proxy project, must still produce a valid /v2 endpoint.
func TestMirrorWithoutAProxyPath(t *testing.T) {
	var out bytes.Buffer
	cfg := mirrorCfg()
	run := runner.New(cfg)
	if err := SetRegistryMirror(cfg, run, "docker.io", "mirror.example.com", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "https://mirror.example.com/v2") {
		t.Errorf("expected a bare /v2 endpoint, got:\n%s", out.String())
	}
}
