package deploy

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/mirror"
	"github.com/coredgeio/ckpctl/internal/model"
)

// phaseStores stands up + seeds the local image registry ON a cluster node when
// the form selected a self-hosted local registry (the all-in-one / offline-seed
// case, auto-detected: the registry host is one of the cluster nodes).
//
//  1. run registry:2 on that node (systemd, :5000) over ssh, and
//  2. seed it by running our `mirror` from the OPERATOR through an `ssh -L`
//     tunnel — so only ssh must be reachable, nothing but registry:2 lands on
//     the node, and the operator's (un-throttled) internet does the upstream
//     pulls. The bastion later fetches the BYOH bundle from the public upstream
//     (see fetchBundle); the node pulls runtime images from its own :5000.
//
// No-op unless SelfHostedRegistry. OS packages are installed from the node's own
// internet during baseline (a local apt/yum repo seed is a scale-out concern).
func (d *Deployer) phaseStores() error {
	if !d.Cfg.SelfHostedRegistry {
		d.logf("    not self-hosted; skipping (registry is online/external)")
		return nil
	}
	host := registryHost(strings.TrimRight(d.Cfg.Registry, "/"))
	if i := strings.IndexByte(host, ':'); i >= 0 { // drop the :port
		host = host[:i]
	}
	node, ok := d.nodeByIP(host)
	if !ok {
		return fmt.Errorf("self-hosted registry host %q is not one of the cluster nodes", host)
	}
	if err := d.setupNodeRegistry(node); err != nil {
		return err
	}
	return d.seedNodeRegistry(node)
}

// nodeByIP finds the cluster node whose management or advertise IP equals ip.
func (d *Deployer) nodeByIP(ip string) (model.Node, bool) {
	for _, n := range d.Cfg.AllNodes() {
		if n.MgmtIP == ip || n.AdvertiseIP() == ip {
			return n, true
		}
	}
	return model.Node{}, false
}

// setupNodeRegistry installs + starts registry:2 on the node (idempotent).
func (d *Deployer) setupNodeRegistry(node model.Node) error {
	const script = `set -e
if [ ! -x /usr/local/bin/registry ]; then
  ARCH=$(uname -m); case "$ARCH" in x86_64) RA=amd64;; aarch64|arm64) RA=arm64;; *) RA=amd64;; esac
  curl -fsSL "https://github.com/distribution/distribution/releases/download/v3.1.1/registry_3.1.1_linux_${RA}.tar.gz" -o /tmp/ckp-registry.tgz
  tar -xzf /tmp/ckp-registry.tgz -C /usr/local/bin registry
fi
mkdir -p /var/lib/registry
cat > /etc/ckp-registry-config.yml <<CFG
version: 0.1
log: { level: warn }
storage: { filesystem: { rootdirectory: /var/lib/registry } }
http: { addr: 0.0.0.0:5000 }
CFG
cat > /etc/systemd/system/ckp-registry.service <<UNIT
[Unit]
Description=CKP local image registry
After=network.target
[Service]
ExecStart=/usr/local/bin/registry serve /etc/ckp-registry-config.yml
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now ckp-registry
sleep 2
curl -fsS http://localhost:5000/v2/ >/dev/null && echo "registry up on :5000"`
	return d.sudoStep(node, "set up local image registry (registry:2 on :5000)", script)
}

// seedNodeRegistry seeds the node's registry by mirroring the CKP images from the
// public upstream through an `ssh -L` tunnel (operator -> node:5000).
func (d *Deployer) seedNodeRegistry(node model.Node) error {
	if d.Run.DryRun {
		d.logf("    [dry-run] would seed %s:5000 by mirroring %s through an ssh -L tunnel", node.MgmtIP, model.DefaultCKPRegistry)
		return nil
	}

	localPort, err := freeLocalPort()
	if err != nil {
		return fmt.Errorf("pick local tunnel port: %w", err)
	}
	tunnelSpec := fmt.Sprintf("127.0.0.1:%d:localhost:5000", localPort)

	args := []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", "ConnectTimeout=15",
		"-o", "ExitOnForwardFailure=yes",
		"-N", "-L", tunnelSpec,
	}
	if d.Run.Key != "" {
		args = append(args, "-i", d.Run.Key, "-o", "IdentitiesOnly=yes")
	}
	target := node.MgmtIP
	if d.Run.User != "" {
		target = d.Run.User + "@" + node.MgmtIP
	}
	args = append(args, target)

	d.logf("    seeding %s:5000 via ssh tunnel 127.0.0.1:%d (mirror from %s)", node.MgmtIP, localPort, model.DefaultCKPRegistry)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tunnel := exec.CommandContext(ctx, "ssh", args...)
	tunnel.Stdin = nil
	if err := tunnel.Start(); err != nil {
		return fmt.Errorf("start ssh tunnel: %w", err)
	}
	defer func() { cancel(); _ = tunnel.Wait() }()

	if err := waitForPort(fmt.Sprintf("127.0.0.1:%d", localPort), 15*time.Second); err != nil {
		return fmt.Errorf("ssh tunnel to %s:5000 not ready: %w", node.MgmtIP, err)
	}

	calVer := d.Cfg.CalicoVersion
	if calVer == "" {
		calVer = model.DefaultCalicoVersion
	}
	kubeVIPVer := d.Cfg.KubeVIP.Version
	if kubeVIPVer == "" {
		kubeVIPVer = model.DefaultKubeVIPVersion(d.Cfg.K8sVersion)
	}
	if err := mirror.Run(mirror.Options{
		K8sVersion:        d.Cfg.K8sVersion,
		OS:                d.Cfg.OS,
		Source:            model.DefaultCKPRegistry, // public upstream; operator's internet does the pulls
		To:                fmt.Sprintf("127.0.0.1:%d", localPort),
		ToPlain:           true,
		WithCalico:        d.Cfg.CNI == model.CNICalico,
		CalicoVer:         calVer,
		WithKubeVIP:       d.Cfg.KubeVIPEnabled(),
		KubeVIPVer:        kubeVIPVer,
		WithMetricsServer: !d.Cfg.NoMetricsServer, // cmdDeploy installs it by default post-deploy; mirror it into the self-hosted registry too, or that install just warns "not found" every time
		MetricsServerVer:  model.DefaultMetricsServerChartVersion,
		MetricsServerTag:  model.DefaultMetricsServerImageTag,
		Log:               d.Log,
	}); err != nil {
		return fmt.Errorf("seed self-hosted registry on %s: %w", node.MgmtIP, err)
	}
	d.logf("    self-hosted registry seeded on %s:5000", node.MgmtIP)
	return nil
}

// freeLocalPort returns an unused localhost TCP port.
func freeLocalPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// waitForPort polls addr until it accepts a connection or the timeout elapses.
func waitForPort(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = c.Close()
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("timed out after %s", timeout)
}
