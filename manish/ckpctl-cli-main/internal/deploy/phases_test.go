package deploy

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// TestBaselineCommonRaisesInotifyLimits pins the fix for a crash-loop found
// live during a Multus PR review (#71): the default fs.inotify.max_user_instances
// (128) is too low for a busy control-plane node — the thick Multus plugin
// (which watches /host/etc/cni/net.d) wanted 153 instances on a node running
// 60 pods and crash-looped with "too many open files". This is a general node
// need, not Multus-specific, so it belongs in the shared baseline sysctls
// every node gets, not documented as a per-add-on prerequisite.
// TestDeriveJoinDoesNotSwallowStderr pins a real bug found live: all three
// kubeadm commands deriveJoin runs to build the join/upload-certs output
// redirected stderr to /dev/null, INSIDE the remote script, before ckpctl's
// own error capturing ever got a chance to see it. Combined with `set -e`
// (the script aborts before its own "echo JOIN=$JOIN" line ever runs on
// failure) and errWithStderr only appending stderr when it is non-empty,
// a failing kubeadm command produced the exact observed failure:
// "derive join command: exit 1: " with nothing after it, no matter what
// kubeadm's real reason was (hit live on a real airgap install, "co-offline"
// environment, control-plane-join phase). $(...) command substitution only
// ever captures stdout, never stderr, so removing the redirect changes
// nothing about a successful run's captured JOIN/CERTKEY value, it only
// stops discarding the one thing needed to diagnose a real failure.
func TestDeriveJoinDoesNotSwallowStderr(t *testing.T) {
	cfg := &model.Config{
		K8sVersion: "1.35.6",
		Masters: []model.Node{
			{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster},
			{Name: "master-2", MgmtIP: "10.0.0.2", Role: model.RoleMaster},
		},
	}
	var buf bytes.Buffer
	run := runner.New(&model.Config{DryRun: true})
	run.Log = &buf
	d := &Deployer{Cfg: cfg, Run: run, Log: &buf}
	boot, ok := cfg.Bootstrap()
	if !ok {
		t.Fatal("expected a bootstrap master")
	}
	if _, _, err := d.deriveJoin(boot, true); err != nil {
		t.Fatalf("deriveJoin: %v", err)
	}
	traced := buf.String()
	for _, want := range []string{
		"kubeadm token create --print-join-command)",
		"upload-certs --config",
	} {
		if !strings.Contains(traced, want) {
			t.Errorf("expected %q in the traced deriveJoin script:\n%s", want, traced)
		}
	}
	if strings.Contains(traced, "2>/dev/null") {
		t.Errorf("deriveJoin's script must not redirect any kubeadm command's stderr away, that's the exact bug this pins:\n%s", traced)
	}
}

// TestPhaseControlPlaneJoinReconcilesBootstrapKubeVIPFirst: a resumed deploy
// skips control-plane-init, so the bootstrap's own kube-vip manifest must be
// reconciled here too, before deriveJoin runs against it.
func TestPhaseControlPlaneJoinReconcilesBootstrapKubeVIPFirst(t *testing.T) {
	cfg := &model.Config{
		K8sVersion: "1.35.6",
		VIP:        "10.0.0.100",
		KubeVIP:    model.KubeVIP{Image: "registry.local:5000/coredgeio/kube-vip", Version: "v1.1.1"},
		Masters: []model.Node{
			{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster},
			{Name: "master-2", MgmtIP: "10.0.0.2", Role: model.RoleMaster},
		},
	}
	var buf bytes.Buffer
	run := runner.New(&model.Config{DryRun: true})
	run.Log = &buf
	run.CmdTimeout = 2 * time.Second // nodeJoined now really dials boot; keep the fake IP fast to fail
	d := &Deployer{Cfg: cfg, Run: run, Log: &buf}
	if err := d.phaseControlPlaneJoin(); err != nil {
		t.Fatalf("phaseControlPlaneJoin: %v", err)
	}
	traced := buf.String()

	bootInstallIdx := strings.Index(traced, "[master-1] install kube-vip static pod")
	deriveJoinIdx := strings.Index(traced, "kubeadm token create --print-join-command")
	if bootInstallIdx == -1 {
		t.Fatalf("expected phaseControlPlaneJoin to reconcile the bootstrap's own kube-vip manifest, got:\n%s", traced)
	}
	if deriveJoinIdx == -1 {
		t.Fatalf("expected deriveJoin's script to appear in the trace, got:\n%s", traced)
	}
	if bootInstallIdx > deriveJoinIdx {
		t.Errorf("expected the bootstrap's kube-vip manifest to be reconciled BEFORE deriveJoin runs against it — otherwise a resumed deploy fails identically against a VIP kube-vip never actually claimed, got:\n%s", traced)
	}
}

// TestPhaseControlPlaneJoinPropagatesWhenBootPreexisted: on a resume where
// control-plane-init already completed in a prior run, boot is asserted
// healthy just like AddNodes — a query failure must propagate, not be
// misread as "these nodes are new".
func TestPhaseControlPlaneJoinPropagatesWhenBootPreexisted(t *testing.T) {
	cfg := &model.Config{
		K8sVersion: "1.35.6",
		VIP:        "10.0.0.100",
		Masters: []model.Node{
			{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster},
			{Name: "master-2", MgmtIP: "10.0.0.2", Role: model.RoleMaster},
		},
	}
	run := runner.New(&model.Config{DryRun: true})
	run.CmdTimeout = 2 * time.Second
	d := &Deployer{Cfg: cfg, Run: run, Log: &bytes.Buffer{}, bootPreexisted: true}
	if err := d.phaseControlPlaneJoin(); err == nil {
		t.Error("expected a boot query failure to propagate when control-plane-init already completed in a prior run")
	}
}

// TestPhaseWorkersJoinReconcilesBootstrapKubeVIPFirst: same gap as
// control-plane-join, but for a single-master + VIP + workers cluster, whose
// only deriveJoin call is here (control-plane-join no-ops for one master).
func TestPhaseWorkersJoinReconcilesBootstrapKubeVIPFirst(t *testing.T) {
	cfg := &model.Config{
		K8sVersion: "1.35.6",
		VIP:        "10.0.0.100",
		KubeVIP:    model.KubeVIP{Image: "registry.local:5000/coredgeio/kube-vip", Version: "v1.1.1"},
		Masters:    []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
		Workers:    []model.Node{{Name: "worker-1", MgmtIP: "10.0.0.2", Role: model.RoleWorker}},
	}
	var buf bytes.Buffer
	run := runner.New(&model.Config{DryRun: true})
	run.Log = &buf
	run.CmdTimeout = 2 * time.Second
	d := &Deployer{Cfg: cfg, Run: run, Log: &buf}
	if err := d.phaseWorkersJoin(); err != nil {
		t.Fatalf("phaseWorkersJoin: %v", err)
	}
	traced := buf.String()

	bootInstallIdx := strings.Index(traced, "[master-1] install kube-vip static pod")
	deriveJoinIdx := strings.Index(traced, "kubeadm token create --print-join-command")
	if bootInstallIdx == -1 || deriveJoinIdx == -1 || bootInstallIdx > deriveJoinIdx {
		t.Errorf("expected the bootstrap's kube-vip manifest reconciled before deriveJoin in phaseWorkersJoin, got:\n%s", traced)
	}
}

// TestPhaseWorkersJoinPropagatesWhenBootPreexisted: same as the
// control-plane-join case, for the single-master + workers path.
func TestPhaseWorkersJoinPropagatesWhenBootPreexisted(t *testing.T) {
	cfg := &model.Config{
		K8sVersion: "1.35.6",
		Masters:    []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
		Workers:    []model.Node{{Name: "worker-1", MgmtIP: "10.0.0.2", Role: model.RoleWorker}},
	}
	run := runner.New(&model.Config{DryRun: true})
	run.CmdTimeout = 2 * time.Second
	d := &Deployer{Cfg: cfg, Run: run, Log: &bytes.Buffer{}, bootPreexisted: true}
	if err := d.phaseWorkersJoin(); err == nil {
		t.Error("expected a boot query failure to propagate when control-plane-init already completed in a prior run")
	}
}

// TestAddNodesRequiresBootHealthy: AddNodes asserts boot already works, so a
// membership-check failure against it must fail the command, never be read
// as "everything is new" (that plan reconcile-before-deriveJoin ordering is
// covered by the phases.go-side tests, unreachable here since this now
// fails at the earlier membership check with a fake boot).
func TestAddNodesRequiresBootHealthy(t *testing.T) {
	cfg := &model.Config{
		K8sVersion: "1.35.6",
		VIP:        "10.0.0.100",
		KubeVIP:    model.KubeVIP{Image: "registry.local:5000/coredgeio/kube-vip", Version: "v1.1.1"},
		Masters: []model.Node{
			{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster},
			{Name: "master-2", MgmtIP: "10.0.0.2", Role: model.RoleMaster},
		},
		Workers: []model.Node{{Name: "worker-1", MgmtIP: "10.0.0.3", Role: model.RoleWorker}},
	}
	run := runner.New(&model.Config{DryRun: true})
	run.CmdTimeout = 2 * time.Second
	d := &Deployer{Cfg: cfg, Run: run, Log: &bytes.Buffer{}, State: &State{}}
	if err := d.AddNodes(); err == nil {
		t.Error("expected AddNodes to fail when boot's membership can't be verified, not silently plan a rejoin")
	}
}

// TestNodeJoinedScript: query must be an API check, not a filesystem check.
func TestNodeJoinedScript(t *testing.T) {
	got := nodeJoinedScript("worker-2")
	if !strings.Contains(got, "kubectl get node 'worker-2' --ignore-not-found --no-headers --request-timeout=20s") {
		t.Errorf("expected a bounded --ignore-not-found API membership query for worker-2, got:\n%s", got)
	}
	if strings.Contains(got, "kubelet.conf") {
		t.Errorf("expected no local-filesystem check, got:\n%s", got)
	}
}

// TestNodeJoinedBootQueryFailure: swallowed under --dry-run, propagated on a real run.
func TestNodeJoinedBootQueryFailure(t *testing.T) {
	cfg := &model.Config{Masters: []model.Node{{Name: "master-1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}}}
	boot := model.Node{Name: "master-1", MgmtIP: "203.0.113.1"} // RFC 5737 TEST-NET, unroutable
	node := model.Node{Name: "worker-2", MgmtIP: "10.0.0.5", Role: model.RoleWorker}

	t.Run("dry-run swallows it when boot health isn't required", func(t *testing.T) {
		run := runner.New(&model.Config{DryRun: true})
		run.CmdTimeout = 2 * time.Second
		d := &Deployer{Cfg: cfg, Run: run, Log: &bytes.Buffer{}}
		joined, err := d.nodeJoined(boot, node, false)
		if err != nil {
			t.Fatalf("expected a dry-run query failure to be swallowed, got: %v", err)
		}
		if joined {
			t.Error("expected joined=false when boot's API can't be queried")
		}
	})

	t.Run("dry-run propagates it when boot health is required", func(t *testing.T) {
		run := runner.New(&model.Config{DryRun: true})
		run.CmdTimeout = 2 * time.Second
		d := &Deployer{Cfg: cfg, Run: run, Log: &bytes.Buffer{}}
		if _, err := d.nodeJoined(boot, node, true); err == nil {
			t.Error("expected a query failure to be returned for AddNodes' caller, not swallowed as 'not joined'")
		}
	})

	t.Run("real run always propagates it", func(t *testing.T) {
		run := runner.New(&model.Config{})
		run.CmdTimeout = 2 * time.Second
		d := &Deployer{Cfg: cfg, Run: run, Log: &bytes.Buffer{}}
		if _, err := d.nodeJoined(boot, node, false); err == nil {
			t.Error("expected a real-run query failure to be returned, not swallowed as 'not joined'")
		}
	})

	// Both the key probe and the password fallback fail here; must still swallow, not error.
	t.Run("dry-run with password still swallows if both fail", func(t *testing.T) {
		run := runner.New(&model.Config{DryRun: true, SSHPassword: "irrelevant"})
		run.CmdTimeout = 2 * time.Second
		d := &Deployer{Cfg: cfg, Run: run, Log: &bytes.Buffer{}}
		joined, err := d.nodeJoined(boot, node, false)
		if err != nil {
			t.Fatalf("expected the swallow to still apply once the password fallback also fails, got: %v", err)
		}
		if joined {
			t.Error("expected joined=false")
		}
	})

	// requireBootHealthy=true so the combined error propagates instead of
	// being swallowed, letting us inspect that it kept both diagnostics.
	t.Run("propagated failure keeps both the key and password errors", func(t *testing.T) {
		run := runner.New(&model.Config{DryRun: true, SSHPassword: "irrelevant"})
		run.CmdTimeout = 2 * time.Second
		d := &Deployer{Cfg: cfg, Run: run, Log: &bytes.Buffer{}}
		_, err := d.nodeJoined(boot, node, true)
		if err == nil {
			t.Fatal("expected an error")
		}
		if !strings.Contains(err.Error(), "key auth:") || !strings.Contains(err.Error(), "password fallback:") {
			t.Errorf("expected both the key-auth and password-fallback failures preserved, got: %v", err)
		}
	})
}

func TestBaselineCommonRaisesInotifyLimits(t *testing.T) {
	for _, want := range []string{
		"fs.inotify.max_user_instances",
		"fs.inotify.max_user_watches",
	} {
		if !strings.Contains(baselineCommon, want) {
			t.Errorf("baselineCommon missing sysctl %q", want)
		}
	}
}

// The CIS kubelet-serving approver decodes each request with openssl and FAILS
// CLOSED when it is absent, so a node without the CLI cannot complete a CIS
// deploy or node add at all. It is not a kubeadm prerequisite and minimal
// images do not all carry it, so ckpctl has to ask for it (Copilot review).
//
// This reads the INSTALL INVOCATION, not the block. The first version searched
// the whole block and passed even with openssl removed from the package list,
// because the warning text below it also says "openssl" — a test that could
// not fail.
func TestOpenSSLIsInstalledAsAPrerequisiteOnBothOSFamilies(t *testing.T) {
	for _, tc := range []struct{ name, os string }{
		{"debian", model.OSUbuntu},
		{"rhel", model.OSRHEL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Deployer{Cfg: &model.Config{OS: tc.os}}
			block := d.kubeOSPrereqBlock()

			var install string
			for _, line := range strings.Split(block, "\n") {
				if strings.Contains(line, " install ") || strings.Contains(line, "install -y") {
					install = line
					break
				}
			}
			if install == "" {
				t.Fatalf("no package install command in the %s prerequisites:\n%s", tc.name, block)
			}
			if !strings.Contains(install, "openssl") {
				t.Errorf("%s prerequisites do not install openssl, so a minimal image fails "+
					"every CIS deploy before a single CSR is read:\n%s", tc.name, install)
			}
			// Guard the guard: the line found must be the real one.
			if !strings.Contains(install, "socat") {
				t.Errorf("the line checked is not the kube prerequisite install: %s", install)
			}
		})
	}
}

// A fresh CIS deploy must assert the file controls even when the certificate
// approval fails, for the same reason node add must: they are unrelated
// controls and one failing is not a reason to leave the other unapplied.
func TestDeployPostValidateHardensEvenWhenCSRApprovalFails(t *testing.T) {
	bin := t.TempDir()
	capture := filepath.Join(bin, "cmds")
	stub := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + capture + "\n" +
		"case \"$*\" in\n" +
		"  *WAIT_NODES*) echo 'ERROR: refusing to approve'; exit 1 ;;\n" +
		"esac\necho ok\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	var buf bytes.Buffer
	d, _ := hardeningTestDeployer(&buf, model.HardeningCIS)
	d.Cfg.SSHUser = "root"
	d.Run.DryRun = false

	err := d.phasePostValidate()
	if err == nil {
		t.Fatalf("a failed certificate approval was not reported at all:\n%s", buf.String())
	}
	b, rerr := os.ReadFile(capture)
	if rerr != nil {
		t.Fatalf("nothing was run over ssh: %v", rerr)
	}
	if !strings.Contains(string(b), "node hardening applied") {
		t.Fatalf("post-validate skipped the file controls because the approval failed "+
			"first:\n--- error ---\n%v", err)
	}
}

// The Calico path must not let a config value reach the root shell unquoted.
//
// Its registry host, chart reference and version all come from the config or
// the command line, and the script they land in runs as root on the bootstrap
// node. The add-on path had the identical shape and was fixed one value at a
// time across three review rounds; without a test here, either of these
// independent fixes regresses unnoticed. Reported in review.
func TestCalicoPassesNoConfigValueToTheRootShellUnquoted(t *testing.T) {
	const payload = `evil.example.com;id`
	cfg := &model.Config{
		Masters:       []model.Node{{Name: "m1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
		Registry:      payload,
		CalicoVersion: `3.30.6;id`,
		RegUser:       "u",
		RegPass:       "p",
		PodCIDR:       "10.244.0.0/16",
		DryRun:        true,
	}
	var trace strings.Builder
	run := runner.New(cfg)
	run.Log = &trace
	d := &Deployer{Cfg: cfg, Run: run, Log: io.Discard}

	_ = d.cniCalico()

	// AND the upstream branch. The registry above is private, which selects the
	// Helm path — so the first version of this test proved nothing about the
	// other half of the same function, where the manifest URL and the status
	// line are built from the same operator version. An empty registry selects
	// it. Reported in review.
	upstream := &model.Config{
		Masters:       []model.Node{{Name: "m1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
		CalicoVersion: `v3.28.0;id`,
		PodCIDR:       "10.244.0.0/16",
		DryRun:        true,
	}
	upRun := runner.New(upstream)
	upRun.Log = &trace
	_ = (&Deployer{Cfg: upstream, Run: upRun, Log: io.Discard}).cniCalico()

	got := trace.String()
	if !strings.Contains(got, ";id") {
		t.Fatalf("neither payload reached the generated script — this test would pass on any "+
			"code at all:\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") {
		if strings.Contains(outsideSingleQuotes(line), ";id") {
			t.Errorf("a config value reaches the root shell unquoted:\n  %s", strings.TrimSpace(line))
		}
	}
}

// calicoNodeAddressAutodetection must never fall back to firstFound (NGCO-718: a stray leftover interface from a prior CNI's uninstall can hijack it).
func TestCalicoNodeAddressAutodetection(t *testing.T) {
	if got, want := calicoNodeAddressAutodetection(""), "kubernetes: NodeInternalIP"; got != want {
		t.Errorf("calicoNodeAddressAutodetection(\"\") = %q, want %q", got, want)
	}
	if got, want := calicoNodeAddressAutodetection("  "), "kubernetes: NodeInternalIP"; got != want {
		t.Errorf("calicoNodeAddressAutodetection(whitespace) = %q, want %q", got, want)
	}
	if got, want := calicoNodeAddressAutodetection("eth1"), "interface: eth1"; got != want {
		t.Errorf("calicoNodeAddressAutodetection(\"eth1\") = %q, want %q", got, want)
	}
}

// The upstream/public Calico path must emit kubernetes: NodeInternalIP by default and never firstFound (NGCO-718).
func TestCalicoUpstreamDefaultsToNodeInternalIP(t *testing.T) {
	cfg := &model.Config{
		Masters:       []model.Node{{Name: "m1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
		CalicoVersion: "v3.30.6",
		PodCIDR:       "10.244.0.0/16",
		DryRun:        true,
	}
	var trace strings.Builder
	run := runner.New(cfg)
	run.Log = &trace
	d := &Deployer{Cfg: cfg, Run: run, Log: io.Discard}
	_ = d.cniCalico()

	got := trace.String()
	if !strings.Contains(got, "kubernetes: NodeInternalIP") {
		t.Errorf("expected kubernetes: NodeInternalIP, got:\n%s", got)
	}
	if strings.Contains(got, "firstFound") {
		t.Errorf("must never emit firstFound, got:\n%s", got)
	}
}

// The Coredge Helm values (private-registry path) must emit kubernetes: NodeInternalIP by default and never firstFound (NGCO-718). UploadBytes only traces a byte count under DryRun, so this calls calicoHelmValues directly rather than tracing cniCalicoHelm.
func TestCalicoHelmValuesDefaultsToNodeInternalIP(t *testing.T) {
	got := calicoHelmValues("reg", "Enabled", "10.244.0.0/16", "IPIP", "Always", "Never", calicoNodeAddressAutodetection(""), "", "reg", "proj")
	if !strings.Contains(got, "kubernetes: NodeInternalIP") {
		t.Errorf("expected kubernetes: NodeInternalIP, got:\n%s", got)
	}
	if strings.Contains(got, "firstFound") {
		t.Errorf("must never emit firstFound, got:\n%s", got)
	}
}

// --network-interface must still override NodeInternalIP for multi-NIC operators.
func TestCalicoInstallHonorsNetworkInterfaceOverride(t *testing.T) {
	cfg := &model.Config{
		Masters:          []model.Node{{Name: "m1", MgmtIP: "10.0.0.1", Role: model.RoleMaster}},
		CalicoVersion:    "v3.30.6",
		PodCIDR:          "10.244.0.0/16",
		NetworkInterface: "eth1",
		DryRun:           true,
	}
	var trace strings.Builder
	run := runner.New(cfg)
	run.Log = &trace
	d := &Deployer{Cfg: cfg, Run: run, Log: io.Discard}
	_ = d.cniCalico()

	got := trace.String()
	if !strings.Contains(got, "interface: eth1") {
		t.Errorf("expected interface: eth1, got:\n%s", got)
	}
	if strings.Contains(got, "NodeInternalIP") || strings.Contains(got, "firstFound") {
		t.Errorf("explicit --network-interface must not fall back to NodeInternalIP or firstFound, got:\n%s", got)
	}
}

// outsideSingleQuotes returns what the shell would treat as syntax rather than
// as literal text: everything not inside a single-quoted span.
//
// Splitting on whitespace and asking whether each field contains a quote does
// not work, because a correctly quoted string containing spaces produces fields
// with no quote in them at all — the first version of the test above reported
// exactly that as a failure. A literal quote inside a quoted span is written as
// quote-backslash-quote-quote, which the helper turns back into a single quote
// before deciding what is quoted — reading it as two delimiters is what made
// two earlier versions of this call correctly quoted text bare.
func outsideSingleQuotes(line string) string {
	// The trace shows the script already wrapped in `sudo bash -c '...'`, which
	// rewrote every inner quote as `'\''`. Undo that first, back to a single
	// quote, or the delimiters vanish and correctly quoted text reads as bare —
	// which is what the first two versions of this helper did.
	line = strings.ReplaceAll(line, `'\''`, "'")
	var out strings.Builder
	inQuote := false
	for _, r := range line {
		if r == '\'' {
			inQuote = !inQuote
			continue
		}
		if !inQuote {
			out.WriteRune(r)
		}
	}
	return out.String()
}
