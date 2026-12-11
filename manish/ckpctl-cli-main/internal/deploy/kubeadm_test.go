package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

func cfgFor(hardening string) (*model.Config, model.K8sVer) {
	c := &model.Config{
		Masters:    []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}},
		K8sVersion: "1.34.3",
		Registry:   "reg.local:5000",
		Hardening:  hardening,
	}
	c.ApplyDefaults()
	k8s, _ := model.ParseK8sVersion(c.K8sVersion)
	return c, k8s
}

// Baseline must NOT carry the CIS-only tightenings; cis MUST.
func TestGenerateInitConfigHardening(t *testing.T) {
	baseline := GenerateInitConfig(cfgFor(model.HardeningBaseline))
	cis := GenerateInitConfig(cfgFor(model.HardeningCIS))

	// NOTE: anonymous-auth is intentionally NOT hardened — kubeadm join needs
	// anonymous cluster-info discovery (see kubeadm.go), so it must stay enabled.
	cisOnly := []string{
		"127.0.0.1", "readOnlyPort: 0",
		"streamingConnectionIdleTimeout", "tls-cipher-suites",
		"service-account-lookup", "rotateCertificates",
	}
	// and it must NOT slip back in under either profile
	if strings.Contains(cis, "anonymous-auth") {
		t.Error("cis config must not set anonymous-auth (breaks kubeadm join)")
	}
	for _, s := range cisOnly {
		if strings.Contains(baseline, s) {
			t.Errorf("baseline config unexpectedly contains CIS-only control %q", s)
		}
		if !strings.Contains(cis, s) {
			t.Errorf("cis config missing control %q", s)
		}
	}
	// shared controls present in both
	for _, s := range []string{"profiling", "audit-log-path", "protectKernelDefaults: true"} {
		if !strings.Contains(baseline, s) || !strings.Contains(cis, s) {
			t.Errorf("control %q must be present in both profiles", s)
		}
	}
	// baseline binds 0.0.0.0; cis must not
	if !strings.Contains(baseline, "0.0.0.0") {
		t.Error("baseline should bind cm/scheduler to 0.0.0.0")
	}
}

// The kernel's default of 128 inotify instances is sized for a desktop. A
// control-plane node running a full management plane exhausts it on its own,
// and the failure lands on whatever asks next.
//
// It landed on a CNI plugin, which then could not start ANY pod on that node —
// two of three nodes went down that way on the Azure QA cluster, and a platform
// reinstall sat unable to schedule for 25 minutes. The limit belongs in node
// setup because every busy node needs it, not because one add-on exposed it.
func TestBaselineRaisesInotifyLimits(t *testing.T) {
	script := baselineCommon
	for _, want := range []string{"fs.inotify.max_user_instances", "fs.inotify.max_user_watches"} {
		if !strings.Contains(script, want) {
			t.Errorf("node setup does not raise %s — a busy node will exhaust the kernel default", want)
		}
	}
	if !strings.Contains(script, "/etc/sysctl.d/99-kubernetes.conf") {
		t.Error("the limits must be written to a sysctl.d file, or they are lost on reboot")
	}
}

// Extra apiserver SANs must land under ClusterConfiguration.apiServer.certSANs
// (NOT InitConfiguration), because only there does kubeadm persist them to the
// kubeadm-config ConfigMap so upgrades keep them.
func TestGenerateInitConfigCertSANs(t *testing.T) {
	c, k8s := cfgFor(model.HardeningBaseline)
	c.APIServerCertSANs = []string{"api.dev.example.com", "203.0.113.10"}
	out := GenerateInitConfig(c, k8s)

	for _, san := range c.APIServerCertSANs {
		if !strings.Contains(out, san) {
			t.Errorf("rendered config missing SAN %q", san)
		}
	}
	if !strings.Contains(out, "certSANs:") {
		t.Fatal("rendered config has no certSANs block")
	}

	// certSANs must sit inside the ClusterConfiguration document, after the
	// "kind: ClusterConfiguration" line and before the next document break.
	cc := strings.Index(out, "kind: ClusterConfiguration")
	if cc < 0 {
		t.Fatal("no ClusterConfiguration document")
	}
	rest := out[cc:]
	end := strings.Index(rest, "\n---\n")
	if end < 0 {
		t.Fatal("ClusterConfiguration document is not terminated")
	}
	ccDoc := rest[:end]
	// Nesting matters: certSANs has to sit UNDER apiServer. Rendered at the top
	// level, or under any other component, kubeadm ignores it and the cert comes
	// out without the extra names — which is exactly the bug this PR fixes, and a
	// bare Contains("certSANs:") check would not notice.
	api := strings.Index(ccDoc, "\napiServer:\n")
	if api < 0 {
		t.Fatal("no apiServer section in the ClusterConfiguration document")
	}
	block := ccDoc[api+len("\napiServer:\n"):]
	// The apiServer block ends at the next top-level (column-0) key.
	if nxt := strings.Index(block, "\n"); nxt >= 0 {
		for i := 0; i < len(block); i++ {
			if block[i] == '\n' && i+1 < len(block) && block[i+1] != ' ' && block[i+1] != '\t' {
				block = block[:i]
				break
			}
		}
	}
	if !strings.Contains(block, "certSANs:") {
		t.Errorf("certSANs must be nested under apiServer, got apiServer block:\n%s", block)
	}
	// apiServer.extraArgs must survive alongside it.
	if !strings.Contains(out, "audit-log-path") {
		t.Error("apiServer extraArgs lost when certSANs were added")
	}
}

// No SANs configured => no empty certSANs key (kubeadm would reject a null).
func TestGenerateInitConfigNoCertSANsWhenUnset(t *testing.T) {
	if out := GenerateInitConfig(cfgFor(model.HardeningBaseline)); strings.Contains(out, "certSANs") {
		t.Error("certSANs must be omitted entirely when none are configured")
	}
}

// The three controls the first live CIS scan reported as real failures, as
// distinct from the one scanner false positive it also produced.
//
// 4.1.1 lives in the node hardening script (hardening_test.go); these two are
// apiserver configuration.
func TestCISClosesTheScannedApiserverGaps(t *testing.T) {
	baseline := GenerateInitConfig(cfgFor(model.HardeningBaseline))
	cis := GenerateInitConfig(cfgFor(model.HardeningCIS))

	// NAME AND VALUE. Asserting only that the flag NAME appears let the
	// generated value flip from false to true — the exact regression the
	// control exists to prevent — while the test stayed green (Copilot
	// review). Same shape as the tests this stack has already had to fix twice.
	for _, tc := range []struct{ arg, want string }{
		// 1.2.30: the apiserver otherwise extends ADMISSION-INJECTED PROJECTED
		// tokens to a year, undoing the bounded lifetime those tokens exist to
		// give. It does not bound legacy Secret-backed tokens either way —
		// nothing here does. Same wording as the production comment, which had
		// already been corrected while this one still read it backwards.
		{"service-account-extend-token-expiration", "false"},
		// 1.2.5: verify the kubelet's serving certificate rather than trusting
		// it, against the CA that signs those certs.
		{"kubelet-certificate-authority", "/etc/kubernetes/pki/ca.crt"},
	} {
		if got := extraArgValue(t, cis, tc.arg); got != tc.want {
			t.Errorf("cis renders %s = %q, want %q — the live scan reported this control as a FAIL",
				tc.arg, got, tc.want)
		}
		if got := extraArgValue(t, baseline, tc.arg); got != "" {
			t.Errorf("%s leaked into the baseline profile (as %q), which is meant to stay stock kubeadm",
				tc.arg, got)
		}
	}
}

// extraArgValue reads the VALUE kubeadm config renders for an apiserver arg,
// in either the v1beta4 list form:
//
//   - name: profiling
//     value: "false"
//
// or the v1beta3 map form (`profiling: "false"`). Returns "" when the arg is
// absent. Both forms are handled so a version bump cannot turn this into a
// test that silently checks nothing.
func extraArgValue(t *testing.T, cfg, arg string) string {
	t.Helper()
	lines := strings.Split(cfg, "\n")
	for i, l := range lines {
		trimmed := strings.TrimSpace(l)
		if trimmed == "- name: "+arg {
			if i+1 < len(lines) {
				v := strings.TrimSpace(lines[i+1])
				if rest, ok := strings.CutPrefix(v, "value:"); ok {
					return strings.Trim(strings.TrimSpace(rest), `"`)
				}
			}
			// A name with no value line is a rendering bug, not an absent arg.
			t.Fatalf("%s is rendered with no value line", arg)
		}
		if rest, ok := strings.CutPrefix(trimmed, arg+":"); ok {
			return strings.Trim(strings.TrimSpace(rest), `"`)
		}
	}
	return ""
}

// 1.2.5 is only safe in company. --kubelet-certificate-authority makes the
// apiserver verify the kubelet's serving cert against the cluster CA, and a
// stock kubeadm kubelet serves a SELF-SIGNED one — so without serverTLSBootstrap
// every logs/exec/port-forward call fails verification. Shipping one without
// the other is worse than shipping neither.
func TestKubeletCertificateAuthorityIsPairedWithServerTLSBootstrap(t *testing.T) {
	cis := GenerateInitConfig(cfgFor(model.HardeningCIS))

	hasCA := strings.Contains(cis, "kubelet-certificate-authority")
	hasBootstrap := strings.Contains(cis, "serverTLSBootstrap: true")
	if hasCA != hasBootstrap {
		t.Fatalf("kubelet-certificate-authority=%v but serverTLSBootstrap=%v — these two must "+
			"ship together or the apiserver cannot reach any kubelet", hasCA, hasBootstrap)
	}
	// The CA has to be one the kubelet-serving CSRs are actually signed by.
	if hasCA && !strings.Contains(cis, "/etc/kubernetes/pki/ca.crt") {
		t.Error("kubelet-certificate-authority does not point at the cluster CA that signs the serving certs")
	}
}

// The README now makes a specific promise about 1.2.5 — that the CIS profile
// sets serverTLSBootstrap and that ckpctl approves the resulting CSRs. Same
// shape as the anonymous-auth guard in audit_test.go, and for the same reason:
// this file's claims and the README drifted apart once already, with the code
// comment right and the prose wrong for months.
func TestREADMEMatchesTheKubeletCertificateControls(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Skipf("README not readable from here: %v", err)
	}
	readme := string(b)

	cis := GenerateInitConfig(cfgFor(model.HardeningCIS))
	if strings.Contains(cis, "serverTLSBootstrap: true") != strings.Contains(readme, "serverTLSBootstrap") {
		t.Error("the README and the CIS config disagree about serverTLSBootstrap")
	}
	// The README tells operators to run this by name; it has to exist.
	if !strings.Contains(readme, "ckpctl cis approve-kubelet-certs") {
		t.Error("the README no longer names the command that clears rotated CSRs, " +
			"which is the operator's only handle on that failure")
	}
}
