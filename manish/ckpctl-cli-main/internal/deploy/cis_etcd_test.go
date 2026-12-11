package deploy

import (
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// NGCO-340. CIS section 2 (etcd) had nothing asserting it anywhere in our
// kubeadm config. kubeadm's defaults already satisfy it — verified live on a
// v1.35.6 CIS cluster, where etcd ran with --client-cert-auth=true,
// --peer-client-cert-auth=true, its own CA under pki/etcd, and neither
// --auto-tls nor --peer-auto-tls set — so this is not repairing a live failure.
//
// It exists so the requirement is stated by OUR configuration. An upstream
// default flip, or someone trimming this file, then shows up as a failing test
// and a config diff rather than as etcd quietly accepting weaker peers until
// somebody runs a scan.
//
// Verified against real kubeadm before landing: `kubeadm init phase etcd local
// --config <ours> --dry-run` on v1.35.6 exits 0, emits all four flags, and
// produces NO duplicates — kubeadm replaces its own client-cert-auth and
// peer-client-cert-auth with ours rather than appending a second copy.

// The four controls we state, with the CIS item each one answers.
var cisEtcdControls = []struct{ flag, want, cis string }{
	{"client-cert-auth", "true", "2.2"},
	{"auto-tls", "false", "2.3"},
	{"peer-client-cert-auth", "true", "2.5"},
	{"peer-auto-tls", "false", "2.6"},
}

// v1beta4 renders extraArgs as a list of name/value pairs.
func TestCISEtcdControlsRenderUnderBeta4(t *testing.T) {
	cfg, k8s := cfgFor(model.HardeningCIS) // 1.34.3 -> v1beta4
	if got := k8s.KubeadmAPIVersion(); got != "v1beta4" {
		t.Fatalf("fixture drifted: expected a v1beta4 version, got %s", got)
	}
	out := GenerateInitConfig(cfg, k8s)

	if !strings.Contains(out, "etcd:\n  local:\n    extraArgs:\n") {
		t.Fatalf("no etcd.local.extraArgs block in the CIS config:\n%s", out)
	}
	for _, c := range cisEtcdControls {
		want := "- name: " + c.flag + "\n        value: \"" + c.want + "\""
		if !strings.Contains(out, want) {
			t.Errorf("CIS %s: %s=%s not stated in the kubeadm config", c.cis, c.flag, c.want)
		}
	}
}

// v1beta3 renders the same controls as a map. Older clusters are still
// supported, and a control that silently stops rendering on one API version is
// exactly the regression this ticket is about.
func TestCISEtcdControlsRenderUnderBeta3(t *testing.T) {
	cfg := &model.Config{
		Masters:    []model.Node{{Name: "m1", MgmtIP: "10.0.0.1"}},
		K8sVersion: "1.30.5",
		Registry:   "reg.local:5000",
		Hardening:  model.HardeningCIS,
	}
	cfg.ApplyDefaults()
	k8s, _ := model.ParseK8sVersion(cfg.K8sVersion)
	if got := k8s.KubeadmAPIVersion(); got != "v1beta3" {
		t.Fatalf("fixture drifted: expected a v1beta3 version, got %s", got)
	}
	out := GenerateInitConfig(cfg, k8s)

	for _, c := range cisEtcdControls {
		if !strings.Contains(out, c.flag+": \""+c.want+"\"") {
			t.Errorf("CIS %s: %s=%s not stated under v1beta3", c.cis, c.flag, c.want)
		}
	}
}

// Baseline is a different product promise. Silently applying CIS etcd settings
// to a cluster that did not ask for them is the same class of surprise as
// silently changing file modes, so the whole block is gated.
func TestBaselineStatesNoEtcdControls(t *testing.T) {
	cfg, k8s := cfgFor(model.HardeningBaseline)
	out := GenerateInitConfig(cfg, k8s)

	if strings.Contains(out, "etcd:") {
		t.Errorf("baseline config unexpectedly carries an etcd section:\n%s", out)
	}
	for _, c := range cisEtcdControls {
		if strings.Contains(out, c.flag) {
			t.Errorf("baseline config unexpectedly states %s", c.flag)
		}
	}
}

// CIS 2.1, 2.4 and 2.7 are the cert/key paths and the separate etcd CA. We do
// NOT restate them, and this test exists so nobody "completes the set" later
// without thinking about it.
//
// Restating them would pin kubeadm's own PKI layout into our config. That
// guards nothing — kubeadm generates those files and passes those exact paths
// already — while creating a real failure mode: if kubeadm ever reorganises
// its PKI, our hard-coded paths point at files that do not exist and etcd will
// not start. A guard that can break the thing it guards is not a guard.
func TestCISEtcdDoesNotRestateKubeadmPKIPaths(t *testing.T) {
	cfg, k8s := cfgFor(model.HardeningCIS)
	out := GenerateInitConfig(cfg, k8s)

	for _, flag := range []string{
		"cert-file", "key-file", // CIS 2.1
		"peer-cert-file", "peer-key-file", // CIS 2.4
		"trusted-ca-file", "peer-trusted-ca-file", // CIS 2.7
	} {
		if strings.Contains(out, flag) {
			t.Errorf("config restates kubeadm's PKI path %q — kubeadm owns these; "+
				"pinning them here breaks etcd if kubeadm reorganises its layout, "+
				"and guards nothing that can actually regress", flag)
		}
	}
}
