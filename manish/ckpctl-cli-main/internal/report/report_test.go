package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// TestReportKubeconfigExternalLB pins the external-LB kubeconfig guidance. In the
// --no-kube-vip case the fetched admin.conf points at the bootstrap master's OWN
// API (the hairpin-avoidance rewrite), NOT the VIP — so `info` must say so and
// emit the exact sed that retargets the LB VIP (which is in the cert SANs) for
// sharing / HA, rather than the old, misleading "points at the VIP" line.
func TestReportKubeconfigExternalLB(t *testing.T) {
	no := false
	cfg := &model.Config{
		K8sVersion: "1.35.6",
		Masters: []model.Node{
			{Name: "m1", MgmtIP: "10.0.0.1"},
			{Name: "m2", MgmtIP: "10.0.0.2"},
			{Name: "m3", MgmtIP: "10.0.0.3"},
		},
		VIP:     "10.0.0.9",
		KubeVIP: model.KubeVIP{Enabled: &no}, // external LB
		SSHUser: "cloud-user",
	}
	cfg.DryRun = true
	cfg.ApplyDefaults()
	if !cfg.ExternalLB() {
		t.Fatal("test setup: expected ExternalLB() true")
	}
	var buf bytes.Buffer
	if err := Report(cfg, runner.New(cfg), &buf); err != nil {
		t.Fatalf("Report: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "sed -i 's#server: https://10.0.0.1:6443#server: https://10.0.0.9:6443#'") {
		t.Errorf("external-LB report must emit the sed retargeting the LB VIP (10.0.0.9); got:\n%s", out)
	}
	if strings.Contains(out, "usable from anywhere that can reach the VIP") {
		t.Errorf("external-LB report must NOT use the kube-vip wording (admin.conf is local, not the VIP):\n%s", out)
	}
	// the endpoint label must not claim kube-vip when it's disabled.
	if !strings.Contains(out, "[HA VIP (external LB)]") || strings.Contains(out, "[HA VIP (kube-vip)]") {
		t.Errorf("external-LB endpoint must be labelled '(external LB)', not '(kube-vip)':\n%s", out)
	}

	// kube-vip case keeps the "points at the VIP" wording (kube-vip serves it on a master).
	yes := true
	cfg2 := &model.Config{K8sVersion: "1.35.6", Masters: cfg.Masters, VIP: "10.0.0.9", KubeVIP: model.KubeVIP{Enabled: &yes}, SSHUser: "cloud-user"}
	cfg2.DryRun = true
	cfg2.ApplyDefaults()
	var buf2 bytes.Buffer
	if err := Report(cfg2, runner.New(cfg2), &buf2); err != nil {
		t.Fatalf("Report kube-vip: %v", err)
	}
	if !strings.Contains(buf2.String(), "usable from anywhere that can reach the VIP") {
		t.Errorf("kube-vip report should keep the VIP wording; got:\n%s", buf2.String())
	}
}
