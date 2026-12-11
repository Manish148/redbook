package model

import "testing"

func TestDefaultKubeVIPVersion(t *testing.T) {
	// kube-vip auto-default: k8s minor >= 34 -> v1.1.1 else v0.6.2.
	cases := map[string]string{
		"1.33.7":    "v0.6.2",
		"1.33.7-00": "v0.6.2",
		"v1.34.0":   "v1.1.1",
		"1.34.3":    "v1.1.1",
		"1.35.1":    "v1.1.1",
		"1.28.3":    "v0.6.2",
		"garbage":   "v0.6.2", // safe fallback
	}
	for in, want := range cases {
		if got := DefaultKubeVIPVersion(in); got != want {
			t.Errorf("DefaultKubeVIPVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseK8sVersion(t *testing.T) {
	v, err := ParseK8sVersion("1.34.3-00")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if v.Major != 1 || v.Minor != 34 || v.Patch != 3 {
		t.Errorf("got %+v", v)
	}
	if v.String() != "v1.34.3" {
		t.Errorf("String() = %q", v.String())
	}
	if v.KubeadmAPIVersion() != "v1beta4" {
		t.Errorf("KubeadmAPIVersion() = %q, want v1beta4", v.KubeadmAPIVersion())
	}
	old, _ := ParseK8sVersion("1.30.6")
	if old.KubeadmAPIVersion() != "v1beta3" {
		t.Errorf("1.30 should be v1beta3 (v1beta4 starts at minor 32), got %q", old.KubeadmAPIVersion())
	}
	v32, _ := ParseK8sVersion("1.32.11")
	if v32.KubeadmAPIVersion() != "v1beta4" {
		t.Errorf("1.32 should be v1beta4, got %q", v32.KubeadmAPIVersion())
	}
	older, _ := ParseK8sVersion("1.31.2")
	if older.PauseVersion() != "3.10" {
		t.Errorf("1.31 pause = %q, want 3.10", older.PauseVersion())
	}
	v28, _ := ParseK8sVersion("1.28.3")
	if v28.KubeadmAPIVersion() != "v1beta3" {
		t.Errorf("1.28 should be v1beta3, got %q", v28.KubeadmAPIVersion())
	}
	if v28.PauseVersion() != "3.9" {
		t.Errorf("1.28 pause = %q, want 3.9", v28.PauseVersion())
	}
}

func TestKubeVIPEnabledAuto(t *testing.T) {
	// multi-master with VIP -> enabled
	c := &Config{Masters: []Node{{MgmtIP: "1.1.1.1"}, {MgmtIP: "1.1.1.2"}, {MgmtIP: "1.1.1.3"}}, VIP: "1.1.1.10"}
	c.ApplyDefaults()
	if !c.KubeVIPEnabled() {
		t.Error("expected kube-vip auto-enabled for multi-master+VIP")
	}
	// no VIP -> disabled
	c2 := &Config{Masters: []Node{{MgmtIP: "1.1.1.1"}}}
	c2.ApplyDefaults()
	if c2.KubeVIPEnabled() {
		t.Error("expected kube-vip disabled with no VIP")
	}
	// explicit disable wins
	no := false
	c3 := &Config{Masters: []Node{{MgmtIP: "1.1.1.1"}}, VIP: "1.1.1.10", KubeVIP: KubeVIP{Enabled: &no}}
	c3.ApplyDefaults()
	if c3.KubeVIPEnabled() {
		t.Error("explicit disable should win over VIP-present")
	}
}

func TestAdvertiseIPAndEndpoint(t *testing.T) {
	c := &Config{
		Masters: []Node{{Name: "cp-1", MgmtIP: "10.0.0.1", NodeIP: "192.168.1.1"}},
		VIP:     "192.168.1.100",
	}
	c.ApplyDefaults()
	if got := c.Masters[0].AdvertiseIP(); got != "192.168.1.1" {
		t.Errorf("AdvertiseIP = %q, want cluster-VLAN IP", got)
	}
	if got := c.ControlPlaneEndpoint(); got != "192.168.1.100:6443" {
		t.Errorf("ControlPlaneEndpoint = %q", got)
	}
	// default kube-vip image derives from registry
	c.Registry = "registry.local:5000"
	c.KubeVIP.Image = ""
	c.ApplyDefaults()
	if c.KubeVIP.Image != "registry.local:5000/kube-vip" {
		t.Errorf("kube-vip image = %q", c.KubeVIP.Image)
	}
}

// TestVeleroCLIVersionMatchesServer pins a real bug found in review: the CLI
// (DefaultVeleroCLIVersion) and the server chart's own image tag
// (DefaultVeleroImageTag) had drifted apart (v1.18.2 vs v1.17.1). `velero
// version` itself compares the two and warns on mismatch, and `ckpctl velero
// <verb>` is a straight passthrough to this exact CLI against that exact
// server — so a drift here means the first thing an operator sees after a
// correct, fresh install is a warning that reads as a broken one. Keep them
// equal; if a future bump needs a real split, change this test deliberately,
// don't let it happen by accident.
func TestVeleroCLIVersionMatchesServer(t *testing.T) {
	if DefaultVeleroCLIVersion != DefaultVeleroImageTag {
		t.Errorf("DefaultVeleroCLIVersion = %q, DefaultVeleroImageTag = %q — velero's own `version` command warns on any mismatch between the CLI and server it talks to", DefaultVeleroCLIVersion, DefaultVeleroImageTag)
	}
}
