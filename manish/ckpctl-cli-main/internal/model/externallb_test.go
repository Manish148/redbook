package model

import "testing"

// ExternalLB drives whether ckpctl rewrites the bootstrap kubeconfig to the
// local API (the Azure/external-LB hairpin avoidance). It must be true ONLY when
// a VIP is set AND kube-vip is explicitly disabled (--no-kube-vip) — not for the
// kube-vip case (VIP is local on the leader) and not for single-master (no VIP).
func TestExternalLB(t *testing.T) {
	f := false
	tr := true
	cases := []struct {
		name string
		vip  string
		en   *bool // KubeVIP.Enabled
		want bool
	}{
		{"external-lb (--no-kube-vip + vip)", "10.20.1.4", &f, true},
		{"kube-vip auto (vip, enabled nil)", "10.20.1.4", nil, false},
		{"kube-vip forced on", "10.20.1.4", &tr, false},
		{"single master, no vip", "", nil, false},
		{"no vip but kube-vip off", "", &f, false},
	}
	for _, c := range cases {
		cfg := &Config{
			Masters: []Node{{Name: "m1", MgmtIP: "10.20.1.6", Role: RoleMaster}},
			VIP:     c.vip,
		}
		cfg.KubeVIP.Enabled = c.en
		if got := cfg.ExternalLB(); got != c.want {
			t.Errorf("%s: ExternalLB()=%v, want %v", c.name, got, c.want)
		}
	}
}

// TestKubeVIPManagedVIP pins a real gap a review pass caught: day-2 teardown
// used to remove d.Cfg.VIP from a node's interface unconditionally, even under
// ExternalLB (VIP set, kube-vip disabled) — where the address may be owned by
// a co-located keepalived instance or similar running ON a control-plane node,
// not necessarily an off-box LB. ckpctl never bound that address, so it has no
// business deleting it. KubeVIPManagedVIP must return "" whenever kube-vip
// itself isn't the one serving the VIP — same case split as ExternalLB.
func TestKubeVIPManagedVIP(t *testing.T) {
	f := false
	tr := true
	cases := []struct {
		name string
		vip  string
		en   *bool
		want string
	}{
		{"external-lb (--no-kube-vip + vip): not kube-vip's to touch", "10.20.1.4", &f, ""},
		{"kube-vip auto (vip, enabled nil): kube-vip owns it", "10.20.1.4", nil, "10.20.1.4"},
		{"kube-vip forced on: kube-vip owns it", "10.20.1.4", &tr, "10.20.1.4"},
		{"single master, no vip: nothing to own", "", nil, ""},
		{"no vip but kube-vip off: nothing to own", "", &f, ""},
	}
	for _, c := range cases {
		cfg := &Config{
			Masters: []Node{{Name: "m1", MgmtIP: "10.20.1.6", Role: RoleMaster}},
			VIP:     c.vip,
		}
		cfg.KubeVIP.Enabled = c.en
		if got := cfg.KubeVIPManagedVIP(); got != c.want {
			t.Errorf("%s: KubeVIPManagedVIP()=%q, want %q", c.name, got, c.want)
		}
	}
}
