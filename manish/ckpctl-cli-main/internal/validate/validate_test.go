package validate

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

func TestStoragePorts(t *testing.T) {
	cases := []struct {
		backend string
		ok      bool
		want    []int
	}{
		{"iscsi", true, []int{3260}},
		{"longhorn", true, []int{3260}},
		{"lightbits", true, []int{3260}},
		{"powerstore", true, []int{3260}},
		{"nfs", true, []int{2049}},
		{"nfs-csi", true, []int{2049}},
		{"cinder", true, []int{5000, 8776}},
		{"openstack", true, []int{5000, 8776}},
		{"ceph", true, []int{6789, 3300}},
		{"trident", true, []int{443}},
		{"netapp", true, []int{443}},
		{"bogus", false, nil},
		{"", false, nil},
	}
	for _, c := range cases {
		got, ok := storagePorts(c.backend)
		if ok != c.ok {
			t.Errorf("storagePorts(%q) ok=%v, want %v", c.backend, ok, c.ok)
			continue
		}
		if len(got) != len(c.want) {
			t.Errorf("storagePorts(%q) = %v, want %v", c.backend, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("storagePorts(%q) = %v, want %v", c.backend, got, c.want)
				break
			}
		}
	}
}

// timeSync must GATE (FAIL) an unsynchronised clock, but only WARN when the state
// is unreadable (minimal images without timedatectl) so it never blocks falsely.
func TestTimeSyncGating(t *testing.T) {
	cases := []struct {
		name string
		kv   map[string]string
		want level
	}{
		{"synced", map[string]string{"TIMESYNC": "yes", "NTPACTIVE": "yes", "NTPSRC": "2"}, levelOK},
		{"unsynced-service-up", map[string]string{"TIMESYNC": "no", "NTPACTIVE": "yes", "NTPSRC": "0"}, levelErr},
		{"unsynced-no-service", map[string]string{"TIMESYNC": "no", "NTPACTIVE": "no", "NTPSRC": "0"}, levelErr},
		{"unknown-service-up", map[string]string{"TIMESYNC": "unknown", "NTPACTIVE": "yes"}, levelWarn},
		{"unknown-no-service", map[string]string{"TIMESYNC": "unknown", "NTPACTIVE": "no"}, levelWarn},
	}
	for _, c := range cases {
		v := &Validator{cfg: &model.Config{}, log: io.Discard}
		v.timeSync(model.Node{Name: "n1"}, c.kv)
		if len(v.findings) != 1 {
			t.Fatalf("%s: expected 1 finding, got %d", c.name, len(v.findings))
		}
		if got := v.findings[0].lvl; got != c.want {
			t.Errorf("%s: time-sync level = %s, want %s", c.name, got, c.want)
		}
	}
}

func TestCIDRsOverlap(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"10.244.0.0/16", "10.96.0.0/12", false},
		{"100.64.0.0/16", "10.244.0.0/16", false},
		{"100.64.0.0/16", "100.64.0.0/16", true}, // identical
		{"10.244.0.0/16", "10.244.5.0/24", true}, // b nested in a
		{"10.244.5.0/24", "10.244.0.0/16", true}, // a nested in b (order flipped)
		{"", "10.244.0.0/16", false},             // empty is never an overlap
		{"not-a-cidr", "10.244.0.0/16", false},   // invalid input is handled by the caller, not here
	}
	for _, c := range cases {
		if got := cidrsOverlap(c.a, c.b); got != c.want {
			t.Errorf("cidrsOverlap(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// TestKubeOVNCIDRsGating proves the join-CIDR check FAILs on any overlap with
// pod/service CIDRs or a node address, and is clean (OK, no FAIL) otherwise —
// this is the hard gate that stops a misconfigured Kube-OVN deploy before it
// silently breaks pod networking.
func TestKubeOVNCIDRsGating(t *testing.T) {
	cases := []struct {
		name     string
		join     string
		podCIDR  string
		svcCIDR  string
		nodeIP   string
		wantFail bool
	}{
		{"clean-default", "100.64.0.0/16", "10.244.0.0/16", "10.96.0.0/12", "192.168.1.10", false},
		{"overlaps-pod", "10.244.0.0/20", "10.244.0.0/16", "10.96.0.0/12", "192.168.1.10", true},
		{"overlaps-service", "10.96.1.0/24", "10.244.0.0/16", "10.96.0.0/12", "192.168.1.10", true},
		{"contains-node-ip", "192.168.0.0/16", "10.244.0.0/16", "10.96.0.0/12", "192.168.1.10", true},
		{"empty-join", "", "10.244.0.0/16", "10.96.0.0/12", "192.168.1.10", true},
		{"invalid-join", "not-a-cidr", "10.244.0.0/16", "10.96.0.0/12", "192.168.1.10", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := &model.Config{
				CNI: model.CNIKubeOVN, JoinCIDR: c.join, PodCIDR: c.podCIDR, ServiceCIDR: c.svcCIDR,
				Masters: []model.Node{{Name: "m1", MgmtIP: c.nodeIP, Role: model.RoleMaster}},
			}
			v := &Validator{cfg: cfg, log: io.Discard}
			v.kubeOVNCIDRs()
			gotFail := false
			for _, f := range v.findings {
				if f.lvl == levelErr {
					gotFail = true
				}
			}
			if gotFail != c.wantFail {
				t.Errorf("%s: got FAIL=%v, want %v (findings: %+v)", c.name, gotFail, c.wantFail, v.findings)
			}
		})
	}
}

// certSANs reach kubeadm verbatim, and kubeadm accepts only bare IPs and DNS
// names. Anything else is rejected at `kubeadm init` — i.e. AFTER the mutating
// phases have run — so these have to fail pre-flight instead.
func TestBadCertSAN(t *testing.T) {
	for _, c := range []struct {
		san      string
		rejected bool
	}{
		{"api.dev.example.com", false},
		{"ok-name.example.com", false},
		{"203.0.113.10", false},
		{"2001:db8::1", false},
		{"https://api.example.com", true}, // a URL, not a name
		{"api.example.com:6443", true},    // host:port
		{"api.example.com/path", true},
		{"-bad.example.com", true},
		{"bad-.example.com", true},
		{"api example.com", true},
		{"", true},
	} {
		got := badCertSAN(c.san) != ""
		if got != c.rejected {
			t.Errorf("badCertSAN(%q) rejected=%v, want %v (reason %q)", c.san, got, c.rejected, badCertSAN(c.san))
		}
	}
}

// TestNICSpeedNeverFailsOnAVirtualNIC pins the judgement that cost the most
// thought here: a NIC with no negotiated PHY reports -1, and that is normal on
// a virtual machine, a bond and some SR-IOV VFs. Treating "-1 < 10000" as
// "below spec" would fail every cloud and lab node we own, which is how a
// well-meant check gets disabled and stops protecting anyone.
func TestNICSpeedNeverFailsOnAVirtualNIC(t *testing.T) {
	for _, raw := range []string{"-1", "unknown", "", "0"} {
		v := &Validator{cfg: &model.Config{}, log: io.Discard,
			opt: Options{MinNICSpeedMbps: 10000}}
		v.nicSpeed(model.Node{Name: "n1"},
			map[string]string{"NIC": "eth0", "NICSTATE": "up", "NICSPEED": raw})
		for _, f := range v.findings {
			if f.lvl == levelErr {
				t.Fatalf("NICSPEED=%q produced a FAIL: %s", raw, f.msg)
			}
		}
	}
}

func TestNICSpeedFailsOnlyWhenAFloorIsSet(t *testing.T) {
	cases := []struct {
		name  string
		speed string
		floor int
		want  level
	}{
		// The field failure this check exists for: 10G ordered, 1G delivered.
		{"1G link where 10G expected", "1000", 10000, levelErr},
		{"10G link, 10G expected", "10000", 10000, levelOK},
		{"1G link, no expectation set", "1000", 0, levelOK},
		{"25G link, 10G expected", "25000", 10000, levelOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := &Validator{cfg: &model.Config{}, log: io.Discard,
				opt: Options{MinNICSpeedMbps: c.floor}}
			v.nicSpeed(model.Node{Name: "n1"},
				map[string]string{"NIC": "eth0", "NICSTATE": "up", "NICSPEED": c.speed})
			if len(v.findings) == 0 {
				t.Fatal("no finding produced")
			}
			if got := v.findings[len(v.findings)-1].lvl; got != c.want {
				t.Fatalf("level = %s, want %s (%s)", got, c.want, v.findings[0].msg)
			}
		})
	}
}

func TestNICMissingIsAFailure(t *testing.T) {
	v := &Validator{cfg: &model.Config{}, log: io.Discard}
	v.nicSpeed(model.Node{Name: "n1"},
		map[string]string{"NIC": "ens3f3np3", "NICSTATE": "missing"})
	if len(v.findings) != 1 || v.findings[0].lvl != levelErr {
		t.Fatalf("a named NIC that does not exist must FAIL, got %+v", v.findings)
	}
}

// Secure Boot enforcing must WARN and never FAIL. The kernel then refuses
// out-of-tree modules that nothing has signed — a GPU driver built on the box,
// say — and the failure surfaces phases later with nothing pointing back at
// firmware. But a node that needs no such driver is perfectly fine, and we
// cannot tell which this is from here, so it can never be a hard stop.
func TestSecureBootWarnsButNeverFails(t *testing.T) {
	v := &Validator{cfg: &model.Config{CNI: model.CNIKubeOVN}, log: io.Discard}
	v.bootMode(model.Node{Name: "n1"}, map[string]string{"BOOTMODE": "uefi", "SECUREBOOT": "1"})
	if len(v.findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(v.findings))
	}
	if v.findings[0].lvl != levelWarn {
		t.Fatalf("Secure Boot must WARN, not %s — a site with signed modules is fine", v.findings[0].lvl)
	}
	// What matters is that the remedy says what will actually fail to load. It
	// must NOT be a CNI: see TestSecureBootDoesNotBlameTheCNI.
	if !strings.Contains(v.findings[0].fix, "DKMS") {
		t.Error("the remedy must name what Secure Boot really blocks, or it is not actionable")
	}
}

func TestBootModeIsSilentWhenUnknown(t *testing.T) {
	// An older probe, or an unreadable /sys, must not invent a finding.
	v := &Validator{cfg: &model.Config{}, log: io.Discard}
	v.bootMode(model.Node{Name: "n1"}, map[string]string{})
	if len(v.findings) != 0 {
		t.Fatalf("no BOOTMODE must produce no finding, got %+v", v.findings)
	}
}

// TestNICProbeUsesSysfsNotEthtool: ethtool is absent from minimal RHEL and
// Ubuntu images, and a missing binary would read as a missing NIC.
func TestNICProbeUsesSysfsNotEthtool(t *testing.T) {
	for _, iface := range []string{"", "eno1"} {
		p := nicProbe(iface, "10.0.0.5")
		if strings.Contains(p, "ethtool") {
			t.Error("nicProbe must not depend on ethtool")
		}
		if !strings.Contains(p, "/sys/class/net/") {
			t.Error("nicProbe must read sysfs")
		}
	}
	if !strings.Contains(nicProbe("eno1", "10.0.0.5"), "'eno1'") {
		t.Error("a configured interface must be shell-quoted into the probe")
	}
}

// TestNICProbeFindsTheClusterNICNotTheDefaultRoute is the bug this replaces.
//
// The probe used to resolve the NIC with `ip route get 1.1.1.1`, which answers a
// different question: that is the DEFAULT route, the Internet-facing link. Two
// consequences, both silent. On a node with a separate management VLAN — which
// the model supports through NodeIP — --min-nic-speed measured a NIC the cluster
// never uses. And on an airgapped node with no default route it resolved to
// nothing, so the check did not run at all on exactly the installations this
// tool is for. Found in review.
func TestNICProbeFindsTheClusterNICNotTheDefaultRoute(t *testing.T) {
	p := nicProbe("", "10.10.0.7")
	if strings.Contains(p, "1.1.1.1") {
		t.Error("the probe still resolves the NIC from the default route, which is the " +
			"Internet-facing link and is absent entirely on an airgapped node")
	}
	if !strings.Contains(p, "10.10.0.7") {
		t.Error("the probe must select the NIC carrying the node's advertise address")
	}
	if !strings.Contains(p, "ip -o addr show") {
		t.Error("the NIC must be found by matching the advertise address to a local " +
			"interface — the airgap-safe pattern deploy/kubevip.go already uses")
	}
	if strings.Contains(p, "ip -o -4 addr show") {
		t.Error("scanning IPv4 only finds nothing on an IPv6 node, and the route fallback " +
			"then resolves the node's own address via lo")
	}
	if !strings.Contains(p, `[ "$IF" = "lo" ]`) {
		t.Error("loopback must never be reported as the cluster NIC — a confident wrong " +
			"answer is worse than 'could not determine'")
	}
	// A node with a management VLAN advertises an address that is NOT the
	// default route's; the probe must name that one.
	n := model.Node{Name: "n1", MgmtIP: "192.168.1.10", NodeIP: "10.10.0.7"}
	if got := nicProbe("", n.AdvertiseIP()); !strings.Contains(got, "10.10.0.7") {
		t.Errorf("probe used the management IP rather than the advertise IP:\n%s", got)
	}
}

// TestDownNICDoesNotAlsoReportUp: the state check warned and then fell through,
// so a down link produced "eth0 is down, not up" immediately followed by "eth0 up
// at 1000 Mb/s" — two findings contradicting each other, and an OK count in the
// summary that overstated the truth. Found in review.
func TestDownNICDoesNotAlsoReportUp(t *testing.T) {
	for _, speed := range []string{"1000", "-1", "unknown"} {
		v := &Validator{cfg: &model.Config{}, log: io.Discard}
		v.nicSpeed(model.Node{Name: "n1"}, map[string]string{
			"NIC": "eth0", "NICSTATE": "down", "NICSPEED": speed,
		})
		for _, f := range v.findings {
			if f.lvl == levelOK {
				t.Errorf("speed %q: a down NIC produced an OK finding: %s", speed, f.msg)
			}
			if strings.Contains(f.msg, "up at") || strings.Contains(f.msg, "up (") {
				t.Errorf("speed %q: a down NIC was described as up: %s", speed, f.msg)
			}
		}
	}
}

// TestDownNICStillFailsTheSpeedFloor: a link that trains below spec is a finding
// whether or not it happens to be up at this instant — the warning about state
// must not swallow the error about speed.
func TestDownNICStillFailsTheSpeedFloor(t *testing.T) {
	v := &Validator{cfg: &model.Config{}, log: io.Discard, opt: Options{MinNICSpeedMbps: 10000}}
	v.nicSpeed(model.Node{Name: "n1"}, map[string]string{
		"NIC": "eth0", "NICSTATE": "down", "NICSPEED": "1000",
	})
	if countLevel(v.findings, levelErr) != 1 {
		t.Errorf("a down NIC below the speed floor must still fail: %+v", v.findings)
	}
}

// TestWarningsPrintTheirFix: a fix is the actionable half of a finding, and
// report() used to print it for failures only. The Secure Boot warning is the
// case that proves the cost — on its own, "Secure Boot is enforcing" tells an
// operator nothing about whether it matters to them; the remedy is the half that
// says which drivers will refuse to load. Found in review.
func TestWarningsPrintTheirFix(t *testing.T) {
	var out strings.Builder
	v := &Validator{cfg: &model.Config{CNI: model.CNIKubeOVN}, log: &out}
	v.bootMode(model.Node{Name: "n1"}, map[string]string{"BOOTMODE": "uefi", "SECUREBOOT": "1"})
	if err := v.report(); err != nil {
		t.Fatalf("a warning must not fail validation: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "fix:") {
		t.Errorf("the warning's remediation was not printed:\n%s", got)
	}
	// Not "kube-ovn": naming a CNI here is the false claim this warning used to
	// make, and TestSecureBootDoesNotBlameTheCNI now forbids it. What has to
	// survive is that the printed remedy says what Secure Boot really blocks.
	for _, want := range []string{"out-of-tree", "DKMS", "Secure Boot"} {
		if !strings.Contains(got, want) {
			t.Errorf("output does not mention %q:\n%s", want, got)
		}
	}
}

// Secure Boot must not be blamed on the CNI, whichever CNI is configured.
//
// The previous version of this test asserted the opposite, and it passed: it
// required the warning to name openvswitch for kube-ovn and vxlan for Calico.
// The premise was false. Those modules — and geneve and ipip — ship inside the
// distribution's own kernel package and are signed with the distribution key, so
// they load under Secure Boot exactly as they do without it; Cilium's eBPF is not
// a kernel module, so module signing does not apply to it at all. The check was
// therefore telling operators to consider disabling Secure Boot to avoid a
// problem their CNI was never going to have — advice to weaken a security
// control, given for no reason, and this test was what kept it there.
//
// Reported in review. Kept as a test rather than just deleted, because the
// wording is easy to reintroduce and the harm is not obvious from reading it.
func TestSecureBootDoesNotBlameTheCNI(t *testing.T) {
	for _, cni := range []string{model.CNIKubeOVN, model.CNICalico, model.CNICilium, model.CNINone} {
		for _, tunnel := range []string{"", "geneve", "vxlan", "stt"} {
			v := &Validator{cfg: &model.Config{CNI: cni, OVNTunnelType: tunnel}, log: io.Discard}
			v.bootMode(model.Node{Name: "n1"}, map[string]string{"BOOTMODE": "uefi", "SECUREBOOT": "1"})
			if len(v.findings) != 1 {
				t.Fatalf("cni %q: want one finding, got %+v", cni, v.findings)
			}
			got := v.findings[0].fix
			// Naming an in-tree module as something Secure Boot will block is the
			// specific false claim. The remedy may still mention these modules to
			// say they are NOT affected, so the test looks for the claim, not the
			// word: anything telling the reader a CNI module "will not load".
			for _, wrong := range []string{
				"will not load — kube-ovn",
				"will not load — calico",
				"will not load — cilium",
				"every CNI needs",
			} {
				if strings.Contains(got, wrong) {
					t.Errorf("cni %q, tunnel %q: blames the CNI for Secure Boot (%q): %s", cni, tunnel, wrong, got)
				}
			}
			// And it must still be actionable about what Secure Boot does block.
			if !strings.Contains(got, "out-of-tree") || !strings.Contains(got, "DKMS") {
				t.Errorf("cni %q: remedy no longer says what Secure Boot actually blocks: %s", cni, got)
			}
		}
	}
}

// TestNICProbeResolvesAnIPv6Node drives the real shell the probe generates,
// against a faked `ip` that answers as an IPv6-only host would. The model
// accepts an IPv6 advertise address and validate says so, but the probe scanned
// IPv4 only: it found nothing, fell through to the route lookup, and the route
// to a node's OWN address is via lo — so validate reported the loopback device
// with an unknown speed and called it the cluster NIC. Found in review.
func TestNICProbeResolvesAnIPv6Node(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "ip")
	// `ip route get <own address>` says lo, which is the trap this test guards.
	// The fake honours `show to <addr>`, because that is what the probe now asks
	// and what iproute2 really does: it parses BOTH sides into an address and
	// compares those, so the many spellings of one IPv6 address all match. A fake
	// that ignored `to` and just listed every interface would answer `lo` first
	// and the test would fail — checked, and it does.
	//
	// The -4 case is listed FIRST and deliberately: a fake that ignores the flag
	// answers identically either way, so the test would pass against the very
	// bug it exists to catch. It did, until this was noticed.
	script := `#!/bin/sh
case "$*" in
  *"route get"*) echo "local fd00::5 dev lo src fd00::5"; exit 0 ;;
  *"-4 addr show"*)
    echo "1: lo    inet 127.0.0.1/8 scope host lo"
    exit 0 ;;
  *"addr show to fd00::5"*|*"addr show to fd00:0:0:0:0:0:0:5"*)
    echo "2: ens5f0    inet6 fd00::5/64 scope global"
    exit 0 ;;
  *"addr show to "*) exit 0 ;;
  *"addr show"*)
    echo "1: lo    inet 127.0.0.1/8 scope host lo"
    echo "1: lo    inet6 ::1/128 scope host"
    echo "2: ens5f0    inet6 fd00::5/64 scope global"
    exit 0 ;;
esac
exit 0
`
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", "export PATH="+dir+":$PATH\n"+nicProbe("", "fd00::5"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("probe failed: %v\n%s", err, out)
	}
	got := string(out)
	if !strings.Contains(got, "NIC=ens5f0") {
		t.Errorf("an IPv6 node's cluster NIC was not resolved:\n%s", got)
	}
	if strings.Contains(got, "NIC=lo") {
		t.Errorf("reported the loopback device as the cluster NIC:\n%s", got)
	}
}

// One IPv6 address has many spellings, so the probe must not compare text.
//
// The prereq form can carry an advertise address written out in full —
// fd00:0:0:0:0:0:0:5 — while `ip` always prints the compressed fd00::5. An exact
// string compare finds nothing, falls through to the route lookup, and the route
// to a node's OWN address goes via lo. So validate confidently reported the
// loopback as the cluster NIC. Handing the match to iproute2 fixes every
// spelling at once, which is why the probe now says `show to "$NODEIP"`.
//
// Drives the real generated shell against a fake `ip` that, like the real one,
// resolves both spellings to the same address. Found in review.
func TestNICProbeMatchesAnIPv6AddressWrittenOutInFull(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	dir := t.TempDir()
	script := `#!/bin/sh
case "$*" in
  *"route get"*) echo "local fd00::5 dev lo src fd00::5"; exit 0 ;;
  *"addr show to fd00::5"*|*"addr show to fd00:0:0:0:0:0:0:5"*)
    echo "2: ens5f0    inet6 fd00::5/64 scope global"
    exit 0 ;;
  *"addr show to "*) exit 0 ;;
  *"addr show"*)
    echo "1: lo    inet6 ::1/128 scope host"
    echo "2: ens5f0    inet6 fd00::5/64 scope global"
    exit 0 ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("bash", "-c", "export PATH="+dir+":$PATH\n"+nicProbe("", "fd00:0:0:0:0:0:0:5")).CombinedOutput()
	if err != nil {
		t.Fatalf("probe failed: %v\n%s", err, out)
	}
	if got := string(out); !strings.Contains(got, "NIC=ens5f0") || strings.Contains(got, "NIC=lo") {
		t.Errorf("an expanded IPv6 address did not resolve to its NIC:\n%s", got)
	}
}

// A VLAN or veth device prints as "vlan100@bond0", and the parent is display
// only — sysfs knows it as "vlan100". Passing the printed form straight through
// made both sysfs reads miss, so a perfectly good VLAN NIC came back as
// NICSTATE=missing, which nicSpeed reports as the hard error "has no NIC". Every
// node at the Chennai and MBZ sites runs the cluster on a VLAN interface, so
// this is the normal case there, not an edge one. Found in review.
func TestNICProbeStripsTheDisplayOnlyParentFromAVLANName(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	dir := t.TempDir()
	script := `#!/bin/sh
case "$*" in
  *"addr show to 10.10.114.31"*)
    echo "5: vlan114@ens3f3np3    inet 10.10.114.31/24 brd 10.10.114.255 scope global vlan114"
    exit 0 ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("bash", "-c", "export PATH="+dir+":$PATH\n"+nicProbe("", "10.10.114.31")).CombinedOutput()
	if err != nil {
		t.Fatalf("probe failed: %v\n%s", err, out)
	}
	got := string(out)
	if !strings.Contains(got, "NIC=vlan114\n") {
		t.Errorf("the sysfs name was not recovered from the printed name:\n%s", got)
	}
	if strings.Contains(got, "@ens3f3np3") {
		t.Errorf("the display-only parent survived into the NIC name:\n%s", got)
	}
	// The same string is what the sysfs paths are built from, so a surviving
	// parent would also have shown up here as a missing NIC.
	if strings.Contains(got, "NIC=vlan114") && strings.Contains(got, "NIC=vlan114@") {
		t.Error("NIC and the sysfs reads disagree about the interface name")
	}
}

// An interface name reaches the shell as part of a path, so it has to be quoted.
//
// Unquoted, `--network-interface '*'` expands to every interface in
// /sys/class/net: the reads succeed against whichever one sorts first and the
// existence check passes, so a node with a misconfigured NIC name is reported
// healthy. A source check, because the failure only reproduces on a host that
// has /sys/class/net at all — it would pass vacuously wherever this suite is run
// on a Mac, which is where it is usually run. Found in review.
func TestNICProbeQuotesTheInterfaceIntoItsSysfsPaths(t *testing.T) {
	for _, probe := range []string{nicProbe("", "10.0.0.5"), nicProbe("vlan114", "10.0.0.5")} {
		for _, want := range []string{`"/sys/class/net/$IF/operstate"`, `"/sys/class/net/$IF/speed"`} {
			if !strings.Contains(probe, want) {
				t.Errorf("sysfs path is not quoted (%s missing) — a name with a glob or a space reads the wrong NIC:\n%s", want, probe)
			}
		}
		if strings.Contains(probe, "/sys/class/net/${IF}/") || strings.Contains(probe, "cat /sys/class/net/") {
			t.Errorf("an unquoted sysfs path is still present:\n%s", probe)
		}
	}
}

// An interface the operator NAMED must be checked exactly as written.
//
// The auto-detect path has to trim `ip`'s display-only "@parent" suffix, because
// sysfs does not know it. Applying that same trim to a configured name looked
// like a kindness and was the opposite: deploy passes the configured string
// through unchanged — to Calico's autodetect, and inherited by kube-vip — so
// validate would probe vlan100, report the NIC healthy, and the deploy would
// then fail to find vlan100@bond0. Green light, then a failure the check had
// just cleared. Reported in review.
func TestAConfiguredInterfaceIsCheckedExactlyAsWritten(t *testing.T) {
	probe := nicProbe("vlan100@bond0", "10.0.0.5")
	if !strings.Contains(probe, `IF='vlan100@bond0'`) {
		t.Errorf("the configured name was not used verbatim:\n%s", probe)
	}
	if strings.Contains(probe, "IF=${IF%%@*}") {
		t.Error("the configured name is still being trimmed, so validate checks a different " +
			"interface from the one deploy will use")
	}

	// The auto-detect path must STILL trim, or the original VLAN bug is back.
	auto := nicProbe("", "10.0.0.5")
	if !strings.Contains(auto, "IF=${IF%%@*}") {
		t.Error("auto-detection no longer trims ip's @parent suffix — a VLAN NIC reads as missing")
	}
}

// stt is the one network module Secure Boot really can block, and the check must
// say so — while still not blaming the CNI in every other case.
//
// openvswitch, vxlan, geneve and ipip are in-tree and signed by the
// distribution. stt is not: Stateless Transport Tunneling ships with Open
// vSwitch as an out-of-tree module, and phaseKubeOVN modprobes the configured
// tunnel on every node. So `--cni kubeovn --ovn-tunnel-type stt` under Secure
// Boot is a module that genuinely will not load and a CNI that genuinely does
// not come up.
//
// This is the exception to the correction made earlier in this branch, and it
// was found in review of that correction — the blanket "the CNI is unaffected"
// was as wrong in its direction as the original blanket claim was in the other.
func TestSecureBootNamesTheOneTunnelThatIsNotInTreeKernel(t *testing.T) {
	fix := func(cni, tunnel string) string {
		v := &Validator{cfg: &model.Config{CNI: cni, OVNTunnelType: tunnel}, log: io.Discard}
		v.bootMode(model.Node{Name: "n1"}, map[string]string{"BOOTMODE": "uefi", "SECUREBOOT": "1"})
		if len(v.findings) != 1 {
			t.Fatalf("cni %q tunnel %q: want one finding, got %+v", cni, tunnel, v.findings)
		}
		return v.findings[0].fix
	}

	// Every spelling deploy accepts, because deploy lowercases before it
	// modprobes and ApplyDefaults does not normalise case — so "STT" really is
	// deployed as stt, and a check that misses it tells the node it is safe.
	for _, spelling := range []string{"stt", "STT", " Stt "} {
		g := fix(model.CNIKubeOVN, spelling)
		if !strings.Contains(g, "stt") {
			t.Errorf("tunnel %q is deployed as stt but the warning does not mention it: %s", spelling, g)
		}
	}

	got := fix(model.CNIKubeOVN, "stt")
	if !strings.Contains(got, "stt") {
		t.Errorf("kube-ovn with stt does not mention stt, so the operator is told their CNI is fine "+
			"when its tunnel module will not load: %s", got)
	}
	if strings.Contains(got, "CNI in use here is unaffected") {
		t.Errorf("kube-ovn with stt is told the CNI is unaffected: %s", got)
	}

	// Every other combination keeps the corrected guidance and must NOT name stt.
	for _, tc := range []struct{ cni, tunnel string }{
		{model.CNIKubeOVN, ""}, {model.CNIKubeOVN, "geneve"}, {model.CNIKubeOVN, "vxlan"},
		{model.CNICalico, ""}, {model.CNICilium, ""}, {model.CNINone, ""},
	} {
		g := fix(tc.cni, tc.tunnel)
		if strings.Contains(g, "stt") {
			t.Errorf("cni %q tunnel %q mentions stt, which it does not use: %s", tc.cni, tc.tunnel, g)
		}
		if !strings.Contains(g, "unaffected") {
			t.Errorf("cni %q tunnel %q lost the corrected guidance: %s", tc.cni, tc.tunnel, g)
		}
	}
}
