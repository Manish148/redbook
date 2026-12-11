package prereq

import (
	"strings"
	"testing"
)

// sampleForm mirrors exactly what the prerequisites form's toYAML() emits: 2-space
// indent, quoted strings, bare booleans, scalar lists, a `[]` empty, and the
// platform-services sections ckpctl ignores.
const sampleForm = `# CKP Prerequisites
# Generated: 2026-06-17T00:00:00Z
# Customer: Example Org | Env: production

customer:
  name: "Example Org"
  code: "example"
  environment: "production"
ckp:
  selected_os: "ubuntu"
  k8s_version: "1.34.3-00"
  ckp_distro: "yes"
  auth_method: "ssh-key"
  ansible_user: "ubuntu"
  ansible_ssh_key_path: "/home/ubuntu/.ssh/id_rsa"
  master_nodes:
    - "10.10.227.95"
    - "10.10.227.96"
    - "10.10.227.97"
  worker_nodes:
    - "10.10.227.147"
    - "10.10.227.148"
  vip: "10.10.227.120"
  network_interface: "eth0"
  selected_cni: "calico"
  cni_version: "3.30.5"
  pod_network_cidr: "10.244.0.0/16"
  calico_encapsulation: "VXLAN"
  registry:
    use_local_reg: "no"
    docker_reg: "docker.io"
    docker_repo: "coredgeio"
    reg_username: "robot"
    reg_password: "s3cr3t"
  metallb:
    enabled: true
    version: "0.15.3"
  proxy:
    enabled: false
  components:
    k8s_csi_driver: "longhorn"
    enable_nginx_ingress: "yes"
    enable_metrics_server: "yes"
    enable_cert_manager: "no"
s3:
  endpoint: "https://s3.example.com"
  buckets: []
`

func TestToConfigFromForm(t *testing.T) {
	doc, err := Parse([]byte(sampleForm))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg, rep, err := ToConfig(doc)
	if err != nil {
		t.Fatalf("ToConfig: %v", err)
	}

	checks := []struct {
		name, got, want string
	}{
		{"os", cfg.OS, "ubuntu"},
		{"k8s (apt suffix stripped)", cfg.K8sVersion, "1.34.3"},
		{"vip", cfg.VIP, "10.10.227.120"},
		{"kube-vip interface", cfg.KubeVIP.Interface, "eth0"},
		{"cni", cfg.CNI, "calico"},
		{"calico version (v-prefixed)", cfg.CalicoVersion, "v3.30.5"},
		{"calico encapsulation", cfg.CalicoEncapsulation, "VXLAN"},
		{"pod cidr", cfg.PodCIDR, "10.244.0.0/16"},
		{"registry", cfg.Registry, "docker.io/coredgeio"},
		{"reg user", cfg.RegUser, "robot"},
		{"reg pass", cfg.RegPass, "s3cr3t"},
		{"ssh user", cfg.SSHUser, "ubuntu"},
		{"ssh key", cfg.SSHKey, "/home/ubuntu/.ssh/id_rsa"},
		{"customer", rep.Customer, "Example Org"},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}

	if !cfg.BYOH {
		t.Error("BYOH should be true (ckp_distro: yes)")
	}
	if len(cfg.Masters) != 3 || cfg.Masters[0].MgmtIP != "10.10.227.95" || cfg.Masters[2].MgmtIP != "10.10.227.97" {
		t.Errorf("masters = %+v, want 3 nodes 95/96/97", cfg.Masters)
	}
	if len(cfg.Workers) != 2 || cfg.Workers[1].MgmtIP != "10.10.227.148" {
		t.Errorf("workers = %+v, want 2 nodes 147/148", cfg.Workers)
	}

	// Unsupported report: the two enabled add-ons + platform services; NOT proxy/cert-manager.
	joined := strings.Join(rep.Unsupported, " | ")
	for _, want := range []string{"nginx-ingress", "metrics-server", "platform services config"} {
		if !strings.Contains(joined, want) {
			t.Errorf("Unsupported missing %q; got: %s", want, joined)
		}
	}
	// CSI + MetalLB are now first-class catalog add-ons -> moved out of Unsupported into Notes.
	for _, notWant := range []string{"HTTP proxy", "cert-manager", "CSI driver", "MetalLB"} {
		if strings.Contains(joined, notWant) {
			t.Errorf("Unsupported should NOT contain %q; got: %s", notWant, joined)
		}
	}
	// node-local longhorn + enabled MetalLB now auto-install with the cluster (cfg.Addons).
	addons := strings.Join(cfg.Addons, ",")
	for _, want := range []string{"longhorn", "metallb"} {
		if !containsStr(cfg.Addons, want) {
			t.Errorf("cfg.Addons missing %q; got: %s", want, addons)
		}
	}
	// longhorn CSI -> StorageBackend set for the pre-deploy reachability probe.
	if cfg.StorageBackend != "iscsi" {
		t.Errorf("StorageBackend = %q, want iscsi (longhorn)", cfg.StorageBackend)
	}
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func TestInlineCommentAfterQuotedValue(t *testing.T) {
	// A trailing inline comment after a quoted value is ignored; a '#' inside the
	// quotes (a password) is preserved; a bare value keeps its '#'.
	doc, err := Parse([]byte("a: \"ubuntu\"      # or rhel\nb: \"p#ss\"\nc: bare#tok\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := asString(doc["a"]); got != "ubuntu" {
		t.Errorf("a = %q, want ubuntu (inline comment must be stripped)", got)
	}
	if got := asString(doc["b"]); got != "p#ss" {
		t.Errorf("b = %q, want p#ss (# inside quotes preserved)", got)
	}
	if got := asString(doc["c"]); got != "bare#tok" {
		t.Errorf("c = %q, want bare#tok (# in a bare value preserved)", got)
	}
}

func TestParseShapes(t *testing.T) {
	doc, err := Parse([]byte("a: \"x\"\nb:\n  c: \"y\"\n  d: []\nlist:\n  - \"1\"\n  - \"2\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if asString(doc["a"]) != "x" {
		t.Errorf("a = %v", doc["a"])
	}
	if m := asMap(doc["b"]); asString(m["c"]) != "y" {
		t.Errorf("b.c = %v", doc["b"])
	}
	if l := asList(doc["list"]); len(l) != 2 || l[0] != "1" || l[1] != "2" {
		t.Errorf("list = %v", doc["list"])
	}
}

// TestExampleSampleParses guards the shipped examples/ckp-prereqs.yaml against
// drifting from the parser/mapper (run from the package dir, repo root is ../..).
func TestExampleSampleParses(t *testing.T) {
	cfg, _, err := LoadFile("../../examples/ckp-prereqs.yaml")
	if err != nil {
		t.Fatalf("examples/ckp-prereqs.yaml failed to load: %v", err)
	}
	if len(cfg.Masters) == 0 || cfg.K8sVersion == "" || cfg.OS == "" {
		t.Errorf("example mapped to an incomplete Config: os=%q k8s=%q masters=%d", cfg.OS, cfg.K8sVersion, len(cfg.Masters))
	}
}

// TestAirgapExampleParses guards examples/airgap-single-node.prereq.yaml: it must
// keep mapping to a fully-offline config (local plain-HTTP registry + local apt repo).
func TestAirgapExampleParses(t *testing.T) {
	cfg, _, err := LoadFile("../../examples/airgap-single-node.prereq.yaml")
	if err != nil {
		t.Fatalf("airgap example failed to load: %v", err)
	}
	if !cfg.RegistryPlain {
		t.Error("airgap example should set registry plain HTTP")
	}
	if cfg.SelfHostedRegistry {
		t.Error("airgap example marks the registry pre_seeded — it must NOT be self-hosted/seeded")
	}
	if cfg.AptRepo == "" || len(cfg.AptPackages) == 0 {
		t.Errorf("airgap example should set apt repo + packages; repo=%q pkgs=%v", cfg.AptRepo, cfg.AptPackages)
	}
}

func TestPreSeededRegistryNotSelfHosted(t *testing.T) {
	// registry host == the node, but pre_seeded -> pull, do NOT seed.
	y := "ckp:\n  master_nodes:\n    - \"10.0.0.5\"\n  registry:\n    use_local_reg: \"yes\"\n    docker_reg: \"10.0.0.5:5000\"\n    docker_repo: \"coredgeio\"\n    pre_seeded: \"yes\"\n"
	doc, _ := Parse([]byte(y))
	cfg, _, err := ToConfig(doc)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SelfHostedRegistry {
		t.Error("pre_seeded registry on a node must NOT be self-hosted (no tunnel seed)")
	}
	if !cfg.RegistryPlain {
		t.Error("pre_seeded registry should still be plain HTTP")
	}
}

func TestPasswordAuthSupported(t *testing.T) {
	y := "ckp:\n  auth_method: \"password\"\n  ansible_user: \"root\"\n  master_nodes:\n    - \"1.2.3.4\"\n"
	doc, _ := Parse([]byte(y))
	cfg, rep, err := ToConfig(doc)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SSHKey != "" {
		t.Errorf("password auth should not set SSHKey, got %q", cfg.SSHKey)
	}
	if strings.Contains(strings.Join(rep.Unsupported, " "), "password") {
		t.Errorf("password auth should no longer be 'unsupported'; got %v", rep.Unsupported)
	}
	if !strings.Contains(strings.Join(rep.Notes, " "), "password SSH auth selected") {
		t.Errorf("password auth should be noted (runtime password); got %v", rep.Notes)
	}
	if !strings.Contains(strings.Join(rep.Applied, " "), "auth=password") {
		t.Errorf("Applied should record auth=password; got %v", rep.Applied)
	}
}

func TestScheduleOnMasterMapped(t *testing.T) {
	y := "ckp:\n  schedule_workload_to_master: \"yes\"\n  master_nodes:\n    - \"1.1.1.1\"\n    - \"1.1.1.2\"\n  worker_nodes:\n    - \"1.1.1.3\"\n"
	doc, _ := Parse([]byte(y))
	cfg, rep, err := ToConfig(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ScheduleOnMaster {
		t.Error("schedule_workload_to_master: yes should set ScheduleOnMaster")
	}
	if strings.Contains(strings.Join(rep.Unsupported, " "), "scheduling workloads") {
		t.Errorf("scheduling on masters should no longer be 'unsupported'; got %v", rep.Unsupported)
	}
}

// apiserver_cert_sans must map through as a list AND as a bare scalar, and must
// be echoed in the Applied report — a silently-dropped SAN only surfaces later
// as a client TLS failure, when fixing it costs a per-master cert regeneration.
func TestAPIServerCertSANsMapped(t *testing.T) {
	y := "ckp:\n  master_nodes:\n    - \"1.1.1.1\"\n  apiserver_cert_sans:\n    - \"api.mgmt.example.com\"\n    - \"203.0.113.10\"\n"
	doc, _ := Parse([]byte(y))
	cfg, rep, err := ToConfig(doc)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api.mgmt.example.com", "203.0.113.10"}
	if len(cfg.APIServerCertSANs) != len(want) {
		t.Fatalf("got %v, want %v", cfg.APIServerCertSANs, want)
	}
	for i, w := range want {
		if cfg.APIServerCertSANs[i] != w {
			t.Errorf("SAN[%d] = %q, want %q", i, cfg.APIServerCertSANs[i], w)
		}
	}
	if !strings.Contains(strings.Join(rep.Applied, " "), "apiserver-cert-sans=") {
		t.Errorf("Applied report must show the SANs were picked up; got %v", rep.Applied)
	}

	// A single scalar is accepted too (operators write it both ways).
	doc2, _ := Parse([]byte("ckp:\n  master_nodes:\n    - \"1.1.1.1\"\n  apiserver_cert_sans: \"api.mgmt.example.com\"\n"))
	cfg2, _, err := ToConfig(doc2)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg2.APIServerCertSANs) != 1 || cfg2.APIServerCertSANs[0] != "api.mgmt.example.com" {
		t.Errorf("scalar form: got %v", cfg2.APIServerCertSANs)
	}

	// Absent key => nothing set, and nothing in the report.
	doc3, _ := Parse([]byte("ckp:\n  master_nodes:\n    - \"1.1.1.1\"\n"))
	cfg3, rep3, err := ToConfig(doc3)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg3.APIServerCertSANs) != 0 {
		t.Errorf("expected no SANs, got %v", cfg3.APIServerCertSANs)
	}
	if strings.Contains(strings.Join(rep3.Applied, " "), "apiserver-cert-sans") {
		t.Error("report must not mention cert SANs when none were given")
	}
}

func TestAirgapPackagesAndPlainRegistry(t *testing.T) {
	// A fully-offline form: an EXTERNAL plain-HTTP image mirror + a local apt repo
	// with the packages to install from it — the whole airgap install from one form.
	y := `ckp:
  selected_os: "ubuntu"
  k8s_version: "1.34.3"
  master_nodes:
    - "10.0.0.5"
  registry:
    use_local_reg: "yes"
    docker_reg: "10.0.0.9:5000"
    docker_repo: "coredgeio"
    plain_http: "yes"
  packages:
    local_repo: "http://10.0.0.9:8080"
    install: "socat,conntrack"
`
	doc, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	cfg, rep, err := ToConfig(doc)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Registry != "10.0.0.9:5000/coredgeio" {
		t.Errorf("registry = %q, want 10.0.0.9:5000/coredgeio", cfg.Registry)
	}
	if cfg.SelfHostedRegistry {
		t.Error("external infra registry host must NOT be self-hosted")
	}
	if !cfg.RegistryPlain {
		t.Error("registry.plain_http: yes should set RegistryPlain")
	}
	if cfg.AptRepo != "http://10.0.0.9:8080" {
		t.Errorf("apt repo = %q, want http://10.0.0.9:8080", cfg.AptRepo)
	}
	if len(cfg.AptPackages) != 2 || cfg.AptPackages[0] != "socat" || cfg.AptPackages[1] != "conntrack" {
		t.Errorf("apt packages = %v, want [socat conntrack]", cfg.AptPackages)
	}
	app := strings.Join(rep.Applied, " ")
	for _, want := range []string{"registry-plain-http", "apt-repo=http://10.0.0.9:8080", "apt-packages=2"} {
		if !strings.Contains(app, want) {
			t.Errorf("Applied missing %q; got: %s", want, app)
		}
	}
}

func TestAirgapPackagesAsYAMLList(t *testing.T) {
	// `install` may also be a YAML list, not just a CSV string.
	y := "ckp:\n  master_nodes:\n    - \"1.1.1.1\"\n  packages:\n    local_repo: \"http://h:8080\"\n    install:\n      - \"socat\"\n      - \"conntrack\"\n      - \"nfs-common\"\n"
	doc, _ := Parse([]byte(y))
	cfg, _, err := ToConfig(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.AptPackages) != 3 || cfg.AptPackages[2] != "nfs-common" {
		t.Errorf("apt packages = %v, want [socat conntrack nfs-common]", cfg.AptPackages)
	}
}

func TestSelfHostedRegistryAutoDetect(t *testing.T) {
	// local registry host == the (single) cluster node -> self-hosted.
	y := "ckp:\n  master_nodes:\n    - \"10.0.0.5\"\n  registry:\n    use_local_reg: \"yes\"\n    docker_reg: \"10.0.0.5:5000\"\n    docker_repo: \"coredgeio\"\n"
	doc, _ := Parse([]byte(y))
	cfg, _, err := ToConfig(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SelfHostedRegistry {
		t.Errorf("registry host on a cluster node should auto-detect self-hosted; registry=%q", cfg.Registry)
	}
	if !cfg.RegistryPlain {
		t.Error("self-hosted registry should default to plain HTTP")
	}

	// local registry host is a SEPARATE infra host -> not self-hosted.
	y2 := "ckp:\n  master_nodes:\n    - \"10.0.0.5\"\n  registry:\n    use_local_reg: \"yes\"\n    docker_reg: \"10.0.0.99:5000\"\n    docker_repo: \"coredgeio\"\n"
	doc2, _ := Parse([]byte(y2))
	cfg2, _, _ := ToConfig(doc2)
	if cfg2.SelfHostedRegistry {
		t.Error("external infra registry host should NOT be self-hosted")
	}
}
