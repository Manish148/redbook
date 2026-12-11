// Package prereq lets ckpctl consume the YAML produced by a CKP prerequisites form
// directly, so the same document a customer fills in can drive
// `ckpctl deploy/validate/info` without a separate inventory.
//
// It contains a tiny YAML reader scoped to exactly what that form emits — 2-space
// indentation, `key: "value"`, scalar lists (`- item`), `""`/`[]` empties, and
// `#`/blank lines. It is NOT a general YAML parser (ckpctl is stdlib-only and Go's
// stdlib has no YAML); it only needs to read the form's regular, machine-generated
// subset. The form may carry more than ckpctl implements (CSI, MetalLB, proxy,
// add-ons, platform services): those keys are parsed and reported as "not handled",
// never acted on.
package prereq

import (
	"fmt"
	"os"
	"strings"

	"github.com/coredgeio/ckpctl/internal/model"
)

// ----------------------------------------------------------------------------
// Minimal YAML-subset parser → tree of map[string]any{string | []string | map}.
// ----------------------------------------------------------------------------

type parser struct {
	lines []string
	i     int
}

// Parse reads the form's YAML into a nested map. Values are string, []string, or
// map[string]any. Only the form's emitted shapes are supported.
func Parse(data []byte) (map[string]any, error) {
	p := &parser{lines: strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")}
	return p.block(0), nil
}

func indentOf(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func skippable(s string) bool {
	t := strings.TrimSpace(s)
	return t == "" || strings.HasPrefix(t, "#")
}

// block parses consecutive `key: ...` lines at exactly `indent` into a map.
func (p *parser) block(indent int) map[string]any {
	m := map[string]any{}
	for p.i < len(p.lines) {
		line := p.lines[p.i]
		if skippable(line) {
			p.i++
			continue
		}
		ind := indentOf(line)
		if ind < indent { // dedent → this block is done
			break
		}
		if ind > indent { // unexpected deeper line without a parent key — skip defensively
			p.i++
			continue
		}
		content := strings.TrimLeft(line, " ")
		key, val, hasVal := splitKV(content)
		if key == "" { // not a key line (e.g. a stray list marker) — skip
			p.i++
			continue
		}
		p.i++
		if hasVal {
			m[key] = scalarOrEmpty(val)
		} else {
			m[key] = p.child(indent) // nested map or list
		}
	}
	return m
}

// child resolves the value of a `key:` line that had no inline value: it peeks the
// next non-skippable line — a `- item` means a list, a deeper `key:` means a map.
func (p *parser) child(parentIndent int) any {
	j := p.i
	for j < len(p.lines) && skippable(p.lines[j]) {
		j++
	}
	if j >= len(p.lines) {
		return ""
	}
	ind := indentOf(p.lines[j])
	if ind <= parentIndent { // nothing nested → empty value
		return ""
	}
	if c := strings.TrimLeft(p.lines[j], " "); strings.HasPrefix(c, "-") {
		return p.list(ind)
	}
	return p.block(ind)
}

// list collects `- item` scalar entries at `indent`.
func (p *parser) list(indent int) []string {
	out := []string{}
	for p.i < len(p.lines) {
		line := p.lines[p.i]
		if skippable(line) {
			p.i++
			continue
		}
		ind := indentOf(line)
		if ind < indent {
			break
		}
		c := strings.TrimLeft(line, " ")
		if !strings.HasPrefix(c, "-") {
			break
		}
		out = append(out, scalarString(strings.TrimSpace(c[1:])))
		p.i++
	}
	return out
}

// splitKV splits "key: value" / "key:" on the FIRST colon (keys never contain ':',
// and any ':' in a value lives inside the quoted remainder).
func splitKV(content string) (key, val string, hasVal bool) {
	idx := strings.IndexByte(content, ':')
	if idx < 0 {
		return "", "", false
	}
	key = strings.TrimSpace(content[:idx])
	rest := strings.TrimSpace(content[idx+1:])
	return key, rest, rest != ""
}

// scalarOrEmpty maps a raw inline value to "", an empty []string ("[]"), or a scalar.
func scalarOrEmpty(v string) any {
	switch v {
	case `""`, "":
		return ""
	case "[]":
		return []string{}
	}
	return scalarString(v)
}

// scalarString unquotes a `"..."` value (the form quotes all strings) or returns the
// bare token (bool/number/word) unchanged.
//
// For a quoted value the string ends at its closing quote, so a trailing inline
// comment (`"ubuntu"  # or rhel`) is ignored — while a '#' INSIDE the quotes
// (e.g. a password "p#ss") is preserved. Inline comments are not stripped from
// bare/unquoted values, where a '#' may legitimately be part of the token.
func scalarString(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' {
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' { // skip an escaped char
				i++
				continue
			}
			if s[i] == '"' { // closing quote — ignore anything after it
				inner := s[1:i]
				inner = strings.ReplaceAll(inner, `\"`, `"`)
				inner = strings.ReplaceAll(inner, `\\`, `\`)
				return inner
			}
		}
	}
	return s
}

// ----------------------------------------------------------------------------
// Map the form document → model.Config, collecting what ckpctl won't act on.
// ----------------------------------------------------------------------------

// Report summarizes what was applied to the ckpctl inventory and what the form
// asked for that ckpctl does not implement (so nothing silently disappears).
type Report struct {
	Customer    string
	Applied     []string // e.g. "os=ubuntu", "k8s=1.34.3", "masters=3"
	Unsupported []string // form features ckpctl doesn't do yet
	Notes       []string // advisories (e.g. local-registry TLS)
}

func (r *Report) String() string {
	var b strings.Builder
	title := "prereq form"
	if r.Customer != "" {
		title += ": " + r.Customer
	}
	fmt.Fprintf(&b, "=== %s ===\n", title)
	fmt.Fprintf(&b, "applied to ckpctl: %s\n", strings.Join(r.Applied, "  "))
	if len(r.Unsupported) > 0 {
		fmt.Fprintf(&b, "NOT handled by ckpctl (configure these separately): %s\n", strings.Join(r.Unsupported, "; "))
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "note: %s\n", n)
	}
	return strings.TrimRight(b.String(), "\n")
}

// LoadFile reads a form YAML file and returns the mapped Config + a Report.
func LoadFile(path string) (*model.Config, *Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read prereq form %s: %w", path, err)
	}
	doc, err := Parse(data)
	if err != nil {
		return nil, nil, fmt.Errorf("parse prereq form %s: %w", path, err)
	}
	return ToConfig(doc)
}

// ToConfig maps the parsed form document to a ckpctl Config + Report.
func ToConfig(doc map[string]any) (*model.Config, *Report, error) {
	ckp := asMap(doc["ckp"])
	if ckp == nil {
		return nil, nil, fmt.Errorf("no 'ckp:' block found — is this a CKP readiness-form YAML?")
	}
	cust := asMap(doc["customer"])
	rep := &Report{Customer: asString(cust["name"])}
	cfg := &model.Config{}

	// OS / Kubernetes / CKP distro
	cfg.OS = asString(ckp["selected_os"])
	cfg.K8sVersion = stripAptSuffix(asString(ckp["k8s_version"]))
	cfg.BYOH = truthy(ckp["ckp_distro"])

	// Nodes
	for _, ip := range asList(ckp["master_nodes"]) {
		cfg.Masters = append(cfg.Masters, model.Node{MgmtIP: ip, Role: model.RoleMaster})
	}
	for _, ip := range asList(ckp["worker_nodes"]) {
		cfg.Workers = append(cfg.Workers, model.Node{MgmtIP: ip, Role: model.RoleWorker})
	}

	// VIP / interface
	cfg.VIP = asString(ckp["vip"])
	if iface := asString(ckp["network_interface"]); iface != "" {
		// Shared NIC knob (like ansible network_interface): drives Calico
		// autodetection AND the kube-vip VIP NIC. Set both explicitly (ApplyDefaults
		// would also copy NetworkInterface -> KubeVIP.Interface, but forms are read
		// without a guaranteed defaults pass, so set both here).
		cfg.NetworkInterface = iface
		cfg.KubeVIP.Interface = iface
	}

	// CNI
	cfg.CNI = strings.ToLower(asString(ckp["selected_cni"]))
	switch cfg.CNI {
	case model.CNICalico:
		cfg.CalicoVersion = vPrefixed(asString(ckp["cni_version"]))
		cfg.CalicoEncapsulation = asString(ckp["calico_encapsulation"])
	case model.CNICilium:
		cfg.CiliumVersion = asString(ckp["cni_version"])
	case model.CNIKubeOVN:
		cfg.KubeOVNVersion = vPrefixed(asString(ckp["cni_version"]))
		cfg.JoinCIDR = asString(ckp["join_cidr"])
		cfg.OVNTunnelType = asString(ckp["ovn_tunnel_type"])
	}
	cfg.PodCIDR = asString(ckp["pod_network_cidr"])

	// Extra apiserver cert SANs — public DNS name / LB address the API is reached
	// on when that isn't the VIP. Accepts a YAML list or a single scalar.
	if sans := asList(ckp["apiserver_cert_sans"]); len(sans) > 0 {
		cfg.APIServerCertSANs = sans
	} else if s := asString(ckp["apiserver_cert_sans"]); s != "" {
		cfg.APIServerCertSANs = []string{s}
	}

	// Registry (online upstream vs local mirror)
	reg := asMap(ckp["registry"])
	if dreg := asString(reg["docker_reg"]); dreg != "" {
		if repo := asString(reg["docker_repo"]); repo != "" {
			cfg.Registry = strings.TrimRight(dreg, "/") + "/" + repo
		} else {
			cfg.Registry = dreg
		}
	}
	cfg.RegUser = asString(reg["reg_username"])
	cfg.RegPass = asString(reg["reg_password"])
	// Optional DNS alias for the local registry (registry.ckp.local); resolved on
	// nodes via an /etc/hosts entry mapping it to registry_node_ip.
	cfg.RegistryName = asString(reg["registry_name"])
	cfg.RegistryNodeIP = asString(reg["registry_node_ip"])
	if truthy(reg["use_local_reg"]) {
		if u := asString(reg["local_reg_username"]); u != "" {
			cfg.RegUser = u
		}
		if pw := asString(reg["local_reg_password"]); pw != "" {
			cfg.RegPass = pw
		}
		switch {
		case truthy(reg["pre_seeded"]):
			// The local registry is ALREADY populated (e.g. laid down on this node
			// by `ckpctl bundle install` from a carried bundle). Pull from it over
			// plain HTTP, but do NOT stand it up or seed it — seeding mirrors from
			// upstream and would fail on a genuinely severed node.
			cfg.RegistryPlain = true
			rep.Notes = append(rep.Notes, "local registry marked pre_seeded — ckpctl pulls from it and will NOT seed it (airgap bundle case)")
		case regHostIsClusterNode(cfg):
			// Auto-detect self-hosted: when the local registry lives on a cluster node
			// (not a separate pre-seeded infra host), ckpctl stands it up + seeds it on
			// that node and installs from it over plain HTTP — the node is its own seed.
			cfg.SelfHostedRegistry = true
			cfg.RegistryPlain = true
			rep.Notes = append(rep.Notes, "self-hosted local registry on a cluster node — ckpctl will set it up + seed it (plain HTTP) before installing")
		default:
			rep.Notes = append(rep.Notes, "external local registry — pre-seed it with `ckpctl mirror`; add --registry-plain-http/--registry-ca if it isn't TLS-trusted")
		}
	}

	// Explicit registry TLS posture, for an EXTERNAL local/airgap mirror served
	// over plain HTTP or self-signed TLS (e.g. the bundle's serve host). The
	// self-hosted-on-a-node case already forces plain HTTP above; these let the
	// form — not just CLI flags — fully describe a separate offline registry.
	if truthy(reg["plain_http"]) {
		cfg.RegistryPlain = true
	}
	if truthy(reg["insecure"]) {
		cfg.RegistryInsecure = true
	}
	if ca := asString(reg["ca_file"]); ca != "" {
		cfg.RegistryCA = ca
	}

	// Offline OS packages (airgap): a local apt/yum repo URL plus the packages to
	// install from it. These were CLI-only (--apt-repo/--apt-packages); reading
	// them from the form lets the SAME document drive a fully-disconnected install
	// (no internet on the node for OS packages either). `install` accepts a CSV
	// string or a YAML list; local_repo is a flat apt repo URL or a yum baseurl.
	pkgs := asMap(ckp["packages"])
	if repo := firstNonEmpty(asString(pkgs["local_repo"]), asString(pkgs["apt_repo"]), asString(pkgs["yum_repo"])); repo != "" {
		cfg.AptRepo = repo
	}
	if list := asList(pkgs["install"]); len(list) > 0 {
		cfg.AptPackages = list
	} else if csv := asString(pkgs["install"]); csv != "" {
		cfg.AptPackages = splitCSV(csv)
	}

	// SSH auth (ckpctl is key-only)
	cfg.SSHUser = asString(ckp["ansible_user"])
	if asString(ckp["auth_method"]) == "password" {
		// Password auth is supported via a one-time bootstrap (ckpctl installs a
		// generated key on first connect, then uses keys). The password itself is
		// NOT read from the form — it is supplied at runtime.
		rep.Notes = append(rep.Notes, "password SSH auth selected — supply it at runtime (--ssh-password or $CKP_SSH_PASSWORD); ckpctl bootstraps a key on first connect")
	} else {
		cfg.SSHKey = asString(ckp["ansible_ssh_key_path"])
	}

	// Add-ons to install with the cluster: an explicit `addons:` list in the form,
	// plus auto-adds below (MetalLB, node-local CSI). Backend CSI drivers stay a
	// note — they need a site --values file, so install them separately.
	if list := asList(ckp["addons"]); len(list) > 0 {
		for _, a := range list {
			cfg.Addons = appendUnique(cfg.Addons, a)
		}
	}
	comp := asMap(ckp["components"])
	if csi := asString(comp["k8s_csi_driver"]); csi != "" {
		catalog, backend := csiDriverMapping(csi)
		switch {
		case catalog == "":
			rep.Notes = append(rep.Notes, "CSI driver "+csi+": no built-in catalog mapping — install via `ckpctl addon install --chart <oci-ref> --values <config>`")
		case catalog == "openebs" || catalog == "longhorn": // node-local, no external backend/creds
			cfg.StorageBackend = backend
			cfg.Addons = appendUnique(cfg.Addons, catalog)
			rep.Notes = append(rep.Notes, "CSI driver "+csi+": will install with the cluster (node-local, no backend config needed)")
		default: // needs backend connection + credentials
			cfg.StorageBackend = backend
			if ep := firstNonEmpty(asString(comp["csi_endpoint"]), asString(comp["storage_endpoint"])); ep != "" {
				cfg.StorageEndpoint = ep
			}
			rep.Notes = append(rep.Notes, "CSI driver "+csi+": install with `ckpctl addon install "+catalog+" --values <backend-config>` (needs array/API creds); preflight probes the backend's reachability")
		}
	}
	if truthy(asMap(ckp["metallb"])["enabled"]) {
		cfg.Addons = appendUnique(cfg.Addons, "metallb")
		rep.Notes = append(rep.Notes, "MetalLB: will install with the cluster; apply an IPAddressPool + L2Advertisement after")
	}
	if truthy(asMap(ckp["proxy"])["enabled"]) {
		rep.Unsupported = append(rep.Unsupported, "HTTP proxy")
	}
	for _, a := range []struct{ key, label string }{
		{"enable_nginx_ingress", "nginx-ingress"},
		{"enable_cert_manager", "cert-manager"},
		{"enable_metrics_server", "metrics-server"},
		{"enable_prometheus_crds", "prometheus-operator-crds"},
	} {
		if truthy(comp[a.key]) {
			rep.Unsupported = append(rep.Unsupported, a.label)
		}
	}
	if truthy(ckp["schedule_workload_to_master"]) {
		cfg.ScheduleOnMaster = true
	}
	if hasAny(doc, "s3", "keycloak", "smtp", "domains") {
		rep.Unsupported = append(rep.Unsupported, "platform services config (S3/Keycloak/SMTP/domains) — out of ckpctl scope")
	}

	rep.Applied = []string{
		"os=" + orDash(cfg.OS),
		"k8s=" + orDash(cfg.K8sVersion),
		fmt.Sprintf("byoh=%t", cfg.BYOH),
		"cni=" + orDash(cfg.CNI),
		"vip=" + orDash(cfg.VIP),
		fmt.Sprintf("masters=%d", len(cfg.Masters)),
		fmt.Sprintf("workers=%d", len(cfg.Workers)),
		"registry=" + orDash(cfg.Registry),
	}
	if cfg.SingleNode() {
		rep.Applied = append(rep.Applied, "single-node(all-in-one)")
	}
	if cfg.ScheduleOnMaster || cfg.SingleNode() {
		rep.Applied = append(rep.Applied, "schedule-on-master")
	}
	// Echo the SANs back. A cert SAN that was silently ignored only shows up much
	// later as a TLS failure from a client, by which point fixing it costs a
	// per-master certificate regeneration — so make the pickup visible here.
	// Normalise the same way ApplyDefaults will (trim, drop blanks, de-dup
	// case-insensitively) before echoing. This report is built BEFORE that runs,
	// so echoing the raw list claims a whitespace-only value was applied when no
	// certSANs is rendered at all, and repeats duplicates that get dropped.
	if sans := normalizedSANs(cfg.APIServerCertSANs); len(sans) > 0 {
		rep.Applied = append(rep.Applied, "apiserver-cert-sans="+strings.Join(sans, ","))
	}
	if cfg.SelfHostedRegistry {
		rep.Applied = append(rep.Applied, "self-hosted-registry")
	}
	if cfg.RegistryPlain {
		rep.Applied = append(rep.Applied, "registry-plain-http")
	}
	if cfg.AptRepo != "" {
		rep.Applied = append(rep.Applied, "apt-repo="+cfg.AptRepo)
	}
	if len(cfg.AptPackages) > 0 {
		rep.Applied = append(rep.Applied, fmt.Sprintf("apt-packages=%d", len(cfg.AptPackages)))
	}
	if asString(ckp["auth_method"]) == "password" {
		rep.Applied = append(rep.Applied, "auth=password")
	}
	return cfg, rep, nil
}

// regHostIsClusterNode reports whether the configured local registry's host is one
// of the cluster nodes (the self-hosted/appliance case) rather than a separate
// pre-seeded infra host. Compares the bare host of cfg.Registry to each node IP.
func regHostIsClusterNode(cfg *model.Config) bool {
	host := registryHostOnly(cfg.Registry)
	if host == "" {
		return false
	}
	for _, n := range cfg.AllNodes() {
		if n.MgmtIP == host || n.AdvertiseIP() == host {
			return true
		}
	}
	return false
}

// registryHostOnly strips scheme, repo path and :port from a registry ref,
// leaving the bare host/IP (e.g. "10.0.0.5:5000/coredgeio" -> "10.0.0.5").
func registryHostOnly(reg string) string {
	reg = strings.TrimPrefix(reg, "https://")
	reg = strings.TrimPrefix(reg, "http://")
	if i := strings.IndexByte(reg, '/'); i >= 0 {
		reg = reg[:i]
	}
	if i := strings.IndexByte(reg, ':'); i >= 0 {
		reg = reg[:i]
	}
	return strings.TrimSpace(reg)
}

// ---- helpers ----

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asList(v any) []string {
	l, _ := v.([]string)
	return l
}

// truthy treats "yes"/"true"/"1"/"enabled" (case-insensitive) as true.
func truthy(v any) bool {
	switch strings.ToLower(strings.TrimSpace(asString(v))) {
	case "yes", "true", "1", "enabled", "on":
		return true
	}
	return false
}

// stripAptSuffix turns the form's apt-style "1.34.3-00" into "1.34.3".
func stripAptSuffix(s string) string {
	if i := strings.IndexByte(s, '-'); i >= 0 {
		return s[:i]
	}
	return s
}

// vPrefixed ensures a Calico version has the leading "v" ckpctl expects ("3.30.5" -> "v3.30.5").
func vPrefixed(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "v") {
		return s
	}
	return "v" + s
}

func hasAny(doc map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := doc[k]; ok {
			return true
		}
	}
	return false
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// firstNonEmpty returns the first non-empty (after trim) argument, or "".
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// appendUnique appends v to list only if not already present.
func appendUnique(list []string, v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// csiDriverMapping maps a form CSI-driver name to (catalog add-on id, storage
// backend keyword for the pre-deploy reachability probe). An empty catalog id
// means "no built-in mapping". Backend "" means the driver is node-local (no
// network backend to probe, e.g. openebs hostpath).
func csiDriverMapping(name string) (catalog, backend string) {
	switch n := strings.ToLower(strings.TrimSpace(name)); {
	case strings.Contains(n, "cinder"), strings.Contains(n, "openstack"):
		return "cinder-csi", "cinder"
	case strings.Contains(n, "nfs"):
		return "nfs-csi", "nfs"
	case strings.Contains(n, "openebs"):
		return "openebs", "" // local hostpath — nothing to reach
	case strings.Contains(n, "longhorn"):
		return "longhorn", "iscsi"
	case strings.Contains(n, "trident"), strings.Contains(n, "netapp"):
		return "trident", "trident"
	case strings.Contains(n, "powerstore"), strings.Contains(n, "dell"):
		return "powerstore", "iscsi"
	case strings.Contains(n, "lightbits"):
		return "lightbits", "iscsi"
	default:
		return "", ""
	}
}

// splitCSV splits "a, b ,c" into ["a","b","c"], dropping empties.
func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// normalizedSANs mirrors model.Config.ApplyDefaults' certSANs handling so the
// prereq report describes the SANs that will actually be rendered, not the raw
// input. Kept deliberately in step with that function.
func normalizedSANs(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		k := strings.ToLower(s)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	return out
}
