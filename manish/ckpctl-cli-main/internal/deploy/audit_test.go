package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// The bug this whole file exists to prevent: --audit-log-path and the rotation
// flags were emitted with no --audit-policy-file, no extraVolumes and no log
// directory, so the apiserver logged nothing while the config read as correct.
// Any ONE of the three missing reproduces it, so assert all three together.
func TestInitConfigWiresAuditCompletely(t *testing.T) {
	cfg := testCfgForAudit()
	for _, k8s := range []string{"1.34.3", "1.35.6"} {
		v, err := model.ParseK8sVersion(k8s)
		if err != nil {
			t.Fatalf("parse %s: %v", k8s, err)
		}
		t.Run(k8s, func(t *testing.T) {
			got := GenerateInitConfig(cfg, v)
			for _, want := range []string{
				"audit-policy-file",
				"audit-log-path",
				"extraVolumes:",
				"name: audit-policy",
				"name: audit-logs",
				"pathType: File",
				"pathType: DirectoryOrCreate",
			} {
				if !strings.Contains(got, want) {
					t.Errorf("init config missing %q — audit will not function:\n%s", want, got)
				}
			}
		})
	}
}

// The paths in the FLAGS and the paths in the MOUNTS must agree. If they drift,
// the apiserver starts happily and writes to a path that is not on the host, or
// reads a policy that is not there — the same silent-nothing failure in a new
// costume. This is the snapshot-controller lesson: asserting both strings exist
// independently proves nothing about whether they refer to each other.
func TestAuditFlagPathsMatchMountPaths(t *testing.T) {
	v, _ := model.ParseK8sVersion("1.35.6")
	got := GenerateInitConfig(testCfgForAudit(), v)

	// Every path that appears as a flag value must also appear as a mountPath.
	for flag, want := range map[string]string{
		"audit-policy-file": auditPolicyPath,
		"audit-log-path":    auditLogPath,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%s value %q is not present in the rendered config", flag, want)
		}
	}
	if !strings.Contains(got, "mountPath: "+auditPolicyPath) {
		t.Errorf("--audit-policy-file=%s is not mounted into the static pod", auditPolicyPath)
	}
	// The log FILE lives in the mounted DIRECTORY; mounting the file itself
	// would break rotation (the apiserver renames it).
	if !strings.Contains(got, "mountPath: "+auditLogDir) {
		t.Errorf("--audit-log-path is under %s but that directory is not mounted", auditLogDir)
	}
	if !strings.HasPrefix(auditLogPath, auditLogDir+"/") {
		t.Errorf("audit log path %q is not inside the mounted dir %q", auditLogPath, auditLogDir)
	}
}

// Secrets must never be logged at RequestResponse: that writes request and
// response BODIES, which for a Secret is the secret material itself, in
// plaintext, into a file that outlives the object and is not covered by the
// same RBAC. That would be a worse exposure than the one audit logging exists
// to detect.
func TestAuditPolicyNeverLogsSecretBodies(t *testing.T) {
	policy := auditPolicyYAML()

	secretsRule := ruleContaining(policy, `resources: ["secrets", "configmaps"]`)
	if secretsRule == "" {
		t.Fatal("no rule covering secrets/configmaps found in the policy")
	}
	if !strings.Contains(secretsRule, "level: Metadata") {
		t.Errorf("the secrets rule must be Metadata, got:\n%s", secretsRule)
	}
	for _, forbidden := range []string{"level: RequestResponse", "level: Request"} {
		if strings.Contains(secretsRule, forbidden) {
			t.Errorf("secrets rule uses %q — this writes secret material to disk:\n%s", forbidden, secretsRule)
		}
	}
	// RequestResponse is allowed, but only for RBAC objects.
	for _, block := range splitRules(policy) {
		if !strings.Contains(block, "level: RequestResponse") {
			continue
		}
		if !strings.Contains(block, "rbac.authorization.k8s.io") {
			t.Errorf("RequestResponse is only justified for RBAC objects, found:\n%s", block)
		}
	}
}

// Rule order is semantic: the apiserver takes the FIRST matching rule. If the
// catch-all Metadata rule were not last, every None rule below it would be dead
// and the log would carry the full firehose it was tuned to avoid.
func TestAuditPolicyCatchAllIsLast(t *testing.T) {
	rules := splitRules(auditPolicyYAML())
	if len(rules) < 2 {
		t.Fatalf("expected several rules, got %d", len(rules))
	}
	last := rules[len(rules)-1]
	if !strings.Contains(last, "level: Metadata") {
		t.Errorf("the final rule must be the Metadata catch-all, got:\n%s", last)
	}
	// A bare catch-all has a level and nothing to narrow it.
	for _, narrowing := range []string{"resources:", "verbs:", "users:", "nonResourceURLs:"} {
		if strings.Contains(last, narrowing) {
			t.Errorf("the final rule is narrowed by %q, so it is not a catch-all:\n%s", narrowing, last)
		}
	}
	if idx := strings.LastIndex(auditPolicyYAML(), "level: None"); idx > strings.LastIndex(auditPolicyYAML(), "level: Metadata") {
		t.Error("a None rule appears after the catch-all and is therefore dead")
	}
}

// The policy is delivered through a shell heredoc, so prove it survives the
// round trip byte for byte rather than reasoning about quoting. A corrupted
// policy file makes the apiserver refuse to start.
//
// The privileged operations are substituted out (the test does not run as root)
// and the absolute paths are redirected into a temp dir; what is under test is
// the heredoc rendering and the write ordering, not chown.
func TestAuditPrepScriptWritesThePolicyVerbatim(t *testing.T) {
	dir := t.TempDir()
	policy := auditPolicyYAML()

	script := auditPrepScript(policy)
	// Redirect the parent-dir creation too — the script now mkdir -p's
	// /etc/kubernetes, which a test must not touch.
	script = strings.ReplaceAll(script, "mkdir -p /etc/kubernetes", "mkdir -p "+filepath.Join(dir, "etc"))
	script = strings.ReplaceAll(script, auditPolicyPath, filepath.Join(dir, "audit-policy.yaml"))
	script = strings.ReplaceAll(script, auditLogDir, filepath.Join(dir, "apiserver-logs"))
	script = strings.ReplaceAll(script, "chown root:root", "true")

	if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("prep script failed: %v\n%s", err, out)
	}

	got, err := os.ReadFile(filepath.Join(dir, "audit-policy.yaml"))
	if err != nil {
		t.Fatalf("policy file was not created: %v", err)
	}
	if string(got) != policy {
		t.Errorf("policy was mangled in transit.\n--- got ---\n%s\n--- want ---\n%s", got, policy)
	}

	info, err := os.Stat(filepath.Join(dir, "apiserver-logs"))
	if err != nil {
		t.Fatalf("log directory was not created: %v", err)
	}
	if !info.IsDir() {
		t.Error("log path was created but is not a directory")
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("log dir mode is %o, want 700 — the audit log records cluster-wide activity", perm)
	}
}

// The temp file must be renamed into place, never written in place: the
// apiserver may be reading the policy, and a torn write stops it from starting
// on the next restart.
func TestAuditPrepScriptWritesAtomically(t *testing.T) {
	s := auditPrepScript(auditPolicyYAML())
	tmp, final := strings.Index(s, auditPolicyPath+".tmp"), strings.Index(s, "mv -f")
	if tmp < 0 || final < 0 {
		t.Fatalf("expected a staged write followed by mv -f:\n%s", s)
	}
	if tmp > final {
		t.Error("the policy is written after the rename, so the rename is not the commit point")
	}
	if strings.Contains(s, "cat > "+auditPolicyPath+"\n") {
		t.Error("policy is written directly to its final path; a torn write would wedge the apiserver")
	}
}

// ---- helpers ----

func testCfgForAudit() *model.Config {
	return &model.Config{
		Masters:     []model.Node{{Name: "master-1", MgmtIP: "10.0.1.10"}},
		Registry:    "10.0.1.10:5000",
		PodCIDR:     "10.244.0.0/16",
		ServiceCIDR: "10.96.0.0/12",
		K8sVersion:  "1.35.6",
	}
}

// splitRules breaks the policy's rules: list into one string per rule.
func splitRules(policy string) []string {
	idx := strings.Index(policy, "\nrules:\n")
	if idx < 0 {
		return nil
	}
	var out []string
	var cur []string
	for _, line := range strings.Split(policy[idx+len("\nrules:\n"):], "\n") {
		if strings.HasPrefix(line, "  - ") {
			if cur != nil {
				out = append(out, strings.Join(cur, "\n"))
			}
			cur = []string{line}
			continue
		}
		if cur != nil {
			cur = append(cur, line)
		}
	}
	if cur != nil {
		out = append(out, strings.Join(cur, "\n"))
	}
	return out
}

// ruleContaining returns the single rule block holding needle.
func ruleContaining(policy, needle string) string {
	for _, r := range splitRules(policy) {
		if strings.Contains(r, needle) {
			return r
		}
	}
	return ""
}

// The script does not reach the node as written: runner.Sudo wraps it as
//
//	sudo bash -c '<script>'      with every ' rewritten to '\''
//
// and the REMOTE shell re-parses that before bash -c ever sees it. The policy
// is delivered through a single-quoted heredoc, so the delimiter's own quotes
// go through that rewrite. Executing the script directly — as the test above
// does — cannot see corruption introduced by the wrapper, which is exactly how
// the containerd TOML and validate.go quoting bugs survived their tests.
//
// So run it through the same transformation and diff the result byte for byte.
func TestAuditPrepScriptSurvivesTheSudoWrapper(t *testing.T) {
	dir := t.TempDir()
	policy := auditPolicyYAML()

	script := auditPrepScript(policy)
	script = strings.ReplaceAll(script, "mkdir -p /etc/kubernetes", "mkdir -p "+filepath.Join(dir, "etc"))
	script = strings.ReplaceAll(script, auditPolicyPath, filepath.Join(dir, "audit-policy.yaml"))
	script = strings.ReplaceAll(script, auditLogDir, filepath.Join(dir, "logs"))
	script = strings.ReplaceAll(script, "chown root:root", "true")

	// Mirrors internal/runner.wrapSudo + shellQuote. Kept in sync by hand
	// because both are unexported; if that pairing ever changes, this test is
	// the thing that should start failing.
	wrapped := "bash -c '" + strings.ReplaceAll(script, "'", `'\''`) + "'"

	out, err := exec.Command("sh", "-c", wrapped).CombinedOutput()
	if err != nil {
		t.Fatalf("wrapped script failed: %v\n%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(dir, "audit-policy.yaml"))
	if err != nil {
		t.Fatalf("policy not written through the wrapper: %v", err)
	}
	if string(got) != policy {
		t.Errorf("policy differs after the sudo wrapper.\n--- got ---\n%s\n--- want ---\n%s", got, policy)
	}
}

// Copilot (High) on #66: audit rules are FIRST-MATCH, and the sensitive-resource
// rule sat below the broad identity drops. So a kubelet GETting a Secret matched
// "system:nodes get/list/watch -> None" first and left no event — the single
// access most worth auditing was the one silently discarded. Same for the
// control-plane identities.
//
// The rule must sit above both drops. Asserting it exists (which the earlier
// test did) proves nothing about whether it is reachable.
func TestSensitiveResourceRuleIsReachable(t *testing.T) {
	policy := auditPolicyYAML()

	sensitive := strings.Index(policy, `resources: ["secrets", "configmaps"]`)
	if sensitive < 0 {
		t.Fatal("no secrets/configmaps rule in the policy")
	}
	for _, drop := range []string{
		"system:kube-controller-manager", // control-plane identity drop
		`userGroups: ["system:nodes"]`,   // kubelet drop
	} {
		at := strings.Index(policy, drop)
		if at < 0 {
			t.Fatalf("expected an identity drop containing %q", drop)
		}
		if at < sensitive {
			t.Errorf("the %q drop precedes the secrets/configmaps rule, so it consumes those "+
				"reads first and they are never audited (first match wins)", drop)
		}
	}
}

// Copilot (High) on #66: prepAuditOnMasters runs on EVERY master during
// control-plane init, but only the bootstrap has had /etc/kubernetes created by
// then. A secondary reaches this before its join makes the directory, so the
// heredoc failed under set -e and blocked every multi-master deploy.
//
// The earlier tests could not catch this: they redirect the paths into a
// t.TempDir() that already exists.
func TestAuditPrepScriptCreatesThePolicyParentDir(t *testing.T) {
	s := auditPrepScript(auditPolicyYAML())
	mk := strings.Index(s, "mkdir -p /etc/kubernetes")
	write := strings.Index(s, "cat > "+auditPolicyPath)
	if mk < 0 {
		t.Fatalf("the script never creates /etc/kubernetes; on a secondary master the policy "+
			"write fails under set -e and blocks the deploy:\n%s", s)
	}
	if mk > write {
		t.Error("the parent directory is created after the policy is written")
	}
}

// Prove it against a filesystem where the parent genuinely does not exist —
// the situation on a fresh secondary master.
func TestAuditPrepScriptWorksWhenParentDirIsAbsent(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "etc", "kubernetes") // deliberately NOT created
	logs := filepath.Join(dir, "var", "log", "apiserver")

	script := auditPrepScript(auditPolicyYAML())
	script = strings.ReplaceAll(script, "mkdir -p /etc/kubernetes", "mkdir -p "+root)
	script = strings.ReplaceAll(script, auditPolicyPath, filepath.Join(root, "audit-policy.yaml"))
	script = strings.ReplaceAll(script, auditLogDir, logs)
	script = strings.ReplaceAll(script, "chown root:root", "true")

	if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("prep failed with an absent parent directory — this is the multi-master "+
			"deploy break: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(root, "audit-policy.yaml")); err != nil {
		t.Errorf("policy not written: %v", err)
	}
}

// Copilot (High) on #66: day-2 `node add` joins control-plane nodes through its
// own loop in lifecycle.go, which never called prepAuditOnMasters. The added
// master's static pod then references a pathType: File policy that was never
// installed, and cannot start.
func TestDayTwoMasterJoinPreparesAuditFirst(t *testing.T) {
	src, err := os.ReadFile("lifecycle.go")
	if err != nil {
		t.Fatalf("read lifecycle.go: %v", err)
	}
	body := string(src)
	prep := strings.Index(body, "prepAuditOnMaster(")
	join := strings.Index(body, "--control-plane --certificate-key")
	if join < 0 {
		t.Skip("no control-plane join in lifecycle.go")
	}
	if prep < 0 {
		t.Fatal("the day-2 control-plane join never prepares the audit policy; the added " +
			"master's apiserver references a pathType: File policy that is not on its disk")
	}
	if prep > join {
		t.Error("audit preparation happens after the join — too late, the static pod is " +
			"rendered at join time")
	}
}

// CRD definitions must not be logged at Request level.
//
// apiextensions.k8s.io was in the Request-level rule until a live measurement
// showed the cost. A CRD body is an OpenAPI schema — Calico's run to hundreds of
// KB — and an operator that re-applies its CRDs in a reconcile loop writes that
// whole body every time. On the 5-node CIS cluster, after five days, the master
// running the tigera-operator had 84 MB of its live 99 MB file from that one
// source: 2119 events averaging 40 KB, largest 620 KB. It burned 751 MB/day
// against 79 MB/day on a master without the operator, and at the rotation cap it
// held ~35 hours of history against 115+.
//
// The retention consequence is the real damage, and it inverts the point of
// audit logging: the busiest master keeps the SHORTEST history, so an incident
// raised on Monday about Friday finds the evidence already rotated away.
//
// CRD changes still land at Metadata via the catch-all — who changed which CRD
// and when, which is the part that is a security decision. The schema is not.
func TestCRDBodiesAreNotLoggedAtRequestLevel(t *testing.T) {
	policy := auditPolicyYAML()

	// Strip comments first: the rationale below the rule NAMES the group, and
	// matching that would make this test pass or fail on prose.
	var live []string
	for _, l := range strings.Split(policy, "\n") {
		if t := strings.TrimSpace(l); t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		live = append(live, l)
	}

	// Find the body-logging rule blocks and check none of them names the group.
	for _, block := range strings.Split(strings.Join(live, "\n"), "- level: ") {
		if !strings.HasPrefix(block, "Request\n") && !strings.HasPrefix(block, "RequestResponse\n") {
			continue
		}
		if strings.Contains(block, "apiextensions.k8s.io") {
			t.Errorf("apiextensions.k8s.io is back under a body-logging level.\n"+
				"A CRD body is an OpenAPI schema; an operator reconciling its CRDs will\n"+
				"flood the log and collapse the retention window on that master.\n--- rule ---\n- level: %s", block)
		}
	}

	// It must still be audited, just without the body — the catch-all covers it.
	if !strings.Contains(policy, "- level: Metadata\n") {
		t.Error("the Metadata catch-all is gone, so CRD changes would not be audited at all")
	}
}

// The README described a control the code deliberately does not apply. That is
// the kind of drift an auditor finds by comparing our documentation against a
// running cluster, and it is cheap to prevent, so this pins the two together.
func TestREADMEDoesNotClaimAnonymousAuthIsDisabled(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Skipf("README not readable from here: %v", err)
	}
	readme := string(b)

	cfg, k8s := cfgFor(model.HardeningCIS)
	if strings.Contains(GenerateInitConfig(cfg, k8s), "anonymous-auth") {
		t.Fatal("the CIS config now sets anonymous-auth — kubeadm join needs it enabled; " +
			"if this changed deliberately, the README wording below must change with it")
	}
	if strings.Contains(readme, "anonymous-auth=false") {
		t.Error("README claims --hardening cis applies anonymous-auth=false, but the code " +
			"deliberately does not (kubeadm join reads cluster-info anonymously). " +
			"The code is right; fix the README.")
	}
}

// cis-scan pulls upstream aquasec/kube-bench, which is not in the default CKP
// image set, so the README must say the cluster needs it seeded — and must name
// a route that actually works.
//
// The first wording said `ckpctl mirror` could not mirror it and that running
// the CLI from a connected environment was a workaround. Both were wrong:
// `mirror --images` mirrors arbitrary refs (I used exactly that to seed the
// test cluster), and running the CLI somewhere connected does not help, because
// the PULL happens on the cluster node (Copilot review).
//
// Asserted on substance rather than an exact sentence, so correcting the prose
// does not break the test while a real regression still does.
func TestREADMEFlagsThatCISScanNeedsAnImage(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Skipf("README not readable from here: %v", err)
	}
	readme := string(b)

	if !strings.Contains(readme, "cis-scan") {
		t.Skip("README no longer documents cis-scan")
	}
	// `--with-kube-bench` landed in #82, which said explicitly that whichever
	// stacked change merged second had to pick this up. It did not: the README
	// went on listing only the generic `--images` routes while `cis-scan`'s own
	// remediation told the operator to re-bake with a flag the README never
	// mentioned — the command and the documentation disagreeing about the fix
	// for the same failure (Copilot review).
	for _, route := range []string{"mirror --images", "--with-kube-bench"} {
		if !strings.Contains(readme, route) {
			t.Errorf("README documents cis-scan without naming %q, which is a route that works "+
				"today and one `cis-scan` itself points the operator at", route)
		}
	}
	if !strings.Contains(readme, "pull happens on the node") {
		t.Error("README does not say the CLUSTER must be able to pull kube-bench; readers will " +
			"assume running ckpctl from a connected machine is enough, and it is not")
	}
}
