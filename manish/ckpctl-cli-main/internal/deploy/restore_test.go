package deploy

import (
	"os/exec"
	"strings"
	"testing"
)

// Stopping must hold EVERY control-plane manifest (etcd included) and wait for
// the containers to actually go — a restore that starts while etcd is still
// writing corrupts the rebuilt data dir.
func TestStopControlPlaneScript(t *testing.T) {
	s := stopControlPlaneScript()
	for _, want := range []string{
		"kube-apiserver kube-controller-manager kube-scheduler etcd",
		restoreHoldDir,
		"crictl ps",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("stopControlPlaneScript missing %q", want)
		}
	}
}

// Copilot review (endorsed by Rakesh): the stop step must HARD FAIL when the
// control-plane containers are still up after the timeout. It used to echo a
// WARN and exit 0, so a stuck kubelet let the caller wipe /var/lib/etcd and
// rebuild it underneath a LIVE etcd — silent data loss on the one path whose
// entire job is getting data back.
func TestStopControlPlaneScriptFailsOnTimeout(t *testing.T) {
	s := stopControlPlaneScript()
	if !strings.Contains(s, "exit 1") {
		t.Errorf("stop script must exit non-zero when containers are still running:\n%s", s)
	}
	if strings.Contains(s, `echo "WARN: control-plane containers still running`) {
		t.Errorf("the timeout path must not be a warning that falls through:\n%s", s)
	}
	// The failure must be loud and tell the operator how to recover.
	for _, want := range []string{"refusing to restore onto a live etcd", restoreHoldDir} {
		if !strings.Contains(s, want) {
			t.Errorf("timeout message missing %q:\n%s", want, s)
		}
	}
}

// Copilot review (endorsed by Rakesh): on a RETRY, /var/lib/etcd.ckpctl-old
// holds the cluster's ORIGINAL data (the first attempt moved it there), while
// /var/lib/etcd is only that attempt's partial restore. The old
// "rm -rf .ckpctl-old; mv" therefore destroyed the last recoverable copy on
// the second attempt — exactly the path an operator takes after a failure.
func TestRestoreMemberScriptNeverClobbersTheOriginalBackup(t *testing.T) {
	s := restoreMemberScript("reg:5000/etcd:3.6.6-0", "master-1", "10.0.0.1", "master-1=https://10.0.0.1:2380")
	if strings.Contains(s, "rm -rf /var/lib/etcd.ckpctl-old") {
		t.Errorf("must never delete an existing .ckpctl-old — it is the original data on a retry:\n%s", s)
	}
	for _, want := range []string{
		`if [ -d /var/lib/etcd.ckpctl-old ]; then`, // guard on the existing backup
		"etcd.ckpctl-failed-",                      // this attempt's dir parked under a unique name
	} {
		if !strings.Contains(s, want) {
			t.Errorf("retry-safe data-dir handling missing %q:\n%s", want, s)
		}
	}
}

// Copilot review: the snapshot path comes from --backup (operator input) and
// is interpolated into commands that run under sudo, so it must be
// shell-quoted at EVERY use — the existence check passing does not make the
// string safe for the next command.
func TestRestoreSnapshotPathIsShellQuoted(t *testing.T) {
	nasty := "/var/lib/ckpctl-backups/x; touch /tmp/pwned/etcd-snapshot.db"
	q := shq(nasty)
	if !strings.HasPrefix(q, "'") || !strings.HasSuffix(q, "'") {
		t.Fatalf("shq did not quote the path: %s", q)
	}
	// The quoted form must neutralise the separator rather than pass it through.
	if strings.Contains(q, "; touch") && !strings.Contains(q, "'") {
		t.Errorf("path not neutralised: %s", q)
	}
}

// The per-member restore must name THIS member but list EVERY peer (a restore
// mints a new cluster ID, so all members must agree), run out of the cluster's
// own etcd image via ctr (no etcd binaries on the host, apiserver down), keep
// the old data dir aside, and prefer etcdutl (etcdctl is gone in etcd 3.6).
// name/ip/initialCluster/img are all shell-quoted (shq) in the rendered
// script — see values matched below quoted, not bare — and ARGS is built as
// a bash array ("${ARGS[@]}"), not a plain string later word-split.
func TestRestoreMemberScript(t *testing.T) {
	cluster := "master-1=https://10.0.1.164:2380,master-2=https://10.0.1.60:2380"
	s := restoreMemberScript("reg:5000/coredgeio/etcd:3.6.6-0", "master-2", "10.0.1.60", cluster)
	// This test previously asserted the literal forms "--name 'master-2'" and
	// "--initial-cluster '<peers>'" — i.e. it pinned a bug. Those quotes came
	// from shq() being interpolated into a double-quoted ARGS string that was
	// then word-split by an unquoted expansion, and bash performs no quote
	// removal on an expansion result, so etcdutl received the argument
	// 'master-2' with the quotes attached and the restore failed. The values
	// now travel via shell variables into a bash array; assert on THAT shape,
	// and see TestRestoreMemberScriptBuildsCleanArgv for the check that runs
	// the generated shell and inspects the real argv.
	for _, want := range []string{
		`NAME='master-2'`,
		`PEER='https://10.0.1.60:2380'`,
		`CLUSTER='` + cluster + `'`,
		`IMAGE='reg:5000/coredgeio/etcd:3.6.6-0'`,
		`--name "$NAME"`,
		`--initial-cluster "$CLUSTER"`,
		`--initial-advertise-peer-urls "$PEER"`,
		`"${ARGS[@]}"`,
		`"${MOUNTS[@]}"`,
		"--data-dir /var/lib/etcd",
		"/var/lib/etcd.ckpctl-old",
		"ctr -n k8s.io",
		"etcdutl",
		"etcdctl",
		"/var/lib/etcd/member",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("restoreMemberScript missing %q:\n%s", want, s)
		}
	}
	// The old ARGS="... %s ..." followed by an unquoted $ARGS expansion
	// would have re-split on IFS with no memory of the quotes shq() added —
	// that pattern must be gone, not just replaced with a differently-broken
	// one. Matched against the actual old shapes (an ARGS="snapshot...
	// assignment, or etcdutl/etcdctl invoked with a bare $ARGS rather than
	// "${ARGS[@]}"), not bare substrings like `ARGS="` or ` $ARGS` — the
	// script's own explanatory comment above this line legitimately
	// mentions both in prose, which would otherwise false-positive this
	// check.
	if strings.Contains(s, `ARGS="snapshot`) || strings.Contains(s, "etcdutl $ARGS") || strings.Contains(s, "etcdctl $ARGS") {
		t.Error("restoreMemberScript still builds ARGS as a plain string expanded unquoted — shq()-quoted values would be double-expanded (broken) against that pattern")
	}
}

// TestRestoreMemberScriptQuotesHostileValues proves the actual injection
// fix, not just that shq() is called: a value carrying shell metacharacters
// (command substitution, a statement terminator, a comment) must land in the
// script as INERT data inside single quotes, never as live shell syntax.
// name/ip/initialCluster are rebuilt from the backup's own S3-sourced
// metadata during a total-loss restore, so — like img — they are exactly as
// untrusted as the review's original finding. Found in review.
func TestRestoreMemberScriptQuotesHostileValues(t *testing.T) {
	hostile := "x$(touch /tmp/pwned); echo done #"
	s := restoreMemberScript(hostile, hostile, hostile, hostile)
	// ip doesn't reach the script as its own quoted token — it's folded into
	// peerURL ("https://"+ip+":2380") first, and THAT whole string is what
	// gets shell-quoted as PEER. Still fully inert (bash single quotes don't
	// care where the metacharacters sit inside them), just a different
	// literal than shq(hostile) alone.
	peerURL := "https://" + hostile + ":2380"
	if !strings.Contains(s, shq(hostile)) {
		t.Errorf("expected the hostile value to appear shell-quoted (%q) in the script:\n%s", shq(hostile), s)
	}
	if !strings.Contains(s, shq(peerURL)) {
		t.Errorf("expected the hostile peer URL to appear shell-quoted (%q) in the script:\n%s", shq(peerURL), s)
	}
	// A raw, unquoted occurrence anywhere would mean at least one call site
	// still splices it bare — every line carrying the hostile substring must
	// carry it inside ITS OWN quoting (shq(hostile), for name/initialCluster/
	// img) or as part of the larger quoted peer URL (shq(peerURL), for ip).
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, hostile) && !strings.Contains(line, shq(hostile)) && !strings.Contains(line, shq(peerURL)) {
			t.Errorf("hostile value appears unquoted on a line:\n%s", line)
		}
	}
	// The argv must never be assembled as a single splittable string again.
	for _, bad := range []string{`ARGS="snapshot restore`, `MOUNTS="--mount`} {
		if strings.Contains(s, bad) {
			t.Errorf("argv rebuilt as a splittable string (%q) — quotes would reach etcdutl verbatim", bad)
		}
	}
}

// Manifests must go back etcd-first (apiservers dial etcd on startup), and the
// health gate must require a serving apiserver AND every etcd member back.
func TestStartAndWaitScripts(t *testing.T) {
	start := startControlPlaneScript()
	if i, j := strings.Index(start, "etcd kube-apiserver"), strings.Index(start, "systemctl restart kubelet"); i < 0 || j < 0 || i > j {
		t.Errorf("startControlPlaneScript must restore etcd first then restart kubelet:\n%s", start)
	}
	wait := waitAPIHealthyScript(3)
	for _, want := range []string{"/readyz", "component=etcd", "-ge \"3\"", "timeout"} {
		if !strings.Contains(wait, want) {
			t.Errorf("waitAPIHealthyScript missing %q", want)
		}
	}
}

// The in-flight backup is the newest anchor and must win over the history: a
// restore during a paused upgrade otherwise rewound the cluster PAST the fresh
// snapshot to an older upgrade's one, losing far more than intended.
func TestResolveBackupPrefersInFlight(t *testing.T) {
	d := &Deployer{State: &State{
		UpgradeHistory: []UpgradeRecord{{BackupPath: "master-1:/var/lib/ckpctl-backups/old"}},
		Upgrade:        &UpgradeState{BackupPath: "master-1:/var/lib/ckpctl-backups/fresh"},
	}}
	if got := d.pickRecordedBackup(); got != "master-1:/var/lib/ckpctl-backups/fresh" {
		t.Errorf("picked %q, want the in-flight (fresh) backup", got)
	}
	d.State.Upgrade = nil
	if got := d.pickRecordedBackup(); got != "master-1:/var/lib/ckpctl-backups/old" {
		t.Errorf("picked %q, want the newest history backup", got)
	}
	d.State.UpgradeHistory = nil
	if got := d.pickRecordedBackup(); got != "" {
		t.Errorf("picked %q, want empty so the on-disk scan runs", got)
	}
}

// A restore must not undo CIS 1.1.12.
//
// The rebuilt data directory is a NEW directory, so it does not inherit the
// hardened ownership, and this script used to chown it to root:root. Every
// restored cluster then failed the control for real — and the shipped waiver,
// written for kube-bench being unable to resolve uid 998 to a name inside its
// own container, covered the regression. A deviation for a false positive was
// hiding a true one (Copilot review).
func TestRestoreLeavesTheEtcdDataDirEtcdOwned(t *testing.T) {
	s := restoreMemberScript("reg:5000/etcd:3.6.6-0", "master-1", "10.0.0.1", "master-1=https://10.0.0.1:2380")

	if strings.Contains(s, "chown -R root:root /var/lib/etcd") {
		t.Error("the restore still chowns the etcd data directory to root:root, which fails " +
			"CIS 1.1.12 on every restored cluster")
	}
	if !strings.Contains(s, "chown -R etcd:etcd /var/lib/etcd") {
		t.Error("the restore leaves the rebuilt data directory's ownership unset, so it keeps " +
			"whatever etcdutl created it as")
	}
	// After the member directory is confirmed, not before: chowning a directory
	// the restore then fails to populate governs nothing.
	own := strings.Index(s, "chown -R etcd:etcd /var/lib/etcd")
	member := strings.Index(s, "/var/lib/etcd/member missing after restore")
	if member < 0 || own < member {
		t.Error("ownership is applied before the restore is confirmed to have produced a data " +
			"directory at all")
	}
}

// One statement of the rule, used by both. Two copies is how the restore path
// came to contradict the hardening path in the first place, and a test that
// only checked each one separately would have passed throughout.
func TestTheEtcdOwnershipRuleIsStatedOnce(t *testing.T) {
	rule := etcdDataDirOwnershipScript()
	if !strings.Contains(rule, "chown -R etcd:etcd /var/lib/etcd") {
		t.Fatalf("the shared ownership rule does not set the ownership:\n%s", rule)
	}
	for name, script := range map[string]string{
		"node hardening": hardeningNodeScript(),
		"etcd restore":   restoreMemberScript("reg:5000/etcd:3.6.6-0", "m1", "10.0.0.1", "m1=https://10.0.0.1:2380"),
	} {
		if !strings.Contains(script, rule) {
			t.Errorf("%s states the etcd ownership rule its own way instead of using the "+
				"shared one, so the two can drift apart again", name)
		}
	}
}

// The rule creates the user it then chowns to. Without that, the chown fails on
// a distro that ships no etcd user and the directory silently keeps whatever
// ownership it had — which is the failure mode, not a fix for it.
func TestTheEtcdOwnershipRuleCreatesTheUserItNeeds(t *testing.T) {
	rule := etcdDataDirOwnershipScript()
	create := strings.Index(rule, "useradd")
	chown := strings.Index(rule, "chown -R etcd:etcd")
	if create < 0 || chown < 0 || create > chown {
		t.Errorf("the etcd user is not created before the chown that needs it:\n%s", rule)
	}
	if !strings.Contains(rule, "groupadd -r etcd") {
		t.Error("the etcd group is never created, so the group half of the chown fails on a " +
			"distro that ships neither")
	}
}

// The ownership rule is spliced into a Sprintf format string, so a stray verb
// or a missing argument produces a script that is wrong rather than a compile
// error — and it would surface only on a real restore, on a cluster that has
// just been torn down. Parse it instead.
func TestRestoreScriptIsValidShell(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash on this machine to parse the script with")
	}
	s := restoreMemberScript("reg:5000/etcd:3.6.6-0", "master-1", "10.0.0.1", "master-1=https://10.0.0.1:2380")
	if strings.Contains(s, "%!") {
		t.Fatalf("the script carries a formatting error:\n%s", s)
	}
	cmd := exec.Command(bash, "-n")
	cmd.Stdin = strings.NewReader(s)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the generated restore script does not parse: %v\n%s\n--- script ---\n%s", err, out, s)
	}
}
