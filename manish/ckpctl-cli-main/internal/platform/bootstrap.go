package platform

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/oci"
	"github.com/coredgeio/ckpctl/internal/runner"
	"github.com/coredgeio/ckpctl/internal/validate"
)

// nodePrelude matches the add-on path: kubectl on a control-plane node talks to
// the LOCAL apiserver (admin.conf is rewritten to 127.0.0.1 on masters), which
// avoids a cloud load-balancer hairpin.
const nodePrelude = `export PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin:${PATH:-}
export KUBECONFIG=/etc/kubernetes/admin.conf`

// Field managers. PVO adopts the bootstrap objects only if they were applied
// under its own manager name, and the PlatformVersion is written under a
// separate one so the two never fight over ownership of the same fields.
const (
	fmOperator = "ckp-platform-version-operator"
	fmInstall  = "ckp-install"
)

// Options drive `platform bootstrap` / `platform upgrade`.
type Options struct {
	// AdminPassword seeds the platform's first administrator. Empty means
	// "generate one and print it once" — never "skip", because a platform with
	// no admin account installs perfectly and cannot be used.
	AdminPassword string

	PayloadRef string // digest-pinned payload artifact
	Version    string // desiredVersion; defaults to the payload's own version
	PVOImage   string // PVO image ref; defaults to <payload registry>/coredgeio/ckp-platform-version-operator
	WorkDir    string // where the payload is unpacked on the local host
	Fetch      FetchOptions
	PlainHTTP  bool          // registry is plain HTTP (build-host registry on :5000)
	Wait       time.Duration // 0 = don't wait after applying
	SkipChecks bool          // skip preflight (not recommended; for recovery)

	// RequireReleaseKey refuses a payload whose signing key is not the pinned
	// CKP release key, instead of warning and continuing. Off by default:
	// cloud-orbiter has not run its signing ceremony, so every payload
	// buildable today carries a per-build ephemeral dev key and cannot match.
	// Turn it on for a release pipeline, and make it the default once the
	// ceremony lands. This is a key-pinning gate, not signature verification —
	// see internal/platform/trust.go for exactly what it does and does not
	// establish.
	RequireReleaseKey bool

	// Secret, when set, is where a credential that must reach the operator's
	// eyes but NOT the run transcript is written — the generated admin password.
	// It used to go through Log, which teeRunLog copies verbatim into
	// ckpctl-run-platform-*.log, one line below telling the operator it "is not
	// stored anywhere". Nil falls back to Log, which keeps the old behaviour for
	// callers that have no transcript to protect. Found in review.
	Secret io.Writer

	// Kubeconfig talks to the API directly instead of over ssh to a control-plane
	// node. See kubectx: it is what lets a runner that can reach a cluster's
	// endpoint — but not its machines — deploy to it, and it avoids holding an ssh
	// key to every master in order to run kubectl. Empty keeps the ssh path, which
	// is still the only one that works when the API is unreachable.
	Kubeconfig string

	Log io.Writer
}

// Bootstrap performs the day-0 handover: it checks the substrate, installs the
// CRDs and the Platform Version Operator out of the payload, seeds the trust
// root, then creates the PlatformVersion that tells PVO what to install. PVO
// owns everything after that.
func Bootstrap(cfg *model.Config, run *runner.Runner, o Options) error {
	k, err := newKubectx(cfg, run, o.Kubeconfig)
	if err != nil {
		return err
	}
	defer k.cleanupStaged()
	logf(o.Log, "talking to %s", k.where())
	logf(o.Log, "fetching payload %s", o.PayloadRef)
	p, err := Fetch(o.PayloadRef, o.WorkDir, o.Fetch)
	if err != nil {
		return err
	}
	version := o.Version
	if version == "" {
		version = p.Version
	}
	if version != p.Version {
		return fmt.Errorf("--version %q does not match the payload's own version %q; "+
			"PVO rejects a PlatformVersion whose desiredVersion differs from the payload", version, p.Version)
	}
	logf(o.Log, "payload %s unpacked, version %s", p.Ref.Digest, p.Version)

	// The trust gate runs HERE, before anything out of the payload is applied.
	// It used to sit at step 3, after the CRDs and the PVO bootstrap set — a
	// Deployment plus a ClusterRoleBinding — had already been created. So with
	// --require-release-key a refused payload still got its operator, and its
	// cluster-wide RBAC, into the cluster before ckpctl declined to continue:
	// the refusal came after the thing it was refusing was already running.
	// Found in review.
	if err := checkPayloadTrust(p, o.Log, o.RequireReleaseKey); err != nil {
		return err
	}

	if !o.SkipChecks {
		if err := Preflight(cfg, run, o.Kubeconfig, o.Log); err != nil {
			return err
		}
	}

	// 1. CRDs — the PlatformVersion kind has to exist before we can create one.
	crds, err := readFile(p.Path(crdsFile))
	if err != nil {
		return err
	}
	if err := applyManifest(k, "CRDs", crds, fmOperator, o.Log); err != nil {
		return err
	}

	// 2. The PVO bootstrap set, taken from the payload itself (see selectBootstrap).
	rendered, err := readFile(p.Path(mgmtFile))
	if err != nil {
		return err
	}
	docs, err := selectBootstrap(rendered)
	if err != nil {
		return err
	}
	logf(o.Log, "applying %d platform-version-operator bootstrap objects", len(docs))
	if err := applyManifest(k, "PVO bootstrap",
		[]byte(strings.Join(docs, "\n---\n")), fmOperator, o.Log); err != nil {
		return err
	}

	// 3. Trust root, taken from the payload we are about to install. A DEV_SIGN
	// build mints a fresh keypair every time, so this must be re-seeded on every
	// run — doing it here is what makes a rebuild "just work".
	if err := seedTrustRoot(k, p, o.Log); err != nil {
		return err
	}

	// 4. Point PVO at this registry's operator image (and allow plain HTTP if the
	// payload lives in a build-host registry), then restart it so it re-reads the
	// trust root written in step 3, and wait. This is the only place in the flow
	// that waits for a rollout, because it is the only point at which the pod
	// template is final: right image, right credential, right key.
	if err := configurePVO(k, p, o, o.Log); err != nil {
		return err
	}

	// 5. The first administrator, seeded BEFORE the platform starts so ckp-auth
	// finds it the first time it runs. Its Secret is mounted optional, so
	// without this the install completes, everything reports Ready, and every
	// login is rejected with nothing explaining why.
	adminPW, err := seedAdmin(k, o.AdminPassword, o.Log)
	if err != nil {
		return err
	}
	if o.AdminPassword == "" {
		// Deferred, so it is printed on EVERY path out of this function once the
		// password exists — including a --wait timeout and a failed apply.
		//
		// It used to be printed inline at the end, after Wait. A generated
		// password is already in the cluster the moment seedAdmin returns, and
		// ckp-auth consumes the seed once and deliberately ignores every later
		// one. So a --wait timeout returned before the only line that ever
		// showed the password, and the obvious retry generated a different one
		// that ckp-auth would never apply: the cluster was left with a valid
		// admin credential nobody had seen, and no way to get it back. Found in
		// review.
		//
		// Still the last thing on screen, because a defer runs at return.
		defer func() {
			out := o.Secret
			if out == nil {
				out = o.Log
			}
			// Written to Secret, not Log: with a run transcript active Log is
			// teed to a file on disk, so this line used to be saved in plain
			// text directly beneath the sentence promising it was not.
			if run.DryRun {
				// Under --dry-run nothing was applied, so every sentence below
				// would be false — and the damaging one is "already seeded":
				// it tells an operator to save a credential that does not
				// exist, and implies a real bootstrap could not replace it.
				// Found in review.
				fmt.Fprintf(out, "\n  [dry-run] an admin password WOULD be generated here and shown once.\n"+
					"  Nothing was seeded and this value is not real — do not save it.\n")
				return
			}
			fmt.Fprintf(out, "\n  admin username: admin\n  admin password: %s\n"+
				"  Save it now — ckpctl does not store it and will not show it again.\n"+
				"  It is already seeded in the cluster, so re-running bootstrap will NOT\n"+
				"  replace it: ckp-auth applies the first seed only.\n"+
				"  (Deliberately kept out of the run transcript, so it is not on disk.)\n", adminPW)
		}()
	}

	// 6. The one instruction: install this version, from this digest.
	if err := applyPlatformVersion(k, version, p.Ref.String(), o.Log); err != nil {
		return err
	}
	logf(o.Log, "handover complete — PVO is installing %s", version)
	if o.Wait > 0 {
		if err := Wait(k, p.Ref.Digest, o.Wait, o.Log); err != nil {
			return err
		}
	} else {
		logf(o.Log, "watch progress with: ckpctl platform status")
	}
	return nil
}

// Upgrade points a cluster that already runs PVO at a new payload. It is
// deliberately the same code path as Bootstrap minus the CRD/operator install:
// re-seeding the trust root first is what makes a rebuilt dev payload land
// without a manual ConfigMap edit.
func Upgrade(cfg *model.Config, run *runner.Runner, o Options) error {
	k, err := newKubectx(cfg, run, o.Kubeconfig)
	if err != nil {
		return err
	}
	defer k.cleanupStaged()
	logf(o.Log, "talking to %s", k.where())
	logf(o.Log, "fetching payload %s", o.PayloadRef)
	p, err := Fetch(o.PayloadRef, o.WorkDir, o.Fetch)
	if err != nil {
		return err
	}
	version := o.Version
	if version == "" {
		version = p.Version
	}
	if version != p.Version {
		return fmt.Errorf("--version %q does not match the payload's own version %q", version, p.Version)
	}
	// Before any of this payload's content reaches the cluster — see Bootstrap.
	if err := checkPayloadTrust(p, o.Log, o.RequireReleaseKey); err != nil {
		return err
	}
	if err := seedTrustRoot(k, p, o.Log); err != nil {
		return err
	}
	// configurePVO, not just the trust root. `platform upgrade` accepts
	// --pvo-image and --plain-http and used to ignore both: it went straight
	// from the trust root to applyPlatformVersion, so an upgrade left the OLD
	// operator image running to reconcile the NEW payload, and --plain-http
	// never reached the operator that does the pulling. Both flags were silently
	// accepted, which is worse than rejecting them. Found in review.
	//
	// This also covers the registry credential, which configurePVO seeds after
	// validating the image: the payload may have moved registry, or the password
	// may have rotated, since install.
	if err := configurePVO(k, p, o, o.Log); err != nil {
		return err
	}
	// BEFORE the apply. This is what makes the rollout check scopeable: the
	// workloads whose pod template changes past this point are the ones this
	// upgrade touched, which needs nothing from PVO about what it manages
	// (NGCO-526).
	//
	// Failing to read it is fatal, and deliberately fatal HERE, before the
	// payload is applied. It used to warn and carry on with a nil snapshot,
	// which left the upgrade applied and reported successful with nothing having
	// checked it — the false pass this ticket exists to remove, reached through
	// the error handling instead of through the cluster (Copilot review).
	// Stopping first leaves the PAYLOAD unapplied, so the operator can fix
	// whatever broke the read (RBAC, an unreachable apiserver) and retry,
	// rather than being told an upgrade both happened and could not be trusted.
	//
	// It does NOT leave the cluster untouched, and the error must not say so:
	// configurePVO ran above and may have seeded a registry credential and set
	// the operator's image and environment, which restarts it. Both halves are
	// true at once and the message states both, because an operator who is told
	// "unchanged" will not go looking at an operator that has already moved
	// (Copilot review).
	// Only when there is going to BE a verification. `before` is consumed
	// solely inside the o.Wait > 0 branch, so taking it unconditionally made a
	// cluster-wide list of Deployments, StatefulSets and DaemonSets a hard
	// requirement of every upgrade -- including `--wait=0`, which asks for no
	// waiting and no verification. An operator with narrower RBAC, or a
	// momentarily unreachable apiserver, had an upgrade refused over a snapshot
	// nothing was going to read (Copilot review).
	var before map[string]workloadState
	if o.Wait > 0 {
		var err error
		before, err = snapshotWorkloads(k)
		if err != nil {
			return fmt.Errorf("could not read the cluster's workloads before upgrading, so the "+
				"rollout could not be verified afterwards. The PlatformVersion payload has NOT "+
				"been applied, so no platform component has been upgraded — but the trust root "+
				"and the operator's own configuration were applied above, which may have "+
				"changed its image, registry settings or credential and restarted it. Fix the "+
				"read and re-run: %w", err)
		}
	}
	if err := applyPlatformVersion(k, version, p.Ref.String(), o.Log); err != nil {
		return err
	}
	logf(o.Log, "PVO is reconciling to %s (%s)", version, p.Ref.Digest)
	if o.Wait > 0 {
		// One budget for both phases, not one each. --wait is how long the
		// operator is willing to wait for the upgrade, and charging it twice
		// made the command take up to double that (Copilot review).
		deadline := time.Now().Add(o.Wait)
		// The digest matters most here: on an upgrade the cluster is already
		// Ready on the OLD payload, so without it --wait returns instantly.
		if err := Wait(k, p.Ref.Digest, o.Wait, o.Log); err != nil {
			return err
		}
		// Ready is not the same as rolled out. An upgraded component whose new
		// replicas crash-loop leaves the previous build's pod running and PVO
		// satisfied, which is the false pass this ticket exists for.
		//
		// What is left of the budget, which may be nothing. VerifyRollout
		// completes one full judgement before it consults the clock, so an
		// exhausted --wait still gets a real look; it just does not get to
		// poll. Handing it a fresh minimum here instead would take the command
		// past the deadline the operator set.
		return VerifyRollout(k, before, time.Until(deadline), o.Log)
	}
	return nil
}

// platformPrereq is one API group the payload USES but no runlevel installs.
//
// Cloud Orbiter's lower runlevels are bring-your-own by design, so the payload
// applies objects — and runs operators that WATCH objects — whose definitions
// somebody else has to have installed first. Nothing in the payload declares
// that, and nothing in it checks: a missing definition parks the rollout at the
// runlevel that needs it, forever, with a message that names a Kubernetes kind
// and nothing an operator can act on. Two clusters have now been lost to this
// (stage 65 on 7 September, stage 70 on 8 September), each diagnosed by reading
// the logs of a crash-looping pod.
//
// So this table is written from what the payload actually references, not from
// what anyone remembers. The groups came from grepping every apiGroups entry in
// payload/runlevels and subtracting the CRDs the payload ships itself.
type platformPrereq struct {
	// crd is the CustomResourceDefinition to look for. It is the SPECIFIC one
	// the consumer needs, never a sibling from the same group — see the two
	// entries below whose lookalike was present on a cluster that was broken.
	crd string
	// addon names the ckpctl add-on that installs it, and goes into the error
	// verbatim so the remedy is a command rather than a research task.
	//
	// EMPTY where ckpctl has no add-on for it. An entry that names an add-on
	// names a real one -- TestEveryPrereqNamesARealAddonOrCarriesANote holds
	// that, with no exemptions. The exemption it used to carry is why: this
	// table told operators to run `ckpctl addon install kserve-runtimes`, an
	// add-on that was to arrive with #107 and never did, because #107 was
	// closed unmerged on 9 September. The one entry the test skipped was the
	// one entry that was broken.
	addon string
	// note is the remedy for an entry with no add-on: plain text saying what
	// will happen and what to do about it. Required when addon is empty, so a
	// message can never be a bare statement of absence.
	note string
	// needs names the payload component that breaks without it, so the message
	// says what stops working rather than only what is absent.
	needs string
	// fatal distinguishes measured from inferred. true where a consumer has
	// been SEEN to crash-loop without it; false where the payload only asks for
	// access to the group in RBAC, which is weaker evidence — the operators
	// holding those grants (storage, network, lb) were all healthy on a cluster
	// carrying none of them.
	//
	// No entry sets it today, and that is deliberate rather than an oversight.
	// Evidence is not the only bar: a refusal an operator cannot satisfy is
	// worse than a warning, because the only way past it is --skip-preflight,
	// which also switches off the checks that DO work. So a fatal entry must
	// also be actionable, which means naming a real add-on --
	// TestAFatalPrereqMustBeActionable holds that.
	fatal bool
}

// mongoReplicas is how many replicas the payload runs for the management
// plane's database, each pinned to a distinct host by REQUIRED anti-affinity,
// with an init job that waits for all of them before initialising the replica
// set. Read from payload/runlevels/70-management-plane/mongodb/statefulset.yaml
// on 19 August.
//
// A constant rather than a value read from the payload, because preflight runs
// before the payload is fetched and can also be run on its own against a
// cluster with no payload in sight. The cost of that is the single-node case:
// a payload built with DEV_SINGLE_REPLICA runs one, and preflight cannot tell.
// See where this is used for how that is handled.
const mongoReplicas = 3

// nodeCapacity returns how many nodes can accept platform workload, and how
// many exist at all.
//
// "Can accept work" is exactly the test the schedulable-node check above uses —
// Ready, not cordoned, and carrying neither a NoSchedule nor a NoExecute taint.
// One kubectl call rather than two, so both numbers describe the same instant.
func nodeCapacity(k kubectx) (schedulable, total int, err error) {
	const cmd = `kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}` +
		`{.spec.unschedulable}{"\t"}{range .status.conditions[?(@.type=="Ready")]}{.status}{end}{"\t"}` +
		`{range .spec.taints[*]}{.effect}{","}{end}{"\n"}{end}' 2>/dev/null`
	res, err := k.do(cmd)
	if err != nil {
		return 0, 0, err
	}
	// NOT TrimSpace over the whole output. A node with no taints ends its line
	// with an empty final field, so the last line finishes "\t\n" -- and
	// trimming the lot strips that tab, leaving three fields where the parser
	// wants four and silently dropping the last node. Every cluster then counts
	// one short, which refuses a cluster that has exactly enough. Caught by
	// TestPreflightAcceptsThreeSchedulableNodes.
	for _, line := range strings.Split(res.Stdout, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		// Pad rather than reject: the trailing empty field is exactly what a
		// node with no taints produces, and it is the common case.
		for len(f) < 4 {
			f = append(f, "")
		}
		if strings.TrimSpace(f[0]) == "" {
			continue
		}
		total++
		if f[2] == "True" && f[1] != "true" && !blocksScheduling(f[3]) {
			schedulable++
		}
	}
	return schedulable, total, nil
}

// blocksScheduling reports whether a node's taint effects keep ordinary
// workload off it.
//
// Each effect is compared WHOLE. A substring test would read
// PreferNoSchedule -- a soft preference that still accepts pods -- as a hard
// block, and quietly undercount a healthy cluster into failing preflight.
func blocksScheduling(effects string) bool {
	for _, e := range strings.Split(effects, ",") {
		switch strings.TrimSpace(e) {
		case "NoSchedule", "NoExecute":
			return true
		}
	}
	return false
}

// platformPrereqs is the checked list. Each entry names its evidence.
// KubeVirt's and CDI's own definitions are deliberately NOT here. #130 checks
// all six kinds those three operators watch, including the three
// snapshot.kubevirt.io ones this table used to assume arrived with
// VirtualMachine — they ship only when the Snapshot feature gate is on, so that
// assumption was wrong. Checking them in two places would report the same
// missing add-on twice.
var platformPrereqs = []platformPrereq{
	{
		// Runlevel 65 applies three ClusterServingRuntime objects and ships no
		// definition for them. Measured twice: the QA cluster on 27 August and
		// again on 7 September, both parked at 65 with
		// `no matches for kind "ClusterServingRuntime"`.
		//
		// Warns rather than refuses, and names no add-on, because there is
		// nothing an operator at an airgapped site can do about it. The 65-ml
		// runlevel notes describe the definition as installed out of band until
		// the serving stack ships, and the out-of-band path on offer downloads
		// from the internet, so an airgapped site has no route to it. Raised
		// upstream and tracked for a later release. Until then the useful thing
		// ckpctl can do is say what will happen.
		//
		// The note is written WITHOUT attributing the gap to anyone: operators
		// read it, and a message that names another team as the cause tells
		// them nothing they can act on. State the observation and what to
		// expect. User directive, 2026-09-17.
		crd: "clusterservingruntimes.serving.kserve.io", addon: "",
		needs: "runlevel 65 (65-ml)", fatal: false,
		note: "no add-on installs this definition and no runlevel supplies it, so " +
			"the install will reach runlevel 65 and stop there. Tracked for a later " +
			"release; plan for runlevel 65 to be the end of this install",
	},
	{
		// storage-operator holds RBAC over snapshot.storage.k8s.io. Inferred,
		// not measured: it was healthy on a cluster with no such definition, so
		// volume snapshots presumably fail on use rather than at startup.
		//
		// NOT volumesnapshots.storage.ckp.coredge.io — that is CKP's own kind,
		// shipped by the payload, and it was present on the broken cluster.
		// Only the upstream one comes from a CSI snapshot controller.
		crd: "volumesnapshots.snapshot.storage.k8s.io", addon: "snapshot-controller",
		needs: "ckp-storage-operator's volume snapshots", fatal: false,
	},
	{
		// network-operator holds RBAC over k8s.cni.cncf.io. Inferred as above.
		crd: "network-attachment-definitions.k8s.cni.cncf.io", addon: "multus",
		needs: "ckp-network-operator's tenant networks", fatal: false,
	},
	{
		// lb-operator holds RBAC over metallb.io. Inferred as above.
		crd: "ipaddresspools.metallb.io", addon: "metallb",
		needs: "ckp-lb-operator's service load balancers", fatal: false,
	},
}

// Preflight checks the things PVO needs but does not itself verify — its own
// preflight only runs on upgrades, so a fresh install fails deep inside a
// runlevel instead of here, with a far worse message.
func Preflight(cfg *model.Config, run *runner.Runner, kubeconfig string, log io.Writer) error {
	k, err := newKubectx(cfg, run, kubeconfig)
	if err != nil {
		return err
	}
	defer k.cleanupStaged()
	var problems []string
	check := func(what, cmd, remedy string) {
		res, err := k.do(cmd)
		// Under --dry-run the runner reports success without connecting, so there
		// is no output to judge. Exercise the command path, assert nothing
		// (invariant 2: a dry run must never need a real target).
		if run.DryRun {
			logf(log, "preflight: %-28s skipped (dry-run)", what)
			return
		}
		if err != nil || strings.TrimSpace(res.Stdout) == "" {
			problems = append(problems, fmt.Sprintf("%s — %s", what, remedy))
			logf(log, "preflight: %-28s FAIL", what)
			return
		}
		logf(log, "preflight: %-28s ok", what)
	}
	// warn is check for a prerequisite whose absence has not been SEEN to stop
	// an install. Reported in the same words and never added to problems: a
	// preflight that refuses on an unproven requirement blocks work it has no
	// evidence against, which is how a useful gate turns into one people skip.
	warn := func(what, cmd, remedy string) {
		res, err := k.do(cmd)
		// Same order as check above, for the same reason: run the command even
		// in dry-run so the path is exercised, then assert nothing.
		if run.DryRun {
			logf(log, "preflight: %-28s skipped (dry-run)", what)
			return
		}
		if err != nil || strings.TrimSpace(res.Stdout) == "" {
			logf(log, "preflight: %-28s WARN — %s", what, remedy)
			return
		}
		logf(log, "preflight: %-28s ok", what)
	}
	check("cert-manager",
		`kubectl get deploy -n cert-manager cert-manager -o name 2>/dev/null`,
		"required by the management plane, installed by no runlevel: run `ckpctl addon install cert-manager`")
	check("default StorageClass",
		`kubectl get sc -o jsonpath='{range .items[?(@.metadata.annotations.storageclass\.kubernetes\.io/is-default-class=="true")]}{.metadata.name}{"\n"}{end}' 2>/dev/null`,
		"the platform database binds a PVC from the default class: mark one default")
	// Ready AND schedulable, which is what the name claimed and the query did
	// not: listing every node name succeeded for a cluster whose only node was
	// NotReady, cordoned, or still carrying the control-plane NoSchedule taint —
	// so preflight passed and the platform's pods then sat Pending. Found in
	// review.
	//
	// One line per node, tab-separated, filtered in awk rather than in jsonpath:
	// a nested range for the Ready condition and another for taints does not
	// scope the way it reads, and getting that subtly wrong is how the original
	// check came to mean "any node exists".
	check("schedulable node",
		`kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}`+
			`{.spec.unschedulable}{"\t"}{range .status.conditions[?(@.type=="Ready")]}{.status}{end}{"\t"}`+
			`{range .spec.taints[*]}{.effect}{","}{end}{"\n"}{end}' 2>/dev/null `+
			`| awk -F'\t' '$3=="True" && $2!="true" && $4 !~ /(^|,)(NoSchedule|NoExecute)(,|$)/ {print $1}'`,
		"no node is both Ready and schedulable — a cordoned node, a NotReady node, or a "+
			"masters-only cluster still carrying the control-plane NoSchedule taint all look like "+
			"this. For a masters-only cluster, deploy with --schedule-workload-to-master")

	// vm-operator/snapshot-operator/image-operator each watch an upstream CRD directly and crash-loop without it instead of degrading (NGCO-650).
	check("virtualmachines.kubevirt.io CRD",
		`kubectl get crd virtualmachines.kubevirt.io -o name 2>/dev/null`,
		"required by ckp-vm-operator, installed by no runlevel: run `ckpctl addon install kubevirt`")
	// A second, separate watch on the same operator (Owns vs. Watches) — both are needed, not either/or.
	check("virtualmachineinstances.kubevirt.io CRD",
		`kubectl get crd virtualmachineinstances.kubevirt.io -o name 2>/dev/null`,
		"required by ckp-vm-operator, installed by no runlevel: run `ckpctl addon install kubevirt`")
	// Not cdis.cdi.kubevirt.io (CDI's own resource) — that can exist before the DataVolume kind its consumers actually watch does.
	check("datavolumes.cdi.kubevirt.io CRD",
		`kubectl get crd datavolumes.cdi.kubevirt.io -o name 2>/dev/null`,
		"required by ckp-vm-operator and ckp-image-operator, installed by no runlevel: run `ckpctl addon install cdi`")
	// A separate CRD group from virtualmachines.kubevirt.io above — ckp-snapshot-operator watches these, not VirtualMachine. `kubevirt` addon's CR enables the Snapshot feature gate that ships them.
	for _, crd := range []string{
		"virtualmachinesnapshots.snapshot.kubevirt.io",
		"virtualmachinerestores.snapshot.kubevirt.io",
		"virtualmachinesnapshotcontents.snapshot.kubevirt.io",
	} {
		check(crd+" CRD",
			`kubectl get crd `+crd+` -o name 2>/dev/null`,
			"required by ckp-snapshot-operator, installed by no runlevel: run `ckpctl addon install kubevirt`")
	}

	// The definitions the payload uses and does not ship. Checked here rather
	// than left to the rollout: PVO reports the missing kind and stops, but it
	// cannot say which add-on supplies it, and by then the operator is already
	// crash-looping on a cluster the operator believes finished installing.
	for _, pr := range platformPrereqs {
		// "required by X" rather than "X needs it": several entries name two
		// components, and the possessive form disagreed with the plural.
		//
		// An entry with no add-on prints its note instead of an install
		// command. Printing one anyway is the bug this shape exists to stop:
		// a message naming a command that does not run is worse than no
		// message, because the operator spends the time to find that out.
		remedy := fmt.Sprintf("required by %s, and installed by no runlevel: %s", pr.needs, pr.note)
		if pr.addon != "" {
			remedy = fmt.Sprintf("required by %s, and installed by no runlevel: run `ckpctl addon install %s`", pr.needs, pr.addon)
		}
		cmd := fmt.Sprintf("kubectl get crd %s -o name 2>/dev/null", pr.crd)
		if pr.fatal {
			check(pr.crd, cmd, remedy)
			continue
		}
		warn(pr.crd, cmd, remedy)
	}

	// Enough schedulable nodes for the management plane's database (NGCO-522).
	//
	// The payload's MongoDB is three replicas with REQUIRED per-hostname
	// anti-affinity, and its init job waits for all three to answer before it
	// initialises the replica set. Two schedulable nodes therefore leave the
	// third pod Pending forever and the platform never becomes Ready -- with no
	// error that names nodes. Measured on the 70-management-plane statefulset,
	// 19 August.
	//
	// Counted SCHEDULABLE, not total. The trap this exists for is a cluster
	// that has the hardware and cannot use it: one master plus two workers is
	// three machines, but the master carries the control-plane NoSchedule taint
	// once workers exist, so only two can take the database. That is the shape
	// that failed at roughly 70% of a real install and produced this ticket.
	//
	// Not applied to a single-node cluster. Single-node Cloud Orbiter is a
	// validated path, but only with a payload built single-replica
	// (DEV_SINGLE_REPLICA) -- and preflight cannot see the payload, so it
	// cannot tell which it is about to install. One node is an unambiguous
	// statement of intent; refusing it would break a path that works. More than
	// one node and fewer than three schedulable is the ambiguous case, and it
	// is the broken one.
	// nodeCapacity FIRST, then the dry-run test -- the same order as check and
	// warn above, and for the same reason: a dry run must exercise the command
	// path and assert nothing, or the path is never tried until a real cluster
	// is on the other end of it.
	schedulable, total, nerr := nodeCapacity(k)
	switch {
	case run.DryRun:
		logf(log, "preflight: %-28s skipped (dry-run)", "node capacity")
	case nerr != nil:
		problems = append(problems, fmt.Sprintf("node capacity — the node list could not be read: %v", nerr))
		logf(log, "preflight: %-28s FAIL", "node capacity")
	// Nothing to judge. Both of these are already failing the schedulable-node
	// check above, so this adds no second problem -- but it must not report ok
	// either. It did, and "ok (0 schedulable)" is a sentence that talks an
	// operator straight past the reason their install is about to fail.
	case total == 0:
		logf(log, "preflight: %-28s not judged — no nodes were returned", "node capacity")
	case schedulable == 0:
		logf(log, "preflight: %-28s not judged — no node can accept work (see above)", "node capacity")
	case total == 1:
		logf(log, "preflight: %-28s ok (single-node; assumes a single-replica payload)", "node capacity")
	case schedulable < mongoReplicas:
		problems = append(problems, fmt.Sprintf(
			"node capacity — the management plane's database needs %d schedulable nodes and this "+
				"cluster has %d of %d. A control-plane node carrying the NoSchedule taint counts as "+
				"unschedulable: uncordon or untaint a node, add one, or for a masters-only cluster "+
				"deploy with --schedule-workload-to-master",
			mongoReplicas, schedulable, total))
		logf(log, "preflight: %-28s FAIL (%d of %d schedulable, needs %d)",
			"node capacity", schedulable, total, mongoReplicas)
	default:
		logf(log, "preflight: %-28s ok (%d schedulable)", "node capacity", schedulable)
	}

	// Virtualisation is a warning, not a failure: the management plane installs
	// fine without it, but tenant VMs would silently land on slow emulation.
	//
	// HasHardwareVirt looks for /dev/kvm over ssh, node by node, so it needs a
	// node inventory. In the preferred kubeconfig-only mode there is none —
	// that is the whole point of it, a runner that can reach the API but not the
	// machines — and checking zero nodes returns false. So this reported "no node
	// exposes /dev/kvm" for clusters it had never looked at: an unverified
	// negative, printed in the same words as a measured one. Found in review.
	switch {
	case len(cfg.AllNodes()) == 0:
		logf(log, "preflight: %-28s not checked — needs ssh to the nodes, and this run has only a "+
			"kubeconfig. Tenant VMs need hardware virtualisation; confirm it separately", "hardware virtualisation")
	case validate.HasHardwareVirt(cfg, run):
		logf(log, "preflight: %-28s ok", "hardware virtualisation")
	default:
		logf(log, "preflight: %-28s WARN — no node exposes /dev/kvm or vmx/svm; tenant VMs would run emulated", "hardware virtualisation")
	}

	if len(problems) > 0 {
		return fmt.Errorf("platform preflight failed:\n  - %s", strings.Join(problems, "\n  - "))
	}
	return nil
}

// Wait polls the PlatformVersion until it is Ready, or the deadline passes. A
// park is reported with PVO's own reason, which is where the real cause lives
// (a crash-looping service blocking a runlevel, a signature mismatch, …).
//
// wantDigest is the payload this run just asked for. It matters because for the
// first seconds after the apply the status still describes the PREVIOUS payload:
// PVO has not re-reconciled yet. On an upgrade of an already-healthy cluster
// that means Ready is STILL True from the payload we are replacing, so a
// readiness-only check returns success immediately — before the rollout has
// begun, and regardless of whether it later fails. Seen live on ngco-dev
// 2026-08-20, where the equivalent shell wait printed "done" 18 seconds before
// the platform pods restarted.
//
// Gating on status.appliedPayload.digest fixes it: only once that equals the
// digest we applied is the rest of the status describing THIS rollout. Pass ""
// to skip the gate (there is no previous payload to be confused with).
func Wait(k kubectx, wantDigest string, d time.Duration, log io.Writer) error {
	deadline := time.Now().Add(d)
	for {
		res, err := k.do(
			`kubectl get platformversion platform -o jsonpath='{.status.appliedPayload.digest}|{.status.runlevel.current}|` + readyJSONPath + `' 2>/dev/null`)
		if err == nil {
			parts := strings.SplitN(strings.TrimSpace(res.Stdout), "|", 3)
			if len(parts) == 3 {
				applied, runlevel, ready := parts[0], parts[1], parts[2]
				ours := wantDigest == "" || applied == wantDigest
				if ours {
					logf(log, "runlevel %s (ready=%s)", runlevel, ready)
				} else {
					// PVO records the new payload as applied only once it has
					// FINISHED, so this line covers two different situations: it
					// has not started yet, and it is most of the way through.
					// Saying "waiting for PVO to accept ours" was wrong for the
					// second — on azure-qa run 32363557677 it printed that for
					// four minutes while the runlevel visibly climbed 40 → 58 →
					// 70, which reads as stuck when it is nearly done. Describe
					// the fact instead of guessing which case it is.
					logf(log, "runlevel %s (ready=%s) — applying; the new payload is recorded only when it completes",
						runlevel, ready)
				}
				// Kubernetes writes condition status as "True"/"False" with a
				// capital letter. Comparing against lowercase "true" matches
				// nothing, so --wait spins until it times out on a platform that
				// is already Ready — a silent 30-minute failure at the end of a
				// successful install.
				if ours && strings.EqualFold(ready, "true") {
					logf(log, "platform is Ready")
					return nil
				}
			}
		}
		if time.Now().After(deadline) {
			out, _ := k.do(conditionsCmd)
			return fmt.Errorf("platform did not become Ready within %s; PVO reports:\n%s",
				d, strings.TrimSpace(out.Stdout))
		}
		time.Sleep(15 * time.Second)
	}
}

// Status prints what PVO is doing right now.
func Status(cfg *model.Config, run *runner.Runner, kubeconfig string, log io.Writer) error {
	k, err := newKubectx(cfg, run, kubeconfig)
	if err != nil {
		return err
	}
	res, err := k.do(
		// readyJSONPath is concatenated INSIDE the single-quoted jsonpath: closing
		// the quote around it leaves its "(" bare and bash rejects the line.
		`kubectl get platformversion platform -o jsonpath='version={.spec.desiredVersion}{"\n"}payload={.spec.payloadRef}{"\n"}runlevel={.status.runlevel.current}{"\n"}ready=` + readyJSONPath + `{"\n"}' 2>/dev/null` +
			"\n" + conditionsCmd)
	if err != nil {
		return fmt.Errorf("read PlatformVersion: %w", err)
	}
	fmt.Fprintln(log, strings.TrimSpace(res.Stdout))
	return nil
}

// readyJSONPath is how readiness is actually expressed. There is NO
// `.status.ready` field — the CRD's own READY printer column reads the Ready
// condition, and polling the non-existent field makes a healthy cluster look
// like it never converges.
const readyJSONPath = `{.status.conditions[?(@.type=="Ready")].status}`

const conditionsCmd = `kubectl get platformversion platform ` +
	`-o jsonpath='{range .status.conditions[*]}{.type}={.status} ({.reason}) {.message}{"\n"}{end}' 2>/dev/null`

// --- steps ---

// checkPayloadTrust says what is and is not proven about this payload, and
// refuses it when the operator asked for the pinned release key.
//
// Kept separate from seedTrustRoot, and called much earlier, because the two
// have different ordering requirements: the ConfigMap can only be written once
// the payload's namespace exists, but the GATE has to run before any payload
// content is applied at all. Folding them together is what put the refusal
// after the operator Deployment. It touches nothing in the cluster, so it is
// safe to call as early as the payload is on disk.
func checkPayloadTrust(p *Payload, log io.Writer, requireReleaseKey bool) error {
	pub, err := p.TrustRoot()
	if err != nil {
		return fmt.Errorf("read trust root from payload: %w", err)
	}
	return ReportTrust(log, CheckTrustAnchor(pub), requireReleaseKey)
}

// seedTrustRoot installs the payload's key as the cluster's trust root. The
// decision about whether that key is acceptable belongs to checkPayloadTrust,
// which the callers run first.
func seedTrustRoot(k kubectx, p *Payload, log io.Writer) error {
	pub, err := p.TrustRoot()
	if err != nil {
		return fmt.Errorf("read trust root from payload: %w", err)
	}
	remote, err := k.stage(pub, "trust")
	if err != nil {
		return fmt.Errorf("stage trust root: %w", err)
	}
	logf(log, "installing the payload's signing key as the cluster trust root")
	// set -o pipefail and an explicit rc, for the same reason applyManifest does
	// it: `…; rm -f x` returns rm's status, which all but always succeeds, and
	// without pipefail a failed `kubectl create` is hidden whenever the `kubectl
	// apply` after it exits 0. Between them the trust root could fail to install
	// while this reported success — and the next step restarts PVO to make it
	// re-read a ConfigMap that was never written, so the payload's key is simply
	// absent and the failure surfaces later, inside a runlevel. Found in review.
	//
	// The staged path is quoted, like every other use of it: it comes from
	// os.CreateTemp in kubeconfig mode, which honours TMPDIR, and a TMPDIR
	// containing a space split this command into arguments that were never
	// meant to be separate — including the rm.
	cmd := fmt.Sprintf(`set -o pipefail; kubectl -n %s create configmap ckp-payload-trust `+
		`--from-file=cosign.pub=%s --dry-run=client -o yaml | `+
		`kubectl apply --field-manager %s -f -; rc=$?; rm -f %s; exit $rc`,
		ckpNamespace, shellQuote(remote), fmOperator, shellQuote(remote))
	res, err := k.do(cmd)
	if err != nil {
		return fmt.Errorf("seed trust root: %w: %s", err, firstLine(res.Stderr))
	}
	// The restart that makes the operator re-read this key happens in
	// configurePVO, not here. Restarting at this point waits on a pod that still
	// runs the OLD image while already carrying THIS run's credential — and on
	// an upgrade that moves registry, or switches to anonymous, that pair cannot
	// be pulled. The wait then burned its 180s and the run aborted before the
	// image was ever updated. configurePVO restarts unconditionally once the
	// final image is set, so the key is still re-read before any payload is
	// verified. Found in review.
	return nil
}

// payloadRegistry names the payload's registry the way an image reference does.
// An empty Registry means Docker Hub, which is what oci.ParseRef fills in, so
// the two are only comparable once both are spelled out.
func payloadRegistry(p *Payload) string {
	if p.Ref.Registry == "" {
		return "docker.io"
	}
	return p.Ref.Registry
}

func configurePVO(k kubectx, p *Payload, o Options, log io.Writer) error {
	img := o.PVOImage
	if img == "" {
		img = fmt.Sprintf("%s/%s/ckp-platform-version-operator:%s",
			p.Ref.Registry, repoRoot(p.Ref.Repo), imageTag(p.Version))
	}
	// img reaches a root shell. It comes from --pvo-image, or is built from the
	// payload's own manifest version — and until the signing ceremony nothing
	// authenticates a payload, so that version is untrusted input. Validated and
	// then quoted: either alone would do, both means a new call site cannot
	// reintroduce the hole. Found in review.
	if err := validateImageRef(img); err != nil {
		return fmt.Errorf("platform-version-operator image: %w", err)
	}

	// Validate first, mutate second — the check above must reject a bad
	// --pvo-image before this function has changed anything, or a typo leaves
	// the cluster holding this run's credential while still wanting the previous
	// run's image. Nothing between here and the caller's last step observes the
	// operator, so this is both the earliest point at which mutating is safe and
	// the latest at which it is still ahead of every wait. Found in review.
	if err := seedPVORegistryCredential(k, p.Ref.Registry,
		o.Fetch.Creds.User, o.Fetch.Creds.Pass, log); err != nil {
		return err
	}

	// That credential covers the PAYLOAD's registry. --pvo-image is an
	// independent override, so it may name a different one — and kubelet picks an
	// imagePullSecret by matching the registry host, so it would find nothing.
	//
	// We deliberately do NOT solve this by writing the payload registry's
	// password under the image's host as well. A dockerconfigjson entry is an
	// instruction to SEND those credentials to that host, and nobody consented to
	// hand their payload registry password to a third-party one. So the image is
	// pulled anonymously: correct for a public mirror, and a failure for a
	// private one. Say which it will be here, rather than letting it surface 180s
	// later as an ImagePullBackOff with nothing pointing at the cause. Found in
	// review.
	if ref, perr := oci.ParseRef(img); perr == nil && !credentialCovers(p.Ref.Registry, ref.Registry) {
		logf(log, "note: --pvo-image is on %s, but the registry credential covers %s — "+
			"that image will be pulled anonymously, so it must be publicly readable",
			ref.Registry, payloadRegistry(p))
	}

	// What is left is the final pod template — and the single rollout wait in
	// the whole flow, which belongs at the end, on the one state that is meant
	// to be reachable: the new image AND the credential for it.
	var b strings.Builder
	// set -e, because these are newline-separated commands in one shell: without
	// it a failed `set env` or `set image` was masked by the `rollout status`
	// that followed, and configurePVO returned success having changed nothing.
	b.WriteString("set -e\n")
	if o.PlainHTTP {
		// PVO pulls the payload itself; without this it insists on TLS to a
		// build-host registry that only speaks HTTP.
		b.WriteString(fmt.Sprintf("kubectl -n %s set env deploy/platform-version-operator CKP_PVO_REGISTRY_PLAIN_HTTP=true\n", ckpNamespace))
	} else {
		// Unset it, rather than leaving it alone. Without --plain-http this used
		// to change nothing, so a cluster bootstrapped against a build-host
		// registry kept CKP_PVO_REGISTRY_PLAIN_HTTP=true through every later
		// upgrade: the operator went on offering plain HTTP first against a
		// registry now reached over TLS, and the flag's absence meant the
		// opposite of what it says. The trailing "-" is how kubectl removes a
		// variable, and it exits 0 when there was none to remove, which matters
		// under the set -e above.
		b.WriteString(fmt.Sprintf("kubectl -n %s set env deploy/platform-version-operator CKP_PVO_REGISTRY_PLAIN_HTTP-\n", ckpNamespace))
	}
	b.WriteString(fmt.Sprintf("kubectl -n %s set image deploy/platform-version-operator manager=%s\n", ckpNamespace, shellQuote(img)))
	// Restart unconditionally, and only here.
	//
	// The operator caches the trust root at startup, so a key change that is not
	// followed by a new pod leaves it verifying against the old one — the same
	// payload then reports as a tampered artifact with the correct key sitting
	// in the cluster the whole time. `set image` above usually produces that new
	// pod, but not when the image is unchanged, which is exactly the dev-rebuild
	// case where the key changes on every build. So force it.
	//
	// This used to live in seedTrustRoot, which runs before the image is set;
	// see the note there for why waiting that early could not work.
	b.WriteString(fmt.Sprintf("kubectl -n %s rollout restart deploy/platform-version-operator\n", ckpNamespace))
	b.WriteString(fmt.Sprintf("kubectl -n %s rollout status deploy/platform-version-operator --timeout=180s", ckpNamespace))
	logf(log, "pointing the operator at %s", img)
	res, err := k.do(b.String())
	if err != nil {
		return fmt.Errorf("configure platform-version-operator: %w: %s", err, firstLine(res.Stderr))
	}
	return nil
}

func applyPlatformVersion(k kubectx, version, payloadRef string, log io.Writer) error {
	// Both values are payload-derived and land in a document a parser reads, so
	// a newline in either used to inject sibling YAML keys — silently changing
	// the spec the operator acts on. Validated to a character set with no YAML
	// meaning, then emitted as double-quoted scalars so a plain-scalar edge case
	// cannot bite either. Found in review.
	if err := validateVersion(version); err != nil {
		return err
	}
	if err := validateImageRef(payloadRef); err != nil {
		return fmt.Errorf("payloadRef: %w", err)
	}
	// Hand-emitted YAML: ckpctl carries no YAML library (invariant 1).
	doc := "apiVersion: platform.ckp.coredge.io/v1alpha1\n" +
		"kind: PlatformVersion\n" +
		"metadata:\n" +
		"  name: platform\n" +
		"spec:\n" +
		`  desiredVersion: "` + version + `"` + "\n" +
		`  payloadRef: "` + payloadRef + `"` + "\n"
	logf(log, "setting PlatformVersion to %s", version)
	return applyManifest(k, "PlatformVersion", []byte(doc), fmInstall, log)
}

// applyManifest stages the document on the node and applies it. It goes through
// the runner so `--dry-run` exercises the whole path without touching a cluster.
func applyManifest(k kubectx, what string, doc []byte, fieldManager string, log io.Writer) error {
	remote, err := k.stage(doc, safeName(what))
	if err != nil {
		return fmt.Errorf("stage %s: %w", what, err)
	}
	logf(log, "applying %s", what)
	// Quoted: see seedTrustRoot. This one already preserved the exit status; it
	// was the quoting it was missing.
	cmd := fmt.Sprintf("kubectl apply --field-manager %s -f %s; rc=$?; rm -f %s; exit $rc",
		fieldManager, shellQuote(remote), shellQuote(remote))
	res, err := k.do(cmd)
	if err != nil {
		return fmt.Errorf("apply %s: %w: %s", what, err, firstLine(res.Stderr))
	}
	return nil
}

// --- helpers ---

// controlPlane picks the node ckpctl drives kubectl from. Masters carry
// admin.conf; a worker does not, so this is always the first master.
func controlPlane(cfg *model.Config) (model.Node, error) {
	if len(cfg.Masters) == 0 {
		return model.Node{}, fmt.Errorf("no master in the cluster config; " +
			"run this from a deployed cluster (ckpctl-state.json) or pass --masters")
	}
	return cfg.Masters[0], nil
}

// imageTag converts a payload version into the tag its images actually carry.
// The payload artifact and the manifest use a "ckp-" prefix (ckp-0.1.0) while
// the images are pushed bare (0.1.0) — see hack/payload-build.sh, which sets
// PAYLOAD_VERSION="ckp-${VERSION}" but pushes "${img}:${VERSION}". Deriving the
// operator image without this strip points at a tag that does not exist.
func imageTag(version string) string { return strings.TrimPrefix(version, "ckp-") }

// repoRoot turns "coredgeio/ckp-payload" into "coredgeio" so sibling images in
// the same registry namespace can be addressed.
func repoRoot(repo string) string {
	if i := strings.LastIndexByte(repo, '/'); i > 0 {
		return repo[:i]
	}
	return repo
}

func logf(w io.Writer, format string, a ...any) {
	if w == nil {
		return
	}
	fmt.Fprintf(w, "[platform] "+format+"\n", a...)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
