package main

// Day-2 node lifecycle: `ckpctl node <add|cordon|uncordon|drain|remove> [flags]`.
//
// add is purely additive (no confirmation prompt) — --masters/--workers list
// the new node(s), merged onto the saved cluster (mergeAddedNodes), exactly
// as before this file existed.
//
// cordon/uncordon/drain/remove identify their target(s) via
// `--remove <ip-or-name>[,...]`, matched against the cluster's CURRENT
// topology: loaded from ckpctl-state.json if present, or discovered LIVE via
// a `--seed` node if not (see discovery.go) — the same way `kubectl` never
// needs a state file, only API reachability. --masters/--workers are
// rejected on these four: their old meaning on the command they replaced
// (Masters[0] survives, everything else is the victim list) was the exact
// ambiguity that caused a real incident — see resolveNodeTargets.
//
// All four also print a specific warning and require the operator to type
// the literal "YES" at an interactive prompt before doing anything
// (confirmDestructive) — pass --yes to skip the prompt for scripted/CI use;
// the warning itself still prints either way.
import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/coredgeio/ckpctl/internal/deploy"
	"github.com/coredgeio/ckpctl/internal/model"
)

func cmdNode(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: ckpctl node <add|cordon|uncordon|drain|remove> [flags]")
	}
	sub := args[0]
	switch sub {
	case "add", "cordon", "uncordon", "drain", "remove":
	default:
		return fmt.Errorf("unknown `node` subcommand %q (want: add | cordon | uncordon | drain | remove)", sub)
	}

	fs := flag.NewFlagSet("node "+sub, flag.ContinueOnError)
	c := &cliFlags{}
	registerCommon(fs, c)
	var purge bool
	fs.BoolVar(&purge, "purge-packages", false, "remove: also remove k8s/containerd packages from the removed node(s)")
	var nodeUnreachable bool
	fs.BoolVar(&nodeUnreachable, "node-unreachable", false, "remove only: acknowledge that a target cannot be reached over SSH and proceed anyway — for a machine that has genuinely failed (PSU/disk/kernel panic) and is never coming back. Drain, etcd member removal, and API delete all run from a working master and never needed the target itself; only the final kubeadm reset does, and it is SKIPPED for that node. You MUST physically wipe it before it is ever powered back on — a former master rejoining the network with its old PKI/manifests intact is its own incident. Without this flag, an unreachable target refuses the whole operation before anything happens.")
	var remove string
	fs.StringVar(&remove, "remove", "", "cordon/uncordon/drain/remove: comma-separated IP(s) or name(s) of the target node(s) (required)")
	var seed string
	fs.StringVar(&seed, "seed", "", "any already-reachable MASTER's IP (or the VIP, always served by a master) — a worker has no cluster-admin kubeconfig to discover through. Discovers the live cluster when no ckpctl-state.json is present here; required in that case")
	var seedOverride bool
	fs.BoolVar(&seedOverride, "seed-override", false, "confirm that --seed's live-discovered topology should replace a local ckpctl-state.json's, instead of refusing (cordon/uncordon/drain/remove) or being ignored (add)")
	var yes bool
	fs.BoolVar(&yes, "yes", false, "cordon/uncordon/drain/remove: skip the interactive YES prompt, for scripted/CI use — the warning is still printed first. Requested explicitly despite the prompt's original design intent to be unbypassable; the operator now owns that tradeoff per-invocation.")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if sub != "add" && (flagSet(fs, "masters") || flagSet(fs, "workers")) {
		return fmt.Errorf("node %s: --masters/--workers are not used here — pass --remove <ip-or-name>[,...] for the target(s), and --seed <ip> if there's no local ckpctl-state.json (see `ckpctl node %s -h`)", sub, sub)
	}
	if sub == "add" && flagSet(fs, "yes") {
		return fmt.Errorf("node add: --yes has no effect here — add never prompts for confirmation (it's purely additive), so there's nothing to skip")
	}

	cfg, err := buildConfig(fs, c)
	if err != nil {
		return err
	}
	statePath, err := detectStatePath(c)
	if err != nil {
		return err
	}

	run := newRunner(cfg)
	d, err := deploy.New(cfg, run, statePath, "", os.Stderr, nil)
	if err != nil {
		return err
	}
	if seedOverrideHasNoEffect(seed, seedOverride) {
		fmt.Fprintf(d.Log, "NOTE: --seed-override has no effect without --seed\n")
	}

	if sub == "add" {
		seedOverrideActive := addSeedOverrideConfirmed(statePath, seed, seedOverride)
		if seedOverrideActive {
			fmt.Fprintf(d.Log, "NOTE: --seed-override confirmed — using LIVE discovery's topology instead of %s (its recorded management IPs are ignored for this run)\n", statePath)
		} else if addSeedIgnored(statePath, seed) {
			fmt.Fprintf(d.Log, "NOTE: --seed is ignored: a local %s already exists, and node add always merges new nodes onto its saved topology (pass --seed-override to use live discovery instead)\n", statePath)
		}

		if addUsesLiveDiscovery(statePath, c.prereq, c.clusterConfig, seed, seedOverride) {
			if strings.TrimSpace(seed) == "" {
				return fmt.Errorf("node add: no ckpctl-state.json here and no --seed given — pass --seed <any-reachable-existing-master-or-vip> to join through, or run this from the cluster's deploy directory")
			}
			seedNode := model.Node{MgmtIP: strings.TrimSpace(seed)}
			// Bootstrap key auth for the seed BEFORE the first SSH call
			// (DiscoverLiveTopology's own kubectl query) — the runner is
			// otherwise BatchMode/key-only, so a --ssh-password invocation
			// with no key already trusted would fail outright on that very
			// first call instead of running the supported password-to-key
			// bootstrap. AddNodes runs its OWN EnsureKeyAuth later, but only
			// AFTER this discovery step. Caught by Copilot review, 2026-08-17.
			// Preserved: EnsureKeyAuth clears Password on success, and AddNodes'
			// later all-node bootstrap still needs it for the new candidate(s) (Copilot review).
			if err := deploy.WithPreservedPassword(d.Run, func() error { return d.Run.EnsureKeyAuth([]model.Node{seedNode}) }); err != nil {
				return fmt.Errorf("ssh key bootstrap for --seed %s: %w", seed, err)
			}
			existingMasters, existingWorkers, err := d.DiscoverLiveTopology(seedNode)
			if err != nil {
				return err
			}
			// cfg.Masters/cfg.Workers are the new node(s) just typed via
			// --masters/--workers, already named (master-1/worker-1, …) by
			// buildConfig's own ApplyDefaults — made with no knowledge of the
			// EXISTING discovered inventory. Appending them as-is collides
			// with an already-existing node of the same name (the live
			// cluster almost certainly already has a master-1/worker-1), and
			// kubeadm would then try to join the new host under an existing
			// Node's identity. Rebuild the additions against the discovered
			// lists as UNNAMED nodes via appendNewNodes, same as
			// mergeAddedNodes does for the state-file path (NGCO-204), then
			// let ApplyDefaults renumber them after the discovered ones.
			d.Cfg.Masters = appendNewNodes(existingMasters, splitCSV(c.masters), splitCSV(c.masterNodeIPs), model.RoleMaster)
			d.Cfg.Workers = appendNewNodes(existingWorkers, splitCSV(c.workers), splitCSV(c.workerNodeIPs), model.RoleWorker)
			d.Cfg.ApplyDefaults()
			applyDiscoveredMetadata(fs, d, seedNode)
		} else {
			// `--masters/--workers` on `node add` are ADDITIONS to the saved
			// cluster, not a replacement — re-merge with the saved state so
			// existing named nodes survive and the additions get the next free
			// names (NGCO-204).
			if err := mergeAddedNodes(fs, c, cfg); err != nil {
				return err
			}
		}
		return d.AddNodes()
	}

	// cordon/uncordon/drain/remove: resolve the CURRENT topology first.
	if strings.TrimSpace(seed) != "" {
		if err := seedConflictsWithState(sub, statePath, seedOverride); err != nil {
			return err
		}
		if statePath != "" {
			fmt.Fprintf(d.Log, "NOTE: --seed-override confirmed — using LIVE discovery's topology instead of %s (its recorded management IPs are ignored for this run)\n", statePath)
		}
		seedNode := model.Node{MgmtIP: strings.TrimSpace(seed)}
		// Same ordering fix as the `add` branch above: bootstrap key auth for
		// the seed before DiscoverLiveTopology's first SSH call, not after —
		// each of CordonNodes/UncordonNodes/DrainNodes/RemoveNodes runs its
		// own EnsureKeyAuth, but only once THIS discovery step has already
		// returned. Caught by Copilot review, 2026-08-17.
		if err := d.Run.EnsureKeyAuth([]model.Node{seedNode}); err != nil {
			return fmt.Errorf("ssh key bootstrap for --seed %s: %w", seed, err)
		}
		liveMasters, liveWorkers, err := d.DiscoverLiveTopology(seedNode)
		if err != nil {
			return err
		}
		d.Cfg.Masters, d.Cfg.Workers = liveMasters, liveWorkers
		applyDiscoveredMetadata(fs, d, seedNode)
	} else if noSavedCluster(statePath, c.prereq, c.clusterConfig) {
		return fmt.Errorf("node %s: no ckpctl-state.json here and no --seed given — pass --seed <any-reachable-master-or-vip>", sub)
	}

	if len(d.Cfg.Masters) == 0 {
		// A healthy, previously-deployed cluster always has >=1 master — this
		// only fires on a corrupted/hand-edited ckpctl-state.json (or a
		// --cluster-config with an empty masters list). Catching it here
		// turns a would-be index-out-of-range panic a few lines down into a
		// clear error instead.
		return fmt.Errorf("node %s: the resolved cluster inventory has no masters at all — check ckpctl-state.json/--cluster-config", sub)
	}

	targets, remainingMasters, _, err := resolveNodeTargets(remove, d.Cfg.Masters, d.Cfg.Workers)
	if err != nil {
		return err
	}

	// Bootstrap key auth for the masters BEFORE the first destructive step —
	// checkMasterRemovalSafety's own etcd health check below is an SSH call
	// to whichever master it picks as driver, and cordon/uncordon/drain all
	// run entirely via `kubectl <verb> <name>` FROM a master too (see
	// CordonNodes/UncordonNodes/drainNode — none of them ever open an SSH
	// connection to a target's own MgmtIP).
	if err := d.Run.EnsureKeyAuth(d.Cfg.Masters); err != nil {
		return fmt.Errorf("node %s: ssh key bootstrap: %w", sub, err)
	}
	// unreachable names the remove targets probeReachable found unreachable
	// (only ever non-empty when --node-unreachable let it past a refusal) —
	// folded into the confirmation warning below so the operator explicitly
	// sees, and types YES past, exactly which node(s) will skip kubeadm reset.
	var unreachable []string
	if sub == "remove" {
		// Only remove ever SSHes a target directly — its final step
		// (kubeadm reset) runs ON the target itself, after every earlier
		// step (drain, evict, Ceph wait, etcd member removal, API delete)
		// has already succeeded BY NAME through a working master. A wrong/
		// guessed MgmtIP (see discovery.go's mgmtIPAnnotation fallback)
		// used to surface only at that last step, leaving a node drained,
		// evicted, and deleted from the API, but never actually reset.
		// Bootstrapping key auth and probing reachability for the targets
		// specifically HERE turns that into a clean refusal before any of
		// it starts — unless --node-unreachable acknowledges a genuinely
		// DEAD machine, in which case probeReachable lets it through instead
		// of refusing (see its own doc comment). cordon/uncordon/drain must
		// NOT do any of this: gating them on target reachability would
		// refuse an otherwise-working cordon of a node whose MgmtIP happens
		// to be wrong, when cordon never needed to reach that address in the
		// first place.
		if err := d.Run.EnsureKeyAuth(targets); err != nil {
			return fmt.Errorf("node %s: ssh key bootstrap: %w", sub, err)
		}
		unreachable, err = probeReachable(d, targets, nodeUnreachable)
		if err != nil {
			return err
		}
	}

	driver := d.Cfg.Masters[0] // cordon/uncordon/drain: any live master works
	if sub == "remove" {
		// remove's driver must survive the operation, and removing a master
		// needs its own safety gate (quorum, single-master denial) BEFORE a
		// driver can even be picked — one function does both, so there is
		// exactly one place that decides "is it safe to remove zero masters
		// down to this count," not two that could disagree.
		driver, err = checkMasterRemovalSafety(d, d.Cfg.Masters, targets, remainingMasters)
		if err != nil {
			return err
		}
	}

	warning := buildNodeWarning(sub, targets)
	if len(unreachable) > 0 {
		it := "it"
		if len(unreachable) > 1 {
			it = "them"
		}
		warning += fmt.Sprintf("\n\n!!! UNREACHABLE (--node-unreachable acknowledged): %s will be drained, removed from etcd, and deleted from the API — all driven from %s — but kubeadm reset will be SKIPPED since it cannot be reached. You MUST physically wipe %s before it is EVER powered back on: a former master rejoining the network with its old PKI/manifests intact is its own incident.",
			strings.Join(unreachable, ", "), driver.Name, it)
	}
	if err := confirmDestructive(warning, yes); err != nil {
		return err
	}

	switch sub {
	case "cordon":
		return d.CordonNodes(driver, targets)
	case "uncordon":
		return d.UncordonNodes(driver, targets)
	case "drain":
		return d.DrainNodes(driver, targets)
	default: // "remove"
		// RemoveNodes now gates drain/Ceph-rebalance/etcd-member-removal: a
		// target failing any of those is left completely untouched and does
		// NOT appear in `removed` (see lifecycle.go). So the inventory must
		// be reconciled against removed, NOT against remainingMasters/
		// remainingWorkers (computed by resolveNodeTargets from --remove
		// alone, before anything actually ran) — persisting THAT unconditionally
		// used to make ckpctl-state.json claim a node was gone the moment it
		// was merely NAMED in --remove, even when a safety gate skipped it
		// and it was still fully present in the live cluster. Caught by
		// Copilot review, 2026-08-17.
		removed, removeErr := d.RemoveNodes(driver, targets, purge)
		if statePath == "" {
			return removeErr
		}
		d.Cfg.Masters = subtractRemoved(d.Cfg.Masters, removed)
		d.Cfg.Workers = subtractRemoved(d.Cfg.Workers, removed)
		if err := d.PersistInventory(); err != nil {
			if removeErr != nil {
				return fmt.Errorf("%w (additionally, failed to save state: %v)", removeErr, err)
			}
			return fmt.Errorf("save state after node remove: %w", err)
		}
		fmt.Fprintf(os.Stderr, "node remove: %s now lists %d master(s) + %d worker(s) remaining\n", statePath, len(d.Cfg.Masters), len(d.Cfg.Workers))
		return removeErr
	}
}

// subtractRemoved returns all minus every node present in removed, matched
// by MgmtIP — the same identity resolveNodeTargets already dedupes on. Used
// instead of resolveNodeTargets' own remainingMasters/remainingWorkers for
// node-remove's final inventory: those are computed from --remove BEFORE
// RemoveNodes runs, so they assume every named target was actually removed,
// which a gated safety-check failure can now make false for some of them.
func subtractRemoved(all, removed []model.Node) []model.Node {
	gone := map[string]bool{}
	for _, n := range removed {
		gone[n.MgmtIP] = true
	}
	var out []model.Node
	for _, n := range all {
		if !gone[n.MgmtIP] {
			out = append(out, n)
		}
	}
	return out
}

// probeReachable checks that every target's MgmtIP actually answers SSH
// before remove takes its first destructive step. This exists specifically
// to catch a wrong/guessed MgmtIP up front as a clean refusal, instead of
// every earlier step succeeding (they run BY NAME through a working boot
// master) and only the reset that SSHes the target directly failing — after
// the node is already drained, evicted from etcd, and deleted from the API.
// See discovery.go's mgmtIPAnnotation fallback for why a wrong guess is the
// NORMAL case on any cluster deployed before it existed, not an edge case.
//
// Uses Sudo, NOT SudoReal: unlike DiscoverLiveTopology's read-only discovery
// (which forces a real connection so --seed can be genuinely previewed under
// --dry-run), this is a pre-flight gate ahead of a DESTRUCTIVE operation —
// --dry-run's whole contract is "touch nothing, connect to nothing," and a
// forced-real probe here would dial out to every target on every preview,
// including the fake/unreachable IPs this package's own dry-run tests use.
//
// ack (--node-unreachable) is the escape hatch for a target that is
// unreachable because it is genuinely DEAD (PSU/disk/kernel panic), not
// because its recorded IP is wrong — that machine is never coming back to
// answer this probe, and refusing unconditionally made it permanently
// unremovable: drain, etcd member removal, and the API delete are all
// driven from a working master and never needed the target itself; only the
// final kubeadm reset does (see RemoveNodes), and it already tolerates that
// step failing (best-effort, WARN, node still counted removed). With ack,
// unreachable targets are returned by name instead of refusing, so the
// caller can fold them into the confirmation prompt — the operator must
// still see and explicitly acknowledge exactly which node(s) skip reset.
// Without ack (the default), any unreachable target refuses the whole
// operation before anything happens, unchanged from before.
func probeReachable(d *deploy.Deployer, targets []model.Node, ack bool) ([]string, error) {
	var names, msgs []string
	for _, n := range targets {
		if _, err := d.Run.Sudo(n, "true"); err != nil {
			names = append(names, n.Name)
			msgs = append(msgs, fmt.Sprintf("%s (%s): %v", n.Name, n.MgmtIP, err))
		}
	}
	return reachabilityResult(names, msgs, ack)
}

// reachabilityResult turns probeReachable's collected unreachable targets
// into either a refusal (ack=false) or an acknowledged pass-through
// (ack=true) — pulled out as a pure function (matching this package's
// deleteRefusal-style split in internal/addon) so the refuse-vs-proceed
// decision is unit-testable without a live SSH runner; probeReachable's own
// Sudo round trip is the untestable part, this decision isn't.
func reachabilityResult(names, msgs []string, ack bool) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	if !ack {
		return nil, fmt.Errorf("node: %d target(s) not reachable at their recorded management IP — refusing before any destructive step:\n  %s\nif this cluster predates ckpctl.io/mgmt-ip, its recorded IP may be a guess (the cluster IP, not the real SSH address) — pass --cluster-config with the correct address; if the machine is genuinely dead and never coming back, pass --node-unreachable to remove it anyway (drain/etcd/API-delete still run from a working master — only the final kubeadm reset is skipped)", len(names), strings.Join(msgs, "\n  "))
	}
	return names, nil
}

func addSeedIgnored(statePath, seed string) bool {
	return statePath != "" && strings.TrimSpace(seed) != ""
}

func seedOverrideHasNoEffect(seed string, override bool) bool {
	return override && strings.TrimSpace(seed) == ""
}

// noSavedCluster: statePath alone isn't enough — detectStatePath returns "" for --prereq/--cluster-config too, even though those already carry a full inventory (NGCO-670).
func noSavedCluster(statePath, prereq, clusterConfig string) bool {
	return statePath == "" && prereq == "" && clusterConfig == ""
}

// addUsesLiveDiscovery is pulled out so it's testable without a real SSH target.
func addUsesLiveDiscovery(statePath, prereq, clusterConfig, seed string, override bool) bool {
	return noSavedCluster(statePath, prereq, clusterConfig) || addSeedOverrideConfirmed(statePath, seed, override)
}

// addSeedOverrideConfirmed: a state-less invocation isn't overriding anything.
func addSeedOverrideConfirmed(statePath, seed string, override bool) bool {
	return statePath != "" && strings.TrimSpace(seed) != "" && override
}

// seedConflictsWithState is pulled out so it's testable without a real SSH target.
func seedConflictsWithState(sub, statePath string, override bool) error {
	if statePath == "" || override {
		return nil
	}
	return fmt.Errorf("node %s: --seed was given alongside a local %s — pass --seed-override to confirm live discovery should replace the saved topology, or drop --seed to use %s as-is", sub, statePath, statePath)
}

// resolveNodeTargets matches --remove ids (IP or name) against the given
// full topology, returning the matched nodes (role preserved on each) plus
// the untouched remainder split by role. Shared by cordon/uncordon/drain/
// remove — remove additionally uses the remainder for driver selection,
// quorum checks, and state persistence; the others only need targets.
func resolveNodeTargets(removeCSV string, allMasters, allWorkers []model.Node) (targets, remainingMasters, remainingWorkers []model.Node, err error) {
	ids := splitCSV(removeCSV)
	if len(ids) == 0 {
		return nil, nil, nil, fmt.Errorf("--remove <ip-or-name>[,...] is required, listing exactly the target node(s)")
	}
	byID := map[string]model.Node{}
	for _, n := range append(append([]model.Node{}, allMasters...), allWorkers...) {
		byID[n.MgmtIP] = n
		if n.Name != "" {
			byID[n.Name] = n
		}
	}
	matched := map[string]bool{} // keyed by MgmtIP, for de-duplication
	for _, id := range ids {
		n, ok := byID[strings.TrimSpace(id)]
		if !ok {
			return nil, nil, nil, fmt.Errorf("--remove %q does not match any node's IP or name in the current cluster", id)
		}
		if !matched[n.MgmtIP] {
			targets = append(targets, n)
		}
		matched[n.MgmtIP] = true
	}
	for _, m := range allMasters {
		if !matched[m.MgmtIP] {
			remainingMasters = append(remainingMasters, m)
		}
	}
	for _, w := range allWorkers {
		if !matched[w.MgmtIP] {
			remainingWorkers = append(remainingWorkers, w)
		}
	}
	return targets, remainingMasters, remainingWorkers, nil
}

// checkMasterRemovalSafety is node remove's ENTIRE master-safety decision in
// one place — deliberately not split across two checks that could disagree
// (an earlier version of this file had a separate, more generic "can't
// remove every master" guard ahead of this one; it always fired first,
// making this function's own single-master message unreachable dead code —
// caught by a test that expected the specific message and got the generic
// one instead). Given any targets, only when at least one is a master does
// any of this apply:
//   - refuse if it would leave zero masters — the message is specific when
//     the cluster only ever had one (destroys the control plane outright,
//     points at `ckpctl uninstall`) versus removing several down to zero;
//   - otherwise pick the driver (a master NOT being removed) and refuse if
//     etcd isn't currently healthy (removing another master on top of an
//     existing problem risks losing quorum entirely);
//   - refuse more than one master per call, full stop — removing several at
//     once means only the FIRST removal is ever checked against a live etcd
//     health probe; by the second, quorum has already changed and nothing
//     re-verifies it's still safe before RemoveNodes' loop wipes that node
//     too. etcd's own operational guidance is remove-one-verify-repeat, and
//     this makes that the only way the CLI allows it, not just documentation
//     the operator has to already know to follow (confirmed live: removing 2
//     of 3 masters in one call went straight from 3 -> 1 with a single
//     upfront health check and no re-check in between);
//   - warn (never block) if the resulting master count is even — 2
//     tolerates zero etcd failures, same as 1; 4 tolerates one, same as 3,
//     so landing on an even number gains nothing and is worth flagging
//     before it happens silently.
//
// The live etcd probe is skipped under --dry-run: DryRun's SSH layer never
// actually connects (runner.RunHost short-circuits), so a captured "health"
// result would always read as empty/unhealthy — refusing every dry-run of a
// master removal on principle, which defeats the point of a preview flag.
func checkMasterRemovalSafety(d *deploy.Deployer, allMasters, targets, remainingMasters []model.Node) (driver model.Node, err error) {
	var targetMasters []model.Node
	for _, n := range targets {
		if n.Role == model.RoleMaster {
			targetMasters = append(targetMasters, n)
		}
	}
	if len(targetMasters) == 0 {
		return allMasters[0], nil // nothing here applies; any live master can drive
	}
	if len(targetMasters) > 1 {
		names := make([]string, len(targetMasters))
		for i, m := range targetMasters {
			names[i] = m.Name
		}
		return model.Node{}, fmt.Errorf("node remove: --remove names %d masters (%s) — remove masters one at a time, each verified against live etcd health, not in one batch: a second removal's safety can't be checked against quorum that already changed after the first", len(targetMasters), strings.Join(names, ", "))
	}
	if len(remainingMasters) == 0 {
		// By construction remainingMasters = allMasters MINUS the masters in
		// targets, and the two guards above already pin len(targetMasters) to
		// exactly 1 (the ==0 case returned early, the >1 case errored out) —
		// so len(remainingMasters)==0 here can only mean len(allMasters)==1.
		// A second, more-generic "cannot remove every master" branch used to
		// sit here for len(allMasters) != 1, but that condition is
		// mathematically unreachable given the guards above (confirmed by
		// brute-force enumeration over every valid (allMasters, targetMasters)
		// pair, 2026-08-17) — dead error-handling code, exactly the kind of
		// thing this function's own history (see doc comment) already warns
		// is easy to get wrong twice.
		return model.Node{}, fmt.Errorf("node remove: %s is the cluster's only master — removing it destroys the control plane, not just shrinks it; use `ckpctl uninstall` if that's actually the intent", targetMasters[0].Name)
	}
	driver = remainingMasters[0]
	if d.Run.DryRun {
		fmt.Fprintln(os.Stderr, "node remove: [dry-run] skipping the live etcd health check")
	} else {
		healthy, err := d.EtcdHealthy(driver)
		if err != nil {
			return model.Node{}, fmt.Errorf("node remove: could not verify etcd health before removing a master: %w", err)
		}
		if !healthy {
			return model.Node{}, fmt.Errorf("node remove: etcd is not reporting healthy right now — removing a master on top of an existing problem risks losing quorum entirely; investigate and retry once healthy")
		}
	}
	if len(remainingMasters)%2 == 0 {
		fmt.Fprintf(os.Stderr, "WARNING: %d master(s) will remain after this — an even count tolerates the SAME number of failures as one fewer (e.g. 2 tolerates zero, same as 1). Consider removing/adding one more to land on an odd count.\n", len(remainingMasters))
	}
	return driver, nil
}

// confirmReader is nil in production, meaning confirmDestructive opens
// /dev/tty fresh on every call (see below) instead of using it directly.
// Tests set this to a fake reader to exercise the prompt without a real
// terminal.
var confirmReader io.Reader

// confirmDestructive prints warning, then requires the operator to type the
// literal "YES" — unless skip is true (--yes), added to unblock CI/automation
// despite this prompt's original unbypassable-by-design intent (see node.go's
// package doc comment); the warning is still printed either way.
func confirmDestructive(warning string, skip bool) error {
	fmt.Fprintln(os.Stderr, warning)
	if skip {
		return nil
	}
	fmt.Fprint(os.Stderr, "\nType YES to continue: ")
	r := confirmReader
	if r == nil {
		// Deliberately NOT os.Stdin: os.Stdin can be redirected or piped
		// (`printf 'YES\n' | ckpctl node remove ...`), which trivially
		// satisfies this exact check without the operator ever having typed
		// it -- the interactive (skip=false) path's whole point. Opening
		// /dev/tty explicitly requires an ACTUAL controlling terminal; a
		// script or CI job with none gets an immediate, honest error instead
		// of a prompt that redirected input can silently satisfy. Caught by
		// Copilot review, 2026-08-17. --yes (skip=true) is the sanctioned
		// bypass for that same scripted/CI case now -- it never reaches this
		// branch at all.
		tty, err := os.Open("/dev/tty")
		if err != nil {
			return fmt.Errorf("no controlling terminal to confirm on (%w) — this command requires an interactive terminal by design and cannot be confirmed by piping input", err)
		}
		defer tty.Close()
		r = tty
	}
	line, _ := bufio.NewReader(r).ReadString('\n')
	if strings.TrimSpace(line) != "YES" {
		return fmt.Errorf("aborted — no changes made")
	}
	return nil
}

// buildNodeWarning renders the specific, per-verb warning confirmDestructive
// shows before acting — naming exactly which nodes are affected, never a
// generic "are you sure?".
func buildNodeWarning(sub string, targets []model.Node) string {
	names := make([]string, 0, len(targets))
	for _, n := range targets {
		names = append(names, fmt.Sprintf("%s (%s, %s)", n.Name, n.MgmtIP, n.Role))
	}
	list := strings.Join(names, ", ")
	switch sub {
	case "cordon":
		return fmt.Sprintf("This will cordon %d node(s): %s.\nPods keep running; nothing NEW schedules there until uncordoned. Fully reversible.", len(targets), list)
	case "uncordon":
		return fmt.Sprintf("This will uncordon %d node(s): %s.\nThey become schedulable again.", len(targets), list)
	case "drain":
		return fmt.Sprintf("This will cordon + drain %d node(s): %s.\nPods will be evicted and rescheduled elsewhere. Any KubeVirt VMs will be LIVE-MIGRATED off first. Nothing is deleted.", len(targets), list)
	default: // "remove"
		return fmt.Sprintf("This will drain, then PERMANENTLY remove %d node(s) from the cluster: %s.\nEach will be drained (pods evicted, VMs live-migrated), any Ceph OSD data it holds will be re-replicated elsewhere first, then it is kubeadm-reset and wiped. THIS CANNOT BE UNDONE.", len(targets), list)
	}
}

// applyDiscoveredMetadata fills in d.Cfg.OS/VIP from the live cluster when
// --seed discovery is the ONLY source of truth (no ckpctl-state.json/
// --prereq/--cluster-config): buildConfig has already defaulted OS to
// Ubuntu and left VIP empty for a bare --seed invocation, silently wrong
// wherever the real cluster differs — and both feed real destructive
// decisions downstream (RemoveNodes' --purge-packages branches on IsRHEL(),
// KubeVIPManagedVIP() gates whether a departing master's VIP gets cleaned
// up at all). An operator-supplied --os/--vip always wins outright (checked
// via flagSet, matching this project's established explicit-flag-wins
// precedence elsewhere) — discovery only fills gaps, never overrides an
// explicit choice. Caught by Copilot review, 2026-08-17.
func applyDiscoveredMetadata(fs *flag.FlagSet, d *deploy.Deployer, seed model.Node) {
	os, vip := d.DiscoverClusterMetadata(seed)
	if os != "" && !flagSet(fs, "os") {
		d.Cfg.OS = os
	}
	if vip != "" && !flagSet(fs, "vip") {
		d.Cfg.VIP = vip
	}
}

// mergeAddedNodes turns `--masters/--workers` on `node add` into ADDITIONS to the
// saved cluster instead of a replacement. buildConfig (shared with `deploy`)
// replaces the node lists and lets ApplyDefaults rename the lone new node
// worker-1 — colliding with the existing worker-1. Here we rebuild the lists from
// the saved state (existing, already-named nodes) plus the new IPs as UNNAMED
// nodes, then re-apply defaults so the additions are numbered after the existing
// ones (worker-2, worker-3, …). NGCO-204.
func mergeAddedNodes(fs *flag.FlagSet, c *cliFlags, cfg *model.Config) error {
	if c.prereq != "" || c.clusterConfig != "" {
		return nil // an explicit full config already lists every node
	}
	if _, statErr := os.Stat("ckpctl-state.json"); statErr != nil {
		if os.IsNotExist(statErr) {
			return nil // no saved cluster in this dir — behave like a fresh deploy
		}
		return fmt.Errorf("stat ckpctl-state.json: %w", statErr) // present but unreadable — surface it
	}
	// The state file exists: it MUST yield a usable inventory. Falling through on
	// a bad/old/dry-run snapshot would drop the saved workers and reintroduce the
	// worker-1 collision (NGCO-204), so surface the error instead of masking it.
	st, err := deploy.LoadConfigFromState("ckpctl-state.json")
	if err != nil {
		return fmt.Errorf("node add needs the saved cluster inventory: %w", err)
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["masters"] {
		cfg.Masters = appendNewNodes(st.Masters, splitCSV(c.masters), splitCSV(c.masterNodeIPs), model.RoleMaster)
	} else {
		cfg.Masters = st.Masters
	}
	if set["workers"] {
		cfg.Workers = appendNewNodes(st.Workers, splitCSV(c.workers), splitCSV(c.workerNodeIPs), model.RoleWorker)
	} else {
		cfg.Workers = st.Workers
	}
	cfg.ApplyDefaults() // number the unnamed additions after the existing nodes
	return nil
}

// appendNewNodes returns existing (with their names preserved) followed by any
// ip not already present, added as an UNNAMED node so assignNames numbers it.
//
// nodeIPs is --master-node-ips/--worker-node-ips, positionally aligned with
// ips (the full --masters/--workers list) exactly like buildConfig's own
// applyNodeIPs — NOT reindexed after already-present entries are skipped.
// Before this, node add on a cluster with a saved ckpctl-state.json (the
// normal case) silently dropped --master-node-ips/--worker-node-ips
// entirely: this function used to build each new node as
// `model.Node{MgmtIP: ip, Role: role}` with no NodeIP at all, discarding
// whatever buildConfig had already set on cfg.Masters moments earlier,
// because mergeAddedNodes REPLACES cfg.Masters with this function's return
// value rather than reusing it. AdvertiseIP() then silently fell back to
// MgmtIP for every added node. Verified live 2026-08-16: adding a master
// whose --masters (floating/mgmt) IP differs from its --master-node-ips
// (internal/cluster) IP produced an etcd static pod bound to the floating
// IP, which isn't a local address on a cloud VM (floating IPs are NAT'd,
// never bound to the guest NIC) — etcd fatal'd with "bind: cannot assign
// requested address" and the join never completed.
func appendNewNodes(existing []model.Node, ips, nodeIPs []string, role model.Role) []model.Node {
	have := map[string]bool{}
	for _, n := range existing {
		have[strings.TrimSpace(n.MgmtIP)] = true
	}
	out := append([]model.Node{}, existing...)
	for i, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" || have[ip] {
			continue
		}
		n := model.Node{MgmtIP: ip, Role: role}
		if i < len(nodeIPs) {
			n.NodeIP = strings.TrimSpace(nodeIPs[i])
		}
		out = append(out, n)
		have[ip] = true
	}
	return out
}
