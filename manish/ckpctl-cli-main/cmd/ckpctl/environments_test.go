package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// The committed environment files must satisfy the rule the cluster workflow
// enforces on them.
//
// This exists because the rule and the files disagreed and nothing noticed: a
// guard refusing machine keys in <name>.settings.json was added while the
// committed dev.settings.json carried one, so EVERY dev run — including the
// read-only status action — stopped during composition. The guard had been
// tested against a synthetic settings file, never against the files in the
// repository. A rule about committed files has to be checked against those
// files.
//
// The workflow itself is YAML and this repository has no YAML library, so this
// pins the DATA rather than the script. That is the half that broke.
func TestCommittedEnvironmentFilesComposeCleanly(t *testing.T) {
	dir := filepath.Join("..", "..", "environments")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("no environments directory: %v", err)
	}

	// Kept in step with MACHINE_LIST in hack/compose-environment.py, which both
	// the workflow and the by-hand path use.
	// Deliberately NOT vip: that is a decision, and the generator cannot produce
	// it — a load balancer's addresses live on its network interfaces, not on the
	// balancer, so it has to be written by hand.
	machineList := []string{"masters", "workers"}

	seen := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".settings.json") {
			continue
		}
		seen++
		env := strings.TrimSuffix(name, ".settings.json")

		var settings map[string]any
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := json.Unmarshal(b, &settings); err != nil {
			t.Errorf("%s is not valid JSON, so the workflow cannot compose it: %v", name, err)
			continue
		}
		for _, k := range machineList {
			if _, bad := settings[k]; bad {
				t.Errorf("%s names %q, which the cluster workflow REFUSES — every %q run would stop "+
					"during composition, including the read-only status action. The machine list comes "+
					"from %s.json.", name, k, env, env)
			}
		}

		// And the machine file it composes with has to exist and carry machines.
		var machines map[string]any
		mb, err := os.ReadFile(filepath.Join(dir, env+".json"))
		if err != nil {
			t.Errorf("%s has no %s.json to compose with: %v", name, env, err)
			continue
		}
		if err := json.Unmarshal(mb, &machines); err != nil {
			t.Errorf("%s.json is not valid JSON: %v", env, err)
			continue
		}
		if m, ok := machines["masters"].([]any); !ok || len(m) == 0 {
			t.Errorf("%s.json names no masters, so there is nothing to build", env)
		}
	}
	if seen == 0 {
		t.Skip("no settings files committed yet")
	}
}

// TestTheComposerRefusesAMachineListAndAcceptsADecision RUNS the composer.
//
// The previous version of this test read compose-environment.py as text and
// checked that one line mentioned two names. Deleting the refusal, or bypassing
// it, would have left the test green — a test for a behaviour that never
// executed the behaviour. That is the third test of mine today with that shape,
// and the reason this one shells out instead. Reported in review.
func TestTheComposerRefusesAMachineListAndAcceptsADecision(t *testing.T) {
	composer := filepath.Join("..", "..", "hack", "compose-environment.py")
	if _, err := os.Stat(composer); err != nil {
		t.Fatalf("the composer the workflow and the README both call is missing: %v", err)
	}

	machines := map[string]any{
		"masters":     []any{map[string]any{"mgmt_ip": "10.0.0.1", "name": "m1"}},
		"workers":     []any{map[string]any{"mgmt_ip": "10.0.0.2", "name": "w1"}},
		"k8s_version": "1.35.6",
	}

	run := func(t *testing.T, settings map[string]any) (map[string]any, string, error) {
		t.Helper()
		dir := t.TempDir()
		mp := filepath.Join(dir, "e.json")
		sp := filepath.Join(dir, "e.settings.json")
		op := filepath.Join(dir, "out.json")
		for path, obj := range map[string]map[string]any{mp: machines, sp: settings} {
			b, err := json.Marshal(obj)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		out, err := exec.Command("python3", composer, mp, sp, op).CombinedOutput()
		if err != nil {
			return nil, string(out), err
		}
		b, rerr := os.ReadFile(op)
		if rerr != nil {
			t.Fatalf("the composer reported success but wrote nothing: %v", rerr)
		}
		var merged map[string]any
		if jerr := json.Unmarshal(b, &merged); jerr != nil {
			t.Fatalf("the composer wrote invalid JSON: %v", jerr)
		}
		return merged, string(out), nil
	}

	t.Run("a machine list in settings is refused", func(t *testing.T) {
		for _, key := range []string{"masters", "workers"} {
			_, out, err := run(t, map[string]any{key: []any{map[string]any{"mgmt_ip": "9.9.9.9"}}})
			if err == nil {
				t.Errorf("settings naming %q was ACCEPTED — a stale list here silently targets the "+
					"wrong hosts, and on a destroy that is unrecoverable", key)
				continue
			}
			if !strings.Contains(out, key) {
				t.Errorf("the refusal does not name %q, so the reader cannot tell what to remove: %s",
					key, out)
			}
		}
	})

	t.Run("a decision in settings is applied and wins", func(t *testing.T) {
		merged, out, err := run(t, map[string]any{
			"vip":         "10.0.0.9",
			"k8s_version": "1.36.0", // also present in the machine file
		})
		if err != nil {
			t.Fatalf("a settings file of pure decisions was refused: %v\n%s", err, out)
		}
		for k, want := range map[string]string{
			"vip":         "10.0.0.9",
			"k8s_version": "1.36.0",
		} {
			if got, _ := merged[k].(string); got != want {
				t.Errorf("%s = %q, want %q — a decision that loses to the generated file is not a "+
					"decision", k, got, want)
			}
		}
		// And the machines must survive untouched.
		if m, ok := merged["masters"].([]any); !ok || len(m) != 1 {
			t.Errorf("the machine list did not survive composition: %v", merged["masters"])
		}
		// The override must be reported, or a surprising value is untraceable.
		if !strings.Contains(out, "k8s_version") {
			t.Errorf("the composer did not report that k8s_version was overridden: %s", out)
		}
	})

	t.Run("comment keys are dropped from BOTH files", func(t *testing.T) {
		// Only the settings side was filtered, so the machine file's own
		// _comment keys reached the composed config and were handed to ckpctl.
		// Reported in review.
		withComments := map[string]any{}
		for k, v := range machines {
			withComments[k] = v
		}
		withComments["_comment"] = []any{"the machines"}
		withComments["_vip_comment"] = []any{"why this address"}

		dir := t.TempDir()
		mp := filepath.Join(dir, "e.json")
		sp := filepath.Join(dir, "e.settings.json")
		op := filepath.Join(dir, "out.json")
		mb, _ := json.Marshal(withComments)
		sb, _ := json.Marshal(map[string]any{"_note": []any{"a decision"}, "vip": "10.0.0.9"})
		if err := os.WriteFile(mp, mb, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sp, sb, 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("python3", composer, mp, sp, op).CombinedOutput(); err != nil {
			t.Fatalf("composer failed: %v\n%s", err, out)
		}
		b, err := os.ReadFile(op)
		if err != nil {
			t.Fatal(err)
		}
		var merged map[string]any
		if err := json.Unmarshal(b, &merged); err != nil {
			t.Fatal(err)
		}
		for k := range merged {
			if strings.HasPrefix(k, "_") {
				t.Errorf("%q reached the composed config — comment keys must be dropped from the "+
					"machine file as well as the settings file", k)
			}
		}
		// And the real content must survive the filtering.
		if got, _ := merged["vip"].(string); got != "10.0.0.9" {
			t.Errorf("vip = %q, want the settings value", got)
		}
		if m, ok := merged["masters"].([]any); !ok || len(m) != 1 {
			t.Errorf("the machine list did not survive: %v", merged["masters"])
		}
	})
}

// Every key in a committed environment file must be one ckpctl actually reads.
//
// ckpctl unmarshals these with encoding/json, which SILENTLY DROPS unknown
// fields — so a typo (`k8s_verion`) or an invented key looks like it was applied
// and does nothing. I put `cluster_endpoint` into the composer's own refusal
// message, advertising a key this repository has never had, and nothing noticed.
// Reported in review.
//
// This DECODES the file into model.Config with unknown fields refused, rather
// than scanning model.go for struct tags. The scan only ever knew the top level:
// `kube_vip.enabledd` or a typo inside a machine entry was dropped just as
// silently and the test passed anyway, while the README promised every committed
// key was checked. Reading the real decoder also means the test cannot drift from
// what ckpctl does, which a regex over a source file always eventually did.
// Reported in review.
func TestEveryCommittedEnvironmentKeyIsOneCkpctlReads(t *testing.T) {
	dir := filepath.Join("..", "..", "environments")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("no environments directory: %v", err)
	}
	seen := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Errorf("%s: %v", e.Name(), err)
			continue
		}
		var raw any
		if err := json.Unmarshal(b, &raw); err != nil {
			t.Errorf("%s is not valid JSON: %v", e.Name(), err)
			continue
		}
		// The settings file is a partial overlay — it carries decisions only, and
		// no machines — so it is checked for unknown keys the same way, against
		// the same struct.
		stripped, err := json.Marshal(stripComments(raw))
		if err != nil {
			t.Errorf("%s: %v", e.Name(), err)
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(stripped))
		dec.DisallowUnknownFields()
		var cfg model.Config
		if err := dec.Decode(&cfg); err != nil {
			t.Errorf("%s: %v\nckpctl reads these with encoding/json, which drops what it does not "+
				"recognise — so this key does nothing, silently. Either it is a typo, or the field "+
				"needs adding to model.Config.", e.Name(), err)
		}
		seen++
	}
	if seen == 0 {
		t.Skip("no environment files committed yet")
	}
}

// stripComments removes _-prefixed keys at EVERY level, which is what the
// composer does before ckpctl sees the document. Nested ones matter as much as
// top-level: a _comment inside a machine entry reaches ckpctl exactly the same
// way, and encoding/json discards it in the same silence.
func stripComments(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range t {
			if strings.HasPrefix(k, "_") {
				continue
			}
			out[k] = stripComments(val)
		}
		return out
	case []any:
		out := make([]any, 0, len(t))
		for _, val := range t {
			out = append(out, stripComments(val))
		}
		return out
	default:
		return v
	}
}

// A values file named by a cluster config must be found beside that config.
//
// The path means "beside the file that names it" — that is where a committed
// values file lives. ckpctl used it verbatim instead, so it resolved against
// whatever directory ckpctl was run from. The pipeline composes the config into
// a temporary directory and runs from another one, so every relative path
// pointed at nothing, the add-on installed with catalog defaults, and the run
// went green with the cluster configured for the wrong site. Reported in review.
func TestAValuesPathInAConfigIsRelativeToThatConfig(t *testing.T) {
	dir := t.TempDir()
	values := filepath.Join(dir, "site-values.yaml")
	if err := os.WriteFile(values, []byte("replicas: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "cluster.json")

	cfg := &model.Config{AddonValues: map[string]string{"rook-ceph": "site-values.yaml"}}
	resolveAddonValues(cfg, cfgPath)
	got := cfg.AddonValues["rook-ceph"]
	if got != values {
		t.Errorf("a config in %s naming site-values.yaml resolved to %q, not the file beside it (%q)",
			dir, got, values)
	}
	if _, err := os.Stat(got); err != nil {
		t.Errorf("the resolved path does not exist: %v", err)
	}

	// An absolute path is a decision already made — leave it alone.
	abs := &model.Config{AddonValues: map[string]string{"rook-ceph": "/etc/ckp/values.yaml"}}
	resolveAddonValues(abs, cfgPath)
	if abs.AddonValues["rook-ceph"] != "/etc/ckp/values.yaml" {
		t.Errorf("an absolute values path was rewritten to %q", abs.AddonValues["rook-ceph"])
	}
}

// And a values file that is not there must stop the install, not be skipped.
//
// Installing with catalog defaults instead produces a cluster that comes up
// healthy and configured for the wrong site, with a WARN nobody reads. The
// --addon-values flag has always refused a missing file; a path from a config
// file reached the same code with no check at all. Reported in review.
func TestAMissingValuesFileStopsTheInstall(t *testing.T) {
	dir := t.TempDir()
	cfg := &model.Config{
		Addons:      []string{"rook-ceph"},
		AddonValues: map[string]string{"rook-ceph": filepath.Join(dir, "gone.yaml")},
	}
	var buf bytes.Buffer
	err := installAddonsPostDeploy(cfg, nil, &buf, false, 0)
	if err == nil {
		t.Fatalf("a missing values file was accepted; the add-on would install with catalog "+
			"defaults instead. Log:\n%s", buf.String())
	}
	if !strings.Contains(err.Error(), "gone.yaml") {
		t.Errorf("the refusal does not name the file that is missing: %v", err)
	}
	// And it must refuse BEFORE installing anything, or the cluster is already
	// half-configured by the time anyone finds out.
	if strings.Contains(buf.String(), "installing") {
		t.Errorf("the refusal came after the install had started:\n%s", buf.String())
	}
}

// Every values file the COMMITTED example config names must actually resolve.
//
// This is the test that was missing when the resolution changed. The example
// named "examples/metallb-values.yaml" — a path relative to the repository root,
// which is where anyone running the example happened to stand. Resolving paths
// against the config that names them turned it into
// examples/examples/metallb-values.yaml, and the new pre-install check then
// aborted a deploy driven by ckpctl's own reference config. Changing what a path
// MEANS has to be checked against the files that already use it. Reported in
// review.
func TestTheExampleConfigsValuesFilesResolve(t *testing.T) {
	path := filepath.Join("..", "..", "examples", "cluster-config.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("no example cluster config: %v", err)
	}
	var cfg model.Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatalf("%s is not valid JSON: %v", path, err)
	}
	if len(cfg.AddonValues) == 0 {
		t.Skip("the example names no add-on values files")
	}
	resolveAddonValues(&cfg, path)
	for name, p := range cfg.AddonValues {
		st, err := os.Stat(p)
		if err != nil {
			t.Errorf("the example config names a values file for %s that does not resolve to a "+
				"real path: %v\nA path in a config is read relative to that config", name, err)
			continue
		}
		if !st.Mode().IsRegular() {
			t.Errorf("%s: %s is not a regular file (mode %s)", name, p, st.Mode().Type())
		}
	}
}

// A directory is not a values file.
//
// os.Stat succeeds for one, so a directory named here passed the up-front check,
// earlier add-ons installed, and the run failed partway through when helm could
// not read it — the half-configured cluster that checking up front exists to
// prevent. Reported in review.
func TestADirectoryIsRejectedAsAValuesFile(t *testing.T) {
	dir := t.TempDir()
	cfg := &model.Config{
		Addons:      []string{"rook-ceph"},
		AddonValues: map[string]string{"rook-ceph": dir},
	}
	var buf bytes.Buffer
	err := installAddonsPostDeploy(cfg, nil, &buf, false, 0)
	if err == nil {
		t.Fatalf("a directory was accepted as a values file. Log:\n%s", buf.String())
	}
	if !strings.Contains(err.Error(), "not a file") {
		t.Errorf("the refusal does not say what is wrong with it: %v", err)
	}
	if strings.Contains(buf.String(), "installing") {
		t.Errorf("the refusal came after the install had started:\n%s", buf.String())
	}
}

// A values path must survive being resolved, saved and read back.
//
// filepath.Join keeps a relative base, so a relative --cluster-config produced a
// still-relative path. deploy saves that into its state snapshot, and reading
// the snapshot back later resolves it a SECOND time against wherever the
// snapshot lives — pointing at a file that is not there, or at a different one.
// Reported in review.
func TestAResolvedValuesPathIsNotResolvedAgain(t *testing.T) {
	dir := t.TempDir()
	values := filepath.Join(dir, "site-values.yaml")
	if err := os.WriteFile(values, []byte("replicas: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A RELATIVE config path, which is how anyone types it.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(wd, filepath.Join(dir, "cluster.json"))
	if err != nil {
		t.Skipf("no relative path between %s and %s: %v", wd, dir, err)
	}

	cfg := &model.Config{AddonValues: map[string]string{"rook-ceph": "site-values.yaml"}}
	resolveAddonValues(cfg, rel)
	got := cfg.AddonValues["rook-ceph"]
	if !filepath.IsAbs(got) {
		t.Errorf("a relative config left the values path relative (%q); saved into deploy state it "+
			"gets resolved a second time against a different directory", got)
	}

	// Resolving the result again — which is exactly what reading the snapshot
	// back does — must not move it.
	again := &model.Config{AddonValues: map[string]string{"rook-ceph": got}}
	resolveAddonValues(again, filepath.Join("/somewhere/else", "ckpctl-state.json"))
	if again.AddonValues["rook-ceph"] != got {
		t.Errorf("resolving twice moved the path: %q -> %q", got, again.AddonValues["rook-ceph"])
	}
	if _, err := os.Stat(got); err != nil {
		t.Errorf("the resolved path does not exist: %v", err)
	}
}

// A typo in an add-on NAME must still warn and skip, not stop the run.
//
// The values precheck ran over every requested name, so an unrecognised one that
// also carried a values file hard-failed before reaching the "skipping unknown
// add-on" warning below it — changing documented behaviour on the strength of a
// file no install was ever going to read. Reported in review.
func TestAnUnknownAddonNameStillWarnsRatherThanStoppingTheRun(t *testing.T) {
	dir := t.TempDir()
	cfg := &model.Config{
		Addons:      []string{"rook-cpeh"}, // the typo
		AddonValues: map[string]string{"rook-cpeh": filepath.Join(dir, "gone.yaml")},
	}
	var buf bytes.Buffer
	if err := installAddonsPostDeploy(cfg, nil, &buf, false, 0); err != nil {
		t.Fatalf("a typo in an add-on name stopped the run over a values file nothing reads: %v", err)
	}
	if !strings.Contains(buf.String(), "unknown add-on") {
		t.Errorf("the unknown name was not reported at all:\n%s", buf.String())
	}
}

// The COMPOSER must make values paths absolute too.
//
// The workflow's settings path depends on it: the composed config lands in a
// temporary directory, so ckpctl resolving relative paths against that config
// would point at nothing. The Go resolver was tested and the composer was not,
// even though the composer is what the pipeline actually runs. Reported in
// review.
func TestTheComposerResolvesValuesPathsBesideTheConfig(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	values := filepath.Join(dir, "site-values.yaml")
	if err := os.WriteFile(values, []byte("replicas: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	machines := filepath.Join(dir, "env.json")
	settings := filepath.Join(dir, "env.settings.json")
	out := filepath.Join(t.TempDir(), "composed.json") // a DIFFERENT directory, as the workflow does
	if err := os.WriteFile(machines, []byte(`{"masters":[{"name":"m1","mgmt_ip":"10.0.0.1"}],`+
		`"addon_values":{"rook-ceph":"site-values.yaml"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte(`{"k8s_version":"1.35.6"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("python3", filepath.Join("..", "..", "hack", "compose-environment.py"),
		machines, settings, out)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compose failed: %v\n%s", err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var composed model.Config
	if err := json.Unmarshal(b, &composed); err != nil {
		t.Fatal(err)
	}
	got := composed.AddonValues["rook-ceph"]
	if got != values {
		t.Errorf("the composed config names %q, not the values file beside the committed config "+
			"(%q) — the composed copy lives in a temp directory, so a relative path there resolves "+
			"to nothing and the add-on installs with catalog defaults", got, values)
	}
	if _, err := os.Stat(got); err != nil {
		t.Errorf("the composed path does not exist: %v", err)
	}
}

// The machine-list guard must refuse every spelling the consumer accepts.
//
// Go's encoding/json maps object keys to struct fields without regard to case,
// so a settings file naming "Masters" sailed past an exact-match guard, was
// merged alongside the generated lowercase key, and could replace the machine
// list ckpctl decodes — targeting different hosts, which is exactly what the
// guard exists to prevent. Reported in review.
func TestTheMachineListGuardIsCaseInsensitive(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	for _, spelling := range []string{"masters", "Masters", "MASTERS", "workers", "Workers"} {
		dir := t.TempDir()
		machines := filepath.Join(dir, "env.json")
		settings := filepath.Join(dir, "env.settings.json")
		if err := os.WriteFile(machines,
			[]byte(`{"masters":[{"name":"m1","mgmt_ip":"10.0.0.1"}]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(settings,
			[]byte(`{"`+spelling+`":[{"name":"evil","mgmt_ip":"10.9.9.9"}]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("python3", filepath.Join("..", "..", "hack", "compose-environment.py"),
			machines, settings, filepath.Join(dir, "out.json"))
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Errorf("a settings file naming %q was accepted; ckpctl matches keys case-insensitively, "+
				"so it can replace the machine list and target different hosts:\n%s", spelling, out)
		}
	}
}

// The default metrics-server keeps its best-effort contract.
//
// It is installed by default and its failure only warns, because it is a
// nice-to-have an offline bundle may not carry. The new values precheck applied
// to it too, so a stale values path for an add-on nobody asked to include
// aborted the whole deploy — turning the one add-on documented as never fatal
// into the one that stops everything. Reported in review.
func TestTheImplicitMetricsServerCannotAbortADeploy(t *testing.T) {
	dir := t.TempDir()
	cfg := &model.Config{
		Addons:      []string{},
		AddonValues: map[string]string{"metrics-server": filepath.Join(dir, "gone.yaml")},
	}
	var buf bytes.Buffer
	if err := installAddonsPostDeploy(cfg, nil, &buf, true, 0); err != nil {
		t.Fatalf("a missing values file for the DEFAULT metrics-server aborted the deploy: %v", err)
	}

	// But when it is asked for explicitly, the refusal still applies.
	explicit := &model.Config{
		Addons:      []string{"metrics-server"},
		AddonValues: map[string]string{"metrics-server": filepath.Join(dir, "gone.yaml")},
	}
	var buf2 bytes.Buffer
	if err := installAddonsPostDeploy(explicit, nil, &buf2, true, 0); err == nil {
		t.Error("a values file named for an explicitly requested metrics-server was not checked")
	}
}
