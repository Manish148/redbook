package pack

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/coredgeio/ckpctl/internal/model"
)

// kubeOVNChartRepo is Kube-OVN's own upstream Helm repo — NOT Coredge-mirrored,
// see docs/addon-sources.md. bundle create pulls the pinned chart from here at
// bake time so a plain `ckpctl bundle create --cni kubeovn` is enough offline,
// instead of requiring the operator to manually `helm pull` + pass
// --charts/--images (the old workaround; still works, just no longer required).
const kubeOVNChartRepo = "https://kubeovn.github.io/kube-ovn"

// imageRefRe matches a bare image ref (registry-host/path:tag) inside rendered
// manifest YAML — the same pattern docs/addon-sources.md documents as the manual
// "Render image list" command for Kube-OVN/Rook/etc:
//
//	helm template kube-ovn kube-ovn/kube-ovn --version <ver> \
//	  | grep -oE '"?[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(/[a-zA-Z0-9_.-]+)+:[a-zA-Z0-9._-]+"?' | tr -d '"' | sort -u
var imageRefRe = regexp.MustCompile(`[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(/[a-zA-Z0-9_.-]+)+:[a-zA-Z0-9._-]+`)

// shouldFetchKubeOVN gates the automatic chart+image fetch: only for --cni
// kubeovn, and only when the operator hasn't opted out (skip). Extracted as a
// pure function so the gating logic itself is unit-testable without needing
// the full Create() (Linux + network + registry binary) — see pack.CreateOptions.SkipKubeOVNFetch.
func shouldFetchKubeOVN(cni string, skip bool) bool {
	return cni == model.CNIKubeOVN && !skip
}

// kubeOVNAction is what Create should do about Kube-OVN, given whether the
// auto-fetch would run and whether a chart is already staged via --charts.
type kubeOVNAction int

const (
	kubeOVNNoop            kubeOVNAction = iota // not --cni kubeovn at all
	kubeOVNSkipUseExisting                      // auto-fetch would run, but a chart is already staged — skip it, trust the operator's
	kubeOVNFetch                                // auto-fetch the pinned chart + discover its images
	kubeOVNUseExisting                          // --no-kubeovn-fetch, and a chart is already staged — trust it
	kubeOVNWarnMissing                          // --no-kubeovn-fetch, nothing staged — this bundle won't carry a working chart at all
)

// decideKubeOVNAction is the decision Create()'s switch acts on, pulled out
// as a pure function — separate from the side-effecting fetch/mirror calls —
// so the decision ITSELF is unit-testable for every input combination
// without Linux/network/a real registry. This exact composition (not either
// input alone) is where three successive review rounds found real bugs
// (the auto-fetch silently overwriting a supplied chart, the manifest
// recording the wrong version when the fetch was skipped), so leaving the
// combined logic unverified was a real regression risk for the next change
// here.
func decideKubeOVNAction(cni string, skipFetch, alreadyHaveChart bool) kubeOVNAction {
	if cni != model.CNIKubeOVN {
		return kubeOVNNoop
	}
	switch {
	case shouldFetchKubeOVN(cni, skipFetch) && alreadyHaveChart:
		return kubeOVNSkipUseExisting
	case shouldFetchKubeOVN(cni, skipFetch):
		return kubeOVNFetch
	case alreadyHaveChart:
		return kubeOVNUseExisting
	default:
		return kubeOVNWarnMissing
	}
}

// fetchKubeOVNChart pulls the pinned Kube-OVN chart from its upstream Helm repo,
// stages the .tgz into chartDir (picked up by the SAME charts/ delta-bundle
// mechanism `bundle install` already uses for any --charts entry — no new
// install-time code needed, see stageScript), and renders the chart to discover
// its exact image set for the requested version. Discovering the list at bake
// time (rather than hand-pinning one, like examples/images/kube-ovn.txt used to
// require) means it can't silently drift on a Kube-OVN release.
//
// helm's repo/cache state is scoped to a throwaway dir (--repository-config /
// --repository-cache) so this never touches the operator's own ~/.config/helm.
//
// k8sVersion is passed to `helm template` as --kube-version: the chart
// declares `kubeVersion: '>= 1.29.0-0'`, and without an explicit
// --kube-version helm falls back to whatever Kubernetes version ITS OWN
// build assumes — an older helm on the bake box's PATH (resolveHelmBin
// prefers PATH over the pinned version) can default to something below
// 1.29, aborting the ENTIRE bake with "chart requires kubeVersion: >=
// 1.29.0-0 which is incompatible with Kubernetes v1.28.0" (reproduced
// live). Passing the target cluster's own version is also simply more
// correct: image discovery then matches the cluster being built for, not
// whatever the helm binary happens to assume.
func fetchKubeOVNChart(helmBin, version, k8sVersion, chartDir string, log io.Writer) (chartFile string, images []string, err error) {
	tmp, err := os.MkdirTemp("", "ckpctl-kubeovn-*")
	if err != nil {
		return "", nil, fmt.Errorf("kube-ovn temp dir: %w", err)
	}
	defer os.RemoveAll(tmp)

	repoConfig := filepath.Join(tmp, "repositories.yaml")
	repoCache := filepath.Join(tmp, "cache")
	run := func(args ...string) ([]byte, error) {
		full := append([]string{"--repository-config", repoConfig, "--repository-cache", repoCache}, args...)
		cmd := exec.Command(helmBin, full...)
		return cmd.CombinedOutput()
	}

	fmt.Fprintf(log, "  [kube-ovn] helm repo add/update %s\n", kubeOVNChartRepo)
	if out, rerr := run("repo", "add", "--force-update", "kube-ovn", kubeOVNChartRepo); rerr != nil {
		return "", nil, fmt.Errorf("helm repo add kube-ovn: %w: %s", rerr, out)
	}
	if out, rerr := run("repo", "update", "kube-ovn"); rerr != nil {
		return "", nil, fmt.Errorf("helm repo update kube-ovn: %w: %s", rerr, out)
	}

	fmt.Fprintf(log, "  [kube-ovn] helm pull kube-ovn/kube-ovn --version %s\n", version)
	if out, rerr := run("pull", "kube-ovn/kube-ovn", "--version", version, "-d", tmp); rerr != nil {
		return "", nil, fmt.Errorf("helm pull kube-ovn %s: %w: %s", version, rerr, out)
	}
	matches, _ := filepath.Glob(filepath.Join(tmp, "kube-ovn-*.tgz"))
	if len(matches) != 1 {
		return "", nil, fmt.Errorf("helm pull kube-ovn %s: expected exactly one chart archive in %s, found %d", version, tmp, len(matches))
	}
	dst := filepath.Join(chartDir, filepath.Base(matches[0]))
	if err := copyFile(matches[0], dst, 0o644); err != nil {
		return "", nil, fmt.Errorf("stage kube-ovn chart: %w", err)
	}
	// Known accepted gap: the chart is staged into chartDir BEFORE the helm
	// template call below, which can still fail (e.g. an incompatible
	// --kube-version). Since --stage-dir is explicitly reused across bakes
	// (cheaper re-bakes — only fetch what changed), a retry with a
	// different --kube-ovn-version after such a failure doesn't clean up
	// this now-orphaned .tgz; findKubeOVNChart only reasons about --charts-
	// supplied entries, not everything physically present in chartDir.
	// Harmless functionally (bundle install/deploy only ever requests the
	// version named in the manifest, by tag) — just bloats the shipped
	// tarball with an untracked artifact. Not auto-cleaned up here
	// deliberately, to keep this function's error paths simple.

	// Render the LOCAL tgz just pulled (matches[0]), not the repo alias again —
	// a second `kube-ovn/kube-ovn` resolution could in principle land on a
	// different artifact than what got staged (repo republished between the two
	// calls), silently decoupling the discovered image list from what's actually
	// shipped in the bundle. Rendering the exact file we're staging makes the
	// two inseparable, and skips a redundant fetch.
	fmt.Fprintf(log, "  [kube-ovn] helm template (image discovery, --kube-version %s)\n", k8sVersion)
	out, rerr := run("template", "kube-ovn", matches[0], "--kube-version", k8sVersion)
	if rerr != nil {
		return "", nil, fmt.Errorf("helm template kube-ovn %s: %w: %s", version, rerr, out)
	}
	images = extractImageRefs(string(out))
	if len(images) == 0 {
		return "", nil, fmt.Errorf("helm template kube-ovn %s: found no image refs in the rendered manifest — chart layout may have changed, check manually and update internal/pack/kubeovn.go", version)
	}
	return dst, images, nil
}

// findKubeOVNChart scans already-staged chart files (chartDir/chartNames'
// shape) for one that IS a Kube-OVN chart, returning its filename and its
// real version, and reports which one it found.
//
// Detects by CONTENT (each .tgz's own Chart.yaml, via chartNameVersion), not
// by filename pattern — an earlier version of this function matched only
// kube-ovn-<version>.tgz, which meant an operator supplying their OWN
// Kube-OVN build (e.g. a site-patched fork, or CI output) under any OTHER
// name was invisible to it: the auto-fetch would proceed anyway, silently
// staging the vanilla upstream chart alongside — or shadowing — the
// operator's, exactly the "auto-fetch overwrites/duplicates a supplied
// chart" bug an earlier review round already fixed for the filename-matches
// case, just still reachable through a naming variant. Reading the chart's
// own declared version the same way (rather than parsing it back out of a
// filename that may not even reflect what's actually packaged inside) also
// closes the matching manifest-version-drift risk in one pass.
//
// A chart that fails to parse (corrupt archive, missing Chart.yaml, unusual
// layout) is treated as "not a Kube-OVN chart" rather than aborting the
// whole bake — a malformed OTHER chart in --charts shouldn't block Kube-OVN
// detection.
func findKubeOVNChart(chartDir string, chartNames []string) (name, version string, found bool) {
	for _, n := range chartNames {
		cname, cver, err := chartNameVersion(filepath.Join(chartDir, n))
		if err != nil {
			continue
		}
		if cname == "kube-ovn" {
			return n, cver, true
		}
	}
	return "", "", false
}

// chartNameVersion reads a packaged Helm chart's declared name and version
// straight out of its Chart.yaml (helm's own packaging convention: exactly
// one top-level directory inside the .tgz, <chart-name>/Chart.yaml at its
// root) — the source of truth for what a chart actually IS, independent of
// whatever the .tgz file on disk happens to be named.
func chartNameVersion(tgzPath string) (name, version string, err error) {
	f, err := os.Open(tgzPath)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", "", fmt.Errorf("not a gzipped tar: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, terr := tr.Next()
		if terr == io.EOF {
			break
		}
		if terr != nil {
			return "", "", terr
		}
		// filepath.Base, not a fixed "<chart>/Chart.yaml" pattern — the
		// leading directory name is the chart's OWN name, which is exactly
		// what we're trying to discover, not something to assume up front.
		if filepath.Base(hdr.Name) != "Chart.yaml" {
			continue
		}
		b, rerr := io.ReadAll(tr)
		if rerr != nil {
			return "", "", rerr
		}
		name = chartYAMLField(string(b), "name")
		version = chartYAMLField(string(b), "version")
		if name == "" || version == "" {
			return "", "", fmt.Errorf("Chart.yaml in %s missing name/version", tgzPath)
		}
		return name, version, nil
	}
	return "", "", fmt.Errorf("no Chart.yaml found in %s", tgzPath)
}

// chartYAMLFieldRe-style line match for a top-level `key: value` scalar in
// Chart.yaml — deliberately not a real YAML parser (this project is
// stdlib-only, see go.mod). A chart's name/version fields are always simple
// unindented, unfolded scalars, never block text, so a line-anchored regex
// is sufficient here and avoids a new dependency for two field reads.
func chartYAMLField(yamlText, key string) string {
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(key) + `:\s*(.+?)\s*$`)
	m := re.FindStringSubmatch(yamlText)
	if m == nil {
		return ""
	}
	return strings.Trim(m[1], `"'`)
}

// extractImageRefs pulls unique image refs out of rendered manifest text.
func extractImageRefs(manifest string) []string {
	found := map[string]bool{}
	for _, m := range imageRefRe.FindAllString(manifest, -1) {
		found[m] = true
	}
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
