package pack

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
)

// TestMetricsServerLanded pins that the manifest's MetricsServer field
// reflects the registry's ACTUAL contents, not just whether it was
// requested — metrics-server mirroring is best-effort (see mirror.go), so a
// 404/401 on it must not leave the manifest falsely claiming the bundle
// carries it (which would make `bundle install` attempt a helm install
// against a chart that was never staged, reproducing the exact "not found"
// bug this field exists to prevent).
func TestMetricsServerLanded(t *testing.T) {
	cases := []struct {
		name      string
		repos     []string
		requested bool
		want      bool
	}{
		{"both present, requested", []string{"coredgeio/kube-apiserver", "coredgeio/metrics-server", "coredgehelm/metrics-server"}, true, true},
		{"not requested at all", []string{"coredgeio/metrics-server", "coredgehelm/metrics-server"}, false, false},
		{"requested but image missing (best-effort failure)", []string{"coredgehelm/metrics-server"}, true, false},
		{"requested but chart missing (best-effort failure)", []string{"coredgeio/metrics-server"}, true, false},
		{"requested but neither present", []string{"coredgeio/kube-apiserver"}, true, false},
		{"catalog query itself failed (nil repos)", nil, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := metricsServerLanded(c.repos, c.requested); got != c.want {
				t.Errorf("metricsServerLanded(%v, %v) = %v, want %v", c.repos, c.requested, got, c.want)
			}
		})
	}
}

// TestFetchCatalogReposUnreachable pins that a catalog query that can't even
// connect (bake registry gone, port closed) is reported via a WARN, not
// silently returned as an empty list indistinguishable from "genuinely no
// repos" — this is exactly what let a lost-in-transit bundle claim
// MetricsServer: false with no trace of why.
func TestFetchCatalogReposUnreachable(t *testing.T) {
	var log bytes.Buffer
	repos := fetchCatalogRepos("127.0.0.1:1", &log)
	if repos != nil {
		t.Errorf("expected nil repos for an unreachable registry, got %v", repos)
	}
	if !strings.Contains(log.String(), "WARN") || !strings.Contains(log.String(), "could not query") {
		t.Errorf("expected a WARN about the failed catalog query, got log:\n%s", log.String())
	}
}

// TestFetchCatalogReposBadResponse pins the same WARN-not-silence contract
// for a response that connects fine but isn't valid catalog JSON.
func TestFetchCatalogReposBadResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("not json"))
	}))
	defer srv.Close()

	var log bytes.Buffer
	repos := fetchCatalogRepos(strings.TrimPrefix(srv.URL, "http://"), &log)
	if repos != nil {
		t.Errorf("expected nil repos for an undecodable response, got %v", repos)
	}
	if !strings.Contains(log.String(), "WARN") || !strings.Contains(log.String(), "could not parse") {
		t.Errorf("expected a WARN about the unparseable catalog response, got log:\n%s", log.String())
	}
}

// TestFetchCatalogReposSuccess pins the happy path (no WARN, repos returned)
// and that the request carries an explicit page size — the registry's own
// default cap could otherwise silently truncate a large catalog, the exact
// failure mode fetchCatalogRepos exists to make loud instead of quiet.
func TestFetchCatalogReposSuccess(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Write([]byte(`{"repositories":["coredgeio/metrics-server","coredgehelm/metrics-server"]}`))
	}))
	defer srv.Close()

	var log bytes.Buffer
	repos := fetchCatalogRepos(strings.TrimPrefix(srv.URL, "http://"), &log)
	if len(repos) != 2 {
		t.Errorf("expected 2 repos, got %v", repos)
	}
	if log.Len() != 0 {
		t.Errorf("expected no WARN on success, got log:\n%s", log.String())
	}
	if !strings.Contains(gotQuery, "n=") {
		t.Errorf("expected an explicit page-size query param, got query %q", gotQuery)
	}
}

// TestFetchCatalogReposStatusErrorNotSilentEmpty pins a real bug found live
// 2026-08-18: distribution/distribution v3.1.1 (the registry `bundle
// create` downloads today) hard-caps ?n= at 1000 and returns HTTP 400 with a
// JSON `errors` body (no `repositories` key) for anything above it.
// http.Get does not treat a 400 as a Go error, and decoding that body into
// a struct with only a Repositories field used to succeed silently with an
// empty slice — so this WARN never fired and Manifest.MetricsServer came
// out false on every single bake, unconditionally, even when the mirror
// itself succeeded. Reproduced against a real registry:3.1.1 container
// before fixing. This test pins the fix: a non-200 must warn loudly, not
// read as "queried fine, zero repos."
func TestFetchCatalogReposStatusErrorNotSilentEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"errors":[{"code":"PAGINATION_NUMBER_INVALID","message":"invalid number of results requested","detail":{"n":10000}}]}`))
	}))
	defer srv.Close()

	var log bytes.Buffer
	repos := fetchCatalogRepos(strings.TrimPrefix(srv.URL, "http://"), &log)
	if repos != nil {
		t.Errorf("expected nil repos for an HTTP error response, got %v", repos)
	}
	if !strings.Contains(log.String(), "WARN") || !strings.Contains(log.String(), "400") {
		t.Errorf("expected a WARN naming the HTTP status, got log:\n%s", log.String())
	}
}

// TestFetchCatalogReposStopsPaginatingEventually pins a gap caught in
// self-review right after writing the pagination walk: a registry (or a
// registry bug) that never stops sending a Link: rel="next" header would
// otherwise hang bundle create indefinitely — the exact class of silent-
// forever failure this whole function exists to avoid, just moved from "one
// bad request" to "an unbounded loop of good ones." The fake server here
// always answers with a next-page Link pointing at itself, forever; without
// maxCatalogPages this test would hang the test suite, not just fail it.
func TestFetchCatalogReposStopsPaginatingEventually(t *testing.T) {
	var reqCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount++
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Link", `</v2/_catalog?last=x&n=1000>; rel="next"`)
		w.Write([]byte(`{"repositories":["repo/` + fmt.Sprint(reqCount) + `"]}`))
	}))
	defer srv.Close()

	var log bytes.Buffer
	repos := fetchCatalogRepos(strings.TrimPrefix(srv.URL, "http://"), &log)
	if repos != nil {
		t.Errorf("expected nil repos once the page cap is hit, got %d repos", len(repos))
	}
	if reqCount != maxCatalogPages {
		t.Errorf("expected exactly %d requests before giving up, got %d", maxCatalogPages, reqCount)
	}
	if !strings.Contains(log.String(), "WARN") || !strings.Contains(log.String(), "still paginating") {
		t.Errorf("expected a WARN about the pagination cap, got log:\n%s", log.String())
	}
}

// TestFetchCatalogReposWalksAllPages pins that a catalog spanning more than
// one page (any registry with a cap below the bundle's actual repo count —
// distribution/distribution v3.1.1's is 1000) is followed via the standard
// Link `rel="next"` header until exhausted, not just read from the first
// page.
func TestFetchCatalogReposWalksAllPages(t *testing.T) {
	pages := [][]string{
		{"coredgeio/kube-apiserver", "coredgeio/etcd"},
		{"coredgeio/metrics-server", "coredgehelm/metrics-server"},
		{"kubeovn/kube-ovn"},
	}
	var reqCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := pages[reqCount]
		reqCount++
		w.Header().Set("Content-Type", "application/json")
		if reqCount < len(pages) {
			// Real registries use an opaque `last` cursor; the exact value
			// doesn't matter here since nextCatalogPage just follows
			// whatever URL the server hands back next.
			w.Header().Set("Link", `</v2/_catalog?last=x&n=2>; rel="next"`)
		}
		b, _ := json.Marshal(struct {
			Repositories []string `json:"repositories"`
		}{page})
		w.Write(b)
	}))
	defer srv.Close()

	var log bytes.Buffer
	repos := fetchCatalogRepos(strings.TrimPrefix(srv.URL, "http://"), &log)
	if reqCount != len(pages) {
		t.Errorf("expected %d page requests, got %d", len(pages), reqCount)
	}
	want := []string{"coredgeio/kube-apiserver", "coredgeio/etcd", "coredgeio/metrics-server", "coredgehelm/metrics-server", "kubeovn/kube-ovn"}
	if len(repos) != len(want) {
		t.Fatalf("got %v repos, want %v", repos, want)
	}
	for i, r := range want {
		if repos[i] != r {
			t.Errorf("repos[%d] = %q, want %q", i, repos[i], r)
		}
	}
	if log.Len() != 0 {
		t.Errorf("expected no WARN across a clean multi-page walk, got log:\n%s", log.String())
	}
}

// TestNextCatalogPageRequiresRelNext pins RFC 5988 rel handling: a Link
// header listing an earlier (prev) link-value before the next one must still
// resolve to the rel="next" URL specifically, not whichever <...> happens to
// appear first — a real registry only ever sends "next", but the header
// format allows more than one link-value, and the parser must not assume
// it's always first.
func TestNextCatalogPageRequiresRelNext(t *testing.T) {
	link := `</v2/_catalog?last=a&n=2>; rel="prev", </v2/_catalog?last=z&n=2>; rel="next"`
	got, err := nextCatalogPage("registry.local:5000", link)
	if err != nil {
		t.Fatalf("nextCatalogPage(%q) unexpected error: %v", link, err)
	}
	want := "http://registry.local:5000/v2/_catalog?last=z&n=2"
	if got != want {
		t.Errorf("nextCatalogPage(%q) = %q, want %q", link, got, want)
	}
}

// TestNextCatalogPageNoRelNext pins the other half of the same fix: a Link
// header with no rel="next" anywhere (only "prev") must stop pagination
// (return "", nil) instead of following some other link-value — and this is
// NOT an error, since the registry genuinely has no next page.
func TestNextCatalogPageNoRelNext(t *testing.T) {
	link := `</v2/_catalog?last=a&n=2>; rel="prev"`
	got, err := nextCatalogPage("registry.local:5000", link)
	if err != nil {
		t.Errorf("nextCatalogPage(%q) unexpected error: %v", link, err)
	}
	if got != "" {
		t.Errorf("nextCatalogPage(%q) = %q, want \"\" (no rel=next present)", link, got)
	}
}

// TestNextCatalogPageMalformedRelNextIsAnError pins the fix for a real bug
// found in review: a rel="next" link-value whose URL fails to parse is NOT
// the same as no rel="next" being present — the old code returned ("", nil)
// for both, so fetchCatalogRepos silently treated a malformed Link header as
// "clean end of catalog" and returned whatever it had accumulated so far,
// indistinguishable from a genuinely complete walk. A repo on a later page
// (e.g. metrics-server) could then look absent with no warning at all. A
// malformed rel="next" target must return a non-nil error instead, so the
// caller can WARN and abort rather than silently truncate.
func TestNextCatalogPageMalformedRelNextIsAnError(t *testing.T) {
	link := `<://not a valid url>; rel="next"`
	_, err := nextCatalogPage("registry.local:5000", link)
	if err == nil {
		t.Fatal("expected an error for a malformed rel=\"next\" target, got nil")
	}
}

// TestFetchCatalogReposMalformedLinkWarnsNotSilentTruncation is the
// end-to-end version of TestNextCatalogPageMalformedRelNextIsAnError: a real
// bake registry serving page 1 cleanly but a malformed Link header must make
// fetchCatalogRepos itself WARN and return nil (page 1's repos discarded,
// not silently trusted as "the whole catalog") — matching every other
// failure mode in this function, not the special-cased "just stop, no
// warning" a malformed Link previously got.
func TestFetchCatalogReposMalformedLinkWarnsNotSilentTruncation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Link", `<://not a valid url>; rel="next"`)
		w.Write([]byte(`{"repositories":["coredgeio/kube-apiserver"]}`))
	}))
	defer srv.Close()

	var log bytes.Buffer
	repos := fetchCatalogRepos(strings.TrimPrefix(srv.URL, "http://"), &log)
	if repos != nil {
		t.Errorf("expected nil repos for a malformed Link header, got %v (this bundle's catalog was silently truncated, not flagged)", repos)
	}
	if !strings.Contains(log.String(), "WARN") {
		t.Errorf("expected a WARN about the unparseable Link header, got log:\n%s", log.String())
	}
}

// TestFirstLineStripsControlChars pins the CWE-117 (log/terminal injection)
// fix: s is a registry's raw HTTP error body, attacker-controlled — a bare
// '\r' (no '\n', so the old '\n'-only split never isolated it) would
// overwrite the terminal line it's printed on when tailed, and an embedded
// ANSI escape sequence could do worse. Both must be stripped, and the real
// message content must survive.
func TestFirstLineStripsControlChars(t *testing.T) {
	in := "real message\r\x1b[31mFAKE ERROR\x1b[0m"
	got := firstLine(in)
	for _, bad := range []string{"\r", "\x1b"} {
		if strings.Contains(got, bad) {
			t.Errorf("firstLine(%q) = %q, still contains control byte %q", in, got, bad)
		}
	}
	if !strings.Contains(got, "real message") {
		t.Errorf("firstLine(%q) = %q, lost the real content", in, got)
	}
}

// TestFetchCatalogReposBoundsPageSize pins the CWE-400 fix: a page body
// bigger than maxCatalogPageBytes must not be decoded whole. Padding a
// single JSON string value past the limit means LimitReader truncates it
// mid-string, so Decode fails cleanly (truncated JSON) instead of the
// decoder allocating an oversized string — proving the limit is actually
// wired into the decode call, not just declared.
func TestFetchCatalogReposBoundsPageSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		huge := `{"repositories":["` + strings.Repeat("a", maxCatalogPageBytes+1024) + `"]}`
		w.Write([]byte(huge))
	}))
	defer srv.Close()

	var log bytes.Buffer
	repos := fetchCatalogRepos(strings.TrimPrefix(srv.URL, "http://"), &log)
	if repos != nil {
		t.Errorf("expected nil repos for a page body over maxCatalogPageBytes, got %d entries", len(repos))
	}
	if !strings.Contains(log.String(), "WARN") || !strings.Contains(log.String(), "could not parse") {
		t.Errorf("expected a WARN about the unparseable (truncated) catalog response, got log:\n%s", log.String())
	}
}

func TestManifestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, manifestName)
	want := Manifest{
		K8sVersion: "1.34.3", OS: "ubuntu", CNI: "calico", CalicoVer: "v3.30.5",
		AptPackages: []string{"socat", "conntrack"}, ImageCount: 18, CreatedWith: "ckpctl test",
	}
	if err := writeManifest(path, want); err != nil {
		t.Fatalf("writeManifest: %v", err)
	}
	got, err := readManifest(path)
	if err != nil {
		t.Fatalf("readManifest: %v", err)
	}
	if got.K8sVersion != want.K8sVersion || got.OS != want.OS || got.CNI != want.CNI ||
		got.CalicoVer != want.CalicoVer || got.ImageCount != want.ImageCount ||
		len(got.AptPackages) != 2 || got.AptPackages[1] != "conntrack" {
		t.Errorf("round-trip mismatch:\n got %+v\nwant %+v", *got, want)
	}
}

func TestReadManifestMissing(t *testing.T) {
	if _, err := readManifest(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Error("expected an error reading a missing manifest")
	}
}

// TestStageScriptPushesBundledCharts proves the single-tarball flow: `bundle
// install`'s stage script helm-pushes any carried add-on charts to the local
// registry (so one ckp-all.tgz seeds CKP + add-on charts, no separate load).
func TestStageScriptPushesBundledCharts(t *testing.T) {
	s := stageScript("/root/ckp-bundle", "/root/ckp-bundle/registry-data", "/root/ckp-bundle/pkgs", 5000, 8080)
	for _, want := range []string{
		"'/root/ckp-bundle'/charts/*.tgz",
		"push",
		"oci://localhost:5000/charts",
		"--plain-http",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("stageScript missing %q for the bundled-charts push:\n%s", want, s)
		}
	}
}

// stage must NOT unconditionally overwrite /usr/local/bin/ckpctl — a newer
// on-disk hotfix binary must be kept (bundle install once reverted a v1.3.5
// hotfix to the bundle's v1.3.4). Assert the version-compare guard is present
// and that there is no blind `install ... /usr/local/bin/ckpctl` left.
func TestStageScriptDoesNotDowngradeCkpctl(t *testing.T) {
	s := stageScript("/root/ckp-bundle", "/root/ckp-bundle/registry-data", "/root/ckp-bundle/pkgs", 5000, 8080)
	for _, want := range []string{
		"CURC='/usr/local/bin/ckpctl'",
		"sort -V",
		"not downgrading",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("stageScript missing no-downgrade guard %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "install -m 0755 '/root/ckp-bundle/ckpctl' /usr/local/bin/ckpctl") {
		t.Errorf("stageScript still unconditionally overwrites ckpctl (would downgrade a hotfix):\n%s", s)
	}
}

// TestStageScriptInstallsVeleroIfPresent pins that velero installs the same
// soft-no-op way helm does (--with-velero bundles carry it; other bundles
// don't, and stageScript must not fail/complain when it's absent).
func TestStageScriptInstallsVeleroIfPresent(t *testing.T) {
	s := stageScript("/root/ckp-bundle", "/root/ckp-bundle/registry-data", "/root/ckp-bundle/pkgs", 5000, 8080)
	if !strings.Contains(s, "[ -f '/root/ckp-bundle'/velero ] && install -m 0755 '/root/ckp-bundle'/velero /usr/local/bin/velero || true") {
		t.Errorf("stageScript missing the soft-no-op velero install line:\n%s", s)
	}
}

func TestDefaultPackages(t *testing.T) {
	has := func(ss []string, want string) bool {
		for _, s := range ss {
			if s == want {
				return true
			}
		}
		return false
	}
	// iptables is a hard kubelet dependency and must be gathered for both OS families
	// (it's missing on minimal cloud images); conntrack(-tools)+socat cover kubeadm preflight.
	ub := defaultPackages(model.OSUbuntu)
	if !has(ub, "socat") || !has(ub, "conntrack") || !has(ub, "iptables") {
		t.Errorf("ubuntu defaults = %v, want socat+conntrack+iptables", ub)
	}
	rh := defaultPackages(model.OSRHEL)
	if !has(rh, "socat") || !has(rh, "conntrack-tools") || !has(rh, "iptables") {
		t.Errorf("rhel defaults = %v, want socat+conntrack-tools+iptables", rh)
	}
}

func TestHumanSize(t *testing.T) {
	cases := map[int64]string{512: "512B", 2048: "2.0KB", 5 * 1024 * 1024: "5.0MB"}
	for n, want := range cases {
		if got := humanSize(n); got != want {
			t.Errorf("humanSize(%d) = %q, want %q", n, got, want)
		}
	}
}

// A full CKP bundle records its image total in ImageCount and leaves Images for
// a delta's extra refs — reporting len(Images) claimed "0 image(s)" right after
// a dark-site load that had just merged 22 images.
func TestManifestLoadedImages(t *testing.T) {
	ckp := Manifest{K8sVersion: "1.35.6", ImageCount: 22}
	if got := ckp.LoadedImages(); got != 22 {
		t.Errorf("CKP bundle LoadedImages() = %d, want 22", got)
	}
	delta := Manifest{Kind: "delta", Images: []string{"a:1", "b:2"}}
	if got := delta.LoadedImages(); got != 2 {
		t.Errorf("delta LoadedImages() = %d, want 2", got)
	}
	if got := (Manifest{}).LoadedImages(); got != 0 {
		t.Errorf("empty LoadedImages() = %d, want 0", got)
	}
}

// The do-not-downgrade guard is shell, so exercise it as shell: two stub
// "ckpctl" binaries printing real version strings, run the emitted block, and
// assert which one ends up installed. The regression it pins: two builds off
// the SAME tag ("v1.3.6-1-g..." vs "v1.3.6-13-g...") compared equal under the
// old MAJOR.MINOR.PATCH-only match, so `bundle install` silently reverted a
// field hotfix — live, that removed a command the operator had just been told
// to run.
func TestCkpctlInstallBlockKeepsNewer(t *testing.T) {
	stub := func(dir, name, version string) string {
		p := filepath.Join(dir, name)
		body := "#!/bin/sh\necho \"ckpctl " + version + " (commit x, built y)\"\n"
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	run := func(t *testing.T, bundleVer, diskVer string) string {
		t.Helper()
		dir := t.TempDir()
		newC := stub(dir, "bundle-ckpctl", bundleVer)
		curC := stub(dir, "installed-ckpctl", diskVer)
		out, err := exec.Command("sh", "-c", ckpctlInstallBlock(newC, curC)).CombinedOutput()
		if err != nil {
			t.Fatalf("install block failed: %v\n%s", err, out)
		}
		return string(out)
	}

	// same tag, on-disk built later (a hotfix): must be KEPT.
	if got := run(t, "v1.3.6-1-g3db879d", "v1.3.6-13-ga9c7743"); !strings.Contains(got, "keeping on-disk") {
		t.Errorf("same-tag hotfix was overwritten:\n%s", got)
	}
	// bundle genuinely newer: install it.
	if got := run(t, "v1.4.0", "v1.3.6-13-ga9c7743"); !strings.Contains(got, "installed the bundle's") {
		t.Errorf("newer bundle binary not installed:\n%s", got)
	}
	// unstamped dev on disk: the released bundle binary wins.
	if got := run(t, "v1.3.6", "dev"); !strings.Contains(got, "installed the bundle's") {
		t.Errorf("dev build should not beat a released bundle:\n%s", got)
	}
	// identical versions: install (no-op either way) and say so.
	if got := run(t, "v1.3.6", "v1.3.6"); !strings.Contains(got, "installed the bundle's") {
		t.Errorf("identical versions should just install:\n%s", got)
	}
}

// The offline bundle is the ONLY way an airgapped node can get openssl, and the
// CIS kubelet-serving approver refuses to approve anything without it.
func TestBundleCarriesOpenSSL(t *testing.T) {
	for _, tc := range []struct{ name, os string }{
		{"ubuntu", model.OSUbuntu},
		{"rhel", model.OSRHEL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkgs := defaultPackages(tc.os)
			for _, p := range pkgs {
				if p == "openssl" {
					return
				}
			}
			t.Errorf("%s bundle defaults = %v, and carry no openssl — an airgapped CIS "+
				"cluster cannot validate kubelet serving requests", tc.name, pkgs)
		})
	}
}

// The README's worked RHEL/Rocky bundle command passes --apt-packages
// explicitly, and an explicit list REPLACES defaultPackages rather than adding
// to it. So an operator copying that command produced a bundle with no openssl,
// and every CIS kubelet-certificate approval on that cluster failed closed —
// documenting the default was not enough (Copilot review).
//
// Reads the real README and the real defaults, so it breaks if either moves.
func TestTheDocumentedExplicitPackageListCarriesOpenSSL(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Skipf("README not readable from here: %v", err)
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "--apt-packages ") && strings.Contains(l, ",") {
			lines = append(lines, strings.TrimSpace(l))
		}
	}
	if len(lines) == 0 {
		t.Fatal("no explicit --apt-packages example found in the README; if the example was " +
			"removed, remove this test with it")
	}
	for _, l := range lines {
		if !strings.Contains(l, "openssl") {
			t.Errorf("this documented --apt-packages list replaces the defaults and drops "+
				"openssl, so a bundle built from it cannot approve kubelet certificates:\n  %s", l)
		}
	}
}
