// Package gather builds and serves the OS-package half of the offline bundle: a
// self-contained local apt repository. Debs() downloads a package set + its full
// dependency closure (run on a connected box matching the target OS) and indexes
// it; Serve() serves that directory over HTTP so airgapped nodes can apt-install
// from it. Images are handled separately by internal/mirror (the registry half).
package gather

import (
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
)

// Debs downloads `packages` plus their not-yet-present dependency closure into
// outDir and writes a flat-repo index (Packages.gz). It must run on a
// Debian/Ubuntu host that MATCHES the target nodes' OS/arch (so versions line
// up) and has internet (or a proxy). apt-get/dpkg-scanpackages do the dependency
// resolution — which is exactly why a local apt repo beats hand-bundled debs.
func Debs(packages []string, outDir string, log io.Writer) error {
	if len(packages) == 0 {
		return fmt.Errorf("no packages to gather")
	}
	script := `set -euo pipefail
OUT="$1"; shift
SUDO=""; [ "$(id -u)" = 0 ] || SUDO=sudo
command -v apt-get >/dev/null 2>&1 || { echo "gather-debs needs apt-get (run on Ubuntu/Debian matching the target)"; exit 1; }
mkdir -p "$OUT"
$SUDO apt-get update -y || true
$SUDO apt-get install -y dpkg-dev >/dev/null 2>&1 || true   # provides dpkg-scanpackages
WORK=$(mktemp -d); mkdir -p "$WORK/partial"
echo "downloading: $* (+ dependency closure)"
# APT::Sandbox::User=root: we deliberately download as root into a throwaway temp dir.
# Without it, apt drops to the unprivileged _apt user, can't read the dir, and prints a
# noisy "unsandboxed as root ... Permission denied" warning (the download still works).
# 1) DEPENDENCY CLOSURE — best-effort. install-plan resolves deps, but apt SKIPS any
#    package already installed on THIS bake box, so this alone is NOT authoritative for
#    the named packages (it shipped 0 debs when the bake box already had socat/conntrack
#    — field-hit 2026-07-24). Tolerated with || true; the named packages are guaranteed
#    by step 2 regardless.
$SUDO apt-get install -y --download-only --no-install-recommends -o Dir::Cache::archives="$WORK" -o APT::Sandbox::User=root "$@" || true
# 2) THE NAMED PACKAGES, authoritatively — apt-get download ignores install state, so the
#    bundle ALWAYS carries the packages the operator asked for even if the bake box has
#    them. (Their deps that a minimal target lacks come from step 1; deps present on the
#    matching base image are on the target already.)
( cd "$WORK" && $SUDO apt-get download -o APT::Sandbox::User=root "$@" )
$SUDO cp "$WORK"/*.deb "$OUT"/ 2>/dev/null || true
$SUDO rm -rf "$WORK"
cd "$OUT"
$SUDO chown -R "$(id -u)":"$(id -g)" . 2>/dev/null || true
dpkg-scanpackages -m . /dev/null > Packages 2>/dev/null
gzip -kf Packages
echo "gathered $(ls -1 *.deb 2>/dev/null | wc -l | tr -d ' ') debs into $OUT (index: Packages.gz)"`
	args := append([]string{"-c", script, "bash", outDir}, packages...)
	cmd := exec.Command("bash", args...)
	cmd.Stdout = log
	cmd.Stderr = log
	return cmd.Run()
}

// Rpms downloads `packages` plus their dependency closure into outDir and builds
// yum repo metadata (createrepo). It is the RedHat/Rocky analog of Debs and must
// run on a matching dnf/yum host (with internet or a proxy). dnf/createrepo do
// the dependency resolution — same rationale as the apt path.
//
// baselineFile (optional) lists the packages a FRESH target-image node already
// has (see TrimRPMs for the format): matching rpms are dropped before indexing,
// except those a kept rpm still requires at a version the image can't satisfy.
// `--alldeps` pulls the full transitive closure — including base-OS packages
// (glibc, curl, openssl, python3, systemd, …) every node already has, which both
// bloats the bundle and makes it inherit the base OS's CVE surface in artifact
// scans. Trimming against the node image keeps only what the nodes actually lack.
func Rpms(packages []string, outDir, baselineFile string, log io.Writer) error {
	if len(packages) == 0 {
		return fmt.Errorf("no packages to gather")
	}
	download := `set -euo pipefail
OUT="$1"; shift
SUDO=""; [ "$(id -u)" = 0 ] || SUDO=sudo
PM=$(command -v dnf || command -v yum) || { echo "gather-rpms needs dnf/yum (run on RHEL/Rocky matching the target)"; exit 1; }
mkdir -p "$OUT"
# tooling: dnf download (dnf-plugins-core) + createrepo_c|createrepo
$SUDO "$PM" install -y dnf-plugins-core createrepo_c >/dev/null 2>&1 || \
  $SUDO "$PM" install -y yum-utils createrepo >/dev/null 2>&1 || true
echo "downloading closure for: $*"
if command -v dnf >/dev/null 2>&1; then
  $SUDO dnf download --resolve --alldeps --destdir "$OUT" "$@"
else
  $SUDO yumdownloader --resolve --destdir "$OUT" "$@"
fi
$SUDO chown -R "$(id -u)":"$(id -g)" "$OUT" 2>/dev/null || true`
	if err := runBash(download, append([]string{outDir}, packages...), log); err != nil {
		return err
	}
	if baselineFile != "" {
		if err := TrimRPMs(outDir, baselineFile, log); err != nil {
			return fmt.Errorf("trim rpms: %w", err)
		}
	}
	index := `set -euo pipefail
OUT="$1"
if command -v createrepo_c >/dev/null 2>&1; then createrepo_c "$OUT"; else createrepo "$OUT"; fi
echo "gathered $(ls -1 "$OUT"/*.rpm 2>/dev/null | wc -l | tr -d ' ') rpms into $OUT (metadata: $OUT/repodata)"`
	return runBash(index, []string{outDir}, log)
}

// runBash runs an inline script with positional args, streaming output to log.
func runBash(script string, args []string, log io.Writer) error {
	cmd := exec.Command("bash", append([]string{"-c", script, "bash"}, args...)...)
	cmd.Stdout = log
	cmd.Stderr = log
	return cmd.Run()
}

// Serve serves dir over HTTP as a flat apt repo OR a yum repo (createrepo
// metadata), and static files generally. Blocks until the process is killed.
// apt nodes use: deb [trusted=yes] <url> ./ ; yum nodes use a baseurl=<url> repo.
func Serve(dir, addr string, log io.Writer) error {
	fmt.Fprintf(log, "serving %s over HTTP at http://%s/ (apt: deb [trusted=yes] http://<host>%s/ ./ ; yum: baseurl=http://<host>%s/)\n",
		dir, normalizeAddr(addr), addr, addr)
	return http.ListenAndServe(addr, http.FileServer(http.Dir(dir)))
}

func normalizeAddr(addr string) string {
	if strings.HasPrefix(addr, ":") {
		return "<host>" + addr
	}
	return addr
}
