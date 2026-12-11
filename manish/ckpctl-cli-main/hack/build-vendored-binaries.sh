#!/usr/bin/env bash
#
# build-vendored-binaries.sh — reproducibly build the two third-party binaries
# ckpctl carries in a bundle (the `registry` and `helm`) FROM SOURCE, with their
# vulnerable Go modules bumped to fixed versions and compiled with a patched Go
# toolchain. See docs/vendored-binaries.md for the full rationale + provenance.
#
# WHY: `bundle create` otherwise downloads the official upstream release binaries
# (distribution `registry` + `helm`). Those official binaries are compiled by their
# maintainers against Go-module + Go-toolchain versions that later had CVEs disclosed
# (grype/JFrog Xray flag them). Choosing "the latest release" does not help — no newer
# official release rebuilt against the fixes exists yet. Rebuilding from source with the
# fixed modules is the only way to ship a scan-clean binary on our own timeline.
#
# The bake then carries these instead of downloading:
#   ckpctl bundle create ... --registry-bin dist/vendor-bin/registry-linux-amd64 \
#                            --helm-bin     dist/vendor-bin/helm-linux-amd64
#
# Requirements: git, and a Go toolchain able to fetch go${GO_TOOLCHAIN} (Go's
# toolchain manager downloads it automatically). Network access (clone + go mod).
#
# Usage:  hack/build-vendored-binaries.sh [amd64|arm64|all]   (default: amd64)

set -euo pipefail

# ---- pinned inputs (keep in lock-step with docs/vendored-binaries.md) -----------
GO_TOOLCHAIN="go1.26.5"          # patched stdlib (clears go1.25.9 CVEs + CVE-2026-39822/42505, fixed in 1.26.5)

REG_REPO="https://github.com/distribution/distribution.git"
REG_TAG="v3.1.1"
REG_COMMIT="47a38cfebe47cae05fc6239a0d42d8e1a271bd42"
REG_PKG="github.com/distribution/distribution/v3"
# module bumps (fixed versions). x/sys 0.45.0 because x/crypto 0.52.0 / x/net 0.55.0 require it.
REG_BUMPS=(golang.org/x/crypto@v0.52.0 golang.org/x/net@v0.55.0 golang.org/x/sys@v0.45.0)

HELM_REPO="https://github.com/helm/helm.git"
HELM_TAG="v3.21.2"
HELM_COMMIT="8e3321fada2261880bec8fc06d4d7df1a53c38d7"
# containerd (the Go LIBRARY helm compiles in for OCI push/pull — NOT a runtime).
# oras-go v2.6.2 (2026-07-10) fixes GHSA-fxhp-mv3v-67qp / CVE-2026-50163 (hardlink
# escape in content/file — a package helm doesn't even link, but the bump also
# clears the module-level SCA flag).
HELM_BUMPS=(github.com/containerd/containerd@v1.7.33 oras.land/oras-go/v2@v2.6.2)
# --------------------------------------------------------------------------------

ARCHES=(amd64)
case "${1:-amd64}" in
  amd64) ARCHES=(amd64) ;;
  arm64) ARCHES=(arm64) ;;
  all)   ARCHES=(amd64 arm64) ;;
  *) echo "usage: $0 [amd64|arm64|all]" >&2; exit 2 ;;
esac

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$REPO_ROOT/dist/vendor-bin"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"

export GOTOOLCHAIN="$GO_TOOLCHAIN"
export GOFLAGS=-mod=mod

echo ">> build area: $WORK"
echo ">> toolchain : $GO_TOOLCHAIN"

build_one() {  # $1=name $2=srcdir
  local name="$1" src="$2" a bin
  for a in "${ARCHES[@]}"; do
    bin="$OUT/${name}-linux-${a}"
    echo ">> building $name (linux/$a) -> $bin"
    ( cd "$src" && CGO_ENABLED=0 GOOS=linux GOARCH="$a" go build -trimpath \
        -ldflags "$LDFLAGS" -o "$bin" "$MAINPKG" )
    echo "   verify:"
    go version "$bin"
    go version -m "$bin" | grep -E "^\s+dep\s+(golang.org/x/(crypto|net|sys)|github.com/containerd/containerd|oras.land/oras-go)" || true
  done
}

echo; echo "==== registry (distribution $REG_TAG) ===="
git clone --depth 1 --branch "$REG_TAG" "$REG_REPO" "$WORK/registry-src" 2>/dev/null
( cd "$WORK/registry-src" && go get "${REG_BUMPS[@]}" && go mod tidy )
MAINPKG="./cmd/registry"
LDFLAGS="-s -w -X $REG_PKG/version.version=$REG_TAG -X $REG_PKG/version.revision=$REG_COMMIT -X $REG_PKG/version.mainpkg=$REG_PKG"
build_one registry "$WORK/registry-src"

echo; echo "==== helm ($HELM_TAG) ===="
git clone --depth 1 --branch "$HELM_TAG" "$HELM_REPO" "$WORK/helm-src" 2>/dev/null
( cd "$WORK/helm-src" && go get "${HELM_BUMPS[@]}" && go mod tidy )
MAINPKG="./cmd/helm"
LDFLAGS="-s -w -X helm.sh/helm/v3/internal/version.version=$HELM_TAG -X helm.sh/helm/v3/internal/version.metadata= -X helm.sh/helm/v3/internal/version.gitCommit=$HELM_COMMIT -X helm.sh/helm/v3/internal/version.gitTreeState=clean"
build_one helm "$WORK/helm-src"

echo; echo ">> done. Binaries in $OUT :"
ls -lh "$OUT"
echo ">> pass them to the bake:  --registry-bin $OUT/registry-linux-amd64  --helm-bin $OUT/helm-linux-amd64"
