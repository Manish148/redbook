# Vendored third-party binaries — `registry` and `helm`

A ckpctl bundle carries **three** executables. Two of them are third-party and are the only
things in the bundle that ckpctl itself produces at bake time:

| Binary     | What it is                                   | Where it comes from |
|------------|----------------------------------------------|---------------------|
| `ckpctl`   | this tool                                    | built from this repo; `go.mod` has **zero** third-party `require`s (stdlib-only), so it carries no vendored-module CVEs of its own. |
| `registry` | the OCI image registry served on the installer node (`registry serve …`) — the airgap image store | **distribution/distribution** (the CNCF Distribution project). |
| `helm`     | the Helm CLI run on the bootstrap master to install charts (CNI + add-ons) and `helm push` charts to the local registry | **helm/helm**. |

> The container **runtime** `containerd` that runs pods on the nodes is **not** here — it ships in
> the CKP **byoh bundle**. When a scanner reports `github.com/containerd/containerd` against `helm`,
> that is the containerd **Go library** helm compiles in for OCI push/pull, not the node runtime.

## Why we build them from source

By default `ckpctl bundle create` **downloads the official upstream release binaries**
(`registry_<v>_linux_<arch>.tar.gz` from the Distribution GitHub release; `helm-<v>-linux-<arch>.tar.gz`
from `get.helm.sh`). Those official binaries are compiled by their maintainers against Go-module and
Go-toolchain versions that later had CVEs disclosed. A vulnerability scanner (grype, JFrog Xray SCA)
reads the module list + Go toolchain baked into the binary and flags them — regardless of the app
version. Picking "the newest release" does **not** clear them: the CVEs are newer than the releases,
and no upstream release rebuilt against the fixes exists yet.

So to ship a **scan-clean** binary on our own timeline, we rebuild both from source with the vulnerable
modules bumped to their fixed versions and a patched Go toolchain, then have the bake carry those
instead of downloading. This only cleans **the binaries we produce** — the container **images** in the
bundle (rook, ceph, kubevirt, kube-ovn, prometheus, …) carry their own upstream CVEs that are the image
maintainers' to fix; a full image scan is a separate, upstream-tracked concern.

## Pinned inputs (as of 2026-07-09)

Kept in lock-step with [`hack/build-vendored-binaries.sh`](../hack/build-vendored-binaries.sh) — the
single source of truth for the build. Update **both** together.

**Go toolchain:** `go1.26.5` — clears the Go `stdlib` CVEs (incl. `GO-2026-5037/5038/5039` from 1.26.4,
plus **CVE-2026-39822** `os.Root` symlink traversal and **CVE-2026-42505** ECH PSK disclosure, both fixed in
1.26.5). Applies to all three binaries (registry, helm, and ckpctl via its `go.mod` directive).

**registry — distribution/distribution `v3.1.1`** (commit `47a38cf`), main pkg `./cmd/registry`:

| Module | Official (vuln) | Rebuilt (fixed) | Note |
|---|---|---|---|
| `golang.org/x/crypto` | v0.49.0 | **v0.52.0** | 26 findings |
| `golang.org/x/net`    | v0.52.0 | **v0.55.0** | 8 findings |
| `golang.org/x/sys`    | v0.42.0 | **v0.45.0** | required by x/crypto 0.52.0 / x/net 0.55.0 |
| Go stdlib             | go1.25.9 | **go1.26.5** | 11 findings + CVE-2026-39822/42505 |

→ clears all 46 registry findings.

**helm — helm/helm `v3.21.2`** (commit `8e3321f`), main pkg `./cmd/helm`:

| Module | Official (vuln) | Rebuilt (fixed) | Note |
|---|---|---|---|
| `github.com/containerd/containerd` | v1.7.32 | **v1.7.33** | 2 findings (the OCI Go library, not the runtime) |
| `oras.land/oras-go/v2` | v2.6.1 | **v2.6.2** | `GHSA-fxhp-mv3v-67qp` / **CVE-2026-50163** — fixed upstream in v2.6.2 (released 2026-07-10, one day after this doc's first pin). Note: the vulnerable package (`content/file`, hardlink extraction) was never linked into the helm binary (helm only uses `registry/remote` + `content/memory`; verify with the `strings` check below) — the bump clears the module-level SCA flag rather than a reachable code path. |

→ clears all of helm's findings.

**Verifying what's actually in the shipped helm binary** (what a symbol-level tool sees, vs a
module-level SCA scanner):

```bash
govulncheck -mode=binary helm-linux-amd64          # symbol-level: reports only code present
go version -m helm-linux-amd64                      # module pins baked into the binary
strings helm-linux-amd64 | grep -c 'oras-go/v2@[^/]*/content/file/'   # 0 = vulnerable pkg not compiled in
```

### CVE-2026-50163 (oras-go v2) — was residual, now fixed at v2.6.2

- **What:** oras-go's tar extraction resolves a hardlink entry's relative `Linkname` against the process
  CWD (via `os.Link()`) instead of the extraction base dir → a **maliciously crafted OCI artifact** can
  create a hardlink that escapes the extract directory (path traversal). High, CVSS 7.1.
- **Fixed upstream in v2.6.2 (2026-07-10).** We now bump `oras.land/oras-go/v2@v2.6.2` in
  `hack/build-vendored-binaries.sh`, so every helm rebuilt from source vendors the fixed module and the
  bundle's binary scan clears this finding. **Earlier this doc (v1 of the VEX) said "no released v2 fix
  exists"; that was accurate only through 2026-07-09** — v2.6.2 landed the next day. Bakes that download the
  *official* helm binary instead of rebuilding still carry v2.6.1 until an upstream helm release vendors
  v2.6.2; those remain **not_affected** by the reachability analysis below.
- **Not reachable regardless of version:** the vulnerable package (`content/file`, the hardlink extractor)
  is not linked into the helm binary at all — helm uses oras-go only as an OCI registry client
  (`registry/remote` + `content/memory`), and chart tarballs are unpacked by helm's own loader. Confirm on
  the shipped binary: `strings helm-linux-amd64 | grep -c 'oras-go/v2@[^/]*/content/file/'` returns 0, and
  `govulncheck -mode=binary` reports no reachable oras-go symbols. The bump clears the module-level SCA flag,
  not a live code path.
- **Exploitability here is low** even before the fix: it triggers only when helm extracts an *untrusted* OCI
  artifact. In this flow helm only pushes/pulls the charts WE baked into OUR OWN local registry, run
  transiently on the installer inside an airgapped network — no attacker-supplied artifacts.

**Net result:** the bundle's binary scan goes from 49 → **0** (both containerd findings rebuilt out at
v1.7.33 and oras-go at v2.6.2), and `ckpctl` stays at 0.

## How to build

```
hack/build-vendored-binaries.sh amd64      # or: arm64 | all
# → dist/vendor-bin/registry-linux-amd64
# → dist/vendor-bin/helm-linux-amd64
```

The script clones each project at its pinned tag, applies the module bumps, `go mod tidy`, builds
static (`CGO_ENABLED=0`) with `GOTOOLCHAIN=go1.26.5`, and prints `go version -m` so you can eyeball the
fixed module versions.

## How the bake carries them (every future bundle)

`ckpctl bundle create` resolves each binary as **explicit flag → PATH → download**. Always pass the
flags so the from-source builds are carried and there is no reliance on PATH (hidden state):

```
ckpctl bundle create --os rhel --k8s-version <v> --cni kubeovn \
  --charts <...> --images <...> --apt-packages <...> \
  --registry-bin dist/vendor-bin/registry-linux-amd64 \
  --helm-bin     dist/vendor-bin/helm-linux-amd64 \
  --bundle ckp-all.tgz
```

Without the flags the bake silently falls back to downloading the official (vulnerable) binaries — so
the flags are a required step of the documented bake procedure, not optional.

## Verifying a bundle is clean

```
tar -xzf ckp-all.tgz -C ckp-all-new
grype dir:./ckp-all-new           # expect only the 1 oras-go residual on `helm`
```

JFrog Xray SCA will report the same underlying module issues (different IDs — `CVE-…`/JFRA rather than
grype's `GO-…`/`GHSA-…`). Scanning the bundle's **container images** as images will surface additional
findings from the image contents themselves — those are upstream-image CVEs, out of scope for this doc.

One more scan-surface note: the bundle's **RPM repo** (`pkgs/`) dominates whole-bundle scan results if
it carries the full dependency closure — base-OS packages (curl, openssl, python3, glibc, …) whose
CVEs mostly have **no fix in the current RHEL minor** (fixes land in the next one, e.g. `el9_8`).
Those packages are already on every node; don't re-ship them. Bake with
`--pkg-baseline <rpm-qa-names-file>` (see the README's production-bake section) and the bundle scan
reduces to the binaries — i.e. the 1 oras-go residual above.

## A fourth, OPT-IN binary: `velero`

`bundle create --with-velero` carries the `velero` CLI binary (for `ckpctl velero` day-2
backup/restore commands offline — see the README) — resolved the same explicit flag → PATH →
download precedence as registry/helm above (`--velero-bin`), pinned at
`model.DefaultVeleroCLIVersion` (`internal/model/model.go`).

**Unlike registry/helm, this is NOT rebuilt from source and gets NO CVE-hardening pass** — it's
always the official `vmware-tanzu/velero` GitHub release binary, as-is. That's a deliberate scope
choice, not an oversight: `--with-velero` is opt-in (most bundles never carry it, unlike registry/
helm/ckpctl, which every bundle needs), so it hasn't been folded into the from-source rebuild this
doc otherwise documents. If a production bake needs a scan-clean `velero` too, treat it the same way
`hack/build-vendored-binaries.sh` already treats registry/helm: rebuild from the pinned tag with any
CVE-fixed module bumps, and pass the result via `--velero-bin`.
