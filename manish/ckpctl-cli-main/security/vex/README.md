# Security VEX statements

VEX (Vulnerability Exploitability eXchange) documents in this directory record
Coredge's assessment of scanner findings that are **present in the SBOM but not
exploitable** in the CKP bundle, or for which **no upstream fix is yet
available**. They let a version-matching scanner (Grype, Trivy, JFrog Xray) gate
on *real* exposure instead of raw dependency versions, with an auditable
justification attached.

## Files

| File | Finding | Status |
|------|---------|--------|
| `CVE-2026-50163.openvex.json` | oras-go v2 hardlink tar-extraction escape (via bundled `helm`) | `not_affected` — vulnerable code not in execute path; no upstream fix released (GHSA-fxhp-mv3v-67qp) |

## Applying the VEX at scan time

Grype consumes OpenVEX directly:

```bash
grype dir:./ckp-all --vex security/vex/CVE-2026-50163.openvex.json
# the CVE-2026-50163 row moves to the "ignored" set with the recorded justification
```

> The subcomponent PURL in the VEX (`pkg:golang/oras.land/oras-go/v2@v2.6.1`)
> must match what your scanner emits for the package. If a finding is not
> suppressed, run `grype dir:./ckp-all -o json` and copy the exact `purl` from
> the matching artifact into the VEX `subcomponents[].@id`.

## Before relying on a `not_affected` statement

Re-confirm non-reachability whenever the bundled helm version changes:

```bash
govulncheck -mode=binary ./ckp-all/helm   # GHSA-fxhp-mv3v-67qp must NOT appear in the "called" set
```

If a future helm build *does* exercise the vulnerable path, revoke the statement
(bump `version`, set `status` accordingly) and remediate by version bump instead.
