# internal/platform/trust — the CKP release verification anchor

`ckp-release.pub` is a byte-for-byte copy of `payload/trust/cosign.pub` from
`coredgeio/cloud-orbiter`, fetched 2026-08-24 (blob `949170e1`). It is the key a
released CKP payload is signed with, and the only thing ckpctl can compare a
payload's own embedded key against.

Copied rather than fetched at runtime on purpose: an airgapped installer has no
route to GitHub, and a verification anchor that can be swapped by whoever answers
the network is not an anchor.

## 🔴 Today this is cloud-orbiter's DEV placeholder, not a production key

Cloud Orbiter has not performed its signing ceremony. Their own
`payload/trust/README.md` records the state:

> **Current state: DEV key.** The committed key is a development stand-in whose
> private half was generated … and then **discarded** — nothing can sign with it,
> so release verification fails by design until the real key ceremony … replaces
> this file with the production public key.

So **no payload that can be built today matches this key**, and ckpctl warns on
every install. That is correct and expected, not a bug — see
`KNOWLEDGE/cloud-orbiter/feedback-for-co-team.md` item 7 for what is owed by whom.

## What ckpctl does with it is key pinning, NOT signature verification

`CheckTrustAnchor` compares public key bytes. Because this key is public, anyone
can copy it into an artifact of their own and match — so a match means "this
payload ships the release trust root, not a per-build dev key", and nothing about
who built it. That catches the realistic mistake (a dev payload reaching
production); it does not stop an attacker. Every message the package prints is
worded to claim only that much, and
`TestReportTrustNeverClaimsThePayloadIsSigned` fails if one ever claims more.

Integrity in transit is covered separately, and does not depend on a signature:
the payload reference must be digest-pinned and `internal/oci` checks the
manifest, every child manifest and every layer against its digest. The property
a signature would add is **provenance** — which private key stands behind that
digest.

**Owed:** verify the cosign signature against this anchor. It is blocked on the
ceremony, not on ckpctl's stdlib-only rule: cosign's default is ECDSA P-256 over
the simple-signing blob attached at the `sha256-<digest>.sig` tag, and
`crypto/ecdsa`, `crypto/x509` and `encoding/json` cover all of it. Until a
private key exists there is nothing to verify against — verifying against the
payload's own key would only re-prove the digest.

## Updating it after the ceremony

1. Confirm `payload/trust/cosign.pub` on `cloud-orbiter` `main` has actually
   changed (its last modification was the "Initial framework" commit).
2. Replace this file with the new contents, byte for byte.
3. Record the new date and blob sha above.
4. `go test ./internal/platform/` — `TestReleaseTrustAnchorIsTheDevPlaceholder`
   is expected to FAIL at that point. That is the signal to flip the default
   from warn to refuse, and to update the warning text that says the ceremony is
   outstanding.
5. Implement the signature check described above, and only then may the output
   say "signed" or "verified".
