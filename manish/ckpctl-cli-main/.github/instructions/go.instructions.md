---
applyTo: "**/*.go"
---

# Go review scope

CI runs `make check`, which is `go build` + `go vet` + `golangci-lint run` +
`go test -race`, and **a lint finding fails the build**. The linters below are
enabled in `.golangci.yml` at the root of this repository.

Treat every class in this list as **already decided**. Code in a diff has passed
these, so an instance that remains is intentional — reporting it costs a review
round and changes nothing.

| Enabled linter | Class it settles |
|---|---|
| `errcheck` | Unchecked error returns, unchecked type assertions, `_ =` blanks |
| `govet` (with `shadow`, `nilness`) | Shadowed declarations; nil-pointer paths |
| `staticcheck` | The SA, ST and QF families (verified: ST1017 fires) |
| `ineffassign` | Assignments never read |
| `nilerr` | Returning nil when err is non-nil |
| `errorlint` | `%v` where `%w` belongs; `==` instead of `errors.Is` |
| `bodyclose` | Unclosed HTTP response bodies |
| `exhaustive` | Switch over an enum missing a case |
| `exhaustruct_v5` | Zero-valued fields, on types marked `//exhaustruct:enforce` |
| `contextcheck` | A function that should take the caller's context and does not |
| `misspell` | Spelling in comments and strings |
| `revive` | var-naming, receiver-naming, error-strings, error-return, indent-error-flow |
| `gofumpt` | Formatting (stricter superset of gofmt) |

## What this leaves for a reviewer

The compiler catches arity and type errors; the list above catches the mechanical
classes. What is left — and what a review is for here — is whether the code is
**correct for its inputs**:

- an error path that returns a value the caller then dereferences
- a `defer` placed before the error check, or inside a loop
- a type assertion without comma-ok on a value that can be another type
- a write to a nil map, or a slice index that can exceed its bounds
- a typed nil stored in an interface, so `!= nil` is true when it should not be
- a changed function signature, struct, or enum whose **other call sites** were
  not updated — these live outside the diff, so look for them in the whole repo
- behaviour that contradicts the doc comment directly above it

## Repository constraints

- **Stdlib only.** `go.mod` has no `require` block. Never suggest a dependency.
- The binary ships airgapped and static (`CGO_ENABLED=0`); nothing may assume
  network access at run time.
