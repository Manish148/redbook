# Code review instructions

This repository runs a lint gate in CI (`make check` — see `.golangci.yml`), and a
finding there fails the build. Anything that gate decides is settled. Your value is the
classes it cannot decide.

## The threshold

**Comment only if you can name the triggering input and the resulting panic, error, or
wrong output.** If you cannot describe what an operator would see go wrong, the comment
does not belong in a review — no matter how reasonable the suggestion is.

## Report these

- **Nil dereference**, especially on error paths: a function returns `(nil, err)` and the
  caller uses the first value anyway.
- **Shadowed variables** — an `err` re-declared with `:=` inside an `if`/`for`, leaving the
  outer one nil, so the function reports success after failing.
- **Unchecked errors** where the failure changes what the program does next.
- **Missing switch cases** for a new enum value.
- **Struct fields left zero** by a keyed composite literal, where zero is not a valid default.
- **Resource leaks**: an unclosed response body, file, or writer on any return path.
- **Goroutine leaks** and **data races**.
- **Context not propagated** to a call that should honour cancellation.
- **Logic that contradicts the doc comment above it.** The comment says one thing and the
  code does another — say which one you believe is wrong.
- **Security**: command injection, credentials reaching argv or a log, path traversal,
  TLS verification disabled.

## Do not report these

Each of these is already enforced by a linter that fails the build. **A surviving
instance is therefore deliberate, and a comment about it is noise.**

- **Error string wording or capitalisation.** Not "this message should start lowercase" or
  "reword this error" — `revive`'s error-strings rule enforces the lintable part, and the
  rest is the author's choice.
- **`%v` vs `%w` wrapping style.** Not "use %w here to wrap" — `errorlint` enforces it.
- **Naming.** Not "rename `cfg` to `config`" or "this receiver name is inconsistent" —
  `revive` enforces var-naming, receiver-naming and error-strings.
- **Typos or wording in comments and doc comments.** Not "typo: 'recieve'" or "this comment
  would read better as…" — `misspell` enforces spelling, and prose style is not review.
- **Formatting.** Not "add a blank line" or "align these" — `gofumpt` enforces it.
- **Anything else `.golangci.yml` enables.** CI fails on it; if it is still in the diff it
  passed the gate, and re-reporting it costs a review round for nothing.

## Also not useful here

- Suggestions to add a dependency. This module is **stdlib-only** by design — `go.mod` has
  no `require` block and must keep none.
- Restating what the code does without identifying a defect.
- Praise, summaries, or "consider" suggestions with no named failure.
