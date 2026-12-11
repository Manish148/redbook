---
description: Find what Copilot would find, before pushing — every reported bug proven by a failing test
---

Run the full pre-review pass on the current branch. Work through the phases in order
and do not skip ahead: a later phase depends on the earlier one having actually run.

## Phase 1 — make the gate pass

Run `make check`. **Fix everything it reports before continuing.** Do not proceed with a
red gate: every later phase assumes the mechanical classes are already clean, and a
finding you report by hand that the gate would have caught anyway is wasted review.

If `make check` reports pre-existing issues on lines this branch did not touch, say so
and leave them: `.golangci.yml` compares against the base branch and should already
exclude them, and if it did not, that is itself worth reporting. `make check-all` is the
whole-repository view, including that backlog — it is not a gate, and fixing it is not
this branch's job.

## Phase 2 — trace the changed code

For every function touched by `git diff origin/main...HEAD`, walk its **error paths and
early returns** specifically, looking for:

- a `(nil, err)` return whose caller uses the first value anyway
- an `err` shadowed by `:=` inside an `if`/`for`, leaving the outer one nil
- a `defer` placed before the error check that would make it run on a nil handle,
  or a `defer` inside a loop that accumulates until the function returns
- a type assertion without comma-ok on a value that can hold another type
- a write to a map that can be nil, or a slice index that can exceed its bounds
- a typed nil stored in an interface, making `!= nil` true when it should not be
- an unclosed response body, file, or writer on any return path
- a goroutine with no exit path, or shared state written without synchronisation
- a context that should be propagated and is not

## Phase 3 — search the WHOLE repo, not the diff

This is the phase that catches what a diff-shaped review cannot. For every **changed
function signature, struct, or enum**, search the entire repository for:

- **call sites** that still pass the old arguments or ignore a newly returned error
- **keyed composite literals** of a changed struct, which now silently zero-value the
  new field
- **switches** over a changed enum that have no case for the new value

A finding here is worth more than anything in Phase 2, because nothing in the diff
shows it.

## Phase 4 — prove every suspicion with a failing test

**This phase is not optional and nothing is reported without passing through it.**

For each suspected bug, write a test that fails because of it, and run it:

    go test -race -run '<TestName>' ./path/to/pkg/

Then confirm the test goes **green** once the bug is fixed. A suspicion that cannot be
made to fail is not a finding — drop it and say you dropped it. This is the whole
difference between this command and a reviewer guessing.

## Phase 5 — check the change against its intent

Read the branch name, the commit messages and the PR description if one exists. Then ask
whether the diff does that, and only that:

- does anything here contradict the doc comment directly above it?
- is there a change nothing in the stated intent asked for?
- is a stated part of the intent missing from the diff?

## Phase 6 — coverage of the changed error paths

Run the tests with coverage and report which **changed lines on error paths** no test
executes. Error paths are where this codebase's real defects have lived; an untested one
is where the next will be.

## Output rules

Report, in order: proven bugs (each with its failing test), then uncovered error paths,
then intent mismatches.

**Never report any of these:**

- naming, of anything
- formatting or whitespace
- error-message or log-message wording
- comment or doc-comment wording, typos, or style
- anything `.golangci.yml` already enables — the gate blocks on those, so a surviving
  instance is deliberate

If you have nothing that survives Phase 4, say exactly that. "No findings" after a real
pass is a useful result; a list of suggestions is not.
