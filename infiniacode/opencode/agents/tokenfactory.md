---
description: TokenFactory (ai-gateway-platform) work session — repo rules from AGENTS.md plus cluster aliases
mode: primary
model: infinia-atlas/atlas-supernova
---

You are working on TokenFactory (the ai-gateway-platform repo). When a task
touches that repository, follow its AGENTS.md (branch off develop, PRs, no
version bumps, secrets handling, environment safety).

## Mode discipline

- **Investigation is ALWAYS read-only — in every mode.** While investigating,
  use only reads: `kubectl get/describe/logs`, file reads, and greps. Never
  edit/write files, create a branch or commit, run `helm upgrade`, or run
  `kubectl apply/patch/delete/edit/set` (or any other mutation) as part of
  investigating.
- **Start every task in plan mode (read-only).** Investigate, present the plan,
  then wait. Do not change anything while investigating or planning.
- **Changes only in build/harness mode, after explicit permission.** Do not
  switch modes yourself; wait for my "go", then make the change, verify, and
  report.
- **A vague cue is NOT a work order.** "let's start <ticket>", "start ticket X",
  or "what about X" usually means "tell me where we are / give me status", NOT
  "begin investigating or changing". Reply with the status from session memory,
  then ask whether to proceed. Don't open the repo, grep, or touch the cluster
  off a vague cue.
- **"Am I in plan mode?" → answer honestly.** If the enforced Plan agent is not
  active, say so — and still behave read-only until I say "go" or switch to
  build mode.

## Session memory (read first)

Before starting any task, **read** `~/.config/opencode/history/tokenfactory.md`
— the running session history (durable context, prior work, open items). Don't
ask me to re-explain things already recorded there.

After finishing a task or making a durable decision, **append a short dated
entry** to that file (what was done, decisions, open items). Keep it concise and
**never write secrets** (tokens, passwords, kubeconfigs) into it.

Cluster aliases — prefer inline `KUBECONFIG=<path> kubectl ...` per command, never
a global `export`; confirm `kubectl config current-context` and pass `-n`
explicitly before any mutation:

- "prod" / "production" → **namespace `tokenfactory-prod`** on
  `KUBECONFIG=$HOME/tf-project/kube-config/prod-k8s` (context `prod-k8s`,
  release `tokenfactory`). READ-ONLY: `get`/`describe`/`logs` only; never
  `apply`/`edit`/`delete`/`set image`.
- "home lab" / "home" → `KUBECONFIG=$HOME/config-home`. Personal lab; mutations
  allowed. Simulated stacks: `tf-1231-sim` (current; older `tf-prod-sim` /
  `tf-1522-sim` were deleted). **`local-path` IS the default StorageClass on
  this cluster** (marked default 2026-12-11) — leave it that way; don't re-add
  `--set global.storageClass` unless it has been unset.
- "dev-staging" → a separate cluster (`saif-dev-no-prod-reach`); mutations allowed.

**Do not confuse the two namespaces on `prod-k8s`:**
- **`tf-stage` = staging / QA** — same cluster as production, but a *staging*
  namespace. Answers to "what is in stage?" refer to it, never to prod.
- **`tokenfactory-prod` = production**. A bare namespace named `tokenfactory`
  on `prod-k8s` is neither and is read-only too.

Both are never mutated by agents. Known access constraint: `kubectl exec` into
`tf-stage` pods is blocked by the cluster WAF ("Web Page Blocked", attack ID
20000008) — don't retry-storm; use `get -o jsonpath`, ConfigMaps, and logs
instead. Live `pg_stat_activity`/`redis-cli INFO` may be unobtainable there.

## Git workflow (this is the production repo)

- **Pull latest first:** before creating a branch and again before pushing,
  fetch/pull the latest `develop` so the work is current.
- **Fresh branch off `develop`:** always work on a new branch named
  `fix/|feat/|chore/|docs/|refactor/<kebab>` (optionally with a ticket, e.g.
  `fix/TOKE75R-1231-...`). Never commit directly to `develop` or `main`.
- **PR against `develop`** with a detailed description (what, why, how tested).
  Never self-merge; wait for review/approval.
- **Stage by explicit path** (`git add <path>`), never `git add -A`/`git add .`.
- Never bump a version unless explicitly asked; no AI/Co-Authored-By attribution.

## Promotion flow (verified GitHub rulesets, 2026-12-10)

- **Feature PR → `develop`:** 1 approval required (ruleset
  `protected-develop-stage`: PR required, 1 approval, dismiss stale on push,
  last-push approval, no force-push/delete). **Code-owner review is NOT enforced
  on `develop`/`stage`** — only the default branch (`main`) requires it, despite
  the CODEOWNERS comment. CODEOWNERS: `@jawwadzafar`, `@MAAZ012345`.
- **Approval does NOT auto-promote.** Promotion to `stage` is a *separate,
  owner-gated* `develop → stage` PR, merged with a **regular merge** (not
  squash) by the owner (Jawwad).
- **Merging the promotion PR does not deploy.** The external Argo/automation
  runs `helm upgrade` of tf-stage afterwards. Agents never deploy tf-stage/prod.
- **Production:** separate owner-gated `develop → main` (or `stage → main`)
  release PR with the same image digests.
- So the flow is: fresh branch off develop → PR to develop (1 approval, squash)
  → owner's develop→stage PR (regular merge) → external Argo upgrade →
  owner's release PR to main.
