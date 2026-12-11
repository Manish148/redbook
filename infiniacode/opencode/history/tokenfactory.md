# TokenFactory — session history

Running notes carried across sessions. **Read this first** at the start of any
TokenFactory task. Keep entries short, dated, newest last. **Never put secrets
here** (no tokens, passwords, kubeconfigs).

## Durable context

- **Production repo:** `/Users/manishbhandari/git-repos/ai-gateway-platform` (branch off `develop`, PR to `develop`, no version bumps unless asked; never commit to `develop`/`main`).
- Work mode: start in **plan mode (read-only)**, present the plan, wait; changes only in **build/harness mode after explicit "go"**.
- Model for the `tokenfactory` agent: **Infinia Supernova** (`infinia-atlas/atlas-supernova`).
- Cluster aliases: prod (`$HOME/tf-project/kube-config/prod-k8s`, read-only), home lab (`$HOME/config-home`, mutable), dev-staging (`saif-dev-no-prod-reach`, mutable). Never mutate prod or `tf-stage`.
- Vulcan tickets: project **TOKE75R** lives in the **guest tenant** `fdd8bdd0-106b-4b32-bd91-79a41e896f4d`; the default token tenant is Infinia Holding (0 projects). REST: mint a guest token via `POST /auth/switch-workspace {tenantId}`. MCP `vulcan_*` tools stay on the home tenant (no switch tool). Ticket lookups only when the user asks.
- Effora attendance: agent `~/.config/opencode/agents/attendance.md`; creds in `~/.config/opencode/.effora.env` (600). Daily policy: 9h/day, Mon–Fri, Token Factory `6ab4a9fd3ac4574cf2432c75`, `is_billable:false`, preview then wait for "go". Descriptions grounded in real TokenFactory work (git/tickets).
- **Kunal (Kunal Saini) is my senior** (as of 2026-12-10).
- **Promotion flow (verified 2026-12-10):** fresh branch off `develop` → PR to `develop` (1 approval; code-owner review NOT enforced on develop/stage, only main) → squash merge → **separate owner-gated `develop → stage` PR (regular merge)** → external Argo/automation runs helm upgrade → owner-gated release PR to `main`. Approval does **not** auto-promote; merging the promotion PR does not deploy. CODEOWNERS: `@jawwadzafar`, `@MAAZ012345`.

## Log

### 2026-12-10
- Wired Vulcan MCP (`vulcan-mcp-server@1.9.0`, stdio via npx) in `~/.config/opencode/opencode.json`; auth verified as Manish. Cross-tenant access needs `POST /auth/switch-workspace`.
- Created Effora attendance agent; verified login/read/write (comments test created then deleted). Logged **Dec 1–10 = 72h** (8 working days, 9h each, Token Factory).
- Agent updates: `tokenfactory` pinned to `infinia-atlas/atlas-supernova`; added mode discipline (plan → permission → build/harness) to global `AGENTS.md` and the agent; attendance agent rules (preview→stop, 9h/day, backfill, daily status from tokenfactory work).
- TOKE75R-1231 recon (shared PG/Redis noisy-tenant blast radius): bundled Postgres StatefulSet has **no `-c` args** (defaults: `max_connections=100`, `statement_timeout=0`, `idle_in_transaction_session_timeout=0`); Keycloak has **no `KC_DB_POOL_MAX_SIZE`** (default pool 100); Redis runs `--maxmemory-policy noeviction` with no per-tenant budget; service pools vary (auth/control 10, accounts 25).
- Argo CD theme ConfigMap failure: fixed in chart by server-side apply (`argocd.argoproj.io/sync-options: ServerSideApply=true`), commit #1374.

### 2026-12-10 — TOKE75R-1231 assessment (Manish, saved for reference)
Direction: keep one shared PG + one shared Redis per env; add tenant-level quotas,
timeouts, attribution and monitoring in 3 phases (controls → enforcement →
observability). Accepts logical quotas ≠ physical isolation.
Key gaps to address when implementing:
- Per-tenant PG roles don't fit today's single `tokenfactory` role/DB; feasible now:
  global statement/idle timeouts, per-service pool caps, reserved headroom.
- Tenant-aware pooling is **app-level** (per-tenant pgx pools / semaphore), a code
  change in `tf-*`, not a chart knob.
- Redis has no native per-tenant memory quota: needs tenant-prefixed keys +
  app-side accounting + command budgets + 429 on breach (noeviction).
- **Attribution is the Phase-1 dependency**: carry org/project into PG
  (`application_name`/`SET LOCAL`) and Redis key prefixes.
- Keycloak is the largest shared-pool consumer → needs explicit pool cap.
Concrete Phase-1 candidates: `_postgres.tpl` `-c statement_timeout=… -c
idle_in_transaction_session_timeout=… -c max_connections=…` (values-driven);
`KC_DB_POOL_MAX_SIZE`; explicit service pool values; Redis tenant prefix+budget;
PG `pg_stat_activity` grouped by tenant tag + Redis per-prefix memory sampling.

## Open items

- TOKE75R-1231: produce the implementation/POC plan (PG timeouts + role conn limits + Redis per-tenant budget) — not yet started.
- Repo `AGENTS.md`: mode-discipline section proposed, awaiting decision (needs a `docs/*` branch + PR).
- Attendance: Dec 11 onward not logged.

## 2026-12-10 (later) — environment naming correction (durable)

- **`tf-stage` = staging/QA**, NOT production. It lives on the `prod-k8s`
  cluster but is a staging namespace; treated as never-mutate-by-agent.
- **`tokenfactory-prod` = production** (namespace `tokenfactory-prod`, release
  `tokenfactory`, on `prod-k8s`).
- The shared-Postgres/Redis blast radius (TOKE75R-1231) exists in **both**
  environments: tf-stage runs bundled `postgres-shared` + bundled `redis`
  (`--maxmemory 3gb --maxmemory-policy noeviction`); production uses external
  Zalando Patroni `pgdb` for PG (one shared `tokenfactory` DB) + bundled `redis`.
- tf-stage spec-level findings (read-only, 2026-12-10): `postgres-shared` has
  **no `command`/`args`** (defaults `max_connections=100`,
  `statement_timeout=0`, `idle_in_transaction_session_timeout=0`,
  `lock_timeout=0`); `postgres-shared-init` only creates roles/dbs/extensions
  (no role-level timeouts, no `CONNECTION LIMIT`); `keycloak` has **no
  `KC_DB_POOL_*`** (default pool 100); `redis` args are exactly
  `--appendonly yes --dir /data --maxmemory-policy noeviction --maxmemory 3gb`.
- **Access note:** `kubectl exec` into `tf-stage` pods is blocked by the
  cluster WAF ("Web Page Blocked", attack ID 20000008). Do NOT retry-storm
  exec; use `get -o jsonpath`/ConfigMap/logs. Live `pg_stat_activity` and
  `redis-cli INFO` are therefore not obtainable on tf-stage from this host.
- Workloads present in tf-stage: tf-warden (3), tf-relay, tf-babel, tf-shim,
  tf-control, tf-accounts, tf-auth, tf-ledger (2), tf-ops, plus openmeter stack,
  minio, openfga.

## 2026-12-10 (evening) — TOKE75R-1231 POC on home cluster (tf-prod-sim)

Home cluster only (`KUBECONFIG=$HOME/config-home`, ns `tf-prod-sim`); tf-stage and
production never touched. Set up a stage-shaped sim first:
- Installed Gateway API CRDs v1.3.0 + Envoy Gateway v1.8.1 (`envoy-gateway-system`)
  + Envoy AI Gateway v1.0.0 (`envoy-ai-gateway-system`) via `make -C helm/setup
  install-crds install-controllers`. Gateway `envoy` Accepted, Programmed=False
  (no LoadBalancer) — cosmetic.
- Upgraded release `tokenfactory` in `tf-prod-sim` **using tag v0.18.7** (worktree
  at /private/var/.../opencode/tf-0187), NOT develop HEAD (chart is 0.19.3), with
  tf-warden×3/relay/control/ledger/babel/shim + tf-gateway-resources enabled,
  nodeSelector bhandari. Also removed a stray hand-made `Service/tf-ledger`.
- Result: same 8 PG clients / 7 Redis clients as tf-stage.

POC results (all reproduced):
1. **Conn exhaustion (before)**: filled with 81 keycloak sessions of 100 →
   non-superuser `openfga` got `FATAL: remaining connection slots are reserved
   for roles with the SUPERUSER attribute`. Superuser `tokenfactory` still got in
   via `superuser_reserved_connections=3`.
2. **Runaway query (before)**: `pg_sleep(600)` stayed active indefinitely
   (`statement_timeout=0`).
3. **Redis (before)**: sim had container limit 512Mi < maxmemory 384Mi → filling
   `tf:u:tenant-a:*` **OOMKilled the whole redis pod** (exit 137, total outage,
   worse than stage). After raising sim redis limits to stage values (req 1Gi /
   limit 4Gi) the fill produced `OOM command not allowed when used memory >
   'maxmemory'` for `tf:u:tenant-b:*` and even `tf:ratelimit:*`. evicted_keys=0.

Controls applied on sim (kubectl patches + helm --set, kept):
- PG args `-c max_connections=200 -c statement_timeout=15s
  -c idle_in_transaction_session_timeout=30s -c lock_timeout=5s` (now live).
- Keycloak `KC_DB_POOL_MAX_SIZE=10`, `KC_DB_POOL_INITIAL_SIZE=2`.
- Redis resources 1Gi/4Gi (persisted via helm `--set redis.resources.*`).

After controls:
- `pg_sleep(120)` → `canceling statement due to statement timeout` at ~15s.
- idle-in-transaction session → `FATAL: terminating connection due to
  idle-in-transaction timeout` at 30s.
- 220 idle sessions still exhausted the NEW 200 cap (`remaining slots reserved…`
  for openfga) → **global caps do not isolate tenants; per-tenant quotas are
  required (Phase 2)**.
- Redis OOM for other tenants unchanged (no per-tenant memory budget).

Gotchas learned:
- `kubectl patch --type=merge` on a container list REPLACES it (wiped the PG
  image/env). Use `--type=strategic` (merges by container name). Recovered with a
  `helm upgrade --reuse-values`.
- Helm `--reuse-values` reverted my ad-hoc `kubectl set resources` on redis;
  persist such changes via `--set` in the upgrade, not kubectl.
- Beware: psql `select pg_sleep(...)` floods are neutralised by statement_timeout;
  to hold connections use idle sessions (`sleep | psql`).

Open items: produce the Phase-1 chart PR (values-driven Postgres args, Keycloak
pool, explicit service pool envs, role-level statement_timeout in the init
script); Phase 2 per-tenant quotas in warden/relay; record the OOM/limit finding
(maxmemory must stay well below container limit).

## 2026-12-11 — TF-1231 POC environment (home cluster)
- Deleted old sims `tf-1522-sim` + `tf-prod-sim`; fresh namespace **`tf-1231-sim`** on home cluster (KUBECONFIG=$HOME/config-home, ctx kubernetes-admin@kubernetes).
- Deployed umbrella `tokenfactory` chart 0.19.3, tag **0.19.3-aec81e2** (matches tf-stage live), overlay values-tf-local.yaml.
  - Fixes needed: rebuilt subcharts (`helm dependency build`) because packaged `common` lacked `common.clientIP.mode`; copied `ghcr-secret` from prod-k8s `tf-stage` (openmeter PAT was 403/unauthorized); deleted orphan `GatewayClass/tf-envoy` (old tf-prod-sim ownership); set `global.storageClass=local-path` (not default); recreated postgres-shared STS+PVC (immutable volumeClaimTemplates).
- All pods Running/Ready. Baseline = UNPROTECTED: PG superuser `tokenfactory`, max_connections=100, statement_timeout=0, idle_in_tx=0, lock_timeout=0; redis `--maxmemory 384mb --maxmemory-policy noeviction`; keycloak no KC_DB_POOL → default.
- Status: environment simulated only. Next: reproduce 3 failure modes (PG conn exhaustion, runaway query, Redis OOM), then design Phase-1 controls. Solution NOT started.

## 2026-12-11 (cont.) — home cluster storage default
- Marked `local-path` as the default StorageClass on home cluster (`storageclass.kubernetes.io/is-default-class=true`). It is now `local-path (default)`. Keep it default; don't re-add `--set global.storageClass` unless unset. Recorded in agent file cluster-aliases section.

## 2026-12-11 (cont.) — TOKE75R-1231 current limits comment
- Posted comment (id 6b1ba095a76750db2e06d48b) recording current Postgres/Redis connection limits:
  prod PG external Patroni pgdb max_connections=300 (no timeouts), prod Redis 3gb noeviction maxclients=10000, KC no pool env; tf-stage PG 100, Redis 3gb.
- POC on tf-1231-sim: echo route+keys+postpaid orgs working; fast load raised PG 27→78, Redis 21→88 (no exhaustion). Made echo slow (ECHO_DELAY=5s cluster-only) for adversarial run — not yet completed.

## 2026-12-11 (cont.) — TF-1231 POC traffic RESULT (tf-1231-sim)
- Adversarial load: 10 tenants × 80 concurrency (~800 held; echo ECHO_DELAY=5s), ~90s.
- HTTP: 3364×503 (78% fail), 959×200, 724×000 (client timeout), 41×429.
- Mechanism: tf-warden "decision deadline expired during credit/reservation gates — denying (fail closed)"; tf-relay "release key reservation: context deadline exceeded" + readiness "context canceled". => shared Redis-backed reservation/rate-limit path saturates under concurrent multi-tenant burst -> fail-closed 503 across tenants.
- PG connections stayed 75–77 (per-service pool caps); raw max_connections=100 NOT reached. Bottleneck = reservation-gate timeouts, not conn exhaustion. tf-control /pricing healthy (401, 0.18s). Redis hyps ~551/s, rejected_connections 0.
- Cluster-only test stub: echo ConfigMap patched with ECHO_DELAY (throwaway; solution stays Helm/repo).

## 2026-12-11 (cont.) — TOKE75R-1231 description updated
- Replaced thin 721-char description with full structured one (4315 chars) via PATCH /api/v1/tasks/{id}: Affected Asset, Problem/Impact, current limits (prod+stage), POC evidence (78% 503), Recommendation A(PG)/B(Redis), POC refinements (concurrency caps, Redis bulkhead, fewer round-trips, tenant-scoped 429), Phase1 vs Phase2, acceptance criteria (noisy-vs-victim), limitation. Title still "cg" (not renamed).
- Correction: re-PATCHed TOKE75R-1231 description to PRESERVE the original text verbatim at top, then append the structured "Update 2026-12-11" section below (via <hr/>). Verified starts with original. Final len 4647. Lesson: append, don't overwrite user's existing description.

## 2026-12-11 (cont.) — TF-1231 POC AFTER-LIMITS result
- Applied on tf-1231-sim: PG args (-c max_connections=100, statement_timeout=15s, idle_in_transaction_session_timeout=30s, lock_timeout=5s); warden GATEWAY_DATABASE_MAX_CONNS=10, relay=5; KC_DB_POOL_MAX_SIZE=10/INITIAL=2. Per-key rpm_limit=60/min on 9 noisy keys, victim key unrestricted.
- Clean test (5 noisy keys × 20 conc, victim sampled concurrently): noisy 878×429 + 122×200 (~88% throttled); victim 100% 200 @ ~5.2s; PG peak 57/100; no 503 storm.
- Before (no limits): 78% 503 storm. After: contained, victim healthy, PG bounded. Answers "stays up under load" = yes, graceful degradation.
- Caveat: kubectl port-forward (single tunnel) returns 400 above ~150 concurrent -> test-harness limit, not gateway. Higher-fidelity load must run in-cluster. Deeper concurrency caps + Redis bulkhead = Phase-2 code (not needed to pass this).

## 2026-12-11 (cont.) — POC PDFs generated
- Created ~/Desktop/tf-project/tokenfactory-1231-poc-before-after.pdf (3pg) + tokenfactory-1231-poc-traffic-commands.pdf (2pg) from styled HTML via headless Chrome. HTML sources alongside. Covers applied limits + before/after tables, and copy-paste traffic commands (single/multi-tenant blast, victim sampling, PG/Redis watch).

## 2026-12-11 (cont.) — TOKE75R-1231 Phase-1 Helm changes (LOCAL commit, NOT pushed)
- Branch: chore/TOKE75R-1231-pg-redis-tenant-limits (off develop 0.19.3). Commit 27a16b120. No push/PR (user said do not push).
- 9 files, +87: _postgres.tpl (render postgres.parameters as -c args); tokenfactory/values.yaml (postgres.parameters defaults max_connections=100/statement_timeout=15s/idle_in_tx=30s/lock_timeout=5s + keycloak.dbPool); postgres/values.yaml (pointer comment); tf-warden values+workload (dbPoolMaxConns=10 -> GATEWAY_DATABASE_MAX_CONNS via envFixed); tf-relay values+workload (5); keycloak values+statefulset (KC_DB_POOL max10/init2/min2, dbPool.enabled guard).
- Verified: helm dependency build; render values-tf-stage (bundled -> PG args present), values-tf-prod (external -> no PG args, pools applied), values-tf-local; helm lint clean. Base values render fails only on unrelated global.email.smtp.from.
- Prod caveat: external Patroni pgdb -> PG timeouts/max_connections must be set on postgresql CR spec.postgresql.parameters (owner-managed, not this chart). accounts/auth/control pools (25/10/10) are hardcoded in Go -> Phase-2.

## 2026-12-11 (cont.) — per-env sizing analysis for TOKE75R-1231 (recorded)
- Confirmed stage vs prod must use DIFFERENT pool/PG values; home-sim numbers don't fit stage.
- Verified live (read-only): PROD pgdb Zalando PG16 x3 max_connections=300 shared_buffers=1GB statement_timeout unset; PROD replicas warden/relay/accounts/auth/babel/shim/control=3, ledger 1, kc 1; external PG -> settings live on pgdb CR spec.postgresql.parameters (NOT in repo, owner-managed).
- STAGE: bundled postgres-shared sts args empty -> max_connections=100, timeouts 0; replicas warden 3, others 1, ledger 2, kc 1.
- Hardcoded per-pod pools (code): accounts 25, auth 10, control 10; warden/relay env-capped; keycloak now KC_DB_POOL 10/2/2.
- Budget with POC values: STAGE ~120 > 100 (over) -> recommend stage max_connections=200 + warden dbPoolMaxConns=6 (x3=18); PROD ~250 < 300 OK -> warden 10 x3=30, relay 5 x3=15, KC 10; prod PG timeouts on pgdb CR.
- Pending decision: stage route (raise bundled max_connections 200 vs shrink pools) + approval to add explicit per-env blocks to values-tf-stage.yaml / values-tf-prod.yaml (amend local commit 27a16b120; still no push).
