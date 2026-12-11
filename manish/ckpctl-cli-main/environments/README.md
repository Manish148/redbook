# Environments

One file per cluster, describing what ckpctl needs to build and manage it.

The environment name may contain only letters, digits, dot, underscore and
hyphen, and may not begin with a hyphen. It names both a file in this directory
and a GitHub Environment, and the workflow refuses anything else — an
unconstrained name could read a config from outside this directory while the job
stayed bound to a different environment's secrets.

    <name>.settings.json    the decisions: versions, network, address ranges
    <name>.json             the machine list, and everything derived from it

## How the two files come together

`cluster-deploy.yaml` composes them before it runs anything: it reads
`<name>.json`, then applies every key from `<name>.settings.json` over the top,
and passes the composed file to ckpctl. **The settings file wins.**

That direction is the point. `<name>.json` is generated from whatever provisions
the machines, so it is authoritative about the machines and stale about
everything else. The settings file is the hand-edited decision, and a decision
that loses to a generated file is not a decision.

Keys beginning with `_` are treated as comments and dropped. The run summary
prints which keys the settings file overrode, so a surprising value is traceable
to the file it came from.

Every key here must be one ckpctl actually reads —
`TestEveryCommittedEnvironmentKeyIsOneCkpctlReads` checks the committed files
against the config's own fields, so a typo or an invented key is caught rather
than silently dropped.

**The settings file may not name the machine list.** `masters` and `workers` are
refused there, and the run stops: they come from `<name>.json`, generated from
whatever provisions the machines, and a stale copy pasted into settings would
silently point the whole run at the wrong hosts — on a `destroy`, unrecoverably.

**`vip` DOES belong here.** It is a decision, not inventory, and the generator
cannot produce it: a load balancer's addresses live on its network interfaces
rather than on the balancer, so terraform has no output for it. An earlier version of this rule refused them too, which broke
every `dev` run — including the read-only `status` action — because the
committed `dev.settings.json` carries a `vip`. `TestCommittedEnvironmentFilesComposeCleanly`
now checks the committed files against the rule, which is what was missing.

A relative `addon_values` path is resolved **beside the committed
`<name>.json`**, not beside the composed file, so it keeps working whether or not
a settings file exists.

**This composition was missing.** The split was documented here from the start
and nothing implemented it — the workflow read `<name>.json` alone, so editing
`k8s_version` in the settings file changed nothing at all, silently, which is the
worst outcome for a file whose whole purpose is to be edited. Reported in review.

Running ckpctl by hand outside the pipeline, there is no composition step, so
pass a single file:

    ckpctl deploy --cluster-config dev.json

If you keep decisions in a settings file, compose them with the same script the
workflow uses, so running by hand cannot drift from the pipeline:

    hack/compose-environment.py environments/dev.json environments/dev.settings.json /tmp/dev.json
    ckpctl deploy --cluster-config /tmp/dev.json

The README used to print a one-line python snippet here instead, and that snippet
did not implement the machine-list refusal the workflow enforces — so a stale
`masters` pasted into a settings file was refused in CI and silently accepted by
hand, which is the worse way round. Reported in review.

## Where the machine list comes from

**Wherever your site gets machines.** ckpctl does not care, and deliberately has
no opinion: the machines may be AWS or Azure instances, OpenStack servers, or
bare metal in a rack. All it needs is their addresses.

So this directory holds the RESULT — a plain list of machines and settings — and
nothing here knows or mentions how those machines were made. Whatever produces
them for a given site lives with that site's provisioning, not in this repo.

The format is the same one ckpctl itself writes to `ckpctl-state.json` after a
deploy, so a config can also be taken from a cluster that already exists.

## Why the split into two files

Machine addresses change whenever machines are replaced. Everything else — the
Kubernetes version, the network plugin, the address ranges — is a decision
somebody made and should be reviewable in a diff.

Keeping them apart means a rebuild that renumbers every machine needs no edit to
the decisions, and a change of Kubernetes version shows up as a one-line change
to a file with a review on it.

## Why JSON

ckpctl has **no YAML library** — `go.mod` has no dependencies at all — so the
prereq form is read by a hand-written parser covering a subset of YAML. That is
fine for a form a person fills in.

For a file generated and consumed by machines, JSON is read by the Go standard
library, and it is the same shape ckpctl already writes after a deploy. One shape
for the whole lifecycle.

The prereq form is not going away — it is still the right thing for a human
readiness questionnaire, and it takes comments.

## What is deliberately NOT in these files

**Secrets.** `ssh_key` is a path, never a key. Registry passwords and the platform
admin password come from the environment or a CI secret at run time. Anything here
is in git and readable by everyone with repo access.
