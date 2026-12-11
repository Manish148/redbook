# Installing Cloud Orbiter — `ckpctl platform`

Cloud Orbiter is the platform that runs **on top of** a CKP cluster. This page is
everything you need to install it, check it, update it and remove it again.

It assumes you have a working CKP cluster and nothing else.

## Who does what

ckpctl builds the cluster and the layer underneath the platform — networking,
storage, load balancing, virtualisation, certificates. It does **not** install
Cloud Orbiter itself.

Cloud Orbiter is installed by an operator that runs **inside** the cluster. It
works through a numbered list of stages, waiting for each one before starting the
next, and it can resume after a restart. `ckpctl platform` hands that operator
its instructions and then watches.

Everything comes out of one **payload** — a single artifact in a registry that
holds every manifest and image reference for a release. Nothing is ever read from
a source checkout, so the same commands work at a site with no internet.

## Before you start

You need four things.

**1. A cluster that is ready for it.** Check with:

```sh
ckpctl platform preflight --kubeconfig ~/.kube/config
```

This changes nothing. It checks what the platform needs and does not install for
itself — the substrate, and the API definitions its own services use.

| Check | Why it matters | If it fails |
|---|---|---|
| cert-manager | The platform's services use it to issue certificates | `ckpctl addon install cert-manager` |
| A default storage class | The platform's database needs to claim a disk | Mark one class as default |
| A node that can accept work | Otherwise the pods sit forever, waiting | Uncordon a node, or on a masters-only cluster deploy with `--schedule-workload-to-master` |
| Three nodes that can accept work | The platform's database runs three copies, one per machine, and will not start until all three are placed | Uncordon or untaint a node, add one, or deploy with `--schedule-workload-to-master` |
| KubeVirt | The virtual-machine and snapshot services crash without it | `ckpctl addon install kubevirt` |
| CDI | The virtual-machine and disk-image services crash without it | `ckpctl addon install cdi` |

**On the node count.** It is three that can *accept work*, not three machines.
One control-plane node plus two workers is three machines, but the control-plane
node stops accepting ordinary work as soon as workers exist — so only two are
left, the database's third copy never gets placed, and the install runs to about
70% before stopping. A single-machine cluster is left alone: that is a supported
setup, built with a payload that runs one copy of the database instead of three.

**Those last two are refusals, not advice.** The platform uses these definitions
and does not ship them, and nothing in the install checks for them at the time it
matters: without one, the install runs, reports itself healthy, and then parks at
the stage that needs it — permanently, naming a Kubernetes kind and nothing you
can act on. Two clusters were lost that way before this check existed, each
diagnosed by reading the logs of a crash-looping pod.

**One thing is reported rather than acted on: model serving.** The install will
run to stage 65 and stop there. The definition those objects need is supplied by
no stage and by no add-on, and there is no way to add it at a site with no
internet access. It is raised and tracked for a later release. Preflight reports
it rather than refusing, because refusing would leave you nothing to do except
turn off every check, including the ones above that do work. Plan for stage 65 to
be the end of the install.

Three more are reported as warnings rather than refusals — the upstream snapshot
definitions, Multus, and MetalLB. The services holding those permissions were
healthy on a cluster carrying none of them, so the install is not known to stop
without them; the features they serve are what stops working. Install them with
`ckpctl addon install snapshot-controller` / `multus` / `metallb`.

**2. The payload reference, pinned by digest.** It looks like this:

```
docker.io/coredgeio/ckp-payload@sha256:1bb011052bc6d347d3418adcbf7d88156860d4569…
```

It must be a digest, not a tag — a tag is rejected, because "the version I
installed" has to mean one exact artifact forever.

**3. A way to reach the cluster.** Either works:

- **A kubeconfig — preferred.** Everything here is an ordinary Kubernetes call,
  so this needs no route to the machines and no SSH key. It can be scoped and
  revoked, and it shows up in the audit log as whoever used it.
- **SSH to a control-plane node.** Use this when the cluster's API is not
  reachable from where you are.

**4. Registry credentials, if the payload is in a private registry.**

## Try it first — nothing is touched

```sh
ckpctl platform bootstrap --dry-run \
  --kubeconfig ~/.kube/config \
  --payload docker.io/coredgeio/ckp-payload@sha256:<digest>
```

Every step is printed, nothing runs, and no cluster is contacted. Use any
address you like — it is never called. This is the fastest way to see the whole
sequence before committing to it.

## You will see a warning. It is expected.

Every install today prints something like:

```
WARNING: this payload does not carry the pinned CKP release key.
  It carries its own signing key (c06644d4c183) rather than the pinned CKP release
  key (ae11392e957e), and bootstrap installs THAT key as the cluster's trust root.
  So the payload vouches for itself …
  Expected for now: Cloud Orbiter has not run its signing ceremony, so every
  payload built today carries a fresh per-build dev key.
```

**This is not a fault in your cluster or your payload.** Cloud Orbiter has not
yet created its production signing key, so every payload that can be built today
signs itself with a throwaway key. Nothing can match the expected key until that
changes.

Read it as: *nobody but the payload itself is vouching for this payload.* If you
are testing, carry on.

`--require-release-key` makes it refuse instead of warn. Be clear about what that
does and does not buy you: it compares which public key the payload carries
against the one ckpctl pins. The pinned key is published, so anyone can copy it
into an artifact of their own and pass this check. It is a guard against an
honest mistake — a development payload reaching a production cluster — and not
authentication. It does not establish who built the payload, because ckpctl does
not check a signature at all yet.

So use it on a pipeline to stop dev builds leaking through, but do not treat a
pass as proof the artifact is genuine.

## Install it

```sh
ckpctl platform bootstrap \
  --kubeconfig ~/.kube/config \
  --payload docker.io/coredgeio/ckp-payload@sha256:<digest> \
  --wait 40m
```

If the registry needs a login, pass the username with `--registry-user` and the
password through the environment:

```sh
export CKP_REGISTRY_PASSWORD='…'
```

Use the environment rather than `--registry-password` for the same reason as the
admin password: anything on the command line is visible to every other user on
the machine through `ps` while the command runs, and stays in your shell history
afterwards. The flag still works, and is fine for a throwaway lab.

Add `--plain-http` if the registry only speaks HTTP, which a build-host registry
on port 5000 usually does.

`--wait` blocks until the platform is genuinely running. Without it the command
returns as soon as the instruction is handed over, and you watch separately.

Expect **30–45 minutes**. The stages are worked through one at a time and several
pull large images.

### The admin password

If you do not pass one, ckpctl generates it and prints it at the very end:

```
  admin username: admin
  admin password: ………
  Save it now — ckpctl does not store it and will not show it again.
  It is already seeded in the cluster, so re-running bootstrap will NOT
  replace it: ckp-auth applies the first seed only.
```

**Save it immediately.** Re-running the install will not give you a new one — the
platform accepts only the first password it is given.

It is deliberately kept out of the run log, so it does not sit in a transcript
afterwards. That is not the same as never touching disk: seeding it writes a
mode-0600 file on the target, applies it, and deletes it again.

To choose your own instead, set it in the environment so it stays out of the
process list:

```sh
export CKP_ADMIN_PASSWORD='…'      # see the rules below
ckpctl platform bootstrap …
```

The rules, all of which ckpctl checks up front:

- at least **12 characters**
- at least **3 of these 4**: uppercase, lowercase, digit, symbol
- must **not contain the word `admin`** in any casing — easy to trip over, since
  `admin` is also the username

A password that fails any of them is silently ignored by the platform, leaving
you with no way to log in, which is why ckpctl rejects it before seeding rather
than after.

## Watch it

```sh
ckpctl platform status --kubeconfig ~/.kube/config
```

This says which stage the operator is on and whether it is healthy. It is
read-only and safe to run at any time, including during the install.

If a stage stops, the status shows the operator's own reason — a service that
will not start, a missing image — which is where the real cause is.

## Update to a newer payload

```sh
ckpctl platform upgrade \
  --kubeconfig ~/.kube/config \
  --payload docker.io/coredgeio/ckp-payload@sha256:<new-digest> \
  --wait 40m
```

The registry flags behave the same as on install — `--registry-user`,
`--registry-password`, `--plain-http`, `--pvo-image`, `--wait`. Pass
`--plain-http` again if you still need it: its absence now means "use TLS", and
the setting is reset accordingly.

**Two bootstrap flags do nothing here.** `--admin-password` and
`--skip-preflight` are accepted on the command line and then ignored by
`upgrade`: it never seeds an administrator and never runs the substrate checks.
So an upgrade will not reset a forgotten password — that is not a way back in.

## Remove it

```sh
ckpctl platform uninstall --kubeconfig ~/.kube/config    # previews, then REFUSES
ckpctl platform uninstall --kubeconfig ~/.kube/config --yes   # actually deletes
```

**This deletes tenant data** — projects, virtual machines, volumes — along with
the platform. Always look at the plan first.

**To see the real plan, leave out BOTH `--yes` and `--dry-run`.** Run that way it
surveys the live cluster, prints the actual namespaces, CRDs and RBAC objects it
would delete with their counts, and then refuses to go further without `--yes`.
Nothing is deleted.

`--dry-run` is **not** the way to preview it. Under `--dry-run` nothing is read
from the cluster at all, so the plan it prints is only the selectors it *would*
have searched — not what is actually there. It is for exercising the code path
without a cluster, not for reviewing a teardown.

The CKP cluster underneath is left completely intact, so you can install again
straight afterwards.

If namespaces are left stuck afterwards, it is because something is holding them
open and its controller is already gone. Add `--force-finalizers` to release them.

## A complete test run

From a cluster that already has Cloud Orbiter on it, back to the same place:

```sh
export KUBECONFIG=~/.kube/config

ckpctl platform status                       # what is there now
ckpctl platform uninstall --dry-run          # read the plan
ckpctl platform uninstall --yes              # remove it            (~1 minute)

ckpctl platform preflight                    # cluster still ready?
ckpctl platform bootstrap \
  --payload docker.io/coredgeio/ckp-payload@sha256:<digest> \
  --wait 40m                                 # install again       (~35 minutes)

ckpctl platform status                       # confirm
```

This has been run end to end with no manual steps in between.

## When something goes wrong

Every install, update and removal writes a **run log** next to where you ran it:

```
ckpctl-run-platform-20260824-161329.log
```

It holds every remote command and its full output. Two things follow from that:

- **The failed step can be run by hand**, straight out of the log. It is an
  ordinary `kubectl` command, not something only ckpctl can do.
- **Re-running the same command is safe.** Work already done is skipped.

The generated admin password is deliberately kept out of this file.

## Flags you will actually use

| Flag | What it is for |
|---|---|
| `--payload` | The artifact, pinned by digest. Required to install or update. |
| `--kubeconfig` | Talk to the cluster's API. No SSH key, no route to the machines. |
| `--wait 40m` | Block until it is really running, rather than returning at handover. |
| `--registry-user` | Username for a registry that needs a login. Pair it with `CKP_REGISTRY_PASSWORD` rather than `--registry-password`. |
| `--plain-http` | The registry speaks HTTP, not HTTPS. |
| `--admin-password` | Choose the first password. `CKP_ADMIN_PASSWORD` keeps it out of the process list. |
| `--require-release-key` | Refuse a payload that does not carry the pinned release key. A mistake-guard, not authentication — see above. |
| `--dry-run` | Print everything, change nothing, contact nothing. |
| `--yes` | Required by `uninstall`, which is destructive. |
| `--force-finalizers` | `uninstall` only: release namespaces that will not go away. |

Full list: `ckpctl platform bootstrap -h`.

## Getting the payload to a site with no internet

**The payload is not enough on its own.** It holds the manifests and the *image
references*, not the images themselves. Carry only the payload and the install
gets as far as starting the operator and then stops, unable to pull anything.

Two things have to reach the site: the payload artifact, and every image it names.

### 1. The payload artifact

```sh
# where there is internet — --digestfile, because bootstrap needs the digest and
# skopeo does not print it
skopeo copy --all \
  docker://docker.io/coredgeio/ckp-payload@sha256:<digest> \
  oci-archive:ckp-payload.tar

# carry it across, then on the site's registry host
skopeo copy --dest-tls-verify=false --digestfile /tmp/payload.digest \
  oci-archive:ckp-payload.tar \
  docker://<site-registry>:5000/coredgeio/ckp-payload:<tag>

cat /tmp/payload.digest      # <- the digest to pass to --payload
```

Install with `<site-registry>:5000/coredgeio/ckp-payload@<that digest>`. The tag
you pushed is only a label; `--payload` will reject it.

### 2. The images the payload names

Every image reference inside the payload keeps the registry name it was built
with, so you have two options:

- **Mirror the images into the site registry** and point the nodes at it with
  `ckpctl registry-mirror --upstream <named-registry> --mirror <site-registry>`.
  The image names are unchanged; only where the nodes fetch them changes, so one
  payload works at any site.
- **Or re-tag and push each image** under the site registry — more work, and it
  means the payload and the images disagree about their own names.

The first is what `registry-mirror` exists for. Either way, the nodes also need a
credential if the site registry requires one: `ckpctl registry-auth`.

Both commands configure every node and nothing else.
