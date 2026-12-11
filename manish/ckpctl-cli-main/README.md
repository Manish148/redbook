# ckpctl

A single, self-contained binary to install and manage **CKP** (Coredge Kubernetes Platform)
clusters — online, or in **fully airgapped** data centers with no internet at all.

- **One static binary, zero dependencies.** Copy `ckpctl` to a machine and run it. No agents on the
  cluster, no interpreter or config-management runtime to set up.
- **Drives everything over SSH.** Cluster nodes need only `sshd` and a user with passwordless `sudo`.
- **Online or offline, same commands.** The *only* difference is where images/packages come from.
- **Multi-OS, HA, hardenable.** Ubuntu 20.04/22.04/24.04 and RHEL/Rocky 9; 3+ master HA; optional CIS hardening.
- **Safe to preview.** `--dry-run` prints exactly what it will do, touching nothing.

> This README is the single place to start — everything you need to install and run a CKP cluster is here.

**Contents**

- [What ckpctl can do](#what-ckpctl-can-do)
- [Prerequisites](#prerequisites)
- [Install](#install)
- [Providing input](#providing-input)
- [SSH access](#ssh-access-key-or-password)
- [Deploy a cluster (online)](#deploy-a-cluster-online)
- [Airgap (offline) deploy](#airgap-offline-deploy)
- [Post-install: LoadBalancer, storage & ingress](#post-install-loadbalancer-storage--ingress)
- [Add-ons](#add-ons)
- [Cloud Orbiter](docs/platform.md) — install the platform on a cluster ckpctl built
- [Security & CIS hardening](#security--cis-hardening)
- [Day-2](#day-2) — [node add/cordon/uncordon/drain/remove](#day-2), [rolling upgrade](#rolling-kubernetes-upgrade-ckpctl-upgrade), [cluster-backup](#control-plane-backup--restore-ckpctl-cluster-backup)
- [Reference](#reference)

---

## What ckpctl can do

| Command | What it does |
|---|---|
| `validate` | Pre-flight gate: SSH, **sudo**, CPU/RAM/swap, kernel modules, **NTP**, **DNS**, registry/repo reachability, inter-node ports, MTU, **storage backend reachability**. Stops with a specific fix on any failure. |
| `deploy` | Validate, then a **resumable, phased** install (HA control plane, CNI, optional VIP). Re-run any time — it skips completed work. |
| `info` | Cluster endpoints, node table, fetch kubeconfig. |
| `inputs` | List **every** input ckpctl accepts (flags, `--prereq` form, `--inventory`) and how to pass them. |
| `node add` / `cordon` / `uncordon` / `drain` / `remove` | Day-2 scale: add a node, or guardedly cordon/drain/permanently remove one. |
| `upgrade` | Day-2: **rolling Kubernetes upgrade** — staged (control plane → canary worker → rest), etcd backup first, pause/resume anywhere. Plus `upgrade status`/`history`, `upgrade rollback` to the previous version, and `upgrade restore` to rebuild etcd from a backup. |
| `addon list/install/upgrade/delete` | Curated add-ons (storage, LB, monitoring, **CSI drivers**, **Velero**) — or **any** Helm chart via `--chart`. |
| `cis-scan` | Run a CIS Benchmark scan (kube-bench) and print the pass/fail summary. |
| `platform bootstrap/upgrade/status/preflight/uninstall` | Install, update, watch and remove **Cloud Orbiter** on a cluster ckpctl built — driven entirely from the release payload, so it works offline. See **[docs/platform.md](docs/platform.md)**. |
| `registry-auth` / `registry-mirror` | Day-2: give a running cluster's nodes a registry credential, or point their pulls for one registry somewhere else — without renaming a single image. |
| `uninstall` | Reset every node back to a blank host. |
| `bundle create` / `bundle install` / `bundle load` | Airgap: bake one portable bundle on a connected box; unpack + serve + deploy on the target; add deltas later. |
| `mirror` / `gather-debs` / `gather-rpms` / `serve-repo` | The airgap building blocks (seed a registry, build a local apt/yum repo, serve it). |
| `versions` / `version` | Supported Kubernetes versions / build info. |

Run `ckpctl <command> -h` for that command's flags, or `ckpctl inputs` for the full input reference.

---

## Prerequisites

Have these in place before `deploy` / `bundle install`. `ckpctl validate` checks most of them and
stops with a specific fix — **run it first**.

**Node access**
- **SSH** from the installer machine to every node — *and to the installer itself* (ckpctl drives all
  nodes over `ssh`, including the box it runs on). Key or password (see [SSH access](#ssh-access-key-or-password)).
- **Passwordless sudo that can run a shell** on every node. ckpctl runs every privileged step as
  `sudo bash -c '…'`, so the SSH user needs `NOPASSWD` sudo — e.g.
  `<user> ALL=(ALL) NOPASSWD: ALL` in `/etc/sudoers.d/ckpctl`. Cloud images' default login user
  (`ubuntu`/`cloud-user`) usually has this; a locked-down corporate image often does **not** — a
  restricted sudoers makes the deploy fail later with a confusing `kubeadm`/`ip_forward` error, so
  `validate` checks it up front. ckpctl does **not** send a sudo password.

**Operating system & kernel**
- Ubuntu 20.04 / 22.04 / 24.04, or RHEL / Rocky 9.x (`--os ubuntu|rhel`); one family across the cluster.
- kubeadm may print a `SystemVerification` **warning** on some kernels (e.g. RHEL 9.8's `5.14`) — it is
  **benign**, not a failure.
- ckpctl configures the node for you (given sudo works): **swap off**, `net.ipv4.ip_forward=1` + bridge
  sysctls, and the `overlay` / `br_netfilter` modules. You don't set these by hand.

**Hardware (per node; defaults, raise with `--min-cpu` / `--min-mem`)**
- ≥ **2 vCPU / 4 GB RAM**. Size HA masters up (8 GB+) if they'll run app stacks; workers per workload.
- A raw, empty disk on each storage worker if you'll run Rook-Ceph (see [Add-ons](#add-ons)).

**Firmware (reported by `validate`, per node)**
- **Boot mode** (UEFI or legacy) is recorded — informational, both work.
- **Secure Boot enforcing produces a warning**, because the kernel then refuses any out-of-tree
  kernel module that is not signed by a key the firmware trusts — in practice locally built GPU, NIC
  or storage drivers, and anything installed through DKMS. **The CNI is normally not affected**:
  `openvswitch`, `vxlan`, `geneve` and `ipip` ship inside the distribution's own kernel and are
  signed with it, and Cilium's eBPF is not a kernel module at all.
  **The one exception is `--cni kubeovn --ovn-tunnel-type stt`** — `stt` is not in the mainline
  kernel, it ships with Open vSwitch as an out-of-tree module, and it is loaded on every node; so
  unsigned it will not load and the CNI will not come up. The warning says which case you are in.
  Sign the module, choose `geneve` or `vxlan`, or turn Secure Boot off in firmware before deploying;
  otherwise leave Secure Boot on.

**Network**
- Installer ↔ node and node ↔ node connectivity on the cluster network; the API is `:6443`
  (`validate --no-port-check` skips the inter-node port probe if your firewall is managed externally).
- The cluster NIC's state and negotiated speed are reported. Pass **`--min-nic-speed`** (Mb/s) to make
  a slow link a failure — a port that trains to 1G where 10G was ordered installs perfectly and is
  simply slow, which is very hard to diagnose from inside Kubernetes afterwards. Left unset, the speed
  is reported and never fails. Virtual and bonded NICs report no speed at all; that is normal and is
  never treated as a fault.
- **Multi-master needs a VIP** — either a free IP on the cluster network for **kube-vip**, or an
  **external load balancer** fronting the masters' `:6443` (then `--no-kube-vip`). A single master needs no VIP.
- **Online** deploys need egress from the nodes to the Coredge registries; **offline** needs the carried
  bundle (the nodes then need nothing but `sshd` + sudo).

**Storage (only for the add-ons that use it)**
- CSI drivers (Cinder / NFS / PowerStore / Trident / Lightbits) need their backend reachable — arm the
  pre-flight with `--csi-backend` / `--csi-endpoint`. Rook-Ceph needs a raw disk per storage worker.

---

## Install

`ckpctl` is one static binary with no *runtime* dependencies.

**Have a release? Don't build — download it.** Prebuilt binaries are attached to every
[GitHub release](https://github.com/coredgeio/ckpctl-cli/releases). In your **browser**, open the
releases page (sign in with a GitHub account that has access — the repo is private), pick the
latest release, and download `ckpctl-linux-amd64` (plus `SHA256SUMS` to verify). Then copy it to
the machine you'll install from:

```bash
scp ckpctl-linux-amd64 <user>@<installer-node>:                          # laptop -> installer node
ssh <user>@<installer-node>
sha256sum -c --ignore-missing SHA256SUMS                                 # optional, if you copied it too
sudo install -m0755 ckpctl-linux-amd64 /usr/local/bin/ckpctl && ckpctl version
```

(And on an **offline** target you don't install anything at all — the bundle carries ckpctl and
`bundle install` sets it up.)

**Building from source** — only when there's no release for what you need or you're changing the
code. Requires **Go 1.22+** (`go version`; from <https://go.dev/dl/>) and **make** (or call
`go build ./cmd/ckpctl` directly). `git` is optional (only stamps the version string).

```bash
make build      # ./dist/ckpctl                       (binary for your machine)
make dist       # ./dist/ckpctl-linux-{amd64,arm64}   (static linux binaries for your servers)

sudo install dist/ckpctl /usr/local/bin/              # run on this machine
scp dist/ckpctl-linux-amd64 user@host:                # ...or copy to a server
ssh user@host 'sudo install ckpctl-linux-amd64 /usr/local/bin/ckpctl'
```

---

## Providing input

ckpctl takes input three ways, **highest precedence first**:

1. **CLI flags** — override everything.
2. **`--prereq <form.yaml>`** — the CKP readiness form; maps to a cluster config and reports what it
   applied vs. what it doesn't handle (nothing is silently skipped).
3. **`--cluster-config <ckp.json>`** — one JSON file with your nodes + every setting (see
   [below](#install-from-a-cluster-config-file)). Best if you'd rather not pass a wall of flags.

Whichever you use, ckpctl builds a **cluster config** — your nodes + settings — and after a deploy saves
it to **`ckpctl-state.json`** in the working directory. Day-2 commands (`addon`, `node`, `uninstall`)
**auto-read that file** when run from the deploy folder, so you don't re-type the nodes — just add your
SSH login. (To target a cluster you didn't deploy from here, pass `--masters/--workers/--ssh-*`, or point
`--cluster-config` at its state file.)

**See every accepted input from the binary itself** — all shared flags with defaults and purpose, the
form fields, and where subcommand-specific flags live:

```bash
ckpctl inputs                 # the complete list, generated from the code (never drifts)
ckpctl <subcommand> -h        # that subcommand's own flags
ckpctl addon list             # add-on names + versions
```

**Preview anything first.** Add `--dry-run` to any command to print the exact actions **without
connecting to anything**:

```bash
ckpctl deploy --dry-run --byoh --cni calico --os ubuntu \
  --masters 10.0.0.1,10.0.0.2,10.0.0.3 --workers 10.0.0.4,10.0.0.5 \
  --vip 10.0.0.100 --k8s-version 1.35.6 --ssh-user ubuntu --ssh-key ~/.ssh/id
```

### From a prerequisites form

If you have a filled-in CKP prerequisites form (YAML), point ckpctl straight at it — no hand-written
inventory:

```bash
ckpctl deploy --prereq examples/ckp-prereqs.yaml      # or validate / info / addon
```

It maps the form to the inventory and prints what it **applied** vs. what the form contained that
ckpctl **doesn't handle**. The form also decides **online vs offline**: no registry block → public CKP
registry; `use_local_reg: yes` with `docker_reg` pointing at the node → ckpctl stands up and seeds a
local registry on that node first. A `k8s_csi_driver` in the form maps to the matching catalog driver
and arms the storage-reachability pre-flight check.

### Install from a cluster-config file

Prefer one file over a long flag line? Put everything — nodes, versions, CNI, VIP, registry, **and even
the add-ons to install** — in a single JSON and hand it to ckpctl:

```bash
ckpctl deploy --cluster-config my-cluster.json --ssh-user ubuntu --ssh-key ~/.ssh/id
```

[`examples/cluster-config.json`](examples/cluster-config.json) is a **complete reference showing every
field** — copy it and trim to what you need. It's the same JSON shape ckpctl writes to
`ckpctl-state.json`, so you can also read a live cluster's config back with
`ckpctl info --state ckpctl-state.json`. Flags still override individual fields, and the SSH password is
never stored in the file — pass `--ssh-password` / `$CKP_SSH_PASSWORD` at runtime. Listing add-ons in the
file's `"addons"` array installs them right after the cluster comes up (same as `--addons`).

### Single node (all-in-one)

One machine — cloud VM or baremetal — can be control-plane **and** worker. List one node and no
workers (see [examples/single-node.prereq.yaml](examples/single-node.prereq.yaml)); ckpctl detects
the single-node case and makes the control plane schedulable automatically.

```bash
ckpctl deploy --prereq examples/single-node.prereq.yaml --ssh-password '…'   # or $CKP_SSH_PASSWORD
```

### Known limitations

Node prep (swap, `ip_forward`, sysctls, kernel modules) is applied automatically — you don't set any
of it by hand. Two things are **not configurable** in ckpctl today:

- **HTTP proxy** for pulls — for a proxied install, set the proxy on the nodes out-of-band for now.
- **Sudo password** — ckpctl requires **passwordless sudo** (see [Prerequisites](#prerequisites)); it
  does not send a sudo password.

Per-add-on tuning (resources, tolerations, credentials) is done with `addon … --values` (see [Add-ons](#add-ons)).

---

## SSH access: key or password

ckpctl runs from **one** machine (any box that reaches the nodes — usually the first master itself)
and drives every node over the plain OS `ssh` client, **including the machine it runs on**. This
applies to `deploy`, `bundle install`, `addon`, `node`, `uninstall` — everything. Use whichever
credential you have:

| You have | Pass | What happens |
|---|---|---|
| a private key | `--ssh-user <user> --ssh-key <path>` | the key is used directly for every node |
| only a password | `--ssh-password '<pw>'` (or `export CKP_SSH_PASSWORD=…`) | one-time bootstrap: ckpctl generates a key and installs it on every node using the password (an automated `ssh-copy-id`), then continues with the key. The password is **never stored** — supply it again on later ckpctl commands |
| a key **and** a password | `--ssh-key <path> --ssh-password '<pw>'` (or `$CKP_SSH_PASSWORD`) | each node is checked against the key first; only the ones that don't already trust it get bootstrapped with it via the password (an automated `ssh-copy-id`). This is what a day-2 command (`node add`, `addon`, …) does automatically when it inherits an `--ssh-key` from `ckpctl-state.json` — a node added since the last deploy has never seen that key, so pass `--ssh-password` for it and only the new node gets bootstrapped |

For repeat use, promote the password to a key once and be done with it:

```bash
ssh-keygen -t ed25519 -N '' -f ~/.ssh/ckp          # on the installer machine
for n in <m1> <m2> <m3> <w1>; do ssh-copy-id -i ~/.ssh/ckp <user>@$n; done   # asks the password once per node
# … then every ckpctl command: --ssh-user <user> --ssh-key ~/.ssh/ckp
```

Password mode needs the nodes' `sshd` to allow password logins. Cloud images are often key-only out
of the box — if `ssh <user>@<node>` is refused with the correct password, enable it (an
`sshd_config.d` drop-in with `PasswordAuthentication yes`, plus `AuthenticationMethods any` if the
image pins publickey) or use the key path above.

---

## Deploy a cluster (online)

**Online and offline run the *same* `deploy`.** The only difference is where the images and OS
packages come from:

| | Images come from | OS packages come from | Extra flags |
|---|---|---|---|
| **Online** *(this section)* | the public Coredge registry | the node's normal apt/yum | *(none — just `--byoh`)* |
| **Offline (airgap)** *(next section)* | your **local registry** (`<node>:5000`) | your **local repo** (`<node>:8080`) | `--registry … --apt-repo …` |

Everything else — validate, phases, add-ons, ingress — is identical.

`deploy` (and `bundle install`) always run the full preflight `validate` gate first and stop on any
FAIL. If you must proceed anyway — a check misfiring in an unusual environment — `--skip-validation`
bypasses the gate entirely; anything it would have caught then surfaces mid-deploy instead, so treat
it as an escape hatch, not a shortcut. (`--no-port-check` skips just the inter-node firewall probes.)

```bash
ckpctl deploy --byoh --cni calico --os ubuntu \
  --masters <m1>,<m2>,<m3> --workers <w1>,<w2> \
  --vip <vip-on-cluster-network> \
  --k8s-version 1.35.6 --ssh-user ubuntu --ssh-key ~/.ssh/id
```

`--byoh` installs the **signed CKP** build (nodes report `v1.35.6-ckp`). Drop `--vip` for a single
master. **Pass `--cni` explicitly** (`calico` / `cilium` / `kubeovn`) — with no `--cni` and no CNI
version flag ckpctl infers `none` and installs no pod network, leaving nodes `NotReady`. `ckpctl info`
prints the endpoints and how to fetch the kubeconfig.

### Multi-master HA: kube-vip **or** external LB

For multi-master HA the API needs a VIP, served **one** of two mutually-exclusive ways:

- **kube-vip (default)** — ckpctl runs kube-vip on the masters; it serves the VIP over L2/ARP. Needs a
  **free IP** on the cluster network. Just pass `--vip <free-ip>`.
- **External load balancer** — a cloud LB (Azure/AWS/GCP) or haproxy/F5 TCP-fronts the masters'
  `:6443`. Pass **`--vip <lb-address> --no-kube-vip`**: `--vip` is the LB's address, and `--no-kube-vip`
  tells ckpctl **not to install kube-vip**.

> **⚠️ Whenever an external LB serves the VIP, pass `--no-kube-vip`.** Otherwise ckpctl *also* starts
> kube-vip and two things fight over the same address. On each master, on-node `kubectl` talks to that
> master's own API (it never hairpins back through the LB); the kubeconfig you copy off-box targets the
> LB VIP for HA — `ckpctl info` prints the exact retarget command.

**Example — masters behind a cloud LB, no separate workers.** When the masters sit behind a cloud LB
and you have no worker nodes, pass the LB's frontend as `--vip`, add `--no-kube-vip`, and
**`--schedule-workload-to-master`** so pods actually schedule. Without that last flag a masters-only
cluster keeps the control-plane `NoSchedule` taint and **nothing runs — not even CoreDNS** (it's
implied only for a true single-node cluster, never for multi-master):

```bash
ckpctl deploy --byoh --cni calico --os ubuntu \
  --masters 10.20.1.6,10.20.1.8,10.20.1.7 \
  --vip 10.20.1.4 --no-kube-vip --schedule-workload-to-master \
  --k8s-version 1.35.6 --ssh-user <user> --ssh-key ~/.ssh/<key>
```

Use the masters' **private** IPs (ckpctl runs on master-0 and reaches the others inside the VNet).
Add workers later with `ckpctl node add`; the taint stays off the masters, which is fine.

### Reaching the API on a public name: `--apiserver-cert-extra-sans`

kubeadm puts the node names, the service IP, each master's advertise IP and the VIP into the
kube-apiserver certificate — **and nothing else**. If the API will also be reached over a name or
address that isn't the VIP (a public DNS record in front of a cloud load balancer, say), that name
needs a SAN, or every client fails TLS verification and has to resort to
`--insecure-skip-tls-verify`.

Pass it at **install** time. The value is comma-separated and/or repeatable, and accepts DNS names
or IPs:

```bash
ckpctl deploy --byoh --cni kubeovn --os ubuntu \
  --masters 10.64.65.10,10.64.97.10,10.64.129.10 \
  --vip 10.64.65.5 --no-kube-vip --schedule-workload-to-master \
  --apiserver-cert-extra-sans api.mgmt.example.com,203.0.113.10 \
  --k8s-version 1.35.6 --ssh-user <user> --ssh-key ~/.ssh/<key>
```

This renders into `ClusterConfiguration.apiServer.certSANs`, so kubeadm stores it in the
`kubeadm-config` ConfigMap and **upgrades keep it** — no drift, nothing to remember later.

> **Set it up front.** Adding a SAN to a running cluster is not a flag. `kubeadm init phase certs
> apiserver` **will not overwrite an existing certificate** — it sees `/etc/kubernetes/pki/apiserver.crt`
> and skips, so running it on its own looks like it worked and changes nothing. Doing it properly means,
> on **each master in turn** (never in parallel — you need quorum throughout):
>
> ```bash
> # 1. edit the stored config first, or the next upgrade drops the SAN again
> kubectl -n kube-system edit configmap kubeadm-config      # apiServer.certSANs: add yours
>
> # 2. then on ONE master at a time:
> sudo cp /etc/kubernetes/pki/apiserver.crt /root/apiserver.crt.bak
> sudo cp /etc/kubernetes/pki/apiserver.key /root/apiserver.key.bak
> sudo rm /etc/kubernetes/pki/apiserver.crt /etc/kubernetes/pki/apiserver.key
> sudo kubeadm init phase certs apiserver --config <(kubectl -n kube-system get cm kubeadm-config \
>   -o jsonpath='{.data.ClusterConfiguration}')
> sudo crictl ps | awk '/kube-apiserver/{print $1}' | xargs -r sudo crictl stop   # kubelet restarts it
> # wait for this master to serve again before moving to the next one:
> kubectl get --raw='/readyz'
> openssl s_client -connect <this-master>:6443 </dev/null 2>/dev/null \
>   | openssl x509 -noout -text | grep -A1 "Subject Alternative Name"
> ```
>
> Cheap now, tedious later.

In the `--prereq` form the same input is `ckp.apiserver_cert_sans` (a list).

### Install add-ons at deploy time

**`metrics-server` is installed by default** as part of every deploy (so `kubectl top` and HPAs work
out of the box) — both `ckpctl deploy` and `ckpctl bundle install`. Its install is best-effort — a
failure only warns, and it won't block the cluster; opt out with `--no-metrics-server`. `bundle create`
carries the chart + image in the bundle by default too (opt out there with its own
`--no-metrics-server`); if you disabled it at bake time, `bundle install` just warns instead of failing.

Add `--addons` for anything else and it installs right after the cluster is up. Per-add-on
configuration rides along via `--addon-values <addon>=<values.yaml>` pairs, merged after each add-on's
catalog defaults (identical semantics to `addon install --values`):

```bash
ckpctl deploy … --addons metallb,longhorn,monitoring \
  --addon-values metallb=metallb-values.yaml,monitoring=mon-values.yaml
```

Each add-on's post-install rollout is checked before it's reported done, and the first one that
fails its check stops the rest of the list from installing (metrics-server is the one exception,
when it's on the list only by default — its own failure just warns). On a slow or airgapped site
where a rollout is still genuinely progressing past an add-on's fixed default timeout (mostly
`300s`), raise it with `--addon-check-timeout <duration>` rather than editing anything — it overrides
every check's timeout for that run.

(Add-ons that need backend credentials — most CSI drivers — are still better installed as a
separate step so you can verify each one; see [Add-ons](#add-ons). Harden at deploy time with
`--hardening cis`; see [Security & CIS hardening](#security--cis-hardening).)

---

## Airgap (offline) deploy

You stand up the local registry + repo **once** by carrying in a bundle; after that, deploy is the
same as online. **The airgapped target needs nothing pre-installed** — the bundle carries `ckpctl`
and the registry binary. No Docker, ever. There are two roles here: the **operator** who deploys from
a finished bundle, and whoever **bakes** the bundle on a connected box.

### Deploy from a bundle *(operator)*

A `ckp-*.tgz` bundle is self-contained — it carries `ckpctl`, the registry, helm, every image, the OS
packages and the add-on charts. **No internet, no proxy, no Docker.**

**Each node needs only:**

| | |
|---|---|
| **OS** | Ubuntu 22.04 / 24.04 (or RHEL/Rocky 9) — matching the bundle |
| **Access** | `sshd` running + a login user with **passwordless sudo** |
| **Size** | single node: **4 vCPU / 8 GB+**; HA: masters 4c/8g, workers 8c/16g. **~40 GB free disk** |
| **Also** | swap **off** · clocks in sync (NTP) · unique hostname · nodes can reach each other |

Nothing else — `ckpctl`'s pre-flight `validate` re-checks all of this and stops with a specific fix if
anything's off. Then, on the first node (**m1** — for HA it serves the bundle to the rest):

```bash
# 1. copy the bundle onto m1 (USB or scp — no internet needed)
scp ckp-min-ub.tgz <user>@<m1>:~/

# 2. take ckpctl out of the bundle (one line)
tar -xzf ckp-min-ub.tgz ./ckpctl && sudo install ckpctl /usr/local/bin/

# 3. install: serves the local registry (:5000) + repo (:8080) from the bundle, then deploys.
#    the k8s version / OS / CNI are read from the bundle — you don't repeat them.
#    single node (all-in-one):
ckpctl bundle install --bundle ckp-min-ub.tgz --ssh-user <user> --ssh-key ~/.ssh/<key>
#    …or HA with a kube-vip VIP — just add the node list:
ckpctl bundle install --bundle ckp-min-ub.tgz \
  --masters <m1>,<m2>,<m3> --workers <w1>,<w2> --vip <free-ip> \
  --ssh-user <user> --ssh-key ~/.ssh/<key>
#    …or HA behind an EXTERNAL load balancer (cloud LB / haproxy fronting the masters' :6443):
#    --vip is the LB's address; --no-kube-vip tells ckpctl the LB serves it, not kube-vip.
ckpctl bundle install --bundle ckp-min-ub.tgz \
  --masters <m1>,<m2>,<m3> --workers <w1>,<w2> --vip <lb-ip> --no-kube-vip \
  --ssh-user <user> --ssh-key ~/.ssh/<key>
```

> **Password instead of a key?** Swap `--ssh-key ~/.ssh/<key>` for `--ssh-password '<pw>'` (or
> `export CKP_SSH_PASSWORD=<pw>` and drop the flag). Every node must accept that same login.

That's the cluster up.

> **Sharing the kubeconfig with an external LB.** In the `--no-kube-vip` case ckpctl points each
> master's own `admin.conf` at *that master's* API (not the VIP) so on-node `kubectl` doesn't
> hairpin through the LB. That copy is fine on the master, but to hand the kubeconfig to someone
> else — or use it from your laptop — retarget it at the LB VIP (which is in the API-server cert
> SANs, so TLS still verifies, and you get HA across all masters):
> `sed -i 's#server: https://<master-ip>:6443#server: https://<lb-ip>:6443#' ckp.kubeconfig`.
> `ckpctl info` prints this exact line for your cluster.

To switch on the LoadBalancer + ingress that ride **inside** this bundle (offline, from m1's local
registry — `<m1>` is the first node's IP):

```bash
ckpctl addon install metallb --registry <m1>:5000 --registry-plain-http \
  --ssh-user <user> --ssh-key ~/.ssh/<key>

kubectl apply -f - <<'EOF'          # give MetalLB a free IP range on your network
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata: { name: pool, namespace: metallb-system }
spec: { addresses: ["<start-ip>-<end-ip>"] }
---
apiVersion: metallb.io/v1beta1
kind: L2Advertisement
metadata: { name: l2, namespace: metallb-system }
spec: { ipAddressPools: [pool] }
EOF

ckpctl addon install ingress-nginx --registry <m1>:5000 --registry-plain-http \
  --ssh-user <user> --ssh-key ~/.ssh/<key>
```

Verify: `kubectl get nodes` (all **Ready**) and `kubectl -n ingress-nginx get svc` (the controller
gets an `EXTERNAL-IP` from your MetalLB pool). On any failure ckpctl prints the exact cause and how to
resume. **That's the whole deploy** — the rest of this section is only for whoever *builds* the bundle.

### Build a bundle *(baker)*

**Bake-box prerequisites** (the connected box where the bundle is built):

| Need | Why |
|---|---|
| Same OS **family** as the target — Ubuntu box for an Ubuntu bundle, RHEL/Rocky 9 box for a RHEL bundle | packages are gathered with the box's own apt/dnf |
| Working apt/dnf repos + `sudo` | ckpctl auto-installs its one indexer tool (`dpkg-dev` on Ubuntu, `createrepo` on RHEL) |
| Internet (or a proxy) to `docker.io`, `quay.io`, `registry.k8s.io` — anonymous is fine | image mirroring. On a shared/NAT egress Docker Hub can rate-limit anonymous pulls — re-run (it resumes), or pull the CKP images from a private registry with `--from … --reg-user … --reg-pass …` |
| `--cni kubeovn` only: also `kubeovn.github.io` | auto-fetches the Kube-OVN chart + images (see below) — no manual `--charts`/`--images` needed for it. No access there? Pass `--no-kubeovn-fetch` and carry it manually instead, same as any other add-on |
| ~20 GB free disk | the stage dir (reused across bakes — re-bakes only fetch what changed) + the tarball |
| `ckpctl` itself — a **release build** (`ckpctl version` shows a release tag, not `dev`). The bundle carries this exact binary, so a dev build must never be baked into a bundle you ship | that's all — **no Docker, no Go, no git** |

```bash
# 1) BAKE — on the connected box (CKP images come from the public Coredge registry by default)
ckpctl bundle create --k8s-version 1.35.6 --cni calico --os ubuntu
#   -> ./ckp-bundle.tgz   (base bundle ~1 GB; a few GB when charts/add-on images are included)
#   --os rhel for RHEL/Rocky

# 2) CARRY — USB or scp, over any reachable path (no internet needed)
scp ckp-bundle.tgz user@<target>:

# 3) INSTALL — on the airgapped target: brings up the registry (:5000) + repo (:8080) as systemd
#    services from the bundle, then runs the same phased deploy against them.
mkdir -p ~/b && tar -C ~/b -xzf ckp-bundle.tgz ./ckpctl && sudo install ~/b/ckpctl /usr/local/bin/ckpctl
ckpctl bundle install --bundle ckp-bundle.tgz --ssh-user ubuntu --ssh-key ~/.ssh/id
```

`bundle install` defaults to **single node** (control-plane + worker on one host). For HA, add
`--masters <m1>,<m2>,<m3> --workers <w1>,<w2> --vip <vip>`; that host serves the registry/repo to all
nodes. `--k8s-version/--os/--cni` are read from the bundle, so you don't repeat them.

> Quote the registry creds (`#`, `$`, … are shell-special). The bundle works on any matching target —
> cloud VM or baremetal.

**Carrying add-ons (and the Kube-OVN CNI) in the same tarball.** The base bundle covers CKP + Calico
(the default CNI; `--cni cilium/kubeovn/none` skip Calico) + metrics-server, both by default — opt
out of the latter with `--no-metrics-server` on both `bundle create` and `bundle install`. `--cni
kubeovn` also auto-fetches the Kube-OVN chart + images from its upstream repo at bake time (needs
network to `kubeovn.github.io` on the bake box — no `--charts`/`--images` needed for it). Everything
else you want offline rides along via `--charts` (the chart `.tgz` files) and `--images` (a file of
image refs) — `bundle install` then seeds all of it into the local registry, no separate step:

```bash
# per-add-on image lists ship in examples/images/ — concatenate the ones you carry:
cat examples/images/openebs.txt examples/images/ingress-nginx.txt > addon-images.txt

# charts: helm pull from each add-on's source (exact repo per add-on: docs/addon-sources.md), e.g.
helm repo add metallb https://metallb.github.io/metallb && \
  helm pull metallb/metallb --version 0.15.3
helm repo add ingress-nginx https://kubernetes.github.io/ingress-nginx && \
  helm pull ingress-nginx/ingress-nginx --version 4.13.3

ckpctl bundle create --k8s-version 1.35.6 --cni kubeovn --os rhel \
  --charts metallb-0.15.3.tgz,ingress-nginx-4.13.3.tgz \
  --images addon-images.txt \
  --apt-packages socat,conntrack-tools,iptables,iproute-tc,ebtables,openssl,lvm2,nfs-utils,iscsi-initiator-utils \
  --bundle-version v1 --bundle ckp-all-v1.tgz
```

- No bake-box network access to `kubeovn.github.io`? Pass `--no-kubeovn-fetch` and carry it the same
  manual way as any other add-on: `--no-kubeovn-fetch --charts kube-ovn-v1.16.2.tgz --images
  examples/images/kube-ovn.txt` (that file also documents the exact `helm pull`/`helm template`
  commands to reproduce it by hand).
- Carrying your **own** Kube-OVN build (e.g. a site-patched fork) via `--charts kube-ovn-<ver>.tgz`?
  The auto-fetch detects it's already there and skips itself — your chart wins, `--no-kubeovn-fetch`
  isn't required for this case (only for the no-network-access one above).
- **An image you only have as a tar file** (a site-patched build that isn't in any registry — e.g. a
  fixed `virt-controller`) rides along via `--image-tars`. Point it at the `docker save`/`podman save`
  tarball; the image lands in the bundle's registry like any other, named by the repo:tag saved in
  the tar (or force one with `=`):

  ```bash
  ckpctl bundle create … \
    --image-tars virt-controller-v1.8.0-ismp-v5.tar=kubevirt/virt-controller:v1.8.0-ismp-v5
  # offline, after bundle install:
  ckpctl addon install kubevirt … \
    --virt-controller-image <registry-node>:5000/kubevirt/virt-controller:v1.8.0-ismp-v5
  ```
- `--apt-packages` defaults to the bare kubeadm set plus `openssl` (`socat`, `conntrack(-tools)`,
  `iptables`, `openssl`). `openssl` is there because the CIS profile's kubelet-serving CSR approver
  decodes each request and checks its SANs before approving, and fails closed without it — an
  airgapped node has no other way to get it. Minimal cloud images ship **none** of the extras, so
  for RHEL/Rocky use the full list above (`iproute-tc`/`ebtables` for the kube baseline,
  `lvm2`/`iscsi-initiator-utils`/`nfs-utils` for the storage add-ons); it's a no-op where a package
  is already present. Note that an explicit `--apt-packages` **replaces** the defaults rather than
  adding to them, so carry `openssl` in your own list too — that is why the command above names it.

**Production bakes — version the bundle and don't re-ship the base OS:**

```bash
# once, on a FRESH node of the target image (before anything is installed on it):
ssh <node> "rpm -qa --qf '%{NAME} %{EPOCH}:%{VERSION}-%{RELEASE}\n' | sort" > node-image-baseline.txt

ckpctl bundle create … --os rhel \
  --bundle-version v4 --bundle ckp-all-v4.tgz \
  --pkg-baseline node-image-baseline.txt \
  --registry-bin … --helm-bin …       # from-source binaries: docs/vendored-binaries.md
```

`--pkg-baseline` trims from the bundle's package repo every RPM the node image already carries.
Without it, `bundle create` packs the **full** dependency closure — including base-OS packages
(glibc, curl, openssl, python3, systemd, …) every node already has — which bloats the bundle and
makes artifact scans (Xray/grype) re-report the base OS's CVE surface against *your* bundle. The
trim is dependency-safe: an rpm the image has is still shipped if a bundled rpm requires it at a
version the image's copy can't satisfy (same-source siblings pin exact versions, e.g.
`device-mapper-event` → `device-mapper = <exact>`). The one requirement: the nodes must actually run
the image the baseline came from (the trim is recorded as `pkgs_trimmed` in the bundle manifest).
`--bundle-version` stamps an operator version label into the manifest so the bundle stays
identifiable after file renames. Keep every versioned bundle (`ckp-all-v1.tgz`, `-v2`, …) on the
bake box — never overwrite an issued one.

<details>
<summary>What <code>bundle</code> does under the hood (the manual equivalent)</summary>

Nothing is hidden — `bundle create`/`install` just automate these so the README can't drift:

**create** (connected): download the `registry` binary → start it locally → `ckpctl mirror` (images)
→ `ckpctl gather-debs|gather-rpms` (packages + full dependency closure) → copy `registry`+`ckpctl` in
→ `tar` with a manifest.

**install** (target): `tar -xzf` → install the two binaries → copy `registry-data` to
`/var/lib/registry` + run `registry` (systemd `ckp-registry`) → `ckpctl serve-repo` the packages
(systemd `ckp-apt-repo`) → `ckpctl deploy --byoh --registry <node>:5000/coredgeio --registry-plain-http
--apt-repo http://<node>:8080 --apt-packages … --masters <node> …`.
</details>

### Add more later — delta bundles

```bash
# connected box — bundle only what's new (image list + chart .tgz; images that only
# exist as a `docker save` tar go in via --image-tars):
ckpctl bundle create --images extra-images.txt --charts app-1.2.3.tgz --bundle delta.tgz
# airgapped registry node — merge images + push charts into the live stores:
ckpctl bundle load --bundle delta.tgz
# then install it like any add-on (see Add-ons):
ckpctl addon install app --chart oci://<registry>/charts/app --addon-version 1.2.3 \
  --values values.yaml --namespace app --registry <registry> --registry-plain-http
```

---

## Post-install: LoadBalancer, storage & ingress

Run these from the folder where you deployed — the cluster comes from `ckpctl-state.json`, so you only
add your SSH login (`--ssh-user … --ssh-key …`, or `--ssh-password`). For **offline**, also add
`--registry <node>:5000 --registry-plain-http`.

```bash
# 1) LoadBalancer IP (bare-metal / OpenStack — NOT public cloud, which has its own LB)
ckpctl addon install metallb
#    then apply one IPAddressPool + one L2Advertisement for your free IP range

# 2) Default StorageClass
ckpctl addon install longhorn          # or: openebs (hostpath, no raw disk needed)

# 3) Ingress controller (HTTPS) — install returns as soon as the controller is up; it then
#    prints whether the LoadBalancer got an EXTERNAL-IP and, if not, exactly what to do next
ckpctl addon install ingress-nginx

# 4) A TLS cert your apps reference (self-signed example)
kubectl create secret tls my-tls -n <ns> --cert=tls.crt --key=tls.key
```

For an **offline** run, point each chart's image values at your local registry (the same `--registry`
you deploy with).

---

## Add-ons

`ckpctl addon` installs platform add-ons using each add-on's **official, standard lifecycle** — a Helm
chart by default (run on the first master); the sanctioned exception (KubeVirt/CDI, which ship no
official chart) uses the upstream operator + CR instead. Either way, ckpctl is a convenience wrapper,
never a hard dependency — every add-on can be managed afterwards with plain `helm`/`kubectl` by someone
who has never run ckpctl. CKP-catalog charts/images come from the Coredge registries (online: public;
offline: your mirror); Kube-OVN/Rook-Ceph/KubeVirt/CDI come straight from their own open-source
upstreams (see [docs/addon-sources.md](docs/addon-sources.md) for exactly where every artifact is
pulled from — chart repo, image registry, and how to render its image list for airgap).

```bash
ckpctl addon list                                  # show the full catalog (names + versions)
ckpctl addon install monitoring        # Grafana + VictoriaMetrics + Loki (opt-in — NOT installed by default)
ckpctl addon install longhorn          # default StorageClass
```

### Configuring an add-on (`--values`)

Add-ons that need configuration take it as plain chart values via `--values` — the same file you would
pass to `helm`. Example, Cinder CSI with its OpenStack backend credentials:

```bash
cat > cinder-values.yaml <<'YAML'
secret:
  enabled: true
  hostMount: false
  create: true
  filename: cloud.conf
  name: cinder-csi-cloud-config
  data:
    cloud.conf: |-
      [Global]
      auth-url=https://<keystone>:5000/v3
      username=<user>
      password=<password>
      region=<region>
      domain-name=<user-domain, e.g. Default>
      tenant-id=<project-ID>          # the ID, not the name — see note below
storageClass:
  enabled: true
  delete: {isDefault: true, allowVolumeExpansion: true}
YAML
ckpctl addon install cinder-csi --values cinder-values.yaml
```

Two credential notes (both learned the hard way): identify the project by **`tenant-id`** — the
name form (`tenant-name`) resolves inside a single keystone domain and fails with 401 when the
project lives elsewhere (`openstack project show <name> -f value -c id` prints the ID). And prefer
an OpenStack **application credential** over a personal password (`openstack application credential
create …`, then `application-credential-id=` / `application-credential-secret=` in `cloud.conf`
instead of the username/password/tenant lines) — scoped, revocable, and no user password stored in
the cluster. [`examples/cinder-csi-values.yaml`](examples/cinder-csi-values.yaml) shows both forms.

The catalog defaults are merged first, your `--values` on top — exactly helm semantics, so `--values`
can override **any** chart value. That includes redirecting where an image is pulled from — e.g.
`controller: {image: {repository: <your-registry>/metallb/controller}}` — if you host it somewhere
other than the catalog default (images must already be reachable/seeded). To see what a chart accepts:
`helm show values <chart>` (offline: `helm show values oci://<reg>:5000/charts/<chart> --plain-http`).
Everything installed this way is a normal helm release afterwards — `helm -n <ns> list / upgrade /
rollback` works with no ckpctl involved.

**Per-add-on starter values** live in [`examples/`](examples/) — copy, edit the marked fields,
pass with `--values` (or `--addon-values` at deploy time):

| Add-on | Configuration it needs | Starter values file |
|---|---|---|
| `metallb` | L2/BGP mode; the IP pool (a CR applied after install) | [examples/metallb-values.yaml](examples/metallb-values.yaml) |
| `monitoring` | extra scrape targets (e.g. KubeVirt VM metrics) | [examples/monitoring-values.yaml](examples/monitoring-values.yaml) |
| `rook-ceph` | which disks/nodes form the Ceph cluster | [examples/rook-values.yaml](examples/rook-values.yaml) |
| `cinder-csi` | OpenStack keystone credentials (chart version auto-matches your k8s minor) | [examples/cinder-csi-values.yaml](examples/cinder-csi-values.yaml) |
| `nfs-csi` | NFS server + export path | [examples/nfs-csi-values.yaml](examples/nfs-csi-values.yaml) |
| `velero` | S3 bucket + credentials for backups; CSI snapshots also need the `snapshot-controller` add-on | [examples/velero-values.yaml](examples/velero-values.yaml) |
| `ingress-nginx` | none for NodePort-less bare use; Service is LoadBalancer — install `metallb` first or set `controller.service.type: NodePort` | — |
| `longhorn`, `openebs`, `metrics-server`, `cert-manager`, `snapshot-controller` | none — defaults work | — |
| `kubevirt`, `cdi` | none — operator-managed; KVM vs emulation auto-detected | — |
| `multus` | none — installs alongside the cluster's primary CNI, no config needed | — |
| `trident`, `powerstore`, `lightbits` | array/API credentials (backend-specific) | `helm show values` for the field names |

### Overriding an add-on's version, values, or chart

Each catalog add-on ships a pinned chart version and Coredge-mirrored images (`ckpctl addon list`
shows the versions; the exact chart + image sources per add-on are in
[docs/addon-sources.md](docs/addon-sources.md)). Override points:

| To change | Use | Example |
|---|---|---|
| chart **version** | `--addon-version <v>` | `ckpctl addon install rook-ceph --addon-version v1.20.2` |
| chart **values** — creds, StorageClass params, resources, tolerations, and any image field the chart exposes | `--values <file>` | `ckpctl addon install cinder-csi --values cloud.yaml` |
| the **whole chart** (install something outside the catalog) | `--chart <ref>` (`oci://`, `https://`, or local `.tgz`) `+ --values + --namespace` | `ckpctl addon install x --chart oci://reg/charts/x --values v.yaml` |
| **all images at once** (airgap) | global `--registry <mirror>` | every add-on image is host-swapped to the mirror |

**Not overridable per *catalog* add-on today:** pointing a catalog add-on (e.g. `rook-ceph`) at a
different chart **repo**, or swapping an individual **image** (the one exception is kubevirt's
`--virt-controller-image`) — short of a `--values` field the chart already exposes, or the cluster-wide
`--registry` swap. To run a genuinely different chart, use `--chart` (which bypasses the catalog spec).

### Upgrading an add-on

`install` and `upgrade` are the **same operation** under the hood (`helm upgrade --install`), so
upgrading a running add-on is just `addon upgrade` with what changed — run it from the deploy folder
(the cluster comes from `ckpctl-state.json`) plus your SSH login:

```bash
ckpctl addon upgrade <name> --addon-version <new-version> --ssh-user ubuntu --ssh-key ~/.ssh/id  # bump chart version
ckpctl addon upgrade <name> --values new-values.yaml       --ssh-user ubuntu --ssh-key ~/.ssh/id  # change config
ckpctl addon upgrade <name> --addon-version <v> --values new.yaml --ssh-user ubuntu --ssh-key ~/.ssh/id  # both
```

- **Manifest-mode** add-ons (`kubevirt`, `cdi`, `snapshot-controller`, `multus`) have no chart version —
  "upgrade" re-applies their operator/CR (for `multus`, its DaemonSet manifest).
- Every add-on is a **normal helm release**, so plain helm works too, no ckpctl involved:
  `helm -n <ns> upgrade <release> … / helm rollback <release>`.

### Storage & virtualization specifics

```bash
ckpctl deploy … --cni kubeovn                                        # Calico replacement (deploy-time)
ckpctl addon install rook-ceph --values examples/rook-values.yaml   # target real disks — see below
ckpctl addon install cdi                                            # install BEFORE kubevirt
ckpctl addon install kubevirt                                       # VM management
```

`deploy --addons rook-ceph,cdi,kubevirt` (or the same list from a prereq form) installs them in the
correct dependency order automatically, regardless of the order you list them in.

**Rook-Ceph** needs at least one **empty, unpartitioned, unformatted raw disk** on the nodes that will
host OSDs — `validate` checks for this and warns/fails accordingly. By default OSDs go on **worker
nodes only**, picking every disk that matches `deviceFilter: ^vd[b-z]|^sd[b-z]|^nvme[1-9]` **and** is
blank (Rook skips anything with partitions or a filesystem; boot disks `sda`/`vda` never match). A
worker with `sdc`+`sdd`+`sde` therefore contributes all three as OSDs automatically. To restrict
which disks are taken, pass a narrower `deviceFilter` (or an explicit per-node `devices:` list) via
`--values` — see [`examples/rook-values.yaml`](examples/rook-values.yaml). The RGW S3 endpoint can be
published through the NGINX ingress with the chart's own `cephObjectStores[].ingress` block (TLS
secret + hostname; complete ready-to-edit entry in the same example file). Rook also wants **CPU
headroom** — give it schedulable nodes not already saturated by other workloads (ideally ≥3 dedicated
storage nodes for a production HA layout); on a cramped cluster Rook's own reconcile jobs can't
schedule. See [docs/addon-sources.md](docs/addon-sources.md) for the full live-validation notes.

**KubeVirt** needs hardware virtualization (`/dev/kvm`, i.e. nested virtualization on a VM) on at least
one node for real VM performance — `validate` checks this and, if none is found, ckpctl automatically
installs KubeVirt with software emulation (`useEmulation: true`, logged as a NOTE). Emulation works but
is slow; it's not a production configuration. Feature gates `Snapshot`, `HotplugVolumes`,
`VMLiveUpdateFeatures` and `ExpandDisks` are enabled by default (re-running `addon install kubevirt`
re-applies the CR, so existing clusters pick them up too). A site-supplied patched virt-controller can
be pinned with `--virt-controller-image <ref>` (official `customizeComponents` mechanism; see
[docs/addon-sources.md](docs/addon-sources.md)) — every other operand stays stock upstream.

> **Note — Grafana:** it ships **only** with the `monitoring` add-on (not with the cluster), and its
> default login is `admin` / `admin`. Change it via `--values` (`grafana.adminPassword`) or in Grafana
> after first login before exposing it.

> **Monitoring — offline vs online.** For an **airgapped** cluster, bundle the stack in and install it
> as the `monitoring` add-on from the local registry (`ckpctl addon install monitoring …`), exactly like
> any other add-on here. For **online / GitOps-managed** clusters, monitoring is deployed the CKP way via
> **ArgoCD** rather than this add-on — see **[coredgeio/coredge-monitoring](https://github.com/coredgeio/coredge-monitoring)**
> for the App-of-Apps and values.

To install **any other** Helm chart (including onto an airgapped cluster), pass `--chart` (an `oci://`,
`http(s)://`, or local `.tgz`) with `--values`/`--namespace`; its images must already be in the
cluster's registry (seed with `mirror` or `bundle load`). `addon upgrade` / `addon delete <name>`
manage the lifecycle.

### Version compatibility matrix

**Supported Kubernetes versions.** ckpctl deploys any CKP Kubernetes version whose BYOH bundle is
published (`--k8s-version <ver>`). For k8s lines older than the current default, pass the matching
Calico with `--calico-version`.

| Kubernetes | Calico (default CNI) | Kube-OVN (`--cni kubeovn`) | BYOH bundle (Ubuntu) | BYOH bundle (RHEL/Rocky 9) | Live-validated by ckpctl |
|---|---|---|---|---|---|
| 1.28.3 | v3.27.2 | — (chart needs k8s ≥1.29) | ✅ | — | |
| 1.29.0 / 1.30.6 | v3.28.2 | ✅ | ✅ | ✅ | |
| 1.31.2 | v3.30.5 | ✅ | ✅ | ✅ | |
| 1.32.11 | v3.30.5 | ✅ | ✅ | ✅ | |
| 1.33.7 | v3.30.5 | ✅ | ✅ | ✅ | |
| 1.34.3 | v3.30.5 | ✅ | ✅ | ✅ | ✅ offline, Ubuntu 22/24 + RHEL 9 (HA + single-master) |
| 1.35.1 / 1.35.6 | v3.30.6 | ✅ v1.16.2 | ✅ | ✅ | ✅ offline, RHEL 9.6/9.7 + Rocky 9.7 + Ubuntu 24.04, full add-on stack |

BYOH bundle images: `coredgeio/byoh-bundle-ubuntu_20.04.1_x86-64_k8s` (all Ubuntu LTS targets) and
`coredgeio/byoh-bundle-red_hat_enterprise_linux_9_x86-64_k8s` (RHEL/Rocky 9), tagged `v<k8s-version>`.

**Add-on pins.** Every add-on version is picked to be compatible with **both** the CKP/Kubernetes
version **and** the other add-ons — this is the standing rule for anything added to the catalog,
not just these three. Current CKP target: **`v1.35.x-ckp`** (Kubernetes 1.35).

| Add-on | Pinned version | Source | k8s 1.35 | Cross-add-on notes |
|---|---|---|---|---|
| Calico (CNI, default) | v3.30.6 | Coredge (`coredgehelm`) | ✅ | default CNI |
| Cilium (CNI) | operator-set | Coredge (`coredgehelm`) | ✅ | alternative CNI |
| **Kube-OVN** (CNI) | **v1.16.2** | upstream (`kubeovn.github.io/kube-ovn`) | ✅ (chart requires k8s ≥1.29) | Calico **replacement** — `--cni kubeovn`; join CIDR must not overlap pod/service CIDRs or the node network (validated) |
| **`rook-ceph`** (Rook v1.20.2, running Ceph Squid v19.2.4 internally) | **v1.20.2** | upstream (`charts.rook.io/release`) | ✅ (supports 1.31–1.36) | one add-on — Rook is the operator, Ceph is the storage engine it runs; not separately selectable. Install **before** `cdi`/`kubevirt` — provides the default StorageClass they need. Ceph pinned to the mature Squid line (chart default is the newer Tentacle v20.2.1) |
| **KubeVirt** | **v1.8.0** | upstream operator+CR (no official chart) | ✅ (built for 1.35) | needs `cdi` for DataVolume-based disk import; needs `/dev/kvm` on ≥1 node or falls back to slow software emulation (validated, auto-detected) |
| **CDI** | **v1.65.0** | upstream operator+CR (no official chart) | pairs with KubeVirt v1.8 | install **before** `kubevirt` |
| **ingress-nginx** | chart **4.13.3** (controller v1.13.3) | upstream (`kubernetes.github.io/ingress-nginx`) | ✅ | Service is LoadBalancer — pair with `metallb` on bare-metal/OpenStack |
| **metallb** | chart **0.15.3** (controller/speaker v0.15.3) | upstream (`metallb.github.io/metallb`) | ✅ | L2 LoadBalancer; apply an `IPAddressPool` + `L2Advertisement` after install; L2/ARP not honored on public clouds |
| **snapshot-controller** | **v8.5.0** manifests | upstream manifests (no official chart) | ✅ | prerequisite for CSI snapshots (velero CSI, lightbits); already included inside `rook-ceph` |
| **multus** | **v4.3.0** manifest (thick plugin) | upstream manifest (no official chart) | ✅ | installs alongside the primary CNI, never replaces it; prerequisite some external systems (e.g. Cloud Orbiter) require before they'll install |
| cert-manager | chart **v1.19.2** | Coredge (`coredgehelm`) | ✅ | CRDs installed by the chart |
| metrics-server | chart **3.13.0** (image v0.7.2) | Coredge (`coredgehelm`) | ✅ | `kubectl top` / HPA |
| cinder-csi | **auto per k8s minor**: 1.35→2.35.0, 1.34→2.34.1, ≤1.33→2.33.1 | Coredge (`coredgehelm`) | ✅ | sidecar/plugin tags track the chart version |
| **velero** | chart **11.4.0**, server+CLI **v1.17.1**, plugin **v1.13.1**, `kubectl` hook **1.33** | chart: Coredge (`coredgehelm`); images: `docker.io/velero/*` + `docker.io/bitnamilegacy/*` (not Coredge-mirrored — why `.Img` redirection was needed for offline) | ✅ | needs `snapshot-controller` for the CSI-snapshot path (file-level backup via Node Agent works without it); CLI kept equal to the server tag — `velero version` warns on any mismatch |
| monitoring / longhorn / openebs / CSI drivers | see [docs/addon-sources.md](docs/addon-sources.md) | Coredge (`coredgehelm`) | ✅ | — |

**Catalog:** `monitoring`, `metallb`, `ingress-nginx`, `metrics-server`, `cert-manager`, storage —
`longhorn`, `openebs`, `cinder-csi`, `nfs-csi`, `trident`, `powerstore`, `lightbits`, **`rook-ceph`**,
`snapshot-controller` — `velero` (backup), **`kubevirt`**/**`cdi`** (VM management + disk import), and
**`multus`** (additional pod network interfaces via CRs).
Run `ckpctl addon list` for the live list + one-line summaries.

---

## Security & CIS hardening

Deploy with the **CIS profile** to tighten the control plane and node files in one step:

```bash
ckpctl deploy --hardening cis  <…same flags as above…>
```

`--hardening cis` tightens the control plane at kubeadm time (apiserver strong TLS ciphers,
`NodeRestriction`, `service-account-lookup`, bounded lifetime for admission-injected projected
service-account tokens, kubelet
certificate verification; controller-manager/scheduler `bind-address=127.0.0.1`; kubelet
`readOnlyPort=0`, `serverTLSBootstrap`, cert rotation, idle timeout) **and** applies the node-level
file permissions/ownership (etcd dir, PKI certs, kubeconfigs, static-pod manifests, the kubelet unit
and its kubeadm drop-in).
API-server audit logging is configured on every master under either profile. The default profile
(`baseline`) keeps the lighter CKP defaults.

**`anonymous-auth` is deliberately left enabled, including under `cis`.** CIS 1.2.1 asks for it to be
disabled, but `kubeadm join` reads the `kube-public/cluster-info` ConfigMap *anonymously* during
discovery — it has no credentials yet — so turning it off breaks every control-plane and worker join
with `cluster-info: Unauthorized`. This is a documented kubeadm exception; the exposure is bounded by
the minimal RBAC kubeadm puts on `cluster-info`, which lets an anonymous caller read nothing else.
A scan reports 1.2.1 as a **manual WARN** on the cis-1.12 benchmark, not a FAIL — verified on a
live scan. WARN is not gated, so there is nothing for the deviation file to excuse and no waiver is
shipped for it; this paragraph is where the exception is recorded and reviewed. Were a future
benchmark to score it as a FAIL, it would gate, and a waiver would have to be written and signed off
then — deliberately, rather than being carried forward by a file nobody re-read.

**Kubelet serving certificates need approving.** CIS 1.2.5 makes the apiserver verify the kubelet's
serving certificate, which only works if that certificate is signed by the cluster CA — so the CIS
profile also sets `serverTLSBootstrap`, and each kubelet then requests its certificate through a
CSR. kube-controller-manager signs those but does not approve them, and nothing in a stock kubeadm
cluster does. ckpctl approves them on deploy, on node add and after an upgrade or rollback.

Upgrading a cluster that was deployed **before** ckpctl set `serverTLSBootstrap` does not turn 1.2.5
on by itself. `kubeadm upgrade apply` re-renders from the cluster's stored configuration, and fields
ckpctl only writes at `kubeadm init` time are not added to it — the same limitation the audit policy
has. Those kubelets therefore request no serving certificate, the approval sweep finds nothing, and
a scan still reports 1.2.5 as failed. Retrofitting it means patching the `kubeadm-config` and
`kubelet-config` ConfigMaps and rolling the control plane and kubelets, which is tracked separately.
A cluster deployed with `--hardening cis` on this version is unaffected.

On deploy and on node add it also **waits** for the nodes it just joined to actually hold an
approved certificate, up to three minutes, and fails naming the node if one never does. A kubelet
files its request asynchronously, so a single sweep can run before the request exists, approve
nothing, and report a success that leaves that node unreachable for `logs` and `exec`. If it does
fail, the message says which node and what was left pending; fix that and re-run
`ckpctl cis approve-kubelet-certs`.

A node counts as settled when it has no request still pending **and** the apiserver can complete a
TLS handshake with its kubelet — `kubectl get --raw /api/v1/nodes/<node>/proxy/healthz`. Because the
apiserver runs with `--kubelet-certificate-authority`, that call succeeds only if the kubelet is
serving a certificate signed by the cluster CA and valid for the address the apiserver dialled. It
asks the live question, of the party whose opinion decides whether `logs` and `exec` work.

Looking for an approved CSR object instead would be wrong: kube-controller-manager deletes an
approved, issued request one hour after approval, so an established healthy node has no request to
find. The live check also needs no reasoning about which node incarnation a request belongs to — a
certificate left behind by a previous node of the same name fails the handshake on the address, not
on a timestamp.

A retry of `add-nodes` after such a failure waits for the whole inventory rather than sweeping once
and returning: that retry is the run most likely to be looking at a node that still has nothing.
Nodes already serving an accepted certificate satisfy the wait on the first look. If it does fail,
the message prints what the apiserver actually said for each node.

It is **not** a controller and does not watch. Certificate rotation raises a fresh CSR as the old
certificate nears expiry, and if no ckpctl operation has run since, that CSR sits pending and the
apiserver loses access to that kubelet — `kubectl logs` and `exec` fail against it. Clear pending
requests with:

```bash
ckpctl cis approve-kubelet-certs
```

Only kubelet-serving requests from `system:node:*` are approved. A kubelet-serving request from any
other identity is reported and left for a human; requests for other signers are not this command's
business and are passed over silently, so this is not an inventory of everything pending. The request body is decoded and checked too, not just who sent it: its subject must
name the requesting node, and every subject alternative name must be an endpoint that node owns.

**What counts as owning an endpoint is decided by your inventory, not by the node.** A node must be
in the cluster config, and a name or address is acceptable only if that config gives it to that node
— its name, its `mgmt_ip`, its `node_ip` — *and* the Node object carries it. Checking the Node
object alone is not enough, and this is not a theoretical distinction: a `system:node:<name>`
credential may update its own Node, and `status.addresses` is the field the kubelet exists to
report, so `NodeRestriction` does not police it. A stolen kubelet credential could therefore write
the endpoint it wanted into its own Node status and then request a certificate for it. A node ckpctl
does not know about is reported and left pending, because there is no operator-written list of what
it owns.

Names and addresses are checked separately — a `DNS:` name against the node's hostname entries and
its own name, an `IP Address:` against its addresses — and addresses are compared as addresses, so
`fd00::1` and `FD00:0:0:0:0:0:0:1` are recognised as the same one. Anything that cannot be decoded,
read or understood leaves the request pending rather than approved.

Verify a cluster against the benchmark:

```bash
ckpctl cis-scan          # runs kube-bench, prints PASS/FAIL/WARN per section
```

**The scan gates on its own result, and checks the report against kube-bench's own count.** Any FAIL
that is not in the deviation list fails the command. So does a report the scan cannot fully read: the
per-status totals kube-bench prints (`== Summary total ==`) must match what ckpctl parsed out of the
report, or the command fails rather than concluding a cluster is clean from results it did not
understand. A truncated Job log, or a kube-bench whose output format this ckpctl does not know, is a
scan that proved nothing — not a pass. `--report-only` does **not** exempt that; it exempts unwaived
FAILs on a cluster that was actually measured.

The same rule applies before the Job even starts. `cis-scan` removes the previous run's Job and
applies a fresh one, and it now fails if either step fails, rather than carrying on. A Job that could
not be cleared is a Job the scan would then have waited on — it already carries `condition=complete`,
so the wait returns immediately and the *previous* run's logs are read as this one's. A stale
measurement of a cluster as it used to be is not a measurement of it now.

**The shipped waiver file is a starting point, not a default.** `cis-scan` reads `cis-waivers.conf`
in the working directory. Nothing puts one there, so until you ask for it the waiver set is empty
and every FAIL gates, including the 1.1.12 scanner false positive. That is deliberate: a deviation
is an accepted risk, and ckpctl will not accept one on your behalf because it happened to ship with
the binary. The scan says which file it read, or that it read none.

The reviewed set is carried **in the binary**, so it is available on a disconnected site where the
repository is not:

```bash
ckpctl cis-scan --write-waivers          # writes cis-waivers.conf here; refuses to overwrite
```

Read it before you rely on it. Every entry is an accepted risk and its justification is what an
auditor will read. The same file is browsable at `examples/cis-waivers.conf`; a test keeps the two
byte-identical.

**A deviation that blames the scanner is checked against the host.** In `examples/cis-waivers.conf`,
an entry may carry a `verify:` field naming a host check that must hold for the waiver to apply:

```
rule: 1.1.12
benchmark: cis-1.12
verify: etcd-data-dir-ownership
justification:
  …
```

The shipped 1.1.12 waiver uses it. That control asks that `/var/lib/etcd` is owned by `etcd:etcd`; it
is, but kube-bench reads it from inside a container whose image has no `etcd` user, so it cannot
resolve uid 998 to a name and reports a FAIL. `verify: etcd-data-dir-ownership` makes `cis-scan` read
the *numeric* owner on every master and compare it to the ids `etcd` resolves to there — the
comparison kube-bench cannot make. If the directory is not actually etcd-owned, the waiver does not
apply and 1.1.12 fails the scan like any other control. A waiver naming a check ckpctl cannot perform
is refused at parse time.

**Every field of a waiver is checked against something that can actually match.** `benchmark:` must
name a revision from the table ckpctl carries — kube-bench v0.16.0's, which v0.15.6 matches
exactly — `verify:` a host check ckpctl can perform, and `rule:`
a kube-bench control id — dotted decimal, like `1.2.1`. An entry that cannot match anything is worse
than no entry at all: the file reads as though a control were covered, the deviation document lists
it as an expected failure, and the control still gates when the scan runs. Note that `#` starts a
comment only at the beginning of a line, so `rule: 1.2.1 # scanner false positive` makes the comment
part of the id, and is refused for that reason. A record that gives `benchmark:` or `verify:` but no
`rule:` is refused as well, naming the line it starts on: it excuses no control, so it was never
going to do anything, and it used to be taken for the blank space between entries and dropped
without a word — a file whose entries were all malformed that way parsed clean with an empty list.

**`--benchmark` is checked against the table ckpctl carries, and only when `--image` selects a
kube-bench that table describes: v0.16.0 and v0.15.6, the two tags the bundle ships, whose version
mappings are identical.** Point `--image` at any other kube-bench and `--benchmark` is taken as given
rather than refused — the escape hatch exists precisely so a newer scanner carrying a revision ckpctl
has never heard of can be run, and refusing it while quoting v0.16.0's list back as the reason made
the flag useless for that. The name still has to be a well-formed benchmark name, and the scan header
and the deviation document both say the pin went unchecked, so nothing implies a validation that did
not happen.

**The published deviation list is scoped to the benchmark it names.** `--deviations` renders only the
waivers that apply to the resolved revision, because those are the only ones `cis-scan` will act on.
The same rule may be waived under several revisions in one file; entries belonging to another one are
counted and named as out of scope rather than listed, so the document and the gate cannot disagree.

**A waiver nothing answers is reported as INERT.** After gating, the scan names every in-scope
waiver whose rule no control in the report mentions, with the file and line it came from. Shape
checks cannot find these: `1.2.999` is a perfectly well-formed kube-bench id that no benchmark
carries, `1.1` is a section heading rather than a control, and a rule renumbered between revisions
looks right and matches nothing. Such an entry is still published in the deviation document as an
expected failure, so it reads to an auditor as a control that was considered while it excuses
nothing — and the day that control really fails, the scan fails and tells you to waive a rule your
file already claims to waive. It is reported, not gated: a control may legitimately not run on this
node's targets, and failing a scan over the deviation file would be the worse error.

**One entry per rule per benchmark.** A second entry for the same pair is refused at parse time
rather than merged, because every lookup takes the first match — a duplicate carrying `verify:`
would sit behind one that does not, and the check it advertises would never run. The same rule id
under two *different* benchmarks is fine, and is how a deviation is carried forward once someone has
re-read it against the newer revision.

**State `benchmark:` and `verify:` once per entry.** A repeated key silently replaces the earlier
one, so `verify: etcd-data-dir-ownership` followed by a bare `verify:` would leave the rule waived
with nothing proving it — the entry still reads as though the claim were being checked. Both are
refused at parse time, naming both lines. `justification:` is the exception: it may be continued
after another key, because a second one appends rather than replaces.

> **`cis-scan` needs kube-bench in your registry.** It runs upstream `aquasec/kube-bench` as a Job
> in the cluster, so the CLUSTER must be able to pull that image — running ckpctl itself from a
> connected machine does not help, because the pull happens on the node. The image is not part of
> the default CKP image set, so seed it one of these ways:
>
> - `ckpctl bundle create --with-kube-bench …` at bake time, which carries both kube-bench tags
>   inside the bundle (opt-in, ~180MB) so `cis-scan` works with no further mirroring — this is the
>   route `cis-scan` itself names when it finds a bundle baked without it; or
> - `ckpctl mirror --images <file> --to <your-registry>` from a machine that can reach Docker Hub,
>   with `docker.io/aquasec/kube-bench:<tag>` in that file — `--images` mirrors arbitrary refs,
>   preserving repo paths; or
> - pre-seed it by any other route and pass `--image <registry>/aquasec/kube-bench:<tag>`.

---

## Day-2

```bash
ckpctl node add      --masters <new-m>          # or --workers <new-w>
ckpctl node cordon   --remove <ip-or-name>[,...]  # mark unschedulable; nothing running is disturbed
ckpctl node uncordon --remove <ip-or-name>[,...]  # reverse a cordon
ckpctl node drain    --remove <ip-or-name>[,...]  # cordon + live-migrate VMs + evict pods; nothing deleted
ckpctl node remove   --remove <ip-or-name>[,...]  # drain, THEN permanently remove + kubeadm-reset
ckpctl upgrade --k8s-version <target>             # rolling Kubernetes upgrade (below)
ckpctl cluster-backup schedule ...                # control-plane disaster recovery (below)
ckpctl uninstall                                  # reset nodes (--purge-packages also removes CKP/containerd)
```

**`node add` refuses up front if any admission webhook's backing Service is missing** (a dangling
webhook left behind by an add-on's own uninstall, e.g. Longhorn's, can silently block kubeadm's node
join). The error names the specific config and webhook entry — restore the Service, or remove just
that entry rather than the whole config if it has others.

**`--remove` and `--seed`, not `--masters`/`--workers`.** `cordon`/`uncordon`/`drain`/`remove` take a
comma-separated `--remove <ip-or-name>[,...]` naming exactly the target node(s), matched against the
cluster's *current* topology — read from `ckpctl-state.json` if you're running from the deploy
directory, or discovered **live** from any already-reachable cluster member via `--seed <ip-or-vip>`
if you're not (the same way `kubectl` never needs a state file, only API reachability — run these from
your own machine, a master, or anywhere else that can reach the cluster). `--masters`/`--workers` are
not accepted on any of the four — those flags mean "nodes to *add*" on `node add`, and reusing them
here with a different meaning is exactly what caused a real incident (a `--masters <ip>` intended to
remove one master instead deleted every worker); passing them is rejected outright with an error
pointing at `--remove`/`--seed`.

**Every one of the four prints a specific warning — which node(s), by name — and then requires you to
type the literal `YES` at an interactive prompt**, unless you pass `--yes` to skip straight past it (the
warning still prints either way) — for scripted/CI use, where nothing is there to type it.

**`remove` is the most destructive — permanent, cluster-wide.** `cordon`/`uncordon` touch nothing
running. `drain` moves pods and live-migrates any KubeVirt VMs elsewhere, and never deletes the node
itself — but it is not side-effect-free: it runs with `--delete-emptydir-data` (any `emptyDir` volume
contents on that node are gone for good, by design — that's what makes the pod evictable at all) and
`--force` (a pod with no owning controller — not part of a Deployment/StatefulSet/DaemonSet/Job — is
removed outright rather than left blocking the drain). `remove` drains first (so it inherits both of
those effects too), then permanently deletes the node from the cluster and
`kubeadm reset`s it — this cannot be undone. Removing a **master** additionally: refuses more than one
master per `--remove` (a live etcd health check only ever runs once, up front — a second removal in the
same call is never re-verified against the quorum the first one just changed; remove masters one at a
time, each freshly checked), refuses if it would leave zero masters (a single-master cluster can't
remove its only master — that destroys the control plane, not just shrinks it; use `ckpctl uninstall`
if that's the actual intent), refuses if etcd isn't currently reporting healthy (removing a master on
top of an existing problem risks losing quorum entirely), and warns — without blocking — if the masters
remaining afterward land on an even number (2 tolerates zero etcd failures, same as 1; 4 tolerates one,
same as 3, so an even count never buys you anything). Removing any node with a Rook-Ceph OSD on it
waits for Ceph to re-replicate that OSD's data
onto the remaining OSDs before proceeding — NFS and NetApp (Trident) backends are external, network
storage, so a node holds none of their data and this is a no-op for them.

`uninstall` needs `--yes` to proceed and takes the inventory from `ckpctl-state.json` (in the
current directory) if you don't pass `--masters/--workers/--ssh-*`. It kubeadm-resets every node
and scrubs the k8s/CNI/registry state (`/var/lib/kubelet`, `/etc/cni`, `/etc/containerd/certs.d`,
the registry `/etc/hosts` alias, CNI links, iptables) so the host is blank again. It does **not**
touch any external load balancer.

**Uninstall → reinstall (clean redeploy).** `uninstall` clears the deploy checkpoints (any in-flight
upgrade, and any installed cluster-backup schedule) in `ckpctl-state.json` when it finishes —
including when the reset itself partially fails on some node, and regardless of whether this
invocation's inventory came from the local state file or an explicit `--prereq`/`--cluster-config` —
so a following `deploy`/`bundle install` re-runs every phase instead of finding a stale "already
completed" map and silently reporting success against a cluster that no longer exists. The state
file also gets a `destroyed_at` stamp; `ckpctl info --state` refuses to report a destroyed cluster's
inventory as though it were live.

```bash
export CKP_SSH_PASSWORD=<pw>            # or use --ssh-key; needed so uninstall can reach the nodes
ckpctl uninstall --yes                  # reset every node in ckpctl-state.json, clear its checkpoints
# then re-run your `ckpctl bundle install …` / `ckpctl deploy …` line
```

### Control-plane backup & restore (`ckpctl cluster-backup`)

Disaster recovery for the control plane itself — etcd's data plus the cluster's PKI (certificate
authorities) — entirely over SSH, with **no dependency on the API server**. This is the piece an
in-cluster tool structurally cannot provide: if the API server is down, an in-cluster backup tool
has nothing to talk to. `ckpctl cluster-backup` complements that kind of tool rather than
replacing it — use an in-cluster backup for namespace/application-level restore into a *healthy*
cluster; use `ckpctl cluster-backup` to rebuild the control plane itself when the cluster is *not*
healthy, up to and including total loss of every master.

```bash
# one-time: install an automatic backup schedule on every master
ckpctl cluster-backup schedule \
  --pubkey-file operator-public.asc --interval 12h \
  --s3-endpoint minio.internal:9000 --s3-bucket ckp-backups --s3-prefix cluster1 \
  --s3-access-key <key> --s3-secret-key <secret>            # self-hosted default: --s3-path-style=true

# manual, on-demand snapshot (e.g. right before a risky change)
ckpctl cluster-backup backup --pubkey-file operator-public.asc --s3-* ...

# were the last 5 scheduled backups actually taken?
ckpctl cluster-backup status --last 5                        # exit non-zero if the newest failed or is overdue

# do the last 5 backups decrypt to structurally valid snapshots?
ckpctl cluster-backup verify --privkey-file operator-private.asc --last 5

# restore — auto-detects in-place vs single-survivor from live reachability. Every restore prints
# a specific warning and requires typing the literal YES at a real terminal, unless you pass --yes
# to skip it for scripted/CI use (the warning still prints either way) — this is the most
# destructive command in ckpctl, so make sure your automation surfaces that warning somewhere an
# operator will actually see it. For this non-bootstrap (in-place) form, --yes does NOT skip
# confirmation when the cluster looks healthy (every master reachable, etcd quorum up) — that case
# always needs an interactive YES. --bootstrap below has no such carve-out.
ckpctl cluster-backup restore --privkey-file operator-private.asc --s3-* ...
#   all masters reachable + etcd healthy -> the warning calls this out explicitly (use `node remove`/
#   `node add` instead if you just want to replace hardware, not restore over live data)
#   some masters unreachable             -> restores onto the survivor(s)
#   zero masters reachable               -> refuses, points at --bootstrap

# total loss: rebuild from nothing but the backup, onto a NEW (or replacement) topology
ckpctl cluster-backup restore --bootstrap --privkey-file operator-private.asc --s3-* ... \
  --masters <new-ip> --vip <new-or-same-vip>                 # same flags as any other ckpctl command
# then join the rest of the topology normally:
ckpctl node add --masters <other-new-ips> --workers <new-worker-ips>

# remove the schedule (tears the timer + pubkey + S3 config off every master)
ckpctl cluster-backup schedule --remove --masters <existing masters...>
```

**Other flags worth knowing about** (full list: `ckpctl cluster-backup <verb> -h`):
- `--s3-region` (default `us-east-1`) / `--s3-insecure` (plain HTTP, or skip TLS verification for a self-signed endpoint) round out the `--s3-*` set alongside `--s3-path-style`.
- `--from-node <name-or-ip>` on `backup` picks which master to snapshot (default: the bootstrap master).
- `--backup-file <path>` on `restore` restores from an already-downloaded encrypted backup instead of fetching S3's latest — the etcd image needed for `--bootstrap` is sealed inside the encrypted payload itself (read back out on decrypt, not from any sidecar file), so this works the same way as an S3 fetch; pass an explicit `--etcd-image <ref>` only to override it, or for a backup taken before this field existed.
- `--privkey-passphrase` (or `$CKP_PRIVKEY_PASSPHRASE`, kept out of argv/shell history the same way `--ssh-password`/`$CKP_SSH_PASSWORD` is) on `restore`/`verify` unlocks a passphrase-protected `--privkey-file`. A passphrase-free key needs neither — the common case for an unattended DR credential.

**How the schedule works.** `schedule` pushes the operator's GPG **public** key (never the private
key — asymmetric encryption, so a compromised master can encrypt a backup but never decrypt one),
an S3 write-only credential, and a copy of the `ckpctl` binary itself to every master, then installs
a systemd timer whose `ExecStart` is `ckpctl cluster-backup tick` — deliberately a real Go command
reusing the same S3/GPG code this whole feature already uses, not a shell script re-implementing
S3 request signing. The timer fires independently of Kubernetes (a systemd `OnUnitActiveSec` timer,
not a CronJob — a workload scheduled *by* the cluster can't save you when the cluster is what's
lost) and coordinates across masters via an atomic etcd compare-and-swap, so exactly one master
backs up per tick regardless of how many are configured. `node add`/`node remove` automatically
propagate/remove the schedule on masters that join or leave afterward.

**Nodes never delete backups.** Retention is an S3 bucket lifecycle policy you configure once —
node credentials are write-only, and every write is create-only (`If-None-Match: "*"`), so a node
behaving normally (or with a bug) can never overwrite or erase a prior backup. A genuinely
compromised node still holds a valid signing credential, though, and nothing stops it from omitting
that header on its own request — closing that requires the **bucket** to refuse it too (an Object
Lock/WORM bucket policy, or one denying writes without `If-None-Match: "*"`), the same one-time
setup as the lifecycle policy above. If the S3-compatible endpoint itself doesn't support conditional
writes on PUT (support is uneven — a 2024-era S3 feature), ckpctl detects that specifically and falls
back to a plain unconditional PUT with a `WARN` on the node's log, rather than failing every backup
outright; in that case the bucket-side control above is the *only* guarantee in effect, not a backstop
to a client-side one.

**Cross-site restore** (`--bootstrap` onto a genuinely different site, not just replacement hardware
at the same IPs) works the same way as same-site bootstrap: `kubeadm init` mints fresh certificates
from the backup's preserved CA for whatever SANs the *new* `--masters`/`--vip` specify, so there's
nothing site-specific to reconfigure by hand.

**Known limitation, disclosed rather than assumed away**: `ckpctl cluster-backup verify` proves a
backup decrypts to a structurally valid etcd snapshot — it does not prove a live restore succeeds.
A full restore drill (periodically actually running `ckpctl cluster-backup restore` against a test
cluster) is the only way to be certain restores work, and isn't something `verify` can substitute for.

### Backup & restore (`ckpctl velero`)

A thin wrapper around the official [Velero](https://velero.io) CLI — not a reimplementation.
`ckpctl velero install` gets the server running and its S3 backup location configured; every other
verb is passed straight through to the real `velero` binary on the bootstrap master, so Velero's own
controller/CRDs do all the actual backup/restore/scheduling work:

```bash
ckpctl velero install \
  --s3-endpoint minio.internal:9000 --s3-bucket ckp-backups \
  --s3-access-key <key> --s3-secret-key <secret>            # MinIO/self-hosted default: --s3-path-style=true
# AWS S3 instead of a self-hosted target: add --s3-region + --s3-path-style=false

ckpctl velero backup create daily --schedule "0 2 * * *"    # or: ckpctl velero schedule create daily --schedule "0 2 * * *"
ckpctl velero get backups
ckpctl velero restore create --from-backup daily
ckpctl velero backup logs daily                             # any other velero verb works the same way
ckpctl velero uninstall
```

Passthrough commands (anything other than `install`/`uninstall`) always resolve the target cluster
from `ckpctl-state.json` in the working directory — run them from the deploy directory, same as
`addon`/`node`. There's no `--masters` override for these specifically: velero's own flags (e.g.
`--schedule`) can't be reliably told apart from ckpctl's common flags in one combined argument
stream, so this stays simple on purpose rather than risk silently mis-parsing one for the other.

`--values <file>` on `install` layers on top of the generated S3 config as its own real Helm `-f` (a
genuine deep-merge, not a raw file concatenation) — safe to override just `configuration.logLevel`,
say, without losing the backup storage location.

`install` sets `provider: aws` (Velero's own documented convention for any S3-compatible target, not
literally AWS) and pins `velero/velero-plugin-for-aws:v1.13.1` as the required object-store plugin
`initContainer` — the catalog's own values (verified against the real chart, not guessed: it ships
none of this by default and says so — "at least one plugin provider image is required") set it up so
a plain `ckpctl velero install --s3-*` works without the operator needing to know that. Image
references (server, plugin, and the chart's kubectl CRD-install hook) correctly redirect to the local
mirror offline, the same way every other upstream-sourced add-on in this catalog does.

For offline/airgapped installs, `bundle create --with-velero` carries the `velero` CLI binary in the
bundle (opt-in, ~50MB, most bundles don't need it) — see [vendored-binaries.md](docs/vendored-binaries.md).
Without it, `ckpctl velero install` downloads the pinned release directly onto the bootstrap master,
which needs internet access for that one step.

### Rolling Kubernetes upgrade (`ckpctl upgrade`)

Upgrade the cluster's Kubernetes version — control plane, kubelets, containerd and core
images — as a **staged, resumable rolling operation**. Run it from the deploy folder
(inventory comes from `ckpctl-state.json`):

```bash
ckpctl upgrade --k8s-version 1.35.6 --ssh-user <user> --ssh-key ~/.ssh/<key>
```

Phases: `upgrade-validate → etcd-backup → control-plane-upgrade → workers-canary →
workers-upgrade → post-validate`.

- **Pre-flight first**: current version read live from the cluster, skew enforced (one
  minor per hop, free patch hops), the target bundle checked to exist, etcd health and
  disk headroom verified — all **before anything is touched**.
- **etcd snapshot + pki/manifests backup** on the boot master is the rollback anchor
  (mandatory by default; `--skip-etcd-backup` to opt out).
- Masters go serially (`kubeadm upgrade apply` on the boot master, `upgrade node` on the
  rest); the target packages come from the same **signed BYOH bundle** a deploy uses.
- **Canary**: the first worker (or `--canary <node|count>`) upgrades alone, then the run
  **pauses** so you can verify workloads on it — re-run the same command to continue
  (`--no-canary` for fully unattended). Remaining workers roll one at a time behind a
  cordon+drain (PDBs respected, `--drain-timeout` tunable).
- **Stop anywhere, resume anytime**: every phase and every node is checkpointed —
  Ctrl-C, `--pause-after <phase>`, a failure, or the canary pause all resume by
  re-running the same command (`--from <phase>` forces).
- Success per node means **Ready at the target version** — verified from the API, not
  assumed. `post-validate` additionally waits for kube-system to settle.

```bash
ckpctl upgrade status     # live progress: per-phase + per-node, rollback anchor
ckpctl upgrade history    # every past run: from -> to, when, result, backup path
ckpctl upgrade rollback   # roll BACK to the previous version (same staged flow in
                          # reverse; target auto-resolved from the upgrade history)
ckpctl upgrade restore --yes   # DISASTER RECOVERY: rebuild etcd from a backup snapshot
```

**`rollback` vs `restore`** — `rollback` moves the *versions* back and keeps every
byte of cluster data; `restore` rewinds the **data itself** to the moment of the
snapshot, discarding everything created after it. Reach for `restore` only when the
data is the problem (a corrupt or lost etcd), and always with `--yes`:

```bash
ckpctl upgrade restore --yes                                  # newest backup in the history
ckpctl upgrade restore --backup master-1:/var/lib/ckpctl-backups/<ts> --yes
```

A stacked-etcd restore cannot be done member-by-member — it mints a new cluster ID —
so ckpctl stops the control plane on **all** masters, rebuilds every member's data
dir from the **same** snapshot, then brings them back and waits for quorum plus a
serving apiserver. It runs `etcdutl` out of the cluster's own etcd image via
`ctr` (the host has no etcd binaries and the apiserver is down), so it works
offline. The previous data dir is kept at `/var/lib/etcd.ckpctl-old` on each master.

**Offline**: identical, once the target version's artifacts are in the local stores —
bake on the connected box, carry the tarball in, load it, then run the same command:

```bash
# connected bake box
ckpctl bundle create --k8s-version 1.35.6 --cni calico --os ubuntu --bundle ckp-1.35.6.tgz
# airgapped registry node: merge the new images/packages into the live stores
ckpctl bundle load --bundle ./ckp-1.35.6.tgz     # -> "loaded CKP bundle (k8s 1.35.6): N image(s) …"
# then the ordinary upgrade — everything comes from <node>:5000 and <node>:8080
ckpctl upgrade --k8s-version 1.35.6 --ssh-user <user> --ssh-key ~/.ssh/<key>
```

**Flags**

| Flag | What it does |
|---|---|
| `--k8s-version <v>` | the target version (required) |
| `--canary <node\|count>` | which worker(s) go first (default: the first worker) |
| `--no-canary` | no canary pause — fully unattended |
| `--drain-timeout <dur>` | per-worker drain budget (default `5m`); raise it when PDBs are tight |
| `--pause-after <phase>` | stop cleanly after a phase; resume by re-running |
| `--from <phase>` | force a re-run from that phase |
| `--skip-validation` / `--skip-etcd-backup` | escape hatches; skipping the backup removes your rollback anchor |

**If it stops.** Whatever the reason — a failure, `--pause-after`, the canary pause, or
Ctrl-C — re-run the exact same command: completed phases and already-upgraded nodes are
skipped. `ckpctl upgrade status` shows where it stopped and prints the resume command.
A drain that a PodDisruptionBudget blocks fails with that named as the cause; fix the
budget (or raise `--drain-timeout`) and re-run.

**CKP versioning note**: the kubeadm *binary* reports `v<ver>-ckp` while the control-plane
*images* are tagged with the bundle's release tag (e.g. `v1.35.6-rc1`) — ckpctl targets the
image tag automatically and handles kubeadm's pre-release ordering; nodes report
`v<ver>-ckp` when done.

### Upgrading the ckpctl binary (e.g. picking up a bug fix / hotfix)

ckpctl is one static binary with no daemon and no on-cluster footprint — swapping it never
touches a running cluster:

```bash
sudo install -m0755 ./ckpctl-new /usr/local/bin/ckpctl && ckpctl version
```

- **Online or offline, it's the same swap** — only how the ~10 MB binary reaches the box differs
  (download it directly online; carry it in by USB/scp for an airgapped site). Nothing on the
  cluster changes.
- State files (`ckpctl-state.json`) are read by the new binary as-is — day-2 commands
  (`addon`, `node add/cordon/uncordon/drain/remove`, `deploy --from <phase>`) keep working.
- **Offline sites: carry just the new binary (~10 MB).** A ckpctl bug never requires a new
  bundle — re-bake only when the bundle's *contents* (images/charts/OS packages) must change.
- `bundle install` (re)installs the bundle's own ckpctl **unless a newer one is already on disk**
  (it version-compares and keeps the newer), so a hotfix binary you dropped in survives staging.
- Interrupted mid-deploy by a bug? Swap the binary, then resume from the failed phase:
  `ckpctl deploy --from <phase> ...` — every completed phase is checkpointed in the state file.
- Every mutating command writes a full transcript (each remote step + its output) to
  `ckpctl-run-<cmd>-<timestamp>.log` and, on failure, prints a FAILURE SUMMARY with the cause —
  the failed step is an ordinary ssh/kubeadm/helm command you can re-run by hand straight from
  the transcript, then resume.

---

## Reference

### Supported operating systems

| OS | Status |
|---|---|
| Ubuntu 20.04 / 22.04 / 24.04 | ✅ supported |
| RHEL / Rocky 8.5 / 9.x | ✅ supported |

Pick the family with `--os ubuntu` (default) or `--os rhel` (aliases `rocky`/`redhat`). One RedHat
bundle covers RHEL/Rocky 8.5 and 9.x. The cluster is assumed homogeneous (all one family).

**SELinux (RHEL/Rocky):** supported modes are **Permissive** or **Disabled**. Nothing to prepare —
the baseline phase sets Permissive itself (`setenforce 0` + persists `SELINUX=permissive` in
`/etc/selinux/config`), and `validate` reports a node still Enforcing as a WARN so you know it will
be changed. Running the cluster Enforcing is not supported.

### Networking

`--cni calico` (default, Calico v3.30.6), `--cni cilium`, or `--cni kubeovn` (v1.16.2 — an OVN/OVS SDN
CNI offered as a Calico replacement; see the [version compatibility matrix](#version-compatibility-matrix)).
The pod CIDR is set with `--pod-cidr` and the service CIDR with `--service-cidr` (both must match the
CNI). Kube-OVN additionally needs `--join-cidr` (the node↔pod join subnet — default `100.64.0.0/16`,
must not overlap the pod/service CIDRs or the node network) and `--ovn-tunnel-type` (`geneve` default,
or `vxlan`/`stt`); `validate` gates on any overlap.

Pick the host NIC with `--network-interface <name>` — it drives **both** Calico's address autodetection
and the kube-vip VIP binding; empty means auto-detect. NIC
names do **not** need to match across nodes when auto-detecting. `--kube-vip-interface` overrides the
NIC for kube-vip only, and `--calico-mtu` overrides the Calico MTU (default: auto).

### Make targets

```bash
make build      # local binary -> dist/ckpctl
make vet test   # static checks + unit tests
make check      # what CI runs: build + vet + lint + race tests  <- run this before pushing
make check-all  # the repo-wide lint backlog; not a gate, a burn-down list
make dist       # static linux amd64 + arm64
make dryrun     # preview a full deploy with --dry-run
```

`make check` needs `golangci-lint` at the version CI pins. It tells you the install
command if it is missing, and warns if yours is a different version — a different one
reports different things, which defeats a gate whose whole value is giving the same
verdict every time.

Only the lines your branch changes are gated (`new-from-rev` in `.golangci.yml`), so the
existing backlog is not yours to fix. `make check-all` is that number.

**On a branch stacked on another unmerged branch**, that comparison is still against
`main`, so it includes the parent branch's lines too and can flag code your PR never
touched. Point it at the real base for that run:

```bash
golangci-lint run --new-from-rev=origin/<parent-branch>
```

### Status

Validated end-to-end, **fully offline** (every image from a local registry, OS packages from a local
repo, **zero internet** on the nodes) and **online on Azure**:

- **Single node, all-in-one** — bundle baked on a connected machine, carried to a node offline since
  boot, installed with no Docker. Node Ready, all pods running, every image local.
- **HA multi-master** — 3 control-plane + 2 workers — on Ubuntu 22.04, Ubuntu 24.04, and Rocky 9.6.
- **Online (Azure)** — 3m+1w `v1.34.3-ckp`; `cis-scan` and the pre-flight checks verified live.
- **Day-2 upgrade** — 3 control-plane + 2 workers, **offline throughout** (public registries
  blackholed on every node): install at 1.35.1, `bundle load`, upgrade with the canary pause,
  resume, HA rollback, unattended re-upgrade, and an etcd restore drill. A 1.34.3 → 1.35.1 minor
  hop, a PDB-blocked drain, and a kill mid-`kubeadm upgrade apply` followed by a clean resume were
  covered too. Workloads survived every drain.
