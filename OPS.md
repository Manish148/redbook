# ArgoCD Daily Operations — Cheat Sheet

Assumes: ArgoCD installed in `argocd` namespace, this repo is the source.

## 0. Access the ArgoCD UI

```bash
# Port-forward to the ArgoCD server
kubectl -n argocd port-forward svc/argocd-server 8080:443

# Get the initial admin password (argocd 2.x)
kubectl -n argocd get secret argocd-initial-admin-secret \
  -o jsonpath="{.data.password}" | base64 -d

# Login to the UI at http://localhost:8080
# Or CLI login:
argocd login localhost:8080
argocd account update-password
```

## 1. Bootstrap — create the AppProject and Applications

The `appproj/` and `app/` directories in this repo hold the CRs ArgoCD
needs. You create them **once**, manually:

```bash
# First, fix the repoURL in both app/*.yaml to point at your actual Git host.

kubectl apply -f appproj/argocd-lab.yaml
kubectl apply -f app/web-dev.yaml
kubectl apply -f app/web-staging.yaml

# Verify
argocd app list
kubectl -n argocd get apps
```

## 2. First sync

```bash
argocd app sync web-dev
argocd app sync web-staging

# Watch the pods come up
kubectl -n web get pods -w
```

## 3. Make a change and watch propagation

```bash
# Edit the image tag
$EDITOR apps/web/k8s/deployment.yaml   # bump nginx:1.27-alpine → nginx:1.26-alpine

git add . && git commit -m "chore: bump nginx to 1.26" && git push

# ArgoCD detects the drift within seconds. Verify:
argocd app get web-dev          # status: OutOfSync
kubectl -n argocd get app web-dev

# Sync it
argocd app sync web-dev
```

## 4. Rollback

```bash
# See the revision history
argocd app history web-dev

# Roll back to a previous sync
argocd app rollback web-dev <REVISION_ID>
# e.g. argocd app rollback web-dev 3

# Verify the pods updated
kubectl -n web get pods -o wide -w
```

## 5. Scale (the two ways)

**Way A — via Git (the GitOps way):**
```bash
$EDITOR apps/web/k8s/deployment.yaml   # change replicas: 2 → 4
git add . && git commit -m "scale web to 4" && git push
argocd app sync web-dev
```

**Way B — via kubectl (quick, but creates drift):**
```bash
kubectl -n web scale deploy/web --replicas=5

# ArgoCD now shows OutOfSync. Two choices:
#   1. Commit the change to Git to make it official
#   2. Wait for selfHeal to revert it (if enabled)
argocd app get web-dev
```

## 6. Drift detection (a core ArgoCD skill)

```bash
# ArgoCD shows you exactly what differs:
argocd app diff web-dev

# Per-resource view (UI has a nicer one under App → History → Sync)
```

## 7. Promotion (dev → staging)

```bash
# You made a change in dev and it's working. Promote to staging:
$EDITOR apps/web/k8s/deployment.yaml   # same change is in base
# For env-specific tweaks, patch the overlay:
$EDITOR apps/web/overlays/staging/kustomization.yaml

git add . && git commit -m "promote: nginx 1.26 to staging" && git push
argocd app sync web-staging
```

## 8. Enable auto-sync (the "true GitOps" mode)

```bash
$EDITOR app/web-dev.yaml
# In spec.syncPolicy:
#   automated:
#     prune: true       # delete resources removed from Git
#     selfHeal: true    # revert manual kubectl changes
#     selfHeal: true
git add . && git commit -m "enable auto-sync for web-dev" && git push

# From now on, ArgoCD syncs automatically within seconds of a push.
# No more `argocd app sync` needed.
```

## 9. Common debug commands

```bash
# What does ArgoCD think the app state is?
argocd app get web-dev --show-params

# Pod-level detail
kubectl -n web describe deploy/web
kubectl -n web logs deploy/web --tail=50

# ArgoCD's own controller logs (for sync failures)
kubectl -n argocd logs deploy/argocd-application-controller -f --tail=100

# Compare live cluster to Git, per resource
argocd app diff web-dev
```

## 10. Tear-down / reset

```bash
# Delete the apps and their namespaces
argocd app delete web-dev
argocd app delete web-staging
kubectl -n web get ns web --ignore-not-found
kubectl delete ns web --ignore-not-found

# Delete the ArgoCRs
kubectl -n argocd delete app web-dev --ignore-not-found
kubectl -n argocd delete app web-staging --ignore-not-found
kubectl -n argocd delete appproject argocd-lab --ignore-not-found
```