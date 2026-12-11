# ArgoCD GitOps Lab

A hands-on lab for learning ArgoCD's day-2 operations: syncing, rollbacks,
scaling, and multi-environment promotions.

## What's in this repo

This repo is the **source of truth** for your cluster. ArgoCD watches it and
reconciles the live cluster to match.

```
argocd-lab/
├── apps/
│   └── web/                  # The test application
│       ├── k8s/              # Base manifests (shared across envs)
│       │   ├── namespace.yaml
│       │   ├── deployment.yaml
│       │   ├── service.yaml
│       │   └── ingress.yaml
│       └── overlays/         # Per-environment patches
│           ├── dev/
│           │   └── patch.yaml
│           └── staging/
│               └── patch.yaml
├── appproj/                  # ArgoCD AppProject (tenant boundary)
│   └── argocd-web.yaml
└── app/                      # ArgoCD Application resources
    ├── web-dev.yaml
    └── web-staging.yaml
```

## The daily operations workflow

### 1. First sync
ArgoCD creates the app but won't apply it until you hit **Sync** in the UI
(or `argocd app sync web-dev` from the CLI).

### 2. Make a change and watch it propagate
Edit `apps/web/k8s/deployment.yaml` (e.g. bump the image tag), commit and
push. ArgoCD detects the drift within seconds and shows the app as **OutOfSync**.
Hit Sync to push the new version to the cluster.

### 3. Auto-sync (optional)
Enable `autoSync` in the Application spec so ArgoCD pushes changes without
you clicking Sync. This is the "true GitOps" mode.

### 4. Rollback
Every sync creates a revision history in ArgoCD. Go to **App → Rollbacks**,
pick a previous revision, and hit **Rollback**. ArgoCD re-applies that
revision's manifests.

### 5. Scale out
Edit `spec.replicas` in `apps/web/k8s/deployment.yaml`, commit, push, sync.
Or, in a hurry, use `kubectl scale` — but ArgoCD will flag it as OutOfSync
until the change is committed (this is "drift detection").

### 6. Promotion (dev → staging)
Promote a change by copying the diff from `overlays/dev/patch.yaml` to
`overlays/staging/patch.yaml` and committing. Each env tracks its own
version independently.

## Key ArgoCD concepts you'll see

| Term | What it means |
|------|---------------|
| **Application** | A CR that tells ArgoCD "track this Git path and reconcile it" |
| **AppProject** | A tenancy boundary — restricts which namespaces/sources a set of apps can use |
| **OutOfSync** | Git and the live cluster disagree |
| **Syncing** | ArgoCD is pushing Git → cluster |
| **Degraded** | Pods are not ready (CrashLoopBackOff, ImagePullBackOff, etc.) |
| **Healthy** | Everything matches Git and pods are Ready |
| **SelfHeal** | When enabled, ArgoCD reverts manual `kubectl` changes that drift from Git |

## Prerequisites for the live lab

- A Kubernetes cluster (k3d, k3s, minikube, kind, EKS, GKE, ...)
- ArgoCD installed (`helm install argocd argocd/argo-cd -n argocd --create-namespace`)
- A Git server the cluster can reach (GitLab, GitHub, Gitea, or a local
  `gitea`/`gitlab` container)

The repo layout works with any of these. You'll point the ArgoCD Application
`source.repoURL` at wherever you host this repo.