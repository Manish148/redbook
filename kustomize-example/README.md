# Kustomize Example

Kustomize lets you manage environment-specific configuration without
templating. You define a **base** and then **overlays** that patch it.

## Structure

```
kustomize-example/
├── base/
│   ├── kustomization.yaml     # lists the base resources
│   ├── deployment.yaml        # the shared deployment
│   └── service.yaml           # the shared service
└── overlays/
    ├── dev/
    │   ├── kustomization.yaml # patches base for dev
    │   └── patch.yaml         # JSON patch file
    └── prod/
        ├── kustomization.yaml # patches base for prod
        └── patch.yaml         # JSON patch file
```

## How it works

### 1. Base
The base is the shared starting point. It has:
- A `kustomization.yaml` that lists all resources
- Default values (replicas, resources, image)

### 2. Overlays
Each overlay:
- References the base with `resources: [../../base]`
- Sets a `namespace`
- Adds `labels` or `commonLabels`
- Applies `patches` to override specific fields

### 3. Building

```bash
# Build the base (no patches)
kustomize build base/

# Build the dev overlay (base + dev patches)
kustomize build overlays/dev/

# Build the prod overlay (base + prod patches)
kustomize build overlays/prod/

# Apply to cluster (after building)
kubectl apply -k overlays/dev/
kubectl apply -k overlays/prod/
```

## What each overlay changes

### dev
- Namespace: `app-dev`
- Replicas: 1
- Labels: `env=dev`
- Resources: small (50m cpu, 64Mi mem)
- Image: `nginx:1.25-alpine`

### prod
- Namespace: `app-prod`
- Replicas: 3
- Labels: `env=prod`
- Resources: large (500m cpu, 512Mi mem)
- Image: `nginx:1.27-alpine`
- Extra env var: `LOG_LEVEL=info`

## Key concepts

| Concept | What it does |
|---------|-------------|
| `resources` | Lists YAML files or directories to include |
| `namespace` | Sets the namespace for all resources |
| `namePrefix` / `nameSuffix` | Adds prefix/suffix to all resource names |
| `commonLabels` | Adds labels to both selectors and objects |
| `labels` | Adds labels to objects only (not selectors) |
| `patches` | Applies strategic merge or JSON patches |
| `images` | Overrides container images across all resources |
| `configMapGenerator` | Generates ConfigMaps from files/literals |
| `secretGenerator` | Generates Secrets from files/literals |

## Strategic merge patch vs JSON patch

**Strategic merge patch** (simpler, merges by field):
```yaml
patches:
  - patch: |-
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: my-app
      spec:
        replicas: 3
```

**JSON patch** (precise, uses JSON Path operations):
```yaml
patches:
  - target:
      kind: Deployment
      name: my-app
    patch: |
      - op: replace
        path: /spec/replicas
        value: 3
      - op: add
        path: /spec/template/spec/containers/0/env/-
        value:
          name: LOG_LEVEL
          value: info
```