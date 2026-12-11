# Envoy Gateway — Practical Guide

## What is it?

Envoy Gateway is a **Kubernetes ingress controller** built on Envoy Proxy (the
same proxy used by Istio, Google Cloud, and most large-scale production systems).

It implements the **Gateway API** — a Kubernetes standard that replaces the
old Ingress resource.

```
                    ┌─────────────────────────────────────────────┐
                    │              Kubernetes Cluster             │
                    │                                             │
  Internet          │   ┌──────────┐       ┌───────────────────┐  │
      │             │   │  Gateway │       │  Your Services    │  │
      │             │   │ (Envoy)  │──────▶│  frontend, api,   │  │
      ▼             │   │ :31071   │       │  worker, ...      │  │
  ┌────────┐        │   └──────────┘       └───────────────────┘  │
  │ Client │        │       ▲                                     │
  └────────┘        │       │                                     │
                    │  ┌─────────────┐                            │
                    │  │ HTTPRoute   │  (routing rules)           │
                    │  └─────────────┘                            │
                    │       ▲                                     │
                    │  ┌─────────────┐                            │
                    │  │GatewayClass │  (controller: Envoy GW)    │
                    │  └─────────────┘                            │
                    └─────────────────────────────────────────────┘
```

## Why use it? (vs Ingress / ingress-nginx)

| Problem with Ingress | Envoy Gateway solution |
|---------------------|----------------------|
| Traffic splitting needs annotations (hacky) | Native `weight` field in HTTPRoute |
| No retries | Native `retries` with backoff |
| No timeouts | Native `timeouts` per rule |
| No rate limiting | Native `BackendTrafficPolicy` |
| No TLS fine-grained control | Native TLS config per listener |
| Single namespace only | Cross-namespace with `ReferenceGrant` |
| Vendor-specific (nginx annotations) | CNCF standard (works with any Gateway API impl) |
| No circuit breakers | Native circuit breaker config |
| No request mirroring | Native `requestMirror` |
| No canary deployments | Traffic splitting out of the box |

## What we achieved in this example

We routed traffic to **3 services** using path-based routing:

```
curl http://<node>:31071/       → frontend (nginx)  [200 OK]
curl http://<node>:31071/api    → api (nginx)       [routed correctly]
curl http://<node>:31071/worker → worker (nginx)    [routed correctly]
```

## The 3 CRDs (and what each does)

### 1. GatewayClass — "Which implementation?"

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: envoy-gateway
spec:
  controllerName: gateway.envoyproxy.io/gatewayclass-controller
```

Tells the cluster: "When someone creates a Gateway with this class,
use Envoy Gateway to handle it."

**Analogy:** Choosing "AWS" vs "GCP" as your cloud provider.

### 2. Gateway — "Create the load balancer"

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: my-gateway
  namespace: default
spec:
  gatewayClassName: envoy-gateway
  listeners:
    - name: http
      protocol: HTTP
      port: 80
```

Creates an actual Envoy proxy pod + LoadBalancer/NodePort service.
This is the **entry point** for all traffic.

**Analogy:** Creating an EC2 instance with a public IP.

### 3. HTTPRoute — "How to route traffic"

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: my-routes
  namespace: default
spec:
  parentRefs:
    - name: my-gateway        # which Gateway to attach to
  rules:
    - matches:
        - path: { type: PathPrefix, value: /api }
      backendRefs:
        - name: api
          port: 80
          namespace: local-tf-stage
    - matches:
        - path: { type: PathPrefix, value: / }
      backendRefs:
        - name: frontend
          port: 80
          namespace: local-tf-stage
```

Defines **which path goes to which service**. Like nginx `server` blocks
or Ingress `rules`.

**Analogy:** Defining routes in your API: `/api/*` → backend, `/*` → frontend.

### 4. ReferenceGrant — "Security: allow cross-namespace access"

```yaml
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: allow-gateway-to-stage
  namespace: local-tf-stage    # lives in the TARGET namespace
spec:
  from:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      namespace: default       # the Gateway's namespace
  to:
    - group: ""
      kind: Service
      name: frontend
    - group: ""
      kind: Service
      name: api
```

By default, a Gateway in namespace `default` **cannot** route to services
in namespace `local-tf-stage`. The ReferenceGrant explicitly allows it.

**Why?** Multi-tenancy security. Teams own their namespaces and must
explicitly grant access.

## Daily operations

### Add a new route
```bash
# Edit route.yaml, add a new rule, apply
kubectl apply -f route.yaml
# Traffic starts flowing immediately (no restart)
```

### Traffic split (canary deployment)
```yaml
# Send 90% to v1, 10% to v2
rules:
  - matches:
      - path: { type: PathPrefix, value: /api }
    backendRefs:
      - name: api-v1
        port: 80
        weight: 90
      - name: api-v2
        port: 80
        weight: 10
```

### Add retries + timeout
```yaml
rules:
  - matches:
      - path: { type: PathPrefix, value: /api }
    backendRefs:
      - name: api
        port: 80
    # Add a BackendTrafficPolicy (Envoy Gateway extension):
    # retries: 3, backoff: 1s, timeout: 30s
```

### Rate limiting
```yaml
# BackendTrafficPolicy (Envoy Gateway extension)
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: BackendTrafficPolicy
metadata:
  name: rate-limit-api
  namespace: default
spec:
  targetRef:
    group: gateway.networking.k8s.io
    kind: HTTPRoute
    name: my-routes
  rateLimit:
    local:
      requests:
        perSecond: 10
```

## Files in this example

| File | What it defines |
|------|----------------|
| `gateway.yaml` | GatewayClass + Gateway (the load balancer) |
| `route.yaml` | ReferenceGrant + HTTPRoute (routing rules) |

## Install on cluster

```bash
helm install eg oci://docker.io/envoyproxy/gateway-helm \
  --version v1.10.1 \
  -n envoy-gateway-system --create-namespace

kubectl wait --timeout=3m -n envoy-gateway-system \
  deployment/envoy-gateway --for=condition=Available
```

## Test

```bash
# Get the NodePort
kubectl get svc -n envoy-gateway-system -l gateway.envoyproxy.io/owning-gateway-name=my-gateway

# Route traffic
NODE_IP=$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' | head -1)
curl -v http://$NODE_IP:31071/
curl -v http://$NODE_IP:31071/api
curl -v http://$NODE_IP:31071/worker
```