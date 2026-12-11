# Envoy Gateway Example

Envoy Gateway implements the [Gateway API](https://gateway-api.sigs.k8s.io/) —
a Kubernetes standard for routing traffic (replaces Ingress for new projects).

## Architecture

```
Internet
    ↓
Gateway (LoadBalancer :80)
    ↓
HTTPRoute
    ├── /       → frontend service (nginx)
    ├── /api    → api service (nginx)
    └── /worker → worker service (nginx)
```

## CRDs (in order of hierarchy)

| CRD | What it does | Analogy |
|-----|-------------|---------|
| `GatewayClass` | "Use Envoy Gateway as my implementation" | Provider selection |
| `Gateway` | "Create a load balancer listening on :80" | The ingress controller instance |
| `HTTPRoute` | "Route /api to the api service" | Ingress rules |

## Files

- `gateway.yaml` — GatewayClass + Gateway (the load balancer)
- `route.yaml` — HTTPRoute (the routing rules)

## How to apply

```bash
kubectl apply -f gateway.yaml
kubectl apply -f route.yaml
```

## Test

```bash
# Get the gateway's external IP (or use NodePort)
kubectl get gateway my-gateway -n envoy-gateway -o jsonpath='{.status.addresses[0].value}'

# Route traffic
curl http://<ip>/        # → frontend
curl http://<ip>/api     # → api
curl http://<ip>/worker  # → worker
```

## Key differences from Ingress

| Feature | Ingress | Envoy Gateway (HTTPRoute) |
|---------|---------|--------------------------|
| Traffic splitting | Annotations (hacky) | Native `weights` field |
| Retries | Not supported | Native `retries` field |
| Timeouts | Not supported | Native `timeouts` field |
| Rate limiting | External plugin | Native `rateLimits` |
| TLS termination | Annotations | Native `tls` config |
| Multi-tenant | Poor | Namespaced routes |
| Standard | Vendor-specific | CNCF Gateway API |

## Traffic Splitting Example

```yaml
# Send 90% to v1, 10% to v2
backendRefs:
  - name: api-v1
    port: 80
    weight: 90
  - name: api-v2
    port: 80
    weight: 10
```

## Retries Example

```yaml
timeout:
  request: 30s
retries:
  retries: 3
  backoff:
    baseInterval: 1s
    maxInterval: 10s
```