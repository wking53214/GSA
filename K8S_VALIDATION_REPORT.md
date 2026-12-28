# GSA Kubernetes Deployment Validation Report

**Status:** Tested on a one-machine test cluster on 2026-12-28. Not run on a cloud or multi-machine cluster, or in production. The sections below, except "Test Cluster Run", are a static review.

## Test Cluster Run (2026-12-28)

Run on kind with Kubernetes 1.34, Prometheus 3.5.0 and Grafana 12.1.0, following `K8S_DEPLOYMENT.md`:

- The gateway, Prometheus and Grafana rolled out, and the checks in `k8s/4-validate.sh` passed
- The Prometheus target was up and all 4 alert rules loaded
- All 12 dashboard panels returned data
- 50 of 50 load test requests returned 200. This is a smoke test, not a capacity test

Not covered: a real `helm upgrade` (the values were only rendered, with chart 96.11.1), alerts firing, behavior under
sustained load, pod or node failure, and other storage classes.

## Manifest Validation

✓ **YAML Syntax** — All manifests parse as valid YAML
✓ **Resource Definitions** — 7 resources defined (1 Namespace, 1 Deployment, 1 Service, 1 PVC, 3 ConfigMaps)
✓ **Namespace Isolation** — Gateway resources in `gsa`; the Prometheus and Grafana ConfigMaps in `monitoring`

## Security Posture

✓ **Pod Security Context**
  - runAsNonRoot: true
  - runAsUser: 10001 (matches Dockerfile)
  - runAsGroup: 10001
  - fsGroup: 10001 (PVC writable by pod uid)
  - seccompProfile: RuntimeDefault

✓ **Container Security Context**
  - allowPrivilegeEscalation: false
  - readOnlyRootFilesystem: true
  - capabilities: drop ALL

✓ **Volume Mounts**
  - audit: /data (PersistentVolume for SQLite ledger)
  - jwt: /var/run/secrets/gsa (Secret mount, read-only)
  - tmp: /tmp (emptyDir for Python temp files)

## Resource Management

✓ **CPU/Memory Requests**
  - Requests: 500m CPU, 512Mi memory
  - Limits: 2 CPU, 2Gi memory
  - Rationale: Reference load test runs at ~10% CPU; limits preserve headroom

✓ **Health Probes**
  - Liveness: /health, 10s delay, 30s period
  - Readiness: /health, 5s delay, 10s period
  - Gateway exposes GET /health returning {status, substrate_health, eco_stasis, circuit, risk_threshold}
  - /health always answers 200 with "status": "ok", so these probes do not react to an open circuit or low health

## Storage Configuration

✓ **PersistentVolumeClaim**
  - Name: gsa-audit-pvc
  - AccessMode: ReadWriteOnce (required for SQLite)
  - Storage: 10Gi (sufficient for ~100M audit records)
  - Note: Read-only pod filesystem requires persistent volume for DB

✓ **Deployment Strategy**
  - type: Recreate (required for RWO volume)
  - replicas: 1 (per-process state: audit store, rate limiter, circuit breaker, FDR controller)

## Networking & Service Discovery

✓ **Service**
  - Type: ClusterIP
  - Port: 80 → 8000 (container port)
  - DNS: gsa-gateway.gsa.svc.cluster.local
  - Prometheus annotations for scrape discovery

## Observability Configuration

✓ **Prometheus ConfigMap**
  - Scrape target: gsa-gateway.gsa.svc.cluster.local:80
  - Interval: 15s
  - Metrics path: /metrics (12 metrics exported)

✓ **Alert Rules** (4 defined in prometheus-configmap.yaml)
  - GSACircuitOpen (threshold: 2 for 30s)
  - GSAHealthRegressive (threshold: 0.8 for 1m)
  - GSAFDRDrift (threshold: 0.10 for 2m)
  - GSARateLimitingActive (rate > 0 for 5m)
  - `alerts.yml` (used by docker-compose) defines its own four rules with different durations, and names the rate-limit alert GSARateLimitingHot (rate > 5 for 5m)

✓ **Grafana Dashboard**
  - Panels: 16 (4 row headers + 12 metric panels)
  - Metrics covered: All 12 exported metrics
  - Thresholds: Aligned with alert rules
  - UID: gsa-gateway (for stable imports)

## Environment Configuration

✓ **Production Settings**
  - GSA_ENV: prod (refuses unsigned JWTs)
  - GSA_AUDIT_BACKEND: sqlite
  - GSA_JWT_PUBLIC_KEY_PATH: /var/run/secrets/gsa/jwt-public-key
  - GSA_SECRET_KEY: from secret (gsa-secrets)

✓ **Operational Knobs**
  - GSA_RISK_BLOCK_THRESHOLD: 0.80
  - GSA_FDR_TARGET: 0.05
  - GSA_RATE_LIMIT_CAPACITY: 60
  - GSA_RATE_LIMIT_REFILL_PER_SEC: 10.0
  - GSA_MAX_REQUEST_CHARS: 8000

## Known Limitations

⚠ **Single Replica Only** — Audit store, rate limiter, circuit breaker, and FDR threshold controller 
are per-process state. Multi-replica requires:
  - Shared audit backend (Postgres, not SQLite)
  - Shared rate-limit store (Redis)
  - Shared circuit breaker state (Redis)
  - Shared FDR controller state (Redis)

⚠ **No Helm Chart** — Manifests are plain YAML, not Helm templates. No parameterization for:
  - Image tag/registry
  - Resource limits per environment
  - Replica count
  - Storage class selection

⚠ **No RBAC** — Manifests do not define ServiceAccount or RBAC rules. In restricted clusters:
  - Create ServiceAccount: gsa-gateway
  - Bind to read secret: gsa-secrets
  - (Gateway doesn't need API access beyond standard pod permissions)

## Deployment Checklist

Before applying manifests:

- [ ] k8s cluster running (1.20+)
- [ ] kubectl configured
- [ ] Docker image built: `docker build -t gsa-gateway:3.1.0 .`
- [ ] Image in cluster registry or ImagePullPolicy: IfNotPresent
- [ ] Prometheus configured to scrape:
  - [ ] Via ServiceMonitor (if Prometheus Operator)
  - [ ] Or ConfigMap mounted with scrape_configs
- [ ] Grafana with Prometheus datasource
- [ ] Storage class exists or default StorageClass available

## Live Deployment Validation Steps

After steps 1 to 4 of `K8S_DEPLOYMENT.md`:

```bash
# 1. Verify pod runs
kubectl get pods -n gsa
kubectl logs -n gsa deployment/gsa-gateway

# 2. Verify health
kubectl port-forward -n gsa svc/gsa-gateway 8000:80
curl http://localhost:8000/health
# Expected: HTTP 200 with "status":"ok" and the fields substrate_health, eco_stasis, circuit, risk_threshold

# 3. Verify metrics
curl http://localhost:8000/metrics | grep gsa_
# Expected: 12 metrics (gsa_circuit_state, gsa_health_composite_risk, ...)

# 4. Verify Prometheus scrapes
kubectl port-forward -n monitoring svc/prometheus 9090:9090
# Visit http://localhost:9090/targets
# Expected: gsa-gateway UP

# 5. Verify Grafana dashboard
kubectl port-forward -n monitoring svc/grafana 3000:3000
# Visit http://localhost:3000 > Dashboards > GSA Gateway
# Expected: All 12 panels displaying data

# 6. Load test
for i in {1..50}; do  # stays under the 60-request burst limit
  curl -s http://localhost:8000/api/v3/evaluate \
    -H "Authorization: Bearer $JWT" \
    -H "Content-Type: application/json" \
    -d '{"request_text":"test"}' &
done
wait
curl http://localhost:8000/metrics | grep gsa_requests_total
```

## Scorecard Impact

✓ **Manifests Validated** (+0.1) — When applied and verified against live cluster
✓ **Grafana Validated** (+0.05) — When dashboard displays all metrics with correct thresholds

**Current Score:** 8.17/10 (left unchanged after the test-cluster run, which does not show production readiness; self-assigned, see README "Production Readiness")
**Post-Validation Score:** 8.27/10 (manifests + dashboard validated)
**Path to 8.5:** Implement shared cross-replica state backend (+0.2)
