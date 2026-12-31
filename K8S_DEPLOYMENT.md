# GSA Gateway — Kubernetes Deployment Guide

This guide covers deploying GSA to Kubernetes and validating the manifests against a live cluster.

## Prerequisites

- A Kubernetes cluster (1.20+)
- `kubectl` configured and authenticated
- Docker image `gsa-gateway:3.1.0` available (build with `docker build -t gsa-gateway:3.1.0 .`)
- Prometheus and Grafana running in a namespace called `monitoring`. If yours is different, change it in the
  commands below and in `k8s/prometheus-configmap.yaml` and `k8s/grafana-configmap.yaml`

## Step 1: Create the namespace and secrets

```bash
kubectl apply -f k8s/namespace.yaml
```

Generate the required secrets and store them in your secret manager:

```bash
# Generate HMAC key for attestation. First install only: a new key cannot verify records signed with the old one
export GSA_SECRET_KEY=$(openssl rand -hex 32)

# Use your RS256 public key (JWT validation)
# This should be obtained from your IdP
export GSA_JWT_PUBLIC_KEY=$(cat /path/to/jwt-public-key.pem)

# Create the Kubernetes secret
kubectl create secret generic gsa-secrets \
  -n gsa \
  --from-literal=hmac-key="$GSA_SECRET_KEY" \
  --from-literal=jwt-public-key="$GSA_JWT_PUBLIC_KEY" \
  --dry-run=client -o yaml | kubectl apply -f -
```

Alternatively, edit `k8s/secret.yaml.example`, populate it, and apply:

```bash
cp k8s/secret.yaml.example k8s/secret.yaml
# Edit k8s/secret.yaml with your actual values
kubectl apply -f k8s/secret.yaml
```

## Step 2: Apply manifests

Apply the gateway manifests:

```bash
kubectl apply -f k8s/pvc.yaml
kubectl apply -f k8s/service.yaml
kubectl apply -f k8s/deployment.yaml
```

The two monitoring files are applied in steps 3 and 4.

Verify deployment:

```bash
kubectl rollout status deployment/gsa-gateway -n gsa
kubectl get pods -n gsa
kubectl logs -f deployment/gsa-gateway -n gsa
```

## Step 3: Configure Prometheus

### Option A: Helm (kube-prometheus-stack)

This adds the scrape job and the rules in `alerts.yml` to a release named `prometheus`. If you already set
`additionalScrapeConfigs`, add the job to your own list, because Helm replaces lists instead of merging them.

```bash
cat > /tmp/gsa-values.yaml <<EOF
prometheus:
  prometheusSpec:
    additionalScrapeConfigs:
      - job_name: gsa-gateway
        metrics_path: /metrics
        static_configs:
          - targets: ["gsa-gateway.gsa.svc.cluster.local:80"]
additionalPrometheusRulesMap:
  gsa:
$(sed 's/^/    /' alerts.yml)
EOF

helm upgrade prometheus prometheus-community/kube-prometheus-stack \
  --namespace monitoring --reset-then-reuse-values -f /tmp/gsa-values.yaml
```

### Option B: Manual ConfigMap mount

For a plain Prometheus Deployment whose container is named `prometheus`. This replaces everything in
`/etc/prometheus`. If your Prometheus already scrapes other targets, copy the job and rules from
`k8s/prometheus-configmap.yaml` into your own config instead.

```bash
kubectl apply -f k8s/prometheus-configmap.yaml

kubectl patch deployment prometheus -n monitoring -p '{"spec":{"template":{"spec":{
  "volumes":[{"name":"gsa-config","configMap":{"name":"prometheus-gsa"}}],
  "containers":[{"name":"prometheus","volumeMounts":[{"name":"gsa-config","mountPath":"/etc/prometheus"}]}]
}}}}'
```

### Verify Prometheus scraping

```bash
# Port-forward to Prometheus (Option A service name: prometheus-kube-prometheus-prometheus)
kubectl port-forward -n monitoring svc/prometheus 9090:9090

# Visit http://localhost:9090/targets and verify gsa-gateway is UP
```

## Step 4: Load Grafana dashboard

Load the GSA dashboard into Grafana:

### Option A: Grafana UI (manual)

1. Port-forward to Grafana: `kubectl port-forward -n monitoring svc/grafana 3000:3000`
   (kube-prometheus-stack: `svc/prometheus-grafana 3000:80`)
2. Visit http://localhost:3000 and log in
3. Go to Dashboards → Import
4. Paste the contents of `grafana/gsa_gateway_dashboard.json`
5. Select Prometheus as the data source
6. Save

### Option B: Grafana provisioning

Create a ConfigMap with the dashboard. Grafana fills in the dashboard's datasource only on a manual import, so `sed`
does it here:

```bash
sed 's/${DS_PROMETHEUS}/prometheus/g' grafana/gsa_gateway_dashboard.json > /tmp/gsa_gateway_dashboard.json

kubectl create configmap grafana-gsa-dashboard -n monitoring \
  --from-file=/tmp/gsa_gateway_dashboard.json --dry-run=client -o yaml | kubectl apply -f -
```

With kube-prometheus-stack, label it and Grafana loads it. Nothing else is needed:

```bash
kubectl label configmap grafana-gsa-dashboard -n monitoring grafana_dashboard=1
```

For a plain Grafana Deployment whose container is named `grafana`, mount it with the provisioning config. This
replaces any existing files in the two provisioning folders:

```bash
kubectl apply -f k8s/grafana-configmap.yaml

kubectl patch deployment grafana -n monitoring -p '{"spec":{"template":{"spec":{
  "volumes":[
    {"name":"provisioning-datasources","configMap":{"name":"grafana-provisioning-datasources"}},
    {"name":"provisioning-dashboards","configMap":{"name":"grafana-provisioning-dashboards"}},
    {"name":"dashboards","configMap":{"name":"grafana-gsa-dashboard"}}
  ],
  "containers":[{"name":"grafana","volumeMounts":[
    {"name":"provisioning-datasources","mountPath":"/etc/grafana/provisioning/datasources"},
    {"name":"provisioning-dashboards","mountPath":"/etc/grafana/provisioning/dashboards"},
    {"name":"dashboards","mountPath":"/var/lib/grafana/dashboards"}
  ]}]
}}}}'
```

## Step 5: Validate the gateway

### Health check

```bash
kubectl port-forward -n gsa svc/gsa-gateway 8000:80

# Check gateway health
curl http://localhost:8000/health

# Should return:
# HTTP 200 with "status":"ok" and the fields substrate_health, eco_stasis, circuit, risk_threshold
```

### Verify metrics are exported

```bash
curl http://localhost:8000/metrics | grep gsa_

# Should list the 12 metrics registered in gsa_gateway.py (histograms appear as
# _bucket, _sum and _count series):
# gsa_requests_total, gsa_blocked_total, gsa_rate_limited_total, gsa_request_latency_ms,
# gsa_correction_attempts, gsa_health_composite_risk, gsa_health_energy, gsa_substrate_health,
# gsa_attestation_queue_depth, gsa_circuit_state, gsa_risk_threshold, gsa_observed_fdr
```

### Load test (optional)

```bash
# Generate load against the gateway
for i in {1..50}; do  # stays under the 60-request burst limit
  curl -s http://localhost:8000/api/v3/evaluate \
    -H "Authorization: Bearer $JWT_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"request_text":"test prompt"}' &
done
wait

# Check metrics for request volume
curl http://localhost:8000/metrics | grep gsa_requests_total
```

## Step 6: Verify Prometheus scraping

Visit Prometheus UI (`http://localhost:9090/graph`):

```promql
# Check that metrics are being collected
gsa_requests_total
gsa_health_composite_risk
gsa_circuit_state
```

## Step 7: Verify Grafana dashboard

Visit Grafana UI (`http://localhost:3000`) and open the GSA Gateway dashboard.
Verify that all 12 panels are displaying data:

1. **Circuit breaker** — should show "0" (closed)
2. **Substrate health** — should show a regime (nominal, attacked, stressed, etc.)
3. **Composite health risk** — should be well below 0.8
4. **Attestation queue depth** — should be low
5. **Request rate by status** — should show success rate and error rate
6. **Blocks by reason** — should show block breakdown (empty until at least one request has been blocked)
7. **Latency percentiles** — should show p50, p95, p99
8. **Rate limiting** — should show active rate-limit buckets
9. **Risk threshold vs observed FDR** — should track together
10. **Correction attempts per request** — should be low in nominal regime
11. **Lyapunov energy** — should trend toward equilibrium
12. **Substrate health over time** — should show regime transitions

## Troubleshooting

### Pod fails to start

```bash
kubectl describe pod <pod-name> -n gsa
kubectl logs <pod-name> -n gsa
```

Common issues:
- Secret not mounted: verify `gsa-secrets` exists in the `gsa` namespace
- PVC not found: verify `gsa-audit-pvc` exists
- PVC stays Pending: `k8s/pvc.yaml` asks for a storage class named `standard`. Run `kubectl get storageclass` and
  change the name if your cluster does not have it
- Image not available: verify `gsa-gateway:3.1.0` is in your registry

### No metrics appearing

- Verify Prometheus can reach the gateway: `kubectl port-forward -n gsa svc/gsa-gateway 8000:80`
- Check `/metrics` endpoint: `curl http://localhost:8000/metrics`
- Verify Prometheus scrape config points to the correct service DNS: `gsa-gateway.gsa.svc.cluster.local:80`

### Grafana dashboard empty

- Verify Prometheus datasource is configured and healthy
- Verify the datasource UID is `prometheus`, the value step 4 writes into the dashboard
- Check Grafana logs: `kubectl logs -n monitoring deployment/grafana`

## Cleanup

```bash
kubectl delete namespace gsa
```

---

## Validation Checklist

Once deployed, verify:

- [ ] Gateway pod is running and healthy
- [ ] Readiness probe passes (`/health` returns 200)
- [ ] Liveness probe succeeds (pod stays running)
- [ ] Prometheus scrapes metrics successfully
- [ ] All 12 metrics appear in Prometheus
- [ ] Grafana dashboard displays all 12 panels with data
- [ ] Load test completes without errors
- [ ] Circuit breaker state remains closed (0)
- [ ] Health remains nominal
- [ ] FDR stays below 0.10

When all checks pass, record what was tested and on what kind of cluster in `K8S_VALIDATION_REPORT.md`. These checks alone do not change the 8.17/10 score.
