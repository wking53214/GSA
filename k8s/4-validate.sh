#!/bin/bash
set -e

echo "=== Step 4: Validate Deployment ==="
echo ""

# Check for kubectl
if ! command -v kubectl &> /dev/null; then
  echo "✗ kubectl not found"
  exit 1
fi

FAILED=0

# Check pod status
echo "1. Pod running and healthy"
POD=$(kubectl get pods -n gsa -l app=gsa-gateway -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || echo "")
if [ -z "$POD" ]; then
  echo "   ✗ No pod found"
  exit 1
fi
echo "   ✓ Pod: $POD"

# Wait for pod to be ready
echo ""
echo "2. Readiness probe passes"
kubectl wait --for=condition=ready pod -l app=gsa-gateway -n gsa --timeout=300s
echo "   ✓ Pod is ready"

# A failing liveness probe makes Kubernetes restart the container, so restarts are the signal
echo ""
echo "3. No container restarts (liveness probe)"
RESTARTS=$(kubectl get pod "$POD" -n gsa -o jsonpath='{.status.containerStatuses[0].restartCount}')
if [ "$RESTARTS" = "0" ]; then
  echo "   ✓ No restarts"
else
  echo "   ✗ Container restarts: ${RESTARTS:-unknown}. See: kubectl describe pod $POD -n gsa"
  FAILED=1
fi

# Port-forward and verify metrics
echo ""
echo "4. Metrics endpoint responds"
kubectl port-forward -n gsa svc/gsa-gateway 8000:80 &
PF_PID=$!
trap 'kill $PF_PID 2>/dev/null || true' EXIT
sleep 2

if METRICS=$(curl -sf http://localhost:8000/metrics); then
  echo "   ✓ Metrics endpoint responding"
else
  echo "   ✗ Metrics endpoint not responding"
  exit 1
fi

# Check metrics count
echo ""
echo "5. All 12 metrics exported"
MISSING=""
for METRIC in gsa_requests_total gsa_blocked_total gsa_rate_limited_total gsa_request_latency_ms \
  gsa_correction_attempts gsa_health_composite_risk gsa_health_energy gsa_substrate_health \
  gsa_attestation_queue_depth gsa_circuit_state gsa_risk_threshold gsa_observed_fdr; do
  grep -q "^# TYPE $METRIC " <<< "$METRICS" || MISSING="$MISSING $METRIC"
done
if [ -z "$MISSING" ]; then
  echo "   ✓ All 12 metrics found"
else
  echo "   ✗ Missing:$MISSING"
  FAILED=1
fi

# Check health
echo ""
echo "6. Health endpoint responds"
HEALTH=$(curl -s http://localhost:8000/health || true)
echo "   Health response: $HEALTH"
if grep -q '"status":"ok"' <<< "$HEALTH"; then
  echo "   ✓ Health endpoint responding"
else
  echo "   ✗ Health endpoint not responding correctly"
  FAILED=1
fi

# Check circuit breaker
echo ""
echo "7. Circuit breaker state closed"
CIRCUIT=$(grep '^gsa_circuit_state ' <<< "$METRICS" || true)
echo "   $CIRCUIT"
if grep -qE ' 0(\.0)?$' <<< "$CIRCUIT"; then
  echo "   ✓ Circuit breaker closed"
else
  echo "   ✗ Circuit breaker is open or half-open, or not reported"
  FAILED=1
fi

echo ""
echo "=== Validation Summary ==="
echo ""
if [ "$FAILED" -ne 0 ]; then
  echo "✗ One or more checks failed. Fix them before going on."
  exit 1
fi
echo "Basic checks passed. Prometheus, Grafana and load are not checked here. For full validation:"
echo "  - Run ./k8s/5-verify.sh to check Prometheus and Grafana"
echo "  - See K8S_DEPLOYMENT.md for detailed validation steps"
echo ""
echo "Next: Run ./k8s/5-verify.sh"
