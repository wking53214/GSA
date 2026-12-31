#!/bin/bash
set -e

echo "=== Step 2: Create Kubernetes Secrets ==="
echo ""
echo "This script creates the gsa-secrets in the gsa namespace."
echo "You must provide:"
echo "  - An HMAC key (for attestation signing). Optional: an existing key is kept, otherwise one is generated"
echo "  - An RS256 public key (for JWT verification)"
echo ""

# Check for kubectl
if ! command -v kubectl &> /dev/null; then
  echo "✗ kubectl not found. Install kubectl first."
  exit 1
fi

# Ensure namespace exists
echo "Creating gsa namespace..."
kubectl create namespace gsa --dry-run=client -o yaml | kubectl apply -f -

# Without GSA_HMAC_KEY, keep the key already in the cluster. Records signed with it cannot be verified with another key.
# A failed lookup stops the script here (set -e) instead of being read as "no key yet".
EXISTING_KEY=$(kubectl get secret gsa-secrets -n gsa --ignore-not-found -o jsonpath='{.data.hmac-key}')
KEEP_KEY=""
if [ -z "$GSA_HMAC_KEY" ] && [ -n "$EXISTING_KEY" ]; then
  KEEP_KEY=1
  echo ""
  echo "Keeping the HMAC key already stored in gsa-secrets. Set GSA_HMAC_KEY to replace it."
elif [ -n "$GSA_HMAC_KEY" ] && [ -n "$EXISTING_KEY" ]; then
  echo ""
  echo "⚠ Storing the GSA_HMAC_KEY you supplied over the existing one. If it differs, save the old key first:"
  echo "  records signed with the old key can only be verified with it."
elif [ -z "$GSA_HMAC_KEY" ]; then
  echo ""
  echo "Generating HMAC key..."
  export GSA_HMAC_KEY=$(openssl rand -hex 32)
  echo "  Generated. It is not shown here; it is stored in the gsa-secrets secret."
fi

# Check for JWT public key
if [ -z "$GSA_JWT_PUBLIC_KEY_FILE" ]; then
  echo ""
  echo "ERROR: GSA_JWT_PUBLIC_KEY_FILE not set"
  echo "Usage: GSA_JWT_PUBLIC_KEY_FILE=/path/to/jwt_public.pem ./2-create-secrets.sh"
  echo ""
  echo "To generate a test key pair (DO NOT USE IN PRODUCTION):"
  echo "  openssl genrsa -out jwt_private.pem 2048"
  echo "  openssl rsa -in jwt_private.pem -pubout -out jwt_public.pem"
  echo ""
  exit 1
fi

if [ ! -f "$GSA_JWT_PUBLIC_KEY_FILE" ]; then
  echo "✗ JWT public key file not found: $GSA_JWT_PUBLIC_KEY_FILE"
  exit 1
fi

echo "Using JWT public key from: $GSA_JWT_PUBLIC_KEY_FILE"

# Create the secret
echo ""
if [ -n "$KEEP_KEY" ]; then
  echo "Updating the JWT public key in gsa-secrets..."
  JWT_B64=$(base64 < "$GSA_JWT_PUBLIC_KEY_FILE" | tr -d '\n')
  kubectl patch secret gsa-secrets -n gsa --type merge -p "{\"data\":{\"jwt-public-key\":\"$JWT_B64\"}}"
else
  echo "Creating gsa-secrets in gsa namespace..."
  kubectl create secret generic gsa-secrets \
    --namespace=gsa \
    --from-literal=hmac-key="$GSA_HMAC_KEY" \
    --from-file=jwt-public-key="$GSA_JWT_PUBLIC_KEY_FILE" \
    --dry-run=client -o yaml | kubectl apply -f -
fi

echo ""
echo "✓ Secret is in place"
kubectl get secret gsa-secrets -n gsa

echo ""
echo "Next: Run ./k8s/3-deploy.sh"
