#!/usr/bin/env bash
# Bootstrap or update the feishu-oidc deployment on a selected cluster.
#
# Required environment variables (first run only, when no config Secret exists):
#   FEISHU_APP_ID          Feishu open-platform app id (cli_xxx)
#   FEISHU_APP_SECRET      Feishu app secret
#
# Optional environment variables:
#   KUBE_CONTEXT           required, select the target cluster explicitly
#   NAMESPACE              default: feishu-oidc
#   SERVER_ISSUER          default: https://oidc.example.com
#   GITEA_REDIRECT_URI     default: https://git.example.com/user/oauth2/Feishu/callback
#   GITEA_CLIENT_SECRET    default: openssl rand -hex 32 (printed at end)
#   IMAGE                  default: $IMAGE_REPO:<short sha of the checked-out commit>
#   IMAGE_PULL_SECRET      name of the imagePullSecret the Deployment references
#                          (default: ghcr-registry).
#   REGISTRY_TOKEN   if set, that imagePullSecret is (re)created from this
#                          token instead of being expected to exist. Also requires
#                          REGISTRY_USER.
#
# Idempotent: reruns update the Deployment and rollout, do not overwrite
# existing config/rsa secrets unless FORCE_ROTATE=1.
#
# FORCE_ROTATE=1 regenerates the RSA key AND every client secret in one go, so
# it invalidates issued tokens and breaks downstream logins until each client is
# reconfigured. It is a disaster-recovery switch, never a release step. To change
# the config of a running deployment use deploy/scripts/upsert-client.sh.

set -euo pipefail

CTX="${KUBE_CONTEXT:?set KUBE_CONTEXT to select the target cluster}"
NS="${NAMESPACE:-feishu-oidc}"
ISSUER="${SERVER_ISSUER:-https://oidc.example.com}"
GITEA_REDIR="${GITEA_REDIRECT_URI:-https://git.example.com/user/oauth2/Feishu/callback}"
REG_USER="${REGISTRY_USER:-}"
PULL_SECRET="${IMAGE_PULL_SECRET:-ghcr-registry}"
FORCE_ROTATE="${FORCE_ROTATE:-0}"

HERE="$(cd "$(dirname "$0")/.." && pwd)"

# shellcheck source=deploy/scripts/lib.sh
. "$HERE/scripts/lib.sh"

IMAGE="${IMAGE:-$(default_image "$HERE")}"

k() { kubectl --context "$CTX" "$@"; }
kn() { kubectl --context "$CTX" -n "$NS" "$@"; }

HOST="${ISSUER#https://}"
if [[ "$ISSUER" != https://* ]] || ! [[ "$HOST" =~ ^[a-zA-Z0-9.-]+$ ]]; then
  echo "SERVER_ISSUER must be an HTTPS origin" >&2
  exit 1
fi

echo "==> Namespace"
k apply -f "$HERE/00-namespace.yaml" >/dev/null

# --- RSA private key secret --------------------------------------------------
if [ "$FORCE_ROTATE" = "1" ] || ! kn get secret feishu-oidc-rsa >/dev/null 2>&1; then
  echo "==> RSA key (2048-bit): generating and storing as Secret feishu-oidc-rsa"
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT
  openssl genrsa -out "$tmpdir/rsa.pem" 2048 2>/dev/null
  chmod 0600 "$tmpdir/rsa.pem"
  kn create secret generic feishu-oidc-rsa \
    --from-file=rsa.pem="$tmpdir/rsa.pem" \
    --dry-run=client -o yaml | k apply -f -
else
  echo "==> RSA key: existing Secret retained (set FORCE_ROTATE=1 to regenerate — invalidates all issued tokens)"
fi

# --- Config secret -----------------------------------------------------------
GITEA_CLIENT_SECRET_PRINT=""
if [ "$FORCE_ROTATE" = "1" ] || ! kn get secret feishu-oidc-config >/dev/null 2>&1; then
  echo "==> Config: composing config.yaml"
  : "${FEISHU_APP_ID:?FEISHU_APP_ID is required to compose a new config Secret}"
  : "${FEISHU_APP_SECRET:?FEISHU_APP_SECRET is required to compose a new config Secret}"
  HMAC="$(openssl rand -hex 32)"
  GITEA_CS="${GITEA_CLIENT_SECRET:-$(openssl rand -hex 32)}"
  GITEA_CLIENT_SECRET_PRINT="$GITEA_CS"
  CFG_FILE="$(mktemp)"
  trap 'rm -f "$CFG_FILE"; rm -rf "${tmpdir:-}"' EXIT
  cat > "$CFG_FILE" <<EOF
server:
  addr: ":8080"
  issuer: "$ISSUER"
feishu:
  app_id: "$FEISHU_APP_ID"
  app_secret: "$FEISHU_APP_SECRET"
  redirect_uri: "$ISSUER/feishu/callback"
keys:
  path: "/app/data/keys/rsa.pem"
state:
  hmac_secret: "$HMAC"
clients:
  - id: "gitea"
    name: "Gitea"
    secret: "$GITEA_CS"
    redirect_uris:
      - "$GITEA_REDIR"
EOF
  kn create secret generic feishu-oidc-config \
    --from-file=config.yaml="$CFG_FILE" \
    --dry-run=client -o yaml | k apply -f -
else
  echo "==> Config: existing Secret retained (set FORCE_ROTATE=1 to regenerate)"
fi

# --- imagePullSecret ---------------------------------------------------------
# For authenticated package reads the Deployment needs a pull secret to
# fetch any image the node has not already cached. REGISTRY_TOKEN mints one
# from a token; IMAGE_PULL_SECRET points at a Secret the operator delivered out of
# band.
if [ -n "${REGISTRY_TOKEN:-}" ]; then
  echo "==> imagePullSecret $PULL_SECRET (created from REGISTRY_TOKEN)"
  kn create secret docker-registry "$PULL_SECRET" \
    --docker-server="${IMAGE_REPO%%/*}" \
    --docker-username="${REG_USER:?REGISTRY_USER is required with REGISTRY_TOKEN}" \
    --docker-password="$REGISTRY_TOKEN" \
    --dry-run=client -o yaml | k apply -f -
elif kn get secret "$PULL_SECRET" >/dev/null 2>&1; then
  echo "==> imagePullSecret $PULL_SECRET: existing Secret retained"
else
  echo "==> imagePullSecret: no Secret named $PULL_SECRET and no REGISTRY_TOKEN" >&2
  echo "    The pod can only start if every node already caches $IMAGE." >&2
  exit 1
fi

# --- Service, Deployment, Ingress -------------------------------------------
echo "==> Service"
k apply -f "$HERE/10-service.yaml" >/dev/null

echo "==> Deployment (image: $IMAGE)"
render_deployment "$IMAGE" "$HERE/20-deployment.yaml" | kn patch --local -f - --type=strategic -p \
  "{\"spec\":{\"template\":{\"spec\":{\"imagePullSecrets\":[{\"name\":\"$PULL_SECRET\"}]}}}}" -o yaml | k apply -f -

echo "==> Ingress"
sed "s/oidc\.example\.com/$HOST/g" "$HERE/30-ingress.yaml" | k apply -f -

# --- Roll on config change ---------------------------------------------------
SUM="$(kn get secret feishu-oidc-config -o jsonpath='{.data.config\.yaml}' | sha256sum | awk '{print $1}')"
kn patch deployment feishu-oidc --type=strategic -p \
  "{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"checksum/config\":\"$SUM\"}}}}}" >/dev/null

echo
echo "==> Waiting for rollout"
kn rollout status deployment/feishu-oidc --timeout=180s

echo
echo "==> Certificate status"
kn get certificate,secret feishu-oidc-tls 2>&1 || true

if [ -n "$GITEA_CLIENT_SECRET_PRINT" ]; then
  cat <<EOF

================================================================
Gitea OIDC client (paste into Gitea admin → Auth Sources → OAuth2):

  Authentication Name:  Feishu
  Provider:             OpenID Connect
  Client ID (Key):      gitea
  Client Secret:        $GITEA_CLIENT_SECRET_PRINT
  Auto Discovery URL:   $ISSUER/.well-known/openid-configuration
  Additional Scopes:    openid profile email

Callback URL Gitea will use (must match feishu-oidc config):
  $GITEA_REDIR

STORE THE CLIENT SECRET NOW — it is only printed this once.
================================================================
EOF
fi
