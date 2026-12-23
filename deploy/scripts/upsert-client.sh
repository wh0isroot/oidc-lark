#!/usr/bin/env bash
# Register or replace ONE OIDC client in the live feishu-oidc config Secret.
#
# Everything else in the document — RSA key path, state HMAC, Feishu credentials
# and every other client's secret — is carried over unchanged, so this is the
# supported way to change the config of a running deployment. apply.sh only ever
# composes a config Secret that does not exist yet, and FORCE_ROTATE=1 rotates
# credentials, which is why neither is usable for a config-only release.
#
# All flags are passed through to cmd/oidc-config; see that command for the full
# list. Example:
#
#   ./deploy/scripts/upsert-client.sh \
#     -id tencent-user-sso \
#     -name "Tencent Cloud User SSO" \
#     -response-types id_token \
#     -response-mode form_post \
#     -redirect-uri "https://cloud.tencent.com/sso/oidc/post?uin=EXAMPLE_UIN"
#
# Optional environment variables:
#   OIDC_TARGET     kubernetes (default) or worker
#   WORKER_CLIENTS  current private CLIENTS file, default worker/.secrets/clients.json
#   DRY_RUN         set to 1 to validate a Worker candidate without uploading it
#   KUBE_CONTEXT    required for Kubernetes
#   NAMESPACE       default: feishu-oidc
#   CONFIG_BACKUP   path to write the PRE-CHANGE config.yaml to (mode 0600).
#                   Recommended before a production change: restoring it is the
#                   only way back if the new config turns out to be wrong.
#                   The file contains live secrets — delete it afterwards.

set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: $0 -id <client-id> -redirect-uri <uri> [flags]" >&2
  exit 1
fi

CTX="${KUBE_CONTEXT:-}"
NS="${NAMESPACE:-feishu-oidc}"

HERE="$(cd "$(dirname "$0")/.." && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"

k() { kubectl --context "$CTX" "$@"; }
kn() { kubectl --context "$CTX" -n "$NS" "$@"; }

command -v go >/dev/null 2>&1 || {
  echo "go toolchain is required: the config rewrite is validated by the server's own config package" >&2
  exit 1
}

WORK="$(mktemp -d)"
chmod 0700 "$WORK"
trap 'rm -rf "$WORK"' EXIT

echo "==> Building oidc-config"
go -C "$REPO_ROOT" build -o "$WORK/oidc-config" ./cmd/oidc-config

case "${OIDC_TARGET:-kubernetes}" in
  worker)
    WORKER="$REPO_ROOT/worker"
    CURRENT="${WORKER_CLIENTS:-$WORKER/.secrets/clients.json}"
    if [ ! -f "$CURRENT" ]; then
      echo "Missing current Worker client list. Restore its private backup before making changes." >&2
      exit 1
    fi
    "$WORK/oidc-config" upsert-client -clients-json -in "$CURRENT" -out "$WORK/next.json" "$@"
    # Use the exact same validation as the Worker before uploading any secrets.
    (cd "$WORKER" && npm run build >/dev/null)
    SCRIPT="$(node "$WORKER/scripts/clients.mjs" "$WORK/next.json")"
    if cmp -s "$CURRENT" "$WORK/next.json"; then
      echo "==> Worker clients unchanged"
      exit 0
    fi
    if [ "${DRY_RUN:-0}" = 1 ]; then
      echo "==> Validated Worker client change for $SCRIPT. No changes uploaded."
      exit 0
    fi
    if [ -n "${CONFIG_BACKUP:-}" ]; then
      install -m 0600 "$CURRENT" "$CONFIG_BACKUP"
    fi
    # Secrets are write-only on Cloudflare. Retain the local source of truth and
    # update only CLIENTS. Supply the secret via stdin, never via command args.
    (cd "$WORKER" && ./node_modules/.bin/cf workers secrets update CLIENTS \
        --worker "$SCRIPT" --type secret_text < "$WORK/next.json" >/dev/null)
    install -m 0600 "$WORK/next.json" "$CURRENT"
    echo "==> Worker client list updated"
    exit 0
    ;;
  kubernetes)
    : "${KUBE_CONTEXT:?set KUBE_CONTEXT to select the target cluster}"
    ;;
  *)
    echo "Unknown OIDC_TARGET" >&2
    exit 1
    ;;
esac

echo "==> Reading live Secret feishu-oidc-config"
kn get secret feishu-oidc-config -o jsonpath='{.data.config\.yaml}' | base64 -d > "$WORK/current.yaml"
chmod 0600 "$WORK/current.yaml"

if [ -n "${CONFIG_BACKUP:-}" ]; then
  install -m 0600 "$WORK/current.yaml" "$CONFIG_BACKUP"
  echo "==> Pre-change config backed up to $CONFIG_BACKUP (contains secrets — delete when done)"
fi

echo "==> Rewriting config"
"$WORK/oidc-config" upsert-client -in "$WORK/current.yaml" -out "$WORK/next.yaml" "$@"

if cmp -s "$WORK/current.yaml" "$WORK/next.yaml"; then
  echo "==> Config already matches the requested client; nothing to apply"
  exit 0
fi

# Report the registered client ids only. The document itself is secret material.
echo "==> registered clients after this change:"
grep -oE '^[[:space:]]*- id:[[:space:]]*.*$' "$WORK/next.yaml" | sed -E 's/^[[:space:]]*- id:[[:space:]]*/    /'

echo "==> Applying updated Secret"
kn create secret generic feishu-oidc-config \
  --from-file=config.yaml="$WORK/next.yaml" \
  --dry-run=client -o yaml | k apply -f -

SUM="$(kn get secret feishu-oidc-config -o jsonpath='{.data.config\.yaml}' | sha256sum | awk '{print $1}')"
kn patch deployment feishu-oidc --type=strategic -p \
  "{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"checksum/config\":\"$SUM\"}}}}}" >/dev/null

echo "==> Waiting for rollout"
kn rollout status deployment/feishu-oidc --timeout=180s
