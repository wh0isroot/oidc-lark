# deploy/

Kubernetes example for the Go service. Set `KUBE_CONTEXT`, `SERVER_ISSUER` and `GITEA_REDIRECT_URI` before applying. Choose your own cluster issuer in `30-ingress.yaml`.

- `00-namespace.yaml` — creates `feishu-oidc` namespace
- `10-service.yaml`   — ClusterIP :80 → :8080
- `30-ingress.yaml`   — Traefik + cert-manager (`letsencrypt-prod` issuer) → `oidc.example.com`
- `20-deployment.yaml` — 1 replica, distroless nonroot, RO rootfs, RSA key + config mounted from Secrets
- `scripts/lib.sh`    — image identity shared by the scripts (`IMAGE_REPO`, `default_image`)
- `scripts/apply.sh`  — bootstrap + image roll: mints the RSA key and Gitea client secret **only when they do not exist yet**, applies every manifest, waits for rollout
- `scripts/upsert-client.sh` — registers or replaces one OIDC client in the live config Secret, preserving everything else

## Image identity

The manually triggered image build in CI (`.github/workflows/build.yml`) pushes to the repository path, i.e. `IMAGE_REPO` in
[`scripts/lib.sh`](scripts/lib.sh), and tags every build with the short commit sha.
`apply.sh` therefore defaults `IMAGE` to `$IMAGE_REPO:<short sha of the checked-out commit>`
and refuses to derive a tag from a dirty worktree. The script replaces `__IMAGE__` in the manifest. Use it instead of applying the unrendered file directly. Deploying a release is:

```bash
git checkout <released-commit>   # the commit whose CI build succeeded
./deploy/scripts/apply.sh
```

Pass `IMAGE` explicitly only to pin a digest or roll back to a specific build:

```bash
source deploy/scripts/lib.sh
IMAGE="$IMAGE_REPO@sha256:<digest>" ./deploy/scripts/apply.sh
```

## First-time bootstrap

`FEISHU_APP_ID` / `FEISHU_APP_SECRET` are required **only** on the run that composes the
config Secret. Once it exists, later runs do not need them and never touch it.

```bash
export FEISHU_APP_ID="cli_xxxxxxxxxxxxxx"
export FEISHU_APP_SECRET="xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
export REGISTRY_USER="<GitHub username>"
export REGISTRY_TOKEN="<token with read:packages>"   # see "Image pull secret"

./deploy/scripts/apply.sh
```

## Image pull secret

For authenticated reads from `ghcr.io` the Deployment
**must** reference an imagePullSecret. A node that already caches an image will keep
running without one, which hides the problem until the next image change.

`IMAGE_PULL_SECRET` names the Secret (default `ghcr-registry`). Either the Secret
already exists — the operator delivered it out of band — or `REGISTRY_TOKEN`
is set and `apply.sh` creates it. If neither holds, `apply.sh` stops rather than
rolling out a Deployment that cannot pull.

Example using an existing Secret named `pullsecret`:

```bash
IMAGE_PULL_SECRET=pullsecret ./deploy/scripts/apply.sh
```

`FORCE_ROTATE=1` regenerates the RSA key **and** every client secret at once. That
invalidates all issued tokens and breaks every downstream login until each client is
reconfigured, so it is a disaster-recovery switch — never a release or config-change step.

## Adding or changing an OIDC client

`upsert-client.sh` rewrites only the `clients` entry you name. The RSA key path, state
HMAC, Feishu credentials and every other client's secret are carried over from the live
document unchanged, and the result is rejected before it reaches the cluster unless
`internal/config` accepts it as loadable.

```bash
CONFIG_BACKUP=./config-before.yaml ./deploy/scripts/upsert-client.sh \
  -id tencent-user-sso \
  -name "Tencent Cloud User SSO" \
  -response-types id_token \
  -response-mode form_post \
  -redirect-uri "https://cloud.tencent.com/sso/oidc/post?uin=<main-account-uin>"
```

Re-running with the same arguments is a no-op. `CONFIG_BACKUP` is optional but recommended
before a production change: restoring that file is the way back if the new config is wrong.
It contains live secrets — delete it once the change is verified.

A code-flow client (Headscale, Gitea) instead needs a secret and no response-type flags:

```bash
./deploy/scripts/upsert-client.sh \
  -id headscale -name Headscale \
  -secret-file ./headscale-secret.txt \
  -redirect-uri "https://headscale.example.com/oidc/callback"
```

See [../docs/client-onboarding.md](../docs/client-onboarding.md) for the correct
`redirect_uris` per downstream product.

## Rollback

- **Image**: `kubectl -n feishu-oidc rollout undo deployment/feishu-oidc`, or re-run
  `apply.sh` with `IMAGE` pinned to the previous build. Neither touches any Secret, so the
  RSA key and all client secrets survive a rollback.
- **Config**: re-apply the `CONFIG_BACKUP` file taken before the change:

  ```bash
  kubectl --context "$KUBE_CONTEXT" -n feishu-oidc \
    create secret generic feishu-oidc-config \
    --from-file=config.yaml=./config-before.yaml --dry-run=client -o yaml | kubectl --context "$KUBE_CONTEXT" apply -f -
  kubectl --context "$KUBE_CONTEXT" -n feishu-oidc \
    rollout restart deployment/feishu-oidc
  ```
