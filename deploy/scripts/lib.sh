# shellcheck shell=bash
# Shared settings for the deploy scripts. Sourced, not executed.

# CI and the Kubernetes renderer derive their image from the same repository.
# Outside of GitHub Actions fall back to the canonical module name.
repo="${GITHUB_REPOSITORY:-}"
if [ -z "$repo" ]; then
  repo="$(sed -n 's|^module github\.com/||p' "$(dirname "${BASH_SOURCE[0]}")/../../go.mod")"
fi
if ! [[ "$repo" =~ ^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$ ]]; then
  echo "Cannot determine the GitHub repository for the image" >&2
  return 1
fi
IMAGE_REPO="ghcr.io/$(printf '%s' "$repo" | tr '[:upper:]' '[:lower:]')"

render_deployment() {
  local image="$1" manifest="$2"
  sed "s|image: __IMAGE__|image: $image|" "$manifest"
}

# default_image pins the release to the commit that is checked out, because CI
# tags every build with its short commit sha. A moving tag such as :main would
# make the running revision unknowable after the fact, and a tag derived from a
# dirty worktree would name an image whose contents were never built.
default_image() {
  local repo_root="$1" sha
  sha="$(git -C "$repo_root" rev-parse --short=7 HEAD 2>/dev/null || true)"
  if [ -z "$sha" ]; then
    echo "cannot derive an image tag: $repo_root is not a git checkout; set IMAGE explicitly" >&2
    return 1
  fi
  if [ -n "$(git -C "$repo_root" status --porcelain 2>/dev/null)" ]; then
    echo "refusing to derive an image tag from a dirty worktree; commit, or set IMAGE explicitly" >&2
    return 1
  fi
  echo "$IMAGE_REPO:$sha"
}
