#!/usr/bin/env bash
# Publish the qualified main runtime as sha-<revision> and optionally :latest.
set -euo pipefail

LOCAL_IMAGE="${1:?qualified local image reference required}"
REPOSITORY="${2:?registry repository without tag required}"
REVISION="${3:?40-character source revision required}"

[[ "$REVISION" =~ ^[a-f0-9]{40}$ ]]
[[ "$REPOSITORY" =~ ^ghcr\.io/[^/]+/[^/]+/runtime$ ]]

manifest_err=
cleanup() {
  docker image rm "$LATEST_TAG" >/dev/null 2>&1 || true
  rm -rf -- "$DOCKER_CONFIG"
  rm -f -- "$manifest_err"
}
IMMUTABLE_TAG="${REPOSITORY}:sha-${REVISION}"
LATEST_TAG="${REPOSITORY}:latest"

export DOCKER_CONFIG
DOCKER_CONFIG=$(mktemp -d "${RUNNER_TEMP:-/tmp}/user-main-runtime-login.XXXXXX")
manifest_err=$(mktemp)
trap cleanup EXIT

revision=$(docker image inspect "$LOCAL_IMAGE" --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}')
test "$revision" = "$REVISION"
LOCAL_CONFIG=$(docker image inspect "$LOCAL_IMAGE" --format '{{.Id}}')
[[ "$LOCAL_CONFIG" =~ ^sha256:[a-f0-9]{64}$ ]]

printf '%s' "${GH_TOKEN:?}" | docker login ghcr.io -u "${GITHUB_ACTOR:?}" --password-stdin >/dev/null

registry_config_digest() {
  local config
  config=$(docker buildx imagetools inspect "$1" --raw | python3 -c 'import json, sys
doc = json.load(sys.stdin)
digest = doc.get("config", {}).get("digest")
if not isinstance(digest, str):
    sys.exit("Remote manifest has no config digest")
print(digest)')
  [[ "$config" =~ ^sha256:[a-f0-9]{64}$ ]]
  printf '%s' "$config"
}

manifest_lookup_status() {
  local ref="$1"
  if docker manifest inspect "$ref" >/dev/null 2>"$manifest_err"; then
    printf 'present'
    return 0
  fi
  local message
  message=$(<"$manifest_err")
  if [[ "$message" == "no such manifest: $ref" || "$message" == "manifest unknown" ]]; then
    printf 'absent'
    return 0
  fi
  cat "$manifest_err" >&2
  echo 'Registry lookup did not establish manifest presence; refusing publication' >&2
  exit 1
}

publish_immutable() {
  local status
  status=$(manifest_lookup_status "$IMMUTABLE_TAG")
  case "$status" in
    present)
      remote_config=$(registry_config_digest "$IMMUTABLE_TAG")
      if [[ "$remote_config" != "$LOCAL_CONFIG" ]]; then
        echo "Immutable tag $IMMUTABLE_TAG exists with different image config; refusing to replace" >&2
        exit 1
      fi
      docker tag "$LOCAL_IMAGE" "$IMMUTABLE_TAG"
      manifest_digest=$(docker buildx imagetools inspect "$IMMUTABLE_TAG" --format '{{.Manifest.Digest}}')
      [[ "$manifest_digest" =~ ^sha256:[a-f0-9]{64}$ ]]
      # Push logs are absent when reusing an existing immutable tag; emit the line
      # qualified-tag.sh parses from Actions job output.
      printf 'time %s digest: %s size: 0\n' "sha-${REVISION}:" "$manifest_digest"
      ;;
    absent)
      docker tag "$LOCAL_IMAGE" "$IMMUTABLE_TAG"
      bash "$(dirname "$0")/push-qualified-image.sh" "$IMMUTABLE_TAG"
      test "$(docker image inspect "$IMMUTABLE_TAG" --format '{{.Id}}')" = "$LOCAL_CONFIG"
      ;;
    *)
      echo "Unexpected manifest lookup status for $IMMUTABLE_TAG" >&2
      exit 1
      ;;
  esac
}

publish_immutable

if [[ "${GITHUB_EVENT_NAME:-push}" != push || "${GITHUB_REF:-}" != refs/heads/main ]]; then
  exit 0
fi

current=$(gh api "repos/${GITHUB_REPOSITORY:?}/commits/main" --jq .sha)
if [[ "$current" != "$REVISION" ]]; then
  echo 'Superseded qualified build retained; :latest stays unchanged' >&2
  exit 0
fi

docker tag "$LOCAL_IMAGE" "$LATEST_TAG"
bash "$(dirname "$0")/push-qualified-image.sh" "$LATEST_TAG"
docker pull "$LATEST_TAG"
test "$(docker image inspect "$LATEST_TAG" --format '{{.Id}}')" = "$LOCAL_CONFIG"
test "$(docker image inspect "$LATEST_TAG" --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}')" = "$REVISION"
printf '%s tracks qualified main %s\n' "$LATEST_TAG" "$REVISION" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"