#!/usr/bin/env bash
# Print the CI-qualified image tag and digest for this exact stable Git tag.
set -euo pipefail
VERSION=${1:?stable Git tag required}
[[ "$VERSION" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
tag_sha=$(gh api "repos/$GITHUB_REPOSITORY/commits/refs/tags/$VERSION" --jq .sha)
[[ "$tag_sha" =~ ^[a-f0-9]{40}$ ]]
gh api -H 'Accept: application/vnd.github.raw+json' \
  "repos/$GITHUB_REPOSITORY/contents/core/user-service/pyproject.toml?ref=$tag_sha" |
  python3 -c 'import sys, tomllib
if tomllib.load(sys.stdin.buffer)["project"]["version"] != sys.argv[1]:
    sys.exit("Stable tag differs from the User package version")' "${VERSION#v}"
QUALIFICATION_RUN=$(gh api --method GET "repos/$GITHUB_REPOSITORY/actions/workflows/service.yml/runs" \
  -f event=push -f branch=main -f head_sha="$tag_sha" -f status=success --jq '.workflow_runs[0].id')
[[ "$QUALIFICATION_RUN" =~ ^[1-9][0-9]*$ ]]
verify_run() {
  gh api "repos/$GITHUB_REPOSITORY/actions/runs/$1" |
    jq -e --arg sha "$tag_sha" --arg event "$2" --arg branch "$3" --arg path "$4" '
      select(.head_sha == $sha and .event == $event and .head_branch == $branch and
      .path == $path and .head_repository.full_name == .repository.full_name and
      .conclusion == "success")
    '
}
verify_run "$QUALIFICATION_RUN" push main .github/workflows/service.yml >/dev/null
producer=$(gh api --paginate "repos/$GITHUB_REPOSITORY/actions/runs/$QUALIFICATION_RUN/jobs?filter=all&per_page=100" |
  jq -ecs '
    [.[].jobs[] | select(.name == "service")] | max_by([.run_attempt, .id])
    | select(.conclusion == "success" and
        any(.steps[]; .name == "Publish the qualified main runtime and record its digest" and .conclusion == "success"))
  ')
qualification_attempt=$(jq -er '.run_attempt | select(type == "number" and . > 0)' <<< "$producer")
job=$(jq -er '.id | select(type == "number" and . > 0)' <<< "$producer")
qualified_tag="test-$tag_sha"
if [[ "$qualification_attempt" != 1 ]]; then
  qualified_tag="$qualified_tag-$QUALIFICATION_RUN-$qualification_attempt"
fi
log_options=()
if gh api --help | grep -F -- --allow-escape-sequences >/dev/null; then
  log_options+=(--allow-escape-sequences)
fi
digest=$(gh api "${log_options[@]}" "repos/$GITHUB_REPOSITORY/actions/jobs/$job/logs" |
  awk -v tag="$qualified_tag:" '$2 == tag && $3 == "digest:" && $5 == "size:" { print $4 }' |
  sort -u)
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]

printf '%s %s %s\n' "$tag_sha" "$qualified_tag" "$digest"
