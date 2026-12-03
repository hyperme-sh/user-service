#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
unset PYTHONPATH UV_NO_SYNC SKIP_TESTCONTAINERS DEPENDENCY_FIXTURE_MANIFEST
scratch=$(mktemp -d)
cleanup() {
  result=$?
  set +e
  if [[ -n "${TEST_EVIDENCE_DIR:-}" ]]; then
    mkdir -p "$TEST_EVIDENCE_DIR" || { [[ "$result" != 0 ]] || result=1; }
    for report in source wheel sdist; do
      if [[ -f "$scratch/$report.xml" ]]; then
        cp "$scratch/$report.xml" "$TEST_EVIDENCE_DIR/" || { [[ "$result" != 0 ]] || result=1; }
      fi
    done
  fi
  rm -rf -- "$scratch" || { [[ "$result" != 0 ]] || result=1; }
  exit "$result"
}
trap cleanup EXIT
sync_options=()
run_options=()
export_options=()
fixture_wheels=()
case "${1:-}" in
  '') uv lock --project core/user-service --check ;;
  --fixtures)
    fixture_paths=$(python3 core/user-service/scripts/verify_dependency_fixtures.py "$PWD/core/user-service")
    mapfile -t fixture_wheels <<< "$fixture_paths"
    export DEPENDENCY_FIXTURE_MANIFEST="$PWD/core/user-service/tests_artifacts/dependencies/manifest.json"
    run_options=(--no-sync)
    sync_options+=(--no-install-package controlplane-api)
    export_options+=(--no-emit-package controlplane-api)
    sync_options+=(--no-install-package controlplane-tenancy)
    export_options+=(--no-emit-package controlplane-tenancy)
    sync_options+=(--no-install-package controlplane-identity)
    export_options+=(--no-emit-package controlplane-identity)
    sync_options+=(--no-install-package controlplane-db)
    export_options+=(--no-emit-package controlplane-db)
    sync_options+=(--no-install-package controlplane-events)
    export_options+=(--no-emit-package controlplane-events)
    sync_options+=(--no-install-package operator-ban-store)
    export_options+=(--no-emit-package operator-ban-store)
    sync_options+=(--no-install-package controlplane-core)
    export_options+=(--no-emit-package controlplane-core)
    sync_options+=(--no-install-package auth-service)
    export_options+=(--no-emit-package auth-service)
    sync_options+=(--no-install-package spanopticon-models)
    export_options+=(--no-emit-package spanopticon-models)
    sync_options+=(--no-install-package spanopticon-tests)
    export_options+=(--no-emit-package spanopticon-tests)
    ;;
  *) echo 'Usage: bash scripts/check-package.sh [--fixtures]' >&2; exit 2 ;;
esac
if (( $# > 1 )); then echo 'Unexpected arguments' >&2; exit 2; fi
uv sync --project core/user-service --frozen --python 3.13 "${sync_options[@]}"
if (( ${#fixture_wheels[@]} )); then
  uv pip install --no-config --python "${UV_PROJECT_ENVIRONMENT:-$PWD/core/user-service/.venv}/bin/python" --no-deps --reinstall "${fixture_wheels[@]}"
fi
"${UV_PROJECT_ENVIRONMENT:-$PWD/core/user-service/.venv}/bin/python" core/user-service/scripts/verify_preparation_environment.py
# Do not accept an unavailable Docker daemon as successful native qualification.
docker info >/dev/null
uv run --project core/user-service --frozen "${run_options[@]}" pytest core/user-service/tests --junitxml="$scratch/source.xml"
uv run --project core/user-service --frozen "${run_options[@]}" pytest -q core/user-service/tests_tools
uv build core/user-service --out-dir "$scratch/dist"
python3 scripts/verify_wheel.py "$scratch/dist"
uv export --project core/user-service --frozen "${export_options[@]}" --no-emit-project --format requirements-txt --output-file "$scratch/requirements.txt" >/dev/null
# Installed artifact validation must use the Git revisions selected by the frozen lock.
python3 scripts/export_selected_overrides.py < "$scratch/requirements.txt" > "$scratch/overrides.txt"
install_options=(--constraint "$scratch/requirements.txt")
if [[ -s "$scratch/overrides.txt" ]]; then
  install_options+=(--overrides "$scratch/overrides.txt")
fi
uv venv --python 3.13 "$scratch/venv"
uv pip sync --python "$scratch/venv/bin/python" "$scratch/requirements.txt"
if (( ${#fixture_wheels[@]} )); then
  bash core/user-service/scripts/install-qualified.sh "$scratch/venv/bin/python" "$scratch"/dist/*.whl
else
  uv pip install --python "$scratch/venv/bin/python" "${install_options[@]}" "$scratch"/dist/*.whl
fi
mkdir -p "$scratch/owner"
cp -R core/user-service/tests core/user-service/scripts core/user-service/uv.lock "$scratch/owner/"
(cd "$scratch" && "$scratch/venv/bin/python" -I -m pytest -c /dev/null -o asyncio_mode=auto -o asyncio_default_fixture_loop_scope=function --junitxml="$scratch/wheel.xml" owner/tests)
uv run --project core/user-service --frozen "${run_options[@]}" python - "$scratch" <<'PY'
import pathlib, sys, tarfile
root = pathlib.Path(sys.argv[1])
with tarfile.open(next((root / 'dist').glob('*.tar.gz'))) as archive:
    archive.extractall(root / 'sdist', filter='data')
PY
uv build --wheel "$scratch"/sdist/* --out-dir "$scratch/rebuilt"
python3 scripts/verify_wheel.py "$scratch/rebuilt"
if (( ${#fixture_wheels[@]} )); then
  uv pip install --no-config --python "$scratch/venv/bin/python" --no-deps --reinstall "$scratch"/rebuilt/*.whl
else
  uv pip install --python "$scratch/venv/bin/python" "${install_options[@]}" --reinstall-package user-service "$scratch"/rebuilt/*.whl
fi
(cd "$scratch" && "$scratch/venv/bin/python" -I -m pytest -c /dev/null -o asyncio_mode=auto -o asyncio_default_fixture_loop_scope=function --junitxml="$scratch/sdist.xml" owner/tests)
python3 scripts/verify-test-results.py "$scratch/source.xml" "$scratch/wheel.xml" "$scratch/sdist.xml"


# Local/container qualification can retain exactly the tested service artifacts.
if [[ -n "${SERVICE_ARTIFACT_DIR:-}" ]]; then
  mkdir -p "$SERVICE_ARTIFACT_DIR"
  cp "$scratch/dist"/* "$SERVICE_ARTIFACT_DIR/"
fi
