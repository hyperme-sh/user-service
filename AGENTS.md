# Agent notes (user-service)

Standing org rules, CI boundaries, release authority, work-item claims, and cloud scope live in [FyberLabs/infra/AGENTS.md](https://github.com/FyberLabs/infra/blob/main/AGENTS.md). Public architecture and roadmap: [hyperme-sh/docs](https://github.com/hyperme-sh/docs). Per-service feature docs belong under `docs/features/<slug>.md` (infra rule R56).

## Local build and test

Python **3.13** and **uv 0.11.26** from the repository root:

- `bash scripts/check-package.sh` — lock, install, and run the service suite (source, wheel, sdist). Needs Docker, disposable Postgres/Keycloak.
- `bash scripts/check-package.sh --fixtures` — same consumers using `core/user-service/tests_artifacts/dependencies` (no GitHub credentials).
- `bash scripts/check-container.sh` — build the runtime image and run container qualification (`TEST_DATABASE_URL` required).
- `uv run --project core/user-service --no-sync pytest -q tests_tools` — publication and tooling unit tests without the full package gate.
- Ban contract only: `cd core/user-service/contracts && bash scripts/check-package.sh` with `TEST_DATABASE_URL`.

Paths: installable service in `core/user-service`, operator-ban contract in `core/user-service/contracts`, Docker context at repo root (`core/user-service/Dockerfile`).

## Service-specific invariants

- Public API: `user_service.app:app` via `python -m user_service.main`. Schema migrations are not applied at startup.
- `user-service` and `operator-ban-store` versions are defined in `core/user-service/pyproject.toml` and `release-policy.json`; do not bump or tag releases without owner authorization (see infra AGENTS.md).
- Container releases: `main` publishes `ghcr.io/<repo>/runtime:sha-<revision>` and `:latest` when that revision is still the tip of `main`. Stable releases use authorized `vMAJOR.MINOR.PATCH` tags via `.github/workflows/publish-stable-runtime.yml` (see [docs/releasing.md](docs/releasing.md)).
- Stay in this repository; cross-repo failures get an issue in the owning repo, not a local workaround.