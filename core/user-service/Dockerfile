# syntax=docker/dockerfile:1
FROM python:3.15-alpine AS build
# Build locked native dependencies when a wheel for this Python minor is unavailable.
RUN apk add --no-cache gcc make musl-dev
WORKDIR /build
COPY --from=ghcr.io/astral-sh/uv:0.11.26 /uv /usr/local/bin/uv
RUN apk add --no-cache git ca-certificates
COPY core/user-service/pyproject.toml core/user-service/uv.lock core/user-service/LICENSE core/user-service/NOTICE ./
COPY scripts/private-git-credential.py /usr/local/bin/private-git-credential
RUN chmod 0555 /usr/local/bin/private-git-credential
COPY core/user-service/src ./src
# BuildKit secret is scoped to this command and never copied into a layer.
RUN --mount=type=secret,id=dependency_read_token \
    GIT_CONFIG_COUNT=3 \
    GIT_CONFIG_KEY_0=credential.helper GIT_CONFIG_VALUE_0= \
    GIT_CONFIG_KEY_1=credential.helper GIT_CONFIG_VALUE_1=/usr/local/bin/private-git-credential \
    GIT_CONFIG_KEY_2=credential.useHttpPath GIT_CONFIG_VALUE_2=true \
    uv sync --frozen --no-dev --no-editable
RUN .venv/bin/python -I -c "import user_service.app, user_service.closure_authority, user_service.closure_daemon"

COPY .github/workflows/third-party-notices/ /opt/legal-supplements/
COPY scripts/prepare_notices.py /opt/prepare_notices.py
RUN /build/.venv/bin/python -I /opt/prepare_notices.py /opt/notices /opt/legal-supplements

FROM python:3.15-alpine AS runtime
WORKDIR /app
COPY --from=build /build/.venv /app/.venv
COPY --from=build /opt/notices /usr/share/doc/user-service/third-party
COPY core/user-service/scripts/prepare_closure_database_role.py /opt/user-service/deploy/
COPY core/user-service/LICENSE core/user-service/NOTICE /usr/share/doc/user-service/
ENV PATH=/app/.venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ARG GIT_SHA=
ARG BUILT_AT=
LABEL org.opencontainers.image.revision=${GIT_SHA} org.opencontainers.image.licenses="Apache-2.0"
ENV GIT_SHA=${GIT_SHA} BUILT_AT=${BUILT_AT} SERVICE_NAME=user-service
USER 65532:65532
CMD ["/app/.venv/bin/python", "-I", "-m", "user_service.main"]
