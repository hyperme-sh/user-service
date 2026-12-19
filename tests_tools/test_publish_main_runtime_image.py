"""Unit tests for main-runtime publication guards with fake docker, gh, and push."""
import json
import os
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/publish-main-runtime-image.sh"


def write_docker_helper(tmp_path: Path) -> Path:
    helper = tmp_path / "docker_helper.py"
    helper.write_text(
        """
import json, os, sys

state_path = os.environ["UNIT_STATE"]
state = json.loads(open(state_path).read())
argv = sys.argv[1:]
if not argv:
    raise SystemExit(2)
cmd = argv[0]
if cmd == "login":
    state["login"] += 1
elif cmd == "image" and argv[1] == "inspect":
    ref = argv[argv.index("inspect") + 1]
    fmt = argv[argv.index("--format") + 1] if "--format" in argv else ""
    if ref not in state["local"]:
        raise SystemExit(1)
    meta = state["local"][ref]
    if "{{.Id}}" in fmt:
        print(meta["id"])
    elif "revision" in fmt:
        print(meta["revision"])
    elif "RepoDigests" in fmt:
        print(meta.get("repo_digest", ""))
elif cmd == "tag":
    src, dst = argv[-2], argv[-1]
    state["local"][dst] = dict(state["local"][src])
elif cmd == "manifest" and argv[1] == "inspect":
    ref = argv[-1]
    if ref in state["manifests"]:
        raise SystemExit(0)
    message = state.get("manifest_errors", {}).get(ref, f"no such manifest: {ref}")
    sys.stderr.write(message + "\\n")
    raise SystemExit(1)
elif cmd == "pull":
    ref = argv[-1]
    state["pulls"].append(ref)
    base = state["local"].get(ref) or state["local"]["user:local"]
    state["local"][ref] = dict(base)
elif cmd == "push":
    ref = argv[-1]
    state["pushes"].append(ref)
    state["manifests"].append(ref)
    meta = state["local"].get(ref) or state["local"]["user:local"]
    state["configs"][ref] = meta["id"]
    state.setdefault("manifest_digests", {})[ref] = state.get("manifest_digests", {}).get(
        ref, "sha256:" + "b" * 64)
elif cmd == "buildx" and len(argv) > 2 and argv[1:3] == ["imagetools", "inspect"]:
    ref = argv[argv.index("inspect") + 1]
    if ref in ("--raw", "--format"):
        raise SystemExit(1)
    if "--raw" in argv:
        digest = None
        if ref in state["configs"]:
            digest = state["configs"][ref]
        elif ref in state["local"]:
            digest = state["local"][ref]["id"]
        elif ref in state["manifests"]:
            digest = state["local"].get("user:local", {}).get("id", "sha256:" + "c" * 64)
        if not digest:
            raise SystemExit(1)
        print(json.dumps({"config": {"digest": digest}}))
        raise SystemExit(0)
    fmt = argv[argv.index("--format") + 1] if "--format" in argv else ""
    if "{{.Manifest.Digest}}" not in fmt:
        raise SystemExit(9)
    manifest = state.get("manifest_digests", {}).get(ref, "sha256:" + "b" * 64)
    print(manifest)
else:
    raise SystemExit(3)
json.dump(state, open(state_path, "w"))
"""
    )
    return helper


@pytest.fixture
def toolkit(tmp_path):
    state = {
        "manifests": [],
        "configs": {},
        "local": {},
        "pushes": [],
        "pulls": [],
        "login": 0,
        "main_sha": "1" * 40,
        "manifest_errors": {},
        "manifest_digests": {},
    }
    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps(state))
    helper = write_docker_helper(tmp_path)
    docker = tmp_path / "docker"
    docker.write_text(f"#!/bin/sh\nexec python3 {helper} \"$@\"\n")
    docker.chmod(0o755)
    gh = tmp_path / "gh"
    gh.write_text(
        f"""#!/bin/sh
case "$*" in
  *repos/hyperme-sh/user-service/commits/main*)
    python3 -c "import json; print(json.load(open('{state_path}'))['main_sha'])"
    ;;
  *)
    echo "unexpected gh args: $*" >&2
    exit 4
    ;;
esac
"""
    )
    gh.chmod(0o755)
    push = tmp_path / "push-qualified-image.sh"
    push.write_text("#!/bin/sh\nexec docker push \"$1\"\n")
    push.chmod(0o755)
    return tmp_path, state_path


def run(toolkit, extra_env=None, state_overrides=None, digest_output=None):
    tmp_path, state_path = toolkit
    sha = "1" * 40
    state = {
        "local": {
            "user:local": {
                "id": "sha256:" + "a" * 64,
                "revision": sha,
                "repo_digest": f"ghcr.io/hyperme-sh/user-service/runtime@sha256:{'b' * 64}",
            }
        },
        "manifests": [],
        "configs": {},
        "pushes": [],
        "pulls": [],
        "login": 0,
        "main_sha": sha,
        "manifest_errors": {},
        "manifest_digests": {},
    }
    if state_overrides:
        state.update(state_overrides)
    state_path.write_text(json.dumps(state))
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "push-qualified-image.sh").write_text("#!/bin/sh\nexec docker push \"$1\"\n")
    (scripts / "push-qualified-image.sh").chmod(0o755)
    publish_copy = scripts / "publish-main-runtime-image.sh"
    publish_copy.write_text(SCRIPT.read_text())
    publish_copy.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "UNIT_STATE": str(state_path),
        "GH_TOKEN": "t",
        "GITHUB_ACTOR": "actor",
        "GITHUB_REPOSITORY": "hyperme-sh/user-service",
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REF": "refs/heads/main",
        "RUNNER_TEMP": str(tmp_path),
    }
    digest_path = digest_output or (tmp_path / "immutable-manifest.digest")
    env["DIGEST_OUTPUT_FILE"] = str(digest_path)
    if extra_env:
        env.update(extra_env)
    result = subprocess.run(
        ["bash", str(tmp_path / "scripts/publish-main-runtime-image.sh"),
         "user:local", "ghcr.io/hyperme-sh/user-service/runtime", sha],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
    )
    result.digest_path = digest_path
    return result


def test_publishes_immutable_and_latest_when_main_matches(toolkit):
    result = run(toolkit)
    assert result.returncode == 0, result.stderr
    digest = result.digest_path.read_text().strip()
    assert digest == "sha256:" + "b" * 64
    state = json.loads((toolkit[1]).read_text())
    repo = "ghcr.io/hyperme-sh/user-service/runtime"
    sha = "1" * 40
    assert state["pushes"] == [f"{repo}:sha-{sha}", f"{repo}:latest"]
    assert state["pulls"] == [f"{repo}:latest"]


def test_writes_digest_when_latest_is_skipped(toolkit):
    result = run(toolkit, state_overrides={"main_sha": "2" * 40})
    assert result.returncode == 0, result.stderr
    assert result.digest_path.read_text().strip() == "sha256:" + "b" * 64


def test_skips_latest_when_main_advanced(toolkit):
    tmp_path, state_path = toolkit
    result = run(toolkit, state_overrides={"main_sha": "2" * 40})
    assert result.returncode == 0, result.stderr
    state = json.loads(state_path.read_text())
    assert len(state["pushes"]) == 1
    assert state["pushes"][0].endswith(":sha-" + "1" * 40)


def test_refuses_registry_errors(toolkit):
    repo = "ghcr.io/hyperme-sh/user-service/runtime"
    result = run(toolkit, state_overrides={
        "manifest_errors": {f"{repo}:sha-{'1' * 40}": "unauthorized"},
    })
    assert result.returncode != 0
    assert "refusing publication" in result.stderr.lower()


def test_reuses_existing_immutable_tag_when_config_matches(toolkit):
    sha = "1" * 40
    repo = "ghcr.io/hyperme-sh/user-service/runtime"
    immutable = f"{repo}:sha-{sha}"
    manifest = "sha256:" + "e" * 64
    result = run(toolkit, state_overrides={
        "manifests": [immutable],
        "configs": {immutable: "sha256:" + "a" * 64},
        "manifest_digests": {immutable: manifest},
    })
    assert result.returncode == 0, result.stderr
    assert result.digest_path.read_text().strip() == manifest
    assert result.stdout.strip() == f"sha-{sha}: digest: {manifest} size: 0"
    gh_log_line = f"2025-01-01T12:00:00.0000000Z {result.stdout.strip()}"
    qualified = f"sha-{sha}:"
    fields = gh_log_line.split()
    assert fields[1] == qualified and fields[2] == "digest:" and fields[3] == manifest
    state = json.loads((toolkit[1]).read_text())
    assert immutable in state["local"]
    assert not any(p.endswith(f":sha-{sha}") for p in state["pushes"])


def test_refuses_immutable_tag_with_different_config(toolkit):
    sha = "1" * 40
    repo = "ghcr.io/hyperme-sh/user-service/runtime"
    immutable = f"{repo}:sha-{sha}"
    result = run(toolkit, state_overrides={
        "manifests": [immutable],
        "configs": {immutable: "sha256:" + "d" * 64},
    })
    assert result.returncode != 0