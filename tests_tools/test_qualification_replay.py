"""Exercise stable tag retries against synthetic GitHub qualification attempts."""
import json
import os
from pathlib import Path
import subprocess
import sys


def test_rerun_cannot_replace_the_published_stable_image(tmp_path):
    sha = "1" * 40
    original = "sha256:" + "a" * 64
    replacement = "sha256:" + "b" * 64
    repository = "hyperme-sh/user-service"
    run = {"head_sha": sha, "event": "push", "head_branch": "main", "path": ".github/workflows/service.yml",
           "id": 10, "head_repository": {"full_name": repository}, "repository": {"full_name": repository}}
    steps = [{"name": name, "conclusion": "success"} for name in ["Publish the qualified main runtime and record its digest"]]
    jobs = [{"name": "service", "id": attempt, "run_attempt": attempt, "conclusion": "success", "steps": steps}
            for attempt in (1, 2)]
    gh = tmp_path / "gh"
    gh.write_text("""#!/bin/sh
case "$*" in
  *commits/refs/tags/v1.2.3*) echo "$SHA" ;;
  *contents/*pyproject.toml*) printf '[project]\\nversion="1.2.3"\\n' ;;
  *workflows/service.yml/runs*) echo "$RUNS" ;;
  *jobs?filter=all*) echo "$JOBS" ;;
  *attempts/*) echo success ;;
  *jobs/1/logs*) printf 'time test-%s: digest: %s size: 12\\n' "$SHA" "$ORIGINAL" ;;
  *jobs/2/logs*) printf 'time test-%s-10-2: digest: %s size: 12\\n' "$SHA" "$REPLACEMENT" ;;
  *--help*) echo help ;;
  *) exit 2 ;;
esac
""")
    gh.chmod(0o700)
    python = tmp_path / "python3"
    python.write_text(f"""#!/bin/sh
case "$2" in *stable_images*) echo "$ORIGINAL";; *) exec "{sys.executable}" "$@";; esac
""")
    python.chmod(0o700)
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
           "GITHUB_REPOSITORY": repository, "SHA": sha, "ORIGINAL": original, "REPLACEMENT": replacement,
           "RUNS": json.dumps([{"workflow_runs": [run]}]), "JOBS": json.dumps({"jobs": jobs}),
           "WHEEL_SHA": "c" * 64}
    result = subprocess.run(["bash", "scripts/qualified-tag.sh", "v1.2.3"], cwd=root, env=env,
                            capture_output=True, text=True, check=True)
    assert result.stdout.split() == [sha, f"test-{sha}", original]

    # Exercise the checkout-free publisher with exactly the resolver's outputs.
    publish = (root / ".github/workflows/publish-stable-runtime.yml").read_text().split("\n  publish:\n")[1]
    preflight = publish.split("run: |\n", 1)[1].split("          authfile=", 1)[0]
    revision, immutable_tag, qualified_digest = result.stdout.split()
    publish_env = {**env, "VERSION": "v1.2.3", "tag_sha": revision, "qualified_tag": immutable_tag,
                   "digest": qualified_digest, "RUNNER_TEMP": str(tmp_path)}
    subprocess.run(["bash", "-c", preflight + '[[ -d "$DOCKER_CONFIG" && "$DOCKER_CONFIG" == "$RUNNER_TEMP"/owner-stable-registry.* ]]'],
                   cwd=root, env=publish_env, check=True)


def test_sha_qualification_tag_stays_unsuffixed_on_rerun(tmp_path):
    sha = "3" * 40
    digest = "sha256:" + "d" * 64
    repository = "hyperme-sh/user-service"
    run = {"head_sha": sha, "event": "push", "head_branch": "main", "path": ".github/workflows/service.yml",
           "id": 20, "head_repository": {"full_name": repository}, "repository": {"full_name": repository}}
    steps = [{"name": "Publish the qualified main runtime and record its digest", "conclusion": "success"}]
    jobs = [{"name": "service", "id": 2, "run_attempt": 2, "conclusion": "success", "steps": steps}]
    gh = tmp_path / "gh"
    gh.write_text("""#!/bin/sh
case "$*" in
  *commits/refs/tags/v3.0.0*) echo "$SHA" ;;
  *contents/*pyproject.toml*) printf '[project]\\nversion="3.0.0"\\n' ;;
  *workflows/service.yml/runs*) echo "$RUNS" ;;
  *jobs?filter=all*) echo "$JOBS" ;;
  *attempts/*) echo success ;;
  *jobs/2/logs*) printf '2025-01-01T12:00:00.0000000Z sha-%s: digest: %s size: 12\\n' "$SHA" "$DIGEST" ;;
  *--help*) echo help ;;
  *) exit 2 ;;
esac
""")
    gh.chmod(0o700)
    python = tmp_path / "python3"
    python.write_text(f"""#!/bin/sh
case "$2" in *stable_images*) echo "";; *) exec "{sys.executable}" "$@";; esac
""")
    python.chmod(0o700)
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
           "GITHUB_REPOSITORY": repository, "SHA": sha, "DIGEST": digest,
           "RUNS": json.dumps([{"workflow_runs": [run]}]), "JOBS": json.dumps({"jobs": jobs})}
    result = subprocess.run(["bash", "scripts/qualified-tag.sh", "v3.0.0"], cwd=root, env=env,
                            capture_output=True, text=True, check=True)
    assert result.stdout.split() == [sha, f"sha-{sha}", digest]


def test_sha_prefixed_qualification_logs_are_preferred(tmp_path):
    sha = "2" * 40
    original = "sha256:" + "c" * 64
    repository = "hyperme-sh/user-service"
    run = {"head_sha": sha, "event": "push", "head_branch": "main", "path": ".github/workflows/service.yml",
           "id": 11, "head_repository": {"full_name": repository}, "repository": {"full_name": repository}}
    steps = [{"name": "Publish the qualified main runtime and record its digest", "conclusion": "success"}]
    jobs = [{"name": "service", "id": 1, "run_attempt": 1, "conclusion": "success", "steps": steps}]
    gh = tmp_path / "gh"
    gh.write_text("""#!/bin/sh
case "$*" in
  *commits/refs/tags/v2.0.0*) echo "$SHA" ;;
  *contents/*pyproject.toml*) printf '[project]\\nversion="2.0.0"\\n' ;;
  *workflows/service.yml/runs*) echo "$RUNS" ;;
  *jobs?filter=all*) echo "$JOBS" ;;
  *attempts/*) echo success ;;
  *jobs/1/logs*) printf '2025-01-01T12:00:00.0000000Z sha-%s: digest: %s size: 12\\n' "$SHA" "$ORIGINAL" ;;
  *--help*) echo help ;;
  *) exit 2 ;;
esac
""")
    gh.chmod(0o700)
    python = tmp_path / "python3"
    python.write_text(f"""#!/bin/sh
case "$2" in *stable_images*) echo "";; *) exec "{sys.executable}" "$@";; esac
""")
    python.chmod(0o700)
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
           "GITHUB_REPOSITORY": repository, "SHA": sha, "ORIGINAL": original,
           "RUNS": json.dumps([{"workflow_runs": [run]}]), "JOBS": json.dumps({"jobs": jobs})}
    result = subprocess.run(["bash", "scripts/qualified-tag.sh", "v2.0.0"], cwd=root, env=env,
                            capture_output=True, text=True, check=True)
    assert result.stdout.split() == [sha, f"sha-{sha}", original]


def test_publication_jobs_only_use_verified_qualification_outputs():
    workflows = Path(__file__).resolve().parents[1] / ".github/workflows"
    for filename in ("publish-azure-runtime.yml", "publish-stable-runtime.yml"):
        qualify, publish = (workflows / filename).read_text().split("\n  publish:\n")
        assert "scripts/qualified-tag.sh" in qualify
        assert "id-token: write" not in qualify
        assert "packages: write" not in qualify
        assert "environment:" not in qualify
        assert "needs: qualify" in publish
        assert "needs.qualify.outputs.digest" in publish
        assert "actions/checkout" not in publish
        assert "scripts/" not in publish
