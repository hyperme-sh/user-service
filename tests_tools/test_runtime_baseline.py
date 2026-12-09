import importlib.util
import os
import subprocess
from tempfile import TemporaryDirectory
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    "runtime_baseline", Path(__file__).resolve().parents[1] / "scripts/runtime_baseline.py"
)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class StableBaselineTest(unittest.TestCase):
    def test_retry_uses_prior_stable_release(self):
        older = {"tag_name": "v0.1.0"}
        newest = {"tag_name": "v0.1.1"}
        self.assertEqual(policy.prior_release([newest, older], "v0.1.1"), older)
        self.assertEqual(policy.prior_release([older, newest], "v0.1.2"), newest)

    def test_release_cannot_roll_back(self):
        with self.assertRaisesRegex(ValueError, "older than"):
            policy.prior_release([{"tag_name": "v0.2.0"}], "v0.1.9")

    def test_oci_inventory_does_not_depend_on_github_releases(self):
        digest = "sha256:" + "a" * 64
        records = [{"name": digest, "metadata": {"container": {"tags": ["test", "v0.1.1"]}}}]
        self.assertEqual(policy.stable_images("hyperme-sh/component", lambda _: records),
                         {"v0.1.1": digest})

    def test_tag_cannot_promote_a_different_package_version(self):
        script = Path(__file__).resolve().parents[1] / "scripts/qualified-tag.sh"
        with TemporaryDirectory() as directory:
            gh = Path(directory) / "gh"
            gh.write_text("""#!/bin/sh
case "$*" in
  *commits/refs/tags/v1.2.3*) printf '%040d\\n' 1 ;;
  *contents/core/user-service/pyproject.toml*) printf '[project]\\nversion = "1.2.2"\\n' ;;
  *) exit 3 ;;
esac
""")
            gh.chmod(0o700)
            env = {**os.environ, "PATH": directory + os.pathsep + os.environ["PATH"],
                   "GITHUB_REPOSITORY": "hyperme-sh/user-service"}
            result = subprocess.run(["bash", str(script), "v1.2.3"], env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Stable tag differs", result.stderr)

    def test_no_baseline_for_first_major_release(self):
        self.assertIsNone(policy.prior_release([{"tag_name": "v0.2.0"}], "v1.0.0"))


    def test_stable_publication_uses_the_verified_tag_snapshot(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/publish-stable-runtime.yml").read_text()
        assert 'snapshot_image "$repository:$qualified_tag" "$digest" "$qualified_snapshot"' in workflow
        assert '"dir:$qualified_snapshot" "docker://$target"' in workflow
        assert 'sha256sum --check --status' in workflow
        assert '$repository@$' not in workflow

if __name__ == "__main__":
    unittest.main()
