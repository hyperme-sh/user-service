from pathlib import Path
import subprocess
import sys


def test_qualification_requires_the_job_local_image():
    script = Path(__file__).resolve().parents[1] / 'scripts/check-container.py'
    result = subprocess.run(
        [sys.executable, script, 'other-service:qualification-123', 'a' * 40],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert 'expected the local User Service qualification image' in result.stderr
