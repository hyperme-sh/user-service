from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"


def test_service_workflow_skips_historical_image_review():
    service = (WORKFLOWS / "service.yml").read_text()
    assert "retained-images:" not in service
    assert "historical-images.yml" not in service
    assert not (WORKFLOWS / "historical-images.yml").exists()
