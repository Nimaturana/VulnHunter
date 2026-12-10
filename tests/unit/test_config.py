from pathlib import Path

from vulnhunter.config import REPOSITORY_ROOT, Settings, local_unrestricted_scans_enabled


def test_repository_root_points_to_project_directory():
    expected_root = Path(__file__).resolve().parents[2]

    assert REPOSITORY_ROOT == expected_root


def test_default_report_directory_is_inside_project(monkeypatch):
    monkeypatch.delenv("REPORT_DIR", raising=False)

    assert Settings().report_dir == REPOSITORY_ROOT / "artifacts" / "reports"


def test_task_queue_is_disabled_outside_docker_by_default(monkeypatch):
    monkeypatch.delenv("TASK_QUEUE_ENABLED", raising=False)

    assert Settings().task_queue_enabled is False


def test_unverified_active_scans_require_development_environment():
    development = Settings(environment="development", allow_unverified_active_scans=True)
    production = Settings(environment="production", allow_unverified_active_scans=True)

    assert local_unrestricted_scans_enabled(development) is True
    assert local_unrestricted_scans_enabled(production) is False
