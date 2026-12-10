from datetime import datetime, timezone

from vulnhunter.reports.pdf_generator import report_datetime


def test_report_datetime_converts_utc_to_santiago(monkeypatch):
    monkeypatch.setenv("REPORT_TIMEZONE", "America/Santiago")

    converted = report_datetime("2026-12-10T02:25:00+00:00")

    assert converted.strftime("%Y-%m-%d %H:%M") == "2026-12-09 23:25"


def test_report_datetime_treats_naive_database_value_as_utc(monkeypatch):
    monkeypatch.setenv("REPORT_TIMEZONE", "America/Santiago")

    converted = report_datetime(datetime(2026, 12, 10, 2, 25))

    assert converted.utcoffset() is not None
    assert converted.astimezone(timezone.utc).hour == 2
