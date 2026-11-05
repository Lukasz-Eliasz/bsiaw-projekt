from datetime import datetime, timedelta, timezone

import pytest

from app.dates import full_time, relative_time

NOW = datetime(2026, 11, 5, 18, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    "delta, expected",
    [
        (timedelta(seconds=20), "przed chwilą"),
        (timedelta(seconds=-30), "przed chwilą"),
        (timedelta(minutes=1), "1 minutę temu"),
        (timedelta(minutes=3), "3 minuty temu"),
        (timedelta(minutes=5), "5 minut temu"),
        (timedelta(minutes=12), "12 minut temu"),
        (timedelta(minutes=22), "22 minuty temu"),
        (timedelta(hours=1), "1 godzinę temu"),
        (timedelta(hours=4), "4 godziny temu"),
        (timedelta(hours=13), "13 godzin temu"),
        (timedelta(hours=30), "wczoraj"),
        (timedelta(days=3), "3 dni temu"),
        (timedelta(days=10), "26.10.2026"),
    ],
)
def test_data_wzgledna(delta, expected):
    assert relative_time(NOW - delta, now=NOW) == expected


def test_data_bez_strefy_traktowana_jako_utc():
    naive = datetime(2026, 11, 5, 16, 0)
    assert relative_time(naive, now=NOW) == "2 godziny temu"
    assert full_time(naive) == "05.11.2026, 16:00 UTC"
