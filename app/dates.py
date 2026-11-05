"""Filtry szablonow do wyswietlania dat: wzgledna ("2 godziny temu") i pelna."""

from datetime import datetime, timezone


def _as_utc(value: datetime) -> datetime:
    # PostgreSQL zwraca daty ze strefa czasowa, SQLite (testy) bez niej. Obie traktujemy jako UTC.
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _plural(n: int, one: str, few: str, many: str) -> str:
    """Polska odmiana po liczebniku: 1 minuta, 2-4 minuty, 5+ minut (ale 22-24 minuty, 12-14 minut)."""
    if n == 1:
        return one
    if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return few
    return many


def relative_time(value: datetime | None, now: datetime | None = None) -> str:
    if value is None:
        return ""
    value = _as_utc(value)
    now = _as_utc(now) if now is not None else datetime.now(timezone.utc)
    seconds = int((now - value).total_seconds())

    if seconds < 60:
        # Takze dla dat "z przyszlosci" (np. drobna roznica zegarow serwera i bazy).
        return "przed chwilą"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} {_plural(minutes, 'minutę', 'minuty', 'minut')} temu"
    hours = minutes // 60
    if hours < 24:
        return f"{hours} {_plural(hours, 'godzinę', 'godziny', 'godzin')} temu"
    days = hours // 24
    if days == 1:
        return "wczoraj"
    if days < 7:
        return f"{days} dni temu"
    return value.strftime("%d.%m.%Y")


def full_time(value: datetime | None) -> str:
    if value is None:
        return ""
    return _as_utc(value).strftime("%d.%m.%Y, %H:%M UTC")


def register_date_filters(app) -> None:
    app.jinja_env.filters["relative_time"] = relative_time
    app.jinja_env.filters["full_time"] = full_time
